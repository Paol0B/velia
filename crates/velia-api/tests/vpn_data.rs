//! Server list, loads, client configuration and location, against a
//! plain-HTTP fake server.

use serde_json::json;
use velia_api::servers::{self, ChangeServerConfig, ClientConfig, LOGICALS_PATH};
use velia_api::{ApiClient, ApiError, ClientIdentity, Conditional, Error};
use wiremock::matchers::{header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn client(server: &MockServer) -> ApiClient {
    ApiClient::new_insecure_for_tests(&server.uri(), ClientIdentity::new("0.1.0", "fedora", "45"))
}

/// The header has exactly this value. wiremock's `header` matcher splits
/// values at commas, which every HTTP date contains.
fn exact_header(name: &'static str, value: &'static str) -> impl wiremock::Match {
    move |request: &wiremock::Request| {
        request
            .headers
            .get(name)
            .is_some_and(|v| v.to_str().ok() == Some(value))
    }
}

const MODIFIED: &str = "Sat, 07 Nov 2026 10:00:00 GMT";

#[tokio::test]
async fn logicals_send_if_modified_since_and_netzone() {
    let server = MockServer::start().await;
    assert_eq!(
        LOGICALS_PATH,
        "/vpn/v1/logicals?SecureCoreFilter=all&WithState=true"
    );
    Mock::given(method("GET"))
        .and(path("/vpn/v1/logicals"))
        .and(query_param("SecureCoreFilter", "all"))
        .and(query_param("WithState", "true"))
        .and(exact_header(
            "if-modified-since",
            "Fri, 06 Nov 2026 10:00:00 GMT",
        ))
        .and(header("x-pm-netzone", "203.0.113.0"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("Last-Modified", MODIFIED)
                .set_body_json(json!({"Code": 1000, "LogicalServers": []})),
        )
        .expect(1)
        .mount(&server)
        .await;

    let reply = servers::get_logicals(
        &client(&server),
        Some("Fri, 06 Nov 2026 10:00:00 GMT"),
        Some("203.0.113.0"),
    )
    .await
    .unwrap();

    let Conditional::Modified {
        body,
        last_modified,
    } = reply
    else {
        panic!("expected Modified");
    };
    assert_eq!(last_modified.as_deref(), Some(MODIFIED));
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
        json!({"Code": 1000, "LogicalServers": []})
    );
    server.verify().await;
}

#[tokio::test]
async fn logicals_without_a_previous_list_ask_from_the_epoch() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/vpn/v1/logicals"))
        .and(exact_header(
            "if-modified-since",
            "Thu, 01 Jan 1970 00:00:00 GMT",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"Code": 1000})))
        .expect(1)
        .mount(&server)
        .await;
    servers::get_logicals(&client(&server), None, None)
        .await
        .unwrap();
    server.verify().await;
}

#[tokio::test]
async fn not_modified_is_reported() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/vpn/v1/logicals"))
        .respond_with(ResponseTemplate::new(304))
        .mount(&server)
        .await;
    let reply = servers::get_logicals(&client(&server), Some(MODIFIED), None)
        .await
        .unwrap();
    assert_eq!(reply, Conditional::NotModified);
}

#[tokio::test]
async fn success_status_with_error_code_is_api_error() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/vpn/v1/logicals"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"Code": 2000})))
        .mount(&server)
        .await;
    let err = servers::get_logicals(&client(&server), None, None)
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            Error::Api(ApiError {
                http_status: 200,
                code: Some(2000),
                ..
            })
        ),
        "{err}"
    );
}

#[tokio::test]
async fn loads_path_and_netzone() {
    let server = MockServer::start().await;
    let body = json!({"Code": 1000, "LogicalServers": [{"ID": "a", "Load": 10, "Score": 1.5}]});
    Mock::given(method("GET"))
        .and(path("/vpn/v1/loads"))
        .and(header("x-pm-netzone", "203.0.113.0"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&body))
        .expect(1)
        .mount(&server)
        .await;
    let raw = servers::get_loads(&client(&server), Some("203.0.113.0"))
        .await
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&raw).unwrap(),
        body
    );
    server.verify().await;
}

#[tokio::test]
async fn client_config_reads_wireguard_udp_ports() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/vpn/v2/clientconfig"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "Code": 1000,
            "DefaultPorts": {"WireGuard": {"UDP": [51820, 443]}}
        })))
        .mount(&server)
        .await;
    let config = servers::get_client_config(&client(&server)).await.unwrap();
    assert_eq!(config.wireguard_udp_ports, [51820, 443]);
}

#[tokio::test]
async fn client_config_without_wireguard_uses_defaults() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/vpn/v2/clientconfig"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "Code": 1000,
            "DefaultPorts": {"OpenVPN": {"UDP": [80]}}
        })))
        .mount(&server)
        .await;
    let config = servers::get_client_config(&client(&server)).await.unwrap();
    assert_eq!(config, ClientConfig::default());
    assert_eq!(
        config.wireguard_udp_ports,
        [443, 88, 1224, 51820, 500, 4500]
    );
}

async fn config_from(body: serde_json::Value) -> ClientConfig {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/vpn/v2/clientconfig"))
        .respond_with(ResponseTemplate::new(200).set_body_json(body))
        .mount(&server)
        .await;
    servers::get_client_config(&client(&server)).await.unwrap()
}

#[tokio::test]
async fn client_config_reads_every_field() {
    let config = config_from(json!({
        "Code": 1000,
        "DefaultPorts": {"WireGuard": {"UDP": [51820, 443], "TCP": [443], "TLS": [443, 8443]}},
        "ChangeServerAttemptLimit": 2,
        "ChangeServerShortDelayInSeconds": 5,
        "ChangeServerLongDelayInSeconds": 20
    }))
    .await;
    assert_eq!(config.wireguard_udp_ports, [51820, 443]);
    assert_eq!(config.wireguard_tcp_ports, [443]);
    assert_eq!(config.wireguard_tls_ports, [443, 8443]);
    assert_eq!(
        config.change_server,
        ChangeServerConfig {
            attempt_limit: 2,
            short_delay_secs: 5,
            long_delay_secs: 20
        }
    );
}

#[tokio::test]
async fn client_config_is_lenient() {
    let config = config_from(json!({
        "Code": 1000,
        "DefaultPorts": {"WireGuard": {"UDP": [51820, "x", 70000, -1, 443], "TCP": [0, "y"]}},
        "ChangeServerAttemptLimit": 0,
        "ChangeServerShortDelayInSeconds": -3
    }))
    .await;
    assert_eq!(config.wireguard_udp_ports, [51820, 443]);
    // Nothing valid is left: the default.
    assert_eq!(config.wireguard_tcp_ports, [443]);
    // No TLS key.
    assert_eq!(config.wireguard_tls_ports, [443]);
    assert_eq!(
        config.change_server,
        ChangeServerConfig {
            attempt_limit: 4,
            short_delay_secs: 90,
            long_delay_secs: 1200
        }
    );
}

#[tokio::test]
async fn client_config_survives_malformed_containers() {
    for ports in [
        json!("x"),
        json!({"WireGuard": 5}),
        json!({"WireGuard": []}),
    ] {
        let config = config_from(json!({
            "Code": 1000,
            "DefaultPorts": ports,
            "ChangeServerAttemptLimit": 2
        }))
        .await;
        let defaults = ClientConfig::default();
        assert_eq!(config.wireguard_udp_ports, defaults.wireguard_udp_ports);
        assert_eq!(config.wireguard_tcp_ports, defaults.wireguard_tcp_ports);
        assert_eq!(config.wireguard_tls_ports, defaults.wireguard_tls_ports);
        assert_eq!(config.change_server.attempt_limit, 2);
        assert_eq!(config.change_server.short_delay_secs, 90);
    }
}

#[tokio::test]
async fn client_config_with_empty_udp_list_uses_default() {
    let config =
        config_from(json!({"Code": 1000, "DefaultPorts": {"WireGuard": {"UDP": ["x"]}}})).await;
    assert_eq!(
        config.wireguard_udp_ports,
        [443, 88, 1224, 51820, 500, 4500]
    );
}

#[tokio::test]
async fn location_is_read() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/vpn/v1/location"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "Code": 1000,
            "IP": "203.0.113.57",
            "Lat": 45.0,
            "Long": 9.0,
            "Country": "IT",
            "ISP": "Example ISP"
        })))
        .mount(&server)
        .await;
    let location = servers::get_location(&client(&server)).await.unwrap();
    assert_eq!(location.ip, "203.0.113.57");
    assert_eq!(location.country, "IT");
    assert_eq!(location.isp.as_deref(), Some("Example ISP"));
    assert_eq!(location.lat, Some(45.0));
    assert_eq!(location.long, Some(9.0));
    assert_eq!(location.netzone().as_deref(), Some("203.0.113.0"));
}

#[tokio::test]
async fn location_without_coordinates_is_read() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/vpn/v1/location"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "Code": 1000,
            "IP": "203.0.113.57",
            "Lat": null,
            "Country": "IT"
        })))
        .mount(&server)
        .await;
    let location = servers::get_location(&client(&server)).await.unwrap();
    assert_eq!(location.lat, None);
    assert_eq!(location.long, None);
    assert_eq!(location.isp, None);
}
