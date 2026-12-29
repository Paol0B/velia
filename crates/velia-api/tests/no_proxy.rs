//! The production client ignores the proxy variables, as python-proton-core
//! does. This file has one test only, because the test
//! changes the environment of the whole process.

#[path = "common/tls_server.rs"]
mod tls_server;

use serde_json::Value;
use velia_api::{ApiClient, ClientIdentity, Method};

#[test]
fn proxy_variables_are_ignored() {
    // A port where nothing listens: a client that used the proxy would fail.
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = format!("http://{}", closed.local_addr().unwrap());
    drop(closed);
    // SAFETY: no other thread reads the environment: this binary runs this
    // single test and the runtime starts below.
    unsafe {
        for name in ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"] {
            std::env::set_var(name, &proxy);
        }
        for name in ["NO_PROXY", "no_proxy"] {
            std::env::remove_var(name);
        }
    }

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let server = tls_server::start_server().await;
        let client = ApiClient::with_tls(
            &server.url,
            ClientIdentity::new("0.1.0", "fedora", "45"),
            vec![server.leaf_pin],
            vec![server.ca],
        )
        .unwrap();
        // A client that used the proxy would search the alternative route
        // through the real DNS-over-HTTPS providers.
        client.set_alternative_routing(false);
        let reply: Value = client
            .request(Method::GET, "/tests/ping", None)
            .await
            .unwrap();
        assert_eq!(reply["Code"], 1000);
    });
}
