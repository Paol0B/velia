//! NAT-PMP port mapping against the fake gateway of `velia-testkit`, and
//! against scripted gateways for the replies the fake never sends, all on
//! 127.0.0.1.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use tokio::net::UdpSocket;
use velia_agent::{AgentError, PortMapping, request_tcp_mapping};
use velia_testkit::{FakeAgent, FakeAgentConfig};

/// A TCP mapping for 60 s, any port: Proton's request.
const TCP_MAPPING_REQUEST: [u8; 12] = [0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 60];
const TIMEOUT: Duration = Duration::from_secs(2);

fn any_local_port() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

async fn start_fake() -> FakeAgent {
    FakeAgent::start(
        any_local_port(),
        any_local_port(),
        FakeAgentConfig::default(),
    )
    .await
}

/// A gateway that answers every datagram with `reply`, or never when `None`.
async fn scripted_gateway(reply: Option<Vec<u8>>) -> SocketAddr {
    let socket = UdpSocket::bind(any_local_port()).await.unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut request = [0u8; 64];
        while let Ok((_, from)) = socket.recv_from(&mut request).await {
            if let Some(reply) = &reply {
                let _ = socket.send_to(reply, from).await;
            }
        }
    });
    addr
}

/// A 16-byte mapping reply: internal and external port 51234, 60 s.
fn reply(operation: u8, result_code: u16) -> Vec<u8> {
    let mut reply = vec![0, operation];
    reply.extend_from_slice(&result_code.to_be_bytes());
    reply.extend_from_slice(&1234_u32.to_be_bytes());
    reply.extend_from_slice(&51234_u16.to_be_bytes());
    reply.extend_from_slice(&51234_u16.to_be_bytes());
    reply.extend_from_slice(&60_u32.to_be_bytes());
    reply
}

fn assert_port_mapping_error(result: Result<PortMapping, AgentError>) {
    assert!(
        matches!(result, Err(AgentError::PortMapping(_))),
        "{result:?}"
    );
}

#[tokio::test]
async fn tcp_mapping_wire_format() {
    let fake = start_fake().await;
    let mapping = request_tcp_mapping(fake.nat_pmp_addr(), None, TIMEOUT, 0)
        .await
        .unwrap();
    assert_eq!(fake.nat_pmp_requests(), vec![TCP_MAPPING_REQUEST]);
    assert_eq!(
        mapping,
        PortMapping {
            port: 51234,
            lifetime: 60
        }
    );
}

#[tokio::test]
async fn failure_code_is_error() {
    let gateway = scripted_gateway(Some(reply(130, 2))).await;
    assert_port_mapping_error(request_tcp_mapping(gateway, None, TIMEOUT, 0).await);
}

#[tokio::test]
async fn wrong_operation_is_error() {
    let gateway = scripted_gateway(Some(reply(129, 0))).await;
    assert_port_mapping_error(request_tcp_mapping(gateway, None, TIMEOUT, 0).await);
}

#[tokio::test]
async fn short_reply_is_error() {
    let mut short = reply(130, 0);
    short.truncate(12);
    let gateway = scripted_gateway(Some(short)).await;
    assert_port_mapping_error(request_tcp_mapping(gateway, None, TIMEOUT, 0).await);
}

#[tokio::test]
async fn lost_reply_is_retried() {
    let fake = start_fake().await;
    fake.drop_requests(1);
    let mapping = request_tcp_mapping(fake.nat_pmp_addr(), None, Duration::from_millis(200), 2)
        .await
        .unwrap();
    assert_eq!(mapping.port, 51234);
    assert_eq!(
        fake.nat_pmp_requests(),
        vec![TCP_MAPPING_REQUEST, TCP_MAPPING_REQUEST]
    );
}

#[tokio::test]
async fn silent_gateway_gives_up_after_doubling_waits() {
    let gateway = scripted_gateway(None).await;
    let started = Instant::now();
    let result = request_tcp_mapping(gateway, None, Duration::from_millis(50), 2).await;
    assert_port_mapping_error(result);
    // 50 + 100 + 200 ms.
    assert!(started.elapsed() >= Duration::from_millis(350));
}

#[tokio::test]
async fn requests_leave_through_the_named_interface_only() {
    let fake = start_fake().await;
    // The fake listens on 127.0.0.1, behind `lo`.
    let mapping = request_tcp_mapping(fake.nat_pmp_addr(), Some("lo"), TIMEOUT, 0).await;
    assert!(mapping.is_ok(), "{mapping:?}");
    // An interface that is not there: never another route.
    let result = request_tcp_mapping(fake.nat_pmp_addr(), Some("velia-none0"), TIMEOUT, 0).await;
    assert!(
        matches!(&result, Err(AgentError::Io(text)) if text.contains("velia-none0")),
        "{result:?}"
    );
    assert_eq!(fake.nat_pmp_requests().len(), 1);
}
