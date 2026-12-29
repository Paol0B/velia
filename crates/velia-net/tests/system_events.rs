//! System events from the real buses. They switch the network off, so they only run in the
//! test VM: `vm/cargo-test.sh -p velia-net --test system_events`.

mod common;

use std::time::Duration;

use common::*;
use futures_util::StreamExt;
use velia_net::events::{EventStream, SystemBusEvents, SystemEvent, SystemEvents};

/// Switches the network back on, whatever happens to the test.
struct NetworkOn;

impl Drop for NetworkOn {
    fn drop(&mut self) {
        let _ = sh("sudo nmcli networking on");
    }
}

async fn next_matching(
    events: &mut EventStream,
    wanted: SystemEvent,
    secs: u64,
) -> Result<(), String> {
    let wait = async {
        while let Some(event) = events.next().await {
            if event == wanted {
                return Ok(());
            }
        }
        Err("the event stream ended".to_owned())
    };
    tokio::time::timeout(Duration::from_secs(secs), wait)
        .await
        .map_err(|_| format!("no {wanted:?} within {secs} s"))?
}

#[tokio::test]
#[ignore = "VM only: vm/cargo-test.sh"]
async fn system_bus_events_follow_networkmanager() {
    vm_only();
    let events = SystemBusEvents::system().await.unwrap();
    let mut stream = events.subscribe().await.unwrap();
    // The stream starts with the network as it is: the VM has one.
    let first = tokio::time::timeout(Duration::from_secs(5), stream.next()).await;
    assert_eq!(first, Ok(Some(SystemEvent::NetworkUp)));

    let sleeping = sh_ok(
        "busctl get-property org.freedesktop.login1 /org/freedesktop/login1 org.freedesktop.login1.Manager PreparingForSleep",
    );
    assert_eq!(sleeping.trim(), "b false");

    let _restore = NetworkOn;
    sh_ok("sudo nmcli networking off");
    let down = next_matching(&mut stream, SystemEvent::NetworkDown, 10).await;
    sh_ok("sudo nmcli networking on");
    let up = next_matching(&mut stream, SystemEvent::NetworkUp, 60).await;
    down.unwrap();
    up.unwrap();
}
