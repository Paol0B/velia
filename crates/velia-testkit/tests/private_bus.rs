//! The private bus and its Secret Service.

use std::io::Write;
use std::process::{Command, Stdio};

use velia_testkit::PrivateBus;

#[test]
fn private_bus_is_not_the_session_bus() {
    let bus = PrivateBus::start().unwrap();
    assert!(bus.address().starts_with("unix:"), "{}", bus.address());
    assert_ne!(
        Some(bus.address().to_owned()),
        std::env::var("DBUS_SESSION_BUS_ADDRESS").ok()
    );
}

#[tokio::test]
async fn names_are_visible_on_the_private_bus() {
    let bus = PrivateBus::start().unwrap();
    let owner = bus.connect().await.unwrap();
    owner
        .request_name("io.github.paol0b.VeliaTestkit")
        .await
        .unwrap();
    let other = bus.connect().await.unwrap();
    let names = zbus::fdo::DBusProxy::new(&other)
        .await
        .unwrap()
        .list_names()
        .await
        .unwrap();
    assert!(
        names
            .iter()
            .any(|n| n.as_str() == "io.github.paol0b.VeliaTestkit"),
        "{names:?}"
    );
}

#[test]
fn secret_service_round_trip() {
    let bus = PrivateBus::start().unwrap();
    let _keyring = bus.start_secret_service().unwrap();
    let secret_tool = |args: &[&str], input: &str| {
        let mut child = Command::new("secret-tool")
            .args(args)
            .env("DBUS_SESSION_BUS_ADDRESS", bus.address())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success(), "secret-tool {args:?} failed");
        String::from_utf8(output.stdout).unwrap()
    };
    secret_tool(
        &["store", "--label=velia-testkit", "service", "velia-test"],
        "s3cret-value",
    );
    assert_eq!(
        secret_tool(&["lookup", "service", "velia-test"], ""),
        "s3cret-value"
    );
}
