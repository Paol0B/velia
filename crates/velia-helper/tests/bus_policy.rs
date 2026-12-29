//! The bus policy of `velia-helper` (`data/io.github.paol0b.Velia.Helper1.conf`)
//! loaded by a private `dbus-daemon` with the system bus's default policy,
//! in front of the real `Helper1` object on fakes.
//!
//! `org.freedesktop.DBus.Properties.Set` decodes its
//! value as a generic variant before the service can refuse it, so the bus
//! itself refuses it: of `Properties`, only `Get` and `GetAll` pass.

use std::collections::HashMap;
use std::sync::Arc;

use velia_dbus::helper::{self, INTERFACE};
use velia_helper::authority::FakeAuthority;
use velia_helper::caller::FakeCallers;
use velia_helper::kernel::RecordingKernel;
use velia_helper::service::Helper;
use velia_testkit::PrivateBus;
use zbus::{OwnedVariant, Variant};

const ACCESS_DENIED: &str = "org.freedesktop.DBus.Error.AccessDenied";

fn me() -> String {
    let out = std::process::Command::new("id")
        .arg("-un")
        .output()
        .expect("id -un");
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

/// The error name of a call, or `None` when it was answered.
async fn error_of<B>(
    client: &zbus::Connection,
    interface: &str,
    member: &str,
    body: &B,
) -> Option<String>
where
    B: serde::Serialize + zbus::Type + Sync,
{
    match client
        .call_method(
            Some(helper::BUS_NAME),
            helper::OBJECT_PATH,
            Some(interface),
            member,
            body,
        )
        .await
    {
        Ok(_) => None,
        Err(zbus::Error::MethodError(name, _, _)) => Some(name.to_string()),
        Err(zbus::Error::FDO(e)) => Some(zbus::DBusError::name(&*e).to_string()),
        Err(other) => Some(other.to_string()),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_bus_lets_through_only_the_members_the_service_needs() {
    let conf = format!(
        "{}/data/io.github.paol0b.Velia.Helper1.conf",
        env!("CARGO_MANIFEST_DIR")
    );
    // The service runs as this user here: the test lets it own the name, as
    // the file does for velia-helper.
    let bus = PrivateBus::start_restricted(&format!(
        r#"<include>{conf}</include>
  <policy user="{}"><allow own="{}"/></policy>"#,
        me(),
        helper::BUS_NAME
    ))
    .expect("private bus");
    let service = bus.connect().await.expect("service connection");
    let helper = Helper::new(
        Arc::new(RecordingKernel::new()),
        Arc::new(FakeAuthority::new()),
        Arc::new(FakeCallers::new()),
    );
    service
        .object_server()
        .at(helper::OBJECT_PATH, helper)
        .await
        .expect("serve Helper1");
    service
        .request_name(helper::BUS_NAME)
        .await
        .expect("bus name");
    let c = bus.connect().await.expect("client connection");
    let properties = "org.freedesktop.DBus.Properties";

    // Refused by the bus, before the service reads the value.
    let set = (INTERFACE, "State", Variant::from(vec![0u8; 1 << 16]));
    assert_eq!(
        error_of(&c, properties, "Set", &set).await.as_deref(),
        Some(ACCESS_DENIED)
    );

    // What the clients need passes.
    assert_eq!(
        error_of(&c, properties, "Get", &(INTERFACE, "Version")).await,
        None
    );
    assert_eq!(
        error_of(&c, properties, "GetAll", &(INTERFACE,)).await,
        None
    );
    let introspectable = "org.freedesktop.DBus.Introspectable";
    assert_eq!(error_of(&c, introspectable, "Introspect", &()).await, None);
    assert_eq!(
        error_of(&c, "org.freedesktop.DBus.Peer", "Ping", &()).await,
        None
    );
    // The methods reach the service, which answers for itself.
    let empty = (HashMap::<String, OwnedVariant>::new(),);
    assert_eq!(
        error_of(&c, INTERFACE, "Apply", &empty).await.as_deref(),
        Some("org.freedesktop.DBus.Error.InvalidArgs")
    );
    assert_ne!(
        error_of(&c, INTERFACE, "DisableKillSwitch", &())
            .await
            .as_deref(),
        Some(ACCESS_DENIED)
    );
}
