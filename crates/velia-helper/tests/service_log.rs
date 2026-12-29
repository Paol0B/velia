//! What the service logs: uid, call and outcome, never the user's IPs, app
//! list or cgroup path, and never the text of a kernel error (it can carry
//! nft's or ip's standard error). Its own test binary: it installs the
//! process-wide log subscriber.

mod common;

use std::io;
use std::sync::{Arc, Mutex};

use common::standard_engaged;
use velia_dbus::helper::{self, Helper1Proxy, action};
use velia_helper::authority::FakeAuthority;
use velia_helper::caller::{FakeCallers, FakeProcess, daemon_cgroup_for};
use velia_helper::kernel::RecordingKernel;
use velia_helper::policy::{AppId, Cidr, Policy, Split};
use velia_helper::service::{Helper, Options};
use velia_testkit::PrivateBus;

#[derive(Clone, Default)]
struct Buffer(Arc<Mutex<Vec<u8>>>);

impl io::Write for Buffer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn log_never_holds_ips_apps_or_cgroups() {
    let buffer = Buffer::default();
    let writer = buffer.clone();
    tracing::subscriber::set_global_default(
        tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::TRACE)
            .finish(),
    )
    .unwrap();

    let root = tempfile::tempdir().unwrap();
    let daemon_cgroup = daemon_cgroup_for(1000);
    std::fs::create_dir_all(root.path().join(&daemon_cgroup)).unwrap();
    for slice in ["session.slice", "background.slice"] {
        std::fs::create_dir_all(root.path().join(format!(
            "user.slice/user-1000.slice/user@1000.service/{slice}"
        )))
        .unwrap();
    }
    let bus = PrivateBus::start().unwrap();
    let service = bus.connect().await.unwrap();
    let kernel = Arc::new(RecordingKernel::new());
    let authority = Arc::new(FakeAuthority::new());
    let callers = Arc::new(FakeCallers::new());
    let helper = Helper::with_options(
        Arc::clone(&kernel),
        Arc::clone(&authority),
        Arc::clone(&callers),
        Options {
            cgroup_root: root.path().to_path_buf(),
            ..Options::default()
        },
    );
    service
        .object_server()
        .at(helper::OBJECT_PATH, helper)
        .await
        .unwrap();
    service.request_name(helper::BUS_NAME).await.unwrap();
    let client = bus.connect().await.unwrap();
    callers.insert(
        client.unique_name().unwrap().as_str(),
        FakeProcess::new(1000, &daemon_cgroup),
    );
    let proxy = Helper1Proxy::new(&client).await.unwrap();
    for a in [action::KILL_SWITCH, action::SPLIT_TUNNELING] {
        authority.allow(a);
    }

    let policy = Policy {
        split_mode: Split::Exclude,
        split_apps: vec!["org.mozilla.firefox".parse::<AppId>().unwrap()],
        split_ips: vec![
            "192.0.2.0/24".parse::<Cidr>().unwrap(),
            "2001:db8:5645:aa::/64".parse::<Cidr>().unwrap(),
        ],
        ..standard_engaged()
    };
    proxy.apply(policy.to_dict()).await.unwrap();
    // A kernel error whose text carries what nft would echo.
    kernel.fail_apply(Some(
        "Error: 198.18.77.2 192.0.2.0/24 user.slice/user-1000.slice firefox",
    ));
    proxy.apply(policy.to_dict()).await.unwrap_err();
    kernel.fail_apply(None);
    kernel.fail_ip_rules(Some("ip: 2001:db8:5645:aa::/64"));
    proxy.apply(policy.to_dict()).await.unwrap_err();
    kernel.fail_ip_rules(None);
    authority.deny(action::SPLIT_TUNNELING);
    proxy.apply(policy.to_dict()).await.unwrap_err();
    proxy.disable_kill_switch().await.unwrap();

    let text = String::from_utf8(buffer.0.lock().unwrap().clone()).unwrap();
    for secret in [
        "198.18.77",
        "2001:db8",
        "192.0.2",
        "firefox",
        "user.slice",
        "velia-daemon",
        "Error:",
    ] {
        assert!(!text.contains(secret), "the log holds {secret:?}:\n{text}");
    }
    for expected in [
        "uid=1000",
        "Apply",
        "DisableKillSwitch",
        "Command",
        "not authorized",
    ] {
        assert!(
            text.contains(expected),
            "the log lacks {expected:?}:\n{text}"
        );
    }
}
