//! The saved state (`velia_helper::store`): the file, its rules at
//! boot, and what the service does with it at start and when idle. Pure:
//! a temporary directory, `RecordingKernel`, `FakeAuthority`,
//! `FakeCallers` and a private bus.

mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use common::{DAEMON_CGROUP, standard_engaged};
use velia_dbus::helper::{self, Helper1Proxy, action};
use velia_helper::authority::FakeAuthority;
use velia_helper::caller::{FakeCallers, FakeProcess, daemon_cgroup_for};
use velia_helper::kernel::{KernelCall, RecordingKernel};
use velia_helper::policy::{AppId, KillSwitch, Policy, Split};
use velia_helper::service::{Helper, IDLE_EXIT, Options, StateStore};
use velia_helper::store::{
    BAD_FILE, BOOT_MARKER, FileStore, Loaded, Persisted, STATE_DIR, STATE_FILE, boot_policy, clear,
    load, store,
};
use velia_testkit::PrivateBus;

type TestHelper = Helper<Arc<RecordingKernel>, Arc<FakeAuthority>, Arc<FakeCallers>>;

fn advanced() -> Policy {
    Policy {
        kill_switch: KillSwitch::Advanced,
        allow_lan: false,
        ..standard_engaged()
    }
}

fn split_exclude() -> Policy {
    Policy {
        split_mode: Split::Exclude,
        split_apps: vec!["org.mozilla.firefox".parse::<AppId>().unwrap()],
        ..standard_engaged()
    }
}

fn persisted(policy: Policy) -> Persisted {
    Persisted {
        version: 1,
        owner: 1000,
        policy,
        daemon_cgroup: Some(DAEMON_CGROUP.to_owned()),
    }
}

fn mode_of(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[test]
fn the_state_lives_in_var_lib_velia() {
    assert_eq!(STATE_DIR, "/var/lib/velia");
    assert_eq!(STATE_FILE, "state.json");
    assert_eq!(BAD_FILE, "state.json.bad");
}

// `velia-helper-boot.service` falls back to a
// static block only when an advanced kill switch is saved. The marker
// says so to systemd, which cannot read the state file: it is there
// exactly while the saved policy is advanced.
#[test]
fn the_boot_marker_follows_the_saved_advanced_kill_switch() {
    assert_eq!(BOOT_MARKER, "boot-advanced");
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join(BOOT_MARKER);
    store(dir.path(), &persisted(advanced())).unwrap();
    assert!(marker.exists(), "advanced saved");
    assert_eq!(mode_of(&marker), 0o600);
    store(dir.path(), &persisted(split_exclude())).unwrap();
    assert!(!marker.exists(), "standard saved");
    store(dir.path(), &persisted(advanced())).unwrap();
    clear(dir.path()).unwrap();
    assert!(!marker.exists(), "nothing saved");

    // The service's store does the same.
    let files = FileStore::new(dir.path());
    let saved = |policy| velia_helper::service::Saved {
        owner: 1000,
        policy,
        daemon_cgroup: None,
    };
    files.save(&saved(advanced())).unwrap();
    assert!(marker.exists());
    files.save(&saved(split_exclude())).unwrap();
    assert!(!marker.exists());
    files.save(&saved(advanced())).unwrap();
    files.clear().unwrap();
    assert!(!marker.exists());
}

#[test]
fn store_and_load() {
    let dir = tempfile::tempdir().unwrap();
    let p = persisted(split_exclude());
    store(dir.path(), &p).unwrap();
    let file = dir.path().join(STATE_FILE);
    assert_eq!(mode_of(&file), 0o600);
    assert_eq!(load(dir.path()), Loaded::Valid(p.clone()));
    // Only the file is left: no temporary file.
    let names: Vec<String> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(names, vec![STATE_FILE.to_owned()]);

    // A second store replaces it whole.
    let q = persisted(advanced());
    store(dir.path(), &q).unwrap();
    assert_eq!(load(dir.path()), Loaded::Valid(q));
    assert_eq!(mode_of(&file), 0o600);

    clear(dir.path()).unwrap();
    assert_eq!(load(dir.path()), Loaded::Missing);
    // Clearing nothing is fine.
    clear(dir.path()).unwrap();
}

#[test]
fn a_failed_store_leaves_the_old_file_whole() {
    let dir = tempfile::tempdir().unwrap();
    let p = persisted(standard_engaged());
    store(dir.path(), &p).unwrap();
    // The temporary file cannot be made: a directory stands in its way.
    std::fs::create_dir(dir.path().join(format!("{STATE_FILE}.tmp"))).unwrap();
    store(dir.path(), &persisted(advanced())).expect_err("the store fails");
    assert_eq!(load(dir.path()), Loaded::Valid(p));
}

#[test]
fn corrupt_file_is_kept_aside_and_blocks() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(STATE_FILE), b"{\"version\": 1, \"own").unwrap();
    let loaded = load(dir.path());
    assert_eq!(loaded, Loaded::Corrupt);
    assert!(
        dir.path().join(BAD_FILE).exists(),
        "state.json.bad is there"
    );
    assert!(!dir.path().join(STATE_FILE).exists());
    // Corrupt means advanced, LAN allowed, nothing else.
    let policy = boot_policy(&loaded).expect("a boot policy");
    assert_eq!(
        policy,
        Policy {
            kill_switch: KillSwitch::Advanced,
            allow_lan: true,
            ..Policy::off()
        }
    );
    // Once set aside, the next load finds nothing.
    assert_eq!(load(dir.path()), Loaded::Missing);
}

#[test]
fn an_invalid_policy_or_version_is_corrupt() {
    let dir = tempfile::tempdir().unwrap();
    let valid = serde_json::to_value(persisted(standard_engaged())).unwrap();
    let mut cases = Vec::new();
    // Server IPs while not engaged: Policy::validate refuses it.
    let mut v = valid.clone();
    v["policy"]["engaged"] = false.into();
    cases.push(v);
    // Another version.
    let mut v = valid.clone();
    v["version"] = 2.into();
    cases.push(v);
    // An unknown field.
    let mut v = valid.clone();
    v["extra"] = 1.into();
    cases.push(v);
    // A daemon cgroup that is not the owner's.
    let mut v = valid.clone();
    v["daemon_cgroup"] = daemon_cgroup_for(1001).into();
    cases.push(v);
    // A loopback server.
    let mut v = valid;
    v["policy"]["server"]["ips"] = serde_json::json!(["127.0.0.1"]);
    cases.push(v);
    for case in cases {
        std::fs::write(
            dir.path().join(STATE_FILE),
            serde_json::to_vec(&case).unwrap(),
        )
        .unwrap();
        assert_eq!(load(dir.path()), Loaded::Corrupt, "{case}");
        assert!(dir.path().join(BAD_FILE).exists());
        std::fs::remove_file(dir.path().join(BAD_FILE)).unwrap();
    }
}

#[test]
fn an_unreadable_file_is_corrupt() {
    let dir = tempfile::tempdir().unwrap();
    // A directory where the file should be: reading it fails.
    std::fs::create_dir(dir.path().join(STATE_FILE)).unwrap();
    assert_eq!(load(dir.path()), Loaded::Corrupt);
    assert!(dir.path().join(BAD_FILE).exists());
    // Too big to be ours.
    std::fs::write(dir.path().join(STATE_FILE), vec![b' '; 1 << 20]).unwrap();
    assert_eq!(load(dir.path()), Loaded::Corrupt);
}

#[test]
fn standard_state_does_not_block_at_boot() {
    let dir = tempfile::tempdir().unwrap();
    store(dir.path(), &persisted(standard_engaged())).unwrap();
    assert_eq!(boot_policy(&load(dir.path())), None);
    store(dir.path(), &persisted(split_exclude())).unwrap();
    assert_eq!(boot_policy(&load(dir.path())), None);
}

#[test]
fn advanced_state_blocks_at_boot_disengaged() {
    let dir = tempfile::tempdir().unwrap();
    let saved = Policy {
        split_mode: Split::Exclude,
        split_apps: vec!["org.mozilla.firefox".parse::<AppId>().unwrap()],
        ..advanced()
    };
    store(dir.path(), &persisted(saved)).unwrap();
    let policy = boot_policy(&load(dir.path())).expect("advanced is restored");
    assert_eq!(
        policy,
        Policy {
            kill_switch: KillSwitch::Advanced,
            allow_lan: false,
            ..Policy::off()
        }
    );
    assert!(!policy.wants_split());
    assert!(policy.wants_tables());
}

#[test]
fn missing_state_does_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let loaded = load(dir.path());
    assert_eq!(loaded, Loaded::Missing);
    assert_eq!(boot_policy(&loaded), None);
    assert!(!dir.path().join(BAD_FILE).exists());
}

#[test]
fn file_store_is_the_state_store() {
    let dir = tempfile::tempdir().unwrap();
    let file = FileStore::new(dir.path());
    assert_eq!(file.load().unwrap(), None);
    let saved = velia_helper::service::Saved {
        owner: 1000,
        policy: standard_engaged(),
        daemon_cgroup: None,
    };
    file.save(&saved).unwrap();
    assert_eq!(file.load().unwrap(), Some(saved));
    file.clear().unwrap();
    assert_eq!(file.load().unwrap(), None);
    std::fs::write(dir.path().join(STATE_FILE), b"not json").unwrap();
    file.load().expect_err("corrupt is an error");
    assert!(dir.path().join(BAD_FILE).exists());
}

// ---- The service with the store.

fn cgroup_tree() -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    for slice in ["app.slice", "session.slice", "background.slice"] {
        std::fs::create_dir_all(root.path().join(format!(
            "user.slice/user-1000.slice/user@1000.service/{slice}"
        )))
        .unwrap();
    }
    std::fs::create_dir_all(root.path().join(DAEMON_CGROUP)).unwrap();
    std::fs::create_dir_all(root.path().join(
        "user.slice/user-1000.slice/user@1000.service/app.slice/app-org.mozilla.firefox@1.service",
    ))
    .unwrap();
    root
}

async fn start(
    kernel: &Arc<RecordingKernel>,
    store: Arc<dyn StateStore>,
    root: &Path,
) -> (TestHelper, Arc<FakeAuthority>, Arc<FakeCallers>) {
    let authority = Arc::new(FakeAuthority::new());
    let callers = Arc::new(FakeCallers::new());
    for a in [action::KILL_SWITCH, action::SPLIT_TUNNELING] {
        authority.allow(a);
    }
    let helper = Helper::start(
        Arc::clone(kernel),
        Arc::clone(&authority),
        Arc::clone(&callers),
        Options {
            store,
            cgroup_root: root.to_path_buf(),
            ..Options::default()
        },
    )
    .await;
    (helper, authority, callers)
}

async fn serve_on(bus: &PrivateBus, helper: &TestHelper) -> zbus::Connection {
    let service = bus.connect().await.unwrap();
    service
        .object_server()
        .at(helper::OBJECT_PATH, helper.clone())
        .await
        .unwrap();
    service.request_name(helper::BUS_NAME).await.unwrap();
    service
}

async fn daemon(
    bus: &PrivateBus,
    callers: &FakeCallers,
) -> (zbus::Connection, Helper1Proxy<'static>) {
    let connection = bus.connect().await.unwrap();
    let name = connection.unique_name().unwrap().to_string();
    callers.insert(&name, FakeProcess::new(1000, &daemon_cgroup_for(1000)));
    let proxy = Helper1Proxy::new(&connection).await.unwrap();
    (connection, proxy)
}

fn documents(calls: &[KernelCall]) -> Vec<serde_json::Value> {
    calls
        .iter()
        .filter_map(|c| match c {
            KernelCall::ApplyRules(doc) => Some(doc.clone()),
            _ => None,
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn reconcile_on_start() {
    let dir = tempfile::tempdir().unwrap();
    let root = cgroup_tree();
    let kernel = Arc::new(RecordingKernel::new());
    let bus = PrivateBus::start().unwrap();
    let (first, _a, callers) =
        start(&kernel, Arc::new(FileStore::new(dir.path())), root.path()).await;
    let _s = serve_on(&bus, &first).await;
    let (_d, proxy) = daemon(&bus, &callers).await;
    proxy.apply(split_exclude().to_dict()).await.unwrap();
    let written = documents(&kernel.calls())
        .last()
        .cloned()
        .expect("a document");
    let marks = kernel.marked();
    assert!(!marks.is_empty());
    drop(first);

    // A new process on the same kernel: the tables went (a reboot, or a
    // hand), the store remains.
    let kernel = Arc::new(RecordingKernel::new());
    let (again, _a, _c) = start(&kernel, Arc::new(FileStore::new(dir.path())), root.path()).await;
    // Before anything serves the name, the saved policy is in the kernel
    // again: the same document, the programs and the same marks.
    let calls = kernel.calls();
    assert_eq!(documents(&calls), vec![written]);
    assert!(calls.contains(&KernelCall::AttachSplit(1000)));
    assert_eq!(kernel.marked(), marks);
    let state = again.snapshot();
    assert_eq!(state.owner, Some(1000));
    assert!(state.blocking && state.split && state.api_exception);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_reconcile_keeps_the_owner_and_shows_the_kernel() {
    let dir = tempfile::tempdir().unwrap();
    let root = cgroup_tree();
    store(dir.path(), &persisted(standard_engaged())).unwrap();
    let kernel = Arc::new(RecordingKernel::new());
    kernel.fail_apply(Some("Error: refused"));
    let (helper, _a, _c) = start(&kernel, Arc::new(FileStore::new(dir.path())), root.path()).await;
    let state = helper.snapshot();
    assert_eq!(state.owner, Some(1000), "the owner is kept");
    assert!(!state.blocking, "State shows the kernel: nothing");
    assert!(!state.api_exception);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_owner_with_a_real_store_may_idle_exit_and_comes_back() {
    let dir = tempfile::tempdir().unwrap();
    let root = cgroup_tree();
    let kernel = Arc::new(RecordingKernel::new());
    let bus = PrivateBus::start().unwrap();
    let (helper, _a, callers) =
        start(&kernel, Arc::new(FileStore::new(dir.path())), root.path()).await;
    let _s = serve_on(&bus, &helper).await;
    let (_d, proxy) = daemon(&bus, &callers).await;
    proxy.apply(advanced().to_dict()).await.unwrap();
    assert_eq!(helper.snapshot().owner, Some(1000));
    assert!(!helper.keeps_running(), "the owner is in the file");
    assert_eq!(blockers(&helper, Duration::ZERO), Vec::<&str>::new());

    // The process goes; the next one has the owner from the file.
    drop(helper);
    let (again, _a, _c) = start(&kernel, Arc::new(FileStore::new(dir.path())), root.path()).await;
    assert_eq!(again.snapshot().owner, Some(1000));
    assert!(again.snapshot().blocking);
}

/// What keeps the helper from exiting, without the process-wide write
/// lock: another test of this binary can hold it at any instant.
fn blockers(helper: &TestHelper, idle: Duration) -> Vec<&'static str> {
    helper
        .exit_blockers(idle)
        .into_iter()
        .filter(|b| *b != "kernel write")
        .collect()
}

#[tokio::test(flavor = "current_thread")]
async fn idle_exit_only_without_split() {
    let dir = tempfile::tempdir().unwrap();
    let root = cgroup_tree();
    let kernel = Arc::new(RecordingKernel::new());
    let bus = PrivateBus::start().unwrap();
    let (helper, _a, callers) =
        start(&kernel, Arc::new(FileStore::new(dir.path())), root.path()).await;
    let _s = serve_on(&bus, &helper).await;
    let (_d, proxy) = daemon(&bus, &callers).await;

    proxy.apply(split_exclude().to_dict()).await.unwrap();
    // The clock: 31 s later, nothing else happened.
    tokio::time::pause();
    tokio::time::advance(IDLE_EXIT + Duration::from_secs(1)).await;
    assert_eq!(blockers(&helper, IDLE_EXIT), vec!["split"], "split is on");
    tokio::time::resume();

    proxy.apply(standard_engaged().to_dict()).await.unwrap();
    tokio::time::pause();
    tokio::time::advance(IDLE_EXIT - Duration::from_secs(1)).await;
    assert_eq!(blockers(&helper, IDLE_EXIT), vec!["recent call"], "29 s");
    tokio::time::advance(Duration::from_secs(2)).await;
    assert_eq!(
        blockers(&helper, IDLE_EXIT),
        Vec::<&str>::new(),
        "31 s, split off: the guard is pinned, the owner is saved"
    );
    tokio::time::resume();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_corrupt_store_with_tables_is_orphaned_and_set_aside() {
    let dir = tempfile::tempdir().unwrap();
    let root = cgroup_tree();
    std::fs::write(dir.path().join(STATE_FILE), b"garbage").unwrap();
    let kernel = Arc::new(RecordingKernel::new());
    // --boot put "advanced with LAN" in place.
    let bus = PrivateBus::start().unwrap();
    {
        let (first, _a, callers) =
            start(&kernel, Arc::new(FileStore::new(dir.path())), root.path()).await;
        let _s = serve_on(&bus, &first).await;
        let (_d, proxy) = daemon(&bus, &callers).await;
        proxy.apply(advanced().to_dict()).await.unwrap();
        // That start found the file corrupt and set it aside, with no tables: free.
        assert!(dir.path().join(BAD_FILE).exists());
    }
    std::fs::write(dir.path().join(STATE_FILE), b"garbage again").unwrap();
    let (helper, _a, _c) = start(&kernel, Arc::new(FileStore::new(dir.path())), root.path()).await;
    let state = helper.snapshot();
    assert!(state.blocking);
    assert_eq!(state.owner, None, "orphaned: only the administrator");
    assert!(dir.path().join(BAD_FILE).exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn leftover_split_rules_go_at_start() {
    // A crash with a split-only policy leaves `ip rule` entries and no
    // tables; with nothing saved for them, the start removes them.
    let root = cgroup_tree();
    let kernel = Arc::new(RecordingKernel::new());
    kernel.put_ip_rules(3);
    let (helper, _a, _c) = start(
        &kernel,
        Arc::new(velia_helper::service::MemoryStore::new()),
        root.path(),
    )
    .await;
    assert_eq!(kernel.ip_rules(), 0);
    assert!(
        kernel
            .calls()
            .contains(&KernelCall::ReplaceIpRules(Split::Off, Vec::new()))
    );
    assert_eq!(helper.snapshot().owner, None);
    assert!(!helper.snapshot().blocking);

    // Nothing there: a start writes nothing.
    let kernel = Arc::new(RecordingKernel::new());
    let _ = start(
        &kernel,
        Arc::new(velia_helper::service::MemoryStore::new()),
        root.path(),
    )
    .await;
    assert!(
        kernel.calls().iter().all(|c| matches!(
            c,
            KernelCall::ListVeliaTables | KernelCall::CountIpRules | KernelCall::FindGuards
        )),
        "{:?}",
        kernel.calls()
    );
}

// The boot unit's fallback leaves a flag in the
// runtime directory when `--boot` failed with an advanced kill switch
// saved. `State` and every `Apply` reply say `BootFailed` until the next
// boot (or `--recover`): a later good write does not make it untrue.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_boot_shows_in_state_until_the_next_boot() {
    let root = cgroup_tree();
    let run = tempfile::tempdir().unwrap();
    let flag = run.path().join("boot-failed");
    let started = |boot_flag: std::path::PathBuf| {
        let kernel = Arc::new(RecordingKernel::new());
        let authority = Arc::new(FakeAuthority::new());
        authority.allow(action::KILL_SWITCH);
        let callers = Arc::new(FakeCallers::new());
        let root = root.path().to_path_buf();
        async move {
            let helper = Helper::start(
                kernel,
                authority,
                Arc::clone(&callers),
                Options {
                    cgroup_root: root,
                    boot_flag,
                    ..Options::default()
                },
            )
            .await;
            (helper, callers)
        }
    };
    let failed = |dict: &std::collections::HashMap<String, zbus::OwnedVariant>| {
        bool::try_from(&dict[helper::keys::BOOT_FAILED]).expect("BootFailed is b")
    };

    let (helper, _) = started(flag.clone()).await;
    assert!(!failed(&helper.snapshot().to_dict()), "no flag");

    std::fs::write(&flag, b"").unwrap();
    let (helper, callers) = started(flag.clone()).await;
    assert!(failed(&helper.snapshot().to_dict()));
    let bus = PrivateBus::start().unwrap();
    let _service = serve_on(&bus, &helper).await;
    let (_c, proxy) = daemon(&bus, &callers).await;
    let reply = proxy.apply(advanced().to_dict()).await.expect("Apply");
    assert!(failed(&reply), "the reply says it");
    assert!(
        failed(&proxy.state().await.unwrap()),
        "after a good write too"
    );
}

// The marker comes before the state file, the
// order that fails safe: when the write of an advanced state fails at the
// rename, the marker is there already (a marker with an older state only
// blocks more, and only if `--boot` fails).
#[test]
fn the_boot_marker_is_written_before_the_state_file() {
    let dir = tempfile::tempdir().unwrap();
    // A directory where the file goes: the rename fails.
    std::fs::create_dir(dir.path().join(STATE_FILE)).unwrap();
    std::fs::write(dir.path().join(STATE_FILE).join("x"), b"").unwrap();
    assert!(store(dir.path(), &persisted(advanced())).is_err());
    assert!(dir.path().join(BOOT_MARKER).exists());
}

// An advanced state saved before the marker existed (an older
// install) gets its marker when it is read.
#[test]
fn reading_an_advanced_state_makes_its_marker() {
    let dir = tempfile::tempdir().unwrap();
    store(dir.path(), &persisted(advanced())).unwrap();
    std::fs::remove_file(dir.path().join(BOOT_MARKER)).unwrap();
    let files = FileStore::new(dir.path());
    assert!(files.load().unwrap().is_some());
    assert!(dir.path().join(BOOT_MARKER).exists());

    // Not for a standard one.
    store(dir.path(), &persisted(split_exclude())).unwrap();
    files.load().unwrap();
    assert!(!dir.path().join(BOOT_MARKER).exists());
}

// The flag says whether the static block went in. `BootBlocked`
// follows it, so that nobody is told of a block that nft did not take.
#[tokio::test(flavor = "multi_thread")]
async fn boot_blocked_says_whether_the_static_block_went_in() {
    let root = cgroup_tree();
    let run = tempfile::tempdir().unwrap();
    let flag = run.path().join("boot-failed");
    // "kept", the running service's own rules stayed in place.
    for (content, blocked) in [
        ("blocked\n", true),
        ("kept\n", true),
        ("open\n", false),
        ("", false),
    ] {
        std::fs::write(&flag, content).unwrap();
        let helper = Helper::start(
            Arc::new(RecordingKernel::new()),
            Arc::new(FakeAuthority::new()),
            Arc::new(FakeCallers::new()),
            Options {
                cgroup_root: root.path().to_path_buf(),
                boot_flag: flag.clone(),
                ..Options::default()
            },
        )
        .await;
        let dict = helper.snapshot().to_dict();
        let flag_of = |k: &str| bool::try_from(&dict[k]).unwrap();
        assert!(flag_of(helper::keys::BOOT_FAILED), "{content:?}");
        assert_eq!(flag_of(helper::keys::BOOT_BLOCKED), blocked, "{content:?}");
    }
}
