//! The `Helper1` service on a private bus, with `FakeAuthority`,
//! `FakeCallers` and `RecordingKernel`: nothing here touches the system bus,
//! polkit or the kernel. The cgroup tree is a temporary directory.

mod common;

use std::collections::HashMap;
use std::future::Future;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{DAEMON_CGROUP, standard_engaged};
use futures_util::StreamExt;
use serde_json::Value;
use velia_dbus::helper::{
    self, ApplyArg, CONTRACT_XML, Helper1Proxy, HelperError, INTERFACE, action, keys,
};
use velia_helper::authority::{AuthorityCall, FakeAuthority};
use velia_helper::caller::{
    BusCallers, Callers, FakeCallers, FakeProcess, Processes, daemon_cgroup_for, identify,
    parse_cgroup,
};
use velia_helper::kernel::{
    Kernel, KernelCall, KernelError, RecordingKernel, SplitMemory, WriteLock,
};
use velia_helper::nft::ApiException;
use velia_helper::policy::{AppId, Cidr, Policy, Split};
use velia_helper::service::{
    Helper, MAX_APPLY_BODY, MAX_CALLS_PER_UID, MemoryStore, Options, Saved, ServeError, State,
    StateStore, check_message, serve,
};
use velia_testkit::PrivateBus;
use zbus::fdo::ConnectionCredentials;
use zbus::{OwnedVariant, Variant};

const KONSOLE: &str =
    "user.slice/user-1000.slice/user@1000.service/app.slice/app-org.kde.konsole@1.service";
const FIREFOX: &str =
    "user.slice/user-1000.slice/user@1000.service/app.slice/app-org.mozilla.firefox@2.service";
const OTHER_USER: &str =
    "user.slice/user-1001.slice/user@1001.service/app.slice/app-org.kde.konsole@3.service";

type TestHelper = Helper<Arc<RecordingKernel>, Arc<FakeAuthority>, Arc<FakeCallers>>;

/// The served helper, its fakes and the bus.
struct Setup {
    bus: PrivateBus,
    _service: zbus::Connection,
    kernel: Arc<RecordingKernel>,
    authority: Arc<FakeAuthority>,
    callers: Arc<FakeCallers>,
    store: Arc<MemoryStore>,
    root: tempfile::TempDir,
    helper: TestHelper,
}

/// A cgroup tree with the slices of uid 1000 and 1001, the daemon's unit of
/// 1000, Konsole and Firefox.
fn cgroup_tree() -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    for uid in [1000, 1001] {
        for slice in ["app.slice", "session.slice", "background.slice"] {
            std::fs::create_dir_all(root.path().join(format!(
                "user.slice/user-{uid}.slice/user@{uid}.service/{slice}"
            )))
            .unwrap();
        }
    }
    for unit in [DAEMON_CGROUP, KONSOLE, FIREFOX] {
        std::fs::create_dir_all(root.path().join(unit)).unwrap();
    }
    root
}

async fn setup() -> Setup {
    setup_with(
        Arc::new(RecordingKernel::new()),
        Arc::new(MemoryStore::new()),
    )
    .await
}

/// A service started as `main` starts it, on `kernel` and `store`: give it
/// those of an earlier [`Setup`] to restart.
async fn setup_with(kernel: Arc<RecordingKernel>, store: Arc<MemoryStore>) -> Setup {
    let bus = PrivateBus::start().expect("private bus");
    let service = bus.connect().await.expect("service connection");
    let authority = Arc::new(FakeAuthority::new());
    let callers = Arc::new(FakeCallers::new());
    let root = cgroup_tree();
    let helper = Helper::start(
        Arc::clone(&kernel),
        Arc::clone(&authority),
        Arc::clone(&callers),
        Options {
            store: Arc::clone(&store) as Arc<dyn StateStore>,
            cgroup_root: root.path().to_path_buf(),
            ..Options::default()
        },
    )
    .await;
    service
        .object_server()
        .at(helper::OBJECT_PATH, helper.clone())
        .await
        .expect("serve Helper1");
    service
        .request_name(helper::BUS_NAME)
        .await
        .expect("bus name");
    Setup {
        bus,
        _service: service,
        kernel,
        authority,
        callers,
        store,
        root,
        helper,
    }
}

impl Setup {
    /// A new client connection whose process is `process`.
    async fn client(&self, process: FakeProcess) -> (zbus::Connection, Helper1Proxy<'static>) {
        let connection = self.bus.connect().await.expect("client connection");
        let name = connection.unique_name().expect("unique name").to_string();
        self.callers.insert(&name, process);
        let proxy = Helper1Proxy::new(&connection).await.expect("Helper1 proxy");
        (connection, proxy)
    }

    /// The daemon of `uid`, in its unit.
    async fn daemon(&self, uid: u32) -> (zbus::Connection, Helper1Proxy<'static>) {
        self.client(FakeProcess::new(uid, &daemon_cgroup_for(uid)))
            .await
    }

    fn allow_all(&self) {
        for a in [
            action::KILL_SWITCH,
            action::SPLIT_TUNNELING,
            action::DISABLE_KILL_SWITCH,
        ] {
            self.authority.allow(a);
        }
    }

    fn mkdir(&self, rel: &str) {
        std::fs::create_dir_all(self.root.path().join(rel)).unwrap();
    }
}

fn error_of(e: zbus::Error) -> HelperError {
    HelperError::from(e)
}

fn not_authorized(result: zbus::Result<impl std::fmt::Debug>) -> String {
    match result.map_err(error_of) {
        Err(HelperError::NotAuthorized(text)) => text,
        other => panic!("expected NotAuthorized, got {other:?}"),
    }
}

fn split_exclude() -> Policy {
    Policy {
        split_mode: Split::Exclude,
        split_apps: vec!["org.mozilla.firefox".parse::<AppId>().unwrap()],
        split_ips: vec!["192.0.2.0/24".parse::<Cidr>().unwrap()],
        ..standard_engaged()
    }
}

fn state_of(dict: &HashMap<String, OwnedVariant>) -> (bool, bool, bool, bool, Option<u32>) {
    let flag = |k: &str| bool::try_from(&dict[k]).expect("a b value");
    (
        flag(keys::BLOCKING),
        flag(keys::IPV6_BLOCKED),
        flag(keys::SPLIT),
        flag(keys::API_EXCEPTION),
        dict.get(keys::OWNER)
            .map(|v| u32::try_from(v).expect("Owner is u")),
    )
}

/// `State` as a fresh read from the service, not the proxy's cache.
async fn fresh_state(setup: &Setup) -> (bool, bool, bool, bool, Option<u32>) {
    let (_c, proxy) = setup.client(FakeProcess::new(1000, KONSOLE)).await;
    state_of(&proxy.state().await.expect("State"))
}

async fn eventually(what: &str, mut check: impl FnMut() -> bool) {
    for _ in 0..200 {
        if check() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("never happened: {what}");
}

#[tokio::test(flavor = "multi_thread")]
async fn introspection_matches_contract() {
    let setup = setup().await;
    let (client, _) = setup.client(FakeProcess::new(1000, KONSOLE)).await;
    let live = zbus::fdo::IntrospectableProxy::builder(&client)
        .destination(helper::BUS_NAME)
        .path(helper::OBJECT_PATH)
        .build()
        .await
        .unwrap()
        .introspect()
        .await
        .unwrap();
    let contract = velia_testkit::introspection::members(CONTRACT_XML, INTERFACE);
    assert_eq!(contract.methods.len(), 2, "{contract:?}");
    assert_eq!(contract.properties.len(), 2, "{contract:?}");
    assert_eq!(
        velia_testkit::introspection::members(&live, INTERFACE),
        contract,
        "live introspection:\n{live}"
    );
    let proxy = Helper1Proxy::new(&client).await.unwrap();
    assert_eq!(proxy.version().await.unwrap(), env!("CARGO_PKG_VERSION"));
}

#[tokio::test(flavor = "multi_thread")]
async fn apply_needs_kill_switch_action() {
    let setup = setup().await;
    let (_c, proxy) = setup.daemon(1000).await;

    not_authorized(proxy.apply(standard_engaged().to_dict()).await);
    assert!(writes(&setup.kernel).is_empty());
    assert_eq!(
        setup.authority.calls(),
        vec![AuthorityCall {
            uid: 1000,
            action: action::KILL_SWITCH.into(),
            interactive: false
        }]
    );

    setup.authority.allow(action::KILL_SWITCH);
    let reply = proxy.apply(standard_engaged().to_dict()).await.unwrap();
    assert!(state_of(&reply).0, "Blocking");
    assert!(!setup.kernel.calls().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn split_needs_split_action() {
    let setup = setup().await;
    setup.authority.allow(action::KILL_SWITCH);
    let (_c, proxy) = setup.daemon(1000).await;

    not_authorized(proxy.apply(split_exclude().to_dict()).await);
    assert!(writes(&setup.kernel).is_empty());
    let asked: Vec<_> = setup
        .authority
        .calls()
        .into_iter()
        .map(|c| (c.action, c.interactive))
        .collect();
    assert_eq!(
        asked,
        vec![
            (action::KILL_SWITCH.to_owned(), false),
            (action::SPLIT_TUNNELING.to_owned(), false)
        ]
    );

    // Without split, only the kill switch is asked.
    proxy.apply(standard_engaged().to_dict()).await.unwrap();
    assert_eq!(setup.authority.calls().len(), 3);
}

/// An `a{sv}` written entry by entry, so a key can come twice.
struct RawDict(Vec<(String, Variant<'static>)>);

impl serde::Serialize for RawDict {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut map = serializer.serialize_map(Some(self.0.len()))?;
        for (k, v) in &self.0 {
            map.serialize_entry(k, v)?;
        }
        map.end()
    }
}

impl zbus::Type for RawDict {
    const SIGNATURE: &'static zbus::Signature = <ApplyArg as zbus::Type>::SIGNATURE;
}

async fn raw_apply(client: &zbus::Connection, dict: RawDict) -> zbus::Result<zbus::Message> {
    client
        .call_method(
            Some(helper::BUS_NAME),
            helper::OBJECT_PATH,
            Some(INTERFACE),
            "Apply",
            &dict,
        )
        .await
}

fn raw(policy: &Policy) -> Vec<(String, Variant<'static>)> {
    policy
        .to_dict()
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v))
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn refused_call_changes_nothing() {
    let setup = setup().await;
    setup.allow_all();
    let (owner_conn, owner) = setup.daemon(1000).await;
    owner.apply(standard_engaged().to_dict()).await.unwrap();
    let kernel_before = setup.kernel.calls();
    let state_before = fresh_state(&setup).await;
    assert_eq!(state_before.4, Some(1000));
    let asked_before = setup.authority.calls().len();

    let unchanged = |why: &str, kernel: Vec<KernelCall>| {
        assert_eq!(kernel, kernel_before, "{why}: a kernel call");
    };

    // Arguments: hostile values, unknown and duplicate keys, wrong types.
    let mut hostile = Vec::new();
    for (key, value) in [
        (keys::SPLIT_IPS, Variant::from(vec!["0.0.0.0/0".to_owned()])),
        (
            keys::SPLIT_APPS,
            Variant::from(vec!["velia0\"; flush ruleset".to_owned()]),
        ),
        (
            keys::SERVER_IPS,
            Variant::from(vec!["::ffff:10.0.0.1".to_owned()]),
        ),
        (keys::KILL_SWITCH, Variant::from(true)),
        (keys::SPLIT_APPS, Variant::from(vec!["a".to_owned(); 101])),
    ] {
        let mut dict = standard_engaged().to_dict();
        dict.insert(key, value);
        hostile.push(dict);
    }
    for dict in hostile {
        match owner.apply(dict).await.map_err(error_of) {
            Err(HelperError::InvalidArgs(_)) => {}
            other => panic!("expected InvalidArgs, got {other:?}"),
        }
    }
    let mut twice = raw(&standard_engaged());
    twice.push((keys::KILL_SWITCH.into(), Variant::from("off")));
    let mut unknown = raw(&standard_engaged());
    unknown.push(("Interface".into(), Variant::from("eth0")));
    for dict in [twice, unknown] {
        match raw_apply(&owner_conn, RawDict(dict))
            .await
            .map_err(error_of)
        {
            Err(HelperError::InvalidArgs(_)) => {}
            other => panic!("expected InvalidArgs, got {other:?}"),
        }
    }
    assert_eq!(
        setup.authority.calls().len(),
        asked_before,
        "arguments are checked before polkit"
    );
    unchanged("arguments", setup.kernel.calls());

    // polkit says no.
    setup.authority.deny(action::KILL_SWITCH);
    not_authorized(owner.apply(Policy::off().to_dict()).await);
    not_authorized(owner.disable_kill_switch().await);
    unchanged("polkit", setup.kernel.calls());

    // polkit fails.
    setup.authority.allow(action::KILL_SWITCH);
    setup.authority.fail(true);
    not_authorized(owner.apply(Policy::off().to_dict()).await);
    setup.authority.fail(false);
    unchanged("polkit error", setup.kernel.calls());

    // The caller's pid was reused while its cgroup was read.
    let (_r, recycled) = setup
        .client(FakeProcess {
            gone_after_read: true,
            ..FakeProcess::new(1000, &daemon_cgroup_for(1000))
        })
        .await;
    not_authorized(recycled.apply(Policy::off().to_dict()).await);
    unchanged("recycled pid", setup.kernel.calls());

    // Another user, polkit allowed: NotOwner.
    let (_o, other) = setup.client(FakeProcess::new(1001, OTHER_USER)).await;
    match other.apply(Policy::off().to_dict()).await.map_err(error_of) {
        Err(HelperError::NotOwner(_)) => {}
        r => panic!("expected NotOwner, got {r:?}"),
    }
    unchanged("not owner", setup.kernel.calls());

    assert_eq!(fresh_state(&setup).await, state_before);
    assert_eq!(setup.helper.snapshot().owner, Some(1000));
}

#[tokio::test(flavor = "multi_thread")]
async fn missing_pidfd_is_refused() {
    let setup = setup().await;
    setup.allow_all();
    let (_c, proxy) = setup
        .client(FakeProcess {
            pidfd: false,
            ..FakeProcess::new(1000, &daemon_cgroup_for(1000))
        })
        .await;
    assert_eq!(
        not_authorized(proxy.apply(standard_engaged().to_dict()).await),
        "no process fd"
    );
    assert!(writes(&setup.kernel).is_empty());
    assert!(setup.authority.calls().is_empty(), "polkit comes after");
}

/// [`Processes`] by hand.
struct Procs {
    pid: i32,
    cgroup: &'static str,
    alive: bool,
}

impl Processes for Procs {
    fn pid_of(&self, _: std::os::fd::BorrowedFd<'_>) -> std::io::Result<i32> {
        Ok(self.pid)
    }
    fn alive(&self, _: std::os::fd::BorrowedFd<'_>) -> std::io::Result<bool> {
        Ok(self.alive)
    }
    fn cgroup_file(&self, _: i32) -> std::io::Result<String> {
        Ok(self.cgroup.to_owned())
    }
}

fn credentials(uid: Option<u32>, pid: Option<u32>, fd: bool) -> ConnectionCredentials {
    let mut c = ConnectionCredentials::default();
    if let Some(uid) = uid {
        c = c.set_unix_user_id(uid);
    }
    if let Some(pid) = pid {
        c = c.set_process_id(pid);
    }
    if fd {
        let f = std::os::fd::OwnedFd::from(std::fs::File::open("/dev/null").unwrap());
        c = c.set_process_fd(f.into());
    }
    c
}

fn refused(r: Result<velia_helper::caller::Caller, HelperError>) -> String {
    match r {
        Err(HelperError::NotAuthorized(t)) => t,
        other => panic!("expected NotAuthorized, got {other:?}"),
    }
}

#[test]
fn identify_checks_every_part() {
    let good = Procs {
        pid: 77,
        cgroup: "0::/user.slice/user-1000.slice/x.scope\n",
        alive: true,
    };
    let caller = identify(credentials(Some(1000), Some(77), true), &good).unwrap();
    assert_eq!(
        (caller.uid, caller.pid, caller.cgroup.as_str()),
        (1000, 77, "user.slice/user-1000.slice/x.scope")
    );
    assert_eq!(
        refused(identify(credentials(Some(1000), Some(77), false), &good)),
        "no process fd"
    );
    refused(identify(credentials(None, Some(77), true), &good));
    // The bus's pid and the pidfd's pid disagree.
    refused(identify(credentials(Some(1000), Some(78), true), &good));
    // Gone after the read: the file may be another process's.
    refused(identify(
        credentials(Some(1000), Some(77), true),
        &Procs {
            alive: false,
            ..good
        },
    ));
    // cgroup v1 only: no v2 path.
    refused(identify(
        credentials(Some(1000), Some(77), true),
        &Procs {
            cgroup: "1:name=systemd:/x\n",
            pid: 77,
            alive: true,
        },
    ));
    assert_eq!(parse_cgroup("0::/\n").as_deref(), Some(""));
    assert_eq!(
        parse_cgroup("1:name=systemd:/a\n0::/user.slice/x\n").as_deref(),
        Some("user.slice/x")
    );
    for odd in [
        "0::/a\n0::/b\n",
        "0::/a\ngarbage\n",
        "0:cpu:/a\n",
        "x::/a\n",
        "0::a\n",
        "",
        "0::/a\0b\n",
    ] {
        assert_eq!(parse_cgroup(odd), None, "{odd:?}");
    }
    assert_eq!(parse_cgroup(&format!("0::/{}\n", "a".repeat(9000))), None);
}

#[tokio::test(flavor = "multi_thread")]
async fn bus_callers_identify_a_real_peer() {
    // The private bus's dbus-daemon gives this test process's credentials.
    let bus = PrivateBus::start().unwrap();
    let service = bus.connect().await.unwrap();
    let client = bus.connect().await.unwrap();
    let callers = BusCallers::new(&service);
    let caller = callers
        .resolve(client.unique_name().unwrap())
        .await
        .expect("the test process is identified");
    assert_eq!(caller.uid, rustix::process::getuid().as_raw());
    assert_eq!(caller.pid, i32::try_from(std::process::id()).unwrap());
    let own = parse_cgroup(&std::fs::read_to_string("/proc/self/cgroup").unwrap()).unwrap();
    assert_eq!(caller.cgroup, own);
}

#[tokio::test(flavor = "multi_thread")]
async fn second_user_gets_not_owner() {
    let setup = setup().await;
    setup.allow_all();
    let (_a, first) = setup.daemon(1000).await;
    let (_b, second) = setup.daemon(1001).await;

    first.apply(standard_engaged().to_dict()).await.unwrap();
    let calls = setup.kernel.calls().len();
    match second
        .apply(standard_engaged().to_dict())
        .await
        .map_err(error_of)
    {
        Err(HelperError::NotOwner(_)) => {}
        r => panic!("expected NotOwner, got {r:?}"),
    }
    assert_eq!(setup.kernel.calls().len(), calls);
    assert_eq!(setup.helper.snapshot().owner, Some(1000));

    // All off: no owner, and the second user may apply.
    let reply = first.apply(Policy::off().to_dict()).await.unwrap();
    assert_eq!(state_of(&reply), (false, false, false, false, None));
    assert_eq!(setup.helper.snapshot().owner, None);
    assert_eq!(fresh_state(&setup).await.4, None, "Owner missing");
    second.apply(standard_engaged().to_dict()).await.unwrap();
    assert_eq!(setup.helper.snapshot().owner, Some(1001));
}

#[tokio::test(flavor = "multi_thread")]
async fn other_user_disable_needs_admin_action() {
    let setup = setup().await;
    setup.authority.allow(action::KILL_SWITCH);
    let (_a, owner) = setup.daemon(1000).await;
    let (_b, other) = setup.client(FakeProcess::new(1001, OTHER_USER)).await;
    owner.apply(standard_engaged().to_dict()).await.unwrap();

    // Another user without the admin action: refused, nothing removed.
    let calls = setup.kernel.calls();
    not_authorized(other.disable_kill_switch().await);
    assert_eq!(setup.kernel.calls(), calls);
    assert_eq!(
        setup.authority.calls().last().unwrap(),
        &AuthorityCall {
            uid: 1001,
            action: action::DISABLE_KILL_SWITCH.into(),
            interactive: true
        }
    );

    // With it: everything goes, and no owner.
    setup.authority.allow(action::DISABLE_KILL_SWITCH);
    other.disable_kill_switch().await.unwrap();
    assert!(setup.kernel.tables().is_empty());
    assert_eq!(setup.helper.snapshot(), State::default());

    // The owner disables with kill-switch, without interaction.
    owner.apply(standard_engaged().to_dict()).await.unwrap();
    owner.disable_kill_switch().await.unwrap();
    assert_eq!(
        setup.authority.calls().last().unwrap(),
        &AuthorityCall {
            uid: 1000,
            action: action::KILL_SWITCH.into(),
            interactive: false
        }
    );
    assert!(setup.kernel.tables().is_empty());
    assert_eq!(
        fresh_state(&setup).await,
        (false, false, false, false, None)
    );
}

/// The calls that write: everything but the reads (a start lists the
/// tables and the `ip rule` entries, and looks for pinned guards).
fn writes(kernel: &RecordingKernel) -> Vec<KernelCall> {
    kernel
        .calls()
        .into_iter()
        .filter(|c| {
            !matches!(
                c,
                KernelCall::ListVeliaTables | KernelCall::CountIpRules | KernelCall::FindGuards
            )
        })
        .collect()
}

fn exception_calls(kernel: &RecordingKernel) -> usize {
    kernel
        .calls()
        .iter()
        .filter(|c| matches!(c, KernelCall::ApplyApiException(_)))
        .count()
}

fn last_document(kernel: &RecordingKernel) -> String {
    kernel
        .calls()
        .iter()
        .rev()
        .find_map(|c| match c {
            KernelCall::ApplyRules(doc) => Some(doc.to_string()),
            _ => None,
        })
        .expect("a document")
}

#[tokio::test(flavor = "multi_thread")]
async fn api_exception_only_for_the_daemon_cgroup() {
    let setup = setup().await;
    setup.allow_all();
    let (_k, konsole) = setup.client(FakeProcess::new(1000, KONSOLE)).await;
    let reply = konsole.apply(standard_engaged().to_dict()).await.unwrap();
    assert!(!state_of(&reply).3, "ApiException");
    assert!(!last_document(&setup.kernel).contains("api_exception"));
    assert_eq!(exception_calls(&setup.kernel), 0);

    let (_d, daemon) = setup.daemon(1000).await;
    let reply = daemon.apply(standard_engaged().to_dict()).await.unwrap();
    assert!(state_of(&reply).3, "ApiException");
    assert!(last_document(&setup.kernel).contains("api_exception"));
    let script = setup
        .kernel
        .calls()
        .iter()
        .find_map(|c| match c {
            KernelCall::ApplyApiException(e) => Some(e.script().to_owned()),
            _ => None,
        })
        .unwrap();
    assert!(script.contains(&format!("socket cgroupv2 level 5 \"{DAEMON_CGROUP}\"")));

    // The daemon's path of another uid is not the caller's: no exception.
    let (_x, wrong) = setup
        .client(FakeProcess::new(1000, &daemon_cgroup_for(1001)))
        .await;
    let reply = wrong.apply(standard_engaged().to_dict()).await.unwrap();
    assert!(!state_of(&reply).3);
    assert_eq!(exception_calls(&setup.kernel), 1);

    // The daemon's unit is gone (it restarted): no exception, no failure.
    std::fs::remove_dir(setup.root.path().join(DAEMON_CGROUP)).unwrap();
    let reply = daemon.apply(standard_engaged().to_dict()).await.unwrap();
    assert!(!state_of(&reply).3);
    assert_eq!(exception_calls(&setup.kernel), 1);
}

/// A kernel that writes what it is asked into a journal shared with the
/// authority's checks, to see whether two calls interleave.
#[derive(Clone)]
struct Journaled {
    kernel: Arc<RecordingKernel>,
    journal: Arc<Mutex<Vec<String>>>,
}

impl Journaled {
    fn note(&self, what: &str) {
        self.journal.lock().unwrap().push(what.to_owned());
    }
}

impl Kernel for Journaled {
    async fn apply_rules(&self, lock: &WriteLock<'_>, doc: &Value) -> Result<(), KernelError> {
        self.note("kernel rules");
        self.kernel.apply_rules(lock, doc).await
    }
    async fn apply_api_exception(
        &self,
        lock: &WriteLock<'_>,
        e: &ApiException,
    ) -> Result<(), KernelError> {
        self.note("kernel exception");
        self.kernel.apply_api_exception(lock, e).await
    }
    async fn list_velia_tables(&self) -> Result<Vec<String>, KernelError> {
        self.kernel.list_velia_tables().await
    }
    fn split_owner(&self) -> Option<u32> {
        self.kernel.split_owner()
    }
    fn split_memory(&self) -> &SplitMemory {
        self.kernel.split_memory()
    }
    async fn attach_split(&self, lock: &WriteLock<'_>, uid: u32) -> Result<(), KernelError> {
        self.kernel.attach_split(lock, uid).await
    }
    async fn set_marked(
        &self,
        lock: &WriteLock<'_>,
        ids: &std::collections::BTreeSet<u64>,
    ) -> Result<(), KernelError> {
        self.kernel.set_marked(lock, ids).await
    }
    async fn retain_marked(
        &self,
        lock: &WriteLock<'_>,
        keep: &std::collections::BTreeSet<u64>,
    ) -> Result<(), KernelError> {
        self.kernel.retain_marked(lock, keep).await
    }
    async fn drop_marked_sockets(
        &self,
        lock: &WriteLock<'_>,
        uid: u32,
        keep: &std::collections::BTreeSet<u64>,
        daemon: Option<&str>,
    ) -> Result<usize, KernelError> {
        self.kernel
            .drop_marked_sockets(lock, uid, keep, daemon)
            .await
    }
    async fn detach_split(&self, lock: &WriteLock<'_>) -> Result<(), KernelError> {
        self.kernel.detach_split(lock).await
    }
    async fn replace_ip_rules(
        &self,
        lock: &WriteLock<'_>,
        mode: Split,
        ips: &[Cidr],
    ) -> Result<(), KernelError> {
        self.kernel.replace_ip_rules(lock, mode, ips).await
    }
    async fn find_guards(&self, lock: &WriteLock<'_>) -> Result<Vec<u32>, KernelError> {
        self.kernel.find_guards(lock).await
    }
    async fn remove_guards(&self, lock: &WriteLock<'_>) -> Result<usize, KernelError> {
        self.kernel.remove_guards(lock).await
    }
    async fn count_ip_rules(&self) -> Result<usize, KernelError> {
        self.kernel.count_ip_rules().await
    }
}

/// An authority that notes each check in the same journal.
struct JournaledAuthority {
    journal: Arc<Mutex<Vec<String>>>,
}

impl velia_helper::authority::Authority for JournaledAuthority {
    async fn allowed(
        &self,
        caller: &velia_helper::caller::Caller,
        _action: &str,
        _interactive: bool,
    ) -> Result<bool, HelperError> {
        self.journal
            .lock()
            .unwrap()
            .push(format!("check {}", caller.uid));
        // Give way, so that an unserialized second call would start here.
        tokio::time::sleep(Duration::from_millis(2)).await;
        Ok(true)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn calls_are_serialized() {
    let bus = PrivateBus::start().unwrap();
    let service = bus.connect().await.unwrap();
    let journal = Arc::new(Mutex::new(Vec::new()));
    let kernel = Journaled {
        kernel: Arc::new(RecordingKernel::new()),
        journal: Arc::clone(&journal),
    };
    let callers = Arc::new(FakeCallers::new());
    let root = cgroup_tree();
    let helper = Helper::with_options(
        kernel.clone(),
        JournaledAuthority {
            journal: Arc::clone(&journal),
        },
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

    let mut proxies = Vec::new();
    let mut connections = Vec::new();
    for cgroup in [daemon_cgroup_for(1000), KONSOLE.to_owned()] {
        let c = bus.connect().await.unwrap();
        callers.insert(
            c.unique_name().unwrap().as_str(),
            FakeProcess::new(1000, &cgroup),
        );
        proxies.push(Helper1Proxy::new(&c).await.unwrap());
        connections.push(c);
    }
    let policies = [standard_engaged(), common::advanced_idle()];
    // As many at once as one uid may have in progress.
    let room = Arc::new(tokio::sync::Semaphore::new(MAX_CALLS_PER_UID));
    let calls = (0..20).map(|i| {
        let proxy = proxies[i % 2].clone();
        let policy = policies[(i / 2) % 2].clone();
        let room = Arc::clone(&room);
        async move {
            let _turn = room.acquire().await.unwrap();
            proxy.apply(policy.to_dict()).await
        }
    });
    for result in futures_util::future::join_all(calls).await {
        result.expect("Apply");
    }

    // polkit runs before the queue: checks of other calls
    // may come at any point. The kernel writes of one call are never cut
    // by another's: RecordingKernel never saw an exception without its own
    // document as the kernel write just before it.
    let journal = journal.lock().unwrap().clone();
    assert_eq!(
        journal.iter().filter(|e| e.starts_with("check")).count(),
        20
    );
    let mut last = "";
    for entry in journal.iter().filter(|e| e.starts_with("kernel")) {
        if entry == "kernel exception" {
            assert_eq!(last, "kernel rules", "{journal:?}");
        }
        last = entry;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn state_property_follows_kernel() {
    let setup = setup().await;
    setup.allow_all();
    let (_d, daemon) = setup.daemon(1000).await;

    // The split programs cannot be attached: Failed; the rules went in
    // before, no mark did.
    setup.kernel.fail_attach(Some("verifier"));
    match daemon
        .apply(split_exclude().to_dict())
        .await
        .map_err(error_of)
    {
        Err(HelperError::Failed(text)) => assert!(!text.contains("verifier"), "{text}"),
        r => panic!("expected Failed, got {r:?}"),
    }
    assert!(
        setup
            .kernel
            .calls()
            .iter()
            .rev()
            .take_while(|c| !matches!(c, KernelCall::AttachSplit(_)))
            .any(|c| matches!(c, KernelCall::ListVeliaTables)),
        "the tables are read again after the failure"
    );
    let (blocking, ipv6, split, api, owner) = fresh_state(&setup).await;
    assert!(blocking, "the table is in place");
    assert!(!ipv6);
    assert!(!split, "Split is off: nothing is attached");
    assert!(!api, "the exception is unknown after a failure");
    assert_eq!(owner, Some(1000), "the caller's rules are in place");
    setup.kernel.fail_attach(None);

    let reply = daemon.apply(split_exclude().to_dict()).await.unwrap();
    assert_eq!(state_of(&reply), (true, false, true, true, None));
    assert_eq!(
        fresh_state(&setup).await,
        (true, false, true, true, Some(1000))
    );

    // The marks fail late: the marks kept from before may still be in
    // place, so Split does not say off.
    setup.kernel.fail_set_marked(Some("map full"));
    daemon
        .apply(split_exclude().to_dict())
        .await
        .expect_err("Failed");
    assert!(!setup.kernel.marked().is_empty());
    assert!(fresh_state(&setup).await.2, "marks remain: Split stays on");
    setup.kernel.fail_set_marked(None);

    // The nft document fails before anything: the table of before stays,
    // and State says so.
    setup.kernel.fail_apply(Some("Error: syntax"));
    daemon
        .apply(standard_engaged().to_dict())
        .await
        .expect_err("Failed");
    assert!(fresh_state(&setup).await.0);

    // The tables cannot even be listed: the last known value stays.
    setup.kernel.fail_list(Some("nft gone"));
    daemon
        .apply(Policy::off().to_dict())
        .await
        .expect_err("Failed");
    assert!(fresh_state(&setup).await.0, "Blocking is not guessed off");
    setup.kernel.fail_list(None);
    setup.kernel.fail_apply(None);

    // A good Apply repairs it.
    daemon.apply(split_exclude().to_dict()).await.unwrap();
    assert_eq!(
        fresh_state(&setup).await,
        (true, false, true, true, Some(1000))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_first_apply_that_wrote_nothing_leaves_no_owner() {
    let setup = setup().await;
    setup.allow_all();
    let (_d, daemon) = setup.daemon(1000).await;
    setup.kernel.fail_apply(Some("Error"));
    daemon
        .apply(standard_engaged().to_dict())
        .await
        .expect_err("Failed");
    assert!(setup.kernel.tables().is_empty());
    assert_eq!(
        fresh_state(&setup).await,
        (false, false, false, false, None)
    );
    assert_eq!(setup.store.saved(), None);
    // Another user is not locked out by it.
    setup.kernel.fail_apply(None);
    let (_o, other) = setup.client(FakeProcess::new(1001, OTHER_USER)).await;
    other.apply(standard_engaged().to_dict()).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn state_changes_with_one_signal() {
    let setup = setup().await;
    setup.allow_all();
    let (connection, daemon) = setup.daemon(1000).await;
    let properties = zbus::fdo::PropertiesProxy::builder(&connection)
        .destination(helper::BUS_NAME)
        .path(helper::OBJECT_PATH)
        .build()
        .await
        .unwrap();
    let mut signals = properties.receive_properties_changed().await.unwrap();

    daemon.apply(split_exclude().to_dict()).await.unwrap();
    // A repeated Apply changes nothing and sends nothing.
    daemon.apply(split_exclude().to_dict()).await.unwrap();
    daemon.apply(Policy::off().to_dict()).await.unwrap();

    let mut states = Vec::new();
    while let Ok(Some(signal)) =
        tokio::time::timeout(Duration::from_millis(500), signals.next()).await
    {
        let args = signal.args().unwrap();
        assert_eq!(args.interface_name().as_str(), INTERFACE);
        let changed = args.changed_properties();
        assert_eq!(changed.len(), 1, "{changed:?}");
        let state =
            HashMap::<String, OwnedVariant>::try_from(changed["State"].try_to_owned().unwrap())
                .unwrap();
        states.push(state_of(&state));
    }
    // The watcher's first tree changes nothing either.
    assert_eq!(
        states,
        vec![
            (true, false, true, true, Some(1000)),
            (false, false, false, false, None)
        ]
    );
}

fn set_marked_calls(kernel: &RecordingKernel) -> usize {
    kernel
        .calls()
        .iter()
        .filter(|c| matches!(c, KernelCall::SetMarked(_)))
        .count()
}

fn inode(path: &Path) -> u64 {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path).unwrap().ino()
}

#[tokio::test(flavor = "multi_thread")]
async fn watcher_updates_follow_the_owner() {
    let setup = setup().await;
    setup.allow_all();
    let (_d, daemon) = setup.daemon(1000).await;
    daemon.apply(split_exclude().to_dict()).await.unwrap();
    let firefox = inode(&setup.root.path().join(FIREFOX));
    assert_eq!(setup.kernel.marked(), [firefox].into());

    // A second Firefox appears: the watcher marks it.
    let second = FIREFOX.replace("@2", "@9");
    setup.mkdir(&second);
    let second_id = inode(&setup.root.path().join(&second));
    eventually("the new app is marked", || {
        setup.kernel.marked() == [firefox, second_id].into()
    })
    .await;
    assert!(setup.helper.keeps_running());
}

#[tokio::test(flavor = "multi_thread")]
async fn stale_watcher_update_is_dropped() {
    let setup = setup().await;
    setup.allow_all();
    let (_d, daemon) = setup.daemon(1000).await;
    daemon.apply(split_exclude().to_dict()).await.unwrap();
    eventually("the watcher's first tree", || {
        set_marked_calls(&setup.kernel) >= 1
    })
    .await;
    tokio::time::sleep(Duration::from_millis(200)).await;

    // A failed Apply leaves no valid ticket: later trees write nothing.
    setup.kernel.fail_ip_rules(Some("ip: 192.0.2.0/24"));
    daemon
        .apply(split_exclude().to_dict())
        .await
        .expect_err("Failed");
    setup.kernel.fail_ip_rules(None);
    let marks = set_marked_calls(&setup.kernel);
    let calls = setup.kernel.calls().len();
    setup.mkdir(&FIREFOX.replace("@2", "@10"));
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(
        set_marked_calls(&setup.kernel),
        marks,
        "no marks from a stale ticket"
    );
    assert_eq!(setup.kernel.calls().len(), calls, "nothing written at all");
    // Marks of the failed write may remain while the programs are attached.
    assert!(fresh_state(&setup).await.2, "Split does not claim off");
}

/// The incremental path: one new cgroup that the tree cannot take (past
/// the cap) is an error, and the error clears the marks, as a failed full
/// read does.
#[tokio::test(flavor = "multi_thread")]
async fn adding_one_cgroup_past_the_cap_clears_marks() {
    use velia_helper::split::cgroups::{MAX_TREE_NODES, scan};
    let setup = setup().await;
    setup.allow_all();
    let (_d, daemon) = setup.daemon(1000).await;
    daemon.apply(split_exclude().to_dict()).await.unwrap();
    assert!(!setup.kernel.marked().is_empty());

    // Exactly full: the tree is still read, the marks stay.
    let app = "user.slice/user-1000.slice/user@1000.service/app.slice";
    let have = scan(setup.root.path(), 1000).unwrap().len();
    for i in 0..MAX_TREE_NODES - have {
        setup.mkdir(&format!("{app}/app-fill{i}@1.service"));
    }
    let mut seen = setup.kernel.calls().len();
    for _ in 0..100 {
        tokio::time::sleep(Duration::from_millis(200)).await;
        let now = setup.kernel.calls().len();
        if now == seen {
            break;
        }
        seen = now;
    }
    assert!(
        !setup.kernel.marked().is_empty(),
        "full, not past: marks kept"
    );
    let before = setup.kernel.calls().len();
    assert!(
        !setup
            .kernel
            .calls()
            .iter()
            .any(|c| matches!(c, KernelCall::RetainMarked(k) if k.is_empty())),
        "nothing cleared yet"
    );

    // One more unit: its Add fails, and the marks go.
    setup.mkdir(&format!("{app}/app-one-more@1.service"));
    let cleared = async {
        for _ in 0..200 {
            if setup.kernel.marked().is_empty() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        false
    }
    .await;
    assert!(cleared, "the marks were cleared");
    assert!(
        setup.kernel.calls()[before..]
            .iter()
            .any(|c| matches!(c, KernelCall::RetainMarked(k) if k.is_empty()))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn watcher_error_clears_marks() {
    use std::os::unix::fs::PermissionsExt;
    let setup = setup().await;
    setup.allow_all();
    let (_d, daemon) = setup.daemon(1000).await;
    daemon.apply(split_exclude().to_dict()).await.unwrap();
    assert!(!setup.kernel.marked().is_empty());

    // app.slice becomes unreadable, then a change that reads the whole tree
    // (a rename: a new unit alone reads only itself): the tree is an error.
    setup.mkdir("user.slice/user-1000.slice/user@1000.service/session.slice/x.scope");
    let session = setup
        .root
        .path()
        .join("user.slice/user-1000.slice/user@1000.service/session.slice");
    let app = setup
        .root
        .path()
        .join("user.slice/user-1000.slice/user@1000.service/app.slice");
    std::fs::set_permissions(&app, std::fs::Permissions::from_mode(0o000)).unwrap();
    std::fs::rename(session.join("x.scope"), session.join("y.scope")).unwrap();
    let cleared = async {
        for _ in 0..200 {
            if setup.kernel.marked().is_empty() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        false
    }
    .await;
    std::fs::set_permissions(&app, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(cleared, "the marks were cleared");
    assert!(
        setup
            .kernel
            .calls()
            .iter()
            .any(|c| matches!(c, KernelCall::RetainMarked(k) if k.is_empty()))
    );
    let mut split = true;
    for _ in 0..100 {
        split = fresh_state(&setup).await.2;
        if !split {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(!split, "Split says off while the tree is unknown");
}

/// Whether the helper may exit, given a moment: another test of this binary
/// can hold the process-wide write lock for a few milliseconds.
async fn may_exit(helper: &TestHelper) -> bool {
    for _ in 0..100 {
        if helper.can_exit(Duration::ZERO) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    false
}

#[tokio::test(flavor = "multi_thread")]
async fn idle_exit_waits_for_split_and_calls() {
    let setup = setup().await;
    setup.allow_all();
    let (_d, daemon) = setup.daemon(1000).await;

    // Nothing on, no call: may exit.
    assert!(may_exit(&setup.helper).await);

    daemon.apply(split_exclude().to_dict()).await.unwrap();
    assert!(setup.helper.keeps_running());
    assert!(!setup.helper.can_exit(Duration::ZERO), "split on");

    assert_eq!(blockers(&setup.helper), vec!["split"]);

    // Split off: the guard stays, pinned, and no longer
    // keeps the service up.
    daemon.apply(standard_engaged().to_dict()).await.unwrap();
    assert_eq!(setup.kernel.guards(), vec![1000]);
    assert!(!setup.helper.keeps_running());
    assert!(may_exit(&setup.helper).await, "split off, guard pinned");

    // Disabled: nothing changes for the exit.
    daemon.disable_kill_switch().await.unwrap();
    assert!(!setup.helper.keeps_running());
    assert!(may_exit(&setup.helper).await);
    // Not idle long enough.
    assert!(!setup.helper.can_exit(Duration::from_secs(30)));

    // A call in flight: no exit until it ends.
    setup.kernel.hold_rules();
    let call = tokio::spawn({
        let daemon = daemon.clone();
        async move { daemon.apply(common::advanced_idle().to_dict()).await }
    });
    eventually("the call reached the kernel", || {
        setup
            .kernel
            .calls()
            .iter()
            .filter(|c| matches!(c, KernelCall::ApplyRules(_)))
            .count()
            >= 4
    })
    .await;
    assert!(!setup.helper.can_exit(Duration::ZERO), "call in flight");
    setup.kernel.release_rules();
    call.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn serve_refuses_a_taken_name_and_exits_when_idle() {
    let bus = PrivateBus::start().unwrap();
    let squatter = bus.connect().await.unwrap();
    squatter.request_name(helper::BUS_NAME).await.unwrap();
    let make = |c: &zbus::Connection| {
        Helper::new(
            Arc::new(RecordingKernel::new()),
            Arc::new(FakeAuthority::new()),
            BusCallers::new(c),
        )
    };
    let service = bus.connect().await.unwrap();
    let never = std::future::pending::<()>();
    match serve(&service, make(&service), Duration::from_millis(100), never).await {
        Err(ServeError::NameTaken) => {}
        other => panic!("expected NameTaken, got {:?}", other.err()),
    }

    // Free name, nothing on: it exits once idle, and gives the name back.
    let bus = PrivateBus::start().unwrap();
    let service = bus.connect().await.unwrap();
    let never = std::future::pending::<()>();
    let exited = tokio::time::timeout(
        Duration::from_secs(10),
        serve(&service, make(&service), Duration::from_millis(100), never),
    )
    .await
    .expect("idle exit");
    // The guard holds this process's write lock: let it go.
    drop(exited.expect("served"));
    let dbus = zbus::fdo::DBusProxy::new(&service).await.unwrap();
    assert!(
        !dbus
            .name_has_owner(helper::BUS_NAME.try_into().unwrap())
            .await
            .unwrap()
    );

    // A stop request ends it at once.
    let bus = PrivateBus::start().unwrap();
    let service = bus.connect().await.unwrap();
    let stop: std::pin::Pin<Box<dyn Future<Output = ()> + Send>> = Box::pin(async {});
    let guard = serve(&service, make(&service), Duration::from_secs(3600), stop)
        .await
        .expect("stopped");
    drop(guard);
}

// ---- The owner across idle exits and restarts.

/// The store keeps the owner and `start` restores it, so an
/// owner no longer keeps the service up (nothing runs at rest).
#[tokio::test(flavor = "multi_thread")]
async fn an_owner_alone_does_not_keep_the_service_up() {
    let setup = setup().await;
    setup.allow_all();
    let (_d, daemon) = setup.daemon(1000).await;
    daemon.apply(standard_engaged().to_dict()).await.unwrap();
    assert_eq!(setup.helper.snapshot().owner, Some(1000));
    assert!(!setup.helper.keeps_running());
    assert!(may_exit(&setup.helper).await, "an owner, saved: may exit");
    daemon.apply(Policy::off().to_dict()).await.unwrap();
    assert!(may_exit(&setup.helper).await, "no owner any more");
}

#[tokio::test(flavor = "multi_thread")]
async fn every_write_is_saved_before_the_reply() {
    let setup = setup().await;
    setup.allow_all();
    let (_d, daemon) = setup.daemon(1000).await;
    daemon.apply(standard_engaged().to_dict()).await.unwrap();
    let saved = setup.store.saved().expect("saved");
    assert_eq!(saved.owner, 1000);
    assert_eq!(saved.policy, standard_engaged());
    assert_eq!(saved.daemon_cgroup.as_deref(), Some(DAEMON_CGROUP));

    // A failed write that changes what is in place is saved too.
    setup.kernel.fail_apply(Some("Error"));
    daemon
        .apply(common::advanced_idle().to_dict())
        .await
        .expect_err("Failed");
    assert_eq!(setup.store.saved().unwrap().policy, common::advanced_idle());
    setup.kernel.fail_apply(None);

    daemon.apply(Policy::off().to_dict()).await.unwrap();
    assert_eq!(setup.store.saved(), None);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_save_is_failed_and_state_stays_true() {
    let setup = setup().await;
    setup.allow_all();
    let (_d, daemon) = setup.daemon(1000).await;
    setup.store.fail(true);
    match daemon
        .apply(standard_engaged().to_dict())
        .await
        .map_err(error_of)
    {
        Err(HelperError::Failed(_)) => {}
        r => panic!("expected Failed, got {r:?}"),
    }
    // The kernel keeps what was written, and State says it.
    assert_eq!(setup.kernel.tables(), vec!["inet velia_ks".to_owned()]);
    assert_eq!(
        fresh_state(&setup).await,
        (true, false, false, true, Some(1000))
    );
    setup.store.fail(false);
}

#[tokio::test(flavor = "multi_thread")]
async fn restart_with_a_saved_owner_keeps_the_owner_rule() {
    let first = setup().await;
    first.allow_all();
    let (_d, daemon) = first.daemon(1000).await;
    daemon.apply(standard_engaged().to_dict()).await.unwrap();

    // The service exits and starts again on the same kernel and store.
    let again = setup_with(Arc::clone(&first.kernel), Arc::clone(&first.store)).await;
    again.allow_all();
    assert_eq!(again.helper.snapshot().owner, Some(1000));
    assert!(again.helper.snapshot().blocking, "read from the kernel");
    // The saved policy went in again at start: the same document.
    assert_eq!(
        again.kernel.tables(),
        vec!["inet velia_ks".to_owned()],
        "put back"
    );

    let (_o, other) = again.client(FakeProcess::new(1001, OTHER_USER)).await;
    match other.apply(Policy::off().to_dict()).await.map_err(error_of) {
        Err(HelperError::NotOwner(_)) => {}
        r => panic!("expected NotOwner, got {r:?}"),
    }
    // Another user's disable still needs the administrator.
    again.authority.deny(action::DISABLE_KILL_SWITCH);
    not_authorized(other.disable_kill_switch().await);
    assert_eq!(
        again.authority.calls().last().unwrap(),
        &AuthorityCall {
            uid: 1001,
            action: action::DISABLE_KILL_SWITCH.into(),
            interactive: true
        }
    );
    assert_eq!(again.kernel.tables(), vec!["inet velia_ks".to_owned()]);

    // The owner is still the owner.
    let (_d2, owner) = again.daemon(1000).await;
    owner.apply(Policy::off().to_dict()).await.unwrap();
    assert!(again.kernel.tables().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn restart_with_tables_and_no_saved_owner_is_orphaned() {
    let first = setup().await;
    first.allow_all();
    let (_d, daemon) = first.daemon(1000).await;
    daemon.apply(standard_engaged().to_dict()).await.unwrap();

    // The store lost the owner (no store, or a broken one).
    let again = setup_with(Arc::clone(&first.kernel), Arc::new(MemoryStore::new())).await;
    again.allow_all();
    let state = again.helper.snapshot();
    assert!(state.blocking, "State shows the kernel");
    assert_eq!(state.owner, None, "with no owner");

    // Apply is NotOwner for everyone, the old owner included.
    for (uid, cgroup) in [
        (1000, daemon_cgroup_for(1000)),
        (1001, OTHER_USER.to_owned()),
    ] {
        let (_c, proxy) = again.client(FakeProcess::new(uid, &cgroup)).await;
        match proxy.apply(Policy::off().to_dict()).await.map_err(error_of) {
            Err(HelperError::NotOwner(_)) => {}
            r => panic!("expected NotOwner for {uid}, got {r:?}"),
        }
    }
    assert_eq!(again.kernel.tables(), vec!["inet velia_ks".to_owned()]);

    // Disable needs the administrator, from anyone.
    let (_c, user) = again.daemon(1000).await;
    again.authority.deny(action::DISABLE_KILL_SWITCH);
    not_authorized(user.disable_kill_switch().await);
    assert_eq!(
        again.authority.calls().last().unwrap(),
        &AuthorityCall {
            uid: 1000,
            action: action::DISABLE_KILL_SWITCH.into(),
            interactive: true
        }
    );
    again.authority.allow(action::DISABLE_KILL_SWITCH);
    user.disable_kill_switch().await.unwrap();
    assert!(again.kernel.tables().is_empty());

    // The orphan state ended: Apply works again.
    user.apply(standard_engaged().to_dict()).await.unwrap();
    assert_eq!(again.helper.snapshot().owner, Some(1000));
}

#[tokio::test(flavor = "multi_thread")]
async fn restart_with_nothing_in_place_is_free() {
    let first = setup().await;
    let again = setup_with(Arc::clone(&first.kernel), Arc::new(MemoryStore::new())).await;
    again.allow_all();
    assert_eq!(again.helper.snapshot(), State::default());
    let (_c, user) = again.client(FakeProcess::new(1001, OTHER_USER)).await;
    user.apply(standard_engaged().to_dict()).await.unwrap();
    assert_eq!(again.helper.snapshot().owner, Some(1001));
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unreadable_store_with_tables_is_orphaned() {
    let first = setup().await;
    first.allow_all();
    let (_d, daemon) = first.daemon(1000).await;
    daemon.apply(standard_engaged().to_dict()).await.unwrap();
    first.store.fail(true);
    let again = setup_with(Arc::clone(&first.kernel), Arc::clone(&first.store)).await;
    again.allow_all();
    let (_c, user) = again.daemon(1000).await;
    match user.apply(Policy::off().to_dict()).await.map_err(error_of) {
        Err(HelperError::NotOwner(_)) => {}
        r => panic!("expected NotOwner, got {r:?}"),
    }
}

// ---- The administrator's question outside the queue.

/// Waits until `authority` has been asked `n` questions.
async fn asked(authority: &FakeAuthority, n: usize) {
    eventually("the question was asked", || authority.calls().len() >= n).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_admin_question_does_not_hold_the_queue() {
    let setup = setup().await;
    setup.allow_all();
    let (_d, owner) = setup.daemon(1000).await;
    owner.apply(standard_engaged().to_dict()).await.unwrap();
    let (_o, other) = setup.client(FakeProcess::new(1001, OTHER_USER)).await;

    setup.authority.hold_interactive();
    let before = setup.authority.calls().len();
    let pending = tokio::spawn({
        let other = other.clone();
        async move { other.disable_kill_switch().await }
    });
    asked(&setup.authority, before + 1).await;

    // The owner is served while the password is awaited.
    tokio::time::timeout(
        Duration::from_secs(2),
        owner.apply(common::advanced_idle().to_dict()),
    )
    .await
    .expect("the owner's Apply is not held")
    .unwrap();

    // A second question from the same uid is refused at once.
    let second = tokio::time::timeout(Duration::from_secs(2), other.disable_kill_switch())
        .await
        .expect("refused at once");
    not_authorized(second);

    // The answer comes: the admin path still applies, so the disable runs.
    setup.authority.release_interactive();
    pending.await.unwrap().expect("disabled");
    assert!(setup.kernel.tables().is_empty());
    assert_eq!(setup.helper.snapshot(), State::default());
}

#[tokio::test(flavor = "multi_thread")]
async fn pending_questions_are_bounded() {
    let setup = setup().await;
    setup.allow_all();
    let (_d, owner) = setup.daemon(1000).await;
    owner.apply(standard_engaged().to_dict()).await.unwrap();
    setup.authority.hold_interactive();
    let mut pending = Vec::new();
    let mut connections = Vec::new();
    for uid in 2000..2000 + velia_helper::service::MAX_PENDING_QUESTIONS as u32 {
        let (c, proxy) = setup
            .client(FakeProcess::new(
                uid,
                &format!("user.slice/user-{uid}.slice/x.scope"),
            ))
            .await;
        connections.push(c);
        pending.push(tokio::spawn(
            async move { proxy.disable_kill_switch().await },
        ));
    }
    asked(
        &setup.authority,
        1 + velia_helper::service::MAX_PENDING_QUESTIONS,
    )
    .await;
    let (_c, one_more) = setup
        .client(FakeProcess::new(2999, "user.slice/user-2999.slice/x.scope"))
        .await;
    let text = not_authorized(
        tokio::time::timeout(Duration::from_secs(2), one_more.disable_kill_switch())
            .await
            .expect("refused at once"),
    );
    assert!(text.contains("too many"), "{text}");
    setup.authority.deny(action::DISABLE_KILL_SWITCH);
    setup.authority.release_interactive();
    for p in pending {
        not_authorized(p.await.unwrap());
    }
    assert_eq!(setup.kernel.tables(), vec!["inet velia_ks".to_owned()]);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_answer_is_checked_again_in_the_queue() {
    let setup = setup().await;
    setup.allow_all();
    let (_d, owner) = setup.daemon(1000).await;
    owner.apply(standard_engaged().to_dict()).await.unwrap();
    let (other_conn, other) = setup.client(FakeProcess::new(1001, OTHER_USER)).await;

    // While 1001 waits for the password, the owner turns everything off:
    // there is no owner left, so the rule that applies is kill-switch,
    // asked again without interaction.
    setup.authority.hold_interactive();
    let n = setup.authority.calls().len();
    let pending = tokio::spawn({
        let other = other.clone();
        async move { other.disable_kill_switch().await }
    });
    asked(&setup.authority, n + 1).await;
    owner.apply(Policy::off().to_dict()).await.unwrap();
    setup.authority.deny(action::KILL_SWITCH);
    setup.authority.release_interactive();
    not_authorized(pending.await.unwrap());
    assert_eq!(
        setup.authority.calls().last().unwrap(),
        &AuthorityCall {
            uid: 1001,
            action: action::KILL_SWITCH.into(),
            interactive: false
        }
    );
    setup.authority.allow(action::KILL_SWITCH);

    // The caller goes away while it waits: nothing is written.
    owner.apply(standard_engaged().to_dict()).await.unwrap();
    setup.authority.hold_interactive();
    let calls = setup.kernel.calls();
    let n = setup.authority.calls().len();
    let pending = tokio::spawn({
        let other = other.clone();
        async move { other.disable_kill_switch().await }
    });
    asked(&setup.authority, n + 1).await;
    setup
        .callers
        .remove(other_conn.unique_name().unwrap().as_str());
    setup.authority.release_interactive();
    not_authorized(pending.await.unwrap());
    assert_eq!(setup.kernel.calls(), calls, "nothing written");
    assert_eq!(setup.helper.snapshot().owner, Some(1000));
}

// ---- The exit path and the idle timer.

#[tokio::test(flavor = "multi_thread")]
async fn after_the_exit_guard_no_call_writes() {
    let setup = setup().await;
    setup.allow_all();
    let (_d, daemon) = setup.daemon(1000).await;
    let guard = setup.helper.shutdown().await;
    for _ in 0..2 {
        match daemon
            .apply(standard_engaged().to_dict())
            .await
            .map_err(error_of)
        {
            Err(HelperError::Failed(text)) => assert!(text.contains("exiting"), "{text}"),
            r => panic!("expected Failed, got {r:?}"),
        }
        not_authorized_or_failed(daemon.disable_kill_switch().await);
    }
    assert!(
        writes(&setup.kernel).is_empty(),
        "nothing reached the kernel"
    );
    assert!(
        setup.authority.calls().is_empty(),
        "nothing was even checked"
    );
    drop(guard);
}

fn not_authorized_or_failed(result: zbus::Result<()>) {
    match result.map_err(error_of) {
        Err(HelperError::Failed(_) | HelperError::NotAuthorized(_)) => {}
        r => panic!("expected a refusal, got {r:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn serve_refuses_every_call_once_it_returns() {
    let bus = PrivateBus::start().unwrap();
    let service = bus.connect().await.unwrap();
    let kernel = Arc::new(RecordingKernel::new());
    let authority = Arc::new(FakeAuthority::new());
    authority.allow(action::KILL_SWITCH);
    let callers = Arc::new(FakeCallers::new());
    let helper = Helper::new(Arc::clone(&kernel), authority, Arc::clone(&callers));
    let guard = serve(&service, helper, Duration::from_secs(3600), async {})
        .await
        .expect("stopped");
    let client = bus.connect().await.unwrap();
    callers.insert(
        client.unique_name().unwrap().as_str(),
        FakeProcess::new(1000, &daemon_cgroup_for(1000)),
    );
    // To the service's own connection: the object is still exported, but
    // the service is closing and refuses the call before any check.
    let reply = client
        .call_method(
            Some(service.unique_name().unwrap().clone()),
            helper::OBJECT_PATH,
            Some(INTERFACE),
            "Apply",
            &standard_engaged().to_dict(),
        )
        .await;
    assert!(reply.is_err(), "{reply:?}");
    assert!(kernel.calls().is_empty());
    drop(guard);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_call_does_not_keep_the_service_up() {
    let setup = setup().await;
    let (_d, daemon) = setup.daemon(1000).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    // polkit says no to everything here.
    not_authorized(daemon.apply(Policy::off().to_dict()).await);
    let mut exited = false;
    for _ in 0..50 {
        if setup.helper.can_exit(Duration::from_millis(250)) {
            exited = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(exited, "the refused call did not count as activity");
    // A served call does.
    setup.authority.allow(action::KILL_SWITCH);
    daemon.apply(Policy::off().to_dict()).await.unwrap();
    assert!(!setup.helper.can_exit(Duration::from_millis(250)));
}

// ---- A store that cannot be written and pending questions.

#[tokio::test(flavor = "multi_thread")]
async fn no_write_while_the_saved_state_disagrees() {
    let setup = setup().await;
    setup.allow_all();
    let (_a, first) = setup.daemon(1000).await;
    let (_b, second) = setup.daemon(1001).await;
    first.apply(standard_engaged().to_dict()).await.unwrap();
    assert_eq!(setup.store.saved().unwrap().owner, 1000);

    // All off, and the clear fails: the store still names 1000.
    setup.store.fail(true);
    match first.apply(Policy::off().to_dict()).await.map_err(error_of) {
        Err(HelperError::Failed(_)) => {}
        r => panic!("expected Failed, got {r:?}"),
    }
    assert!(setup.kernel.tables().is_empty());
    assert_eq!(setup.store.saved().unwrap().owner, 1000, "stale");

    // While the store cannot be written, 1001 is refused before the kernel.
    let calls = setup.kernel.calls();
    match second
        .apply(standard_engaged().to_dict())
        .await
        .map_err(error_of)
    {
        Err(HelperError::Failed(text)) => assert!(text.contains("--recover"), "{text}"),
        r => panic!("expected Failed, got {r:?}"),
    }
    assert_eq!(setup.kernel.calls(), calls, "nothing reached the kernel");
    assert_eq!(setup.helper.snapshot().owner, None);
    // The same for a disable.
    match second.disable_kill_switch().await.map_err(error_of) {
        Err(HelperError::Failed(text)) => assert!(text.contains("--recover"), "{text}"),
        r => panic!("expected Failed, got {r:?}"),
    }
    assert_eq!(setup.kernel.calls(), calls, "nothing reached the kernel");

    // A restart now still finds 1000 saved, over an empty kernel: the store
    // is the truth after a restart, so 1000's saved policy goes back in
    // (the blocking side), and 1001 has nothing to take over.
    setup.store.fail(false);
    let again = setup_with(Arc::clone(&setup.kernel), Arc::clone(&setup.store)).await;
    assert_eq!(again.helper.snapshot().owner, Some(1000));
    assert_eq!(again.kernel.tables(), vec!["inet velia_ks".to_owned()]);

    // The store works again: the next call saves the state first, then
    // proceeds, and 1001's rules are saved as 1001's.
    second.apply(standard_engaged().to_dict()).await.unwrap();
    assert_eq!(setup.store.saved().unwrap().owner, 1001);
    let restarted = setup_with(Arc::clone(&setup.kernel), Arc::clone(&setup.store)).await;
    assert_eq!(restarted.helper.snapshot().owner, Some(1001));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pending_question_keeps_the_service_up() {
    let first = setup().await;
    first.allow_all();
    let (_d, daemon) = first.daemon(1000).await;
    daemon.apply(standard_engaged().to_dict()).await.unwrap();
    // Orphaned: tables, nothing saved.
    let again = setup_with(Arc::clone(&first.kernel), Arc::new(MemoryStore::new())).await;
    again.allow_all();
    assert_eq!(again.helper.snapshot().owner, None);
    assert!(may_exit(&again.helper).await, "orphaned and idle");

    again.authority.hold_interactive();
    let (_c, user) = again.daemon(1000).await;
    let pending = tokio::spawn(async move { user.disable_kill_switch().await });
    asked(&again.authority, 1).await;
    // The question is the only thing that keeps it (the process-wide write
    // lock, which another test of this binary may hold, left aside).
    assert_eq!(
        blockers(&again.helper),
        vec!["question"],
        "a question waits for a password"
    );
    again.authority.deny(action::DISABLE_KILL_SWITCH);
    again.authority.release_interactive();
    not_authorized(pending.await.unwrap());
    assert!(may_exit(&again.helper).await, "the question is over");
}

/// What keeps `helper` up now, without the process-wide write lock that
/// another test of this binary can hold at any instant.
fn blockers(helper: &TestHelper) -> Vec<&'static str> {
    helper
        .exit_blockers(Duration::ZERO)
        .into_iter()
        .filter(|b| *b != "kernel write")
        .collect()
}

// ---- The question until the turn, a stale store, pinned guards adopted at
// start.

#[tokio::test(flavor = "multi_thread")]
async fn an_answered_question_counts_until_its_turn() {
    let setup = setup().await;
    setup.allow_all();
    let (_d, owner) = setup.daemon(1000).await;
    owner.apply(standard_engaged().to_dict()).await.unwrap();

    // 1001 asks the administrator; the owner's next Apply holds the queue
    // in the kernel meanwhile.
    setup.authority.hold_interactive();
    let (_o, other) = setup.client(FakeProcess::new(1001, OTHER_USER)).await;
    let disable = tokio::spawn(async move { other.disable_kill_switch().await });
    asked(&setup.authority, 2).await;
    setup.kernel.hold_rules();
    let apply = tokio::spawn({
        let owner = owner.clone();
        async move { owner.apply(common::advanced_idle().to_dict()).await }
    });
    eventually("the owner's call is in the kernel", || {
        setup
            .kernel
            .calls()
            .iter()
            .filter(|c| matches!(c, KernelCall::ApplyRules(_)))
            .count()
            >= 2
    })
    .await;
    // The password is given: 1001's call now waits for its turn, and still
    // counts as a question, so the idle exit cannot refuse it.
    setup.authority.release_interactive();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let now = blockers(&setup.helper);
    assert!(now.contains(&"question"), "{now:?}");
    assert!(now.contains(&"call"), "{now:?}");
    setup.kernel.release_rules();
    apply.await.unwrap().unwrap();
    disable.await.unwrap().unwrap();
    assert!(setup.kernel.tables().is_empty());
    assert!(!blockers(&setup.helper).contains(&"question"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stale_store_keeps_the_service_up() {
    let setup = setup().await;
    setup.allow_all();
    let (_d, daemon) = setup.daemon(1000).await;
    daemon.apply(standard_engaged().to_dict()).await.unwrap();
    setup.store.fail(true);
    daemon
        .apply(Policy::off().to_dict())
        .await
        .expect_err("the clear fails");
    assert!(setup.helper.keeps_running());
    assert_eq!(blockers(&setup.helper), vec!["store"]);
    // Saved again: it may go.
    setup.store.fail(false);
    daemon.apply(Policy::off().to_dict()).await.unwrap();
    assert!(!setup.helper.keeps_running());
    assert!(may_exit(&setup.helper).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_save_after_a_good_apply_orphans_a_restart_while_unreadable() {
    let first = setup().await;
    first.allow_all();
    let (_d, daemon) = first.daemon(1000).await;
    daemon.apply(standard_engaged().to_dict()).await.unwrap();
    first.store.fail(true);
    match daemon
        .apply(common::advanced_idle().to_dict())
        .await
        .map_err(error_of)
    {
        Err(HelperError::Failed(_)) => {}
        r => panic!("expected Failed, got {r:?}"),
    }
    // The kernel holds the advanced tables; the store, unreadable now,
    // cannot say whose they are.
    let again = setup_with(Arc::clone(&first.kernel), Arc::clone(&first.store)).await;
    again.allow_all();
    assert_eq!(again.helper.snapshot().owner, None);
    assert!(again.helper.snapshot().blocking);
    let (_c, user) = again.daemon(1000).await;
    match user.apply(Policy::off().to_dict()).await.map_err(error_of) {
        Err(HelperError::NotOwner(_)) => {}
        r => panic!("expected NotOwner, got {r:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_admin_disable_is_refused_while_the_store_cannot_be_written() {
    let setup = setup().await;
    setup.allow_all();
    let (_d, owner) = setup.daemon(1000).await;
    owner.apply(standard_engaged().to_dict()).await.unwrap();
    setup.store.fail(true);
    owner
        .apply(common::advanced_idle().to_dict())
        .await
        .expect_err("the save fails");
    let calls = setup.kernel.calls();
    let (_o, other) = setup.client(FakeProcess::new(1001, OTHER_USER)).await;
    match other.disable_kill_switch().await.map_err(error_of) {
        Err(HelperError::Failed(text)) => assert!(text.contains("--recover"), "{text}"),
        r => panic!("expected Failed, got {r:?}"),
    }
    // The administrator was asked and said yes; nothing was written.
    assert_eq!(
        setup.authority.calls().last().unwrap().action,
        action::DISABLE_KILL_SWITCH
    );
    assert_eq!(setup.kernel.calls(), calls);
    assert_eq!(setup.kernel.tables(), vec!["inet velia_ks".to_owned()]);
    setup.store.fail(false);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pinned_guard_is_adopted_and_its_sockets_reset() {
    let first = setup().await;
    first.allow_all();
    let (_d, daemon) = first.daemon(1000).await;
    daemon.apply(split_exclude().to_dict()).await.unwrap();
    daemon.apply(standard_engaged().to_dict()).await.unwrap();
    assert_eq!(first.kernel.guards(), vec![1000], "split off: pinned");

    // A new process: the guard and the store are what is left.
    first.kernel.restart();
    let again = setup_with(Arc::clone(&first.kernel), Arc::clone(&first.store)).await;
    let calls = again.kernel.calls();
    assert_eq!(calls[0], KernelCall::FindGuards);
    assert!(again.kernel.split_memory().used(), "adoption counts as use");
    // The saved policy went back in: the marks of the pinned map were
    // withdrawn and the sockets that kept one destroyed before the rules.
    let drop = calls
        .iter()
        .position(|c| matches!(c, KernelCall::DropMarkedSockets { uid: 1000, .. }))
        .expect("the old marked sockets are reset");
    let retain = calls
        .iter()
        .position(|c| matches!(c, KernelCall::RetainMarked(_)))
        .expect("the pinned map is emptied");
    let rules = calls
        .iter()
        .position(|c| matches!(c, KernelCall::ApplyRules(_)))
        .expect("the rules");
    assert!(retain < drop && drop < rules, "{calls:?}");

    // Without a pinned guard nothing of split is touched.
    let plain = setup().await;
    plain.allow_all();
    let (_p, d) = plain.daemon(1000).await;
    d.apply(standard_engaged().to_dict()).await.unwrap();
    plain.kernel.restart();
    let _restarted = setup_with(Arc::clone(&plain.kernel), Arc::clone(&plain.store)).await;
    assert!(!plain.kernel.split_memory().used());
    assert!(
        !plain
            .kernel
            .calls()
            .iter()
            .any(|c| matches!(c, KernelCall::DropMarkedSockets { .. }))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_adoption_still_clears_the_pinned_marks() {
    // The process dies with split on (marks in the pinned map); the
    // next one cannot read the pins and has nothing saved.
    let first = setup().await;
    first.allow_all();
    let (_d, daemon) = first.daemon(1000).await;
    daemon.apply(split_exclude().to_dict()).await.unwrap();
    assert!(!first.kernel.marked().is_empty());
    first.kernel.restart();
    first.kernel.fail_find_guards(Some("cannot read the pins"));
    let again = setup_with(Arc::clone(&first.kernel), Arc::new(MemoryStore::new())).await;
    assert!(again.kernel.split_memory().used(), "fail closed");
    // The owner of the pins is unknown, so no socket can be reset here;
    // with the map empty, the guard drops what those sockets send.
    assert!(again.kernel.marked().is_empty(), "the pinned marks went");
    // A check that failed never drops the guard.
    assert_eq!(again.kernel.guards(), vec![1000], "the guard is kept");
}

/// `n` clients of uid 1001, each in its own connection.
async fn other_users(setup: &Setup, n: usize) -> Vec<(zbus::Connection, Helper1Proxy<'static>)> {
    let mut out = Vec::new();
    for _ in 0..n {
        out.push(setup.client(FakeProcess::new(1001, OTHER_USER)).await);
    }
    out
}

// Every uid can call, and polkit may take seconds.
// Calls of a uid polkit refuses never hold the queue, and a uid holds at
// most `MAX_CALLS_PER_UID` calls at once, so a flood from uid 1001 leaves
// the owner's `Apply` as quick as polkit is for the owner.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_flood_of_another_uid_does_not_hold_back_the_owner() {
    let setup = setup().await;
    setup.authority.allow_for(1000, action::KILL_SWITCH);
    setup.authority.delay(Some(Duration::from_millis(100)));
    let (_d, daemon) = setup.daemon(1000).await;
    let flood: Vec<_> = other_users(&setup, 10)
        .await
        .into_iter()
        .flat_map(|(c, p)| (0..4).map(move |_| (c.clone(), p.clone())))
        .map(|(_c, p)| {
            tokio::spawn(async move { p.apply(common::advanced_idle().to_dict()).await })
        })
        .collect();
    tokio::time::sleep(Duration::from_millis(50)).await;

    let start = std::time::Instant::now();
    daemon
        .apply(standard_engaged().to_dict())
        .await
        .expect("the owner's Apply");
    let took = start.elapsed();
    // One polkit check of 100 ms; 40 checks in a row would be 4 s.
    assert!(took < Duration::from_secs(1), "the owner waited {took:?}");
    for call in flood {
        assert!(call.await.unwrap().is_err(), "uid 1001 is not authorized");
    }
}

// The same for `DisableKillSwitch` while nobody owns the rules: polkit
// refuses uid 1001 before the queue, not in it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refused_disables_do_not_hold_back_the_owner() {
    let setup = setup().await;
    setup.authority.allow_for(1000, action::KILL_SWITCH);
    setup.authority.delay(Some(Duration::from_millis(300)));
    let (_d, daemon) = setup.daemon(1000).await;
    let flood: Vec<_> = other_users(&setup, MAX_CALLS_PER_UID)
        .await
        .into_iter()
        .map(|(c, p)| {
            tokio::spawn(async move {
                let result = p.disable_kill_switch().await;
                drop(c);
                result
            })
        })
        .collect();
    tokio::time::sleep(Duration::from_millis(50)).await;

    let start = std::time::Instant::now();
    daemon
        .apply(standard_engaged().to_dict())
        .await
        .expect("the owner's Apply");
    let took = start.elapsed();
    // One polkit check of 300 ms; the refused checks in the queue would add
    // 300 ms each.
    assert!(
        took < Duration::from_millis(900),
        "the owner waited {took:?}"
    );
    for call in flood {
        assert!(call.await.unwrap().is_err(), "uid 1001 is not authorized");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_calls_past_the_cap_of_a_uid_are_refused_at_once() {
    let setup = setup().await;
    setup.authority.allow_for(1000, action::KILL_SWITCH);
    setup.authority.delay(Some(Duration::from_millis(500)));
    let (_d, daemon) = setup.daemon(1000).await;
    let extra = 2;
    let flood: Vec<_> = other_users(&setup, MAX_CALLS_PER_UID + extra)
        .await
        .into_iter()
        .map(|(c, p)| {
            tokio::spawn(async move {
                let start = std::time::Instant::now();
                let result = p.apply(common::advanced_idle().to_dict()).await;
                drop(c);
                (result.map_err(error_of), start.elapsed())
            })
        })
        .collect();
    // The owner is not held by the other uid's cap.
    tokio::time::sleep(Duration::from_millis(50)).await;
    daemon
        .apply(standard_engaged().to_dict())
        .await
        .expect("the owner's Apply");

    let mut busy = 0;
    for call in flood {
        let (result, took) = call.await.unwrap();
        match result {
            Err(HelperError::Failed(text)) if text.contains("too many calls") => {
                busy += 1;
                assert!(took < Duration::from_millis(300), "refused after {took:?}");
            }
            Err(HelperError::NotAuthorized(_)) => {}
            other => panic!("unexpected {other:?}"),
        }
    }
    assert_eq!(busy, extra);
}

/// The real `Helper1` on fakes, served over a peer-to-peer connection that
/// no bus checks: the client, the kernel and the authority.
async fn p2p() -> (zbus::Connection, Arc<RecordingKernel>, Arc<FakeAuthority>) {
    let (a, b) = std::os::unix::net::UnixStream::pair().unwrap();
    let authority = Arc::new(FakeAuthority::new());
    let kernel = Arc::new(RecordingKernel::new());
    let helper = Helper::new(
        Arc::clone(&kernel),
        Arc::clone(&authority),
        Arc::new(FakeCallers::new()),
    );
    let server = async {
        zbus::connection::Builder::unix_stream(a)
            .server(zbus::Guid::generate())
            .p2p()
            .serve_at(helper::OBJECT_PATH, helper)
            .build()
            .await
            .unwrap()
    };
    let client = async {
        zbus::connection::Builder::unix_stream(b)
            .p2p()
            .build()
            .await
            .unwrap()
    };
    let (server, client) = tokio::join!(server, client);
    // The server lives as long as the client's connection is used.
    std::mem::forget(server);
    (client, kernel, authority)
}

/// Sends `call` with `extra` zero bytes after its body (its body length
/// grown to match) and returns the name of the error that answers it.
async fn padded_call(
    client: &zbus::Connection,
    call: zbus::message::Message,
    extra: u32,
) -> Option<String> {
    use zbus::message::Message;
    use zbus::wire::serialized::{Context, Data};

    let serial = call.primary_header().serial_num();
    let mut bytes = call.data().to_vec();
    let body_len = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
    bytes.resize(bytes.len() + extra as usize, 0);
    bytes[4..8].copy_from_slice(&(body_len + extra).to_le_bytes());
    // SAFETY: the bytes are a message zbus built, with a longer body.
    let padded =
        unsafe { Message::from_bytes(Data::new(bytes, Context::new(zbus::wire::LE, 0))) }.unwrap();
    let mut replies = zbus::MessageStream::from(client);
    client.send(&padded).await.unwrap();
    loop {
        let message = replies.next().await.unwrap().unwrap();
        if message.header().reply_serial() == Some(serial) {
            return message.header().error_name().map(|n| n.to_string());
        }
    }
}

// An `Apply` whose body holds bytes past the dictionary: the typed read
// stops at the dictionary, but the message would stay in memory with the
// call. dbus-broker, the system bus of Fedora, checks headers only and
// delivers it (the private dbus-daemon checks the body and would not): the
// message goes over a peer-to-peer connection here. It is refused before
// the caller is identified (with no bus there is no sender, which would be
// `NotAuthorized`).
#[tokio::test(flavor = "multi_thread")]
async fn an_apply_body_past_its_limit_is_refused_first() {
    let (client, kernel, authority) = p2p().await;
    let call = zbus::message::Message::method_call(helper::OBJECT_PATH, "Apply")
        .interface(INTERFACE)
        .build(&(standard_engaged().to_dict(),))
        .unwrap();
    assert_eq!(
        padded_call(&client, call, MAX_APPLY_BODY + 1)
            .await
            .as_deref(),
        Some("org.freedesktop.DBus.Error.InvalidArgs")
    );
    assert!(authority.calls().is_empty(), "polkit was asked");
    assert!(kernel.calls().is_empty(), "the kernel was written");
}

// `DisableKillSwitch` takes no argument; zbus
// reads a body of another length as `()` all the same, and the call would
// hold the message through the queue or an administrator question. Any
// body is refused first.
#[tokio::test(flavor = "multi_thread")]
async fn a_disable_with_a_body_is_refused_first() {
    let (client, kernel, authority) = p2p().await;
    let call = zbus::message::Message::method_call(helper::OBJECT_PATH, "DisableKillSwitch")
        .interface(INTERFACE)
        .build(&())
        .unwrap();
    assert_eq!(
        padded_call(&client, call, 1 << 20).await.as_deref(),
        Some("org.freedesktop.DBus.Error.InvalidArgs")
    );
    assert!(authority.calls().is_empty(), "polkit was asked");
    assert!(kernel.calls().is_empty(), "the kernel was written");
}

// A message with file descriptors keeps them open in the service
// until its reply; every method refuses them, and every body past the
// method's cap, before anything else.
#[test]
fn the_message_check_refuses_fds_and_bodies_past_the_cap() {
    use zbus::message::Message;
    let null = std::fs::File::open("/dev/null").unwrap();
    let with_fd = Message::method_call(helper::OBJECT_PATH, "DisableKillSwitch")
        .interface(INTERFACE)
        .build(&(zbus::Fd::from(&null),))
        .unwrap();
    assert!(with_fd.header().unix_fds().is_some_and(|n| n > 0));
    match check_message(&with_fd.header(), MAX_APPLY_BODY) {
        Err(HelperError::InvalidArgs(text)) => assert!(text.contains("file descriptors"), "{text}"),
        other => panic!("{other:?}"),
    }
    let empty = Message::method_call(helper::OBJECT_PATH, "DisableKillSwitch")
        .interface(INTERFACE)
        .build(&())
        .unwrap();
    assert!(check_message(&empty.header(), 0).is_ok());
    let apply = Message::method_call(helper::OBJECT_PATH, "Apply")
        .interface(INTERFACE)
        .build(&(standard_engaged().to_dict(),))
        .unwrap();
    assert!(check_message(&apply.header(), MAX_APPLY_BODY).is_ok());
    assert!(matches!(
        check_message(&apply.header(), 0),
        Err(HelperError::InvalidArgs(_))
    ));
}

// Polkit runs before the queue, so a call can be
// authorized while nobody owns the rules and reach the queue after another
// uid became the owner. The owner is decided in the queue, on the state of
// that moment: the late call is NotOwner, and nothing of it is written.
#[tokio::test(flavor = "multi_thread")]
async fn a_caller_that_lost_the_race_for_the_owner_is_not_owner() {
    let setup = setup().await;
    setup.authority.allow(action::KILL_SWITCH);
    let (_d, daemon) = setup.daemon(1000).await;
    let (_o, other) = setup.client(FakeProcess::new(1001, OTHER_USER)).await;
    // 1000's call holds the queue in the kernel write.
    setup.kernel.hold_rules();
    let first = tokio::spawn(async move { daemon.apply(standard_engaged().to_dict()).await });
    eventually("1000 in the kernel", || {
        setup
            .kernel
            .calls()
            .iter()
            .any(|c| matches!(c, KernelCall::ApplyRules(_)))
    })
    .await;
    // 1001 is authorized meanwhile (nobody owns the rules yet) and waits.
    let second = tokio::spawn(async move { other.apply(common::advanced_idle().to_dict()).await });
    eventually("1001 authorized", || {
        setup.authority.calls().iter().any(|c| c.uid == 1001)
    })
    .await;
    setup.kernel.release_rules();
    first.await.unwrap().expect("1000's Apply");
    match second.await.unwrap().map_err(error_of) {
        Err(HelperError::NotOwner(_)) => {}
        other => panic!("expected NotOwner, got {other:?}"),
    }
    assert_eq!(setup.helper.snapshot().owner, Some(1000));
    // Only 1000's document went to the kernel.
    let documents = setup
        .kernel
        .calls()
        .iter()
        .filter(|c| matches!(c, KernelCall::ApplyRules(_)))
        .count();
    assert_eq!(documents, 1);
}

// Across a reboot: an interface index names a device only within one
// boot. The first start of a boot forgets the saved one, also in the store;
// a restart in the same boot keeps the owner's tunnel.
#[tokio::test(flavor = "multi_thread")]
async fn the_first_start_of_a_boot_forgets_the_saved_tunnel_index() {
    let root = cgroup_tree();
    let net = tempfile::tempdir().unwrap();
    std::fs::create_dir(net.path().join("velia0")).unwrap();
    std::fs::write(net.path().join("velia0/ifindex"), "7\n").unwrap();
    for (fresh_boot, pinned) in [(false, true), (true, false)] {
        let store = Arc::new(MemoryStore::new());
        store
            .save(&Saved {
                owner: 1000,
                policy: Policy {
                    tunnel_index: Some(7),
                    ..standard_engaged()
                },
                daemon_cgroup: None,
            })
            .unwrap();
        let kernel = Arc::new(RecordingKernel::new());
        let _helper = Helper::start(
            Arc::clone(&kernel),
            Arc::new(FakeAuthority::new()),
            Arc::new(FakeCallers::new()),
            Options {
                store: Arc::clone(&store) as Arc<dyn StateStore>,
                cgroup_root: root.path().to_path_buf(),
                net_root: net.path().to_path_buf(),
                fresh_boot,
                ..Options::default()
            },
        )
        .await;
        let accepts_7 = kernel.calls().iter().any(|call| {
            matches!(call, KernelCall::ApplyRules(doc)
                if doc.to_string().contains("\"key\":\"oif\""))
        });
        assert_eq!(accepts_7, pinned, "fresh_boot {fresh_boot}");
        let saved = store.load().unwrap().unwrap();
        assert_eq!(saved.policy.tunnel_index.is_some(), pinned);
    }
}

// `TunnelIndex` must name the device `velia0` at
// the moment of the write; a stale or foreign index is refused and nothing
// changes. Read in a directory that stands for `/sys/class/net`.
#[tokio::test(flavor = "multi_thread")]
async fn the_tunnel_index_must_name_velia0_now() {
    let bus = PrivateBus::start().unwrap();
    let service = bus.connect().await.unwrap();
    let kernel = Arc::new(RecordingKernel::new());
    let authority = Arc::new(FakeAuthority::new());
    authority.allow(action::KILL_SWITCH);
    let callers = Arc::new(FakeCallers::new());
    let root = cgroup_tree();
    let net = tempfile::tempdir().unwrap();
    std::fs::create_dir(net.path().join("velia0")).unwrap();
    std::fs::write(net.path().join("velia0/ifindex"), "7\n").unwrap();
    let helper = Helper::with_options(
        Arc::clone(&kernel),
        Arc::clone(&authority),
        Arc::clone(&callers),
        Options {
            cgroup_root: root.path().to_path_buf(),
            net_root: net.path().to_path_buf(),
            ..Options::default()
        },
    );
    service
        .object_server()
        .at(helper::OBJECT_PATH, helper)
        .await
        .unwrap();
    service.request_name(helper::BUS_NAME).await.unwrap();
    let c = bus.connect().await.unwrap();
    callers.insert(
        c.unique_name().unwrap().as_str(),
        FakeProcess::new(1000, &daemon_cgroup_for(1000)),
    );
    let proxy = Helper1Proxy::new(&c).await.unwrap();
    let with = |index| Policy {
        tunnel_index: Some(index),
        ..standard_engaged()
    };

    for stale in [8, 6] {
        match proxy.apply(with(stale).to_dict()).await.map_err(error_of) {
            Err(HelperError::Failed(text)) => assert!(text.contains("velia0"), "{text}"),
            other => panic!("index {stale}: {other:?}"),
        }
    }
    assert!(kernel.calls().is_empty(), "a refused index wrote");
    proxy
        .apply(with(7).to_dict())
        .await
        .expect("the index of velia0");
    // No velia0 at all: refused.
    std::fs::remove_dir_all(net.path().join("velia0")).unwrap();
    let writes = kernel.calls().len();
    assert!(proxy.apply(with(7).to_dict()).await.is_err());
    assert_eq!(kernel.calls().len(), writes);
}
