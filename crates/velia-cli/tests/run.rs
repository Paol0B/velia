//! `velia-cli run` against a fake user service manager on a private bus.
//! The real session bus and the real systemd are never used.

use std::collections::HashMap;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use velia_cli::run::{RunFailure, run_in_scope, split_wait_wanted};
use velia_testkit::PrivateBus;
use zbus::OwnedObjectPath;
use zbus::OwnedVariant as OwnedValue;

const MANAGER_PATH: &str = "/org/freedesktop/systemd1";
const JOB_PATH: &str = "/org/freedesktop/systemd1/job/7";

#[derive(Debug, Clone)]
struct Started {
    name: String,
    mode: String,
    properties: HashMap<String, OwnedValue>,
}

/// How the fake ends the job.
#[derive(Clone, Copy)]
enum Job {
    Result(&'static str),
    Never,
    Refuse,
    /// `done` goes out before the method reply does.
    EarlyDone,
}

struct FakeManager {
    job: Job,
    started: Arc<Mutex<Vec<Started>>>,
    /// Set when `JobRemoved` with `done` was sent.
    done_sent: Arc<AtomicBool>,
}

#[zbus::interface(name = "org.freedesktop.systemd1.Manager")]
impl FakeManager {
    async fn start_transient_unit(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        name: String,
        mode: String,
        properties: Vec<(String, OwnedValue)>,
        _aux: Vec<(String, Vec<(String, OwnedValue)>)>,
    ) -> zbus::fdo::Result<OwnedObjectPath> {
        if let Job::Refuse = self.job {
            return Err(zbus::fdo::Error::Failed(format!(
                "Unit {name} already exists."
            )));
        }
        self.started.lock().unwrap().push(Started {
            name: name.clone(),
            mode,
            properties: properties.into_iter().collect(),
        });
        if let Job::EarlyDone = self.job {
            let job = OwnedObjectPath::try_from(JOB_PATH).unwrap();
            conn.emit_signal(
                None::<&str>,
                MANAGER_PATH,
                "org.freedesktop.systemd1.Manager",
                "JobRemoved",
                &(7u32, job, name, "done"),
            )
            .await
            .unwrap();
            self.done_sent.store(true, Ordering::SeqCst);
            // The reply goes out after the signal.
            return Ok(OwnedObjectPath::try_from(JOB_PATH).unwrap());
        }
        if let Job::Result(result) = self.job {
            let conn = conn.clone();
            let done_sent = Arc::clone(&self.done_sent);
            tokio::spawn(async move {
                // After the reply: the client must have subscribed already.
                tokio::time::sleep(Duration::from_millis(50)).await;
                // Another job first: not the one the client waits for.
                let other = OwnedObjectPath::try_from("/org/freedesktop/systemd1/job/6").unwrap();
                conn.emit_signal(
                    None::<&str>,
                    MANAGER_PATH,
                    "org.freedesktop.systemd1.Manager",
                    "JobRemoved",
                    &(6u32, other, "other.service", "failed"),
                )
                .await
                .unwrap();
                let job = OwnedObjectPath::try_from(JOB_PATH).unwrap();
                conn.emit_signal(
                    None::<&str>,
                    MANAGER_PATH,
                    "org.freedesktop.systemd1.Manager",
                    "JobRemoved",
                    &(7u32, job, name, result),
                )
                .await
                .unwrap();
                if result == "done" {
                    done_sent.store(true, Ordering::SeqCst);
                }
            });
        }
        Ok(OwnedObjectPath::try_from(JOB_PATH).unwrap())
    }
}

struct Bench {
    client: zbus::Connection,
    started: Arc<Mutex<Vec<Started>>>,
    done_sent: Arc<AtomicBool>,
    _service: zbus::Connection,
    _bus: PrivateBus,
}

async fn bench(job: Job) -> Bench {
    let bus = PrivateBus::start().expect("private bus");
    let service = bus.connect().await.unwrap();
    let started = Arc::new(Mutex::new(Vec::new()));
    let done_sent = Arc::new(AtomicBool::new(false));
    service
        .object_server()
        .at(
            MANAGER_PATH,
            FakeManager {
                job,
                started: Arc::clone(&started),
                done_sent: Arc::clone(&done_sent),
            },
        )
        .await
        .unwrap();
    service
        .request_name("org.freedesktop.systemd1")
        .await
        .unwrap();
    Bench {
        client: bus.connect().await.unwrap(),
        started,
        done_sent,
        _service: service,
        _bus: bus,
    }
}

fn command() -> Vec<String> {
    vec!["some-program".into(), "--flag".into(), "argument".into()]
}

fn launched(
    log: &Arc<Mutex<Vec<Vec<String>>>>,
    done_sent: &Arc<AtomicBool>,
) -> impl FnOnce(&[String]) -> RunFailure + use<> {
    let log = Arc::clone(log);
    let done_sent = Arc::clone(done_sent);
    move |command| {
        assert!(
            done_sent.load(Ordering::SeqCst),
            "the command started before the job was done"
        );
        log.lock().unwrap().push(command.to_vec());
        RunFailure {
            code: 127,
            message: "launched".into(),
        }
    }
}

#[tokio::test]
async fn run_asks_systemd_for_the_scope() {
    let b = bench(Job::Result("done")).await;
    // A process that is not this one: its pid goes in the scope.
    let mut child = Command::new("sleep")
        .arg("30")
        .stdout(Stdio::null())
        .spawn()
        .expect("sleep");
    let log = Arc::new(Mutex::new(Vec::new()));
    let failure = run_in_scope(
        &b.client,
        &command(),
        child.id(),
        Duration::from_secs(5),
        launched(&log, &b.done_sent),
    )
    .await;
    let child_pid = child.id();
    let _ = child.kill();
    let _ = child.wait();

    // The command started, after the scope.
    assert_eq!(failure.message, "launched");
    assert_eq!(*log.lock().unwrap(), [command()]);

    let started = b.started.lock().unwrap().clone();
    assert_eq!(started.len(), 1, "{started:?}");
    let s = &started[0];
    let digits = s
        .name
        .strip_prefix("app-velia\\x2dsplit-")
        .and_then(|rest| rest.strip_suffix(".scope"))
        .unwrap_or_else(|| panic!("name: {}", s.name));
    assert_eq!(digits.len(), 16);
    assert!(digits.bytes().all(|c| c.is_ascii_hexdigit()));
    assert_eq!(s.mode, "fail");
    let pids = Vec::<u32>::try_from(s.properties["PIDs"].try_clone().unwrap()).unwrap();
    assert_eq!(pids, [child_pid]);
    let slice = String::try_from(s.properties["Slice"].try_clone().unwrap()).unwrap();
    assert_eq!(slice, "app.slice");
    assert_eq!(s.properties.len(), 2, "{:?}", s.properties.keys());
}

#[tokio::test]
async fn a_signal_before_the_reply_is_not_lost() {
    let b = bench(Job::EarlyDone).await;
    let log = Arc::new(Mutex::new(Vec::new()));
    let failure = run_in_scope(
        &b.client,
        &command(),
        std::process::id(),
        Duration::from_secs(5),
        launched(&log, &b.done_sent),
    )
    .await;
    assert_eq!(failure.message, "launched", "{failure}");
    assert_eq!(*log.lock().unwrap(), [command()]);
}

#[tokio::test]
async fn a_job_that_does_not_end_in_done_is_the_error() {
    let b = bench(Job::Result("failed")).await;
    let log = Arc::new(Mutex::new(Vec::new()));
    let failure = run_in_scope(
        &b.client,
        &command(),
        std::process::id(),
        Duration::from_secs(5),
        launched(&log, &b.done_sent),
    )
    .await;
    assert_eq!(failure.code, 1);
    assert!(
        failure
            .message
            .starts_with("Cannot start a split tunneling scope: "),
        "{failure}"
    );
    assert!(failure.message.contains("failed"), "{failure}");
    assert!(log.lock().unwrap().is_empty(), "the command started");
}

#[tokio::test]
async fn systemd_refusing_the_scope_is_the_error() {
    let b = bench(Job::Refuse).await;
    let log = Arc::new(Mutex::new(Vec::new()));
    let failure = run_in_scope(
        &b.client,
        &command(),
        std::process::id(),
        Duration::from_secs(5),
        launched(&log, &b.done_sent),
    )
    .await;
    assert_eq!(failure.code, 1);
    assert!(
        failure
            .message
            .starts_with("Cannot start a split tunneling scope: "),
        "{failure}"
    );
    assert!(failure.message.contains("already exists"), "{failure}");
    assert!(log.lock().unwrap().is_empty(), "the command started");
}

#[tokio::test]
async fn a_job_that_never_ends_times_out() {
    let b = bench(Job::Never).await;
    let log = Arc::new(Mutex::new(Vec::new()));
    let started = std::time::Instant::now();
    let failure = run_in_scope(
        &b.client,
        &command(),
        std::process::id(),
        Duration::from_millis(400),
        launched(&log, &b.done_sent),
    )
    .await;
    assert_eq!(failure.code, 1);
    assert!(
        failure
            .message
            .starts_with("Cannot start a split tunneling scope: "),
        "{failure}"
    );
    assert!(started.elapsed() < Duration::from_secs(5));
    assert!(log.lock().unwrap().is_empty(), "the command started");
}

#[tokio::test]
async fn no_service_manager_on_the_bus_is_the_error() {
    let bus = PrivateBus::start().expect("private bus");
    let client = bus.connect().await.unwrap();
    let log = Arc::new(Mutex::new(Vec::new()));
    let failure = run_in_scope(
        &client,
        &command(),
        std::process::id(),
        Duration::from_secs(5),
        launched(&log, &Arc::new(AtomicBool::new(true))),
    )
    .await;
    assert_eq!(failure.code, 1);
    assert!(
        failure
            .message
            .starts_with("Cannot start a split tunneling scope: "),
        "{failure}"
    );
    assert!(log.lock().unwrap().is_empty());
}

/// Usage errors are found before any bus is opened.
#[test]
fn run_without_command_exits_2() {
    for args in [&["run"][..], &["run", "--"]] {
        let out = Command::new(env!("CARGO_BIN_EXE_velia-cli"))
            .args(args)
            .env(
                "DBUS_SESSION_BUS_ADDRESS",
                "unix:path=/nonexistent/velia-test",
            )
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("Usage"), "{stderr}");
    }
}

/// The daemon's two properties that `run` reads, answered after `delay`.
struct FakeDaemon {
    mode: String,
    apps: Vec<String>,
    state: String,
    delay: Duration,
}

#[zbus::interface(name = "io.github.paol0b.Velia.Daemon1")]
impl FakeDaemon {
    #[zbus(property)]
    async fn settings(&self) -> HashMap<String, OwnedValue> {
        tokio::time::sleep(self.delay).await;
        let mut settings = HashMap::new();
        settings.insert(
            "SplitTunneling".to_owned(),
            OwnedValue::try_from(zbus::Variant::from(self.mode.clone())).unwrap(),
        );
        settings.insert(
            "SplitExcludeApps".to_owned(),
            OwnedValue::try_from(zbus::Variant::from(self.apps.clone())).unwrap(),
        );
        settings
    }

    #[zbus(property)]
    fn connection_state(&self) -> String {
        self.state.clone()
    }
}

/// Serves a fake daemon on `bus` under its well-known name.
async fn serve_daemon(bus: &PrivateBus, daemon: FakeDaemon) -> zbus::Connection {
    let service = bus.connect().await.unwrap();
    service
        .object_server()
        .at("/io/github/paol0b/Velia/Daemon1", daemon)
        .await
        .unwrap();
    service
        .request_name("io.github.paol0b.Velia.Daemon1")
        .await
        .unwrap();
    service
}

fn daemon(mode: &str, state: &str, delay: Duration) -> FakeDaemon {
    FakeDaemon {
        mode: mode.into(),
        apps: vec![],
        state: state.into(),
        delay,
    }
}

const LIMIT: Duration = Duration::from_secs(2);

/// `run` asks the daemon whether to wait for its scope's mark, without ever
/// starting it: no daemon, no wait. In exclude mode the helper marks the
/// scopes of `run` (app `velia-split`) whatever the list holds, so the list
/// does not matter.
#[tokio::test]
async fn the_wait_follows_the_daemon() {
    let bus = PrivateBus::start().expect("private bus");
    let client = bus.connect().await.unwrap();
    assert!(
        !split_wait_wanted(&client, LIMIT).await,
        "no daemon on the bus"
    );
    let cases = [
        ("exclude", vec!["velia-split"], "connected", true),
        ("exclude", vec![], "connected", true),
        ("exclude", vec!["firefox"], "connecting", true),
        ("exclude", vec!["velia-split"], "reconnecting", true),
        ("exclude", vec!["velia-split"], "disconnected", false),
        ("include", vec!["velia-split"], "connected", false),
        ("off", vec!["velia-split"], "connected", false),
    ];
    for (mode, apps, state, wanted) in cases {
        let service = serve_daemon(
            &bus,
            FakeDaemon {
                mode: mode.into(),
                apps: apps.iter().map(|a| (*a).to_owned()).collect(),
                state: state.into(),
                delay: Duration::ZERO,
            },
        )
        .await;
        assert_eq!(
            split_wait_wanted(&client, LIMIT).await,
            wanted,
            "{mode} {apps:?} {state}"
        );
        drop(service);
        // The name goes with the connection.
        for _ in 0..100 {
            if !split_wait_wanted(&client, LIMIT).await {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}

/// A daemon that does not answer within the limit: no wait.
#[tokio::test]
async fn a_slow_daemon_means_no_wait() {
    let bus = PrivateBus::start().expect("private bus");
    let client = bus.connect().await.unwrap();
    let _d = serve_daemon(&bus, daemon("exclude", "connected", Duration::from_secs(1))).await;
    let started = std::time::Instant::now();
    assert!(!split_wait_wanted(&client, Duration::from_millis(300)).await);
    assert!(
        started.elapsed() < Duration::from_millis(800),
        "{:?}",
        started.elapsed()
    );
}

/// `run_in_scope` waits for the mark only when the daemon says so, and the
/// question and the wait share one budget of 2 s. Here the mark never
/// comes (no split program): a wait runs to the end of the budget.
#[tokio::test]
async fn run_waits_only_when_the_daemon_says_so_within_one_budget() {
    // (state of the daemon, its delay, the shortest and longest time before the launch)
    let cases = [
        (
            "disconnected",
            Duration::ZERO,
            Duration::ZERO,
            Duration::from_millis(800),
        ),
        (
            "connected",
            Duration::ZERO,
            Duration::from_millis(1900),
            Duration::from_millis(3200),
        ),
        // The answer takes 1.5 s: 0.5 s are left for the mark, not 2 s.
        (
            "connected",
            Duration::from_millis(1500),
            Duration::from_millis(1900),
            Duration::from_millis(3200),
        ),
    ];
    for (state, delay, at_least, at_most) in cases {
        let b = bench(Job::Result("done")).await;
        let _d = serve_daemon(&b._bus, daemon("exclude", state, delay)).await;
        let log = Arc::new(Mutex::new(Vec::new()));
        let started = std::time::Instant::now();
        let failure = run_in_scope(
            &b.client,
            &command(),
            std::process::id(),
            Duration::from_secs(5),
            launched(&log, &b.done_sent),
        )
        .await;
        let took = started.elapsed();
        assert_eq!(failure.message, "launched", "{failure}");
        assert!(
            took >= at_least && took <= at_most,
            "{state} after {delay:?}: launched after {took:?}"
        );
    }
}
