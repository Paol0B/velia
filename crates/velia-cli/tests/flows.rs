//! The login and connect flows against a scripted daemon.

use std::collections::VecDeque;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use secrecy::{ExposeSecret, SecretString};
use velia_cli::{
    BoxFuture, CaptchaSolver, CliError, ConnectOptions, CountryRow, DaemonClient, LoginReply,
    ProfileDraft, ProfileRow, Prompter, ServerRow, SettingValue, SettingsView, SplitKind,
    SplitSide, Status, change_server_flow_to, connect_flow_to, failure_text, login_flow,
    logout_flow_to, reconnect_flow_to,
};

fn err(name: &str, message: &str) -> CliError {
    CliError {
        name: name.into(),
        message: message.into(),
    }
}

fn status(connection_state: &str) -> Status {
    Status {
        session_state: "logged-in".into(),
        account_name: "alice".into(),
        session_persistent: true,
        connection_state: connection_state.into(),
        server: None,
        country: None,
        since: None,
        last_error: None,
        daemon_version: "0.1.0".into(),
        protocol: None,
        smart: false,
        profile_name: None,
        agent_state: None,
        netshield: None,
        forwarded_port: None,
        next_attempt: None,
        max_tier: 2,
        change_server_at: 0,
        kill_switch: "off".into(),
        kill_switch_active: false,
        ipv6_blocked: false,
        helper_state: "unknown".into(),
    }
}

fn connected(server: &str, since: u64) -> Status {
    Status {
        server: Some(server.into()),
        since: Some(since),
        ..status("connected")
    }
}

fn two_factor(methods: &[&str]) -> LoginReply {
    LoginReply::TwoFactorRequired {
        methods: methods.iter().map(|m| m.to_string()).collect(),
    }
}

fn human_verification() -> LoginReply {
    LoginReply::HumanVerificationRequired {
        token: SecretString::from("hv-token"),
        methods: vec!["captcha".into()],
    }
}

#[derive(Default)]
struct FakeDaemon {
    logins: Mutex<VecDeque<Result<LoginReply, CliError>>>,
    totps: Mutex<VecDeque<Result<LoginReply, CliError>>>,
    /// Username, password and token of every `login`.
    login_calls: Mutex<Vec<(String, String, Option<String>)>>,
    totp_calls: Mutex<Vec<String>>,
    connect_result: Mutex<Option<Result<String, CliError>>>,
    /// What the state of the daemon goes through: `wait_status` takes the
    /// entries in turn until one is accepted, and gives `timeout` when none
    /// is left.
    timeline: Mutex<VecDeque<Result<Status, CliError>>>,
    wait_timeouts: Mutex<Vec<Duration>>,
    /// The status `status` gives.
    current: Mutex<Option<Status>>,
    disconnect_result: Mutex<Option<CliError>>,
    reconnect_result: Mutex<Option<CliError>>,
    change_result: Mutex<Option<Result<String, CliError>>>,
    logouts: AtomicUsize,
    disconnects: AtomicUsize,
}

impl FakeDaemon {
    fn script_logins(&self, replies: Vec<Result<LoginReply, CliError>>) {
        *self.logins.lock().unwrap() = replies.into();
    }

    fn script_totps(&self, replies: Vec<Result<LoginReply, CliError>>) {
        *self.totps.lock().unwrap() = replies.into();
    }

    fn login_tokens(&self) -> Vec<Option<String>> {
        let calls = self.login_calls.lock().unwrap();
        calls.iter().map(|(_, _, token)| token.clone()).collect()
    }
}

impl DaemonClient for FakeDaemon {
    fn login<'a>(
        &'a self,
        username: &'a str,
        password: &'a SecretString,
        hv_token: Option<&'a SecretString>,
    ) -> BoxFuture<'a, Result<LoginReply, CliError>> {
        Box::pin(async move {
            self.login_calls.lock().unwrap().push((
                username.into(),
                password.expose_secret().into(),
                hv_token.map(|t| t.expose_secret().into()),
            ));
            self.logins.lock().unwrap().pop_front().expect("a login")
        })
    }

    fn submit_totp<'a>(&'a self, code: &'a str) -> BoxFuture<'a, Result<LoginReply, CliError>> {
        Box::pin(async move {
            self.totp_calls.lock().unwrap().push(code.into());
            self.totps.lock().unwrap().pop_front().expect("a totp")
        })
    }

    fn logout(&self) -> BoxFuture<'_, Result<(), CliError>> {
        Box::pin(async {
            self.logouts.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
    }

    fn status(&self) -> BoxFuture<'_, Result<Status, CliError>> {
        Box::pin(async {
            Ok(self
                .current
                .lock()
                .unwrap()
                .clone()
                .unwrap_or_else(|| status("disconnected")))
        })
    }

    fn list_countries(&self) -> BoxFuture<'_, Result<Vec<CountryRow>, CliError>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn list_servers<'a>(
        &'a self,
        _country: &'a str,
    ) -> BoxFuture<'a, Result<Vec<ServerRow>, CliError>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn connect_with<'a>(
        &'a self,
        _options: &'a ConnectOptions,
    ) -> BoxFuture<'a, Result<String, CliError>> {
        Box::pin(async move {
            self.connect_result
                .lock()
                .unwrap()
                .take()
                .expect("a connect")
        })
    }

    fn disconnect(&self) -> BoxFuture<'_, Result<(), CliError>> {
        Box::pin(async move {
            self.disconnects.fetch_add(1, Ordering::SeqCst);
            match self.disconnect_result.lock().unwrap().take() {
                Some(e) => Err(e),
                None => Ok(()),
            }
        })
    }

    fn reconnect(&self) -> BoxFuture<'_, Result<(), CliError>> {
        Box::pin(async move {
            match self.reconnect_result.lock().unwrap().take() {
                Some(e) => Err(e),
                None => Ok(()),
            }
        })
    }

    fn change_server(&self) -> BoxFuture<'_, Result<String, CliError>> {
        Box::pin(async move { self.change_result.lock().unwrap().take().expect("a change") })
    }

    fn settings(&self) -> BoxFuture<'_, Result<SettingsView, CliError>> {
        Box::pin(async { Err(err("unused", "settings")) })
    }

    fn set_settings(
        &self,
        _changes: Vec<(&'static str, SettingValue)>,
    ) -> BoxFuture<'_, Result<Vec<String>, CliError>> {
        Box::pin(async { Err(err("unused", "set_settings")) })
    }

    fn exclude<'a>(&'a self, _place: &'a str) -> BoxFuture<'a, Result<(), CliError>> {
        Box::pin(async { Err(err("unused", "exclude")) })
    }

    fn include<'a>(&'a self, _place: &'a str) -> BoxFuture<'a, Result<(), CliError>> {
        Box::pin(async { Err(err("unused", "include")) })
    }

    fn split_change<'a>(
        &'a self,
        _side: SplitSide,
        _kind: SplitKind,
        _entry: &'a str,
        _add: bool,
    ) -> BoxFuture<'a, Result<(), CliError>> {
        Box::pin(async { Err(err("unused", "split_change")) })
    }

    fn disable_kill_switch(&self) -> BoxFuture<'_, Result<(), CliError>> {
        Box::pin(async { Err(err("unused", "disable_kill_switch")) })
    }

    fn reset_settings(&self) -> BoxFuture<'_, Result<Vec<String>, CliError>> {
        Box::pin(async { Err(err("unused", "reset_settings")) })
    }

    fn profiles(&self) -> BoxFuture<'_, Result<Vec<ProfileRow>, CliError>> {
        Box::pin(async { Err(err("unused", "profiles")) })
    }

    fn profile<'a>(&'a self, _id: &'a str) -> BoxFuture<'a, Result<String, CliError>> {
        Box::pin(async { Err(err("unused", "profile")) })
    }

    fn save_profile<'a>(
        &'a self,
        _draft: &'a ProfileDraft,
    ) -> BoxFuture<'a, Result<String, CliError>> {
        Box::pin(async { Err(err("unused", "save_profile")) })
    }

    fn delete_profile<'a>(&'a self, _id: &'a str) -> BoxFuture<'a, Result<(), CliError>> {
        Box::pin(async { Err(err("unused", "delete_profile")) })
    }

    fn netshield_stats(&self) -> BoxFuture<'_, Result<(u32, u32, u32), CliError>> {
        Box::pin(async { Err(err("unused", "netshield_stats")) })
    }

    fn wait_status<'a>(
        &'a self,
        accept: &'a (dyn Fn(&Status) -> bool + Send + Sync),
        timeout: Duration,
    ) -> BoxFuture<'a, Result<Status, CliError>> {
        Box::pin(async move {
            self.wait_timeouts.lock().unwrap().push(timeout);
            loop {
                let next = self.timeline.lock().unwrap().pop_front();
                match next {
                    None => return Err(err("timeout", "timed out waiting for the connection")),
                    Some(Err(e)) => return Err(e),
                    Some(Ok(status)) if accept(&status) => return Ok(status),
                    Some(Ok(_)) => {}
                }
            }
        })
    }
}

struct FakePrompter {
    username: String,
    password: String,
    totps: VecDeque<String>,
    totp_requests: usize,
    progress: Vec<String>,
}

impl FakePrompter {
    fn new(password: &str, totps: &[&str]) -> Self {
        Self {
            username: "alice".into(),
            password: password.into(),
            totps: totps.iter().map(|c| c.to_string()).collect(),
            totp_requests: 0,
            progress: Vec::new(),
        }
    }
}

impl Prompter for FakePrompter {
    fn username(&mut self) -> Result<String, String> {
        Ok(self.username.clone())
    }

    fn password(&mut self) -> Result<SecretString, String> {
        Ok(SecretString::from(self.password.clone()))
    }

    fn totp(&mut self) -> Result<String, String> {
        self.totp_requests += 1;
        self.totps.pop_front().ok_or_else(|| "no more codes".into())
    }

    fn progress(&mut self, line: &str) {
        self.progress.push(line.into());
    }
}

#[derive(Default)]
struct FakeSolver {
    seen: Mutex<Vec<String>>,
}

impl CaptchaSolver for FakeSolver {
    fn solve(&self, token: &str, _methods: &[String]) -> Result<SecretString, String> {
        self.seen.lock().unwrap().push(token.into());
        Ok(SecretString::from("solved-token"))
    }
}

#[tokio::test]
async fn login_with_totp_prints_logged_in() {
    let d = FakeDaemon::default();
    d.script_logins(vec![Ok(two_factor(&["totp"]))]);
    d.script_totps(vec![Ok(LoginReply::LoggedIn)]);
    let mut p = FakePrompter::new("pw", &["918273"]);
    let account = login_flow(&d, &mut p, &FakeSolver::default(), None)
        .await
        .unwrap();
    assert_eq!(account, "alice");
    assert_eq!(*d.totp_calls.lock().unwrap(), ["918273"]);
    let calls = d.login_calls.lock().unwrap();
    assert_eq!(calls[0], ("alice".into(), "pw".into(), None));
}

#[tokio::test]
async fn wrong_totp_relogs_up_to_three_times() {
    let d = FakeDaemon::default();
    d.script_logins(vec![
        Ok(two_factor(&["totp"])),
        Ok(two_factor(&["totp"])),
        Ok(two_factor(&["totp"])),
    ]);
    d.script_totps(vec![
        Err(err("WrongTwoFactorCode", "no")),
        Err(err("WrongTwoFactorCode", "no")),
        Err(err("WrongTwoFactorCode", "no")),
    ]);
    let mut p = FakePrompter::new("pw", &["1", "2", "3"]);
    let e = login_flow(&d, &mut p, &FakeSolver::default(), None)
        .await
        .unwrap_err();
    assert!(e.message.contains("refused 3 times"), "{e}");
    assert_eq!(p.totp_requests, 3);
    assert_eq!(d.login_calls.lock().unwrap().len(), 3);
}

#[tokio::test]
async fn captcha_then_login() {
    let d = FakeDaemon::default();
    d.script_logins(vec![
        Ok(human_verification()),
        Ok(two_factor(&["totp"])),
        Ok(two_factor(&["totp"])),
    ]);
    d.script_totps(vec![
        Err(err("WrongTwoFactorCode", "no")),
        Ok(LoginReply::LoggedIn),
    ]);
    let solver = FakeSolver::default();
    let mut p = FakePrompter::new("pw", &["1", "2"]);
    login_flow(&d, &mut p, &solver, None).await.unwrap();
    assert_eq!(*solver.seen.lock().unwrap(), ["hv-token"]);
    // The solved token goes with the second login only, not with the login
    // repeated after a wrong code.
    assert_eq!(
        d.login_tokens(),
        [None, Some("solved-token".to_string()), None]
    );
}

#[tokio::test]
async fn captcha_limit_is_two() {
    let d = FakeDaemon::default();
    d.script_logins(vec![
        Ok(human_verification()),
        Ok(human_verification()),
        Ok(human_verification()),
    ]);
    let solver = FakeSolver::default();
    let mut p = FakePrompter::new("pw", &[]);
    let e = login_flow(&d, &mut p, &solver, None).await.unwrap_err();
    assert!(e.message.contains("human verification"), "{e}");
    assert_eq!(solver.seen.lock().unwrap().len(), 2);
    assert_eq!(d.login_calls.lock().unwrap().len(), 3);
}

#[tokio::test]
async fn login_security_key_only_logs_out() {
    let d = FakeDaemon::default();
    d.script_logins(vec![Ok(two_factor(&["fido2"]))]);
    let mut p = FakePrompter::new("pw", &["123456"]);
    let e = login_flow(&d, &mut p, &FakeSolver::default(), None)
        .await
        .unwrap_err();
    assert_eq!(
        failure_text(&e).as_deref(),
        Some(
            "Security keys are not supported yet. Add an authenticator app to your Proton \
             account, then sign in with its 6-digit code."
        )
    );
    assert_eq!(p.totp_requests, 0);
    assert_eq!(d.logouts.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn login_totp_and_key_uses_totp() {
    let d = FakeDaemon::default();
    d.script_logins(vec![Ok(two_factor(&["totp", "fido2"]))]);
    d.script_totps(vec![Ok(LoginReply::LoggedIn)]);
    let mut p = FakePrompter::new("pw", &["918273"]);
    let account = login_flow(&d, &mut p, &FakeSolver::default(), None)
        .await
        .unwrap();
    assert_eq!(account, "alice");
    assert_eq!(*d.totp_calls.lock().unwrap(), ["918273"]);
    assert_eq!(d.logouts.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn empty_password_refused_before_daemon_call() {
    let d = FakeDaemon::default();
    let mut p = FakePrompter::new("", &[]);
    let e = login_flow(&d, &mut p, &FakeSolver::default(), None)
        .await
        .unwrap_err();
    assert!(e.message.contains("empty password"), "{e}");
    assert!(d.login_calls.lock().unwrap().is_empty());
}

fn connecting_daemon(wait: Option<Result<Status, CliError>>) -> FakeDaemon {
    let d = FakeDaemon::default();
    *d.connect_result.lock().unwrap() = Some(Ok("CH#1".into()));
    d.timeline.lock().unwrap().extend(wait);
    d
}

async fn connect(d: &FakeDaemon) -> (Result<String, CliError>, String) {
    let mut out = Vec::new();
    let result = connect_flow_to(
        d,
        &ConnectOptions::default(),
        Duration::from_secs(120),
        &mut out,
    )
    .await;
    (result, String::from_utf8(out).unwrap())
}

#[tokio::test]
async fn connect_waits_for_connected() {
    let d = connecting_daemon(Some(Ok(connected("CH#1", 10))));
    let (result, out) = connect(&d).await;
    assert_eq!(result.unwrap(), "CH#1");
    assert_eq!(out, "Connecting to CH#1...\nConnected to CH#1.\n");
    assert_eq!(*d.wait_timeouts.lock().unwrap(), [Duration::from_secs(120)]);
}

#[tokio::test]
async fn connect_goes_through_reconnecting() {
    let d = connecting_daemon(Some(Ok(status("reconnecting"))));
    d.timeline
        .lock()
        .unwrap()
        .push_back(Ok(connected("CH#2", 11)));
    let (result, out) = connect(&d).await;
    assert_eq!(result.unwrap(), "CH#2");
    assert_eq!(out, "Connecting to CH#1...\nConnected to CH#2.\n");
}

#[tokio::test]
async fn connect_failure_prints_last_error() {
    let mut failed = status("disconnected");
    failed.last_error = Some(("certificate".into(), "no certificate".into()));
    let d = connecting_daemon(Some(Ok(failed)));
    let (result, out) = connect(&d).await;
    assert_eq!(result.unwrap_err().name, "certificate");
    assert_eq!(
        out,
        "Connecting to CH#1...\nConnection failed: certificate: no certificate\n"
    );
}

#[tokio::test]
async fn connect_failure_from_the_helper_prints_the_code() {
    for (code, text) in [
        (
            "helper",
            "Connection failed: helper: the helper is not running\n",
        ),
        (
            "not-authorized",
            "Connection failed: not-authorized: the helper refused the user\n",
        ),
    ] {
        let message = if code == "helper" {
            "the helper is not running"
        } else {
            "the helper refused the user"
        };
        let mut failed = status("disconnected");
        failed.last_error = Some((code.into(), message.into()));
        let d = connecting_daemon(Some(Ok(failed)));
        let (result, out) = connect(&d).await;
        assert_eq!(result.unwrap_err().name, code);
        assert_eq!(out, format!("Connecting to CH#1...\n{text}"));
    }
}

#[tokio::test]
async fn connect_timeout_reports_the_cancel() {
    // The cancel works.
    let d = connecting_daemon(None);
    let (result, out) = connect(&d).await;
    assert_eq!(result.unwrap_err().name, "timeout");
    assert_eq!(d.disconnects.load(Ordering::SeqCst), 1);
    assert!(
        out.contains("Timed out: the connection was cancelled.\n"),
        "{out}"
    );
    assert!(out.contains("Connection failed: timeout: "), "{out}");

    // The cancel fails: its error is not lost.
    let d = connecting_daemon(None);
    *d.disconnect_result.lock().unwrap() = Some(err("NetworkManager", "still up"));
    let (result, out) = connect(&d).await;
    assert_eq!(result.unwrap_err().name, "timeout");
    assert!(
        out.contains("Timed out: the cancel failed: NetworkManager: still up\n"),
        "{out}"
    );
}

#[tokio::test]
async fn unreachable_during_connect_text() {
    let d = FakeDaemon::default();
    *d.connect_result.lock().unwrap() = Some(Err(err("unreachable", "the bus went away")));
    let (result, out) = connect(&d).await;
    assert_eq!(result.unwrap_err().name, "unreachable");
    assert_eq!(out, "velia-daemon is not reachable: the bus went away\n");

    // Lost while waiting.
    let d = connecting_daemon(Some(Err(err(
        "unreachable",
        "the connection to the bus closed",
    ))));
    let (_, out) = connect(&d).await;
    assert!(
        out.ends_with("velia-daemon is not reachable: the connection to the bus closed\n"),
        "{out}"
    );
    assert!(!out.contains("Connection failed"), "{out}");
}

#[tokio::test]
async fn connect_not_supported_text() {
    let d = FakeDaemon::default();
    *d.connect_result.lock().unwrap() = Some(Err(err("NotSupported", "install the protun plugin")));
    let (_, out) = connect(&d).await;
    assert_eq!(out, "Stealth is not available: install the protun plugin\n");
}

#[tokio::test]
async fn connect_call_timeout_cancels() {
    let d = FakeDaemon::default();
    *d.connect_result.lock().unwrap() = Some(Err(err("timeout", "no answer within 45s")));
    let (result, out) = connect(&d).await;
    assert_eq!(result.unwrap_err().name, "timeout");
    assert_eq!(d.disconnects.load(Ordering::SeqCst), 1);
    assert!(
        out.contains("Timed out: the connection was cancelled.\n"),
        "{out}"
    );
}

#[tokio::test]
async fn cancel_that_times_out_is_reported() {
    let d = connecting_daemon(None);
    *d.disconnect_result.lock().unwrap() = Some(err("timeout", "no answer within 30s"));
    let (_, out) = connect(&d).await;
    assert!(
        out.contains("Timed out: the cancel failed: timeout: no answer within 30s\n"),
        "{out}"
    );
}

async fn reconnect(d: &FakeDaemon) -> (Result<String, CliError>, String) {
    let mut out = Vec::new();
    let result = reconnect_flow_to(d, Duration::from_secs(120), &mut out).await;
    (result, String::from_utf8(out).unwrap())
}

#[tokio::test]
async fn reconnect_waits_for_connected() {
    let d = FakeDaemon::default();
    *d.current.lock().unwrap() = Some(connected("CH#1", 10));
    {
        let mut t = d.timeline.lock().unwrap();
        // The old state is still seen first: it must not count as done.
        t.push_back(Ok(connected("CH#1", 10)));
        t.push_back(Ok(status("reconnecting")));
        t.push_back(Ok(connected("CH#2", 20)));
    }
    let (result, out) = reconnect(&d).await;
    assert_eq!(result.unwrap(), "CH#2");
    assert_eq!(out, "Reconnecting...\nConnected to CH#2.\n");
    // The wait for the start is short, the wait for the end is long.
    let waits = d.wait_timeouts.lock().unwrap();
    assert_eq!(waits[0], Duration::from_secs(10));
    assert_eq!(waits[1], Duration::from_secs(120));
}

#[tokio::test]
async fn reconnect_accepts_a_new_since_without_seeing_reconnecting() {
    let d = FakeDaemon::default();
    *d.current.lock().unwrap() = Some(connected("CH#1", 10));
    d.timeline
        .lock()
        .unwrap()
        .push_back(Ok(connected("CH#1", 20)));
    let (result, out) = reconnect(&d).await;
    assert_eq!(result.unwrap(), "CH#1");
    assert_eq!(out, "Reconnecting...\nConnected to CH#1.\n");
}

#[tokio::test]
async fn reconnect_failure_prints_last_error() {
    let d = FakeDaemon::default();
    *d.current.lock().unwrap() = Some(connected("CH#1", 10));
    let mut failed = status("disconnected");
    failed.last_error = Some(("account".into(), "refused".into()));
    {
        let mut t = d.timeline.lock().unwrap();
        t.push_back(Ok(status("reconnecting")));
        t.push_back(Ok(failed));
    }
    let (result, out) = reconnect(&d).await;
    assert_eq!(result.unwrap_err().name, "account");
    assert_eq!(
        out,
        "Reconnecting...\nConnection failed: account: refused\n"
    );

    let d = FakeDaemon::default();
    *d.reconnect_result.lock().unwrap() = Some(err("InvalidState", "not connected"));
    let (result, out) = reconnect(&d).await;
    assert_eq!(result.unwrap_err().name, "InvalidState");
    assert_eq!(out, "Connection failed: InvalidState: not connected\n");
}

#[tokio::test]
async fn change_server_prints_the_new_server() {
    let d = FakeDaemon::default();
    *d.current.lock().unwrap() = Some(connected("CH#1", 10));
    *d.change_result.lock().unwrap() = Some(Ok("NL#7".into()));
    {
        let mut t = d.timeline.lock().unwrap();
        t.push_back(Ok(status("reconnecting")));
        t.push_back(Ok(connected("NL#7", 30)));
    }
    let mut out = Vec::new();
    let server = change_server_flow_to(&d, Duration::from_secs(120), &mut out)
        .await
        .unwrap();
    assert_eq!(server, "NL#7");
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "Connecting to NL#7...\nConnected to NL#7.\n"
    );
}

#[tokio::test]
async fn change_server_too_soon_prints_the_wait() {
    let d = FakeDaemon::default();
    *d.current.lock().unwrap() = Some(connected("CH#1", 10));
    *d.change_result.lock().unwrap() = Some(Err(err("InvalidState", "available in 42 s")));
    let mut out = Vec::new();
    let e = change_server_flow_to(&d, Duration::from_secs(120), &mut out)
        .await
        .unwrap_err();
    assert_eq!(e.name, "InvalidState");
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "Connection failed: InvalidState: available in 42 s\n"
    );
}

#[tokio::test]
async fn wait_connection_state_filters_by_state() {
    // The provided method keeps the old contract over `wait_status`.
    let d = FakeDaemon::default();
    {
        let mut t = d.timeline.lock().unwrap();
        t.push_back(Ok(status("connecting")));
        t.push_back(Ok(connected("CH#1", 1)));
    }
    let s = d
        .wait_connection_state(&["connected", "disconnected"], Duration::from_secs(3))
        .await
        .unwrap();
    assert_eq!(s.connection_state, "connected");
    assert_eq!(*d.wait_timeouts.lock().unwrap(), [Duration::from_secs(3)]);
}

#[tokio::test]
async fn logout_warns_when_tunnel_stays() {
    let d = FakeDaemon::default();
    *d.current.lock().unwrap() = Some(connected("CH#1", 10));
    let (mut out, mut errs) = (Vec::new(), Vec::new());
    logout_flow_to(&d, &mut out, &mut errs).await.unwrap();
    assert_eq!(d.logouts.load(Ordering::SeqCst), 1);
    assert_eq!(String::from_utf8(out).unwrap(), "Logged out.\n");
    assert_eq!(
        String::from_utf8(errs).unwrap(),
        "Warning: the tunnel is still up; run velia-cli disconnect.\n"
    );

    let d = FakeDaemon::default();
    let (mut out, mut errs) = (Vec::new(), Vec::new());
    logout_flow_to(&d, &mut out, &mut errs).await.unwrap();
    assert_eq!(String::from_utf8(out).unwrap(), "Logged out.\n");
    assert!(errs.is_empty());
}

#[tokio::test]
async fn reconnect_wait_expiry_cancels() {
    let d = FakeDaemon::default();
    *d.current.lock().unwrap() = Some(connected("CH#1", 10));
    d.timeline
        .lock()
        .unwrap()
        .push_back(Ok(status("reconnecting")));
    let (result, out) = reconnect(&d).await;
    assert_eq!(result.unwrap_err().name, "timeout");
    assert_eq!(d.disconnects.load(Ordering::SeqCst), 1);
    assert!(
        out.contains("Timed out: the connection was cancelled.\n"),
        "{out}"
    );
}

#[tokio::test]
async fn reconnect_never_prints_an_empty_server() {
    let d = FakeDaemon::default();
    *d.current.lock().unwrap() = Some(connected("CH#1", 10));
    let mut up = status("connected");
    up.since = Some(20);
    d.timeline.lock().unwrap().push_back(Ok(up));
    let (result, out) = reconnect(&d).await;
    assert_eq!(result.unwrap(), "the server");
    assert_eq!(out, "Reconnecting...\nConnected to the server.\n");
}

#[tokio::test]
async fn change_server_waits_for_the_count() {
    let free = |mut s: Status, at: u64| {
        s.max_tier = 0;
        s.change_server_at = at;
        s
    };
    let d = FakeDaemon::default();
    *d.current.lock().unwrap() = Some(free(connected("CH#1", 10), 0));
    *d.change_result.lock().unwrap() = Some(Ok("NL#7".into()));
    {
        let mut t = d.timeline.lock().unwrap();
        t.push_back(Ok(status("reconnecting")));
        // Connected, but the change is not counted yet.
        t.push_back(Ok(free(connected("NL#7", 30), 0)));
        t.push_back(Ok(free(connected("NL#7", 30), 0)));
        t.push_back(Ok(free(connected("NL#7", 30), 130)));
    }
    let mut out = Vec::new();
    change_server_flow_to(&d, Duration::from_secs(120), &mut out)
        .await
        .unwrap();
    assert!(d.timeline.lock().unwrap().is_empty());
    assert_eq!(
        d.wait_timeouts.lock().unwrap().last(),
        Some(&Duration::from_secs(5))
    );
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "Connecting to NL#7...\nConnected to NL#7.\n"
    );
}

#[tokio::test]
async fn change_server_prints_success_when_the_count_never_shows() {
    let d = FakeDaemon::default();
    let mut before = connected("CH#1", 10);
    before.max_tier = 0;
    *d.current.lock().unwrap() = Some(before);
    *d.change_result.lock().unwrap() = Some(Ok("NL#7".into()));
    {
        let mut t = d.timeline.lock().unwrap();
        t.push_back(Ok(status("reconnecting")));
        t.push_back(Ok(connected("NL#7", 30)));
    }
    let mut out = Vec::new();
    let server = change_server_flow_to(&d, Duration::from_secs(120), &mut out)
        .await
        .unwrap();
    assert_eq!(server, "NL#7");
}
