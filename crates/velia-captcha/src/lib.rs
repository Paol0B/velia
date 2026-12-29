//! Human verification in a QtWebEngine window, run as a child `qml` process.
//!
//! The page URL carries the verification token, so it is handed to the child
//! through a 0600 file (never argv, which is world-readable in `/proc`). The
//! QML runtime cannot write to stdout, so the child reports on stderr:
//! `VELIA_READY` once it has read the file, then `VELIA_HV <nonce> {"token"}`.
//! The file starts with a per-run random nonce, which only the window's
//! isolated-world bridge knows: lines without it are ignored.

use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use rustix::process::{Signal, set_parent_process_death_signal};
use secrecy::SecretString;
use url::Url;

/// Longest the user gets to solve the CAPTCHA.
pub const SOLVE_TIMEOUT: Duration = Duration::from_secs(600);
/// The type of every token the window returns (win-app always sends it).
pub const TOKEN_TYPE: &str = "captcha";
/// Runtime names tried after `VELIA_QML_RUNTIME`.
const RUNTIME_CANDIDATES: [&str; 3] = ["qml6", "qml-qt6", "/usr/lib64/qt6/bin/qml"];
/// The page win-app loads for a CAPTCHA, with `?Token=<token>`
/// (HumanVerificationOverlayViewModel.cs, `GetCaptchaUrl`). Its `pm_captcha`
/// message is the one win-app's WebView2 receives.
pub const CAPTCHA_PAGE: &str = "https://vpn-api.proton.me/core/v4/captcha";
/// The only host the window's page may be on: the one of [`CAPTCHA_PAGE`].
const CAPTCHA_HOST: &str = "vpn-api.proton.me";

/// The program that shows `captcha.qml`: it runs
/// `<program> <args…> <qml file> -- <url file>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Runtime {
    pub program: PathBuf,
    pub args: Vec<OsString>,
}

/// Ends a [`QmlCaptchaSolver::solve_in`] from another thread: the window
/// closes and the solve gives [`CANCELLED`].
#[derive(Default)]
pub struct Canceller {
    state: Mutex<(bool, Option<mpsc::Sender<Event>>)>,
}

/// The error of a cancelled solve.
pub const CANCELLED: &str = "the CAPTCHA was cancelled";
/// The error of a window closed without a token.
pub const CLOSED: &str = "the CAPTCHA window was closed without a token";
/// The error of a window that gave no token in time.
pub const TIMED_OUT: &str = "timed out waiting for the CAPTCHA";
/// The error of a page that never loaded (no network, a blocked host, the
/// kill switch); the error code follows.
pub const LOAD_FAILED: &str = "the verification page could not load";
/// The longest reason, in characters, taken from a window that could not
/// open.
pub const REASON_MAX: usize = 200;

impl Canceller {
    pub fn cancel(&self) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.0 = true;
        if let Some(events) = state.1.take() {
            let _ = events.send(Event::Cancelled);
        }
    }

    /// Ready for the next solve.
    pub fn reset(&self) {
        *self.state.lock().unwrap_or_else(PoisonError::into_inner) = (false, None);
    }

    fn cancelled(&self) -> bool {
        self.state.lock().unwrap_or_else(PoisonError::into_inner).0
    }

    /// `false` when already cancelled.
    fn watch(&self, events: mpsc::Sender<Event>) -> bool {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.0 {
            return false;
        }
        state.1 = Some(events);
        true
    }
}
pub struct QmlCaptchaSolver {
    pub qml_file: PathBuf,
    /// The CAPTCHA page: [`CAPTCHA_PAGE`], or a fixture in tests.
    pub captcha_page: String,
    /// Accept `file://` URLs. Only the test fixture needs this.
    pub allow_file_urls: bool,
    /// Where the URL file is created. `None`: `XDG_RUNTIME_DIR`, else the
    /// temporary directory.
    pub url_dir: Option<PathBuf>,
}

impl QmlCaptchaSolver {
    pub fn new(qml_file: PathBuf) -> Self {
        Self {
            qml_file,
            captcha_page: CAPTCHA_PAGE.into(),
            allow_file_urls: false,
            url_dir: None,
        }
    }

    /// Finds the window: `VELIA_CAPTCHA_QML`, then
    /// `<exe dir>/../share/velia/captcha.qml`, then, in debug builds only,
    /// the source tree.
    pub fn locate() -> Result<Self, String> {
        let exe = std::env::current_exe().map_err(|e| format!("cannot find this program: {e}"))?;
        let env = std::env::var_os("VELIA_CAPTCHA_QML").map(PathBuf::from);
        locate_from(env, &exe, source_path().as_deref())
            .map(Self::new)
            .ok_or_else(|| "captcha.qml not found (set VELIA_CAPTCHA_QML)".into())
    }
}

/// `captcha.qml` of the source tree, in debug builds only: a release build
/// never runs a file from where it was built.
pub fn source_path() -> Option<PathBuf> {
    cfg!(debug_assertions).then(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("qml/captcha.qml"))
}

/// The first existing file among `env`, `<exe dir>/../share/velia/captcha.qml`
/// and `source`.
pub fn locate_from(env: Option<PathBuf>, exe: &Path, source: Option<&Path>) -> Option<PathBuf> {
    let installed = exe
        .parent()
        .map(|dir| dir.join("../share/velia/captcha.qml"));
    env.into_iter()
        .chain(installed)
        .chain(source.map(Path::to_owned))
        .find(|candidate| candidate.is_file())
}

/// The `qml` runtime: `VELIA_QML_RUNTIME`, then `qml6`, `qml-qt6`,
/// `/usr/lib64/qt6/bin/qml`.
pub fn find_qml_runtime() -> Option<PathBuf> {
    let from_env = std::env::var_os("VELIA_QML_RUNTIME").map(PathBuf::from);
    from_env
        .into_iter()
        .chain(RUNTIME_CANDIDATES.iter().map(PathBuf::from))
        .find_map(|candidate| resolve_executable(&candidate))
}

fn resolve_executable(candidate: &Path) -> Option<PathBuf> {
    if candidate.components().count() > 1 {
        return candidate.is_file().then(|| candidate.to_owned());
    }
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|dir| dir.join(candidate))
        .find(|full| full.is_file())
}

/// The host the top-level page may be on: the CAPTCHA page's.
fn host_allowed(host: &str) -> bool {
    host.eq_ignore_ascii_case(CAPTCHA_HOST)
}

fn url_allowed(url: &str, allow_file: bool) -> bool {
    let Ok(url) = Url::parse(url) else {
        return false;
    };
    match url.scheme() {
        "https" => {
            url.username().is_empty()
                && url.password().is_none()
                // The default port is parsed away.
                && url.port().is_none()
                && url.host_str().is_some_and(host_allowed)
        }
        "file" => allow_file,
        _ => false,
    }
}

/// 128 random bits from the OS, hex encoded.
fn new_nonce() -> Result<String, String> {
    let mut bytes = [0u8; 16];
    fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut bytes))
        .map_err(|e| format!("cannot read OS randomness: {e}"))?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

fn percent_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// Always the CAPTCHA page, never Proton's `WebUrl` (verify.proton.me): that
/// page, when not embedded, redeems the CAPTCHA itself before reporting it
/// (WebClients, applications/verify/src/app/Verify.tsx, `handleSubmit`).
/// `ForceWebMessaging=1` makes the page post its result to the window.
pub fn page_url(captcha_page: &str, token: &str, methods: &[String]) -> Result<String, String> {
    if !methods.iter().any(|m| m == TOKEN_TYPE) {
        return Err("human verification does not offer a CAPTCHA".into());
    }
    Ok(format!(
        "{captcha_page}?Token={}&ForceWebMessaging=1",
        percent_encode(token)
    ))
}

/// The URL file, removed on drop.
struct UrlFile(PathBuf);

impl UrlFile {
    fn create(dir: Option<&Path>, nonce: &str, url: &str) -> Result<Self, String> {
        let dir = dir
            .map(Path::to_owned)
            .or_else(|| {
                std::env::var_os("XDG_RUNTIME_DIR")
                    .map(PathBuf::from)
                    .filter(|d| d.is_dir())
            })
            .unwrap_or_else(std::env::temp_dir);
        let mut attempts = 0;
        let (path, mut file) = loop {
            let path = dir.join(format!("velia-hv-{}", new_nonce()?));
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
            {
                Ok(file) => break (path, file),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists && attempts < 8 => {
                    attempts += 1;
                }
                Err(e) => return Err(format!("cannot create the URL file: {e}")),
            }
        };
        let guard = Self(path);
        file.write_all(format!("{nonce}\n{url}").as_bytes())
            .map_err(|e| format!("cannot write the URL file: {e}"))?;
        Ok(guard)
    }
}

impl Drop for UrlFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// Drops the canceller's channel to a solve that is over.
struct Forget<'a>(&'a Canceller);

impl Drop for Forget<'_> {
    fn drop(&mut self) {
        self.0
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .1 = None;
    }
}

/// The child process, killed and reaped on drop.
struct KillOnDrop(Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

enum Event {
    Ready,
    Token(SecretString),
    Failed,
    /// The page never loaded; Chromium's error code.
    LoadFailed(String),
    Cancelled,
    /// The window's stderr ended: it is gone. The last line it wrote that
    /// is not a line of the protocol.
    Closed(Option<String>),
}

/// A stderr line as a reason for people: no control characters, at most
/// [`REASON_MAX`] characters, `None` when empty or a line of the protocol
/// (which may hold the nonce or a token).
fn reason_line(line: &str) -> Option<String> {
    if line.starts_with("VELIA_") {
        return None;
    }
    let plain: String = line
        .chars()
        .filter(|c| !c.is_control())
        .take(REASON_MAX)
        .collect();
    let plain = plain.trim();
    (!plain.is_empty()).then(|| plain.to_string())
}

/// The token of a `{"token": ...}` payload. The token type is not taken from
/// the page: win-app always sends "captcha".
fn parse_token(payload: &str) -> Option<SecretString> {
    let value: serde_json::Value = serde_json::from_str(payload).ok()?;
    let token = value.get("token")?.as_str()?;
    (!token.is_empty()).then(|| SecretString::from(token))
}

/// The `qml` child that shows `qml_file`, which reads the page URL from
/// `url_file`.
fn runtime_command(runtime: &Runtime, qml_file: &Path, url_file: &Path) -> Command {
    let mut command = Command::new(&runtime.program);
    command
        .args(&runtime.args)
        .arg(qml_file)
        .arg("--")
        .arg(url_file)
        .env("QML_XHR_ALLOW_FILE_READ", "1")
        .env("QT_FORCE_STDERR_LOGGING", "1")
        .env("QT_MESSAGE_PATTERN", "%{message}")
        // The window's console output is the channel back; log every
        // level of the categories it uses, whatever the caller set.
        .env("QT_LOGGING_RULES", "js=true;qml=true")
        .env("QML_DISABLE_DISK_CACHE", "1")
        // A remote-debugging port would show the page, and the token, to
        // any local user; Chromium flags can turn off certificate checks or
        // set a proxy.
        .env_remove("QTWEBENGINE_REMOTE_DEBUGGING")
        .env_remove("QTWEBENGINE_CHROMIUM_FLAGS")
        // Set in some containers: the renderer keeps its sandbox.
        .env_remove("QTWEBENGINE_DISABLE_SANDBOX")
        // The window needs no session bus: it reaches no service of the
        // desktop or of Velia.
        .env("DBUS_SESSION_BUS_ADDRESS", "disabled:")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    command
}

impl QmlCaptchaSolver {
    /// Returns the token; its type is always [`TOKEN_TYPE`].
    pub fn solve(
        &self,
        token: &str,
        methods: &[String],
        timeout: Duration,
    ) -> Result<SecretString, String> {
        let program = find_qml_runtime().ok_or("no qml runtime found (set VELIA_QML_RUNTIME)")?;
        let runtime = Runtime {
            program,
            args: Vec::new(),
        };
        self.solve_in(&runtime, token, methods, timeout, &Canceller::default())
    }

    /// As [`solve`](Self::solve), with the window shown by `runtime`;
    /// `cancel` ends it early.
    pub fn solve_in(
        &self,
        runtime: &Runtime,
        token: &str,
        methods: &[String],
        timeout: Duration,
        cancel: &Canceller,
    ) -> Result<SecretString, String> {
        if cancel.cancelled() {
            return Err(CANCELLED.into());
        }
        let url = page_url(&self.captcha_page, token, methods)?;
        if !url_allowed(&url, self.allow_file_urls) {
            return Err("the verification URL is not on an allowed origin".into());
        }
        let nonce = new_nonce()?;
        let mut url_file = Some(UrlFile::create(self.url_dir.as_deref(), &nonce, &url)?);
        let path = url_file.as_ref().map(|f| f.0.clone()).unwrap_or_default();

        let mut command = runtime_command(runtime, &self.qml_file, &path);
        // SAFETY: the hook only calls prctl, which is async-signal-safe.
        unsafe {
            command.pre_exec(|| {
                set_parent_process_death_signal(Some(Signal::KILL)).map_err(io::Error::from)
            });
        }
        let child = command
            .spawn()
            .map_err(|e| format!("cannot start the qml runtime: {e}"))?;
        let mut child = KillOnDrop(child);
        let stderr = child
            .0
            .stderr
            .take()
            .ok_or("no stderr from the qml runtime")?;

        let (tx, rx) = mpsc::channel();
        if !cancel.watch(tx.clone()) {
            return Err(CANCELLED.into());
        }
        let prefix = format!("VELIA_HV {nonce} ");
        std::thread::spawn(move || {
            let mut reader = BufReader::new(stderr);
            let mut buf = Vec::new();
            let mut last = None;
            loop {
                buf.clear();
                if !matches!(reader.read_until(b'\n', &mut buf), Ok(n) if n > 0) {
                    break;
                }
                let text = String::from_utf8_lossy(&buf);
                let line = text.trim_end_matches(['\n', '\r']);
                let event = if line == "VELIA_READY" {
                    Event::Ready
                } else if let Some(code) = line.strip_prefix("VELIA_HV_LOAD_FAILED ") {
                    Event::LoadFailed(
                        code.chars()
                            .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
                            .take(16)
                            .collect(),
                    )
                } else if line.starts_with("VELIA_HV_ERROR") {
                    Event::Failed
                } else if let Some(payload) = line.strip_prefix(prefix.as_str()) {
                    match parse_token(payload) {
                        Some(token) => Event::Token(token),
                        None => Event::Failed,
                    }
                } else {
                    if let Some(reason) = reason_line(line) {
                        last = Some(reason);
                    }
                    continue;
                };
                let _ = tx.send(event);
            }
            let _ = tx.send(Event::Closed(last));
        });

        let _forget = Forget(cancel);
        let deadline = Instant::now() + timeout;
        let mut ready = false;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            match rx.recv_timeout(remaining) {
                Ok(Event::Ready) => {
                    ready = true;
                    drop(url_file.take());
                }
                // Gone before it opened: the module is missing, the QML
                // failed to load, there is no display, or it crashed.
                Ok(Event::Closed(last)) if !ready => {
                    return Err(last.unwrap_or_else(|| match child.0.wait() {
                        Ok(status) => format!("the window ended at once ({status})"),
                        Err(e) => format!("the window ended at once: {e}"),
                    }));
                }
                Ok(Event::Token(token)) => return Ok(token),
                Ok(Event::Failed) => return Err("the CAPTCHA window failed".into()),
                Ok(Event::LoadFailed(code)) => return Err(format!("{LOAD_FAILED} ({code})")),
                Ok(Event::Cancelled) => return Err(CANCELLED.into()),
                Ok(Event::Closed(_)) => return Err(CLOSED.into()),
                Err(RecvTimeoutError::Timeout) => {
                    return Err(TIMED_OUT.into());
                }
                Err(RecvTimeoutError::Disconnected) => {
                    return Err(CLOSED.into());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_captcha_host_is_allowed() {
        assert!(!url_allowed("https://verify.proton.me/?token=x", false));
        assert!(!url_allowed("https://proton.me/a", false));
        assert!(url_allowed(
            "https://vpn-api.proton.me:443/core/v4/captcha",
            false
        ));
        assert!(url_allowed(
            "https://VPN-API.proton.me/core/v4/captcha",
            false
        ));
        assert!(!url_allowed("http://vpn-api.proton.me/", false));
        assert!(!url_allowed("https://evil.vpn-api.proton.me/", false));
        assert!(!url_allowed("http://verify.proton.me/", false));
        assert!(!url_allowed("https://evilproton.me/", false));
        assert!(!url_allowed("https://proton.me.evil.com/", false));
        assert!(!url_allowed("https://proton.me@evil.com/", false));
        assert!(!url_allowed("https://proton.me:8443/", false));
        assert!(!url_allowed("file:///etc/passwd", false));
        assert!(url_allowed("file:///fixture.html", true));
    }

    #[test]
    fn url_check_uses_parsed_host() {
        for bad in [
            "https://evil.com\\.proton.me/",
            "https://evilproton.me/",
            "https://proton.me@evil.com/",
            "https://proton.me:8443/",
            "http://proton.me/",
        ] {
            assert!(!url_allowed(bad, false), "{bad}");
        }
        for good in [
            "https://vpn-api.proton.me/core/v4/captcha?Token=x",
            "https://vpn-api.proton.me:443/",
        ] {
            assert!(url_allowed(good, false), "{good}");
        }
    }

    #[test]
    fn page_url_adds_force_web_messaging() {
        assert_eq!(
            page_url(CAPTCHA_PAGE, "a b&c", &["captcha".into()]),
            Ok(
                "https://vpn-api.proton.me/core/v4/captcha?Token=a%20b%26c&ForceWebMessaging=1"
                    .into()
            )
        );
    }

    #[test]
    fn a_challenge_without_captcha_is_refused() {
        assert!(page_url(CAPTCHA_PAGE, "t", &["sms".into()]).is_err());
    }

    #[test]
    fn locate_prefers_env_then_install_then_source() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("bin")).unwrap();
        fs::create_dir_all(root.join("share/velia")).unwrap();
        let exe = root.join("bin/velia");
        let env = root.join("env.qml");
        let installed = root.join("bin/../share/velia/captcha.qml");
        let source = root.join("source.qml");
        fs::write(&source, "").unwrap();
        let source = Some(source.as_path());
        assert_eq!(locate_from(None, &exe, source), source.map(Path::to_owned));
        assert_eq!(locate_from(None, &exe, None), None);
        fs::write(&installed, "").unwrap();
        assert_eq!(locate_from(None, &exe, source), Some(installed.clone()));
        fs::write(&env, "").unwrap();
        assert_eq!(
            locate_from(Some(env.clone()), &exe, source),
            Some(env.clone())
        );
        // A missing env file falls through to the next candidate.
        let missing = root.join("missing.qml");
        assert_eq!(locate_from(Some(missing), &exe, source), Some(installed));
        let empty = root.join("nowhere");
        assert_eq!(
            locate_from(None, &empty.join("bin/x"), Some(&empty.join("y"))),
            None
        );
    }

    #[test]
    fn window_gets_no_web_engine_debugging_or_flags() {
        let runtime = Runtime {
            program: "velia".into(),
            args: vec!["--captcha-window".into()],
        };
        let command = runtime_command(&runtime, Path::new("captcha.qml"), Path::new("url"));
        for name in [
            "QTWEBENGINE_REMOTE_DEBUGGING",
            "QTWEBENGINE_CHROMIUM_FLAGS",
            "QTWEBENGINE_DISABLE_SANDBOX",
        ] {
            assert!(
                command
                    .get_envs()
                    .any(|(key, value)| key == name && value.is_none()),
                "{name} reaches the window"
            );
        }
        assert!(
            command
                .get_envs()
                .any(|(key, value)| key == "DBUS_SESSION_BUS_ADDRESS"
                    && value == Some(std::ffi::OsStr::new("disabled:"))),
            "the window gets no session bus"
        );
        let args: Vec<_> = command.get_args().collect();
        assert_eq!(args, ["--captcha-window", "captcha.qml", "--", "url"]);
    }

    #[test]
    fn cancelled_before_start_gives_cancelled() {
        let solver = QmlCaptchaSolver::new("captcha.qml".into());
        let cancel = Canceller::default();
        cancel.cancel();
        let runtime = Runtime {
            program: "/nonexistent/velia".into(),
            args: Vec::new(),
        };
        let result = solver.solve_in(&runtime, "t", &["captcha".into()], SOLVE_TIMEOUT, &cancel);
        assert_eq!(result.map(|_| ()), Err(CANCELLED.to_string()));
        cancel.reset();
        let result = solver.solve_in(&runtime, "t", &["captcha".into()], SOLVE_TIMEOUT, &cancel);
        assert!(result.unwrap_err().starts_with("cannot start"));
    }

    /// A window that runs `script` in `sh` and ends.
    fn shell_solve(script: &str) -> Result<SecretString, String> {
        let dir = tempfile::tempdir().unwrap();
        let solver = QmlCaptchaSolver {
            url_dir: Some(dir.path().to_owned()),
            ..QmlCaptchaSolver::new("captcha.qml".into())
        };
        let runtime = Runtime {
            program: "/bin/sh".into(),
            args: vec!["-c".into(), script.into()],
        };
        solver.solve_in(
            &runtime,
            "t",
            &["captcha".into()],
            Duration::from_secs(20),
            &Canceller::default(),
        )
    }

    #[test]
    fn a_window_that_ends_before_ready_could_not_open() {
        let result = shell_solve(
            "echo 'qrc:/captcha.qml:27:1: module \"QtWebEngine\" is not installed' >&2; exit 1",
        );
        assert_eq!(
            result.map(|_| ()),
            Err("qrc:/captcha.qml:27:1: module \"QtWebEngine\" is not installed".into())
        );
        // No line at all: the exit status.
        let result = shell_solve("exit 3").map(|_| ());
        let error = result.unwrap_err();
        assert!(error.contains("exit status: 3"), "{error}");
        assert_ne!(error, CLOSED);
    }

    #[test]
    fn the_reason_is_bounded_plain_and_not_a_protocol_line() {
        let long = "x".repeat(2000);
        let script = format!(
            "printf 'first\\n{long}\\033[31m\\n' >&2; echo 'VELIA_OTHER secret' >&2; echo 'VELIA_HV n {{\"token\":\"tok\"}}' >&2; exit 1"
        );
        let error = shell_solve(&script).map(|_| ()).unwrap_err();
        assert!(error.chars().count() <= REASON_MAX, "{}", error.len());
        assert!(error.starts_with("xxx"), "{error}");
        assert!(!error.chars().any(char::is_control), "{error}");
        assert!(
            !error.contains("tok") && !error.contains("VELIA"),
            "{error}"
        );
    }

    #[test]
    fn a_page_that_never_loaded_is_load_failed() {
        let result =
            shell_solve("echo VELIA_READY >&2; echo 'VELIA_HV_LOAD_FAILED -105; rm' >&2; sleep 5");
        assert_eq!(result.map(|_| ()), Err(format!("{LOAD_FAILED} (-105rm)")));
    }

    #[test]
    fn a_window_closed_after_ready_is_closed() {
        let result = shell_solve("echo VELIA_READY >&2; echo 'some warning' >&2; exit 0");
        assert_eq!(result.map(|_| ()), Err(CLOSED.into()));
    }

    #[test]
    fn url_file_names_are_random() {
        let dir = tempfile::tempdir().unwrap();
        let a = UrlFile::create(Some(dir.path()), "n", "u").unwrap();
        let b = UrlFile::create(Some(dir.path()), "n", "u").unwrap();
        assert_ne!(a.0, b.0);
        // Only 128 random bits after the prefix: no PID, no clock.
        for file in [&a, &b] {
            let name = file.0.file_name().unwrap().to_string_lossy().into_owned();
            let random = name.strip_prefix("velia-hv-").unwrap();
            assert_eq!(random.len(), 32, "{name}");
            assert!(random.bytes().all(|c| c.is_ascii_hexdigit()), "{name}");
        }
    }
}
