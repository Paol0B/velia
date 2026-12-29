//! The launcher of the headless QML tests (feature `qml-tests`).
//!
//! It never touches the user's session: temporary XDG folders, `kdeglobals`
//! from a Breeze color scheme, a private X server (Xvfb) as the only display,
//! a private D-Bus bus with the fake daemon of the test kit as the session
//! bus, and the app's `App1` service on it. Then Qt Quick Test runs the
//! `tst_*.qml` files.
//!
//! Rendering: Qt's `offscreen` platform has no OpenGL without an X display
//! and falls back to the software renderer, which draws no shader effect:
//! `Kirigami.Icon` masks from files stay black. So the windows go to the
//! private Xvfb through `xcb`, with the OpenGL RHI on Mesa's software
//! rasterizer (llvmpipe): what the user sees, without a GPU and without
//! the user's display. `WAYLAND_DISPLAY`, `XAUTHORITY` and
//! `AT_SPI_BUS_ADDRESS` are cleared. `VELIA_TEST_THEME` (`light`, `dark`)
//! picks the colors and `VELIA_TEST_SCALE` sets `QT_SCALE_FACTOR`;
//! `VELIA_TEST_LANG` (`en`, the default, or `it`) the language, with the
//! catalogs of the build.

use std::ffi::{CString, c_char};
use std::io::BufRead;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use secrecy::SecretString;
use velia_testkit::{FakeDaemon, PrivateBus, Scenario};

use crate::app_service::{Claim, claim};
use crate::bridge::quicktest::ffi;
use crate::bridge::{CoreEvent, core};
use crate::client::{CaptchaFailure, CaptchaSolver, runtime};

/// The fake daemon the tests drive through `FakeControl`.
pub(crate) struct Fake {
    pub(crate) conn: zbus::Connection,
    pub(crate) daemon: Option<FakeDaemon>,
}

static FAKE: Mutex<Option<Fake>> = Mutex::new(None);

pub(crate) fn fake() -> MutexGuard<'static, Option<Fake>> {
    FAKE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What the CAPTCHA window of the tests does (`FakeControl.setCaptchaResult`):
/// `solved` gives the token the fake daemon takes, `closed` and `timeout` no
/// token, `fail` a window that cannot open, `not-loaded` a page that never
/// loaded, `wait` nothing until cancelled.
/// Each answers after [`CAPTCHA_DELAY`], so the wait page shows first.
static CAPTCHA: Mutex<(String, bool)> = Mutex::new((String::new(), false));
static CAPTCHA_CANCEL: Condvar = Condvar::new();
const CAPTCHA_DELAY: Duration = Duration::from_millis(400);

pub(crate) fn set_captcha_result(result: &str) {
    *CAPTCHA.lock().unwrap_or_else(PoisonError::into_inner) = (result.to_string(), false);
}

/// The CAPTCHA window of the QML tests: no window, the answer
/// `FakeControl.setCaptchaResult` chose.
pub(crate) struct TestSolver;

impl CaptchaSolver for TestSolver {
    fn solve(&self, _token: &str, _methods: &[String]) -> Result<SecretString, CaptchaFailure> {
        let mut state = CAPTCHA.lock().unwrap_or_else(PoisonError::into_inner);
        state.1 = false;
        let wait = if state.0 == "wait" {
            Duration::from_secs(30)
        } else {
            CAPTCHA_DELAY
        };
        let (state, _) = CAPTCHA_CANCEL
            .wait_timeout_while(state, wait, |state| !state.1)
            .unwrap_or_else(PoisonError::into_inner);
        if state.1 {
            return Err(CaptchaFailure::NotCompleted);
        }
        match state.0.as_str() {
            "solved" => Ok(SecretString::from("solved")),
            "not-loaded" => Err(CaptchaFailure::NotLoaded),
            "fail" => Err(CaptchaFailure::CouldNotOpen(
                "no display for the test window".into(),
            )),
            _ => Err(CaptchaFailure::NotCompleted),
        }
    }

    fn cancel(&self) {
        CAPTCHA.lock().unwrap_or_else(PoisonError::into_inner).1 = true;
        CAPTCHA_CANCEL.notify_all();
    }
}

/// A private X server for the windows of the tests. Dropping it stops it.
struct PrivateDisplay {
    child: Child,
    name: String,
}

impl PrivateDisplay {
    /// Starts Xvfb on a free display number, without TCP, with a screen
    /// large enough for 1920 x 1080 logical pixels at scale 2.
    fn start() -> std::io::Result<PrivateDisplay> {
        let mut child = Command::new("Xvfb")
            .args(["-displayfd", "1", "-nolisten", "tcp"])
            .args(["-screen", "0", "3840x2400x24", "-dpi", "96"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let mut number = String::new();
        let stdout = child.stdout.take().expect("piped stdout");
        let read = std::io::BufReader::new(stdout).read_line(&mut number);
        let number = number.trim().to_string();
        if read.is_err() || number.is_empty() || !number.bytes().all(|b| b.is_ascii_digit()) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(std::io::Error::other("Xvfb printed no display number"));
        }
        Ok(PrivateDisplay {
            child,
            name: format!(":{number}"),
        })
    }
}

impl Drop for PrivateDisplay {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A folder of its own under the temporary folder, mode 0700.
fn private_folder() -> std::io::Result<PathBuf> {
    use std::os::unix::fs::DirBuilderExt;
    let base = std::env::temp_dir();
    for attempt in 0..100u32 {
        let path = base.join(format!("velia-qml-{}-{attempt}", std::process::id()));
        match std::fs::DirBuilder::new().mode(0o700).create(&path) {
            Ok(()) => return Ok(path),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::other("no free temporary folder"))
}

/// `kdeglobals` with the colors of `VELIA_TEST_THEME` (`light`, the default,
/// or `dark`) and the Breeze icons.
fn kdeglobals(config: &Path) -> std::io::Result<()> {
    let scheme = match std::env::var("VELIA_TEST_THEME").as_deref() {
        Ok("dark") => "BreezeDark",
        _ => "BreezeLight",
    };
    let colors = std::fs::read_to_string(format!("/usr/share/color-schemes/{scheme}.colors"))?;
    std::fs::write(
        config.join("kdeglobals"),
        format!("{colors}\n[Icons]\nTheme=breeze\n"),
    )
}

/// The arguments for Qt Quick Test: `tst_x` names a file of the folder.
fn quick_test_args(source_dir: &str, args: Vec<String>) -> Vec<String> {
    let mut out = vec!["velia-qml-tests".to_string()];
    for arg in args {
        let file = Path::new(source_dir).join(format!("{arg}.qml"));
        if arg.starts_with("tst_") && file.is_file() {
            out.push("-input".to_string());
            out.push(file.display().to_string());
        } else {
            out.push(arg);
        }
    }
    out
}

/// Runs the QML tests of `source_dir`, with `args` for Qt Quick Test, and
/// returns the exit code. Call it from `main`, before any other thread.
pub fn run_qml_tests(source_dir: &str, args: Vec<String>) -> i32 {
    match run(source_dir, args) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("velia qml tests: {e}");
            1
        }
    }
}

fn run(source_dir: &str, args: Vec<String>) -> Result<i32, Box<dyn std::error::Error>> {
    let root = private_folder()?;
    let folders = ["config", "data", "state", "cache", "runtime"];
    for folder in folders {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(root.join(folder))?;
    }
    kdeglobals(&root.join("config"))?;
    let bus = PrivateBus::start()?;
    let display = PrivateDisplay::start()?;
    let scale = std::env::var("VELIA_TEST_SCALE").ok();
    // SAFETY: no other thread runs yet: the runtime and Qt start below.
    unsafe {
        std::env::set_var("XDG_CONFIG_HOME", root.join("config"));
        std::env::set_var("XDG_DATA_HOME", root.join("data"));
        // The desktop files of the tests (the app lists), not the system's.
        let fixtures =
            std::path::Path::new(source_dir).join("../../../velia-client/tests/data/applications");
        std::env::set_var(
            "VELIA_JOURNAL_COMMAND",
            format!(
                "cat '{}/../../../velia-client/tests/data/journal.txt'",
                source_dir
            ),
        );
        std::env::set_var(
            "XDG_DATA_DIRS",
            format!("{0}/first:{0}/second", fixtures.display()),
        );
        std::env::set_var("XDG_STATE_HOME", root.join("state"));
        std::env::set_var("XDG_CACHE_HOME", root.join("cache"));
        std::env::set_var("XDG_RUNTIME_DIR", root.join("runtime"));
        std::env::set_var("DISPLAY", &display.name);
        for user_session in ["WAYLAND_DISPLAY", "XAUTHORITY", "AT_SPI_BUS_ADDRESS"] {
            std::env::remove_var(user_session);
        }
        std::env::set_var("QT_QPA_PLATFORM", "xcb");
        std::env::set_var("QSG_RHI_BACKEND", "opengl");
        std::env::set_var("LIBGL_ALWAYS_SOFTWARE", "1");
        std::env::set_var("GALLIUM_DRIVER", "llvmpipe");
        std::env::remove_var("QT_QUICK_BACKEND");
        std::env::set_var("QT_FONT_DPI", "96");
        for scaling in ["QT_SCREEN_SCALE_FACTORS", "QT_AUTO_SCREEN_SCALE_FACTOR"] {
            std::env::remove_var(scaling);
        }
        match &scale {
            Some(scale) => std::env::set_var("QT_SCALE_FACTOR", scale),
            None => std::env::remove_var("QT_SCALE_FACTOR"),
        }
        std::env::set_var("QT_QPA_PLATFORMTHEME", "kde");
        std::env::set_var("QT_QUICK_CONTROLS_STYLE", "org.kde.desktop");
        std::env::remove_var("QT_STYLE_OVERRIDE");
        std::env::set_var("DBUS_SESSION_BUS_ADDRESS", bus.address());
        std::env::set_var("VELIA_PRIVATE_BUS_DIR", bus.directory());
        std::env::set_var("VELIA_LOCALE_DIR", env!("VELIA_BUILD_LOCALE_DIR"));
        if std::env::var("VELIA_TEST_LANG").as_deref() == Ok("it") {
            std::env::remove_var("LC_MESSAGES");
            std::env::set_var("LANGUAGE", "it");
            std::env::set_var("LANG", "it_IT.UTF-8");
            std::env::set_var("LC_ALL", "it_IT.UTF-8");
        }
    }

    let conn = runtime().block_on(bus.connect())?;
    let daemon = runtime().block_on(FakeDaemon::serve(&conn, Scenario::LoggedOut))?;
    *fake() = Some(Fake {
        conn,
        daemon: Some(daemon),
    });
    let app_conn = runtime().block_on(bus.connect())?;
    let claimed = runtime().block_on(claim(
        &app_conn,
        Arc::new(|mode| core().broadcast(CoreEvent::Activate(mode.to_string()))),
        Arc::new(|| core().broadcast(CoreEvent::Quit)),
    ))?;
    let Claim::Owner(_service) = claimed else {
        return Err("the private bus already has an app".into());
    };

    let args: Vec<CString> = quick_test_args(source_dir, args)
        .into_iter()
        .map(CString::new)
        .collect::<Result<_, _>>()?;
    let mut argv: Vec<*mut c_char> = args.iter().map(|a| a.as_ptr().cast_mut()).collect();
    argv.push(std::ptr::null_mut());
    let argc = i32::try_from(args.len())?;
    let source = cxx_qt_lib::QString::from(source_dir);
    // SAFETY: argv holds argc valid C strings and a null, alive until the
    // call returns; Qt may reorder the pointers but never writes the strings.
    let code = unsafe { ffi::velia_run_quick_tests(argc, argv.as_mut_ptr(), &source) };

    if let Some(Fake {
        daemon: Some(daemon),
        ..
    }) = fake().take()
    {
        let _ = runtime().block_on(daemon.stop());
    }
    drop(bus);
    drop(display);
    let _ = std::fs::remove_dir_all(&root);
    Ok(code)
}
