//! `velia-gtk-captcha` against local pages that post the same messages as
//! Proton's pages: the fixtures of `velia-captcha` and a few of its own. Each
//! test has a private X server (Xvfb) and folders of its own. Skipped when
//! Xvfb is not installed; closing the window needs `xdotool`.

use std::ffi::OsString;
use std::io::{BufRead, BufReader, ErrorKind};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use secrecy::ExposeSecret;
use tempfile::TempDir;
use velia_captcha::{
    CANCELLED, CLOSED, Canceller, LOAD_FAILED, QmlCaptchaSolver, Runtime, TIMED_OUT,
};

const PROGRAM: &str = env!("CARGO_BIN_EXE_velia-gtk-captcha");
/// Bounds a failing test; a working window answers in a second or two.
const TEST_TIMEOUT: Duration = Duration::from_secs(40);

/// What a test's window has: a display, a home and a runtime folder, all
/// private, and no way to the network.
struct Stage {
    xvfb: Child,
    display: String,
    dir: TempDir,
}

impl Stage {
    /// `None` when there is no Xvfb.
    fn new() -> Option<Self> {
        let mut xvfb = match Command::new("Xvfb")
            .args(["-displayfd", "1", "-nolisten", "tcp"])
            .args(["-screen", "0", "1024x768x24"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(child) => child,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                eprintln!("skipped: Xvfb is not installed");
                return None;
            }
            Err(e) => panic!("cannot start Xvfb: {e}"),
        };
        let mut number = String::new();
        BufReader::new(xvfb.stdout.take().unwrap())
            .read_line(&mut number)
            .unwrap();
        let stage = Self {
            xvfb,
            display: format!(":{}", number.trim()),
            dir: tempfile::tempdir().unwrap(),
        };
        assert_ne!(stage.display, ":", "Xvfb printed no display number");
        for folder in ["home", "run", "url"] {
            std::fs::create_dir(stage.folder(folder)).unwrap();
        }
        Some(stage)
    }

    fn folder(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// The program through `env`, so that the environment of the tests, which
    /// run side by side, stays as it is.
    fn runtime(&self, display: &str) -> Runtime {
        let mut args: Vec<OsString> = Vec::new();
        for name in [
            "WAYLAND_DISPLAY",
            "XAUTHORITY",
            "AT_SPI_BUS_ADDRESS",
            "XDG_CACHE_HOME",
            "XDG_CONFIG_HOME",
            "XDG_DATA_HOME",
        ] {
            args.extend(["-u".into(), name.into()]);
        }
        for (name, value) in [
            ("DISPLAY", display),
            ("GDK_BACKEND", "x11"),
            ("GSK_RENDERER", "cairo"),
            ("LIBGL_ALWAYS_SOFTWARE", "1"),
            ("LC_ALL", "C.UTF-8"),
            ("http_proxy", "http://127.0.0.1:9"),
            ("https_proxy", "http://127.0.0.1:9"),
        ] {
            args.push(format!("{name}={value}").into());
        }
        for (name, folder) in [("HOME", "home"), ("XDG_RUNTIME_DIR", "run")] {
            args.push(format!("{name}={}", self.folder(folder).display()).into());
        }
        args.push(PROGRAM.into());
        Runtime {
            program: "/usr/bin/env".into(),
            args,
        }
    }

    fn solver(&self, page: &Path) -> QmlCaptchaSolver {
        QmlCaptchaSolver {
            captcha_page: format!("file://{}", page.display()),
            allow_file_urls: true,
            url_dir: Some(self.folder("url")),
            ..QmlCaptchaSolver::new(PathBuf::new())
        }
    }

    fn solve_with(
        &self,
        page: &Path,
        timeout: Duration,
        cancel: &Canceller,
    ) -> Result<String, String> {
        let runtime = self.runtime(&self.display);
        self.solver(page)
            .solve_in(
                &runtime,
                "server-token",
                &["captcha".into()],
                timeout,
                cancel,
            )
            .map(|token| token.expose_secret().to_owned())
    }

    fn solve(&self, page: &Path) -> Result<String, String> {
        self.solve_with(page, TEST_TIMEOUT, &Canceller::default())
    }

    /// A page of the test's own, with `script` in it.
    fn page(&self, script: &str) -> PathBuf {
        let path = self.folder("page.html");
        let html = format!(
            "<!doctype html><meta charset=\"utf-8\"><body><script>\n\
             function send(token) {{\n\
               window.chrome.webview.postMessage({{ type: 'pm_captcha', token: token }});\n\
             }}\n{script}\n</script></body>"
        );
        std::fs::write(&path, html).unwrap();
        path
    }

    /// Clicks where the close button is, at the end of the header bar; does
    /// nothing while there is no window.
    fn click_close(&self) {
        Command::new("xdotool")
            .args(["search", "--onlyvisible", "--name", "^Verification$"])
            .args(["mousemove", "--window", "%1", "452", "28", "click", "1"])
            .env("DISPLAY", &self.display)
            .stderr(Stdio::null())
            .status()
            .expect("xdotool is needed to close the window");
    }
}

impl Drop for Stage {
    fn drop(&mut self) {
        let _ = self.xvfb.kill();
        let _ = self.xvfb.wait();
    }
}

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../velia-captcha/tests/fixtures")
        .join(name)
}

fn solve_fixture(name: &str) -> Option<Result<String, String>> {
    Some(Stage::new()?.solve(&fixture(name)))
}

fn token() -> Result<String, String> {
    Ok("fixture-token".into())
}

/// Every file under `dir`.
fn files(dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let path = entry.path();
        if path.is_dir() {
            found.extend(files(&path));
        } else {
            found.push(path);
        }
    }
    found
}

#[test]
fn webview_message_gives_the_token() {
    let Some(result) = solve_fixture("hv_fixture.html") else {
        return;
    };
    assert_eq!(result, token());
}

#[test]
fn webview_message_is_delivered_as_json() {
    let Some(result) = solve_fixture("hv_fixture_json.html") else {
        return;
    };
    assert_eq!(result, token());
}

#[test]
fn window_post_message_route_gives_the_token() {
    let Some(result) = solve_fixture("hv_fixture_window.html") else {
        return;
    };
    assert_eq!(result, token());
}

#[test]
fn verify_page_captcha_token_is_returned() {
    let Some(result) = solve_fixture("hv_verify.html") else {
        return;
    };
    assert_eq!(result, token());
}

#[test]
fn messages_of_frames_are_ignored() {
    let Some(result) = solve_fixture("hv_frames.html") else {
        return;
    };
    assert_eq!(result, token());
}

#[test]
fn dialogs_windows_downloads_and_permissions_are_refused() {
    let Some(stage) = Stage::new() else {
        return;
    };
    assert_eq!(stage.solve(&fixture("hv_dialogs.html")), token());
    let saved = files(&stage.folder("home"));
    assert!(
        !saved.iter().any(|path| path.ends_with("x.txt")),
        "{saved:?}"
    );
}

#[test]
fn a_page_that_cannot_load_is_reported() {
    let Some(result) = solve_fixture("hv_missing.html") else {
        return;
    };
    let error = result.unwrap_err();
    assert!(error.starts_with(LOAD_FAILED), "{error}");
}

/// The page logs protocol lines and looks for the bridge's way out: neither
/// gives a token.
#[test]
fn the_page_cannot_forge_a_result() {
    let Some(stage) = Stage::new() else {
        return;
    };
    let result = stage.solve_with(
        &fixture("hv_forged.html"),
        Duration::from_secs(6),
        &Canceller::default(),
    );
    assert_eq!(result, Err(TIMED_OUT.into()));

    let page = stage.page(
        "var seen = [];
         try { window.webkit.messageHandlers.veliaToken.postMessage('forged'); seen.push('sent'); }
         catch (e) { seen.push('no handler'); }
         setTimeout(function () { send(seen.join()); }, 500);",
    );
    assert_eq!(stage.solve(&page), Ok("no handler".into()));
}

/// Another origin and a page made up on the spot are not opened: the page is
/// still there to give its token.
#[test]
fn the_page_cannot_go_elsewhere() {
    let Some(stage) = Stage::new() else {
        return;
    };
    let page = stage.page(
        "var elsewhere = [
           'http://127.0.0.1:9/', 'data:text/html,x',
           URL.createObjectURL(new Blob(['x'], { type: 'text/html' }))
         ];
         elsewhere.forEach(function (url, i) {
           setTimeout(function () { location = url; }, 200 * (i + 1));
         });
         setTimeout(function () { send('still here'); }, 1200);",
    );
    assert_eq!(stage.solve(&page), Ok("still here".into()));
    // Nobody is asked about a blank page: the window ends.
    let page = stage.page(
        "setTimeout(function () { location = 'about:blank'; }, 200);
         setTimeout(function () { send('still here'); }, 2000);",
    );
    assert_eq!(stage.solve(&page), Err("the CAPTCHA window failed".into()));
}

#[test]
fn nothing_of_the_page_stays_on_disk() {
    let Some(stage) = Stage::new() else {
        return;
    };
    let page = stage.page(
        "var mark = 'velia-' + 'disk-mark';
         try { localStorage.setItem('k', mark); } catch (e) {}
         try {
           indexedDB.open('db', 1).onupgradeneeded = function (e) {
             e.target.result.createObjectStore('s').put(mark, 'k');
           };
         } catch (e) {}
         setTimeout(function () { send(localStorage.getItem('k')); }, 1500);",
    );
    let mark = "velia-disk-mark";
    assert_eq!(stage.solve(&page), Ok(mark.into()));
    for path in files(stage.dir.path()) {
        let content = std::fs::read(&path).unwrap_or_default();
        assert!(
            !content.windows(mark.len()).any(|w| w == mark.as_bytes()),
            "{} keeps what the page stored",
            path.display()
        );
    }
}

#[test]
fn closing_the_window_ends_it() {
    let Some(stage) = Stage::new() else {
        return;
    };
    let result = std::thread::scope(|scope| {
        let solve = scope.spawn(|| stage.solve(&fixture("hv_forged.html")));
        while !solve.is_finished() {
            stage.click_close();
            std::thread::sleep(Duration::from_millis(300));
        }
        solve.join().unwrap()
    });
    assert_eq!(result, Err(CLOSED.into()));
}

/// The URL file goes away while the window is open, and `cancel` ends it.
#[test]
fn the_url_file_is_removed_and_cancel_ends_the_window() {
    let Some(stage) = Stage::new() else {
        return;
    };
    let cancel = Canceller::default();
    let (seen, result) = std::thread::scope(|scope| {
        let solve =
            scope.spawn(|| stage.solve_with(&fixture("hv_forged.html"), TEST_TIMEOUT, &cancel));
        let urls = || files(&stage.folder("url")).len();
        let deadline = Instant::now() + Duration::from_secs(20);
        let wait_for = |count: usize| {
            while urls() != count && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(2));
            }
            urls() == count
        };
        let seen = (wait_for(1), wait_for(0), !solve.is_finished());
        cancel.cancel();
        (seen, solve.join().unwrap())
    });
    assert_eq!(seen, (true, true, true));
    assert_eq!(result, Err(CANCELLED.into()));
}

#[test]
fn no_display_is_the_reason() {
    let Some(stage) = Stage::new() else {
        return;
    };
    let result = stage.solver(&fixture("hv_fixture.html")).solve_in(
        &stage.runtime(":99999"),
        "server-token",
        &["captcha".into()],
        TEST_TIMEOUT,
        &Canceller::default(),
    );
    assert_eq!(
        result.map(|_| ()),
        Err("cannot open a window on this display".into())
    );
}

/// The window checks the address again, whatever its parent did.
#[test]
fn a_bad_url_file_is_refused() {
    let Some(stage) = Stage::new() else {
        return;
    };
    let runtime = stage.runtime(&stage.display);
    let file = stage.folder("url").join("file");
    for (content, reason) in [
        ("", "missing nonce"),
        ("nonce\n", "empty url"),
        ("nonce\nhttps://evil.test/", "url origin not allowed"),
        (
            "nonce\nhttps://vpn-api.proton.me@evil.test/",
            "url origin not allowed",
        ),
        (
            "nonce\nhttps://vpn-api.proton.me:8443/",
            "url origin not allowed",
        ),
        ("nonce\nhttp://vpn-api.proton.me/", "url origin not allowed"),
    ] {
        std::fs::write(&file, content).unwrap();
        let output = Command::new(&runtime.program)
            .args(&runtime.args)
            .args(["", "--"])
            .arg(&file)
            .env("DBUS_SESSION_BUS_ADDRESS", "disabled:")
            .output()
            .unwrap();
        let errors = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{errors}");
        assert!(
            errors
                .lines()
                .any(|line| line == format!("VELIA_HV_ERROR {reason}")),
            "{content:?}: {errors}"
        );
        assert!(!errors.contains("VELIA_READY"), "{errors}");
        assert!(!errors.contains("evil.test"), "{errors}");
    }
}
