//! The CAPTCHA window against local pages that post the same messages as
//! Proton's pages. Skipped when no `qml` runtime is installed.

use std::path::PathBuf;
use std::time::Duration;

use secrecy::{ExposeSecret, SecretString};
use velia_captcha::{LOAD_FAILED, QmlCaptchaSolver, find_qml_runtime, source_path};

/// Bounds a failing test; a working window answers in well under a second.
const TEST_TIMEOUT: Duration = Duration::from_secs(30);

fn manifest_path(relative: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(relative)
}

/// A solver whose CAPTCHA page is the fixture.
fn solver(fixture: &str) -> Option<QmlCaptchaSolver> {
    if find_qml_runtime().is_none() {
        eprintln!("skipped: no qml runtime found (set VELIA_QML_RUNTIME)");
        return None;
    }
    Some(QmlCaptchaSolver {
        qml_file: manifest_path("qml/captcha.qml"),
        captcha_page: format!(
            "file://{}",
            manifest_path(&format!("tests/fixtures/{fixture}")).display()
        ),
        allow_file_urls: true,
        url_dir: None,
    })
}

fn solve(fixture: &str, timeout: Duration) -> Option<Result<String, String>> {
    let solver = solver(fixture)?;
    Some(
        solver
            .solve("server-token", &["captcha".into()], timeout)
            .map(|token: SecretString| token.expose_secret().to_owned()),
    )
}

fn token() -> Result<String, String> {
    Ok("fixture-token".into())
}

#[test]
fn fixture_token_is_returned() {
    let started = std::time::Instant::now();
    let Some(result) = solve("hv_fixture.html", TEST_TIMEOUT) else {
        return;
    };
    assert_eq!(result, token());
    assert!(started.elapsed().as_secs() < 30);
}

#[test]
fn dialogs_windows_downloads_and_permissions_are_refused() {
    let Some(result) = solve("hv_dialogs.html", TEST_TIMEOUT) else {
        return;
    };
    assert_eq!(result, token());
}

#[test]
fn a_page_that_cannot_load_is_reported() {
    let Some(result) = solve("hv_missing.html", TEST_TIMEOUT) else {
        return;
    };
    let error = result.unwrap_err();
    assert!(error.starts_with(LOAD_FAILED), "{error}");
}

#[test]
fn window_post_message_route_is_returned() {
    let Some(result) = solve("hv_fixture_window.html", TEST_TIMEOUT) else {
        return;
    };
    assert_eq!(result, token());
}

#[test]
fn webview_message_is_delivered_as_json() {
    let Some(result) = solve("hv_fixture_json.html", TEST_TIMEOUT) else {
        return;
    };
    assert_eq!(result, token());
}

#[test]
fn verify_page_captcha_token_is_returned() {
    let Some(result) = solve("hv_verify.html", TEST_TIMEOUT) else {
        return;
    };
    assert_eq!(result, token());
}

#[test]
fn forged_console_line_gives_no_token() {
    let Some(result) = solve("hv_forged.html", Duration::from_secs(8)) else {
        return;
    };
    assert_eq!(result, Err("timed out waiting for the CAPTCHA".into()));
}

#[test]
fn url_file_is_removed_after_ready() {
    let Some(mut solver) = solver("hv_forged.html") else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    solver.url_dir = Some(dir.path().to_owned());
    let watched = dir.path().to_owned();
    let watcher = std::thread::spawn(move || {
        let count = || std::fs::read_dir(&watched).unwrap().count();
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        let mut appeared = false;
        while std::time::Instant::now() < deadline {
            match (appeared, count()) {
                (false, 0) => {}
                (false, _) => appeared = true,
                (true, 0) => return true,
                (true, _) => {}
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        false
    });
    let result = solver.solve("server-token", &["captcha".into()], Duration::from_secs(16));
    assert!(result.is_err());
    assert!(
        watcher.join().unwrap(),
        "the URL file must appear, then go away while the window is still open"
    );
}

#[test]
fn bridge_accepts_only_the_captcha_origin() {
    let Some(result) = solve("hv_frames.html", TEST_TIMEOUT) else {
        return;
    };
    assert_eq!(result, token());
}

#[test]
fn source_path_only_in_debug() {
    if cfg!(debug_assertions) {
        assert_eq!(source_path(), Some(manifest_path("qml/captcha.qml")));
    } else {
        assert_eq!(source_path(), None);
    }
}
