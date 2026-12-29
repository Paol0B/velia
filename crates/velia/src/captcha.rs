//! The CAPTCHA window of the app: `captcha.qml` of `velia-captcha` in a
//! child process of its own, shown by this program (`velia
//! --captcha-window`), so no separate `qml` program is needed. The child
//! has no object of the app and no session bus; its page may be only on the
//! CAPTCHA host, and the token comes back on its stderr with the run's
//! nonce (see `velia_captcha`).
//!
//! The QML file: `VELIA_CAPTCHA_QML`, then
//! `<exe dir>/../share/velia/captcha.qml`, then, in debug builds only, the
//! source tree.

use velia_captcha::{QmlCaptchaSolver, Runtime};
pub use velia_client::captcha::{WindowSolver, failure};

/// The argument that makes this program the CAPTCHA window.
pub const WINDOW_ARG: &str = "--captcha-window";

/// The real CAPTCHA window.
pub fn solver() -> WindowSolver {
    WindowSolver::new(|| {
        let program =
            std::env::current_exe().map_err(|e| format!("cannot find this program: {e}"))?;
        let runtime = Runtime {
            program,
            args: vec![WINDOW_ARG.into()],
        };
        Ok((QmlCaptchaSolver::locate()?, runtime))
    })
}
