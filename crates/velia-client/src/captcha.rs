//! The CAPTCHA window of a login, in a child process of the frontend: the
//! child has no object of the app and no session bus; its page may be only
//! on the CAPTCHA host, and the token comes back on its stderr with the
//! run's nonce (see `velia_captcha`). The frontend says which program shows
//! the window.

use std::sync::{Arc, Mutex, PoisonError};

use secrecy::SecretString;
use velia_captcha::{
    CANCELLED, CLOSED, Canceller, LOAD_FAILED, QmlCaptchaSolver, Runtime, SOLVE_TIMEOUT, TIMED_OUT,
};

use crate::client::{CaptchaFailure, CaptchaSolver};

/// The solver and the program that shows its window, or why there is none.
pub type Window = fn() -> Result<(QmlCaptchaSolver, Runtime), String>;

/// The real CAPTCHA window.
pub struct WindowSolver {
    window: Window,
    /// The solve in progress.
    current: Mutex<Option<Arc<Canceller>>>,
}

impl WindowSolver {
    pub fn new(window: Window) -> Self {
        Self {
            window,
            current: Mutex::new(None),
        }
    }
}

/// What a solve's error means for the login.
pub fn failure(error: String) -> CaptchaFailure {
    if error == CLOSED || error == TIMED_OUT || error == CANCELLED {
        CaptchaFailure::NotCompleted
    } else if error.starts_with(LOAD_FAILED) {
        CaptchaFailure::NotLoaded
    } else {
        CaptchaFailure::CouldNotOpen(error)
    }
}

impl CaptchaSolver for WindowSolver {
    fn solve(&self, token: &str, methods: &[String]) -> Result<SecretString, CaptchaFailure> {
        let (solver, runtime) = (self.window)().map_err(CaptchaFailure::CouldNotOpen)?;
        let cancel = Arc::new(Canceller::default());
        *self.current.lock().unwrap_or_else(PoisonError::into_inner) = Some(cancel.clone());
        let result = solver.solve_in(&runtime, token, methods, SOLVE_TIMEOUT, &cancel);
        self.current
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        result.map_err(failure)
    }

    fn cancel(&self) {
        if let Some(cancel) = self
            .current
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            cancel.cancel();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closed_timed_out_and_cancelled_are_not_completed() {
        for error in [CLOSED, TIMED_OUT, CANCELLED] {
            assert_eq!(failure(error.into()), CaptchaFailure::NotCompleted);
        }
        assert_eq!(
            failure("cannot start the qml runtime: x".into()),
            CaptchaFailure::CouldNotOpen("cannot start the qml runtime: x".into())
        );
        assert_eq!(
            failure(format!("{LOAD_FAILED} (-105)")),
            CaptchaFailure::NotLoaded
        );
    }
}
