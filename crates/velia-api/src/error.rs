//! Errors of the API client and the client-identity verdict derived from them.

use std::fmt;

/// API codes that mean Proton refuses this client or its version.
///
/// - 5001: ProtonMail/go-proton-api (MIT, used by Proton Mail Bridge), commit
///   79fbe0626d9b737a5a2b447e1f66e4bee4717763, `response.go` line 25
///   (`AppVersionMissingCode = 5001`). Velia always sends `x-pm-appversion`,
///   so 5001 means the value was refused.
/// - 5003, 5005: ProtonVPN/win-app, commit
///   bd8380fe92c2b07f07ee6e48858307f12780fcb9,
///   `src/Api/ProtonVPN.Api.Contracts/ResponseCodes.cs` lines 28-29
///   (`OUTDATED_APP_RESPONSE = 5003`, `OUTDATED_API_RESPONSE = 5005`), used by
///   `src/Api/ProtonVPN.Api/Handlers/OutdatedAppHandler.cs` to force the
///   "client outdated" flow.
///
/// 5002 appears in neither source, so it is not
/// listed: it falls under [`APP_VERSION_FAMILY`].
pub const APP_REJECTION_CODES: &[u32] = &[5001, 5003, 5005];

/// The 5000-5099 range where the app-version codes above live. Other codes in
/// it prove nothing, but they are not ordinary errors either.
const APP_VERSION_FAMILY: std::ops::RangeInclusive<u32> = 5000..=5099;

/// Added to the reason of an undecided verdict on an [`APP_VERSION_FAMILY`] code.
pub const APP_VERSION_FAMILY_HINT: &str =
    "app-version family code, do not retry; send this report for review";

/// An API reply that is not a success: HTTP status plus the Proton error body
/// `{"Code": n, "Error": "...", "Details": {...}}`.
#[derive(Clone, PartialEq)]
pub struct ApiError {
    pub http_status: u16,
    pub code: Option<u32>,
    pub message: Option<String>,
    pub details: Option<serde_json::Value>,
}

/// `Details` may carry a human verification token, so only the names of its
/// keys are printed.
impl fmt::Debug for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let detail_keys = self.details.as_ref().map(|details| match details {
            serde_json::Value::Object(map) => map.keys().map(String::as_str).collect(),
            _ => Vec::new(),
        });
        f.debug_struct("ApiError")
            .field("http_status", &self.http_status)
            .field("code", &self.code)
            .field("message", &self.message)
            .field("detail_keys", &detail_keys)
            .finish()
    }
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HTTP {}", self.http_status)?;
        if let Some(code) = self.code {
            write!(f, ", code {code}")?;
        }
        if let Some(message) = &self.message {
            write!(f, ": {message}")?;
        }
        Ok(())
    }
}

/// A human verification (CAPTCHA) request: HTTP 422 with code 9001, or code 12087.
#[derive(Clone, PartialEq, Eq)]
pub struct HvChallenge {
    /// The API code that asked for it: 9001 or 12087.
    pub code: u32,
    pub token: String,
    pub methods: Vec<String>,
    pub web_url: Option<String>,
}

/// The token is never printed, and the web URL carries it too.
impl fmt::Debug for HvChallenge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HvChallenge")
            .field("code", &self.code)
            .field("token", &"[REDACTED]")
            .field("methods", &self.methods)
            .field("web_url", &self.web_url.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum Error {
    #[error("API error: {0}")]
    Api(ApiError),
    #[error("human verification required (methods: {})", .0.methods.join(", "))]
    HumanVerificationRequired(HvChallenge),
    /// TLS failure, including a server key that is not pinned (`pin mismatch`).
    #[error("TLS error: {0}")]
    Tls(String),
    #[error("network error: {0}")]
    Network(String),
    #[error("SRP error: {0}")]
    Srp(String),
    #[error("protocol error: {0}")]
    Protocol(String),
    /// The server asked to wait longer than the client waits before a retry.
    #[error(
        "API error: {api}; the server asks to wait {retry_after_secs} s before a retry, \
         longer than this client waits"
    )]
    RetryAfterTooLong {
        api: ApiError,
        retry_after_secs: u64,
    },
    /// The server refused to renew the session: it is cleared and a new
    /// login is needed.
    #[error("the session has expired: log in again")]
    SessionExpired,
    /// The operating system's random source failed.
    #[error("random source error: {0}")]
    Random(String),
    /// The kill switch blocks the network and the alternative route is off,
    /// so the API names cannot be resolved with DNS-over-HTTPS:
    /// nothing was sent.
    #[error(
        "blocked by the kill switch: while it blocks, the API is reached only with the \
         AlternativeRouting setting on"
    )]
    KillSwitchBlocked,
}

impl Error {
    /// The API reply behind the error, if there is one.
    pub fn api(&self) -> Option<&ApiError> {
        match self {
            Error::Api(api) | Error::RetryAfterTooLong { api, .. } => Some(api),
            _ => None,
        }
    }
}

/// Whether Proton accepts Velia's identity, as far as an exchange can tell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Accepted,
    Rejected { reason: String },
    Undecided { reason: String },
}

/// Maps an error to a verdict: only the codes in [`APP_REJECTION_CODES`] say
/// that the identity is refused. Every other error proves nothing either way;
/// another code in 5000-5099 gets [`APP_VERSION_FAMILY_HINT`] in the reason.
pub fn classify(err: &Error) -> Verdict {
    match err.api() {
        Some(api) if api.code.is_some_and(|c| APP_REJECTION_CODES.contains(&c)) => {
            Verdict::Rejected {
                reason: format!("the API refused the client: {api}"),
            }
        }
        Some(api) if api.code.is_some_and(|c| APP_VERSION_FAMILY.contains(&c)) => {
            Verdict::Undecided {
                reason: format!("{err} ({APP_VERSION_FAMILY_HINT})"),
            }
        }
        _ => Verdict::Undecided {
            reason: err.to_string(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_version_codes_are_rejection() {
        for code in APP_REJECTION_CODES {
            let e = Error::Api(ApiError {
                http_status: 400,
                code: Some(*code),
                message: None,
                details: None,
            });
            assert!(matches!(classify(&e), Verdict::Rejected { .. }));
        }
    }

    #[test]
    fn captcha_wrong_password_and_network_are_undecided() {
        let hv = Error::HumanVerificationRequired(HvChallenge {
            code: 9001,
            token: "t".into(),
            methods: vec!["captcha".into()],
            web_url: None,
        });
        let bad_pw = Error::Api(ApiError {
            http_status: 422,
            code: Some(8002),
            message: None,
            details: None,
        });
        let net = Error::Network("timeout".into());
        for e in [hv, bad_pw, net] {
            assert!(matches!(classify(&e), Verdict::Undecided { .. }));
        }
    }

    #[test]
    fn other_errors_are_undecided() {
        let other_code = Error::Api(ApiError {
            http_status: 422,
            code: Some(2001),
            message: Some("Invalid input".into()),
            details: None,
        });
        let no_code = Error::Api(ApiError {
            http_status: 503,
            code: None,
            message: None,
            details: None,
        });
        let tls = Error::Tls("pin mismatch".into());
        for e in [other_code, no_code, tls] {
            assert!(matches!(classify(&e), Verdict::Undecided { .. }));
        }
    }

    fn api_code(code: u32) -> Error {
        Error::Api(ApiError {
            http_status: 400,
            code: Some(code),
            message: Some("Some message".into()),
            details: None,
        })
    }

    #[test]
    fn app_version_missing_is_rejection() {
        assert!(APP_REJECTION_CODES.contains(&5001));
        assert!(matches!(
            classify(&api_code(5001)),
            Verdict::Rejected { .. }
        ));
    }

    #[test]
    fn other_app_version_family_codes_are_undecided_with_a_hint() {
        for code in [5000, 5002, 5004, 5099] {
            let Verdict::Undecided { reason } = classify(&api_code(code)) else {
                panic!("expected Undecided for {code}");
            };
            assert!(reason.contains(&code.to_string()), "{reason}");
            assert!(reason.contains(APP_VERSION_FAMILY_HINT), "{reason}");
        }
        for code in [4999, 5100, 8002] {
            let Verdict::Undecided { reason } = classify(&api_code(code)) else {
                panic!("expected Undecided for {code}");
            };
            assert!(!reason.contains(APP_VERSION_FAMILY_HINT), "{reason}");
        }
    }

    #[test]
    fn long_retry_after_is_undecided_with_the_wait_unless_the_code_rejects() {
        let too_long = |code| Error::RetryAfterTooLong {
            api: ApiError {
                http_status: 503,
                code: Some(code),
                message: None,
                details: None,
            },
            retry_after_secs: 3600,
        };
        let Verdict::Undecided { reason } = classify(&too_long(2028)) else {
            panic!("expected Undecided");
        };
        assert!(reason.contains("3600 s"), "{reason}");
        assert!(matches!(
            classify(&too_long(5003)),
            Verdict::Rejected { .. }
        ));
        assert_eq!(too_long(2028).api().and_then(|api| api.code), Some(2028));
    }

    #[test]
    fn rejection_reason_names_the_code() {
        let e = Error::Api(ApiError {
            http_status: 400,
            code: Some(5003),
            message: Some("App version outdated".into()),
            details: None,
        });
        let Verdict::Rejected { reason } = classify(&e) else {
            panic!("expected Rejected");
        };
        assert!(reason.contains("5003"), "{reason}");
        assert!(reason.contains("App version outdated"), "{reason}");
    }

    #[test]
    fn api_error_debug_hides_details() {
        let api = ApiError {
            http_status: 422,
            code: Some(9001),
            message: Some("Human verification required".into()),
            details: Some(serde_json::json!({
                "HumanVerificationToken": "hv-secret-token",
                "HumanVerificationMethods": ["captcha"],
                "WebUrl": "https://verify.proton.me/?token=hv-secret-token"
            })),
        };
        let debug = format!("{api:?}");
        assert!(!debug.contains("hv-secret-token"), "{debug}");
        assert!(!debug.contains("captcha"), "{debug}");
        assert!(debug.contains("HumanVerificationToken"), "{debug}");
        assert!(debug.contains("9001"), "{debug}");
        let debug = format!("{:?}", Error::Api(api));
        assert!(!debug.contains("hv-secret-token"), "{debug}");
    }

    #[test]
    fn human_verification_token_is_not_printed() {
        let e = Error::HumanVerificationRequired(HvChallenge {
            code: 9001,
            token: "hv-secret-token".into(),
            methods: vec!["captcha".into()],
            web_url: Some("https://verify.proton.me/?token=hv-secret-token".into()),
        });
        let debug = format!("{e:?}");
        let display = e.to_string();
        assert!(!debug.contains("hv-secret-token"), "{debug}");
        assert!(!display.contains("hv-secret-token"), "{display}");
        assert!(display.contains("captcha"), "{display}");
    }
}
