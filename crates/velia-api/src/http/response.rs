use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::error::{ApiError, Error, HvChallenge};

const SUCCESS_CODES: [u64; 2] = [1000, 1001];

const HUMAN_VERIFICATION_REQUIRED: u32 = 9001;

const HUMAN_VERIFICATION_INVALID: u32 = 12087;

/// The fields of a Proton reply that every call reads. Anything else in the
/// body is skipped without building a tree, so a 10 MB server list costs no
/// more than a scan.
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Envelope {
    code: Option<u64>,
    error: Option<Value>,
    details: Option<Value>,
}

/// Decodes a Proton reply. Success is a 2xx status with `Code` 1000 or 1001;
/// anything else is an [`ApiError`], or a human verification request. The
/// typed reply is read straight from the bytes.
pub(super) fn interpret_response<T: DeserializeOwned>(
    status: u16,
    body: &[u8],
) -> Result<T, Error> {
    check_response(status, body)?;
    serde_json::from_slice(body)
        .map_err(|e| Error::Protocol(format!("unexpected reply body (HTTP {status}): {e}")))
}

/// The verdict of [`interpret_response`] without the typed body.
pub(super) fn check_response(status: u16, body: &[u8]) -> Result<(), Error> {
    let envelope: Option<Envelope> = serde_json::from_slice(body).ok();
    let code = envelope.as_ref().and_then(|e| e.code);

    if (200..300).contains(&status) {
        match code {
            Some(code) if SUCCESS_CODES.contains(&code) => return Ok(()),
            Some(_) => {}
            None => {
                return Err(Error::Protocol(format!(
                    "HTTP {status} reply without a Proton Code"
                )));
            }
        }
    }

    let (message, details) = match envelope {
        Some(e) => (
            e.error.as_ref().and_then(Value::as_str).map(str::to_owned),
            e.details,
        ),
        None => (None, None),
    };
    let api = ApiError {
        http_status: status,
        code: code.and_then(|c| u32::try_from(c).ok()),
        message,
        details,
    };
    match human_verification(&api) {
        Some(challenge) => Err(Error::HumanVerificationRequired(challenge)),
        None => Err(Error::Api(api)),
    }
}

/// 422 with code 9001, or code 12087 with any status, as python-proton-core
/// does. Without a token in `Details` there is nothing to solve.
fn human_verification(api: &ApiError) -> Option<HvChallenge> {
    let code = match api.code {
        Some(HUMAN_VERIFICATION_REQUIRED) if api.http_status == 422 => HUMAN_VERIFICATION_REQUIRED,
        Some(HUMAN_VERIFICATION_INVALID) => HUMAN_VERIFICATION_INVALID,
        _ => return None,
    };
    let details = api.details.as_ref()?;
    let token = details.get("HumanVerificationToken")?.as_str()?.to_owned();
    // win-app reads `HumanVerificationMethods`, python-proton-core `Methods`.
    let methods = details
        .get("HumanVerificationMethods")
        .or_else(|| details.get("Methods"))
        .and_then(Value::as_array)
        .map(|methods| {
            methods
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let web_url = details
        .get("WebUrl")
        .and_then(Value::as_str)
        .map(str::to_owned);
    Some(HvChallenge {
        code,
        token,
        methods,
        web_url,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn hv_body(code: u32) -> Vec<u8> {
        json!({
            "Code": code,
            "Error": "Human verification required",
            "Details": {
                "HumanVerificationToken": "abc",
                "HumanVerificationMethods": ["captcha"],
                "WebUrl": "https://verify.proton.me/?methods=captcha&token=abc"
            }
        })
        .to_string()
        .into_bytes()
    }

    fn assert_human_verification(err: Error, code: u32) {
        let Error::HumanVerificationRequired(challenge) = err else {
            panic!("expected human verification, got {err}");
        };
        assert_eq!(challenge.code, code);
        assert_eq!(challenge.token, "abc");
        assert_eq!(challenge.methods, vec!["captcha".to_string()]);
        assert_eq!(
            challenge.web_url.as_deref(),
            Some("https://verify.proton.me/?methods=captcha&token=abc")
        );
    }

    #[test]
    fn code_9001_requires_human_verification() {
        let err = interpret_response::<Value>(422, &hv_body(9001)).unwrap_err();
        assert_human_verification(err, 9001);
    }

    #[test]
    fn code_12087_requires_human_verification() {
        let err = interpret_response::<Value>(422, &hv_body(12087)).unwrap_err();
        assert_human_verification(err, 12087);
    }

    #[test]
    fn human_verification_without_token_stays_api_error() {
        let body = json!({"Code": 9001, "Error": "Human verification required"}).to_string();
        let err = interpret_response::<Value>(422, body.as_bytes()).unwrap_err();
        assert!(
            matches!(
                err,
                Error::Api(ApiError {
                    http_status: 422,
                    code: Some(9001),
                    ..
                })
            ),
            "{err}"
        );
    }

    #[test]
    fn success_body_is_deserialized() {
        let body = json!({"Code": 1000, "Value": 7}).to_string();
        let v: Value = interpret_response(200, body.as_bytes()).unwrap();
        assert_eq!(v["Value"], 7);

        let body = json!({"Code": 1001, "Responses": []}).to_string();
        let v: Value = interpret_response(200, body.as_bytes()).unwrap();
        assert_eq!(v["Code"], 1001);
    }

    #[test]
    fn error_body_fields_are_parsed() {
        let body = json!({
            "Code": 2001,
            "Error": "Invalid input",
            "Details": {"Field": "Username"}
        })
        .to_string();
        let err = interpret_response::<Value>(422, body.as_bytes()).unwrap_err();
        let Error::Api(api) = err else {
            panic!("expected Api error, got {err}");
        };
        assert_eq!(
            api,
            ApiError {
                http_status: 422,
                code: Some(2001),
                message: Some("Invalid input".into()),
                details: Some(json!({"Field": "Username"})),
            }
        );
    }

    #[test]
    fn code_is_found_after_a_large_array() {
        let filler = vec!["{\"ID\":\"x\",\"Name\":\"IT#1\"}"; 50_000].join(",");
        let body = format!("{{\"LogicalServers\":[{filler}],\"Code\":1000}}");
        assert!(body.len() > 1_000_000);
        check_response(200, body.as_bytes()).unwrap();

        let body = format!("{{\"LogicalServers\":[{filler}],\"Code\":2000}}");
        let err = check_response(200, body.as_bytes()).unwrap_err();
        assert!(
            matches!(
                err,
                Error::Api(ApiError {
                    code: Some(2000),
                    ..
                })
            ),
            "{err}"
        );
    }

    #[test]
    fn http_200_with_error_code_is_api_error() {
        let body = json!({"Code": 2001, "Error": "Invalid input"}).to_string();
        let err = interpret_response::<Value>(200, body.as_bytes()).unwrap_err();
        assert!(
            matches!(
                err,
                Error::Api(ApiError {
                    http_status: 200,
                    code: Some(2001),
                    ..
                })
            ),
            "{err}"
        );
    }

    #[test]
    fn non_json_error_body_gives_bare_api_error() {
        let err = interpret_response::<Value>(503, b"").unwrap_err();
        let Error::Api(api) = err else {
            panic!("expected Api error, got {err}");
        };
        assert_eq!(
            api,
            ApiError {
                http_status: 503,
                code: None,
                message: None,
                details: None,
            }
        );
    }

    #[test]
    fn success_without_code_is_protocol_error() {
        let err = interpret_response::<Value>(200, b"{}").unwrap_err();
        assert!(matches!(err, Error::Protocol(_)), "{err}");
        let err = interpret_response::<Value>(200, b"not json").unwrap_err();
        assert!(matches!(err, Error::Protocol(_)), "{err}");
    }
}
