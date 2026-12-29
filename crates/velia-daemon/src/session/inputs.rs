use std::collections::HashMap;
use std::os::fd::OwnedFd;
use std::time::Duration;
use tokio::io::AsyncReadExt;

use secrecy::{ExposeSecret, SecretString};
use tokio::net::unix::pipe;
use velia_api::{Error, Verdict, classify};
use velia_dbus::{DaemonError, keys};
use zbus::OwnedVariant;
use zeroize::Zeroizing;

use super::login::HumanVerification;

const PASSWORD_MAX_LEN: usize = 1024;

/// Longest username and second factor code, in bytes.
const USERNAME_MAX_LEN: usize = 256;

pub(super) const CODE_MAX_LEN: usize = 256;

/// How long the writer of the password pipe has to close it.
const PASSWORD_WAIT: Duration = Duration::from_secs(5);

/// API code of a wrong password or second factor code.
pub(super) const WRONG_CREDENTIALS_CODE: u32 = 8002;

/// Bits of `2FA.Enabled`.
const TWO_FACTOR_TOTP: u32 = 1;
const TWO_FACTOR_FIDO2: u32 = 2;
const METHOD_TOTP: &str = "totp";
const METHOD_FIDO2: &str = "fido2";

pub(super) const HUMAN_VERIFICATION_CAPTCHA: &str = "captcha";

pub(super) fn api_code(err: &Error) -> Option<u32> {
    err.api().and_then(|api| api.code)
}

pub(super) fn login_failure(err: &Error) -> DaemonError {
    if api_code(err) == Some(WRONG_CREDENTIALS_CODE) {
        tracing::info!("login refused: wrong username or password");
        return DaemonError::WrongCredentials("the username or the password is wrong".into());
    }
    api_failure("login", err)
}

/// The D-Bus error of a failed API step. A refused client is logged as an
/// error with its code only.
pub(super) fn api_failure(step: &str, err: &Error) -> DaemonError {
    if let Verdict::Rejected { .. } = classify(err) {
        let code = api_code(err).map_or_else(|| "unknown".to_string(), |c| c.to_string());
        tracing::error!("Proton refuses this client: API code {code}");
        return DaemonError::ClientRejected(format!(
            "Proton refuses this version of Velia (API code {code}): an update may be needed"
        ));
    }
    tracing::warn!("{step} failed: {err}");
    match err {
        Error::Network(_) | Error::Tls(_) => DaemonError::Network(err.to_string()),
        Error::Srp(_) | Error::Protocol(_) => DaemonError::Protocol(err.to_string()),
        _ => DaemonError::Api(err.to_string()),
    }
}

pub(super) fn check_username(username: &str) -> Result<(), DaemonError> {
    if username.is_empty()
        || username.len() > USERNAME_MAX_LEN
        || username.chars().any(char::is_control)
    {
        return Err(DaemonError::InvalidArguments(
            "username: empty, longer than 256 bytes or with control characters".into(),
        ));
    }
    Ok(())
}

/// The `Login` options: both human verification keys or none, of type
/// `captcha`. Any other key is refused.
pub(super) fn human_verification(
    mut options: HashMap<String, OwnedVariant>,
) -> Result<Option<HumanVerification>, DaemonError> {
    let invalid = |why: &str| DaemonError::InvalidArguments(format!("options: {why}"));
    let token = options.remove(keys::HUMAN_VERIFICATION_TOKEN);
    let kind = options.remove(keys::HUMAN_VERIFICATION_TYPE);
    if !options.is_empty() {
        return Err(invalid("unknown option"));
    }
    let (token, kind) = match (token, kind) {
        (None, None) => return Ok(None),
        (Some(token), Some(kind)) => (token, kind),
        _ => {
            return Err(invalid(
                "HumanVerificationToken and HumanVerificationType go together",
            ));
        }
    };
    let kind =
        String::try_from(kind).map_err(|_| invalid("HumanVerificationType is not a string"))?;
    if kind != HUMAN_VERIFICATION_CAPTCHA {
        return Err(invalid("HumanVerificationType must be captcha"));
    }
    let token = SecretString::from(
        String::try_from(token).map_err(|_| invalid("HumanVerificationToken is not a string"))?,
    );
    if token.expose_secret().is_empty() {
        return Err(invalid("HumanVerificationToken is empty"));
    }
    Ok(Some(HumanVerification { token }))
}

/// The second factors of `2FA.Enabled`. The `twofactor` scope without a
/// known factor, or without the `2FA` object, offers TOTP.
pub(super) fn two_factor_methods(enabled: u32) -> Vec<&'static str> {
    let mut methods = Vec::new();
    if enabled & TWO_FACTOR_TOTP != 0 {
        methods.push(METHOD_TOTP);
    }
    if enabled & TWO_FACTOR_FIDO2 != 0 {
        methods.push(METHOD_FIDO2);
    }
    if methods.is_empty() {
        methods.push(METHOD_TOTP);
    }
    methods
}

/// Reads the password from the read end of a pipe: at most 1024 bytes of
/// UTF-8, until the writer closes it, within 5 s.
pub(super) async fn read_password(fd: OwnedFd) -> Result<SecretString, DaemonError> {
    let invalid = |why: &str| DaemonError::InvalidArguments(format!("password: {why}"));
    let mut pipe =
        pipe::Receiver::from_owned_fd(fd).map_err(|_| invalid("not the read end of a pipe"))?;
    let mut buffer = Zeroizing::new(vec![0u8; PASSWORD_MAX_LEN + 1]);
    let len =
        match tokio::time::timeout(PASSWORD_WAIT, read_until_end(&mut pipe, &mut buffer)).await {
            Ok(Ok(len)) => len,
            Ok(Err(_)) => return Err(invalid("cannot read the pipe")),
            Err(_) => return Err(invalid("the pipe was not closed within 5 s")),
        };
    if len == 0 {
        return Err(invalid("empty"));
    }
    if len > PASSWORD_MAX_LEN {
        return Err(invalid("longer than 1024 bytes"));
    }
    let password = std::str::from_utf8(&buffer[..len]).map_err(|_| invalid("not UTF-8"))?;
    Ok(SecretString::from(password))
}

/// Reads until end of file or until `buffer` is full; the bytes read.
async fn read_until_end(pipe: &mut pipe::Receiver, buffer: &mut [u8]) -> std::io::Result<usize> {
    let mut len = 0;
    while len < buffer.len() {
        let read = pipe.read(&mut buffer[len..]).await?;
        if read == 0 {
            break;
        }
        len += read;
    }
    Ok(len)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_factor_methods_follow_the_enabled_bits() {
        assert_eq!(two_factor_methods(0), ["totp"]);
        assert_eq!(two_factor_methods(1), ["totp"]);
        assert_eq!(two_factor_methods(2), ["fido2"]);
        assert_eq!(two_factor_methods(3), ["totp", "fido2"]);
    }

    #[test]
    fn usernames_without_control_characters() {
        assert!(check_username("someone@example.org").is_ok());
        assert!(check_username("Ünïcödé").is_ok());
        assert!(check_username(&"a".repeat(256)).is_ok());
        assert!(check_username(&"a".repeat(257)).is_err());
        for bad in ["", "a\tb", "a\u{0}", "a\u{7f}", "a\u{85}"] {
            assert!(check_username(bad).is_err(), "{bad:?}");
        }
    }
}
