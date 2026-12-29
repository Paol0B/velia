use std::collections::HashMap;
use std::os::fd::OwnedFd;
use std::sync::Arc;
use std::time::Duration;

use secrecy::{ExposeSecret, SecretString};
use velia_api::keys::VpnKeys;
use velia_api::{ApiClient, Error, auth, vpn};
use velia_dbus::{DaemonError, keys, login_result};
use zbus::{OwnedVariant, Variant};
use zeroize::Zeroizing;

use super::inputs::{
    CODE_MAX_LEN, HUMAN_VERIFICATION_CAPTCHA, WRONG_CREDENTIALS_CODE, api_code, api_failure,
    check_username, human_verification, login_failure, read_password, two_factor_methods,
};
use super::logout::{end_dropped_session, session_expired};
use super::{Account, AccountInfo, Details, Phase, Reply, publish, publish_ready, run_to_end};
use crate::Daemon;

const ACCOUNT_RETRY_FIRST: Duration = Duration::from_secs(60);
const ACCOUNT_RETRY_LAST: Duration = Duration::from_secs(60 * 60);

pub(super) fn login_refusal(phase: &Phase) -> Result<(), DaemonError> {
    match phase {
        Phase::LoginQueued | Phase::LoggingIn | Phase::SubmittingTotp => {
            Err(DaemonError::InvalidState("a login is running".into()))
        }
        Phase::LoggedIn(_) => Err(DaemonError::InvalidState(
            "already logged in: log out first".into(),
        )),
        Phase::LoggedOut | Phase::Restoring { .. } | Phase::TwoFactor { .. } => Ok(()),
    }
}

/// The reply of a login that a logout cancelled.
pub(super) fn login_cancelled() -> DaemonError {
    DaemonError::InvalidState("a logout cancelled the login".into())
}

/// A solved human verification, sent with the repeated login.
pub(super) struct HumanVerification {
    pub(super) token: SecretString,
}

/// `Login`. The arguments, the password included, are checked before
/// anything changes: a bad call leaves a pending second factor as it is. A
/// `Logout` cancels the login until it sends its first request.
pub(crate) async fn login(
    daemon: Arc<Daemon>,
    username: String,
    password: OwnedFd,
    options: HashMap<String, OwnedVariant>,
) -> Result<Reply, DaemonError> {
    check_username(&username)?;
    let verification = human_verification(options)?;
    run_to_end(async move {
        // Every later `Logout` cancels this login.
        let mut logouts = daemon.session.logouts.subscribe();
        // Refused before the password is read when no login may start.
        daemon.session.login_allowed()?;
        // Under an active kill switch the API exception is renewed by
        // the first `Apply` at start; a login waits for it.
        crate::protection::started(&daemon).await;
        let password = tokio::select! {
            password = read_password(password) => password?,
            _ = logouts.changed() => return Err(login_cancelled()),
        };
        let (epoch, dropped) = daemon.session.begin_login(&daemon.api, &logouts)?;
        publish(&daemon).await;
        if let Some(tokens) = dropped {
            // The session that waited for its second factor.
            tokio::spawn(end_dropped_session(
                Arc::clone(&daemon),
                tokens,
                "the session that waited for a second factor",
            ));
        }
        let _steps = tokio::select! {
            steps = daemon.session.steps.lock() => steps,
            // Nothing was sent: the login stops here.
            _ = logouts.changed() => return Err(login_cancelled()),
        };
        daemon.session.begin_login_step(epoch)?;
        login_steps(&daemon, epoch, username, password, verification).await
    })
    .await
}

/// The API part of `Login`, under `steps`.
async fn login_steps(
    daemon: &Arc<Daemon>,
    epoch: u64,
    username: String,
    password: SecretString,
    verification: Option<HumanVerification>,
) -> Result<Reply, DaemonError> {
    let api = &daemon.api;
    if let Some(verification) = &verification {
        api.set_human_verification(
            verification.token.expose_secret().to_owned(),
            HUMAN_VERIFICATION_CAPTCHA.to_owned(),
        );
    }
    let result = srp_login(api, &username, password).await;
    api.clear_human_verification();

    match result {
        Ok(session) if auth::needs_two_factor(&session) => {
            let methods = two_factor_methods(session.two_factor_enabled);
            daemon.session.set_phase(
                epoch,
                Phase::TwoFactor {
                    account_name: username,
                },
            );
            publish(daemon).await;
            tracing::info!("login: a second factor is due ({})", methods.join(", "));
            Ok((
                login_result::TWO_FACTOR_REQUIRED,
                HashMap::from([(keys::METHODS, Variant::from(methods))]),
            ))
        }
        Ok(_) => {
            finish_login(daemon, epoch, username).await?;
            Ok((login_result::LOGGED_IN, Details::new()))
        }
        Err(Error::HumanVerificationRequired(challenge)) => {
            daemon.session.set_phase(epoch, Phase::LoggedOut);
            publish(daemon).await;
            tracing::info!(
                "login: human verification required ({})",
                challenge.methods.join(", ")
            );
            Ok((
                login_result::HUMAN_VERIFICATION_REQUIRED,
                HashMap::from([
                    (keys::TOKEN, Variant::from(challenge.token)),
                    (keys::METHODS, Variant::from(challenge.methods)),
                ]),
            ))
        }
        Err(e) => {
            daemon.session.set_phase(epoch, Phase::LoggedOut);
            publish(daemon).await;
            Err(login_failure(&e))
        }
    }
}

/// [`auth::login`], with the SRP proofs computed off the runtime threads.
async fn srp_login(
    api: &ApiClient,
    username: &str,
    password: SecretString,
) -> Result<auth::Session, Error> {
    let info = auth::login_info(api, username).await?;
    let user = username.to_owned();
    let proofs = tokio::task::spawn_blocking(move || auth::prove(&info, &user, &password))
        .await
        .map_err(|e| Error::Srp(format!("the proof computation failed: {e}")))??;
    auth::login_with_proofs(api, username, proofs).await
}

/// `SubmitTotp`.
pub(crate) async fn submit_totp(daemon: Arc<Daemon>, code: String) -> Result<Reply, DaemonError> {
    let code = Zeroizing::new(code);
    if code.is_empty() || code.len() > CODE_MAX_LEN || code.chars().any(char::is_control) {
        return Err(DaemonError::InvalidArguments(
            "code: empty, longer than 256 bytes or with control characters".into(),
        ));
    }
    run_to_end(totp_steps(daemon, code)).await
}

async fn totp_steps(daemon: Arc<Daemon>, code: Zeroizing<String>) -> Result<Reply, DaemonError> {
    let (epoch, account_name) = daemon.session.begin_totp()?;
    let _steps = daemon.session.steps.lock().await;
    if !daemon.session.is_current(epoch) {
        return Err(login_cancelled());
    }
    match auth::submit_totp(&daemon.api, &code).await {
        Ok(_scopes) => {
            finish_login(&daemon, epoch, account_name).await?;
            Ok((login_result::LOGGED_IN, Details::new()))
        }
        Err(e) if api_code(&e) == Some(WRONG_CREDENTIALS_CODE) => {
            daemon.api.clear_session();
            daemon.session.set_phase(epoch, Phase::LoggedOut);
            publish(&daemon).await;
            tracing::info!("login refused: wrong second factor code");
            Err(DaemonError::WrongTwoFactorCode(
                "the code is wrong: log in again".into(),
            ))
        }
        Err(e @ Error::SessionExpired) => {
            daemon.session.set_phase(epoch, Phase::LoggedOut);
            publish(&daemon).await;
            Err(api_failure("second factor", &e))
        }
        Err(e) => {
            // The code may be sent again.
            daemon
                .session
                .set_phase(epoch, Phase::TwoFactor { account_name });
            publish(&daemon).await;
            Err(api_failure("second factor", &e))
        }
    }
}

/// The end of a login: a new VPN key pair, then `logged-in`. Saving the
/// session and reading the account go on in the background.
async fn finish_login(
    daemon: &Arc<Daemon>,
    epoch: u64,
    account_name: String,
) -> Result<(), DaemonError> {
    let keys = match VpnKeys::try_generate() {
        Ok(keys) => keys,
        Err(e) => {
            daemon.api.clear_session();
            daemon.session.set_phase(epoch, Phase::LoggedOut);
            publish(daemon).await;
            return Err(api_failure("key generation", &e));
        }
    };
    {
        let mut core = daemon.session.core();
        if core.epoch != epoch {
            return Err(login_cancelled());
        }
        core.phase = Phase::LoggedIn(Account {
            name: account_name,
            keys: Arc::new(keys),
            persistent: false,
        });
        daemon.session.phase_changed();
        daemon.session.set_logged_in(true);
        daemon.session.queue_save(&core, &daemon.api);
    }
    publish_ready(daemon).await;
    tokio::spawn(read_account(Arc::clone(daemon), epoch));
    tracing::info!("logged in");
    Ok(())
}

/// Reads the plan of the account, with a new try after 60 s, doubled up to
/// one hour, until it works or the session ends.
pub(super) async fn read_account(daemon: Arc<Daemon>, epoch: u64) {
    let mut logged_in = daemon.session.logged_in();
    let mut wait = ACCOUNT_RETRY_FIRST;
    while daemon.session.is_current(epoch) {
        match vpn::get_vpn_info(&daemon.api).await {
            Ok(info) => {
                let current = {
                    let core = daemon.session.core();
                    let current = core.epoch == epoch && matches!(core.phase, Phase::LoggedIn(_));
                    if current {
                        tracing::info!("VPN plan read: tier {}", info.max_tier);
                        daemon.session.set_account(Some(AccountInfo {
                            max_tier: info.max_tier,
                            plan_name: info.plan_name,
                        }));
                    }
                    current
                };
                if current {
                    // `MaxTier`.
                    publish(&daemon).await;
                }
                return;
            }
            Err(Error::SessionExpired) => {
                session_expired(&daemon).await;
                return;
            }
            Err(e) => tracing::warn!(
                "cannot read the VPN plan, next try in {} s: {e}",
                wait.as_secs()
            ),
        }
        tokio::select! {
            () = tokio::time::sleep(wait) => {}
            // The session ended.
            _ = logged_in.changed() => return,
        }
        wait = (wait * 2).min(ACCOUNT_RETRY_LAST);
    }
}
