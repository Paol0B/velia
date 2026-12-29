//! The probe: ping, login, second factor, VPN info, certificate, logout.

use secrecy::{ExposeSecret, SecretString};
use velia_api::auth::{self, Session};
use velia_api::keys::VpnKeys;
use velia_api::vpn::{self, CertificateFeatures};
use velia_api::{ApiClient, Error, HvChallenge, Method, Verdict, classify};

pub use crate::report::{ProbeReport, StepRecord};

/// Human verifications the probe solves before giving up.
const MAX_HV_ATTEMPTS: u32 = 2;
/// Wrong second-factor codes the probe accepts before giving up.
const MAX_TOTP_ATTEMPTS: u32 = 3;
/// Proton's code for a wrong password or second-factor code.
const BAD_CREDENTIALS: u32 = 8002;
/// Bit of `2FA.Enabled` for TOTP; 2 is a security key (FIDO2). Source:
/// ProtonMail/go-proton-api, commit 79fbe0626d9b737a5a2b447e1f66e4bee4717763,
/// `manager_auth_types.go` lines 74-80 (`HasTOTP`, `HasFIDO2`).
const TWO_FACTOR_TOTP: u32 = 1;

pub trait Prompter {
    fn username(&mut self) -> Result<String, String>;
    fn password(&mut self) -> Result<SecretString, String>;
    fn totp(&mut self) -> Result<String, String>;
    /// A short progress line for the user.
    fn progress(&mut self, line: &str);
}

/// Solves a human verification and returns the token and its type.
pub trait HvSolver {
    fn solve(&self, challenge: &HvChallenge) -> Result<(String, String), String>;
}

impl HvSolver for velia_captcha::QmlCaptchaSolver {
    fn solve(&self, challenge: &HvChallenge) -> Result<(String, String), String> {
        let token = self.solve(
            &challenge.token,
            &challenge.methods,
            velia_captcha::SOLVE_TIMEOUT,
        )?;
        Ok((
            token.expose_secret().to_owned(),
            velia_captcha::TOKEN_TYPE.into(),
        ))
    }
}

/// Solver used while no CAPTCHA window exists.
pub struct NoHvSolver;

impl HvSolver for NoHvSolver {
    fn solve(&self, _challenge: &HvChallenge) -> Result<(String, String), String> {
        Err("CAPTCHA window not available".into())
    }
}

/// The user name and password, refused when unreadable or empty so that no
/// login with a blank credential ever reaches the real account.
fn read_credentials(prompter: &mut dyn Prompter) -> Result<(String, SecretString), String> {
    let username = prompter
        .username()
        .map_err(|e| format!("cannot read the username: {e}"))?;
    if username.is_empty() {
        return Err("empty username".into());
    }
    let password = prompter
        .password()
        .map_err(|e| format!("cannot read the password: {e}"))?;
    if password.expose_secret().is_empty() {
        return Err("empty password".into());
    }
    Ok((username, password))
}

struct Probe {
    report: ProbeReport,
    logged_in: bool,
}

impl Probe {
    fn record_ok(&mut self, name: &'static str) {
        self.report.steps.push(StepRecord {
            name,
            http_status: None,
            code: None,
            ok: true,
        });
    }

    /// Records a human verification: the API code that asked for it and
    /// whether it was solved.
    fn record_human_verification(&mut self, code: u32, solved: bool) {
        self.report.steps.push(StepRecord {
            name: "human_verification",
            http_status: None,
            code: Some(code),
            ok: solved,
        });
    }

    /// Records a failed step and returns the verdict of its error.
    fn fail(&mut self, name: &'static str, err: &Error) -> Verdict {
        let (http_status, code) = match err.api() {
            Some(api) => (Some(api.http_status), api.code),
            None => (None, None),
        };
        self.report.steps.push(StepRecord {
            name,
            http_status,
            code,
            ok: false,
        });
        classify(err)
    }
}

/// Runs the whole probe. Whatever happens after the login, a logout is tried.
pub async fn run_probe(
    client: ApiClient,
    prompter: &mut dyn Prompter,
    hv: &dyn HvSolver,
) -> ProbeReport {
    let identity = client.identity();
    let mut probe = Probe {
        report: ProbeReport {
            verdict: Verdict::Undecided {
                reason: "the probe did not finish".into(),
            },
            app_version: identity.app_version.clone(),
            user_agent: identity.user_agent.clone(),
            steps: Vec::new(),
            max_tier: None,
            cert_expiration_time: None,
            cert_refresh_time: None,
            fingerprint_match: None,
        },
        logged_in: false,
    };

    probe.report.verdict = drive(&client, prompter, hv, &mut probe).await;

    if probe.logged_in {
        match auth::logout(&client).await {
            Ok(()) => probe.record_ok("logout"),
            Err(err) => {
                probe.fail("logout", &err);
            }
        }
    }
    probe.report
}

async fn drive(
    client: &ApiClient,
    prompter: &mut dyn Prompter,
    hv: &dyn HvSolver,
    probe: &mut Probe,
) -> Verdict {
    // Ask for the credentials first: with none, no request is sent at all.
    let credentials = match read_credentials(prompter) {
        Ok(credentials) => credentials,
        Err(reason) => return Verdict::Undecided { reason },
    };

    if let Err(err) = client
        .request::<serde_json::Value>(Method::GET, "/tests/ping", None)
        .await
    {
        return probe.fail("ping", &err);
    }
    probe.record_ok("ping");

    if let Err(verdict) = authenticate(client, prompter, hv, probe, credentials).await {
        return verdict;
    }

    match vpn::get_vpn_info(client).await {
        Ok(info) => {
            probe.report.max_tier = Some(info.max_tier);
            probe.record_ok("vpn_info");
        }
        Err(err) => return probe.fail("vpn_info", &err),
    }

    let keys = VpnKeys::generate();
    match vpn::request_certificate(client, &keys, &CertificateFeatures::default()).await {
        Ok(certificate) => {
            let matched = certificate.client_key_fingerprint == keys.fingerprint();
            probe.report.fingerprint_match = Some(matched);
            probe.report.cert_expiration_time = Some(certificate.expiration_time);
            probe.report.cert_refresh_time = Some(certificate.refresh_time);
            probe.record_ok("certificate");
            if matched {
                Verdict::Accepted
            } else {
                Verdict::Undecided {
                    reason: "the certificate was issued for another key".into(),
                }
            }
        }
        Err(err) => probe.fail("certificate", &err),
    }
}

/// Login and second factor, with the human verification and wrong-code retries.
async fn authenticate(
    client: &ApiClient,
    prompter: &mut dyn Prompter,
    hv: &dyn HvSolver,
    probe: &mut Probe,
    (username, password): (String, SecretString),
) -> Result<(), Verdict> {
    let mut hv_attempts = 0;
    let mut totp_attempts = 0;

    loop {
        let session: Session = match auth::login(client, &username, &password).await {
            Ok(session) => session,
            Err(Error::HumanVerificationRequired(challenge)) => {
                if hv_attempts >= MAX_HV_ATTEMPTS {
                    probe.record_human_verification(challenge.code, false);
                    return Err(Verdict::Undecided {
                        reason: "human verification was requested again after it was solved".into(),
                    });
                }
                hv_attempts += 1;
                prompter
                    .progress("Proton asks for a CAPTCHA: solve it in the window that opens now.");
                match hv.solve(&challenge) {
                    Ok((token, token_type)) => {
                        probe.record_human_verification(challenge.code, true);
                        client.set_human_verification(token, token_type);
                    }
                    Err(reason) => {
                        probe.record_human_verification(challenge.code, false);
                        return Err(Verdict::Undecided {
                            reason: format!("human verification not completed: {reason}"),
                        });
                    }
                }
                continue;
            }
            Err(err) => return Err(probe.fail("login", &err)),
        };
        client.clear_human_verification();
        probe.logged_in = true;
        probe.record_ok("login");

        if !auth::needs_two_factor(&session) {
            return Ok(());
        }
        if session.two_factor_enabled & TWO_FACTOR_TOTP == 0 {
            return Err(Verdict::Undecided {
                reason: "security key only: not supported yet".into(),
            });
        }
        let code = match prompter.totp() {
            Ok(code) if !code.is_empty() => code,
            Ok(_) => {
                return Err(Verdict::Undecided {
                    reason: "empty second-factor code".into(),
                });
            }
            Err(e) => {
                return Err(Verdict::Undecided {
                    reason: format!("cannot read the second-factor code: {e}"),
                });
            }
        };
        match auth::submit_totp(client, &code).await {
            Ok(_) => {
                probe.record_ok("two_factor");
                return Ok(());
            }
            Err(Error::Api(api)) if api.code == Some(BAD_CREDENTIALS) => {
                // Proton drops the session after a wrong code: log in again.
                probe.fail("two_factor", &Error::Api(api));
                probe.logged_in = false;
                client.clear_session();
                totp_attempts += 1;
                if totp_attempts >= MAX_TOTP_ATTEMPTS {
                    return Err(Verdict::Undecided {
                        reason: format!("the second-factor code was refused {totp_attempts} times"),
                    });
                }
                prompter.progress(&format!(
                    "The second-factor code was refused ({totp_attempts} of {MAX_TOTP_ATTEMPTS}): \
                     logging in again for a new code."
                ));
            }
            Err(err) => return Err(probe.fail("two_factor", &err)),
        }
    }
}
