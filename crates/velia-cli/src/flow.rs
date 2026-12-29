//! Login and connect, step by step, over a `DaemonClient`.

use std::io::Write;
use std::time::Duration;

use secrecy::{ExposeSecret, SecretString};
use velia_captcha::{QmlCaptchaSolver, SOLVE_TIMEOUT};
use velia_dbus::connection_state;

use crate::daemon::{CliError, ConnectOptions, DaemonClient, LoginReply, Status};
use crate::prompt::Prompter;

/// What a login says when the account's only second factor is a security
/// key; the app shows the same text.
pub const SECURITY_KEY_ONLY: &str = "Security keys are not supported yet. Add an authenticator app to your Proton account, then sign in with its 6-digit code.";

/// CAPTCHAs one login may ask for, and codes it may try.
const MAX_CAPTCHAS: usize = 2;
const MAX_CODES: usize = 3;

pub trait CaptchaSolver {
    fn solve(&self, token: &str, methods: &[String]) -> Result<SecretString, String>;
}

impl CaptchaSolver for QmlCaptchaSolver {
    /// Blocks while the window is open: it runs on the multi-thread runtime
    /// of `main`, and tells the runtime so.
    fn solve(&self, token: &str, methods: &[String]) -> Result<SecretString, String> {
        let graphical = |name| std::env::var_os(name).is_some_and(|v| !v.is_empty());
        if !graphical("WAYLAND_DISPLAY") && !graphical("DISPLAY") {
            return Err("the CAPTCHA needs a graphical session".into());
        }
        tokio::task::block_in_place(|| QmlCaptchaSolver::solve(self, token, methods, SOLVE_TIMEOUT))
    }
}

/// Logs in, with the second factor and the CAPTCHA when the daemon asks for
/// them. Returns the account name.
pub async fn login_flow(
    d: &dyn DaemonClient,
    p: &mut dyn Prompter,
    s: &dyn CaptchaSolver,
    username: Option<String>,
) -> Result<String, CliError> {
    let username = match username {
        Some(name) => name,
        None => p.username().map_err(|e| CliError::new("input", e))?,
    };
    if username.is_empty() {
        return Err(CliError::new("input", "empty username"));
    }
    let password = p.password().map_err(|e| CliError::new("input", e))?;
    if password.expose_secret().is_empty() {
        return Err(CliError::new("input", "empty password"));
    }

    let mut captchas = 0;
    let mut codes = 0;
    // The solved token goes with one login only.
    let mut solved: Option<SecretString> = None;
    loop {
        let mut reply = d
            .login(&username, &password, solved.take().as_ref())
            .await?;
        loop {
            match reply {
                LoginReply::LoggedIn => return Ok(d.status().await?.account_name),
                LoginReply::HumanVerificationRequired { token, methods } => {
                    if captchas >= MAX_CAPTCHAS {
                        return Err(CliError::new(
                            "HumanVerification",
                            "human verification was requested again after it was solved",
                        ));
                    }
                    captchas += 1;
                    p.progress("Proton asks for a CAPTCHA: solve it in the window that opens now.");
                    let token = s
                        .solve(token.expose_secret(), &methods)
                        .map_err(|e| CliError::new("captcha", e))?;
                    solved = Some(token);
                    break;
                }
                LoginReply::TwoFactorRequired { methods } => {
                    if !methods.iter().any(|m| m == "totp") {
                        // The daemon must not stay in `two-factor-required`.
                        d.logout().await?;
                        return Err(CliError::new("SecurityKeyOnly", SECURITY_KEY_ONLY));
                    }
                    codes += 1;
                    let code = p.totp().map_err(|e| CliError::new("input", e))?;
                    if code.is_empty() {
                        return Err(CliError::new("input", "empty second-factor code"));
                    }
                    match d.submit_totp(&code).await {
                        Ok(next) => reply = next,
                        Err(e) if e.name == "WrongTwoFactorCode" => {
                            if codes >= MAX_CODES {
                                return Err(CliError::new(
                                    e.name,
                                    format!("second-factor code refused {MAX_CODES} times"),
                                ));
                            }
                            p.progress("The code was refused. Logging in again.");
                            break;
                        }
                        Err(e) => return Err(e),
                    }
                }
            }
        }
    }
}

/// How long to wait, after a change of server, for the daemon to count it.
const COUNT_WAIT: Duration = Duration::from_secs(5);
/// How long the daemon may take to show that a reconnection started, once
/// `Reconnect` or `ChangeServer` replied.
const RESTART_WAIT: Duration = Duration::from_secs(10);

/// `connect_flow_to` on stdout.
pub async fn connect_flow(
    d: &dyn DaemonClient,
    options: &ConnectOptions,
    timeout: Duration,
) -> Result<String, CliError> {
    connect_flow_to(d, options, timeout, &mut std::io::stdout()).await
}

/// Connects and waits for the tunnel, writing the progress and a failure to
/// `out`. A connection that does not come up within `timeout` is cancelled.
pub async fn connect_flow_to(
    d: &dyn DaemonClient,
    options: &ConnectOptions,
    timeout: Duration,
    out: &mut dyn Write,
) -> Result<String, CliError> {
    let result = connect_and_wait(d, options, timeout, out).await;
    if let Err(e) = &result {
        print_failure(out, e);
    }
    result
}

/// `reconnect_flow_to` on stdout.
pub async fn reconnect_flow(d: &dyn DaemonClient, timeout: Duration) -> Result<String, CliError> {
    reconnect_flow_to(d, timeout, &mut std::io::stdout()).await
}

/// Reconnects at once and waits for the new tunnel; returns its server.
pub async fn reconnect_flow_to(
    d: &dyn DaemonClient,
    timeout: Duration,
    out: &mut dyn Write,
) -> Result<String, CliError> {
    let result = async {
        let before = d.status().await?.since;
        d.reconnect().await?;
        let _ = writeln!(out, "Reconnecting...");
        let status = wait_restarted(d, before, timeout, out).await?;
        finish(status, None, out)
    }
    .await;
    if let Err(e) = &result {
        print_failure(out, e);
    }
    result
}

/// `change_server_flow_to` on stdout.
pub async fn change_server_flow(
    d: &dyn DaemonClient,
    timeout: Duration,
) -> Result<String, CliError> {
    change_server_flow_to(d, timeout, &mut std::io::stdout()).await
}

/// Changes the server (free plan) and waits for the new tunnel; returns its
/// server.
pub async fn change_server_flow_to(
    d: &dyn DaemonClient,
    timeout: Duration,
    out: &mut dyn Write,
) -> Result<String, CliError> {
    let result = async {
        let before = d.status().await?;
        let server = d.change_server().await?;
        let _ = writeln!(out, "Connecting to {server}...");
        let status = wait_restarted(d, before.since, timeout, out).await?;
        if status.connection_state == connection_state::CONNECTED && before.max_tier == 0 {
            // The daemon turns `connected` before it counts the change; an
            // immediate second change would not see it. Whatever happens
            // here, the change worked.
            let counted =
                |s: &Status| s.max_tier != 0 || s.change_server_at != before.change_server_at;
            let _ = d.wait_status(&counted, COUNT_WAIT).await;
        }
        finish(status, Some(server), out)
    }
    .await;
    if let Err(e) = &result {
        print_failure(out, e);
    }
    result
}

/// `logout_flow_to` on stdout and stderr.
pub async fn logout_flow(d: &dyn DaemonClient) -> Result<(), CliError> {
    logout_flow_to(d, &mut std::io::stdout(), &mut std::io::stderr()).await
}

/// Logs out; warns on `err` when the tunnel is still up.
pub async fn logout_flow_to(
    d: &dyn DaemonClient,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<(), CliError> {
    d.logout().await?;
    let _ = writeln!(out, "Logged out.");
    if let Ok(status) = d.status().await
        && status.connection_state == connection_state::CONNECTED
    {
        let _ = writeln!(
            err,
            "Warning: the tunnel is still up; run velia-cli disconnect."
        );
    }
    Ok(())
}

fn print_failure(out: &mut dyn Write, e: &CliError) {
    let _ = match e.name.as_str() {
        "unreachable" => writeln!(out, "velia-daemon is not reachable: {}", e.message),
        "NotSupported" => writeln!(out, "Stealth is not available: {}", e.message),
        _ => writeln!(out, "Connection failed: {}: {}", e.name, e.message),
    };
}

async fn connect_and_wait(
    d: &dyn DaemonClient,
    options: &ConnectOptions,
    timeout: Duration,
    out: &mut dyn Write,
) -> Result<String, CliError> {
    let server = match d.connect_with(options).await {
        Ok(server) => server,
        Err(e) => {
            if e.name == "timeout" {
                report_cancel(d, out).await;
            }
            return Err(e);
        }
    };
    let _ = writeln!(out, "Connecting to {server}...");
    let states = [connection_state::CONNECTED, connection_state::DISCONNECTED];
    let status = match d.wait_connection_state(&states, timeout).await {
        Ok(status) => status,
        Err(e) => {
            if e.name == "timeout" {
                report_cancel(d, out).await;
            }
            return Err(e);
        }
    };
    finish(status, Some(server), out)
}

async fn report_cancel(d: &dyn DaemonClient, out: &mut dyn Write) {
    // `disconnect` has its own limit.
    let _ = match d.disconnect().await {
        Ok(()) => writeln!(out, "Timed out: the connection was cancelled."),
        Err(e) => writeln!(
            out,
            "Timed out: the cancel failed: {}: {}",
            e.name, e.message
        ),
    };
}

/// After `Reconnect` or `ChangeServer` replied the daemon is already
/// `reconnecting`: waiting at once for `connected` would find the old state
/// and print the old server. So the first wait is for the restart (or a new
/// `Since`), the second for the end.
async fn wait_restarted(
    d: &dyn DaemonClient,
    since_before: Option<u64>,
    timeout: Duration,
    out: &mut dyn Write,
) -> Result<Status, CliError> {
    let restarted =
        |s: &Status| s.connection_state != connection_state::CONNECTED || s.since != since_before;
    let mut status = d.wait_status(&restarted, RESTART_WAIT).await?;
    if status.connection_state != connection_state::CONNECTED {
        let states = [connection_state::CONNECTED, connection_state::DISCONNECTED];
        status = match d.wait_connection_state(&states, timeout).await {
            Ok(status) => status,
            Err(e) => {
                if e.name == "timeout" {
                    report_cancel(d, out).await;
                }
                return Err(e);
            }
        };
    }
    Ok(status)
}

fn finish(
    status: Status,
    fallback_server: Option<String>,
    out: &mut dyn Write,
) -> Result<String, CliError> {
    if status.connection_state == connection_state::CONNECTED {
        let server = status
            .server
            .or(fallback_server)
            .unwrap_or_else(|| "the server".into());
        let _ = writeln!(out, "Connected to {server}.");
        return Ok(server);
    }
    Err(match status.last_error {
        Some((code, message)) => CliError::new(code, message),
        None => CliError::new("failed", "the connection ended without a reason"),
    })
}
