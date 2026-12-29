//! `velia-cli`: exit 0 on success, 1 on failure, 2 on wrong usage.

use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::{CommandFactory, Parser};
use secrecy::SecretString;
use velia_captcha::QmlCaptchaSolver;
use velia_cli::args::{
    Cli, Command, KillSwitchAction, ProfileAction, SettingsAction, SplitAction, SplitEntry,
    parse_setting_pairs,
};
use velia_cli::run;
use velia_cli::{
    CaptchaSolver, CliError, DaemonClient, DbusDaemon, SettingValue, SplitKind, TerminalPrompter,
    change_server_flow, connect_flow, countries_text, failure_text, login_flow, logout_flow,
    profiles_text, reconnect_flow, servers_text, settings_text, split_list_text, status_text,
};

/// The worst case of a connection: 60 s for the tunnel and its retries
/// with the waits between them.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(120);

/// Finds the CAPTCHA window only when a CAPTCHA is asked for.
struct LocatedCaptcha;

impl CaptchaSolver for LocatedCaptcha {
    fn solve(&self, token: &str, methods: &[String]) -> Result<SecretString, String> {
        CaptchaSolver::solve(&QmlCaptchaSolver::locate()?, token, methods)
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse().validate().unwrap_or_else(|e| e.exit());
    // `run` needs the session bus and systemd, not the daemon.
    if let Command::Run { command } = &cli.command {
        return run_scoped(command);
    }
    // A wrong value is a usage error, whether the daemon runs or not. The
    // pairs are read once, here.
    let changes = match &cli.command {
        Command::Settings {
            action: Some(SettingsAction::Set { pairs }),
        } => parse_setting_pairs(pairs).unwrap_or_else(|message| {
            Cli::command()
                .error(clap::error::ErrorKind::ValueValidation, message)
                .exit()
        }),
        _ => Vec::new(),
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => {
            eprintln!("velia-cli: cannot start the runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(run(cli.command, changes)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            report(&e);
            ExitCode::FAILURE
        }
    }
}

fn report(e: &CliError) {
    if let Some(text) = failure_text(e) {
        eprintln!("{text}");
    }
}

/// The limit of each bus call of `run`. The wait for the job has its own
/// limit, `run::JOB_WAIT`.
const BUS_TIMEOUT: Duration = Duration::from_secs(15);

async fn connect_session() -> zbus::Result<zbus::Connection> {
    zbus::connection::Builder::session()
        .method_timeout(BUS_TIMEOUT)
        .build()
        .await
}

/// `velia-cli run`: the scope, then the command in place of this process.
fn run_scoped(command: &[String]) -> ExitCode {
    let failure = {
        let runtime = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(runtime) => runtime,
            Err(e) => {
                eprintln!("velia-cli: cannot start the runtime: {e}");
                return ExitCode::FAILURE;
            }
        };
        // The command replaces the process from inside, once the scope exists.
        runtime.block_on(async {
            let conn = match connect_session().await {
                Ok(conn) => conn,
                Err(e) => {
                    return run::RunFailure {
                        code: 1,
                        message: format!("Cannot start a split tunneling scope: {e}"),
                    };
                }
            };
            run::run_in_scope(
                &conn,
                command,
                std::process::id(),
                run::JOB_WAIT,
                run::exec_command,
            )
            .await
        })
    };
    eprintln!("{failure}");
    ExitCode::from(failure.code)
}

/// Runs `command`; `changes` are the pairs of `settings set`, already read.
async fn run(command: Command, changes: Vec<(&'static str, SettingValue)>) -> Result<(), CliError> {
    let d = DbusDaemon::session().await?;
    match command {
        Command::Login {
            username,
            password_stdin,
        } => {
            let mut prompter = TerminalPrompter::stdin(password_stdin);
            let account = login_flow(&d, &mut prompter, &LocatedCaptcha, username).await?;
            println!("Logged in as {account}.");
        }
        Command::Logout => logout_flow(&d).await?,
        Command::Status => {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |t| t.as_secs());
            println!("{}", status_text(&d.status().await?, now));
        }
        Command::Servers { country: None } => {
            println!("{}", countries_text(&d.list_countries().await?));
        }
        Command::Servers {
            country: Some(country),
        } => {
            println!("{}", servers_text(&d.list_servers(country.as_str()).await?));
        }
        Command::Connect(args) => {
            // The flow printed the failure itself.
            connect_flow(&d, &args.options(), CONNECT_TIMEOUT)
                .await
                .map_err(|_| CliError::new("", ""))?;
        }
        Command::Reconnect => {
            reconnect_flow(&d, CONNECT_TIMEOUT)
                .await
                .map_err(|_| CliError::new("", ""))?;
        }
        Command::ChangeServer => {
            change_server_flow(&d, CONNECT_TIMEOUT)
                .await
                .map_err(|_| CliError::new("", ""))?;
        }
        Command::Netshield => {
            let (malware, ads, trackers) = d.netshield_stats().await?;
            println!("Malware blocked: {malware}");
            println!("Ads blocked: {ads}");
            println!("Trackers blocked: {trackers}");
        }
        Command::Settings { action: None } => println!("{}", settings_text(&d.settings().await?)),
        Command::Settings {
            action: Some(SettingsAction::Set { .. }),
        } => {
            let pending = d.set_settings(changes).await?;
            println!("Settings saved.");
            if !pending.is_empty() {
                println!("Reconnect to apply: {}", pending.join(","));
            }
        }
        Command::Settings {
            action: Some(SettingsAction::Reset),
        } => {
            let pending = d.reset_settings().await?;
            println!("Settings reset to their defaults.");
            if !pending.is_empty() {
                println!("Reconnect to apply: {}", pending.join(","));
            }
        }
        Command::Settings {
            action: Some(SettingsAction::Trust { ssid }),
        } => {
            d.trust_change(&ssid, true).await?;
            println!("Settings saved.");
        }
        Command::Settings {
            action: Some(SettingsAction::Distrust { ssid }),
        } => {
            d.trust_change(&ssid, false).await?;
            println!("Settings saved.");
        }
        Command::Settings {
            action: Some(SettingsAction::Exclude { place }),
        } => {
            d.exclude(&place).await?;
            println!("Settings saved.");
        }
        Command::Settings {
            action: Some(SettingsAction::Include { place }),
        } => {
            d.include(&place).await?;
            println!("Settings saved.");
        }
        Command::Profiles => println!("{}", profiles_text(&d.profiles().await?)),
        Command::Profile {
            action: ProfileAction::Show { id },
        } => println!("{}", d.profile(&id).await?),
        Command::Profile {
            action: ProfileAction::Remove { id },
        } => {
            d.delete_profile(&id).await?;
            println!("Profile {id} removed.");
        }
        Command::Profile {
            action: ProfileAction::Add(add),
        } => {
            let id = d.save_profile(&add.draft()).await?;
            println!("Profile {id} saved.");
        }
        Command::KillSwitch {
            action: KillSwitchAction::Off,
        } => {
            d.disable_kill_switch().await?;
            println!("Kill switch disabled.");
        }
        Command::Split {
            action: SplitAction::List,
        } => println!("{}", split_list_text(&d.settings().await?)),
        Command::Split {
            action: SplitAction::Add { side, entry },
        } => {
            let (kind, text) = split_entry(&entry);
            d.split_change(side, kind, text, true).await?;
            println!("Settings saved.");
        }
        Command::Split {
            action: SplitAction::Remove { side, entry },
        } => {
            let (kind, text) = split_entry(&entry);
            d.split_change(side, kind, text, false).await?;
            println!("Settings saved.");
        }
        // Handled in `main`, before the daemon is asked for.
        Command::Run { .. } => {}
        Command::Disconnect => {
            // The limit of the call is the only one.
            d.disconnect().await.map_err(|e| match e.name.as_str() {
                "timeout" => CliError::new("timeout", "the tunnel did not go down in time"),
                _ => e,
            })?;
            println!("Disconnected.");
        }
    }
    Ok(())
}

fn split_entry(entry: &SplitEntry) -> (SplitKind, &str) {
    match entry {
        SplitEntry::App { id } => (SplitKind::App, id),
        SplitEntry::Ip { cidr } => (SplitKind::Ip, cidr),
    }
}
