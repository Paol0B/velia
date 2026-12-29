//! `velia-probe login [--api <url>]` and `velia-probe ping [--api <url>]`.
//!
//! Exit codes: 0 accepted, 2 rejected, 3 undecided or error. Only stdout, no
//! file, no log of secrets. Prompts go to stderr.

use std::process::ExitCode;

use velia_api::{ApiClient, ClientIdentity, Method, PROTON_VPN_API, Verdict};
use velia_captcha::QmlCaptchaSolver;
use velia_probe::flow::run_probe;
use velia_probe::prompt::TerminalPrompter;

const USAGE: &str = "usage: velia-probe <login|ping> [--api <url>]";

enum Command {
    Login,
    Ping,
}

fn parse_args(args: &[String]) -> Result<(Command, String), String> {
    let mut args = args.iter();
    let command = match args.next().map(String::as_str) {
        Some("login") => Command::Login,
        Some("ping") => Command::Ping,
        _ => return Err(USAGE.into()),
    };
    let mut api = PROTON_VPN_API.to_owned();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--api" => api = args.next().ok_or(USAGE)?.clone(),
            _ => return Err(USAGE.into()),
        }
    }
    Ok((command, api))
}

fn main() -> ExitCode {
    match velia_probe::runtime() {
        Ok(runtime) => runtime.block_on(run()),
        Err(err) => {
            println!("cannot start the async runtime: {err}");
            ExitCode::from(3)
        }
    }
}

async fn run() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (command, api) = match parse_args(&args) {
        Ok(parsed) => parsed,
        Err(message) => {
            eprintln!("{message}");
            return ExitCode::from(3);
        }
    };
    let identity = ClientIdentity::from_os_release(env!("CARGO_PKG_VERSION"));
    let client = match ApiClient::new(&api, identity) {
        Ok(client) => client,
        Err(err) => {
            println!("cannot create the API client: {err}");
            return ExitCode::from(3);
        }
    };

    match command {
        Command::Ping => {
            match client
                .request::<serde_json::Value>(Method::GET, "/tests/ping", None)
                .await
            {
                Ok(_) => {
                    println!("ping ok (HTTP 2xx, API code 1000)");
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    println!("ping failed: {err}");
                    ExitCode::from(3)
                }
            }
        }
        Command::Login => {
            let solver = match QmlCaptchaSolver::locate() {
                Ok(solver) => solver,
                Err(err) => {
                    println!("login failed: {err}");
                    return ExitCode::from(3);
                }
            };
            let report = run_probe(client, &mut TerminalPrompter, &solver).await;
            print!("{}", report.to_text());
            match report.verdict {
                Verdict::Accepted => ExitCode::SUCCESS,
                Verdict::Rejected { .. } => ExitCode::from(2),
                Verdict::Undecided { .. } => ExitCode::from(3),
            }
        }
    }
}
