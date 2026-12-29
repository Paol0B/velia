//! Terminal prompts. They go to stderr, so stdout carries only the report.

use std::io::{self, BufRead, Write};

use secrecy::SecretString;

use crate::flow::Prompter;

pub struct TerminalPrompter;

fn ask(label: &str) -> Result<String, String> {
    eprint!("{label}");
    let _ = io::stderr().flush();
    let mut line = String::new();
    match io::stdin().lock().read_line(&mut line) {
        Ok(0) => Err("end of input".into()),
        Ok(_) => Ok(line.trim().to_owned()),
        Err(e) => Err(e.to_string()),
    }
}

impl Prompter for TerminalPrompter {
    fn username(&mut self) -> Result<String, String> {
        ask("Proton username: ")
    }

    /// Read without echo. No TTY or Ctrl-D is an error, never an empty password.
    fn password(&mut self) -> Result<SecretString, String> {
        eprint!("Proton password (not shown): ");
        let _ = io::stderr().flush();
        let password = rpassword::read_password();
        eprintln!();
        password.map(SecretString::from).map_err(|e| e.to_string())
    }

    fn totp(&mut self) -> Result<String, String> {
        ask("Two-factor code: ")
    }

    fn progress(&mut self, line: &str) {
        eprintln!("{line}");
    }
}
