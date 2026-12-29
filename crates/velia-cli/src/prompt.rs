//! Prompts. They go to stderr, so stdout carries only the results.

use std::io::{self, IsTerminal, Write};

use secrecy::SecretString;

pub trait Prompter {
    fn username(&mut self) -> Result<String, String>;
    fn password(&mut self) -> Result<SecretString, String>;
    fn totp(&mut self) -> Result<String, String>;
    fn progress(&mut self, line: &str);
}

type ReadLine = Box<dyn FnMut(&mut String) -> io::Result<usize>>;

pub struct TerminalPrompter {
    read_line: ReadLine,
    password_stdin: bool,
}

impl TerminalPrompter {
    /// Reads lines from the shared `std::io::stdin()` buffer, one at a time,
    /// never ahead and never through a buffer of its own.
    pub fn stdin(password_stdin: bool) -> Self {
        Self::with_reader(password_stdin, |line| io::stdin().read_line(line))
    }

    pub fn with_reader(
        password_stdin: bool,
        read_line: impl FnMut(&mut String) -> io::Result<usize> + 'static,
    ) -> Self {
        Self {
            read_line: Box::new(read_line),
            password_stdin,
        }
    }

    fn line(&mut self) -> Result<String, String> {
        let mut line = String::new();
        match (self.read_line)(&mut line) {
            Ok(0) => Err("end of input".into()),
            Ok(_) => Ok(line),
            Err(e) => Err(e.to_string()),
        }
    }

    fn ask(&mut self, label: &str) -> Result<String, String> {
        eprint!("{label}");
        let _ = io::stderr().flush();
        self.line().map(|line| line.trim().to_owned())
    }
}

/// The line without its terminator: one `\n`, and the `\r` before it. Other
/// spaces belong to the password.
fn strip_terminator(mut line: String) -> String {
    if line.ends_with('\n') {
        line.pop();
        if line.ends_with('\r') {
            line.pop();
        }
    }
    line
}

impl Prompter for TerminalPrompter {
    fn username(&mut self) -> Result<String, String> {
        self.ask("Proton username: ")
    }

    fn password(&mut self) -> Result<SecretString, String> {
        if self.password_stdin {
            return self.line().map(|l| SecretString::from(strip_terminator(l)));
        }
        if !io::stdin().is_terminal() {
            return Err("no terminal to read the password from: use --password-stdin".into());
        }
        eprint!("Proton password (not shown): ");
        let _ = io::stderr().flush();
        let password = rpassword::read_password();
        eprintln!();
        password.map(SecretString::from).map_err(|e| e.to_string())
    }

    fn totp(&mut self) -> Result<String, String> {
        self.ask("Two-factor code: ")
    }

    fn progress(&mut self, line: &str) {
        eprintln!("{line}");
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, Cursor};

    use secrecy::ExposeSecret;

    use super::*;

    fn prompter(input: &'static str) -> TerminalPrompter {
        let mut cursor = Cursor::new(input.as_bytes());
        TerminalPrompter::with_reader(true, move |line| cursor.read_line(line))
    }

    #[test]
    fn password_stdin_then_totp() {
        let mut p = prompter("pw\n918273\n");
        assert_eq!(p.password().unwrap().expose_secret(), "pw");
        assert_eq!(p.totp().unwrap(), "918273");
    }

    #[test]
    fn password_stdin_strips_one_newline() {
        assert_eq!(prompter("pw\n").password().unwrap().expose_secret(), "pw");
        assert_eq!(
            prompter("pw \r\n").password().unwrap().expose_secret(),
            "pw "
        );
    }
}
