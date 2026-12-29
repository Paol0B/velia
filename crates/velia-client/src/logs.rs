//! The log export: the daemon's journal of the last 24 hours,
//! without personal data.

use std::io;
use std::net::IpAddr;
use std::process::{Command, Stdio};

/// `text` with IPv4 and IPv6 addresses as `<ip>` (also as the value of a
/// `key=value`), email addresses as `<email>`, the account's name in any
/// case as `<account>`, the Wi-Fi names `ssids`
/// as `<wifi>` and runs of 24 or more hexadecimal or base64 characters
/// (with a digit and a letter) as `<secret>`.
pub fn scrub(text: &str, account: &str, ssids: &[String]) -> String {
    let mut ssids: Vec<&str> = ssids
        .iter()
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .collect();
    ssids.sort_by_key(|s| std::cmp::Reverse(s.len()));
    let mut text = text.to_string();
    for ssid in ssids {
        text = text.replace(ssid, "<wifi>");
    }
    let text = tokens(&text);
    if account.is_empty() {
        text
    } else {
        whole_word(&text, account, "<account>")
    }
}

fn token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '@' | '_' | '+' | '/' | '=' | '%' | '-')
}

/// Every run of address-like characters, replaced when it is personal.
fn tokens(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut run = String::new();
    for c in text.chars() {
        if token_char(c) {
            run.push(c);
        } else {
            out.push_str(&replace_run(&run));
            run.clear();
            out.push(c);
        }
    }
    out.push_str(&replace_run(&run));
    out
}

/// A run, without its trailing dots, colons and the like; in a
/// `key=value` (tracing's fields), the value.
fn replace_run(run: &str) -> String {
    if let Some(replaced) = personal(run) {
        return replaced;
    }
    if let Some((key, value)) = run.split_once('=')
        && !key.is_empty()
        && !key.contains(['@', ':', '/'])
    {
        let replaced = replace_run(value);
        if replaced != value {
            return format!("{key}={replaced}");
        }
    }
    let core = run.trim_end_matches(['.', ':', '-', '/']);
    match personal(core) {
        Some(replaced) => format!("{replaced}{}", &run[core.len()..]),
        None => run.to_string(),
    }
}

fn personal(token: &str) -> Option<String> {
    if token.is_empty() {
        return None;
    }
    if email(token) {
        return Some("<email>".into());
    }
    if token.parse::<IpAddr>().is_ok() {
        return Some("<ip>".into());
    }
    // An address with a port or a prefix.
    for separator in [':', '/'] {
        if let Some((address, rest)) = token.rsplit_once(separator)
            && !rest.is_empty()
            && rest.bytes().all(|b| b.is_ascii_digit())
            && address.parse::<IpAddr>().is_ok()
        {
            return Some(format!("<ip>{separator}{rest}"));
        }
    }
    // `[2001:db8::1]:443` loses its brackets to the tokenizer; a scope id.
    if let Some((address, _)) = token.split_once('%')
        && address.parse::<IpAddr>().is_ok()
    {
        return Some("<ip>".into());
    }
    secret(token).then(|| "<secret>".into())
}

fn email(token: &str) -> bool {
    let Some((local, domain)) = token.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && domain.contains('.')
        && !domain.starts_with('.')
        && domain
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
}

fn secret(token: &str) -> bool {
    let body = token.trim_end_matches('=');
    body.len() >= 24
        && body
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '_' | '-'))
        && body.chars().any(|c| c.is_ascii_digit())
        && body.chars().any(|c| c.is_ascii_alphabetic())
}

/// The first place of `word` in `text`, in any case: its start and end.
fn find_any_case(text: &str, word: &str) -> Option<(usize, usize)> {
    let word: Vec<char> = word.chars().flat_map(char::to_lowercase).collect();
    text.char_indices().find_map(|(start, _)| {
        let mut wanted = word.iter();
        let mut end = start;
        let mut lowered = Vec::new();
        for (at, c) in text[start..].char_indices() {
            if lowered.len() >= word.len() {
                break;
            }
            lowered.extend(c.to_lowercase());
            end = start + at + c.len_utf8();
        }
        (lowered.len() == word.len() && lowered.iter().all(|c| wanted.next() == Some(c)))
            .then_some((start, end))
    })
}

/// `text` with `word`, in any case, replaced where it is not part of a
/// longer word.
fn whole_word(text: &str, word: &str, with: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    let mut previous: Option<char> = None;
    while let Some((at, end)) = find_any_case(rest, word) {
        let before = rest[..at].chars().next_back().or(previous);
        let after = rest[end..].chars().next();
        let inside = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || c == '_');
        out.push_str(&rest[..at]);
        if inside(before) || inside(after) {
            out.push_str(&rest[at..end]);
        } else {
            out.push_str(with);
        }
        previous = rest[..end].chars().next_back();
        rest = &rest[end..];
    }
    out.push_str(rest);
    out
}

/// The arguments of `journalctl` for [`read_journal`]: without the
/// hostname, which often holds the owner's name.
pub fn journal_args(max_lines: usize) -> Vec<String> {
    [
        "--user",
        "--unit",
        "velia-daemon.service",
        "--since",
        "-24h",
        "-o",
        "short-iso",
        "--no-hostname",
        "--no-pager",
        "--quiet",
        "--lines",
    ]
    .into_iter()
    .map(String::from)
    .chain([max_lines.to_string()])
    .collect()
}

/// The journal of `velia-daemon.service` of the last 24 hours, at most
/// `max_lines` lines (the latest).
pub fn read_journal(max_lines: usize) -> io::Result<String> {
    let output = Command::new("journalctl")
        .args(journal_args(max_lines))
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()?;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "journalctl ended with {}",
            output.status
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}
