//! The log export takes the personal data out.

use velia_client::logs::{journal_args, scrub};

#[test]
fn scrub_ips_emails_account_ssids_secrets() {
    let line = "2026-11-14T10:00:00+0100 velia-daemon[12]: alice signed in, mail alice@example.org; \
                tunnel 203.0.113.7:51820 and 2001:db8::1, peer ::ffff:10.0.0.1, wifi Casa Rossi, \
                token 0123456789abcdef0123456789abcdef01234567.";
    let expected = "2026-11-14T10:00:00+0100 velia-daemon[12]: <account> signed in, mail <email>; \
                    tunnel <ip>:51820 and <ip>, peer <ip>, wifi <wifi>, \
                    token <secret>.";
    assert_eq!(scrub(line, "alice", &["Casa Rossi".to_string()]), expected);
}

#[test]
fn leaves_plain_text() {
    let line = "connected to CH#1 in 412 ms";
    assert_eq!(scrub(line, "alice", &[]), line);
    let line =
        "2026-11-14T10:00:00+0100 host velia-daemon[812]: NetworkManagerConnection velia0 up";
    assert_eq!(scrub(line, "", &[]), line);
    // The account's name only as a word.
    assert_eq!(
        scrub("malice and alice", "alice", &[]),
        "malice and <account>"
    );
}

#[test]
fn every_line_is_scrubbed() {
    let text = "a 192.0.2.1\nb bob@example.com\n";
    assert_eq!(scrub(text, "", &[]), "a <ip>\nb <email>\n");
}

#[test]
fn key_value_addresses_are_scrubbed() {
    let line = "INFO up addr=203.0.113.7 peer=203.0.113.7:51820 v6=2001:db8::1 \
                net=10.0.0.0/8 ip=\"192.0.2.9\" key=0123456789abcdef0123456789abcdef== n=3";
    let expected = "INFO up addr=<ip> peer=<ip>:51820 v6=<ip> \
                    net=<ip>/8 ip=\"<ip>\" key=<secret> n=3";
    assert_eq!(scrub(line, "", &[]), expected);
}

#[test]
fn the_account_matches_without_case() {
    assert_eq!(
        scrub("Alice and ALICE, not malice; Ärger ärger", "alice", &[]),
        "<account> and <account>, not malice; Ärger ärger"
    );
    assert_eq!(
        scrub("user Ärger here", "ärger", &[]),
        "user <account> here"
    );
}

#[test]
fn the_journal_has_no_hostname() {
    let args = journal_args(10);
    assert!(args.iter().any(|a| a == "--no-hostname"), "{args:?}");
    assert!(
        args.windows(2)
            .any(|w| w == ["--unit", "velia-daemon.service"])
    );
    assert!(args.windows(2).any(|w| w == ["--lines", "10"]));
}
