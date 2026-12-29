//! Login, second factor, human verification, logout and the saved session,
//! against the fake Proton API on a private bus.

mod common;

use std::collections::HashMap;
use std::os::fd::OwnedFd;
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::*;
use secrecy::ExposeSecret;
use velia_daemon::AccountInfo;
use velia_dbus::{DaemonError, keys, last_error, login_result, session_state};
use velia_testkit::{FakeConfig, FakeProton};
use zbus::Variant;

fn without_two_factor() -> FakeConfig {
    FakeConfig {
        totp: None,
        ..FakeConfig::default()
    }
}

async fn assert_logged_out(t: &TestDaemon) {
    wait_for_session_state(&t.proxy, session_state::LOGGED_OUT).await;
    wait_until::<String>(&t.proxy, "AccountName", String::is_empty).await;
    wait_until::<bool>(&t.proxy, "SessionPersistent", |p| !p).await;
    assert!(t.daemon.vpn_keys().is_none());
    assert!(!*t.daemon.logged_in().borrow());
}

#[tokio::test(flavor = "multi_thread")]
async fn login_without_two_factor() {
    let fake = FakeProton::start(without_two_factor()).await;
    let store = MemoryStore::new();
    let t = TestDaemon::new(&fake).store(store.clone()).start().await;

    let (result, details) = login(&t.proxy, USERNAME, PASSWORD).await.unwrap();
    assert_eq!(result, login_result::LOGGED_IN);
    assert!(details.is_empty(), "{details:?}");
    wait_for_session_state(&t.proxy, session_state::LOGGED_IN).await;
    let name = wait_until::<String>(&t.proxy, "AccountName", |n| !n.is_empty()).await;
    assert_eq!(name, USERNAME);

    // The save runs in the background.
    wait_until::<bool>(&t.proxy, "SessionPersistent", |p| *p).await;
    let stored = store.session().expect("the session is saved");
    let issued = fake.secrets();
    assert_eq!(stored.uid, "fake-uid-0001");
    assert!(issued.contains(&stored.access_token.expose_secret().to_string()));
    assert!(issued.contains(&stored.refresh_token.expose_secret().to_string()));
    assert_ne!(
        stored.access_token.expose_secret(),
        stored.refresh_token.expose_secret()
    );
    assert_eq!(stored.account_name, USERNAME);
    let keys = t.daemon.vpn_keys().expect("VPN keys once logged in");
    assert_eq!(*keys.seed(), *stored.vpn_key_seed);

    assert!(*t.daemon.logged_in().borrow());
    let mut account = t.daemon.account();
    let info = tokio::time::timeout(WAIT, account.wait_for(Option::is_some))
        .await
        .expect("account information within 5 s")
        .expect("account sender alive")
        .clone();
    assert_eq!(
        info,
        Some(AccountInfo {
            max_tier: 2,
            plan_name: Some("vpnplus".to_string()),
        })
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn login_with_totp() {
    let fake = FakeProton::start(FakeConfig::default()).await;
    let t = TestDaemon::new(&fake).start().await;

    let (result, details) = login(&t.proxy, USERNAME, PASSWORD).await.unwrap();
    assert_eq!(result, login_result::TWO_FACTOR_REQUIRED);
    assert_eq!(strings(&details, keys::METHODS), ["totp"]);
    wait_for_session_state(&t.proxy, session_state::TWO_FACTOR_REQUIRED).await;
    assert_eq!(t.proxy.account_name().await.unwrap(), "");
    assert!(t.daemon.vpn_keys().is_none());

    let (result, details) = t.proxy.submit_totp(TOTP).await.unwrap();
    assert_eq!(result, login_result::LOGGED_IN);
    assert!(details.is_empty(), "{details:?}");
    wait_for_session_state(&t.proxy, session_state::LOGGED_IN).await;
    wait_until::<String>(&t.proxy, "AccountName", |n| n == USERNAME).await;
    assert!(t.daemon.vpn_keys().is_some());
}

#[tokio::test(flavor = "multi_thread")]
async fn two_factor_without_2fa_object_offers_totp() {
    let fake = FakeProton::start(FakeConfig {
        two_factor_object: false,
        ..FakeConfig::default()
    })
    .await;
    let t = TestDaemon::new(&fake).start().await;

    let (result, details) = login(&t.proxy, USERNAME, PASSWORD).await.unwrap();
    assert_eq!(result, login_result::TWO_FACTOR_REQUIRED);
    assert_eq!(strings(&details, keys::METHODS), ["totp"]);
    let (result, _) = t.proxy.submit_totp(TOTP).await.unwrap();
    assert_eq!(result, login_result::LOGGED_IN);
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_totp_logs_out() {
    let fake = FakeProton::start(FakeConfig::default()).await;
    let t = TestDaemon::new(&fake).start().await;
    login(&t.proxy, USERNAME, PASSWORD).await.unwrap();

    match t.proxy.submit_totp("000000").await {
        Err(DaemonError::WrongTwoFactorCode(_)) => {}
        other => panic!("expected WrongTwoFactorCode, got {other:?}"),
    }
    assert_logged_out(&t).await;
    assert!(t.daemon.api.session_tokens().is_none());

    match t.proxy.submit_totp(TOTP).await {
        Err(DaemonError::InvalidState(_)) => {}
        other => panic!("expected InvalidState, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_password_is_wrong_credentials() {
    let fake = FakeProton::start(FakeConfig::default()).await;
    let t = TestDaemon::new(&fake).start().await;

    match login(&t.proxy, USERNAME, "not the password").await {
        Err(DaemonError::WrongCredentials(_)) => {}
        other => panic!("expected WrongCredentials, got {other:?}"),
    }
    assert_logged_out(&t).await;
    match login(&t.proxy, "someone-else", PASSWORD).await {
        Err(DaemonError::WrongCredentials(_)) => {}
        other => panic!("expected WrongCredentials, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn captcha_round_trip() {
    let fake = FakeProton::start(FakeConfig {
        captcha_first: true,
        ..FakeConfig::default()
    })
    .await;
    let t = TestDaemon::new(&fake).start().await;

    let (result, details) = login(&t.proxy, USERNAME, PASSWORD).await.unwrap();
    assert_eq!(result, login_result::HUMAN_VERIFICATION_REQUIRED);
    assert_eq!(string(&details, keys::TOKEN), "hv-token");
    assert_eq!(strings(&details, keys::METHODS), ["captcha"]);
    wait_for_session_state(&t.proxy, session_state::LOGGED_OUT).await;
    let before = fake.requests().await.len();

    let (result, _) = login_verified(&t.proxy, "hv-token", "captcha")
        .await
        .unwrap();
    assert_eq!(result, login_result::TWO_FACTOR_REQUIRED);
    let (result, _) = t.proxy.submit_totp(TOTP).await.unwrap();
    assert_eq!(result, login_result::LOGGED_IN);
    // The account read after the login must go out without the headers too.
    wait_for("GET /vpn/v2", async || {
        !requests_to(&fake, "GET", "/vpn/v2").await.is_empty()
    })
    .await;

    let requests = fake.requests().await;
    let mut verified = Vec::new();
    for (i, request) in requests.iter().enumerate() {
        let token = header(request, "x-pm-human-verification-token");
        let kind = header(request, "x-pm-human-verification-token-type");
        assert_eq!(token.is_some(), kind.is_some(), "request {i}");
        if let (Some(token), Some(kind)) = (token, kind) {
            assert_eq!((token, kind), ("hv-token", "captcha"));
            verified.push((
                i,
                request.method.to_string(),
                request.url.path().to_string(),
            ));
        }
    }
    let expected: Vec<(usize, String, String)> = vec![
        (before, "POST".into(), "/auth/info".into()),
        (before + 1, "POST".into(), "/auth".into()),
    ];
    assert_eq!(verified, expected);
}

#[tokio::test(flavor = "multi_thread")]
async fn captcha_options_must_come_together() {
    let fake = FakeProton::start(FakeConfig::default()).await;
    let t = TestDaemon::new(&fake).start().await;

    let only_token = HashMap::from([(keys::HUMAN_VERIFICATION_TOKEN, Variant::from("hv-token"))]);
    let only_type = HashMap::from([(keys::HUMAN_VERIFICATION_TYPE, Variant::from("captcha"))]);
    let wrong_type = HashMap::from([
        (keys::HUMAN_VERIFICATION_TOKEN, Variant::from("hv-token")),
        (keys::HUMAN_VERIFICATION_TYPE, Variant::from("sms")),
    ]);
    let wrong_value_type = HashMap::from([
        (keys::HUMAN_VERIFICATION_TOKEN, Variant::from(7_u32)),
        (keys::HUMAN_VERIFICATION_TYPE, Variant::from("captcha")),
    ]);
    let unknown_key = HashMap::from([("Unknown", Variant::from("x"))]);
    for options in [
        only_token,
        only_type,
        wrong_type,
        wrong_value_type,
        unknown_key,
    ] {
        let shown = format!("{options:?}");
        match t
            .proxy
            .login(USERNAME, password_fd(PASSWORD).into(), options)
            .await
        {
            Err(DaemonError::InvalidArguments(_)) => {}
            other => panic!("{shown}: expected InvalidArguments, got {other:?}"),
        }
    }
    assert!(fake.requests().await.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn rejected_client_is_client_rejected() {
    let fake = FakeProton::start(FakeConfig {
        reject_code: Some(5003),
        ..FakeConfig::default()
    })
    .await;
    let t = TestDaemon::new(&fake).start().await;

    match login(&t.proxy, USERNAME, PASSWORD).await {
        Err(DaemonError::ClientRejected(message)) => {
            assert!(message.contains("5003"), "{message}");
        }
        other => panic!("expected ClientRejected, got {other:?}"),
    }
    assert_logged_out(&t).await;
}

async fn expect_invalid_arguments(what: &str, reply: Result<Reply, DaemonError>) {
    match reply {
        Err(DaemonError::InvalidArguments(_)) => {}
        other => panic!("{what}: expected InvalidArguments, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn password_fd_limits() {
    let fake = FakeProton::start(FakeConfig::default()).await;
    let t = TestDaemon::new(&fake).start().await;
    let no_options = HashMap::new;

    expect_invalid_arguments("empty password", login(&t.proxy, USERNAME, "").await).await;
    let long = "a".repeat(1025);
    expect_invalid_arguments("1025 bytes", login(&t.proxy, USERNAME, &long).await).await;
    let not_utf8 = t
        .proxy
        .login(
            USERNAME,
            password_bytes_fd(&[0xff, 0xfe, 0xfd]).into(),
            no_options(),
        )
        .await;
    expect_invalid_arguments("not UTF-8", not_utf8).await;
    let not_a_pipe = OwnedFd::from(std::fs::File::open("/dev/null").unwrap());
    let reply = t
        .proxy
        .login(USERNAME, not_a_pipe.into(), no_options())
        .await;
    expect_invalid_arguments("not a pipe", reply).await;

    // The writer stays open: the daemon stops waiting after 5 s.
    let (reader, writer) = std::io::pipe().unwrap();
    let started = Instant::now();
    let reply = t
        .proxy
        .login(USERNAME, OwnedFd::from(reader).into(), no_options())
        .await;
    let waited = started.elapsed();
    drop(writer);
    expect_invalid_arguments("open pipe", reply).await;
    assert!(
        waited >= Duration::from_millis(4500) && waited < Duration::from_secs(8),
        "{waited:?}"
    );

    for username in ["", "velia\ntest", "velia\u{7}test", "\u{9b}velia"] {
        let reply = login(&t.proxy, username, PASSWORD).await;
        expect_invalid_arguments(&format!("username {username:?}"), reply).await;
    }
    assert!(fake.requests().await.is_empty());

    // 1024 bytes is a valid length: the fake refuses it as a password.
    let longest = "a".repeat(1024);
    match login(&t.proxy, USERNAME, &longest).await {
        Err(DaemonError::WrongCredentials(_)) => {}
        other => panic!("1024 bytes: expected WrongCredentials, got {other:?}"),
    }
    assert_logged_out(&t).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn login_twice_is_invalid_state() {
    // A login in progress: its API step waits on a server that never answers.
    let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let silent_url = format!("http://{}", silent.local_addr().unwrap());
    let fake = FakeProton::start(FakeConfig::default()).await;
    let t = TestDaemon::new(&fake)
        .config(|c| c.api_base_url = silent_url)
        .start()
        .await;
    let proxy = t.proxy.clone();
    let running = tokio::spawn(async move { login(&proxy, USERNAME, PASSWORD).await });
    // The API connection is made only once the login has started.
    let (connection, _) = tokio::time::timeout(WAIT, silent.accept())
        .await
        .expect("the login reaches the API within 5 s")
        .unwrap();

    match login(&t.proxy, USERNAME, PASSWORD).await {
        Err(DaemonError::InvalidState(_)) => {}
        other => panic!("login while another runs: expected InvalidState, got {other:?}"),
    }
    match t.proxy.submit_totp(TOTP).await {
        Err(DaemonError::InvalidState(_)) => {}
        other => panic!("TOTP while a login runs: expected InvalidState, got {other:?}"),
    }
    drop(connection);
    drop(silent);
    match running.await.unwrap() {
        Err(DaemonError::Network(_)) => {}
        other => panic!("the cut login: expected Network, got {other:?}"),
    }
    wait_for_session_state(&t.proxy, session_state::LOGGED_OUT).await;

    // Logged in.
    let t = TestDaemon::new(&fake).start().await;
    login(&t.proxy, USERNAME, PASSWORD).await.unwrap();
    let (result, _) = t.proxy.submit_totp(TOTP).await.unwrap();
    assert_eq!(result, login_result::LOGGED_IN);
    match login(&t.proxy, USERNAME, PASSWORD).await {
        Err(DaemonError::InvalidState(_)) => {}
        other => panic!("login while logged in: expected InvalidState, got {other:?}"),
    }
    wait_for_session_state(&t.proxy, session_state::LOGGED_IN).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn login_from_second_factor_starts_over() {
    let fake = FakeProton::start(FakeConfig::default()).await;
    let t = TestDaemon::new(&fake).start().await;
    login(&t.proxy, USERNAME, PASSWORD).await.unwrap();
    wait_for_session_state(&t.proxy, session_state::TWO_FACTOR_REQUIRED).await;

    let (result, details) = login(&t.proxy, USERNAME, PASSWORD).await.unwrap();
    assert_eq!(result, login_result::TWO_FACTOR_REQUIRED);
    assert_eq!(strings(&details, keys::METHODS), ["totp"]);
    assert_eq!(requests_to(&fake, "POST", "/auth").await.len(), 2);
    let (result, _) = t.proxy.submit_totp(TOTP).await.unwrap();
    assert_eq!(result, login_result::LOGGED_IN);
}

#[tokio::test(flavor = "multi_thread")]
async fn bad_login_keeps_the_second_factor() {
    let fake = FakeProton::start(FakeConfig::default()).await;
    let t = TestDaemon::new(&fake).start().await;
    login(&t.proxy, USERNAME, PASSWORD).await.unwrap();
    wait_for_session_state(&t.proxy, session_state::TWO_FACTOR_REQUIRED).await;
    let before = fake.requests().await.len();

    expect_invalid_arguments("empty password", login(&t.proxy, USERNAME, "").await).await;
    let long = "a".repeat(1025);
    expect_invalid_arguments("1025 bytes", login(&t.proxy, USERNAME, &long).await).await;
    let not_a_pipe = OwnedFd::from(std::fs::File::open("/dev/null").unwrap());
    let reply = t
        .proxy
        .login(USERNAME, not_a_pipe.into(), HashMap::new())
        .await;
    expect_invalid_arguments("not a pipe", reply).await;
    expect_invalid_arguments("bad username", login(&t.proxy, "", PASSWORD).await).await;

    assert_eq!(fake.requests().await.len(), before);
    assert_eq!(
        t.proxy.session_state().await.unwrap(),
        session_state::TWO_FACTOR_REQUIRED
    );
    let (result, _) = t.proxy.submit_totp(TOTP).await.unwrap();
    assert_eq!(result, login_result::LOGGED_IN);
}

#[tokio::test(flavor = "multi_thread")]
async fn long_username_and_code_are_invalid() {
    let fake = FakeProton::start(FakeConfig::default()).await;
    let t = TestDaemon::new(&fake).start().await;

    let long_name = "a".repeat(257);
    expect_invalid_arguments(
        "257-byte username",
        login(&t.proxy, &long_name, PASSWORD).await,
    )
    .await;
    // Bytes, not characters: 129 two-byte characters.
    let wide_name = "é".repeat(129);
    expect_invalid_arguments(
        "258-byte username",
        login(&t.proxy, &wide_name, PASSWORD).await,
    )
    .await;
    assert!(fake.requests().await.is_empty());
    // 256 bytes is a valid length: the fake refuses it as an account.
    match login(&t.proxy, &"a".repeat(256), PASSWORD).await {
        Err(DaemonError::WrongCredentials(_)) => {}
        other => panic!("256 bytes: expected WrongCredentials, got {other:?}"),
    }

    login(&t.proxy, USERNAME, PASSWORD).await.unwrap();
    wait_for_session_state(&t.proxy, session_state::TWO_FACTOR_REQUIRED).await;
    match t.proxy.submit_totp(&"1".repeat(257)).await {
        Err(DaemonError::InvalidArguments(_)) => {}
        other => panic!("257-byte code: expected InvalidArguments, got {other:?}"),
    }
    assert!(requests_to(&fake, "POST", "/auth/2fa").await.is_empty());
    let (result, _) = t.proxy.submit_totp(TOTP).await.unwrap();
    assert_eq!(result, login_result::LOGGED_IN);
}

#[tokio::test(flavor = "multi_thread")]
async fn session_is_restored_at_start() {
    let fake = FakeProton::start(without_two_factor()).await;
    let saved = fake_session(&fake).await;
    let access = saved.access_token.expose_secret().to_string();
    let store = MemoryStore::holding_load(&saved);
    let t = TestDaemon::new(&fake).store(store.clone()).start().await;

    wait_for_session_state(&t.proxy, session_state::RESTORING).await;
    store.release_load();
    wait_for_session_state(&t.proxy, session_state::LOGGED_IN).await;
    wait_until::<String>(&t.proxy, "AccountName", |n| n == USERNAME).await;
    wait_until::<bool>(&t.proxy, "SessionPersistent", |p| *p).await;
    assert_eq!(
        *t.daemon.vpn_keys().expect("restored keys").seed(),
        *saved.vpn_key_seed
    );

    wait_for("GET /vpn/v2", async || {
        !requests_to(&fake, "GET", "/vpn/v2").await.is_empty()
    })
    .await;
    let account_read = requests_to(&fake, "GET", "/vpn/v2").await;
    assert_eq!(
        header(&account_read[0], "authorization"),
        Some(format!("Bearer {access}").as_str())
    );
    assert_eq!(header(&account_read[0], "x-pm-uid"), Some("fake-uid-0001"));
    // Only the login that made the saved session.
    assert_eq!(requests_to(&fake, "POST", "/auth").await.len(), 1);
    assert_eq!(store.loads(), 1);
    // Once the store has handled the latest tokens, nothing was written.
    assert!(t.daemon.shutdown(WAIT).await, "the store did not settle");
    assert_eq!(store.saves(), 0, "the restored session was written again");
}

#[tokio::test(flavor = "multi_thread")]
async fn refreshed_tokens_are_saved() {
    let fake = FakeProton::start(without_two_factor()).await;
    let saved = fake_session(&fake).await;
    let old_refresh = saved.refresh_token.expose_secret().to_string();
    // The account read at restore gets 401 and renews the tokens.
    fake.expire_access_token();
    let store = MemoryStore::with_session(&saved);
    let t = TestDaemon::new(&fake).store(store.clone()).start().await;

    wait_for("the renewed tokens in the store", async || {
        store
            .session()
            .is_some_and(|s| s.refresh_token.expose_secret() != old_refresh)
    })
    .await;
    let stored = store.session().unwrap();
    let issued = fake.secrets();
    let newest_refresh = issued
        .iter()
        .rev()
        .find(|s| s.starts_with("fake-refresh-"))
        .unwrap();
    assert_eq!(stored.refresh_token.expose_secret(), newest_refresh);
    assert_eq!(stored.account_name, USERNAME);
    assert_eq!(*stored.vpn_key_seed, *saved.vpn_key_seed);
    assert_eq!(requests_to(&fake, "POST", "/auth/refresh").await.len(), 1);
    wait_for_session_state(&t.proxy, session_state::LOGGED_IN).await;
    wait_until::<bool>(&t.proxy, "SessionPersistent", |p| *p).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn refused_refresh_means_session_expired() {
    let fake = FakeProton::start(without_two_factor()).await;
    let saved = fake_session(&fake).await;
    fake.expire_access_token();
    fake.set_failure("/auth/refresh", Some(422));
    let store = MemoryStore::with_session(&saved);
    let t = TestDaemon::new(&fake).store(store.clone()).start().await;

    let (code, message) =
        wait_until::<(String, String)>(&t.proxy, "LastError", |e| !e.0.is_empty()).await;
    assert_eq!(code, last_error::SESSION_EXPIRED);
    assert!(!message.is_empty());
    assert_logged_out(&t).await;
    wait_for("the store emptied", async || store.session().is_none()).await;
    assert!(t.daemon.account().borrow().is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn missing_secret_service_still_logs_in() {
    let fake = FakeProton::start(without_two_factor()).await;
    // No store: the default.
    let t = TestDaemon::new(&fake).start().await;

    let (result, _) = login(&t.proxy, USERNAME, PASSWORD).await.unwrap();
    assert_eq!(result, login_result::LOGGED_IN);
    wait_for_session_state(&t.proxy, session_state::LOGGED_IN).await;
    // Nothing can make it true: give a wrong save the time to show.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!t.proxy.session_persistent().await.unwrap());
}

#[tokio::test(flavor = "multi_thread")]
async fn hanging_store_does_not_block_dbus() {
    let fake = FakeProton::start(without_two_factor()).await;
    let t = TestDaemon::new(&fake)
        .store(Arc::new(HangingStore))
        .start()
        .await;

    let started = Instant::now();
    assert_eq!(t.proxy.version().await.unwrap(), env!("CARGO_PKG_VERSION"));
    assert!(started.elapsed() < Duration::from_secs(1));
    wait_for_session_state(&t.proxy, session_state::RESTORING).await;

    let started = Instant::now();
    let (result, _) = login(&t.proxy, USERNAME, PASSWORD).await.unwrap();
    assert_eq!(result, login_result::LOGGED_IN);
    assert!(started.elapsed() < WAIT, "{:?}", started.elapsed());
    wait_for_session_state(&t.proxy, session_state::LOGGED_IN).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!t.proxy.session_persistent().await.unwrap());

    let started = Instant::now();
    t.proxy.logout().await.unwrap();
    assert!(started.elapsed() < WAIT, "{:?}", started.elapsed());
    assert_logged_out(&t).await;
    // The stop does not wait for ever on a store that hangs.
    assert!(!t.daemon.shutdown(Duration::from_millis(300)).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn logout_clears_everything() {
    let fake = FakeProton::start(without_two_factor()).await;
    let store = MemoryStore::new();
    let t = TestDaemon::new(&fake).store(store.clone()).start().await;
    login(&t.proxy, USERNAME, PASSWORD).await.unwrap();
    wait_until::<bool>(&t.proxy, "SessionPersistent", |p| *p).await;

    t.proxy.logout().await.unwrap();
    // Deleted before the reply.
    assert!(store.session().is_none());
    assert_logged_out(&t).await;
    // The server logout goes on in the background.
    wait_for("DELETE /auth", async || {
        requests_to(&fake, "DELETE", "/auth").await.len() == 1
    })
    .await;
    wait_for("the client session cleared", async || {
        t.daemon.api.session_tokens().is_none()
    })
    .await;
    assert!(t.daemon.account().borrow().is_none());

    // Idempotent.
    t.proxy.logout().await.unwrap();
    assert_logged_out(&t).await;

    // The local cleanup happens when DELETE /auth fails too.
    login(&t.proxy, USERNAME, PASSWORD).await.unwrap();
    wait_until::<bool>(&t.proxy, "SessionPersistent", |p| *p).await;
    fake.set_failure("/auth", Some(500));
    t.proxy.logout().await.unwrap();
    assert_logged_out(&t).await;
    wait_for("the store emptied", async || store.session().is_none()).await;
    wait_for("the second DELETE /auth", async || {
        requests_to(&fake, "DELETE", "/auth").await.len() == 2
    })
    .await;
    wait_for("the client session cleared", async || {
        t.daemon.api.session_tokens().is_none()
    })
    .await;

    fake.set_failure("/auth", None);
    let (result, _) = login(&t.proxy, USERNAME, PASSWORD).await.unwrap();
    assert_eq!(result, login_result::LOGGED_IN);
}

#[tokio::test(flavor = "multi_thread")]
async fn logout_replies_once_the_saved_session_is_deleted() {
    let fake = FakeProton::start(without_two_factor()).await;
    let store = MemoryStore::new();
    let t = TestDaemon::new(&fake).store(store.clone()).start().await;
    login(&t.proxy, USERNAME, PASSWORD).await.unwrap();
    wait_until::<bool>(&t.proxy, "SessionPersistent", |p| *p).await;

    // The delete waits a while: so does the reply.
    store.hold_deletes();
    let proxy = t.proxy.clone();
    let logout = tokio::spawn(async move { proxy.logout().await });
    wait_for("the delete", async || store.deletes() == 1).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!logout.is_finished(), "replied before the delete");
    store.release_deletes();
    logout.await.unwrap().unwrap();
    assert!(store.session().is_none());

    // A delete that never ends holds the reply 2 s at most.
    login(&t.proxy, USERNAME, PASSWORD).await.unwrap();
    wait_until::<bool>(&t.proxy, "SessionPersistent", |p| *p).await;
    store.hold_deletes();
    let started = Instant::now();
    t.proxy.logout().await.unwrap();
    let waited = started.elapsed();
    assert!(
        waited >= Duration::from_millis(1900) && waited < Duration::from_secs(4),
        "{waited:?}"
    );
    assert_logged_out(&t).await;
    store.release_deletes();
}

#[tokio::test(flavor = "multi_thread")]
async fn logout_does_not_wait_for_the_server() {
    let fake = FakeProton::start(without_two_factor()).await;
    let t = TestDaemon::new(&fake).start().await;
    login(&t.proxy, USERNAME, PASSWORD).await.unwrap();
    // 503 is retried after 3 to 8 s, three times.
    fake.set_failure("/auth", Some(503));

    let started = Instant::now();
    t.proxy.logout().await.unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
    assert_logged_out(&t).await;
    // A second logout does not wait for the first one's server logout.
    let started = Instant::now();
    t.proxy.logout().await.unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
    wait_for("DELETE /auth", async || {
        !requests_to(&fake, "DELETE", "/auth").await.is_empty()
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn failed_delete_is_retried() {
    let fake = FakeProton::start(without_two_factor()).await;
    let store = MemoryStore::new();
    let t = TestDaemon::new(&fake).store(store.clone()).start().await;
    login(&t.proxy, USERNAME, PASSWORD).await.unwrap();
    wait_until::<bool>(&t.proxy, "SessionPersistent", |p| *p).await;

    store.fail_next_deletes(1);
    t.proxy.logout().await.unwrap();
    assert_logged_out(&t).await;
    // What `main` does at a stop: wait for the store, here past the failure.
    assert!(t.daemon.shutdown(WAIT).await, "the delete was not done");
    assert!(store.session().is_none());
    assert_eq!(store.deletes(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn slow_save_still_marks_persistent() {
    let fake = FakeProton::start(without_two_factor()).await;
    let store = MemoryStore::new();
    store.set_save_delay(Duration::from_millis(50));
    let t = TestDaemon::new(&fake).store(store.clone()).start().await;

    let (result, _) = login(&t.proxy, USERNAME, PASSWORD).await.unwrap();
    assert_eq!(result, login_result::LOGGED_IN);
    wait_until::<bool>(&t.proxy, "SessionPersistent", |p| *p).await;
    assert!(store.session().is_some());
}

#[tokio::test(flavor = "multi_thread")]
async fn unreported_session_expiry_still_logs_out() {
    let fake = FakeProton::start(without_two_factor()).await;
    let store = MemoryStore::new();
    let t = TestDaemon::new(&fake).store(store.clone()).start().await;
    login(&t.proxy, USERNAME, PASSWORD).await.unwrap();
    wait_until::<bool>(&t.proxy, "SessionPersistent", |p| *p).await;
    let mut account = t.daemon.account();
    tokio::time::timeout(WAIT, account.wait_for(Option::is_some))
        .await
        .expect("account information within 5 s")
        .unwrap();

    // A request whose caller does not report the expiry.
    fake.expire_access_token();
    fake.set_failure("/auth/refresh", Some(422));
    let expired = velia_api::vpn::get_vpn_info(&t.daemon.api).await;
    assert!(
        matches!(expired, Err(velia_api::Error::SessionExpired)),
        "{expired:?}"
    );

    let (code, _) =
        wait_until::<(String, String)>(&t.proxy, "LastError", |e| !e.0.is_empty()).await;
    assert_eq!(code, last_error::SESSION_EXPIRED);
    assert_logged_out(&t).await;
    wait_for("the store emptied", async || store.session().is_none()).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn logout_during_second_factor_ends_the_session() {
    let fake = FakeProton::start(FakeConfig::default()).await;
    let t = TestDaemon::new(&fake).start().await;
    login(&t.proxy, USERNAME, PASSWORD).await.unwrap();
    wait_for_session_state(&t.proxy, session_state::TWO_FACTOR_REQUIRED).await;

    t.proxy.logout().await.unwrap();
    assert_logged_out(&t).await;
    wait_for("DELETE /auth", async || {
        requests_to(&fake, "DELETE", "/auth").await.len() == 1
    })
    .await;
    match t.proxy.submit_totp(TOTP).await {
        Err(DaemonError::InvalidState(_)) => {}
        other => panic!("expected InvalidState, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn login_clears_session_expired_error() {
    let fake = FakeProton::start(without_two_factor()).await;
    let saved = fake_session(&fake).await;
    fake.expire_access_token();
    fake.set_failure("/auth/refresh", Some(422));
    let store = MemoryStore::with_session(&saved);
    let t = TestDaemon::new(&fake).store(store.clone()).start().await;
    wait_until::<(String, String)>(&t.proxy, "LastError", |e| {
        e.0 == last_error::SESSION_EXPIRED
    })
    .await;
    assert_logged_out(&t).await;

    fake.set_failure("/auth/refresh", None);
    let (result, _) = login(&t.proxy, USERNAME, PASSWORD).await.unwrap();
    assert_eq!(result, login_result::LOGGED_IN);
    let (code, message) =
        wait_until::<(String, String)>(&t.proxy, "LastError", |e| e.0.is_empty()).await;
    assert!(message.is_empty(), "{message}");
    assert!(code.is_empty());
}

/// The first access token the fake issued.
fn first_access_token(fake: &FakeProton) -> String {
    fake.secrets()
        .into_iter()
        .find(|s| s.starts_with("fake-access-"))
        .expect("an access token was issued")
}

/// Whether `DELETE /auth` went out with `access_token`.
async fn deleted_with(fake: &FakeProton, access_token: &str) -> bool {
    let bearer = format!("Bearer {access_token}");
    requests_to(fake, "DELETE", "/auth").await.iter().any(|r| {
        header(r, "authorization") == Some(bearer.as_str())
            && header(r, "x-pm-uid") == Some("fake-uid-0001")
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn restarted_login_ends_the_pending_server_session() {
    let fake = FakeProton::start(FakeConfig::default()).await;
    let t = TestDaemon::new(&fake).start().await;
    let (result, _) = login(&t.proxy, USERNAME, PASSWORD).await.unwrap();
    assert_eq!(result, login_result::TWO_FACTOR_REQUIRED);
    let pending = first_access_token(&fake);

    // A new login drops the session that waits for its second factor.
    let (result, _) = login(&t.proxy, USERNAME, PASSWORD).await.unwrap();
    assert_eq!(result, login_result::TWO_FACTOR_REQUIRED);
    wait_for("DELETE /auth of the dropped session", async || {
        deleted_with(&fake, &pending).await
    })
    .await;
    // The session of the new login is not touched.
    let (result, _) = t.proxy.submit_totp(TOTP).await.unwrap();
    assert_eq!(result, login_result::LOGGED_IN);
    assert_eq!(requests_to(&fake, "DELETE", "/auth").await.len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn logout_while_restoring_ends_the_saved_session() {
    let fake = FakeProton::start(without_two_factor()).await;
    let saved = fake_session(&fake).await;
    let access = saved.access_token.expose_secret().to_string();
    let store = MemoryStore::holding_load(&saved);
    let t = TestDaemon::new(&fake).store(store.clone()).start().await;
    wait_for_session_state(&t.proxy, session_state::RESTORING).await;

    t.proxy.logout().await.unwrap();
    assert_logged_out(&t).await;
    // The restore reads the session after the logout: it ends it on the
    // server and restores nothing.
    store.release_load();
    wait_for("DELETE /auth of the saved session", async || {
        deleted_with(&fake, &access).await
    })
    .await;
    assert_logged_out(&t).await;
    assert!(t.daemon.api.session_tokens().is_none());
    wait_for("the store emptied", async || store.session().is_none()).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn logout_does_not_wait_for_a_queued_login() {
    let fake = FakeProton::start(without_two_factor()).await;
    let t = TestDaemon::new(&fake).start().await;
    login(&t.proxy, USERNAME, PASSWORD).await.unwrap();
    // The server logout takes 6 to 16 s: 503 is retried after 3 to 8 s.
    fake.set_failure("/auth", Some(503));
    t.proxy.logout().await.unwrap();

    // This login waits for the server logout before it sends anything.
    let proxy = t.proxy.clone();
    let queued = tokio::spawn(async move { login(&proxy, USERNAME, PASSWORD).await });
    tokio::time::sleep(Duration::from_millis(300)).await;
    let started = Instant::now();
    t.proxy.logout().await.unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "{:?}",
        started.elapsed()
    );
    match tokio::time::timeout(Duration::from_secs(1), queued).await {
        Ok(Ok(Err(DaemonError::InvalidState(_)))) => {}
        other => panic!("the queued login: expected InvalidState at once, got {other:?}"),
    }
    assert_logged_out(&t).await;
    // Only the first login reached the API.
    assert_eq!(requests_to(&fake, "POST", "/auth/info").await.len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn logout_cancels_a_login_reading_its_password() {
    let fake = FakeProton::start(FakeConfig::default()).await;
    let t = TestDaemon::new(&fake).start().await;

    // The writer stays open: the login waits for the rest of the password.
    let (reader, writer) = std::io::pipe().unwrap();
    let proxy = t.proxy.clone();
    let started = Instant::now();
    let reading = tokio::spawn(async move {
        proxy
            .login(USERNAME, OwnedFd::from(reader).into(), HashMap::new())
            .await
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    let logout_started = Instant::now();
    t.proxy.logout().await.unwrap();
    assert!(
        logout_started.elapsed() < Duration::from_secs(1),
        "{:?}",
        logout_started.elapsed()
    );
    match reading.await.unwrap() {
        Err(DaemonError::InvalidState(_)) => {}
        other => panic!("the login: expected InvalidState, got {other:?}"),
    }
    // Long before the 5 s the password may take.
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "{:?}",
        started.elapsed()
    );
    drop(writer);
    assert_logged_out(&t).await;
    assert!(fake.requests().await.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn restore_finishing_after_a_cancelling_login() {
    let fake = FakeProton::start(without_two_factor()).await;
    let saved = fake_session(&fake).await;
    let store = MemoryStore::holding_load(&saved);
    let t = TestDaemon::new(&fake).store(store.clone()).start().await;
    wait_for_session_state(&t.proxy, session_state::RESTORING).await;

    let (result, _) = login(&t.proxy, USERNAME, PASSWORD).await.unwrap();
    assert_eq!(result, login_result::LOGGED_IN);
    wait_until::<bool>(&t.proxy, "SessionPersistent", |p| *p).await;
    let seed = t.daemon.vpn_keys().expect("keys of the login").seed();
    let tokens = t.daemon.api.session_tokens().expect("tokens of the login");
    wait_for("GET /vpn/v2", async || {
        !requests_to(&fake, "GET", "/vpn/v2").await.is_empty()
    })
    .await;

    // The saved session arrives after the login: nothing changes.
    store.release_load();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(t.daemon.shutdown(WAIT).await, "the store did not settle");
    wait_for_session_state(&t.proxy, session_state::LOGGED_IN).await;
    assert_eq!(*t.daemon.vpn_keys().expect("keys").seed(), *seed);
    assert_ne!(*seed, *saved.vpn_key_seed);
    let now = t.daemon.api.session_tokens().expect("tokens");
    assert_eq!(
        now.access_token.expose_secret(),
        tokens.access_token.expose_secret()
    );
    let stored = store.session().expect("the login's session");
    assert_eq!(
        stored.access_token.expose_secret(),
        tokens.access_token.expose_secret()
    );
    assert_eq!(*stored.vpn_key_seed, *seed);
    assert_eq!(store.loads(), 1);
    assert_eq!(requests_to(&fake, "GET", "/vpn/v2").await.len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn logout_during_a_login_step() {
    let fake = FakeProton::start(without_two_factor()).await;
    let store = MemoryStore::new();
    let t = TestDaemon::new(&fake).store(store.clone()).start().await;
    fake.set_delay("/auth", Some(Duration::from_secs(1)));

    let proxy = t.proxy.clone();
    let logging_in = tokio::spawn(async move { login(&proxy, USERNAME, PASSWORD).await });
    wait_for("POST /auth", async || {
        !requests_to(&fake, "POST", "/auth").await.is_empty()
    })
    .await;
    // The logout waits for the step, then ends what it made.
    t.proxy.logout().await.unwrap();
    let (result, _) = logging_in.await.unwrap().unwrap();
    assert_eq!(result, login_result::LOGGED_IN);
    assert_logged_out(&t).await;
    wait_for("DELETE /auth", async || {
        requests_to(&fake, "DELETE", "/auth").await.len() == 1
    })
    .await;
    wait_for("the client session cleared", async || {
        t.daemon.api.session_tokens().is_none()
    })
    .await;
    assert!(t.daemon.shutdown(WAIT).await, "the store did not settle");
    assert!(store.session().is_none());
}
