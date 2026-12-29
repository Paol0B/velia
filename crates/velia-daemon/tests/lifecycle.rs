//! The daemon's stop and its session store across starts: a stop that keeps
//! a renewed refresh token, a Secret Service that appears late, and the marker
//! that makes the next start forget a session the user logged out of.

mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use common::*;
use secrecy::ExposeSecret;
use velia_daemon::{BoxFuture, LazyStore, RESTORE_LIMIT, SessionStore, StoreError};
use velia_dbus::session_state;
use velia_testkit::{FakeConfig, FakeProton};

fn without_two_factor() -> FakeConfig {
    FakeConfig {
        totp: None,
        ..FakeConfig::default()
    }
}

/// A daemon that restored a saved session and read the account with it.
async fn restored(fake: &FakeProton) -> (TestDaemon, Arc<MemoryStore>) {
    let saved = fake_session(fake).await;
    let store = MemoryStore::with_session(&saved);
    let t = TestDaemon::new(fake).store(store.clone()).start().await;
    wait_for_session_state(&t.proxy, session_state::LOGGED_IN).await;
    let mut account = t.daemon.account();
    tokio::time::timeout(WAIT, account.wait_for(Option::is_some))
        .await
        .expect("account information within 5 s")
        .expect("account sender alive");
    (t, store)
}

/// The last refresh token the fake issued.
fn newest_refresh_token(fake: &FakeProton) -> String {
    fake.secrets()
        .into_iter()
        .rev()
        .find(|s| s.starts_with("fake-refresh-"))
        .expect("a refresh token was issued")
}

/// Expires the access token and starts a read that renews it, whose
/// `POST /auth/refresh` gets its reply after `delay`. Returns once the
/// refresh reached the fake.
async fn start_slow_refresh(t: &TestDaemon, fake: &FakeProton, delay: Duration) {
    let before = requests_to(fake, "POST", "/auth/refresh").await.len();
    fake.expire_access_token();
    fake.set_delay("/auth/refresh", Some(delay));
    let api = Arc::clone(&t.daemon.api);
    tokio::spawn(async move { velia_api::vpn::get_vpn_info(&api).await });
    wait_for("POST /auth/refresh", async || {
        requests_to(fake, "POST", "/auth/refresh").await.len() > before
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn stop_during_refresh_keeps_the_new_token() {
    let fake = FakeProton::start(without_two_factor()).await;
    let (t, store) = restored(&fake).await;
    let old_refresh = store.session().unwrap().refresh_token;

    start_slow_refresh(&t, &fake, Duration::from_secs(2)).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let started = Instant::now();
    assert!(t.daemon.shutdown(Duration::from_secs(10)).await);
    assert!(
        started.elapsed() >= Duration::from_secs(1),
        "the stop did not wait for the refresh: {:?}",
        started.elapsed()
    );

    let stored = store.session().expect("a saved session");
    let newest = newest_refresh_token(&fake);
    assert_ne!(newest.as_str(), old_refresh.expose_secret());
    assert_eq!(stored.refresh_token.expose_secret(), newest);
    assert_eq!(requests_to(&fake, "POST", "/auth/refresh").await.len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn shutdown_gives_up_at_its_limit() {
    let fake = FakeProton::start(without_two_factor()).await;
    let (t, _store) = restored(&fake).await;

    start_slow_refresh(&t, &fake, Duration::from_secs(5)).await;
    let started = Instant::now();
    assert!(!t.daemon.shutdown(Duration::from_secs(1)).await);
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn store_that_appears_late_still_restores() {
    let fake = FakeProton::start(without_two_factor()).await;
    let saved = fake_session(&fake).await;
    let store = MemoryStore::with_session(&saved);
    let attempts = Arc::new(AtomicUsize::new(0));
    // The Secret Service is on the bus 3 s after the start.
    let appears = Instant::now() + Duration::from_secs(3);
    let connect = {
        let store = Arc::clone(&store);
        let attempts = Arc::clone(&attempts);
        move || -> BoxFuture<'static, Result<Arc<dyn SessionStore>, StoreError>> {
            let store: Arc<dyn SessionStore> = store.clone();
            let attempts = Arc::clone(&attempts);
            Box::pin(async move {
                attempts.fetch_add(1, Ordering::SeqCst);
                if Instant::now() < appears {
                    Err(StoreError::Unavailable("not on the bus yet".into()))
                } else {
                    Ok(store)
                }
            })
        }
    };
    let lazy = LazyStore::new(Arc::new(connect), RESTORE_LIMIT);
    let t = TestDaemon::new(&fake).store(Arc::new(lazy)).start().await;

    wait_for_session_state(&t.proxy, session_state::RESTORING).await;
    wait_until_within::<String>(&t.proxy, "SessionState", Duration::from_secs(10), |s| {
        s == session_state::LOGGED_IN
    })
    .await;
    wait_until::<bool>(&t.proxy, "SessionPersistent", |p| *p).await;
    assert_eq!(
        *t.daemon.vpn_keys().expect("restored keys").seed(),
        *saved.vpn_key_seed
    );
    assert!(attempts.load(Ordering::SeqCst) >= 2, "no new try");
    assert_eq!(store.loads(), 1);
}

/// The forget-session marker of `t`.
fn marker(t: &TestDaemon) -> PathBuf {
    t.daemon.config.state_dir.join("forget-session")
}

/// A daemon logged in with a saved session.
async fn logged_in(fake: &FakeProton, store: &Arc<MemoryStore>) -> TestDaemon {
    let t = TestDaemon::new(fake).store(store.clone()).start().await;
    login(&t.proxy, USERNAME, PASSWORD).await.unwrap();
    wait_until::<bool>(&t.proxy, "SessionPersistent", |p| *p).await;
    t
}

#[tokio::test(flavor = "multi_thread")]
async fn dismissed_delete_writes_marker_and_next_start_deletes() {
    let fake = FakeProton::start(without_two_factor()).await;
    let store = MemoryStore::new();
    let first = logged_in(&fake, &store).await;
    let marker = marker(&first);

    store.dismiss_next_deletes(1);
    first.proxy.logout().await.unwrap();
    wait_for("the marker", async || marker.exists()).await;
    let metadata = std::fs::metadata(&marker).unwrap();
    assert_eq!(metadata.len(), 0);
    assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
    let directory = std::fs::metadata(&first.daemon.config.state_dir).unwrap();
    assert_eq!(directory.permissions().mode() & 0o777, 0o700);
    // No new unlock prompt: the delete is not tried again.
    assert!(
        first.daemon.shutdown(WAIT).await,
        "the store did not settle"
    );
    assert_eq!(store.deletes(), 1);
    assert!(store.session().is_some(), "the dismissed delete kept it");

    // The next start deletes the session instead of restoring it.
    let state_dir = first.daemon.config.state_dir.clone();
    let second = TestDaemon::new(&fake)
        .store(store.clone())
        .config(|c| c.state_dir = state_dir)
        .start()
        .await;
    wait_for("the saved session deleted", async || {
        store.session().is_none()
    })
    .await;
    wait_for("the marker removed", async || !marker.exists()).await;
    // Only the first start loaded.
    assert_eq!(store.loads(), 1, "the forgotten session was loaded");
    assert_eq!(
        second.proxy.session_state().await.unwrap(),
        session_state::LOGGED_OUT
    );
    assert!(!*second.daemon.logged_in().borrow());
    assert!(second.daemon.api.session_tokens().is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn three_failed_deletes_write_marker() {
    let fake = FakeProton::start(without_two_factor()).await;
    let store = MemoryStore::new();
    let t = logged_in(&fake, &store).await;
    let marker = marker(&t);

    store.fail_next_deletes(3);
    t.proxy.logout().await.unwrap();
    // Tries after 0, 1 and 3 s.
    wait_for("the marker", async || marker.exists()).await;
    assert!(t.daemon.shutdown(WAIT).await, "the store did not settle");
    assert_eq!(store.deletes(), 3);
    assert!(store.session().is_some());

    // A new login's save replaces the item: the marker goes.
    login(&t.proxy, USERNAME, PASSWORD).await.unwrap();
    wait_until::<bool>(&t.proxy, "SessionPersistent", |p| *p).await;
    wait_for("the marker removed", async || !marker.exists()).await;
    assert_eq!(store.deletes(), 3);
}

#[tokio::test(flavor = "multi_thread")]
async fn stop_does_not_wait_long_for_a_hanging_store() {
    let fake = FakeProton::start(without_two_factor()).await;
    let t = TestDaemon::new(&fake)
        .store(Arc::new(HangingStore))
        .start()
        .await;
    login(&t.proxy, USERNAME, PASSWORD).await.unwrap();

    // The save of the login waits for ever, as on an unanswered prompt.
    let started = Instant::now();
    let stopped = tokio::time::timeout(
        Duration::from_secs(15),
        t.daemon.shutdown(Duration::from_secs(60)),
    )
    .await;
    assert_eq!(stopped, Ok(false), "{:?}", started.elapsed());
    let waited = started.elapsed();
    assert!(
        waited >= Duration::from_secs(9) && waited < Duration::from_secs(12),
        "{waited:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn successful_delete_clears_the_marker_written_ahead() {
    let fake = FakeProton::start(without_two_factor()).await;
    let store = MemoryStore::new();
    let t = logged_in(&fake, &store).await;
    let marker = marker(&t);
    store.watch_file_on_delete(marker.clone());

    t.proxy.logout().await.unwrap();
    assert!(t.daemon.shutdown(WAIT).await, "the store did not settle");
    assert_eq!(
        store.seen_at_deletes(),
        [true],
        "no marker during the delete"
    );
    assert!(!marker.exists());
    assert!(store.session().is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn delete_that_never_finishes_leaves_the_marker() {
    let fake = FakeProton::start(without_two_factor()).await;
    let store = MemoryStore::new();
    let first = logged_in(&fake, &store).await;
    let marker = marker(&first);

    store.hang_next_deletes(1);
    first.proxy.logout().await.unwrap();
    wait_for("the marker", async || marker.exists()).await;
    // A stop, or a crash, now leaves the session saved.
    assert!(!first.daemon.shutdown(Duration::from_millis(300)).await);
    assert!(store.session().is_some());

    let state_dir = first.daemon.config.state_dir.clone();
    let second = TestDaemon::new(&fake)
        .store(store.clone())
        .config(|c| c.state_dir = state_dir)
        .start()
        .await;
    wait_for("the saved session deleted", async || {
        store.session().is_none()
    })
    .await;
    wait_for("the marker removed", async || !marker.exists()).await;
    // Only the first start loaded.
    assert_eq!(store.loads(), 1, "the forgotten session was loaded");
    assert!(!*second.daemon.logged_in().borrow());
}

#[tokio::test(flavor = "multi_thread")]
async fn failed_delete_superseded_by_a_failed_save_keeps_the_marker() {
    let fake = FakeProton::start(without_two_factor()).await;
    let store = MemoryStore::new();
    let t = logged_in(&fake, &store).await;
    let marker = marker(&t);
    let logged_out = store.session().unwrap().refresh_token;

    // The delete fails once it is let go, and by then the save of the next
    // login waits behind it: the save comes first, and fails too.
    store.hold_deletes();
    store.fail_next_deletes(1);
    store.fail_next_saves(1);
    t.proxy.logout().await.unwrap();
    login(&t.proxy, USERNAME, PASSWORD).await.unwrap();
    store.release_deletes();
    wait_for("the save of the new login", async || store.saves() == 2).await;
    assert!(t.daemon.shutdown(WAIT).await, "the store did not settle");

    assert_eq!(store.deletes(), 1, "the delete was tried again");
    assert!(!t.proxy.session_persistent().await.unwrap());
    let kept = store
        .session()
        .expect("the logged-out session is still saved");
    assert_eq!(
        kept.refresh_token.expose_secret(),
        logged_out.expose_secret()
    );
    assert!(marker.exists(), "nothing asks the next start to forget it");
}

#[tokio::test(flavor = "multi_thread")]
async fn logout_behind_a_held_save_marks_at_once() {
    let fake = FakeProton::start(without_two_factor()).await;
    let store = MemoryStore::new();
    store.hold_saves();
    let t = TestDaemon::new(&fake).store(store.clone()).start().await;
    let marker = marker(&t);
    // The save of the login waits, as on an unanswered unlock prompt.
    login(&t.proxy, USERNAME, PASSWORD).await.unwrap();
    wait_for("the save of the login", async || store.saves() == 1).await;
    store.watch_file_on_delete(marker.clone());

    // The delete waits behind the save: the marker does not.
    t.proxy.logout().await.unwrap();
    wait_for("the marker", async || marker.exists()).await;
    assert!(!t.daemon.shutdown(Duration::from_millis(300)).await);
    assert!(marker.exists(), "a stop now would restore the session");

    // The save of the logged-out session ends: the marker stays until the
    // delete works.
    store.release_saves();
    wait_for("the saved session deleted", async || {
        store.deletes() == 1 && store.session().is_none()
    })
    .await;
    assert_eq!(
        store.seen_at_deletes(),
        [true],
        "the save removed the marker"
    );
    wait_for("the marker removed", async || !marker.exists()).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn refresh_during_the_store_drain_is_kept() {
    let fake = FakeProton::start(without_two_factor()).await;
    let (t, store) = restored(&fake).await;
    store.set_save_delay(Duration::from_millis(1500));
    // A first refresh: the store saves its tokens slowly.
    fake.expire_access_token();
    velia_api::vpn::get_vpn_info(&t.daemon.api).await.unwrap();
    wait_for("the save of the renewed tokens", async || {
        store.saves() == 1
    })
    .await;

    let daemon = Arc::clone(&t.daemon);
    let stopping = tokio::spawn(async move { daemon.shutdown(Duration::from_secs(10)).await });
    tokio::time::sleep(Duration::from_millis(200)).await;
    // A second refresh starts while the stop waits for the store.
    start_slow_refresh(&t, &fake, Duration::from_millis(500)).await;

    assert!(stopping.await.unwrap());
    let stored = store.session().expect("a saved session");
    assert_eq!(
        stored.refresh_token.expose_secret(),
        newest_refresh_token(&fake)
    );
    assert_eq!(requests_to(&fake, "POST", "/auth/refresh").await.len(), 2);
}

/// A connection to `store` that works while `available` holds; `connected`
/// counts the connections made.
fn connect_to(
    store: Arc<MemoryStore>,
    available: Arc<AtomicBool>,
    connected: Arc<AtomicUsize>,
) -> impl Fn() -> BoxFuture<'static, Result<Arc<dyn SessionStore>, StoreError>> + Send + Sync {
    move || -> BoxFuture<'static, Result<Arc<dyn SessionStore>, StoreError>> {
        let store: Arc<dyn SessionStore> = store.clone();
        let available = available.load(Ordering::SeqCst);
        let connected = Arc::clone(&connected);
        Box::pin(async move {
            if !available {
                return Err(StoreError::Unavailable("not on the bus".into()));
            }
            connected.fetch_add(1, Ordering::SeqCst);
            Ok(store)
        })
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn lazy_store_connects_for_save_and_delete() {
    let fake = FakeProton::start(without_two_factor()).await;
    let store = MemoryStore::new();
    let available = Arc::new(AtomicBool::new(false));
    let connected = Arc::new(AtomicUsize::new(0));
    let connect = connect_to(store.clone(), available.clone(), connected.clone());
    // The restore gives up after 1 s without a Secret Service.
    let lazy = LazyStore::new(Arc::new(connect), Duration::from_secs(1));
    let t = TestDaemon::new(&fake).store(Arc::new(lazy)).start().await;
    wait_for_session_state(&t.proxy, session_state::LOGGED_OUT).await;
    assert_eq!(store.loads(), 0);

    // It appears: the save of the login connects.
    available.store(true, Ordering::SeqCst);
    login(&t.proxy, USERNAME, PASSWORD).await.unwrap();
    wait_until::<bool>(&t.proxy, "SessionPersistent", |p| *p).await;
    assert!(store.session().is_some());
    t.proxy.logout().await.unwrap();
    wait_for("the store emptied", async || store.session().is_none()).await;
    // One connection served both.
    assert_eq!(connected.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn lazy_store_connects_again_after_a_failure() {
    let fake = FakeProton::start(without_two_factor()).await;
    let saved = fake_session(&fake).await;
    let store = MemoryStore::with_session(&saved);
    let connected = Arc::new(AtomicUsize::new(0));
    let connect = connect_to(
        store.clone(),
        Arc::new(AtomicBool::new(true)),
        connected.clone(),
    );
    let lazy = LazyStore::new(Arc::new(connect), RESTORE_LIMIT);
    let t = TestDaemon::new(&fake).store(Arc::new(lazy)).start().await;
    wait_for_session_state(&t.proxy, session_state::LOGGED_IN).await;
    assert_eq!(connected.load(Ordering::SeqCst), 1);

    // The save of renewed tokens fails, as on a keyring that restarted.
    store.fail_next_saves(1);
    fake.expire_access_token();
    velia_api::vpn::get_vpn_info(&t.daemon.api).await.unwrap();
    wait_until::<bool>(&t.proxy, "SessionPersistent", |p| !*p).await;

    // The next save connects again.
    fake.expire_access_token();
    velia_api::vpn::get_vpn_info(&t.daemon.api).await.unwrap();
    wait_until::<bool>(&t.proxy, "SessionPersistent", |p| *p).await;
    assert_eq!(connected.load(Ordering::SeqCst), 2);
    let stored = store.session().expect("a saved session");
    assert_eq!(
        stored.refresh_token.expose_secret(),
        newest_refresh_token(&fake)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn unreadable_state_dir_forgets_the_session() {
    let fake = FakeProton::start(without_two_factor()).await;
    let saved = fake_session(&fake).await;
    let store = MemoryStore::with_session(&saved);
    // A file where the state directory should be: the marker cannot be read.
    let dir = tempfile::TempDir::new().unwrap();
    let not_a_directory = dir.path().join("state");
    std::fs::write(&not_a_directory, b"").unwrap();
    let t = TestDaemon::new(&fake)
        .store(store.clone())
        .config(|c| c.state_dir = not_a_directory)
        .start()
        .await;

    wait_for("the saved session deleted", async || {
        store.session().is_none()
    })
    .await;
    assert_eq!(store.loads(), 0, "the session was loaded");
    assert_eq!(
        t.proxy.session_state().await.unwrap(),
        session_state::LOGGED_OUT
    );
    assert!(t.daemon.api.session_tokens().is_none());
}
