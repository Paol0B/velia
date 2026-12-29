//! The session in a Secret Service: a private gnome-keyring on a private
//! bus, never the user's.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use secrecy::ExposeSecret;
use velia_api::keys::VpnKeys;
use velia_daemon::{
    BoxFuture, LazyStore, SECRET_ATTRIBUTES, SECRET_LABEL, SecretServiceStore, SessionStore,
    StoreError, StoredSession,
};
use velia_testkit::PrivateBus;

const ACCOUNT: &str = "velia-test@example.org";

fn session(access: &str, refresh: &str) -> StoredSession {
    StoredSession {
        uid: "uid-0001".to_string(),
        access_token: access.into(),
        refresh_token: refresh.into(),
        account_name: ACCOUNT.to_string(),
        vpn_key_seed: VpnKeys::generate().seed(),
    }
}

fn assert_same(a: &StoredSession, b: &StoredSession) {
    assert_eq!(a.uid, b.uid);
    assert_eq!(
        a.access_token.expose_secret(),
        b.access_token.expose_secret()
    );
    assert_eq!(
        a.refresh_token.expose_secret(),
        b.refresh_token.expose_secret()
    );
    assert_eq!(a.account_name, b.account_name);
    assert_eq!(*a.vpn_key_seed, *b.vpn_key_seed);
}

#[tokio::test(flavor = "multi_thread")]
async fn secret_service_round_trip() {
    let bus = PrivateBus::start().expect("private bus");
    let _keyring = bus.start_secret_service().expect("private keyring");
    let conn = bus.connect().await.unwrap();
    let store = SecretServiceStore::connect(Some(conn.clone()))
        .await
        .expect("Secret Service");

    assert!(store.load().await.unwrap().is_none());
    let first = session("access-1", "refresh-1");
    store.save(&first).await.unwrap();
    assert_same(&store.load().await.unwrap().expect("saved"), &first);
    // A new save replaces the item.
    let second = session("access-2", "refresh-2");
    store.save(&second).await.unwrap();
    assert_same(&store.load().await.unwrap().expect("saved"), &second);

    let service = oo7::dbus::Service::new_with_connection(&conn)
        .await
        .unwrap();
    let collection = service.default_collection().await.unwrap();
    let items = collection.search_items(&SECRET_ATTRIBUTES).await.unwrap();
    assert_eq!(items.len(), 1);
    let mut attributes = items[0].attributes().await.unwrap();
    // gnome-keyring adds the schema of an item it has read back from its
    // keyring file, which it may do at any time: only its generic schema
    // is allowed besides Velia's own attributes.
    if let Some(schema) = attributes.remove("xdg:schema") {
        assert_eq!(schema, "org.freedesktop.Secret.Generic");
    }
    let expected: HashMap<String, String> = SECRET_ATTRIBUTES
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    assert_eq!(attributes, expected);
    assert!(
        !attributes
            .iter()
            .any(|(k, v)| k.contains("velia-test") || v.contains("velia-test")),
        "{attributes:?}"
    );
    assert_eq!(items[0].label().await.unwrap(), SECRET_LABEL);

    store.delete().await.unwrap();
    assert!(store.load().await.unwrap().is_none());
    assert!(
        collection
            .search_items(&SECRET_ATTRIBUTES)
            .await
            .unwrap()
            .is_empty()
    );
    // Deleting nothing is not an error.
    store.delete().await.unwrap();
}

/// A locked keyring is unlocked, with a prompt, only to reach a Velia item:
/// with none, start and logout leave it locked. The private keyring has no
/// prompter, so an unlock would fail or hang.
#[tokio::test(flavor = "multi_thread")]
async fn locked_keyring_without_an_item_stays_locked() {
    let bus = PrivateBus::start().expect("private bus");
    let _keyring = bus.start_secret_service().expect("private keyring");
    let conn = bus.connect().await.unwrap();
    let store = SecretServiceStore::connect(Some(conn.clone()))
        .await
        .expect("Secret Service");
    let service = oo7::dbus::Service::new_with_connection(&conn)
        .await
        .unwrap();
    let collection = service.default_collection().await.unwrap();
    collection.lock(None).await.expect("lock the keyring");
    assert!(collection.is_locked().await.unwrap());

    let loaded = tokio::time::timeout(Duration::from_secs(5), store.load())
        .await
        .expect("load answers within 5 s");
    assert!(loaded.expect("load").is_none());
    tokio::time::timeout(Duration::from_secs(5), store.delete())
        .await
        .expect("delete answers within 5 s")
        .expect("delete");
    assert!(collection.is_locked().await.unwrap());
}

/// The keyring restarts, as after a crash: the store connects again.
#[tokio::test(flavor = "multi_thread")]
async fn lazy_store_follows_a_restarted_keyring() {
    let bus = PrivateBus::start().expect("private bus");
    let keyring = bus.start_secret_service().expect("private keyring");
    let conn = bus.connect().await.unwrap();
    let connect = move || -> BoxFuture<'static, Result<Arc<dyn SessionStore>, StoreError>> {
        let conn = conn.clone();
        Box::pin(async move {
            let store = SecretServiceStore::connect(Some(conn)).await?;
            Ok(Arc::new(store) as Arc<dyn SessionStore>)
        })
    };
    let store = LazyStore::new(Arc::new(connect), Duration::from_secs(5));
    store.save(&session("access-1", "refresh-1")).await.unwrap();

    drop(keyring);
    let _keyring = bus.start_secret_service().expect("restarted keyring");
    let second = session("access-2", "refresh-2");
    // The call that finds the old connection broken may fail; the next one
    // connects again.
    if let Err(e) = store.save(&second).await {
        eprintln!("first save after the restart: {e}");
        store.save(&second).await.unwrap();
    }
    assert_same(&store.load().await.unwrap().expect("saved"), &second);
}
