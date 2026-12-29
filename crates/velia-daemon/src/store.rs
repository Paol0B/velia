//! Where the session survives a restart: the Secret Service, through the
//! D-Bus backend of `oo7`, reached when first needed ([`LazyStore`]), or
//! nowhere ([`NoStore`]).

use std::fmt;
use std::future::Future;
use std::pin::Pin;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use oo7::dbus::{Collection, Item, Service, ServiceError};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

mod lazy;

pub use lazy::LazyStore;

/// A boxed future that can move between threads, as `futures` defines it.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// The attributes of the Secret Service item, which find it again. They
/// never name the account.
pub const SECRET_ATTRIBUTES: [(&str, &str); 2] =
    [("application", velia_core::APP_ID), ("type", "session")];
/// The label the user sees in the keyring manager.
pub const SECRET_LABEL: &str = "Velia session";

const FORMAT_VERSION: u32 = 1;
const SEED_LEN: usize = 32;
/// Base64 of the seed, padded.
const SEED_BASE64_LEN: usize = 44;
/// Room in the JSON for the field names and punctuation around the values.
const JSON_OVERHEAD: usize = 128;
/// Bytes a JSON string takes at most per byte of its value: `\u00XX`.
const JSON_ESCAPE_MAX: usize = 6;

/// A session and the seed of its VPN key pair, as stored. No `Clone`, and
/// `Debug` prints nothing of it.
///
/// Stored as JSON
/// `{"Version":1,"Uid","AccessToken","RefreshToken","AccountName","VpnKeySeed"}`,
/// the seed in base64.
pub struct StoredSession {
    pub uid: String,
    pub access_token: SecretString,
    pub refresh_token: SecretString,
    pub account_name: String,
    pub vpn_key_seed: Zeroizing<[u8; SEED_LEN]>,
}

impl fmt::Debug for StoredSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredSession").finish_non_exhaustive()
    }
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct StoredJson<'a> {
    version: u32,
    uid: &'a str,
    access_token: &'a str,
    refresh_token: &'a str,
    account_name: &'a str,
    vpn_key_seed: &'a str,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct StoredVersion {
    version: u32,
}

/// No `Debug`: it carries the tokens.
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct StoredJsonV1 {
    uid: String,
    access_token: SecretString,
    refresh_token: SecretString,
    account_name: String,
    vpn_key_seed: SecretString,
}

impl StoredSession {
    /// The JSON form, in a buffer that is zeroed on drop.
    pub fn to_secret_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut seed = Zeroizing::new([0u8; SEED_BASE64_LEN]);
        let written = BASE64
            .encode_slice(self.vpn_key_seed.as_slice(), seed.as_mut_slice())
            .expect("32 bytes fit 44 base64 characters");
        let seed = std::str::from_utf8(&seed[..written]).expect("base64 is ASCII");
        let json = StoredJson {
            version: FORMAT_VERSION,
            uid: &self.uid,
            access_token: self.access_token.expose_secret(),
            refresh_token: self.refresh_token.expose_secret(),
            account_name: &self.account_name,
            vpn_key_seed: seed,
        };
        // Room for every byte escaped, so the buffer never grows and leaves an
        // unzeroed copy behind.
        let values = [
            json.uid,
            json.access_token,
            json.refresh_token,
            json.account_name,
            json.vpn_key_seed,
        ];
        let capacity = JSON_OVERHEAD
            + values
                .iter()
                .map(|v| JSON_ESCAPE_MAX * v.len())
                .sum::<usize>();
        let mut bytes = Zeroizing::new(Vec::with_capacity(capacity));
        serde_json::to_writer(&mut *bytes, &json).expect("strings always encode as JSON");
        bytes
    }

    /// Reads the JSON form. Any other version, a missing field or a seed that
    /// is not 32 bytes of base64 gives [`StoreError::Corrupt`], whose message
    /// carries no value of the input.
    pub fn from_secret_bytes(bytes: &[u8]) -> Result<Self, StoreError> {
        let version: StoredVersion = serde_json::from_slice(bytes).map_err(json_error)?;
        if version.version != FORMAT_VERSION {
            return Err(StoreError::Corrupt(format!(
                "unknown format version {}",
                version.version
            )));
        }
        let json: StoredJsonV1 = serde_json::from_slice(bytes).map_err(json_error)?;
        let encoded = json.vpn_key_seed.expose_secret().as_bytes();
        let wrong_length = || StoreError::Corrupt("the key seed is not 32 bytes".into());
        if encoded.len() != SEED_BASE64_LEN {
            return Err(wrong_length());
        }
        // Room for the decoder's estimate, 33 bytes.
        let mut decoded = Zeroizing::new([0u8; SEED_BASE64_LEN]);
        let written = BASE64
            .decode_slice(encoded, decoded.as_mut_slice())
            .map_err(|_| StoreError::Corrupt("the key seed is not base64".into()))?;
        if written != SEED_LEN {
            return Err(wrong_length());
        }
        let mut seed = Zeroizing::new([0u8; SEED_LEN]);
        seed.copy_from_slice(&decoded[..SEED_LEN]);
        Ok(Self {
            uid: json.uid,
            access_token: json.access_token,
            refresh_token: json.refresh_token,
            account_name: json.account_name,
            vpn_key_seed: seed,
        })
    }

    /// Whether `other` holds the same values.
    pub(crate) fn same_as(&self, other: &StoredSession) -> bool {
        self.uid == other.uid
            && self.access_token.expose_secret() == other.access_token.expose_secret()
            && self.refresh_token.expose_secret() == other.refresh_token.expose_secret()
            && self.account_name == other.account_name
            && *self.vpn_key_seed == *other.vpn_key_seed
    }
}

/// Only the kind and the position of a JSON error: its text can quote a value.
fn json_error(e: serde_json::Error) -> StoreError {
    StoreError::Corrupt(format!(
        "not the stored session JSON ({:?} error at line {}, column {})",
        e.classify(),
        e.line(),
        e.column()
    ))
}

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// No Secret Service, or none that answers.
    #[error("no Secret Service: {0}")]
    Unavailable(String),
    /// The keyring is locked and was not unlocked.
    #[error("the keyring is locked: {0}")]
    Locked(String),
    /// The user dismissed the unlock prompt.
    #[error("the unlock prompt was dismissed: {0}")]
    Dismissed(String),
    /// The stored item is not a session this version can read.
    #[error("the stored session cannot be read: {0}")]
    Corrupt(String),
    #[error("Secret Service error: {0}")]
    Other(String),
}

/// Keeps the session between starts.
///
/// The futures may never finish, for example while an unlock prompt waits
/// for the user: callers never wait for them where an answer is due.
pub trait SessionStore: Send + Sync {
    /// The saved session, `None` when there is none.
    fn load(&self) -> BoxFuture<'_, Result<Option<StoredSession>, StoreError>>;
    /// Saves `session` in place of the saved one.
    fn save<'a>(&'a self, session: &'a StoredSession) -> BoxFuture<'a, Result<(), StoreError>>;
    /// Deletes the saved session; nothing saved is not an error.
    fn delete(&self) -> BoxFuture<'_, Result<(), StoreError>>;
}

/// No Secret Service: nothing is saved, and the login is due at every start.
pub struct NoStore;

impl SessionStore for NoStore {
    fn load(&self) -> BoxFuture<'_, Result<Option<StoredSession>, StoreError>> {
        Box::pin(async { Ok(None) })
    }

    fn save<'a>(&'a self, _session: &'a StoredSession) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async { Err(StoreError::Unavailable("the session is not saved".into())) })
    }

    /// Nothing is saved, so nothing is left to delete.
    fn delete(&self) -> BoxFuture<'_, Result<(), StoreError>> {
        Box::pin(async { Ok(()) })
    }
}

/// The session as one item of the default collection of the Secret Service,
/// through the D-Bus backend of `oo7`. A locked collection is unlocked, which
/// may show a prompt, only to save or to reach a Velia item: start and logout
/// without one never prompt.
pub struct SecretServiceStore {
    service: Service,
}

impl SecretServiceStore {
    /// Opens a session with the Secret Service on `conn`, or on the session
    /// bus when `None`. The secrets travel encrypted where the service allows.
    pub async fn connect(conn: Option<zbus::Connection>) -> Result<Self, StoreError> {
        let service = match conn {
            Some(conn) => Service::new_with_connection(&conn).await,
            None => Service::new().await,
        }
        .map_err(|e| StoreError::Unavailable(e.to_string()))?;
        Ok(Self { service })
    }

    /// The Velia items of the default collection, found without unlocking
    /// it: `SearchItems` also answers on a locked collection.
    async fn velia_items(&self) -> Result<Vec<Item>, StoreError> {
        let collection = self
            .service
            .with_alias(Service::DEFAULT_COLLECTION)
            .await
            .map_err(store_error)?;
        match collection {
            Some(collection) => collection
                .search_items(&SECRET_ATTRIBUTES)
                .await
                .map_err(store_error),
            None => Ok(Vec::new()),
        }
    }

    async fn load_session(&self) -> Result<Option<StoredSession>, StoreError> {
        let items = self.velia_items().await?;
        let Some(item) = items.first() else {
            return Ok(None);
        };
        unlock_item(item).await?;
        let secret = item.secret().await.map_err(store_error)?;
        StoredSession::from_secret_bytes(secret.as_bytes()).map(Some)
    }

    async fn save_session(&self, session: &StoredSession) -> Result<(), StoreError> {
        let collection = self
            .service
            .default_collection()
            .await
            .map_err(store_error)?;
        unlock(&collection).await?;
        collection
            .create_item(
                SECRET_LABEL,
                &SECRET_ATTRIBUTES,
                session.to_secret_bytes(),
                true,
                None,
            )
            .await
            .map_err(store_error)?;
        Ok(())
    }

    async fn delete_session(&self) -> Result<(), StoreError> {
        for item in self.velia_items().await? {
            unlock_item(&item).await?;
            item.delete(None).await.map_err(store_error)?;
        }
        Ok(())
    }
}

impl SessionStore for SecretServiceStore {
    fn load(&self) -> BoxFuture<'_, Result<Option<StoredSession>, StoreError>> {
        Box::pin(self.load_session())
    }

    fn save<'a>(&'a self, session: &'a StoredSession) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(self.save_session(session))
    }

    fn delete(&self) -> BoxFuture<'_, Result<(), StoreError>> {
        Box::pin(self.delete_session())
    }
}

async fn unlock(collection: &Collection) -> Result<(), StoreError> {
    if collection.is_locked().await.map_err(store_error)? {
        collection.unlock(None).await.map_err(store_error)?;
    }
    Ok(())
}

async fn unlock_item(item: &Item) -> Result<(), StoreError> {
    if item.is_locked().await.map_err(store_error)? {
        item.unlock(None).await.map_err(store_error)?;
    }
    Ok(())
}

fn store_error(e: oo7::dbus::Error) -> StoreError {
    match e {
        oo7::dbus::Error::Service(ServiceError::IsLocked(message)) => StoreError::Locked(message),
        oo7::dbus::Error::Dismissed => StoreError::Dismissed("the keyring stays locked".into()),
        other => StoreError::Other(other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> StoredSession {
        StoredSession {
            uid: "uid-secret".into(),
            access_token: "access-\"secret\"".into(),
            refresh_token: "refresh-secret\u{1}".into(),
            account_name: "someone@example.org".into(),
            vpn_key_seed: Zeroizing::new([7u8; SEED_LEN]),
        }
    }

    #[test]
    fn json_round_trip() {
        let session = sample();
        let bytes = session.to_secret_bytes();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let mut keys: Vec<&str> = json
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "AccessToken",
                "AccountName",
                "RefreshToken",
                "Uid",
                "Version",
                "VpnKeySeed"
            ]
        );
        assert_eq!(json["Version"], 1);
        assert_eq!(json["VpnKeySeed"], BASE64.encode([7u8; SEED_LEN]));
        let again = StoredSession::from_secret_bytes(&bytes).unwrap();
        assert!(again.same_as(&session));
        // The buffer kept its first allocation: no unzeroed copy was left.
        let values = [
            session.uid.len(),
            session.access_token.expose_secret().len(),
            session.refresh_token.expose_secret().len(),
            session.account_name.len(),
            SEED_BASE64_LEN,
        ];
        let reserved = JSON_OVERHEAD + JSON_ESCAPE_MAX * values.iter().sum::<usize>();
        assert_eq!(bytes.capacity(), reserved);
    }

    #[test]
    fn debug_prints_nothing_of_the_session() {
        let shown = format!("{:?}", sample());
        for secret in [
            "uid-secret",
            "access-",
            "refresh-secret",
            "someone@example.org",
        ] {
            assert!(!shown.contains(secret), "{shown}");
        }
    }

    #[test]
    fn unreadable_items_are_corrupt_without_their_values() {
        let good = String::from_utf8(sample().to_secret_bytes().to_vec()).unwrap();
        let seed = BASE64.encode([7u8; SEED_LEN]);
        let cases = [
            "not json at all".to_string(),
            good.replace("\"Version\":1", "\"Version\":2"),
            good.replace("\"Version\":1", "\"Version\":\"uid-secret\""),
            good.replace(&seed, "uid-secret"),
            good.replace(&seed, &BASE64.encode([7u8; 31])),
            good.replace(&seed, &BASE64.encode([7u8; 33])),
            good.replace("\"AccessToken\"", "\"Other\""),
            good.replace("\"refresh-secret\\u0001\"", "17"),
        ];
        for case in cases {
            match StoredSession::from_secret_bytes(case.as_bytes()) {
                Err(StoreError::Corrupt(message)) => {
                    for secret in ["uid-secret", "access-", "refresh-secret", "someone@"] {
                        assert!(!message.contains(secret), "{message}");
                    }
                }
                other => panic!("{case}: expected Corrupt, got {other:?}"),
            }
        }
    }

    #[test]
    fn attributes_name_the_application_only() {
        assert_eq!(
            SECRET_ATTRIBUTES,
            [
                ("application", "io.github.paol0b.Velia"),
                ("type", "session")
            ]
        );
    }
}
