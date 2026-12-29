//! The `Helper1` contract, `velia_dbus::helper::CONTRACT_XML`, against a
//! stub object served on a private bus: the stub introspects as the contract,
//! and `Helper1Proxy` reaches every member of the stub. Together they keep
//! the XML and the proxy in step until `velia-helper` serves the interface.

use std::collections::HashMap;

use serde::ser::{Serialize, SerializeMap, Serializer};
use velia_dbus::helper::{
    self, ApplyArg, CONTRACT_XML, Helper1Proxy, HelperError, INTERFACE, Policy, PolicyError, keys,
};
use velia_testkit::PrivateBus;
use velia_testkit::introspection::members;
use zbus::{OwnedVariant, Variant};

fn applied(policy: &Policy) -> HashMap<String, OwnedVariant> {
    [
        (keys::BLOCKING, policy.wants_tables()),
        (keys::IPV6_BLOCKED, policy.wants_ipv6_table()),
        (keys::SPLIT, policy.wants_split()),
        (keys::API_EXCEPTION, false),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), OwnedVariant::from(v)))
    .collect()
}

/// Serves the contract with no kernel behind it.
struct Stub;

#[zbus::interface(name = "io.github.paol0b.Velia.Helper1")]
impl Stub {
    #[zbus(out_args("applied"))]
    async fn apply(&self, policy: ApplyArg) -> Result<HashMap<String, OwnedVariant>, HelperError> {
        let policy = policy.into_policy()?;
        Ok(applied(&policy))
    }

    async fn disable_kill_switch(&self) -> Result<(), HelperError> {
        Err(HelperError::NotOwner("rules of another user".into()))
    }

    #[zbus(property(emits_changed_signal = "const"))]
    async fn version(&self) -> String {
        "0.1.0".to_string()
    }

    #[zbus(property)]
    async fn state(&self) -> HashMap<String, OwnedVariant> {
        let mut state = applied(&Policy::off());
        state.insert(keys::OWNER.to_string(), OwnedVariant::from(1000u32));
        state
    }
}

/// A private bus with the stub, its connection and a client connection.
async fn serve_stub() -> (PrivateBus, zbus::Connection, zbus::Connection) {
    let bus = PrivateBus::start().expect("private bus");
    let service = bus.connect().await.expect("service connection");
    service
        .object_server()
        .at(helper::OBJECT_PATH, Stub)
        .await
        .expect("serve the stub");
    service
        .request_name(helper::BUS_NAME)
        .await
        .expect("bus name");
    let client = bus.connect().await.expect("client connection");
    (bus, service, client)
}

#[tokio::test(flavor = "multi_thread")]
async fn introspection_matches_contract() {
    let (_bus, _service, client) = serve_stub().await;
    let live = zbus::fdo::IntrospectableProxy::builder(&client)
        .destination(helper::BUS_NAME)
        .path(helper::OBJECT_PATH)
        .build()
        .await
        .expect("Introspectable proxy")
        .introspect()
        .await
        .expect("introspection data");

    let contract = members(CONTRACT_XML, INTERFACE);
    assert_eq!(contract.methods.len(), 2, "{contract:?}");
    assert_eq!(contract.properties.len(), 2, "{contract:?}");
    assert!(contract.signals.is_empty(), "{contract:?}");
    assert_eq!(
        members(&live, INTERFACE),
        contract,
        "live introspection:\n{live}"
    );

    // The proxy reaches every member with the contract's types.
    let proxy = Helper1Proxy::new(&client).await.expect("Helper1 proxy");
    let policy = Policy {
        engaged: true,
        kill_switch: helper::KillSwitch::Standard,
        ..Policy::off()
    };
    let reply = proxy.apply(policy.to_dict()).await.expect("Apply");
    assert_eq!(reply, applied(&policy));

    let mut hostile = policy.to_dict();
    hostile.insert(keys::SPLIT_APPS, Variant::from(vec!["../x".to_string()]));
    match HelperError::from(proxy.apply(hostile).await.unwrap_err()) {
        HelperError::InvalidArgs(text) => {
            assert!(text.contains(keys::SPLIT_APPS), "{text}");
            assert!(!text.contains("../x"), "{text}");
        }
        other => panic!("unexpected {other:?}"),
    }

    match HelperError::from(proxy.disable_kill_switch().await.unwrap_err()) {
        HelperError::NotOwner(text) => assert_eq!(text, "rules of another user"),
        other => panic!("unexpected {other:?}"),
    }
    assert_eq!(proxy.version().await.expect("Version"), "0.1.0");
    let state = proxy.state().await.expect("State");
    assert_eq!(
        u32::try_from(&state[keys::OWNER]).expect("Owner is u"),
        1000
    );
    assert!(!bool::try_from(&state[keys::BLOCKING]).expect("Blocking is b"));

    let error: PolicyError = Policy::from_dict(&HashMap::new()).unwrap_err();
    assert!(matches!(
        HelperError::from(error),
        HelperError::InvalidArgs(_)
    ));
}

/// An `a{sv}` written entry by entry, so a key can appear twice: no Rust
/// map can carry that, but a hostile caller can send it.
struct RawDict(Vec<(String, Variant<'static>)>);

impl Serialize for RawDict {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.0.len()))?;
        for (key, value) in &self.0 {
            map.serialize_entry(key, value)?;
        }
        map.end()
    }
}

impl zbus::Type for RawDict {
    const SIGNATURE: &'static zbus::Signature =
        <HashMap<String, OwnedVariant> as zbus::Type>::SIGNATURE;
}

async fn raw_apply(client: &zbus::Connection, dict: RawDict) -> zbus::Result<zbus::Message> {
    client
        .call_method(
            Some(helper::BUS_NAME),
            helper::OBJECT_PATH,
            Some(INTERFACE),
            "Apply",
            &dict,
        )
        .await
}

fn raw(policy: &Policy) -> Vec<(String, Variant<'static>)> {
    let mut entries: Vec<_> = policy
        .to_dict()
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect();
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    entries
}

/// `entries` as the service reads them off the wire, before any rule of
/// `Policy`: the error text when reading fails.
fn read_off_the_wire(entries: Vec<(String, Variant<'static>)>) -> Result<ApplyArg, String> {
    use zbus::wire::{LE, serialized::Context, to_bytes};
    let bytes = to_bytes(Context::new(LE, 0), &RawDict(entries)).expect("serialize");
    bytes
        .deserialize::<ApplyArg>()
        .map(|(arg, _)| arg)
        .map_err(|e| e.to_string())
}

/// `raw(&Policy::off())` with `key` set to `value`.
fn off_with(key: &str, value: Variant<'static>) -> Vec<(String, Variant<'static>)> {
    let mut entries = raw(&Policy::off());
    entries.retain(|(k, _)| k != key);
    entries.push((key.to_string(), value));
    entries
}

// Every caller can send `Apply`, and the bus lets a message
// carry tens of MiB. Read as a generic variant, 30 MB of `ay` took the
// service to 3.7 GB before polkit was asked. The value of each key is read
// as its own type and within its limit, or refused at once.
#[test]
fn values_are_read_with_their_type_and_limit() {
    // The policy as the daemon sends it still reads.
    let arg = read_off_the_wire(raw(&Policy::off())).expect("a valid policy reads");
    assert_eq!(arg.into_policy().expect("valid"), Policy::off());

    let refused = [
        // Another type than the key's: refused before the value is read.
        (
            keys::SPLIT_APPS,
            Variant::from(vec![0u8; 1 << 20]),
            "expected type as",
        ),
        (
            keys::SERVER_UDP_PORTS,
            Variant::from(vec![1u32]),
            "expected type aq",
        ),
        (keys::ENGAGED, Variant::from("true"), "expected type b"),
        (
            keys::KILL_SWITCH,
            Variant::Variant(Box::new(Variant::from("off"))),
            "expected type s",
        ),
        // More entries than the key allows: refused at the first one past it.
        (
            keys::SPLIT_APPS,
            Variant::from(vec!["a".to_string(); 1 << 16]),
            "more than 100 entries",
        ),
        (
            keys::SERVER_IPS,
            Variant::from(vec!["192.0.2.1".to_string(); 5]),
            "more than 4 entries",
        ),
        (
            keys::SERVER_TCP_PORTS,
            Variant::from(vec![443u16; 17]),
            "more than 16 entries",
        ),
        // A string longer than 255 bytes, alone or in a list.
        (
            keys::SPLIT_MODE,
            Variant::from("a".repeat(1 << 20)),
            "longer than 255 bytes",
        ),
        (
            keys::SPLIT_IPS,
            Variant::from(vec!["a".repeat(256)]),
            "longer than 255 bytes",
        ),
    ];
    for (key, value, why) in refused {
        let text = read_off_the_wire(off_with(key, value))
            .err()
            .unwrap_or_else(|| panic!("{key} read: {why}"));
        assert!(text.contains(key) && text.contains(why), "{key}: {text}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn duplicate_key_is_refused() {
    let (_bus, _service, client) = serve_stub().await;
    let policy = Policy::off();

    // The same entries, each once: accepted.
    raw_apply(&client, RawDict(raw(&policy)))
        .await
        .expect("Apply with each key once");

    // A key twice, with the same or another value: refused before the
    // dictionary collapses to one entry per key.
    for second in [Variant::from("off"), Variant::from("advanced")] {
        let mut entries = raw(&policy);
        entries.push((keys::KILL_SWITCH.to_string(), second));
        match HelperError::from(raw_apply(&client, RawDict(entries)).await.unwrap_err()) {
            HelperError::InvalidArgs(text) => {
                assert!(text.contains("duplicate key"), "{text}")
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    // An unknown key is refused while reading, before its value.
    let mut entries = raw(&policy);
    entries.push(("Interface".to_string(), Variant::from("eth0")));
    match HelperError::from(raw_apply(&client, RawDict(entries)).await.unwrap_err()) {
        HelperError::InvalidArgs(text) => {
            assert!(text.contains("unknown key"), "{text}");
            assert!(!text.contains("eth0"), "{text}");
        }
        other => panic!("unexpected {other:?}"),
    }
}

// The tunnel's accept rules are pinned to the
// interface index the daemon reports once its tunnel is up. `TunnelIndex`
// (`u`) is the one optional key: absent, no device is accepted at all; it
// is never 0, and only while engaged.
#[test]
fn tunnel_index_is_optional_and_checked() {
    let engaged = Policy {
        kill_switch: helper::KillSwitch::Standard,
        engaged: true,
        ..Policy::off()
    };
    let read = |entries| read_off_the_wire(entries).and_then(|a| a.into_policy().map_err(|e| e.0));
    assert_eq!(read(raw(&engaged)).unwrap().tunnel_index, None);

    let with = |policy: &Policy, value: Variant<'static>| {
        let mut entries = raw(policy);
        entries.push((keys::TUNNEL_INDEX.to_string(), value));
        entries
    };
    assert_eq!(
        read(with(&engaged, Variant::from(7u32)))
            .unwrap()
            .tunnel_index,
        Some(7)
    );
    for (policy, value, why) in [
        (&engaged, Variant::from(0u32), "0"),
        (&engaged, Variant::from("7"), "expected type u"),
        (&Policy::off(), Variant::from(7u32), "not engaged"),
    ] {
        let text = read(with(policy, value)).unwrap_err();
        assert!(
            text.contains(keys::TUNNEL_INDEX) && text.contains(why),
            "{text}"
        );
    }

    // The daemon's side writes it only when there is one.
    let pinned = Policy {
        tunnel_index: Some(7),
        ..engaged.clone()
    };
    assert_eq!(read(raw(&pinned)).unwrap(), pinned);
    assert!(!engaged.to_dict().contains_key(keys::TUNNEL_INDEX));
}
