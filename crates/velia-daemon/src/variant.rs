//! The values in the `a{sv}` arguments of `Daemon1`, read by their contract
//! type: a value of another D-Bus type is refused, never converted. The
//! error is a message for `InvalidArguments`.

use velia_core::settings::{KillSwitchMode, NetShieldLevel, Protocol, SplitMode};
use velia_dbus::keys;
use zbus::OwnedVariant;

/// `value` if its D-Bus type is `signature`.
pub(crate) fn typed<'a>(
    key: &str,
    value: &'a OwnedVariant,
    signature: &str,
) -> Result<&'a OwnedVariant, String> {
    if *value.value_signature() == signature {
        Ok(value)
    } else {
        Err(format!("{key} must be of type {signature}"))
    }
}

pub(crate) fn string(key: &str, value: &OwnedVariant) -> Result<String, String> {
    String::try_from(typed(key, value, "s")?.clone()).map_err(|e| format!("{key}: {e}"))
}

pub(crate) fn flag(key: &str, value: &OwnedVariant) -> Result<bool, String> {
    bool::try_from(typed(key, value, "b")?.clone()).map_err(|e| format!("{key}: {e}"))
}

pub(crate) fn strings(key: &str, value: &OwnedVariant) -> Result<Vec<String>, String> {
    Vec::<String>::try_from(typed(key, value, "as")?.clone()).map_err(|e| format!("{key}: {e}"))
}

pub(crate) fn protocol(value: &OwnedVariant) -> Result<Protocol, String> {
    let text = string(keys::PROTOCOL, value)?;
    text.parse()
        .map_err(|_| format!("Protocol must be smart, wireguard or stealth, not {text:?}"))
}

pub(crate) fn netshield(value: &OwnedVariant) -> Result<NetShieldLevel, String> {
    let level = u32::try_from(typed(keys::NET_SHIELD, value, "u")?.clone())
        .map_err(|e| format!("{}: {e}", keys::NET_SHIELD))?;
    u8::try_from(level)
        .ok()
        .and_then(|level| NetShieldLevel::try_from(level).ok())
        .ok_or_else(|| format!("NetShield must be 0, 1 or 2, not {level}"))
}

pub(crate) fn kill_switch(value: &OwnedVariant) -> Result<KillSwitchMode, String> {
    let text = string(keys::KILL_SWITCH, value)?;
    text.parse()
        .map_err(|_| format!("KillSwitch must be off, standard or advanced, not {text:?}"))
}

pub(crate) fn split_mode(value: &OwnedVariant) -> Result<SplitMode, String> {
    let text = string(keys::SPLIT_TUNNELING, value)?;
    text.parse()
        .map_err(|_| format!("SplitTunneling must be off, exclude or include, not {text:?}"))
}

#[cfg(test)]
mod tests {
    use zbus::Variant;

    use super::*;

    fn owned(value: Variant<'static>) -> OwnedVariant {
        OwnedVariant::try_from(value).unwrap()
    }

    #[test]
    fn values_of_another_type_are_refused() {
        assert_eq!(string("K", &owned(Variant::from("x"))).unwrap(), "x");
        assert!(string("K", &owned(Variant::from(1_u32))).is_err());
        assert!(flag("K", &owned(Variant::from(true))).unwrap());
        assert!(flag("K", &owned(Variant::from("true"))).is_err());
        assert_eq!(
            strings("K", &owned(Variant::from(vec!["a"]))).unwrap(),
            ["a"]
        );
        assert!(strings("K", &owned(Variant::from(Vec::<u32>::new()))).is_err());
        assert_eq!(
            netshield(&owned(Variant::from(1_u32))).unwrap(),
            NetShieldLevel::Malware
        );
        assert!(netshield(&owned(Variant::from(1_u8))).is_err());
        assert!(netshield(&owned(Variant::from(3_u32))).is_err());
        assert_eq!(
            protocol(&owned(Variant::from("stealth"))).unwrap(),
            Protocol::Stealth
        );
        assert!(protocol(&owned(Variant::from("ikev2"))).is_err());
        assert_eq!(
            kill_switch(&owned(Variant::from("advanced"))).unwrap(),
            KillSwitchMode::Advanced
        );
        assert!(kill_switch(&owned(Variant::from("on"))).is_err());
        assert!(kill_switch(&owned(Variant::from(true))).is_err());
        assert_eq!(
            split_mode(&owned(Variant::from("include"))).unwrap(),
            SplitMode::Include
        );
        assert!(split_mode(&owned(Variant::from("both"))).is_err());
        assert!(split_mode(&owned(Variant::from(1_u32))).is_err());
    }
}
