//! The app of a systemd unit, from its name: `app-<id>@<x>.service`,
//! `app-<id>.service`, `app-<id>-<x>.scope`, with `flatpak-` before the id
//! for Flatpak, and systemd's `\xNN` escapes.

use std::str::FromStr;

use crate::policy::AppId;

/// The desktop id of the app that runs in the unit `name`, or `None` when
/// the name is not an app unit or the id is not a valid [`AppId`].
pub fn desktop_id_of_unit(name: &str) -> Option<AppId> {
    let rest = name.strip_prefix("app-")?;
    let escaped = if let Some(service) = rest.strip_suffix(".service") {
        service.split('@').next()?
    } else {
        let (id, instance) = rest.strip_suffix(".scope")?.rsplit_once('-')?;
        if instance.is_empty() {
            return None;
        }
        id
    };
    let escaped = escaped.strip_prefix("flatpak-").unwrap_or(escaped);
    AppId::from_str(&unescape(escaped)?).ok()
}

/// Decodes systemd's `\xNN` escapes; any other backslash, or bytes that are
/// not UTF-8 once decoded, give `None`.
fn unescape(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            if bytes.get(i + 1) != Some(&b'x') {
                return None;
            }
            let hex = s.get(i + 2..i + 4)?;
            if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 4;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

#[cfg(test)]
mod tests {
    use super::unescape;

    #[test]
    fn escapes() {
        assert_eq!(unescape("a\\x2db").as_deref(), Some("a-b"));
        assert_eq!(unescape("\\x2D").as_deref(), Some("-"));
        assert_eq!(unescape("plain").as_deref(), Some("plain"));
        assert_eq!(unescape("\\c3\\xa9"), None);
        assert_eq!(unescape("\\xc3\\xa9").as_deref(), Some("é"));
        assert_eq!(unescape("\\x"), None);
        assert_eq!(unescape("\\x+1"), None);
        assert_eq!(unescape("tail\\"), None);
    }
}
