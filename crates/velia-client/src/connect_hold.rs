//! The moment between the reply of a `Connect` and the change of
//! `ConnectionState` it announces.

use std::collections::BTreeMap;
use std::time::Duration;

use crate::client::RequestId;

/// The longest a [`ConnectHold`] lasts without its change of
/// `ConnectionState`.
pub const HOLD_LIMIT: Duration = Duration::from_secs(3);

/// Keeps the busy names of a `Connect` that was answered before its change
/// of `ConnectionState` (to `connecting`, or `reconnecting` for a switch)
/// reached the app: the daemon sends the change first, but the reply and the
/// signal reach the app apart, and a second Enter in between would send a
/// second `Connect` (refused with `InvalidState`). A hold starts only when no
/// change was seen since the request went out (a fast failure sends
/// `connecting` and `disconnected` before the reply, and nothing after), and
/// ends at the next change or after [`HOLD_LIMIT`].
#[derive(Default)]
pub struct ConnectHold {
    /// The changes of `ConnectionState` seen so far.
    changes: u64,
    /// The `Connect` requests in flight, with `changes` when each went out.
    sent: BTreeMap<RequestId, u64>,
    /// The busy names held.
    held: Vec<String>,
    /// The serial of the latest hold.
    serial: u64,
}

impl ConnectHold {
    pub fn sent(&mut self, id: RequestId) {
        self.sent.insert(id, self.changes);
    }

    /// A change of `ConnectionState` (or the daemon came or went): `true`
    /// when a hold ended.
    pub fn state_moved(&mut self) -> bool {
        self.changes += 1;
        !std::mem::take(&mut self.held).is_empty()
    }

    /// The reply of request `id`: the serial of the hold it starts, which
    /// [`expire`](Self::expire) ends after [`HOLD_LIMIT`].
    pub fn replied(&mut self, id: RequestId, ok: bool, names: &[String]) -> Option<u64> {
        let sent = self.sent.remove(&id)?;
        if !ok || sent != self.changes {
            return None;
        }
        self.held = names.to_vec();
        self.serial += 1;
        Some(self.serial)
    }

    /// The time limit of hold `serial`: `true` when it was still held.
    pub fn expire(&mut self, serial: u64) -> bool {
        serial == self.serial && !std::mem::take(&mut self.held).is_empty()
    }

    pub fn held(&self) -> &[String] {
        &self.held
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names() -> Vec<String> {
        vec!["Connect".to_string()]
    }

    #[test]
    fn a_reply_before_its_state_change_holds_connect_until_the_change() {
        let mut hold = ConnectHold::default();
        hold.sent(RequestId(1));
        let serial = hold.replied(RequestId(1), true, &names());
        assert!(serial.is_some());
        assert_eq!(hold.held(), names());
        assert!(hold.state_moved());
        assert!(hold.held().is_empty());
        // The limit of a hold that is already over changes nothing.
        assert!(!hold.expire(serial.unwrap()));
    }

    #[test]
    fn a_fast_failure_before_the_reply_holds_nothing() {
        let mut hold = ConnectHold::default();
        hold.sent(RequestId(1));
        // `connecting` then `disconnected`, both before the reply.
        assert!(!hold.state_moved());
        assert!(!hold.state_moved());
        assert_eq!(hold.replied(RequestId(1), true, &names()), None);
        assert!(hold.held().is_empty());
    }

    #[test]
    fn a_failed_or_unknown_reply_holds_nothing() {
        let mut hold = ConnectHold::default();
        hold.sent(RequestId(1));
        assert_eq!(hold.replied(RequestId(1), false, &names()), None);
        assert_eq!(hold.replied(RequestId(2), true, &names()), None);
        assert!(hold.held().is_empty());
    }

    #[test]
    fn a_hold_ends_at_its_time_limit() {
        let mut hold = ConnectHold::default();
        hold.sent(RequestId(1));
        let first = hold.replied(RequestId(1), true, &names()).unwrap();
        assert!(hold.state_moved());
        hold.sent(RequestId(2));
        let second = hold.replied(RequestId(2), true, &names()).unwrap();
        // The limit of the first hold does not end the second.
        assert!(!hold.expire(first));
        assert_eq!(hold.held(), names());
        assert!(hold.expire(second));
        assert!(hold.held().is_empty());
        assert!(HOLD_LIMIT <= std::time::Duration::from_secs(5));
    }
}
