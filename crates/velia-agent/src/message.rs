//! The messages of Proton's local agent and their framing: a 4-byte
//! big-endian length, then that many bytes of JSON.
//!
//! The names, the framing and the reason codes follow Proton code:
//!
//! - Source: ProtonVPN/python-proton-vpn-api-core, commit
//!   147ef7a2dce81158b6ae660ee4cdd9820401c7a4, `src/local_agent/message.rs`
//!   (messages), `src/local_agent/agent_features.rs` (`AgentFeatures`),
//!   `src/local_agent/reason_code.rs` lines 21-42 (the codes, copied below) and
//!   `src/local_agent/transport_stream.rs` (framing).
//! - Copyright (c) 2024 Proton AG. License: GPL-3.0-or-later.
//!
//! Unlike Proton's reader, the length is checked against
//! [`MAX_MESSAGE_LEN`] before the body is allocated, an unknown state is kept
//! as [`State::Other`] instead of failing the message, and a read dropped
//! half-way loses nothing.

use std::fmt;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::error::AgentError;

/// The longest message read or sent, in bytes, without its length prefix.
pub const MAX_MESSAGE_LEN: u32 = 64 * 1024;

/// A message to the agent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    /// `{"features-set": {…}}`: the features this session should have. The
    /// agent answers with a status.
    FeaturesSet(AgentFeatures),
    /// `{"status-get": {…}}`: the current status, with NetShield's counters
    /// when `features_statistics` is true. Without them the request is
    /// `{"status-get": {}}`, as Proton sends it.
    StatusGet { features_statistics: bool },
}

/// The features of a session. A `None` field is not sent and means "not
/// stated" in a reply.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct AgentFeatures {
    /// 0 off, 1 malware, 2 malware, ads and trackers.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub netshield_level: Option<u8>,
    /// False for moderate NAT.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub randomized_nat: Option<bool>,
    /// VPN Accelerator.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub split_tcp: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port_forwarding: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub forwarded_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jail: Option<bool>,
    /// The label choosing the exit IP.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bouncing: Option<String>,
}

/// A message from the agent.
#[derive(Clone, Debug, PartialEq)]
pub enum Response {
    Status(Status),
    /// `{"error": {"code": n, "description": "…"}}`, for example 86203
    /// "session has no fingerprint".
    Error {
        code: i64,
        description: String,
    },
}

/// `{"status": {…}}`. Unknown fields are ignored.
#[derive(Clone, Debug, PartialEq)]
pub struct Status {
    pub state: State,
    /// Why the session is jailed.
    pub reason: Option<Reason>,
    pub features: Option<AgentFeatures>,
    pub connection_details: Option<ConnectionDetails>,
    /// From `features-statistics.netshield-level`, after a
    /// [`Request::StatusGet`] that asked for it.
    pub statistics: Option<NetShieldStats>,
}

/// The state of the session on the server.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(from = "String")]
pub enum State {
    /// `connected`.
    Connected,
    /// `hard-jailed`: the tunnel is up but carries nothing; see the reason.
    HardJailed,
    /// A state this client does not know, kept as sent.
    Other(String),
}

impl From<String> for State {
    fn from(state: String) -> Self {
        match state.as_str() {
            "connected" => Self::Connected,
            "hard-jailed" => Self::HardJailed,
            _ => Self::Other(state),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Reason {
    pub code: ReasonCode,
    /// `final`: the agent will not change its mind on this session.
    #[serde(rename = "final")]
    pub is_final: bool,
    pub description: String,
}

/// The code of a [`Reason`]. Unknown codes are kept as they are.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Deserialize)]
#[serde(transparent)]
pub struct ReasonCode(pub i64);

impl ReasonCode {
    pub const GUEST_SESSION: Self = Self(86100);
    pub const CERTIFICATE_EXPIRED: Self = Self(86101);
    pub const CERTIFICATE_REVOKED: Self = Self(86102);
    pub const KEY_USED_MULTIPLE_TIMES: Self = Self(86103);
    pub const RESTRICTED_SERVER: Self = Self(86104);
    pub const BAD_CERT_SIGNATURE: Self = Self(86105);
    pub const CERT_NOT_PROVIDED: Self = Self(86106);
    pub const MAX_SESSIONS_UNKNOWN: Self = Self(86110);
    pub const MAX_SESSIONS_FREE: Self = Self(86111);
    pub const MAX_SESSIONS_BASIC: Self = Self(86112);
    pub const MAX_SESSIONS_PLUS: Self = Self(86113);
    pub const MAX_SESSIONS_VISIONARY: Self = Self(86114);
    pub const MAX_SESSIONS_PRO: Self = Self(86115);
    /// 2FA necessary, reason not specified.
    pub const TWOFA_UNSPECIFIED: Self = Self(86120);
    /// 2FA necessary, session expired.
    pub const TWOFA_EXPIRED: Self = Self(86121);
    /// 2FA necessary, situation changed (e.g. new connection, change of location).
    pub const TWOFA_SITUATION_CHANGED: Self = Self(86122);
    pub const SERVER_ERROR: Self = Self(86150);
    pub const POLICY_VIOLATION_LOW_PLAN: Self = Self(86151);
    pub const POLICY_VIOLATION_DELINQUENT: Self = Self(86152);
    pub const USER_TORRENT_NOT_ALLOWED: Self = Self(86153);
    pub const USER_BAD_BEHAVIOR: Self = Self(86154);

    /// 86110-86115: the plan's session limit is reached.
    pub fn is_max_sessions(self) -> bool {
        (Self::MAX_SESSIONS_UNKNOWN.0..=Self::MAX_SESSIONS_PRO.0).contains(&self.0)
    }

    /// 86120-86122: the account must pass two-factor authentication again.
    pub fn is_two_factor(self) -> bool {
        (Self::TWOFA_UNSPECIFIED.0..=Self::TWOFA_SITUATION_CHANGED.0).contains(&self.0)
    }

    /// 86102, 86103, 86105, 86106: the certificate or key the agent saw is
    /// revoked, reused, badly signed or missing, so a new certificate may
    /// help. An expired certificate, [`Self::CERTIFICATE_EXPIRED`], is apart:
    /// a renewal always fixes it.
    pub fn is_certificate_problem(self) -> bool {
        [
            Self::CERTIFICATE_REVOKED,
            Self::KEY_USED_MULTIPLE_TIMES,
            Self::BAD_CERT_SIGNATURE,
            Self::CERT_NOT_PROVIDED,
        ]
        .contains(&self)
    }
}

/// `connection-details`. `Debug` hides the device IP.
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct ConnectionDetails {
    /// The address the server sees the device at.
    pub device_ip: Option<String>,
    pub device_country: Option<String>,
    pub server_ipv4: Option<String>,
    pub server_ipv6: Option<String>,
}

impl fmt::Debug for ConnectionDetails {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectionDetails")
            .field("device_ip", &self.device_ip.as_ref().map(|_| "[HIDDEN]"))
            .field("device_country", &self.device_country)
            .field("server_ipv4", &self.server_ipv4)
            .field("server_ipv6", &self.server_ipv6)
            .finish()
    }
}

/// NetShield's counters for this session.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
pub struct NetShieldStats {
    #[serde(rename = "DNSBL/1b")]
    pub malware: Option<u32>,
    #[serde(rename = "DNSBL/2a")]
    pub ads: Option<u32>,
    #[serde(rename = "DNSBL/2b")]
    pub trackers: Option<u32>,
}

#[derive(Serialize)]
#[serde(rename_all = "kebab-case")]
enum WireRequest<'a> {
    FeaturesSet(&'a AgentFeatures),
    StatusGet(WireStatusGet),
}

#[derive(Serialize)]
#[serde(rename_all = "kebab-case")]
struct WireStatusGet {
    #[serde(skip_serializing_if = "Option::is_none")]
    features_statistics: Option<bool>,
}

#[derive(Deserialize)]
struct WireResponse {
    status: Option<WireStatus>,
    error: Option<WireError>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
struct WireStatus {
    state: State,
    reason: Option<Reason>,
    features: Option<AgentFeatures>,
    connection_details: Option<ConnectionDetails>,
    features_statistics: Option<WireStatistics>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
struct WireStatistics {
    netshield_level: Option<NetShieldStats>,
}

#[derive(Deserialize)]
struct WireError {
    code: i64,
    description: String,
}

/// `request` as a frame: length, then JSON.
pub(crate) fn encode_request(request: &Request) -> Result<Vec<u8>, AgentError> {
    let wire = match request {
        Request::FeaturesSet(features) => WireRequest::FeaturesSet(features),
        Request::StatusGet {
            features_statistics,
        } => WireRequest::StatusGet(WireStatusGet {
            features_statistics: features_statistics.then_some(true),
        }),
    };
    let body = serde_json::to_vec(&wire).map_err(|e| json_error(&e))?;
    let length = u32::try_from(body.len()).unwrap_or(u32::MAX);
    if length > MAX_MESSAGE_LEN {
        return Err(AgentError::MessageTooLarge(length));
    }
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&length.to_be_bytes());
    frame.extend_from_slice(&body);
    Ok(frame)
}

/// The response in a frame's body. An error wins over a status, as in
/// Proton's `AgentConnection::read`.
pub(crate) fn decode_response(body: &[u8]) -> Result<Response, AgentError> {
    let wire: WireResponse = serde_json::from_slice(body).map_err(|e| json_error(&e))?;
    match wire {
        WireResponse {
            error: Some(error), ..
        } => Ok(Response::Error {
            code: error.code,
            description: error.description,
        }),
        WireResponse {
            status: Some(status),
            ..
        } => Ok(Response::Status(Status {
            state: status.state,
            reason: status.reason,
            features: status.features,
            connection_details: status.connection_details,
            statistics: status
                .features_statistics
                .and_then(|statistics| statistics.netshield_level),
        })),
        _ => Err(AgentError::Protocol(
            "a message with neither status nor error".into(),
        )),
    }
}

/// serde_json's messages can quote the value they choke on, which may be the
/// device IP: only the kind of error and its place are kept.
fn json_error(err: &serde_json::Error) -> AgentError {
    AgentError::Protocol(format!(
        "invalid JSON ({:?}) at line {} column {}",
        err.classify(),
        err.line(),
        err.column()
    ))
}

/// Reads frames from a stream. [`Self::read`] is cancel-safe: a read
/// dropped half-way keeps the bytes it has, and the next call goes on from
/// there. After an error every read returns that error.
#[derive(Default)]
pub(crate) struct FrameReader {
    length: [u8; 4],
    length_read: usize,
    /// The body being read, at its full size, once the length is known.
    body: Option<Vec<u8>>,
    body_read: usize,
    failed: Option<AgentError>,
}

impl FrameReader {
    /// The next frame's body. Its length is checked before anything is
    /// allocated for it.
    pub(crate) async fn read<R>(&mut self, source: &mut R) -> Result<Vec<u8>, AgentError>
    where
        R: AsyncRead + Unpin,
    {
        if let Some(err) = &self.failed {
            return Err(err.clone());
        }
        let result = self.read_frame(source).await;
        if let Err(err) = &result {
            self.failed = Some(err.clone());
        }
        result
    }

    async fn read_frame<R>(&mut self, source: &mut R) -> Result<Vec<u8>, AgentError>
    where
        R: AsyncRead + Unpin,
    {
        loop {
            match &mut self.body {
                None => {
                    let read = source
                        .read(&mut self.length[self.length_read..])
                        .await
                        .map_err(AgentError::from_io)?;
                    if read == 0 {
                        return Err(closed(self.length_read == 0));
                    }
                    self.length_read += read;
                    if self.length_read == self.length.len() {
                        let length = u32::from_be_bytes(self.length);
                        if length > MAX_MESSAGE_LEN {
                            return Err(AgentError::MessageTooLarge(length));
                        }
                        self.length_read = 0;
                        self.body_read = 0;
                        self.body = Some(vec![0; length as usize]);
                    }
                }
                Some(body) if self.body_read == body.len() => {
                    return Ok(self.body.take().unwrap_or_default());
                }
                Some(body) => {
                    let read = source
                        .read(&mut body[self.body_read..])
                        .await
                        .map_err(AgentError::from_io)?;
                    if read == 0 {
                        return Err(closed(false));
                    }
                    self.body_read += read;
                }
            }
        }
    }
}

fn closed(between_messages: bool) -> AgentError {
    AgentError::Io(if between_messages {
        "the agent closed the connection".into()
    } else {
        "the agent closed the connection in the middle of a message".into()
    })
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use serde_json::json;
    use tokio::io::AsyncWriteExt;

    use super::*;

    /// Messages of Proton's local agent. Source: ProtonVPN/python-proton-vpn-api-core,
    /// commit 147ef7a2dce81158b6ae660ee4cdd9820401c7a4. Copyright (c) 2024
    /// Proton AG, GPL-3.0-or-later.
    ///
    /// - `status_connected.json`: the example in the comment of `StatusMessage`,
    ///   `src/local_agent/message.rs` lines 94-111, inside `{"status": …}`;
    /// - `error_no_fingerprint.json`: the example in the comment of
    ///   `ErrorMessage`, same file, lines 122-129;
    /// - `status_minimal.json`: the playback response of
    ///   `tests/python/test_logging.py` line 38;
    /// - `error_bad_behavior.json`: the last entry of `ERROR_CODES`,
    ///   `tests/python/local_agent/test_errors.py` line 40.
    const STATUS_CONNECTED: &str = include_str!("../tests/fixtures/status_connected.json");
    const ERROR_NO_FINGERPRINT: &str = include_str!("../tests/fixtures/error_no_fingerprint.json");
    const STATUS_MINIMAL: &str = include_str!("../tests/fixtures/status_minimal.json");
    const ERROR_BAD_BEHAVIOR: &str = include_str!("../tests/fixtures/error_bad_behavior.json");

    /// Not from Proton: a jailed status with statistics, so the mutations
    /// below reach every field.
    const STATUS_JAILED_WITH_STATISTICS: &str = r#"{"status":{"state":"hard-jailed",
        "reason":{"code":86112,"final":true,"description":"max sessions"},
        "features-statistics":{"netshield-level":{"DNSBL/1b":3,"DNSBL/2a":7,"DNSBL/2b":5}},
        "connection-details":{"device-ip":"203.0.113.57","server-ipv6":"2001:db8::1"}}}"#;

    fn status_of(response: Response) -> Status {
        match response {
            Response::Status(status) => status,
            other => panic!("not a status: {other:?}"),
        }
    }

    #[test]
    fn proton_fixtures_decode() {
        let connected = status_of(decode_response(STATUS_CONNECTED.as_bytes()).unwrap());
        assert_eq!(connected.state, State::Connected);
        assert_eq!(connected.reason, None);
        assert_eq!(
            connected.features,
            Some(AgentFeatures {
                netshield_level: Some(2),
                randomized_nat: Some(false),
                split_tcp: Some(true),
                port_forwarding: Some(false),
                forwarded_port: None,
                jail: Some(false),
                bouncing: Some("0".into()),
            })
        );
        assert_eq!(
            connected.connection_details,
            Some(ConnectionDetails {
                device_ip: Some("203.0.113.159".into()),
                device_country: Some("FR".into()),
                server_ipv4: Some("198.51.100.16".into()),
                server_ipv6: None,
            })
        );
        assert_eq!(connected.statistics, None);

        let minimal = status_of(decode_response(STATUS_MINIMAL.as_bytes()).unwrap());
        assert_eq!(
            minimal,
            Status {
                state: State::Connected,
                reason: None,
                features: None,
                connection_details: None,
                statistics: None,
            }
        );

        assert_eq!(
            decode_response(ERROR_NO_FINGERPRINT.as_bytes()).unwrap(),
            Response::Error {
                code: 86203,
                description: "session has no fingerprint".into(),
            }
        );
        assert_eq!(
            decode_response(ERROR_BAD_BEHAVIOR.as_bytes()).unwrap(),
            Response::Error {
                code: 86154,
                description: "Bad user behavior".into(),
            }
        );

        let jailed = status_of(decode_response(STATUS_JAILED_WITH_STATISTICS.as_bytes()).unwrap());
        assert_eq!(jailed.state, State::HardJailed);
        assert_eq!(
            jailed.reason,
            Some(Reason {
                code: ReasonCode::MAX_SESSIONS_BASIC,
                is_final: true,
                description: "max sessions".into(),
            })
        );
        assert_eq!(
            jailed.statistics,
            Some(NetShieldStats {
                malware: Some(3),
                ads: Some(7),
                trackers: Some(5),
            })
        );
    }

    #[test]
    fn neither_status_nor_error_is_a_protocol_error() {
        for body in [&b"{}"[..], b"{\"status\":null}", b"not json", b"", b"[]"] {
            let err = decode_response(body).unwrap_err();
            assert!(matches!(err, AgentError::Protocol(_)), "{err:?}");
        }
    }

    #[test]
    fn protocol_errors_do_not_echo_the_body() {
        let body =
            br#"{"status":{"state":"connected","features":{"netshield-level":"203.0.113.57"}}}"#;
        let err = decode_response(body).unwrap_err();
        assert!(matches!(err, AgentError::Protocol(_)), "{err:?}");
        assert!(!err.to_string().contains("203.0.113.57"), "{err}");
    }

    #[test]
    fn requests_use_proton_names() {
        let wire = |request: &Request| -> serde_json::Value {
            let frame = encode_request(request).unwrap();
            let len = u32::from_be_bytes(frame[..4].try_into().unwrap());
            assert_eq!(len as usize, frame.len() - 4);
            serde_json::from_slice(&frame[4..]).unwrap()
        };
        assert_eq!(
            wire(&Request::StatusGet {
                features_statistics: false
            }),
            json!({"status-get":{}})
        );
        assert_eq!(
            wire(&Request::StatusGet {
                features_statistics: true
            }),
            json!({"status-get":{"features-statistics":true}})
        );
        assert_eq!(
            wire(&Request::FeaturesSet(AgentFeatures::default())),
            json!({"features-set":{}})
        );
        assert_eq!(
            wire(&Request::FeaturesSet(AgentFeatures {
                netshield_level: Some(2),
                randomized_nat: Some(false),
                split_tcp: Some(false),
                port_forwarding: Some(true),
                forwarded_port: Some(51234),
                jail: Some(false),
                bouncing: Some(String::new()),
            })),
            json!({"features-set":{
                "netshield-level":2,
                "randomized-nat":false,
                "split-tcp":false,
                "port-forwarding":true,
                "forwarded-port":51234,
                "jail":false,
                "bouncing":""
            }})
        );
    }

    #[test]
    fn reason_code_groups() {
        for code in 86110..=86115 {
            assert!(ReasonCode(code).is_max_sessions(), "{code}");
        }
        for code in 86120..=86122 {
            assert!(ReasonCode(code).is_two_factor(), "{code}");
        }
        for code in [86102, 86103, 86105, 86106] {
            assert!(ReasonCode(code).is_certificate_problem(), "{code}");
        }
        for code in [
            86100, 86101, 86104, 86109, 86116, 86119, 86123, 86150, 86154, 0, -1,
        ] {
            let code = ReasonCode(code);
            assert!(!code.is_max_sessions(), "{code:?}");
            assert!(!code.is_two_factor(), "{code:?}");
            assert!(!code.is_certificate_problem(), "{code:?}");
        }
        assert_eq!(ReasonCode::CERTIFICATE_EXPIRED, ReasonCode(86101));
        assert_eq!(ReasonCode::TWOFA_SITUATION_CHANGED, ReasonCode(86122));
    }

    #[test]
    fn connection_details_debug_hides_device_ip() {
        let details = ConnectionDetails {
            device_ip: Some("203.0.113.57".into()),
            device_country: Some("CH".into()),
            server_ipv4: Some("198.18.77.2".into()),
            server_ipv6: None,
        };
        let debug = format!("{details:?}");
        assert!(!debug.contains("203.0.113.57"), "{debug}");
        assert!(
            debug.contains("CH") && debug.contains("198.18.77.2"),
            "{debug}"
        );
    }

    /// Deterministic xorshift, so a failing case can be replayed.
    struct Random(u64);

    impl Random {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        fn below(&mut self, bound: usize) -> usize {
            usize::try_from(self.next() % bound as u64).unwrap()
        }
    }

    const TOKENS: [&str; 12] = [
        "{",
        "}",
        "[",
        "]",
        "\"",
        ":",
        ",",
        "null",
        "-1",
        "1e999",
        "4294967296",
        "\"hard-jailed\"",
    ];

    fn mutate(random: &mut Random, seed: &str) -> Vec<u8> {
        let mut body = seed.as_bytes().to_vec();
        for _ in 0..=random.below(4) {
            match random.below(5) {
                0 if !body.is_empty() => {
                    let at = random.below(body.len());
                    body[at] = random.next().to_le_bytes()[0];
                }
                1 if !body.is_empty() => {
                    body.remove(random.below(body.len()));
                }
                2 => body.truncate(random.below(body.len() + 1)),
                _ => {
                    let at = random.below(body.len() + 1);
                    let token = TOKENS[random.below(TOKENS.len())].as_bytes();
                    body.splice(at..at, token.iter().copied());
                }
            }
        }
        body
    }

    fn framed(length: u32, body: &[u8]) -> Vec<u8> {
        let mut frame = length.to_be_bytes().to_vec();
        frame.extend_from_slice(body);
        frame
    }

    #[tokio::test]
    async fn random_frames_never_panic() {
        let seeds = [
            STATUS_CONNECTED,
            ERROR_NO_FINGERPRINT,
            STATUS_MINIMAL,
            ERROR_BAD_BEHAVIOR,
            STATUS_JAILED_WITH_STATISTICS,
        ];
        let mut random = Random(0x5eed_a6e7_1234_cafe);
        let mut stream = Vec::new();
        let mut bodies = Vec::new();
        for _ in 0..10_000 {
            let seed = seeds[random.below(seeds.len())];
            let body = mutate(&mut random, seed);
            let real_length = u32::try_from(body.len()).unwrap();
            let length = match random.below(10) {
                0 => u32::try_from(random.next() >> 32).unwrap(),
                1 => real_length + 1,
                _ => real_length,
            };

            // One frame on its own: a body, a refused length or a cut.
            let mut frames = FrameReader::default();
            let frame = framed(length, &body);
            let mut source = frame.as_slice();
            match frames.read(&mut source).await {
                Ok(read) => {
                    assert_eq!(read.len(), length as usize);
                    assert_eq!(read.as_slice(), &body[..read.len()]);
                    let _ = decode_response(&read);
                }
                Err(AgentError::MessageTooLarge(refused)) => {
                    assert_eq!(refused, length);
                    assert!(refused > MAX_MESSAGE_LEN);
                }
                Err(AgentError::Io(_)) => assert!(length > real_length),
                Err(other) => panic!("{other:?}"),
            }

            if length == real_length {
                stream.extend_from_slice(&frame);
                bodies.push(body);
            }
        }

        // All the well-framed bodies back to back, through one reader.
        let mut frames = FrameReader::default();
        let mut source = stream.as_slice();
        for body in &bodies {
            assert_eq!(&frames.read(&mut source).await.unwrap(), body);
        }
        assert!(matches!(
            frames.read(&mut source).await,
            Err(AgentError::Io(_))
        ));
    }

    #[tokio::test]
    async fn frame_read_survives_cancellation() {
        let body = STATUS_MINIMAL.trim_end().as_bytes();
        let frame = framed(u32::try_from(body.len()).unwrap(), body);
        let (mut agent, mut client) = tokio::io::duplex(1024);
        let mut frames = FrameReader::default();

        // Half the length, then half the body: each read is dropped while waiting.
        agent.write_all(&frame[..2]).await.unwrap();
        let wait = Duration::from_millis(20);
        assert!(
            tokio::time::timeout(wait, frames.read(&mut client))
                .await
                .is_err()
        );
        agent.write_all(&frame[2..10]).await.unwrap();
        assert!(
            tokio::time::timeout(wait, frames.read(&mut client))
                .await
                .is_err()
        );
        agent.write_all(&frame[10..]).await.unwrap();

        assert_eq!(frames.read(&mut client).await.unwrap(), body);
    }

    #[tokio::test]
    async fn reader_stays_failed_after_an_error() {
        let mut stream = framed(MAX_MESSAGE_LEN + 1, b"");
        stream.extend_from_slice(&framed(2, b"{}"));
        let mut frames = FrameReader::default();
        let mut source = stream.as_slice();
        let refused = AgentError::MessageTooLarge(MAX_MESSAGE_LEN + 1);
        assert_eq!(frames.read(&mut source).await.unwrap_err(), refused);
        assert_eq!(frames.read(&mut source).await.unwrap_err(), refused);
    }

    #[tokio::test]
    async fn largest_message_is_read() {
        let body = vec![b' '; MAX_MESSAGE_LEN as usize];
        let frame = framed(MAX_MESSAGE_LEN, &body);
        let mut frames = FrameReader::default();
        assert_eq!(frames.read(&mut frame.as_slice()).await.unwrap(), body);
    }
}
