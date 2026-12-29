//! DNS-over-HTTPS: the TXT queries of the alternative route,
//! and the A and AAAA resolution of the API names while the kill switch
//! blocks the network and the system DNS, with the same providers.
//!
//! The query and the reading of its TXT answers follow Proton code, with the
//! reply parsed as RFC 1035 section 4.1 describes:
//!
//! - Source: ProtonVPN/python-proton-core, commit
//!   9bd4662ddde2d439e4e8c900f0431e23958bd512,
//!   `proton/session/transports/utils/dns.py` (`DNSParser.build_query`,
//!   `DNSParser.parse`) and `proton/session/transports/alternativerouting.py`
//!   lines 69-99 (`_async_dns_query`: `POST`, `application/dns-message`).
//! - Copyright (c) 2023 Proton AG. License: GPL-3.0-or-later.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::header::{ACCEPT, CONTENT_TYPE};
use rustls::{ClientConfig, RootCertStore};
use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::Error;
use crate::http::{client_builder, read, transport_error};
use crate::route::{built_once, doh_schedule};

/// The largest reply read: a DNS message is at most 64 KiB.
pub(crate) const MAX_REPLY: usize = 64 * 1024;

/// The most compression pointers followed in one name.
const MAX_POINTERS: usize = 512;

/// The longest name, RFC 1035 section 2.3.4.
const MAX_NAME: usize = 255;

const MAX_LABEL: usize = 63;

const HEADER_LEN: usize = 12;

const TYPE_A: u16 = 1;

const TYPE_CNAME: u16 = 5;

const TYPE_TXT: u16 = 16;

const TYPE_AAAA: u16 = 28;

const CLASS_IN: u16 = 1;

const DNS_MESSAGE: &str = "application/dns-message";

/// A DNS query for the TXT records of `name`: header `id`, only the RD flag,
/// one question of type TXT (16), class IN (1). `name` must have ASCII labels
/// of 1 to 63 bytes, at most 255 bytes on the wire with the root's zero (RFC
/// 1035 section 2.3.4), and may end with one dot: anything else is an error.
pub fn build_txt_query(name: &str, id: u16) -> Result<Vec<u8>, Error> {
    build_query(name, id, TYPE_TXT)
}

/// A query as [`build_txt_query`], for records of type `qtype`.
fn build_query(name: &str, id: u16, qtype: u16) -> Result<Vec<u8>, Error> {
    let name = name.strip_suffix('.').unwrap_or(name);
    // One length byte per label, the labels and their dots, the root's zero.
    let wire_length = name.len() + 2;
    let labels_ok = name
        .split('.')
        .all(|label| (1..=MAX_LABEL).contains(&label.len()));
    if !name.is_ascii() || !labels_ok || wire_length > MAX_NAME {
        return Err(Error::Protocol(format!(
            "cannot ask DNS for {name:?}: not a valid name"
        )));
    }
    let mut query = Vec::with_capacity(HEADER_LEN + wire_length + 4);
    query.extend_from_slice(&id.to_be_bytes());
    query.extend_from_slice(&[0x01, 0x00]);
    query.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.') {
        query.push(u8::try_from(label.len()).expect("labels are at most 63 bytes"));
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0);
    query.extend_from_slice(&qtype.to_be_bytes());
    query.extend_from_slice(&CLASS_IN.to_be_bytes());
    Ok(query)
}

/// The TXT answers of a DNS reply, as (TTL, text) pairs: the character-strings
/// of each record joined. Records of other types are skipped.
///
/// An error when the reply is over 64 KiB or truncated, has the TC flag, is
/// not a reply, has an RCODE other than 0, follows more than 512 compression
/// pointers in a name, has a name over 255 bytes, or has no TXT answer.
pub fn parse_txt_answers(reply: &[u8]) -> Result<Vec<(u32, String)>, Error> {
    let mut reader = Reader { reply, at: 0 };
    let (questions, answers) = reader.header()?;
    for _ in 0..questions {
        reader.skip_name()?;
        reader.take(4)?;
    }
    let mut texts = Vec::new();
    for _ in 0..answers {
        reader.skip_name()?;
        let rtype = reader.u16()?;
        let class = reader.u16()?;
        let ttl = reader.u32()?;
        let length = reader.u16()?;
        let rdata = reader.take(usize::from(length))?;
        if rtype == TYPE_TXT && class == CLASS_IN {
            texts.push((ttl, character_strings(rdata)?));
        }
    }
    if texts.is_empty() {
        return Err(bad("no TXT answer"));
    }
    Ok(texts)
}

fn bad(what: &str) -> Error {
    Error::Protocol(format!("bad DNS-over-HTTPS reply: {what}"))
}

fn truncated() -> Error {
    bad("cut short")
}

/// The character-strings of a TXT record, joined.
fn character_strings(rdata: &[u8]) -> Result<String, Error> {
    let mut text = Vec::with_capacity(rdata.len());
    let mut rest = rdata;
    while let Some((&length, tail)) = rest.split_first() {
        let length = usize::from(length);
        let part = tail
            .get(..length)
            .ok_or_else(|| bad("TXT string past its record"))?;
        text.extend_from_slice(part);
        rest = &tail[length..];
    }
    String::from_utf8(text).map_err(|_| bad("TXT answer is not UTF-8"))
}

struct Reader<'a> {
    reply: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    /// Reads the header of a reply: the question and answer counts. An
    /// error when the reply is over 64 KiB, is not a reply, has the TC flag
    /// or an RCODE other than 0.
    fn header(&mut self) -> Result<(u16, u16), Error> {
        if self.reply.len() > MAX_REPLY {
            return Err(bad("over 64 KiB"));
        }
        let flags = {
            self.take(2)?;
            self.u16()?
        };
        if flags & 0x8000 == 0 {
            return Err(bad("not a reply"));
        }
        if flags & 0x0200 != 0 {
            return Err(bad("truncated by the server"));
        }
        let rcode = flags & 0x000f;
        if rcode != 0 {
            return Err(bad(&format!("RCODE {rcode}")));
        }
        let questions = self.u16()?;
        let answers = self.u16()?;
        self.take(4)?;
        Ok((questions, answers))
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], Error> {
        let end = self.at.checked_add(length).ok_or_else(truncated)?;
        let bytes = self.reply.get(self.at..end).ok_or_else(truncated)?;
        self.at = end;
        Ok(bytes)
    }

    fn u16(&mut self) -> Result<u16, Error> {
        let bytes = self.take(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn u32(&mut self) -> Result<u32, Error> {
        let bytes = self.take(4)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    /// Moves past a name, checking it to its end through the compression
    /// pointers (RFC 1035 section 4.1.4).
    fn skip_name(&mut self) -> Result<(), Error> {
        self.read_name().map(drop)
    }

    /// Reads a name through its compression pointers (RFC 1035 section
    /// 4.1.4): its labels in lower case, without the root. Labels are kept
    /// apart, so a label with a dot never equals two labels.
    fn read_name(&mut self) -> Result<Vec<Vec<u8>>, Error> {
        let mut name = Vec::new();
        let mut at = self.at;
        let mut after_name = None;
        let mut pointers = 0;
        // The root's zero counts towards the 255 bytes.
        let mut length = 1;
        loop {
            let label = *self.reply.get(at).ok_or_else(truncated)?;
            match label & 0xc0 {
                0x00 if label == 0 => {
                    at += 1;
                    break;
                }
                0x00 => {
                    length += usize::from(label) + 1;
                    if length > MAX_NAME {
                        return Err(bad("name over 255 bytes"));
                    }
                    let bytes = self
                        .reply
                        .get(at + 1..at + 1 + usize::from(label))
                        .ok_or_else(truncated)?;
                    name.push(bytes.to_ascii_lowercase());
                    at += usize::from(label) + 1;
                }
                0xc0 => {
                    let low = *self.reply.get(at + 1).ok_or_else(truncated)?;
                    pointers += 1;
                    if pointers > MAX_POINTERS {
                        return Err(bad("too many compression pointers"));
                    }
                    after_name.get_or_insert(at + 2);
                    at = (usize::from(label & 0x3f) << 8) | usize::from(low);
                }
                _ => return Err(bad("reserved label type")),
            }
        }
        self.at = after_name.unwrap_or(at);
        Ok(name)
    }
}

/// The client of the DNS-over-HTTPS providers: the Mozilla roots of
/// `webpki-roots`, no pins, and no name resolution: the providers
/// are IP literals. Test builds also accept `http://` URLs.
pub(crate) fn client() -> Result<reqwest::Client, Error> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let roots = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let tls = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| Error::Tls(format!("cannot configure TLS: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_builder(tls)
        .https_only(!cfg!(feature = "insecure-test-transport"))
        .dns_resolver(NoNames)
        .build()
        .map_err(|e| Error::Tls(format!("cannot build the DNS-over-HTTPS client: {e}")))
}

/// Sends `query` to the DNS-over-HTTPS endpoint `url` and reads the TXT
/// answers of the reply.
pub(crate) async fn query_txt(
    http: &reqwest::Client,
    url: &str,
    query: Vec<u8>,
) -> Result<Vec<(u32, String)>, Error> {
    parse_txt_answers(&query_reply(http, url, query).await?)
}

/// Sends `query` to the DNS-over-HTTPS endpoint `url` (RFC 8484 section 4.1,
/// `POST`) and reads the reply, at most 64 KiB.
async fn query_reply(http: &reqwest::Client, url: &str, query: Vec<u8>) -> Result<Vec<u8>, Error> {
    let mut response = http
        .post(url)
        .header(CONTENT_TYPE, DNS_MESSAGE)
        .header(ACCEPT, DNS_MESSAGE)
        .body(query)
        .send()
        .await
        .map_err(transport_error)?;
    let status = response.status();
    if !status.is_success() {
        return Err(Error::Network(format!(
            "DNS-over-HTTPS reply HTTP {}",
            status.as_u16()
        )));
    }
    let mut reply = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(transport_error)? {
        if reply.len() + chunk.len() > MAX_REPLY {
            return Err(bad("over 64 KiB"));
        }
        reply.extend_from_slice(&chunk);
    }
    Ok(reply)
}

/// The most addresses kept for one name.
pub(crate) const MAX_ADDRESSES: usize = 8;

/// The shortest and the longest time a resolution is kept, whatever its TTL.
const MIN_CACHE_TTL: u32 = 60;
const MAX_CACHE_TTL: u32 = 3600;

/// The most names kept: the API names are a handful, but every TXT answer
/// may name new hosts.
const MAX_CACHED_NAMES: usize = 64;

/// The most CNAME records followed from the name asked.
const MAX_CNAME_HOPS: usize = 8;

/// The longest a resolution takes. Inside a connection, the connection
/// timeout of 5 s ends it sooner.
const RESOLVE_LIMIT: Duration = Duration::from_secs(10);

/// The longest the fresh resolution after a failed connection takes: the
/// route search waits for it.
const RESOLVE_AGAIN_LIMIT: Duration = Duration::from_secs(2);

/// Which addresses the API may have: in a DNS-over-HTTPS answer, and as an
/// IP-literal host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AddressPolicy {
    /// Public addresses only: the policy of every client built with
    /// `ApiClient::new` or `ApiClient::with_tls`.
    Public,
    /// Also loopback and the documentation and benchmarking ranges, for
    /// the fake servers of the tests and of the VM. The policy of the
    /// clients built with `ApiClient::new_insecure_for_tests`. The variant
    /// exists only with `insecure-test-transport`: a build without the
    /// feature has no value that accepts these ranges.
    #[cfg(feature = "insecure-test-transport")]
    TestRanges,
}

impl AddressPolicy {
    /// Why `ip` is refused as an address of the API, or `None`.
    pub(crate) fn refusal(self, ip: IpAddr) -> Option<&'static str> {
        let range = refused_range(ip)?;
        match self {
            Self::Public => Some(range.name()),
            #[cfg(feature = "insecure-test-transport")]
            Self::TestRanges => (!range.test_range()).then_some(range.name()),
        }
    }

    /// Why an IP-literal alternative host named by a TXT answer is refused:
    /// while blocked, as [`Self::refusal`]; otherwise only when the range
    /// can never be a route of the API (unspecified, loopback, link-local,
    /// multicast, reserved and broadcast).
    pub(crate) fn literal_refusal(self, ip: IpAddr, blocked: bool) -> Option<&'static str> {
        if blocked {
            return self.refusal(ip);
        }
        let range = refused_range(ip).filter(|range| range.never_a_route())?;
        self.refusal(ip).map(|_| range.name())
    }
}

/// A range where the API cannot live.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Range {
    Unspecified,
    Loopback,
    Private,
    SharedAddressSpace,
    LinkLocal,
    Multicast,
    /// 240.0.0.0/4, broadcast included.
    Reserved,
    Documentation,
    Benchmarking,
    UniqueLocal,
    SiteLocal,
    /// IPv4-mapped, IPv4-compatible, NAT64, 6to4 and Teredo: the whole
    /// prefix, whatever IPv4 address it carries.
    EmbeddedIpv4,
}

impl Range {
    fn name(self) -> &'static str {
        match self {
            Self::Unspecified => "unspecified",
            Self::Loopback => "loopback",
            Self::Private => "private",
            Self::SharedAddressSpace => "shared address space",
            Self::LinkLocal => "link-local",
            Self::Multicast => "multicast",
            Self::Reserved => "reserved",
            Self::Documentation => "documentation",
            Self::Benchmarking => "benchmarking",
            Self::UniqueLocal => "unique local",
            Self::SiteLocal => "site-local",
            Self::EmbeddedIpv4 => "IPv4-embedding",
        }
    }

    fn never_a_route(self) -> bool {
        matches!(
            self,
            Self::Unspecified | Self::Loopback | Self::LinkLocal | Self::Multicast | Self::Reserved
        )
    }

    #[cfg(feature = "insecure-test-transport")]
    fn test_range(self) -> bool {
        matches!(
            self,
            Self::Loopback | Self::Documentation | Self::Benchmarking
        )
    }
}

/// The range of `ip` when the API cannot live there. A DoH answer that
/// points the API there is refused: TLS pinning would still protect the
/// session, but the client never connects to the machine itself, the LAN or
/// a local translator on the word of a DNS answer.
pub(crate) fn refused_range(ip: IpAddr) -> Option<Range> {
    match ip {
        IpAddr::V4(v4) => refused_v4(v4),
        IpAddr::V6(v6) => refused_v6(v6),
    }
}

fn refused_v4(ip: Ipv4Addr) -> Option<Range> {
    let [first, second, third, _] = ip.octets();
    let range = match (first, second, third) {
        (0, ..) => Range::Unspecified,
        (127, ..) => Range::Loopback,
        (10, ..) | (192, 168, _) => Range::Private,
        (172, 16..=31, _) => Range::Private,
        (100, 64..=127, _) => Range::SharedAddressSpace,
        (169, 254, _) => Range::LinkLocal,
        (224..=239, ..) => Range::Multicast,
        (240..=255, ..) => Range::Reserved,
        (192, 0, 2) | (198, 51, 100) | (203, 0, 113) => Range::Documentation,
        // IETF protocol assignments (DS-Lite, NAT64 discovery), and the
        // deprecated 6to4 relay anycast.
        (192, 0, 0) | (192, 88, 99) => Range::Reserved,
        (198, 18 | 19, _) => Range::Benchmarking,
        _ => return None,
    };
    Some(range)
}

fn refused_v6(ip: Ipv6Addr) -> Option<Range> {
    let s = ip.segments();
    let range = if ip.is_unspecified() {
        Range::Unspecified
    } else if ip.is_loopback() {
        Range::Loopback
    } else if s[..6] == [0; 6] // IPv4-compatible ::/96
        || s[..6] == [0, 0, 0, 0, 0, 0xffff] // IPv4-mapped
        || s[..6] == [0, 0, 0, 0, 0xffff, 0] // IPv4-translated ::ffff:0:0:0/96
        || s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] // NAT64
        || s[..3] == [0x64, 0xff9b, 1] // local-use NAT64
        || s[0] == 0x2002 // 6to4
        || s[..2] == [0x2001, 0]
    // Teredo
    {
        Range::EmbeddedIpv4
    } else if s[..3] == [0x2001, 2, 0] {
        Range::Benchmarking
    } else if s[0] == 0x2001 && s[1] < 0x0200 {
        // The rest of the special-purpose block 2001::/23.
        Range::Reserved
    } else if s[..2] == [0x2001, 0x0db8] || (s[0] == 0x3fff && s[1] < 0x1000) {
        Range::Documentation
    } else if s[..4] == [0x0100, 0, 0, 0] || s[0] == 0x5f00 {
        // Discard-only 100::/64, and SRv6 SIDs 5f00::/16.
        Range::Reserved
    } else if ip.is_multicast() {
        Range::Multicast
    } else if s[0] & 0xffc0 == 0xfe80 {
        Range::LinkLocal
    } else if s[0] & 0xffc0 == 0xfec0 {
        Range::SiteLocal
    } else if s[0] & 0xfe00 == 0xfc00 {
        Range::UniqueLocal
    } else {
        return None;
    };
    Some(range)
}

/// `name` as the lower-case labels [`Reader::read_name`] gives, without a
/// trailing dot.
fn labels(name: &str) -> Vec<Vec<u8>> {
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.is_empty() {
        return Vec::new();
    }
    name.split('.')
        .map(|label| label.to_ascii_lowercase().into_bytes())
        .collect()
}

/// The addresses of type `qtype` (A or AAAA) for `host` in a DNS reply, with
/// their TTL: the records of `host` and of the names its CNAME records lead
/// to within the reply, at most [`MAX_CNAME_HOPS`] away. Names are compared
/// label by label. Records of other names are skipped; no address is an
/// empty list.
///
/// An error when the reply is not a valid reply (see [`parse_txt_answers`]),
/// its question is not `host` and `qtype`, a CNAME chain is longer than
/// [`MAX_CNAME_HOPS`], an address record has the wrong length, or an address
/// of `host` is refused by `policy`: one refused address refuses the reply.
pub(crate) fn parse_address_answers(
    reply: &[u8],
    host: &str,
    qtype: u16,
    policy: AddressPolicy,
) -> Result<Vec<(u32, IpAddr)>, Error> {
    let wanted = labels(host);
    let mut reader = Reader { reply, at: 0 };
    let (questions, answers) = reader.header()?;
    if questions != 1 {
        return Err(bad("not one question"));
    }
    let asked = reader.read_name()?;
    let (asked_type, asked_class) = (reader.u16()?, reader.u16()?);
    if asked != wanted || asked_type != qtype || asked_class != CLASS_IN {
        return Err(bad("the answer is for another question"));
    }

    type Name = Vec<Vec<u8>>;
    let mut cnames: Vec<(Name, Name, u32)> = Vec::new();
    let mut addresses: Vec<(Name, u32, IpAddr)> = Vec::new();
    for _ in 0..answers {
        let owner = reader.read_name()?;
        let rtype = reader.u16()?;
        let class = reader.u16()?;
        let ttl = reader.u32()?;
        let length = reader.u16()?;
        let rdata_at = reader.at;
        let rdata = reader.take(usize::from(length))?;
        if class != CLASS_IN {
            continue;
        }
        match rtype {
            TYPE_CNAME => {
                let target = Reader {
                    reply,
                    at: rdata_at,
                }
                .read_name()?;
                cnames.push((owner, target, ttl));
            }
            TYPE_A if qtype == TYPE_A => {
                let octets: [u8; 4] = rdata.try_into().map_err(|_| bad("A record not 4 bytes"))?;
                addresses.push((owner, ttl, IpAddr::from(octets)));
            }
            TYPE_AAAA if qtype == TYPE_AAAA => {
                let octets: [u8; 16] = rdata
                    .try_into()
                    .map_err(|_| bad("AAAA record not 16 bytes"))?;
                addresses.push((owner, ttl, IpAddr::from(octets)));
            }
            _ => {}
        }
    }

    // The names that stand for `host`, and the shortest TTL on the way.
    let mut chain = vec![(wanted, u32::MAX)];
    loop {
        let (last, last_ttl) = chain.last().expect("the chain starts with the host");
        let Some((_, target, ttl)) = cnames.iter().find(|(owner, ..)| owner == last) else {
            break;
        };
        if chain.len() > MAX_CNAME_HOPS {
            return Err(bad("CNAME chain too long"));
        }
        let ttl = (*last_ttl).min(*ttl);
        chain.push((target.clone(), ttl));
    }

    let mut found = Vec::new();
    for (owner, ttl, ip) in addresses {
        let Some((_, chain_ttl)) = chain.iter().find(|(name, _)| *name == owner) else {
            continue;
        };
        if let Some(range) = policy.refusal(ip) {
            return Err(bad(&format!("refused {range} address")));
        }
        found.push((ttl.min(*chain_ttl), ip));
    }
    Ok(found)
}

/// One resolution: the TTL of its answers and its addresses, the IPv4 and
/// IPv6 ones in turn, at most [`MAX_ADDRESSES`].
fn merge(v4: Vec<(u32, IpAddr)>, v6: Vec<(u32, IpAddr)>) -> Option<(u32, Vec<IpAddr>)> {
    let ttl = v4.iter().chain(&v6).map(|(ttl, _)| *ttl).min()?;
    let mut addrs = Vec::with_capacity(MAX_ADDRESSES);
    let (mut v4, mut v6) = (v4.into_iter(), v6.into_iter());
    loop {
        let (a, b) = (v4.next(), v6.next());
        if a.is_none() && b.is_none() {
            break;
        }
        for (_, ip) in a.into_iter().chain(b) {
            if !addrs.contains(&ip) && addrs.len() < MAX_ADDRESSES {
                addrs.push(ip);
            }
        }
    }
    Some((ttl, addrs))
}

/// How long a resolution with `ttl` is kept.
fn cache_lifetime(ttl: u32) -> Duration {
    Duration::from_secs(u64::from(ttl.clamp(MIN_CACHE_TTL, MAX_CACHE_TTL)))
}

/// A failed resolution, as the HTTP client sees it: the transport finds it
/// in the error chain to tell it from a connection that failed.
#[derive(Debug)]
pub(crate) struct ResolveFailed(pub(crate) Error);

impl std::fmt::Display for ResolveFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DNS-over-HTTPS resolution failed: {}", self.0)
    }
}

impl std::error::Error for ResolveFailed {}

struct CacheEntry {
    addrs: Vec<IpAddr>,
    expires: Instant,
}

#[derive(Default)]
struct Cache {
    /// Grows at every [`DohResolver::clear`], so that a resolution that
    /// began before is not stored after.
    epoch: u64,
    entries: HashMap<String, CacheEntry>,
}

impl Cache {
    /// Stores `entry` for `key` at `now`: the expired entries go, and when
    /// [`MAX_CACHED_NAMES`] names are kept, the one that expires first.
    fn store(&mut self, key: String, entry: CacheEntry, now: Instant) {
        self.entries.retain(|_, kept| kept.expires > now);
        if !self.entries.contains_key(&key) && self.entries.len() >= MAX_CACHED_NAMES {
            let first = self
                .entries
                .iter()
                .min_by_key(|(_, kept)| kept.expires)
                .map(|(name, _)| name.clone());
            if let Some(first) = first {
                self.entries.remove(&first);
            }
        }
        self.entries.insert(key, entry);
    }
}

/// The resolutions running, one lock per name, with the number of callers
/// that hold or wait for it.
type InFlight = HashMap<String, (Arc<tokio::sync::Mutex<()>>, usize)>;

/// The DNS-over-HTTPS providers and their client, shared by the TXT search
/// of the alternative route and the A and AAAA resolution of the API names
/// while the network is blocked, with the cache of those resolutions.
pub(crate) struct DohResolver {
    /// Never held across an `.await`.
    endpoints: RwLock<Vec<String>>,
    /// Built at the first query, not at start. Never held across an
    /// `.await`.
    http: RwLock<Option<reqwest::Client>>,
    /// The alternative route setting: off, nothing is asked.
    enabled: Arc<AtomicBool>,
    /// Never held across an `.await`.
    policy: RwLock<AddressPolicy>,
    /// Never held across an `.await`.
    cache: std::sync::Mutex<Cache>,
    /// Concurrent requests for one name ask once; other names do not wait.
    /// Never held across an `.await`.
    in_flight: std::sync::Mutex<InFlight>,
}

/// Leaves the lock of a name, and drops it with its last caller, also when
/// the resolution is cancelled.
struct Leave<'a> {
    resolver: &'a DohResolver,
    key: &'a str,
}

impl Drop for Leave<'_> {
    fn drop(&mut self) {
        let mut in_flight = self.resolver.in_flight();
        if let Some((_, callers)) = in_flight.get_mut(self.key) {
            *callers -= 1;
            if *callers == 0 {
                in_flight.remove(self.key);
            }
        }
    }
}

impl DohResolver {
    pub(crate) fn new(
        endpoints: Vec<String>,
        enabled: Arc<AtomicBool>,
        policy: AddressPolicy,
    ) -> Self {
        Self {
            endpoints: RwLock::new(endpoints),
            http: RwLock::new(None),
            enabled,
            policy: RwLock::new(policy),
            cache: std::sync::Mutex::new(Cache::default()),
            in_flight: std::sync::Mutex::new(HashMap::new()),
        }
    }

    pub(crate) fn endpoints(&self) -> Vec<String> {
        read(&self.endpoints).clone()
    }

    #[cfg(feature = "insecure-test-transport")]
    pub(crate) fn set_endpoints(&self, urls: Vec<String>) {
        *crate::http::write(&self.endpoints) = urls;
    }

    #[cfg(feature = "insecure-test-transport")]
    pub(crate) fn set_policy(&self, policy: AddressPolicy) {
        *crate::http::write(&self.policy) = policy;
    }

    pub(crate) fn policy(&self) -> AddressPolicy {
        *read(&self.policy)
    }

    pub(crate) fn http(&self) -> Result<reqwest::Client, Error> {
        built_once(&self.http, client)
    }

    fn cache(&self) -> std::sync::MutexGuard<'_, Cache> {
        self.cache.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn in_flight(&self) -> std::sync::MutexGuard<'_, InFlight> {
        self.in_flight
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Forgets every resolution.
    pub(crate) fn clear(&self) {
        let mut cache = self.cache();
        cache.epoch += 1;
        cache.entries.clear();
    }

    /// Forgets the resolution of `host`.
    pub(crate) fn forget(&self, host: &str) {
        self.cache().entries.remove(&cache_key(host));
    }

    fn cached(&self, key: &str) -> Option<Vec<IpAddr>> {
        let cache = self.cache();
        let entry = cache.entries.get(key)?;
        (Instant::now() < entry.expires).then(|| entry.addrs.clone())
    }

    /// After a connection to the addresses of `host` failed: forgets them
    /// and asks DoH again, within [`RESOLVE_AGAIN_LIMIT`]. Whether the new
    /// answer gives other addresses, so that trying again may help; `false`
    /// when nothing was kept for `host` (its resolution itself failed) or
    /// the new resolution fails.
    pub(crate) async fn resolve_again(&self, host: &str) -> bool {
        let key = cache_key(host);
        let Some(before) = self.cache().entries.remove(&key).map(|entry| entry.addrs) else {
            return false;
        };
        match tokio::time::timeout(RESOLVE_AGAIN_LIMIT, self.doh_resolve(&key)).await {
            Ok(Ok(after)) => {
                let (mut before, mut after) = (before, after);
                before.sort_unstable();
                after.sort_unstable();
                before != after
            }
            _ => false,
        }
    }

    /// The addresses of `host` from its A and AAAA records, asked with
    /// RFC 8484 to the providers of the TXT search, on its schedule: the
    /// first provider whose two answers pass [`parse_address_answers`] and
    /// give an address wins. Kept until the TTL, between 60 and 3600 s, at
    /// most [`MAX_ADDRESSES`]. An IP-literal `host` is checked by the policy
    /// and asked nothing. Never the system resolver: a failure is an error,
    /// and with the alternative route off, before or once the answers came,
    /// the error is [`Error::KillSwitchBlocked`].
    pub(crate) async fn doh_resolve(&self, host: &str) -> Result<Vec<IpAddr>, Error> {
        if !self.enabled.load(Ordering::SeqCst) {
            return Err(Error::KillSwitchBlocked);
        }
        let key = cache_key(host);
        let literal = key
            .strip_prefix('[')
            .and_then(|key| key.strip_suffix(']'))
            .unwrap_or(&key);
        if let Ok(ip) = literal.parse::<IpAddr>() {
            return match self.policy().refusal(ip) {
                Some(range) => Err(Error::Network(format!(
                    "refused {range} address as an API host"
                ))),
                None => Ok(vec![ip]),
            };
        }
        if let Some(addrs) = self.cached(&key) {
            return Ok(addrs);
        }
        let lock = {
            let mut in_flight = self.in_flight();
            let (lock, callers) = in_flight
                .entry(key.clone())
                .or_insert_with(|| (Arc::new(tokio::sync::Mutex::new(())), 0));
            *callers += 1;
            Arc::clone(lock)
        };
        let _leave = Leave {
            resolver: self,
            key: &key,
        };
        let _one_per_name = lock.lock().await;
        if let Some(addrs) = self.cached(&key) {
            return Ok(addrs);
        }
        let epoch = self.cache().epoch;
        let (ttl, addrs) = tokio::time::timeout(RESOLVE_LIMIT, self.ask(&key))
            .await
            .map_err(|_| {
                Error::Network(format!("DNS-over-HTTPS gave no address for {key} in time"))
            })??;
        if !self.enabled.load(Ordering::SeqCst) {
            return Err(Error::KillSwitchBlocked);
        }
        tracing::debug!(host = %key, addresses = ?addrs, "resolved with DNS-over-HTTPS");
        let mut cache = self.cache();
        if cache.epoch == epoch {
            let now = Instant::now();
            let expires = now + cache_lifetime(ttl);
            let entry = CacheEntry {
                addrs: addrs.clone(),
                expires,
            };
            cache.store(key.clone(), entry, now);
        }
        Ok(addrs)
    }

    /// Asks the providers on their schedule; the first good answer wins.
    async fn ask(&self, name: &str) -> Result<(u32, Vec<IpAddr>), Error> {
        let endpoints = self.endpoints();
        if endpoints.is_empty() {
            return Err(Error::Network(format!(
                "no DNS-over-HTTPS provider to resolve {name}"
            )));
        }
        let queries = Arc::new([
            (TYPE_A, build_query(name, 0, TYPE_A)?),
            (TYPE_AAAA, build_query(name, 0, TYPE_AAAA)?),
        ]);
        let http = self.http()?;
        let policy = self.policy();
        let mut asking = JoinSet::new();
        for (delay, url) in doh_schedule(&endpoints, &mut rand::rng()) {
            let (http, queries, name) = (http.clone(), Arc::clone(&queries), name.to_owned());
            let enabled = Arc::clone(&self.enabled);
            asking.spawn(async move {
                tokio::time::sleep(delay).await;
                if !enabled.load(Ordering::SeqCst) {
                    return Err(Error::KillSwitchBlocked);
                }
                let (v4, v6) = tokio::join!(
                    ask_addresses(&http, &url, &name, &queries[0], policy),
                    ask_addresses(&http, &url, &name, &queries[1], policy)
                );
                merge(v4?, v6?).ok_or_else(|| bad(&format!("no address for {name}")))
            });
        }
        let mut failure = None;
        while let Some(done) = asking.join_next().await {
            match done {
                Ok(Ok(found)) => return Ok(found),
                Ok(Err(err)) => {
                    tracing::debug!(error = %err, "DNS-over-HTTPS resolution failed");
                    failure = Some(err);
                }
                Err(_) => {}
            }
        }
        Err(failure.unwrap_or_else(|| Error::Network(format!("no address for {name}"))))
    }
}

/// One A or AAAA `query` for `name` to the provider `url`.
async fn ask_addresses(
    http: &reqwest::Client,
    url: &str,
    name: &str,
    (qtype, query): &(u16, Vec<u8>),
    policy: AddressPolicy,
) -> Result<Vec<(u32, IpAddr)>, Error> {
    let reply = query_reply(http, url, query.clone()).await?;
    parse_address_answers(&reply, name, *qtype, policy)
}

/// The cache key of `host`: lower case, without a trailing dot.
fn cache_key(host: &str) -> String {
    host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase()
}

/// The resolver of the HTTP clients used while the network is blocked: it
/// asks only [`DohResolver::doh_resolve`]. The URL keeps the name, so the TLS
/// server name and the pinned keys stay those of the name, as with
/// `reqwest::ClientBuilder::resolve_to_addrs`, which reqwest builds on the
/// same resolver hook.
pub(crate) struct BlockedResolver(pub(crate) Arc<DohResolver>);

impl Resolve for BlockedResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let doh = Arc::clone(&self.0);
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let addrs = doh.doh_resolve(&host).await.map_err(
                |err| -> Box<dyn std::error::Error + Send + Sync> { Box::new(ResolveFailed(err)) },
            )?;
            // Port 0: the client puts the port of the URL.
            let addrs: Addrs = Box::new(addrs.into_iter().map(|ip| SocketAddr::new(ip, 0)));
            Ok(addrs)
        })
    }
}

/// The resolver of the DNS-over-HTTPS client: the providers are reached by
/// address only, so a name is refused rather than given to the system.
struct NoNames;

impl Resolve for NoNames {
    fn resolve(&self, _name: Name) -> Resolving {
        Box::pin(async { Err("the DNS-over-HTTPS providers are reached by address only".into()) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Error;
    use rand::rngs::StdRng;
    use rand::{RngExt, SeedableRng};

    /// The header of a reply: id 0x1234, QR, RD and RA set, `rcode`, one
    /// question and `answers` answers.
    fn header(rcode: u8, answers: u16) -> Vec<u8> {
        let mut header = vec![0x12, 0x34, 0x81, 0x80 | rcode, 0, 1];
        header.extend_from_slice(&answers.to_be_bytes());
        header.extend_from_slice(&[0, 0, 0, 0]);
        header
    }

    /// The question of `build_txt_query` for `dabc.protonpro.xyz`, at offset 12.
    fn question() -> Vec<u8> {
        let mut question = b"\x04dabc\x09protonpro\x03xyz\x00".to_vec();
        question.extend_from_slice(&[0, 16, 0, 1]);
        question
    }

    /// A resource record: `name`, then type, class IN, `ttl` and `rdata`.
    fn record(name: &[u8], rtype: u16, ttl: u32, rdata: &[u8]) -> Vec<u8> {
        let mut record = name.to_vec();
        record.extend_from_slice(&rtype.to_be_bytes());
        record.extend_from_slice(&[0, 1]);
        record.extend_from_slice(&ttl.to_be_bytes());
        record.extend_from_slice(&u16::try_from(rdata.len()).unwrap().to_be_bytes());
        record.extend_from_slice(rdata);
        record
    }

    /// Two TXT answers, the second split in two strings, behind a CNAME.
    /// The first answer's name points to the question; the others are a
    /// label followed by a pointer.
    fn reply() -> Vec<u8> {
        let mut reply = header(0, 3);
        reply.extend(question());
        reply.extend(record(b"\xc0\x0c", 5, 60, b"\x03txt\xc0\x0c"));
        reply.extend(record(b"\xc0\x0c", 16, 120, b"\x0da.example.net"));
        reply.extend(record(
            b"\x03txt\xc0\x0c",
            16,
            300,
            b"\x06b.exam\x07ple.net",
        ));
        reply
    }

    #[test]
    fn txt_query_wire_format() {
        let query = build_txt_query("example.com", 0x1234).unwrap();
        let expected: &[u8] = &[
            0x12, 0x34, // id
            0x01, 0x00, // RD
            0x00, 0x01, // one question
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // no answer, authority or additional
            7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, // name
            0x00, 0x10, // TXT
            0x00, 0x01, // IN
        ];
        assert_eq!(query, expected);
    }

    #[test]
    fn bad_query_names_are_refused() {
        assert!(build_txt_query("example.com.", 1).is_ok());
        let longest = format!("{0}.{0}.{0}.{1}", "a".repeat(63), "a".repeat(61));
        assert_eq!(build_txt_query(&longest, 1).unwrap().len(), 12 + 255 + 4);
        for name in [
            String::new(),
            ".".into(),
            "a..b".into(),
            ".a".into(),
            "é.example".into(),
            format!("{}.example", "a".repeat(64)),
            format!("{0}.{0}.{0}.{1}", "a".repeat(63), "a".repeat(62)),
        ] {
            let err = build_txt_query(&name, 1).unwrap_err();
            assert!(matches!(err, Error::Protocol(_)), "{name}: {err}");
        }
    }

    #[test]
    fn txt_answer_parsing() {
        let answers = parse_txt_answers(&reply()).unwrap();
        assert_eq!(
            answers,
            [
                (120, "a.example.net".to_string()),
                (300, "b.example.net".to_string())
            ]
        );
    }

    fn assert_error(reply: &[u8], what: &str) {
        let err = parse_txt_answers(reply).unwrap_err();
        assert!(matches!(err, Error::Protocol(_)), "{what}: {err}");
    }

    #[test]
    fn bad_dns_replies_are_errors() {
        let good = reply();
        for cut in [0, 5, 11, 12, 20, good.len() - 30, good.len() - 1] {
            assert_error(&good[..cut], &format!("cut at {cut}"));
        }

        for rcode in [1, 2, 3, 5] {
            let mut refused = good.clone();
            refused[3] = 0x80 | rcode;
            assert_error(&refused, &format!("rcode {rcode}"));
        }

        let mut truncated_flag = good.clone();
        truncated_flag[2] |= 0x02;
        assert_error(&truncated_flag, "TC flag");

        let mut not_a_reply = good.clone();
        not_a_reply[2] &= 0x7f;
        assert_error(&not_a_reply, "QR flag clear");

        let mut no_txt = header(0, 1);
        no_txt.extend(question());
        no_txt.extend(record(b"\xc0\x0c", 5, 60, b"\x03txt\xc0\x0c"));
        assert_error(&no_txt, "only a CNAME");
        let mut no_answer = header(0, 0);
        no_answer.extend(question());
        assert_error(&no_answer, "no answer");

        // A name that points to itself.
        let mut looping = header(0, 1);
        looping.extend(question());
        looping.extend(record(b"\xc0\x1c", 16, 60, b"\x01a"));
        let at = looping.len() - 14;
        looping[at..at + 2].copy_from_slice(&u16::to_be_bytes(0xc000 | at as u16));
        assert_error(&looping, "pointer loop");

        // A TXT string longer than its record.
        let mut overlong = header(0, 1);
        overlong.extend(question());
        overlong.extend(record(b"\xc0\x0c", 16, 60, b"\x05abc"));
        assert_error(&overlong, "string past its record");

        let mut oversized = good.clone();
        oversized.resize(MAX_REPLY + 1, 0);
        assert_error(&oversized, "over 64 KiB");
    }

    /// A reply whose TXT answer has an uncompressed name of `labels`.
    fn reply_named(labels: &[usize]) -> Vec<u8> {
        let mut name = Vec::new();
        for (index, length) in labels.iter().enumerate() {
            name.push(u8::try_from(*length).unwrap());
            name.extend(std::iter::repeat_n(b'a' + index as u8, *length));
        }
        name.push(0);
        let mut reply = header(0, 1);
        reply.extend(question());
        reply.extend(record(&name, 16, 60, b"\x0da.example.net"));
        reply
    }

    #[test]
    fn names_over_255_bytes_are_refused() {
        // RFC 1035 section 2.3.4: 255 bytes on the wire, with the root's zero.
        let at_limit = reply_named(&[63, 63, 63, 61]);
        assert_eq!(parse_txt_answers(&at_limit).unwrap().len(), 1);
        assert_error(&reply_named(&[63, 63, 63, 62]), "256-byte name");
    }

    #[test]
    fn random_dns_replies_never_panic() {
        let good = reply();
        let mut rng = StdRng::seed_from_u64(0x0d0e);
        for _ in 0..10_000 {
            let mut changed = good.clone();
            for _ in 0..rng.random_range(1..=4) {
                let at = rng.random_range(0..changed.len());
                changed[at] = rng.random();
            }
            if rng.random_bool(0.2) {
                changed.truncate(rng.random_range(0..=changed.len()));
            }
            let _ = parse_txt_answers(&changed);
        }
    }

    /// The question of an address query for `api.example` of `qtype`.
    fn address_question(qtype: u16) -> Vec<u8> {
        let mut question = b"\x03api\x07example\x00".to_vec();
        question.extend_from_slice(&qtype.to_be_bytes());
        question.extend_from_slice(&[0, 1]);
        question
    }

    /// A reply to the A query for `api.example` with `records`.
    fn address_reply(qtype: u16, records: &[Vec<u8>]) -> Vec<u8> {
        let mut reply = header(0, u16::try_from(records.len()).unwrap());
        reply.extend(address_question(qtype));
        for record in records {
            reply.extend_from_slice(record);
        }
        reply
    }

    fn a(ip: [u8; 4]) -> Vec<u8> {
        record(b"\xc0\x0c", TYPE_A, 300, &ip)
    }

    fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    fn parse(reply: &[u8], qtype: u16) -> Result<Vec<(u32, IpAddr)>, Error> {
        parse_address_answers(reply, "API.example.", qtype, AddressPolicy::Public)
    }

    #[test]
    fn address_query_wire_format() {
        let query = build_query("api.example", 0, TYPE_AAAA).unwrap();
        assert_eq!(&query[..4], [0, 0, 1, 0]);
        assert_eq!(&query[12..], address_question(TYPE_AAAA));
    }

    #[test]
    fn address_answers_are_read() {
        let reply = address_reply(
            TYPE_A,
            &[
                a([185, 159, 159, 1]),
                record(b"\xc0\x0c", TYPE_A, 60, &[185, 159, 159, 2]),
                // Another type and another name are skipped.
                record(b"\xc0\x0c", TYPE_TXT, 60, b"\x01x"),
                record(b"\x05other\x00", TYPE_A, 60, &[8, 8, 8, 8]),
            ],
        );
        assert_eq!(
            parse(&reply, TYPE_A).unwrap(),
            [(300, v4(185, 159, 159, 1)), (60, v4(185, 159, 159, 2))]
        );

        let ipv6: Ipv6Addr = "2a07:b944::2:1".parse().unwrap();
        let reply = address_reply(
            TYPE_AAAA,
            &[record(b"\xc0\x0c", TYPE_AAAA, 120, &ipv6.octets())],
        );
        assert_eq!(parse(&reply, TYPE_AAAA).unwrap(), [(120, IpAddr::V6(ipv6))]);
        // Documentation and benchmarking addresses: production refuses
        // them; only the test policy takes them, for the VM.
        for ip in [
            [203, 0, 113, 5],
            [198, 51, 100, 7],
            [192, 0, 2, 1],
            [198, 19, 0, 1],
        ] {
            assert!(
                parse(&address_reply(TYPE_A, &[a(ip)]), TYPE_A).is_err(),
                "{ip:?}"
            );
        }
    }

    #[test]
    fn a_label_with_a_dot_is_not_two_labels() {
        // The question is the single label `api.example`.
        let mut reply = header(0, 1);
        reply.extend_from_slice(b"\x0bapi.example\x00");
        reply.extend_from_slice(&[0, 1, 0, 1]);
        reply.extend(a([185, 159, 159, 1]));
        assert!(parse(&reply, TYPE_A).is_err());
        // An owner with that label does not stand for `api.example`.
        let reply = address_reply(
            TYPE_A,
            &[record(
                b"\x0bapi.example\x00",
                TYPE_A,
                60,
                &[185, 159, 159, 1],
            )],
        );
        assert_eq!(parse(&reply, TYPE_A).unwrap(), []);
    }

    #[test]
    fn cname_chains_are_followed_within_the_reply() {
        // api.example -> edge.example -> 185.159.159.1, with the shortest TTL.
        let reply = address_reply(
            TYPE_A,
            &[
                record(b"\xc0\x0c", TYPE_CNAME, 30, b"\x04edge\xc0\x10"),
                record(b"\x04edge\x07example\x00", TYPE_A, 300, &[185, 159, 159, 1]),
            ],
        );
        assert_eq!(parse(&reply, TYPE_A).unwrap(), [(30, v4(185, 159, 159, 1))]);

        // Only a CNAME: no address.
        let reply = address_reply(
            TYPE_A,
            &[record(b"\xc0\x0c", TYPE_CNAME, 30, b"\x04edge\xc0\x10")],
        );
        assert_eq!(parse(&reply, TYPE_A).unwrap(), []);

        // A loop of CNAME records.
        let reply = address_reply(
            TYPE_A,
            &[
                record(b"\xc0\x0c", TYPE_CNAME, 30, b"\x04edge\xc0\x10"),
                record(b"\x04edge\x07example\x00", TYPE_CNAME, 30, b"\xc0\x0c"),
            ],
        );
        assert!(parse(&reply, TYPE_A).is_err());
    }

    #[test]
    fn address_replies_for_another_question_are_refused() {
        let good = address_reply(TYPE_A, &[a([185, 159, 159, 1])]);
        assert!(parse(&good, TYPE_A).is_ok());
        // Another type asked.
        assert!(parse(&good, TYPE_AAAA).is_err());
        // Another name asked.
        assert!(
            parse_address_answers(&good, "api.example.net", TYPE_A, AddressPolicy::Public).is_err()
        );
        // No question.
        let mut no_question = header(0, 0);
        no_question.extend(a([185, 159, 159, 1]));
        assert!(parse(&no_question, TYPE_A).is_err());
        // An A record that is not 4 bytes long.
        let short = address_reply(TYPE_A, &[record(b"\xc0\x0c", TYPE_A, 60, &[1, 2, 3])]);
        assert!(parse(&short, TYPE_A).is_err());
        // NXDOMAIN.
        let mut nxdomain = good.clone();
        nxdomain[3] = 0x83;
        assert!(parse(&nxdomain, TYPE_A).is_err());
    }

    #[test]
    fn refused_ranges_are_refused() {
        let refused = [
            "0.0.0.0",
            "0.1.2.3",
            "127.0.0.1",
            "127.255.0.9",
            "10.1.2.3",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.1",
            "100.64.0.1",
            "100.127.255.254",
            "169.254.169.254",
            "224.0.0.1",
            "239.255.255.250",
            "255.255.255.255",
            "::",
            "::1",
            "ff02::1",
            "fe80::1",
            "febf::1",
            "fc00::1",
            "fd12:3456::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:0.0.0.0",
            "::ffff:169.254.1.1",
            "::ffff:224.0.0.1",
            "::ffff:255.255.255.255",
            "::ffff:100.64.0.1",
            // The whole prefix of every IPv4-embedding form, whatever IPv4
            // address it carries.
            "::ffff:185.159.159.1",
            "::185.159.159.1",
            "::7f00:1",
            "64:ff9b::b99f:9f01",
            "64:ff9b:1::1",
            "2002:b99f:9f01::1",
            "2001:0:4136:e378::1",
            // Reserved, documentation, benchmarking, site-local.
            "240.0.0.1",
            "254.1.2.3",
            "192.0.2.1",
            "198.51.100.7",
            "203.0.113.5",
            "198.18.0.1",
            "198.19.255.254",
            "2001:db8::1",
            "fec0::1",
            "feff::1",
            // IETF protocol assignments, 6to4 relay anycast.
            "192.0.0.1",
            "192.0.0.170",
            "192.0.0.255",
            "192.88.99.1",
            // Discard-only, the special-purpose block, documentation,
            // SRv6, IPv4-translated.
            "100::1",
            "100::ffff:ffff:ffff:ffff",
            "2001:2::1",
            "2001:1::1",
            "2001:3::1",
            "2001:10::1",
            "2001:1ff:ffff::1",
            "3fff::1",
            "3fff:fff::1",
            "5f00::1",
            "::ffff:0:1.2.3.4",
        ];
        for ip in refused {
            let ip: IpAddr = ip.parse().unwrap();
            assert!(refused_range(ip).is_some(), "{ip}");
            assert!(AddressPolicy::Public.refusal(ip).is_some(), "{ip}");
        }
        let accepted = [
            "185.159.159.1",
            "8.8.8.8",
            "100.63.255.255",
            "100.128.0.1",
            "172.15.0.1",
            "172.32.0.1",
            "198.17.255.255",
            "198.20.0.1",
            "203.0.114.1",
            "223.255.255.255",
            "2a07:b944::2:1",
            "2001:db9::1",
            "2001:200::1",
            "2003::1",
            "192.0.1.255",
            "192.0.3.1",
            "192.88.98.1",
            "192.88.100.1",
            "100:0:0:1::1",
            "3fff:1000::1",
            "3ffe::1",
            "5f01::1",
            "5eff::1",
            "fe00::1",
            "64:ff9a::1",
        ];
        for ip in accepted {
            let ip: IpAddr = ip.parse().unwrap();
            assert_eq!(refused_range(ip), None, "{ip}");
        }
    }

    #[test]
    fn one_refused_address_refuses_the_reply() {
        let multicast = address_reply(TYPE_A, &[a([185, 159, 159, 1]), a([224, 0, 0, 1])]);
        assert!(parse(&multicast, TYPE_A).is_err());
        let link_local = address_reply(TYPE_A, &[a([169, 254, 1, 1])]);
        assert!(parse(&link_local, TYPE_A).is_err());
        let private = address_reply(TYPE_A, &[a([192, 168, 1, 1])]);
        assert!(parse(&private, TYPE_A).is_err());
        let mapped: Ipv6Addr = "::ffff:127.0.0.1".parse().unwrap();
        let mapped = address_reply(
            TYPE_AAAA,
            &[record(b"\xc0\x0c", TYPE_AAAA, 60, &mapped.octets())],
        );
        assert!(parse(&mapped, TYPE_AAAA).is_err());
        // A refused address of an unrelated name is skipped, not trusted.
        let unrelated = address_reply(
            TYPE_A,
            &[
                a([185, 159, 159, 1]),
                record(b"\x05other\x00", TYPE_A, 60, &[127, 0, 0, 1]),
            ],
        );
        assert_eq!(
            parse(&unrelated, TYPE_A).unwrap(),
            [(300, v4(185, 159, 159, 1))]
        );
    }

    #[test]
    fn production_policy_refuses_loopback() {
        // `AddressPolicy::Public` is the only policy of a release build:
        // `TestRanges` exists only with `insecure-test-transport`.
        let loopback = address_reply(TYPE_A, &[a([127, 0, 0, 1])]);
        assert!(parse(&loopback, TYPE_A).is_err());
        assert!(
            AddressPolicy::Public
                .refusal(IpAddr::V6(Ipv6Addr::LOCALHOST))
                .is_some()
        );
    }

    #[cfg(feature = "insecure-test-transport")]
    #[test]
    fn test_policy_allows_only_the_test_ranges_more() {
        let policy = AddressPolicy::TestRanges;
        for ip in [
            "127.0.0.1",
            "127.0.0.2",
            "::1",
            "192.0.2.1",
            "198.51.100.7",
            "203.0.113.10",
            "198.18.0.1",
            "2001:db8:5645::10",
            "3fff::1",
            "2001:2::1",
        ] {
            assert_eq!(policy.refusal(ip.parse().unwrap()), None, "{ip}");
        }
        for ip in [
            "0.0.0.0",
            "10.0.0.1",
            "224.0.0.1",
            "240.0.0.1",
            "::ffff:127.0.0.1",
            "fe80::1",
            "fec0::1",
        ] {
            assert!(policy.refusal(ip.parse().unwrap()).is_some(), "{ip}");
        }
    }

    #[test]
    fn literal_hosts_follow_the_policy() {
        let public = AddressPolicy::Public;
        // Blocked: the whole policy.
        for ip in ["127.0.0.1", "10.0.0.1", "203.0.113.5", "0.0.0.0"] {
            assert!(
                public.literal_refusal(ip.parse().unwrap(), true).is_some(),
                "{ip}"
            );
        }
        assert_eq!(public.literal_refusal(v4(185, 159, 159, 1), true), None);
        // Not blocked: only what can never be a route of the API.
        for ip in [
            "127.0.0.1",
            "0.0.0.0",
            "169.254.1.1",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
        ] {
            assert!(
                public.literal_refusal(ip.parse().unwrap(), false).is_some(),
                "{ip}"
            );
        }
        for ip in [
            "10.0.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "203.0.113.5",
            "185.159.159.1",
        ] {
            assert_eq!(
                public.literal_refusal(ip.parse().unwrap(), false),
                None,
                "{ip}"
            );
        }
    }

    #[cfg(feature = "insecure-test-transport")]
    #[test]
    fn test_policy_takes_loopback_literals() {
        let policy = AddressPolicy::TestRanges;
        for blocked in [false, true] {
            assert_eq!(policy.literal_refusal(v4(127, 0, 0, 1), blocked), None);
            assert!(policy.literal_refusal(v4(0, 0, 0, 0), blocked).is_some());
            assert!(policy.literal_refusal(v4(224, 0, 0, 1), blocked).is_some());
        }
        assert!(policy.literal_refusal(v4(10, 0, 0, 1), true).is_some());
    }

    #[test]
    fn the_cache_drops_expired_names_and_keeps_at_most_64() {
        let now = Instant::now();
        let entry = |seconds| CacheEntry {
            addrs: vec![v4(185, 159, 159, 1)],
            expires: now + Duration::from_secs(seconds),
        };
        let mut cache = Cache::default();
        cache.entries.insert("old.example".into(), entry(0));
        cache.store("new.example".into(), entry(60), now);
        assert!(!cache.entries.contains_key("old.example"));
        for n in 0..100 {
            cache.store(format!("n{n}.example"), entry(100 + n), now);
        }
        assert_eq!(cache.entries.len(), MAX_CACHED_NAMES);
        // The names that expire first went.
        assert!(!cache.entries.contains_key("new.example"));
        assert!(!cache.entries.contains_key("n0.example"));
        assert!(cache.entries.contains_key("n99.example"));
    }

    #[tokio::test(start_paused = true)]
    async fn resolve_again_gives_up_after_2_seconds() {
        // A provider on 127.0.0.1 that takes the connection and never
        // answers; the test clock runs to the first deadline, the 2 s one.
        let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/dns-query", silent.local_addr().unwrap());
        let resolver = DohResolver::new(
            vec![url],
            Arc::new(AtomicBool::new(true)),
            AddressPolicy::Public,
        );
        let now = Instant::now();
        let entry = CacheEntry {
            addrs: vec![v4(185, 159, 159, 1)],
            expires: now + Duration::from_secs(300),
        };
        resolver.cache().store("api.example".into(), entry, now);

        assert!(!resolver.resolve_again("api.example").await);
        assert_eq!(now.elapsed(), RESOLVE_AGAIN_LIMIT);
        // The failed addresses are forgotten.
        assert_eq!(resolver.cached("api.example"), None);
    }

    #[tokio::test]
    async fn the_doh_client_resolves_no_name() {
        // Refused by its own resolver, before any connection.
        let err = client()
            .unwrap()
            .post("http://doh.invalid/dns-query")
            .send()
            .await
            .unwrap_err();
        assert!(err.is_connect(), "{err}");
        let text = crate::http::transport_error(err).to_string();
        assert!(text.contains("by address only"), "{text}");
    }

    #[test]
    fn at_most_eight_addresses_in_turn() {
        let v4s: Vec<(u32, IpAddr)> = (1..=10).map(|n| (300, v4(185, 159, 159, n))).collect();
        let v6s: Vec<(u32, IpAddr)> = (1..=3)
            .map(|n| {
                (
                    120,
                    IpAddr::V6(Ipv6Addr::new(0x2a07, 0xb944, 0, 0, 0, 0, 2, n)),
                )
            })
            .collect();
        let (ttl, addrs) = merge(v4s.clone(), v6s.clone()).unwrap();
        assert_eq!(ttl, 120);
        assert_eq!(addrs.len(), MAX_ADDRESSES);
        assert_eq!(&addrs[..2], [v4s[0].1, v6s[0].1]);
        let (_, only_v4) = merge(v4s.clone(), Vec::new()).unwrap();
        assert_eq!(
            only_v4,
            v4s[..8].iter().map(|(_, ip)| *ip).collect::<Vec<_>>()
        );
        // Duplicates count once.
        let (_, once) = merge(vec![v4s[0], v4s[0]], Vec::new()).unwrap();
        assert_eq!(once, [v4s[0].1]);
        assert_eq!(merge(Vec::new(), Vec::new()), None);
    }

    #[test]
    fn cache_lifetime_is_between_60_and_3600_seconds() {
        assert_eq!(cache_lifetime(0), Duration::from_secs(60));
        assert_eq!(cache_lifetime(1), Duration::from_secs(60));
        assert_eq!(cache_lifetime(300), Duration::from_secs(300));
        assert_eq!(cache_lifetime(3601), Duration::from_secs(3600));
        assert_eq!(cache_lifetime(u32::MAX), Duration::from_secs(3600));
    }

    #[test]
    fn random_address_replies_never_panic() {
        let good = address_reply(
            TYPE_A,
            &[
                record(b"\xc0\x0c", TYPE_CNAME, 30, b"\x04edge\xc0\x10"),
                record(b"\x04edge\x07example\x00", TYPE_A, 300, &[185, 159, 159, 1]),
            ],
        );
        let mut rng = StdRng::seed_from_u64(0x0a0a);
        for _ in 0..10_000 {
            let mut changed = good.clone();
            for _ in 0..rng.random_range(1..=4) {
                let at = rng.random_range(0..changed.len());
                changed[at] = rng.random();
            }
            if rng.random_bool(0.2) {
                changed.truncate(rng.random_range(0..=changed.len()));
            }
            let _ = parse(&changed, TYPE_A);
        }
    }
}
