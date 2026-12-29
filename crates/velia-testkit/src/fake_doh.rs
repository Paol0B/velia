//! A fake DNS-over-HTTPS provider on a local plain-HTTP port, for the
//! alternative route of `velia-api` and its resolution while the kill switch
//! blocks the network: every TXT query gets the same answer, and A and AAAA
//! queries get the addresses set with [`FakeDoh::answer_address`].

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr, TcpListener};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

const DEFAULT_TTL: u32 = 300;

/// DNS record types (RFC 1035 section 3.2.2, RFC 3596 section 2.1).
pub const TYPE_A: u16 = 1;
pub const TYPE_CNAME: u16 = 5;
pub const TYPE_TXT: u16 = 16;
pub const TYPE_AAAA: u16 = 28;

/// What A and AAAA queries for a name get.
enum AddressAnswer {
    /// Address records whose owner is `owner`: the name asked, or another one.
    Addresses {
        owner: String,
        addrs: Vec<IpAddr>,
        ttl: u32,
    },
    /// Only a CNAME record towards `target`.
    Cname { target: String },
}

struct State {
    answer: String,
    ttl: u32,
    requests: Vec<String>,
    questions: Vec<(String, u16)>,
    addresses: HashMap<String, AddressAnswer>,
    delay: Duration,
}

/// A running fake DoH provider: `POST /dns-query` with a DNS query answers
/// one TXT record, by default with a TTL of 300 s, or the address records
/// set for the name asked; a name without them gets an answer with no record.
pub struct FakeDoh {
    server: MockServer,
    state: Arc<Mutex<State>>,
}

impl FakeDoh {
    /// Starts on `listen`, answering `answer`, for example `127.0.0.1:8080`,
    /// to every TXT query.
    ///
    /// # Panics
    ///
    /// If `listen` cannot be bound.
    pub async fn start(listen: SocketAddr, answer: String) -> Self {
        let listener = TcpListener::bind(listen).expect("bind the fake DoH address");
        let server = MockServer::builder().listener(listener).start().await;
        let state = Arc::new(Mutex::new(State {
            answer,
            ttl: DEFAULT_TTL,
            requests: Vec::new(),
            questions: Vec::new(),
            addresses: HashMap::new(),
            delay: Duration::ZERO,
        }));
        Mock::given(method("POST"))
            .and(path("/dns-query"))
            .respond_with(Handler {
                state: Arc::clone(&state),
            })
            .mount(&server)
            .await;
        Self { server, state }
    }

    /// `http://<address>/dns-query`.
    pub fn url(&self) -> String {
        format!("{}/dns-query", self.server.uri())
    }

    /// The TTL of the next TXT answers, in whole seconds.
    pub fn set_ttl(&self, ttl: Duration) {
        self.state.lock().unwrap().ttl = u32::try_from(ttl.as_secs()).unwrap_or(u32::MAX);
    }

    /// Sends the next answers `delay` after each query arrives.
    pub fn set_delay(&self, delay: Duration) {
        self.state.lock().unwrap().delay = delay;
    }

    /// Answers the A queries for `host` with the IPv4 addresses of `addrs`
    /// and the AAAA queries with its IPv6 addresses, with a TTL of `ttl`
    /// seconds. Replaces what was set for `host`.
    pub fn answer_address(&self, host: &str, addrs: &[IpAddr], ttl: u32) {
        self.answer_address_for_other_name(host, host, addrs, ttl);
    }

    /// As [`Self::answer_address`], but the records carry the name `owner`
    /// instead of `host`: an answer for another name.
    pub fn answer_address_for_other_name(
        &self,
        host: &str,
        owner: &str,
        addrs: &[IpAddr],
        ttl: u32,
    ) {
        self.set_address_answer(
            host,
            AddressAnswer::Addresses {
                owner: owner.to_ascii_lowercase(),
                addrs: addrs.to_vec(),
                ttl,
            },
        );
    }

    /// Answers the A and AAAA queries for `host` with only a CNAME record
    /// towards `target`, and no address.
    pub fn answer_cname(&self, host: &str, target: &str) {
        self.set_address_answer(
            host,
            AddressAnswer::Cname {
                target: target.to_ascii_lowercase(),
            },
        );
    }

    fn set_address_answer(&self, host: &str, answer: AddressAnswer) {
        self.state
            .lock()
            .unwrap()
            .addresses
            .insert(host.to_ascii_lowercase(), answer);
    }

    /// The names asked so far, in order, whatever the record type.
    pub fn requests(&self) -> Vec<String> {
        self.state.lock().unwrap().requests.clone()
    }

    /// The questions asked so far, in order: name and record type, such as
    /// [`TYPE_A`] or [`TYPE_AAAA`].
    pub fn questions(&self) -> Vec<(String, u16)> {
        self.state.lock().unwrap().questions.clone()
    }
}

struct Handler {
    state: Arc<Mutex<State>>,
}

impl Respond for Handler {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let Some((name, qtype, question)) = parse_query(&request.body) else {
            return ResponseTemplate::new(400);
        };
        let mut state = self.state.lock().unwrap();
        state.requests.push(name.clone());
        state.questions.push((name.clone(), qtype));
        let id = &request.body[..2];
        let reply = match qtype {
            TYPE_A | TYPE_AAAA => {
                let answer = state.addresses.get(&name.to_ascii_lowercase());
                address_reply(id, question, &name, qtype, answer)
            }
            _ => txt_reply(id, question, state.ttl, &state.answer),
        };
        ResponseTemplate::new(200)
            .insert_header("Content-Type", "application/dns-message")
            .set_body_bytes(reply)
            .set_delay(state.delay)
    }
}

/// The name and the type of a one-question query, and the question's bytes.
fn parse_query(query: &[u8]) -> Option<(String, u16, &[u8])> {
    if query.get(4..6)? != [0, 1] {
        return None;
    }
    let mut labels = Vec::new();
    let mut at = 12;
    loop {
        let length = usize::from(*query.get(at)?);
        at += 1;
        if length == 0 {
            break;
        }
        if length > 63 {
            return None;
        }
        labels.push(std::str::from_utf8(query.get(at..at + length)?).ok()?);
        at += length;
    }
    let qtype = u16::from_be_bytes([*query.get(at)?, *query.get(at + 1)?]);
    let question = query.get(12..at + 4)?;
    Some((labels.join("."), qtype, question))
}

/// The header of a reply with `id`, QR, RD and RA set, one question and
/// `answers` answers.
fn reply_header(id: &[u8], answers: u16) -> Vec<u8> {
    let mut reply = id.to_vec();
    reply.extend_from_slice(&[0x81, 0x80, 0, 1]);
    reply.extend_from_slice(&answers.to_be_bytes());
    reply.extend_from_slice(&[0, 0, 0, 0]);
    reply
}

/// `name` in DNS wire format, without compression.
fn wire_name(name: &str) -> Vec<u8> {
    let mut wire = Vec::with_capacity(name.len() + 2);
    for label in name.split('.').filter(|label| !label.is_empty()) {
        wire.push(u8::try_from(label.len()).expect("labels of at most 63 bytes"));
        wire.extend_from_slice(label.as_bytes());
    }
    wire.push(0);
    wire
}

/// A resource record of class IN.
fn record(name: &[u8], rtype: u16, ttl: u32, rdata: &[u8]) -> Vec<u8> {
    let mut record = name.to_vec();
    record.extend_from_slice(&rtype.to_be_bytes());
    record.extend_from_slice(&[0, 1]);
    record.extend_from_slice(&ttl.to_be_bytes());
    record.extend_from_slice(
        &u16::try_from(rdata.len())
            .expect("a record under 64 KiB")
            .to_be_bytes(),
    );
    record.extend_from_slice(rdata);
    record
}

/// A reply to the A or AAAA query `question` for `name`, from what was set
/// for that name.
fn address_reply(
    id: &[u8],
    question: &[u8],
    name: &str,
    qtype: u16,
    answer: Option<&AddressAnswer>,
) -> Vec<u8> {
    // The name of the question, as a pointer to offset 12.
    const QUESTION_NAME: [u8; 2] = [0xc0, 0x0c];
    let mut records = Vec::new();
    match answer {
        None => {}
        Some(AddressAnswer::Cname { target }) => {
            records.push(record(
                &QUESTION_NAME,
                TYPE_CNAME,
                DEFAULT_TTL,
                &wire_name(target),
            ));
        }
        Some(AddressAnswer::Addresses { owner, addrs, ttl }) => {
            let owner_name = if owner.eq_ignore_ascii_case(name) {
                QUESTION_NAME.to_vec()
            } else {
                wire_name(owner)
            };
            for addr in addrs {
                match (qtype, addr) {
                    (TYPE_A, IpAddr::V4(v4)) => {
                        records.push(record(&owner_name, TYPE_A, *ttl, &v4.octets()));
                    }
                    (TYPE_AAAA, IpAddr::V6(v6)) => {
                        records.push(record(&owner_name, TYPE_AAAA, *ttl, &v6.octets()));
                    }
                    _ => {}
                }
            }
        }
    }
    let count = u16::try_from(records.len()).expect("fewer than 65536 records");
    let mut reply = reply_header(id, count);
    reply.extend_from_slice(question);
    for record in records {
        reply.extend(record);
    }
    reply
}

/// A reply with header `id`, `question` and one TXT answer `text`.
fn txt_reply(id: &[u8], question: &[u8], ttl: u32, text: &str) -> Vec<u8> {
    let mut rdata = Vec::new();
    for chunk in text.as_bytes().chunks(255) {
        rdata.push(u8::try_from(chunk.len()).expect("chunks of at most 255 bytes"));
        rdata.extend_from_slice(chunk);
    }
    let mut reply = reply_header(id, 1);
    reply.extend_from_slice(question);
    // The name points to the question; type TXT, class IN.
    reply.extend(record(&[0xc0, 0x0c], TYPE_TXT, ttl, &rdata));
    reply
}
