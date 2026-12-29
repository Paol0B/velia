//! A fake Proton VPN API on a local plain-HTTP port. It answers the calls
//! `velia-api` makes, with the real SRP server side, X.509 certificates for
//! the client's key and a server list.

use std::collections::HashMap;
use std::hash::{BuildHasher, Hasher};
use std::net::{Ipv4Addr, TcpListener};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use ed25519_dalek::VerifyingKey;
use ed25519_dalek::pkcs8::DecodePublicKey;
use serde_json::{Value, json};
use sha2::{Digest, Sha512};
use velia_api::keys::VpnKeys;
use velia_api::test_support::{signed_certificate, signed_certificate_between};
use wiremock::matchers::any;
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

use crate::srp::{ServerClientProof, SrpAccount};

const UID: &str = "fake-uid-0001";
const HV_TOKEN: &str = "hv-token";
const SRP_SESSION: &str = "fake-srp-session";
const LAST_MODIFIED: &str = "Sat, 07 Nov 2026 10:00:00 GMT";
const COUNTRIES: [&str; 40] = [
    "AT", "AU", "BE", "BG", "BR", "CA", "CL", "CO", "CZ", "DE", "DK", "EE", "ES", "FI", "FR", "GB",
    "GR", "HK", "HR", "HU", "IE", "IL", "IN", "IS", "IT", "JP", "KR", "LT", "LU", "LV", "MX", "NL",
    "NO", "NZ", "PL", "PT", "RO", "SE", "SG", "US",
];

/// A logical server with one physical server.
#[derive(Clone, Debug)]
pub struct FakeServer {
    pub name: String,
    pub exit_country: String,
    pub tier: u8,
    pub features: u32,
    pub score: f64,
    pub entry_ip: Ipv4Addr,
    pub x25519_public_key: [u8; 32],
}

/// How the fake server behaves.
#[derive(Clone)]
pub struct FakeConfig {
    pub username: String,
    pub password: String,
    /// `None`: no second factor.
    pub totp: Option<String>,
    /// The first `/auth/info` answers 422, code 9001, token `hv-token`.
    pub captcha_first: bool,
    /// `/auth/info` answers HTTP 400 with this code.
    pub reject_code: Option<u32>,
    pub max_tier: u8,
    pub servers: Vec<FakeServer>,
    pub synthetic_servers: usize,
    /// `false`: scope `twofactor` without the `2FA` object.
    pub two_factor_object: bool,
    /// The account has a security key (FIDO2): `/auth` asks for the second
    /// factor with `2FA.Enabled` bit 2 set, and only that bit without
    /// `totp`.
    pub fido2: bool,
    /// Raw entries appended to `/vpn/v1/logicals`.
    pub extra_logicals: Vec<Value>,
    pub wireguard_port: u16,
    pub wireguard_tls_ports: Vec<u16>,
    /// Attempt limit, short delay and long delay of `change_server`.
    pub change_server_limits: (u32, u32, u32),
    /// `RefreshTime` is the issue time plus 3/4 of this.
    pub certificate_lifetime: Duration,
    /// The X25519 public key of every certificate request is written here,
    /// base64, atomically, mode 0644.
    pub client_key_out: Option<PathBuf>,
    /// After this many certificates, `/vpn/v1/certificate` answers HTTP 500.
    pub refuse_certificates_after: Option<usize>,
    /// `/vpn/v1/logicals` never answers 304.
    pub always_modified: bool,
}

impl Default for FakeConfig {
    fn default() -> Self {
        Self {
            username: "velia-test".into(),
            password: "correct horse battery staple".into(),
            totp: Some("918273".into()),
            captcha_first: false,
            reject_code: None,
            max_tier: 2,
            servers: vec![FakeServer {
                name: "CH#1".into(),
                exit_country: "CH".into(),
                tier: 0,
                features: 0,
                score: 0.1,
                entry_ip: Ipv4Addr::new(198, 18, 77, 2),
                x25519_public_key: VpnKeys::generate().x25519_public(),
            }],
            synthetic_servers: 0,
            two_factor_object: true,
            fido2: false,
            extra_logicals: Vec::new(),
            wireguard_port: 51820,
            wireguard_tls_ports: vec![443],
            change_server_limits: (4, 90, 1200),
            certificate_lifetime: Duration::from_secs(24 * 3600),
            client_key_out: None,
            refuse_certificates_after: None,
            always_modified: false,
        }
    }
}

#[derive(Default)]
struct State {
    next_token: u64,
    access: String,
    refresh: String,
    session_active: bool,
    /// The session has only the `twofactor` scope.
    needs_second_factor: bool,
    auth_info_calls: usize,
    srp: Option<proton_srp::ServerInteraction>,
    client_keys: Vec<[u8; 32]>,
    secrets: Vec<String>,
    /// HTTP status and API `Code` of the failure set for a path.
    failures: HashMap<String, (u16, u32)>,
    /// `Status` of a logical server in `/vpn/v1/loads`, by name, when the
    /// test changed it.
    statuses: HashMap<String, u8>,
    delays: HashMap<String, Duration>,
    /// Added to `ExpirationTime` and `RefreshTime` of every certificate.
    clock_offset: Duration,
    /// The next certificates are valid only from this long after they are
    /// issued.
    certificate_start: Duration,
    certificates_issued: usize,
}

impl State {
    fn token(&mut self, prefix: &str) -> String {
        self.next_token += 1;
        let random = std::collections::hash_map::RandomState::new()
            .build_hasher()
            .finish();
        let token = format!("{prefix}{}-{random:016x}", self.next_token);
        self.secrets.push(token.clone());
        token
    }
}

/// A running fake Proton API.
pub struct FakeProton {
    server: MockServer,
    state: Arc<Mutex<State>>,
}

impl FakeProton {
    /// Starts on a free port of 127.0.0.1.
    pub async fn start(config: FakeConfig) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind 127.0.0.1");
        Self::start_on(listener, config).await
    }

    /// Starts on `listener`.
    pub async fn start_on(listener: TcpListener, config: FakeConfig) -> Self {
        let server = MockServer::builder().listener(listener).start().await;
        let state = Arc::new(Mutex::new(State {
            secrets: vec![config.password.clone(), UID.into(), HV_TOKEN.into()],
            ..State::default()
        }));
        let handler = Handler {
            srp: SrpAccount::new(&config.password),
            logicals: logicals_body(&config),
            config,
            state: Arc::clone(&state),
        };
        Mock::given(any())
            .respond_with(handler)
            .mount(&server)
            .await;
        Self { server, state }
    }

    /// Base URL, `http://127.0.0.1:<port>`.
    pub fn uri(&self) -> String {
        self.server.uri()
    }

    /// Every request received so far.
    pub async fn requests(&self) -> Vec<Request> {
        self.server.received_requests().await.unwrap_or_default()
    }

    /// The next authenticated request gets 401.
    pub fn expire_access_token(&self) {
        let mut state = self.state.lock().unwrap();
        let replacement = state.token("fake-access-");
        state.access = replacement;
    }

    /// X25519 public keys from the certificate requests.
    pub fn client_keys(&self) -> Vec<[u8; 32]> {
        self.state.lock().unwrap().client_keys.clone()
    }

    /// Password, UID, every token issued and the CAPTCHA token: what must
    /// never reach a log.
    pub fn secrets(&self) -> Vec<String> {
        self.state.lock().unwrap().secrets.clone()
    }

    /// Answers `path` (without query) with `status`; `None` restores.
    pub fn set_failure(&self, path: &str, status: Option<u16>) {
        let mut state = self.state.lock().unwrap();
        match status {
            Some(status) => state
                .failures
                .insert(path.to_owned(), (status, u32::from(status))),
            None => state.failures.remove(path),
        };
    }

    /// Answers `path` (without query) with `status` and the API `Code`
    /// `code`, such as 422 and 5003 for a client Proton refuses.
    pub fn set_failure_code(&self, path: &str, status: u16, code: u32) {
        let mut state = self.state.lock().unwrap();
        state.failures.insert(path.to_owned(), (status, code));
    }

    /// `/vpn/v1/loads` gives the logical server `name` this `Status` from
    /// now on: 0 is under maintenance, 1 in service.
    pub fn set_server_status(&self, name: &str, status: u8) {
        let mut state = self.state.lock().unwrap();
        state.statuses.insert(name.to_owned(), status);
    }

    /// Moves `ExpirationTime` and `RefreshTime` of the next certificates by
    /// `offset`, as a server whose clock is that far ahead; the dates in the
    /// X.509 certificate stay on the real clock.
    pub fn set_clock_offset(&self, offset: Duration) {
        self.state.lock().unwrap().clock_offset = offset;
    }

    /// The next certificates are valid only from `ahead` after they are
    /// issued, as from a server whose clock is that far ahead; zero
    /// restores. `ExpirationTime` stays the issue time plus the lifetime.
    pub fn set_certificate_start(&self, ahead: Duration) {
        self.state.lock().unwrap().certificate_start = ahead;
    }

    /// Holds every reply to `path` (without query) for `delay`; `None`
    /// restores. The request is recorded and acted on when it arrives: a
    /// refresh has already renewed the tokens while its reply waits.
    pub fn set_delay(&self, path: &str, delay: Option<Duration>) {
        let mut state = self.state.lock().unwrap();
        match delay {
            Some(delay) => state.delays.insert(path.to_owned(), delay),
            None => state.delays.remove(path),
        };
    }
}

struct Handler {
    config: FakeConfig,
    state: Arc<Mutex<State>>,
    srp: SrpAccount,
    logicals: Vec<u8>,
}

fn ok(body: Value) -> ResponseTemplate {
    let mut body = body;
    body["Code"] = 1000.into();
    ResponseTemplate::new(200).set_body_json(body)
}

fn error(status: u16, code: u32, text: &str) -> ResponseTemplate {
    ResponseTemplate::new(status).set_body_json(json!({"Code": code, "Error": text}))
}

fn unauthorized() -> ResponseTemplate {
    error(401, 401, "Invalid access token")
}

fn header<'a>(request: &'a Request, name: &str) -> Option<&'a str> {
    request.headers.get(name).and_then(|v| v.to_str().ok())
}

impl Handler {
    fn authorized(&self, state: &State, request: &Request) -> bool {
        state.session_active
            && header(request, "x-pm-uid") == Some(UID)
            && header(request, "authorization")
                .and_then(|v| v.strip_prefix("Bearer "))
                .is_some_and(|token| token == state.access)
    }

    fn auth_info(&self, state: &mut State) -> ResponseTemplate {
        let call = state.auth_info_calls;
        state.auth_info_calls += 1;
        if let Some(code) = self.config.reject_code {
            return error(400, code, "App version outdated");
        }
        if self.config.captcha_first && call == 0 {
            return ResponseTemplate::new(422).set_body_json(json!({
                "Code": 9001,
                "Error": "Human verification required",
                "Details": {
                    "HumanVerificationToken": HV_TOKEN,
                    "HumanVerificationMethods": ["captcha"]
                }
            }));
        }
        let (server, ephemeral) = self.srp.new_interaction();
        state.srp = Some(server);
        ok(json!({
            "Version": 4,
            "Modulus": crate::srp::SIGNED_MODULUS,
            "ServerEphemeral": ephemeral,
            "Salt": self.srp.salt,
            "SRPSession": SRP_SESSION,
        }))
    }

    fn auth(&self, state: &mut State, request: &Request) -> ResponseTemplate {
        let invalid = || error(422, 2001, "Invalid input");
        let Ok(body) = serde_json::from_slice::<Value>(&request.body) else {
            return invalid();
        };
        let (Some(ephemeral), Some(proof), Some(username)) = (
            body["ClientEphemeral"].as_str(),
            body["ClientProof"].as_str(),
            body["Username"].as_str(),
        ) else {
            return invalid();
        };
        let Ok(client_proof) = ServerClientProof::new(ephemeral, proof) else {
            return invalid();
        };
        let Some(mut server) = state.srp.take() else {
            return invalid();
        };
        let Ok(server_proof) = server.verify_proof(&client_proof) else {
            return error(422, 8002, "Incorrect login credentials");
        };
        if username != self.config.username {
            return error(422, 8002, "Incorrect login credentials");
        }
        let access = state.token("fake-access-");
        let refresh = state.token("fake-refresh-");
        state.access.clone_from(&access);
        state.refresh.clone_from(&refresh);
        state.session_active = true;
        let second_factor = self.config.totp.is_some() || self.config.fido2;
        state.needs_second_factor = second_factor;
        let scopes = if second_factor {
            json!(["twofactor"])
        } else {
            json!(["self", "user", "vpn"])
        };
        let mut reply = json!({
            "UID": UID,
            "AccessToken": access,
            "RefreshToken": refresh,
            "TokenType": "Bearer",
            "Scopes": scopes,
            "ServerProof": server_proof.encode_b64(),
        });
        if self.config.two_factor_object {
            let enabled =
                u32::from(self.config.totp.is_some()) | (u32::from(self.config.fido2) << 1);
            reply["2FA"] = json!({
                "Enabled": enabled,
                "FIDO2": if self.config.fido2 {
                    json!({"AuthenticationOptions": {}, "RegisteredKeys": [{"Name": "key"}]})
                } else {
                    Value::Null
                }
            });
        }
        ok(reply)
    }

    fn two_factor(&self, state: &mut State, request: &Request) -> ResponseTemplate {
        let code = serde_json::from_slice::<Value>(&request.body)
            .ok()
            .and_then(|body| body["TwoFactorCode"].as_str().map(str::to_owned));
        if code.is_some() && code == self.config.totp {
            state.needs_second_factor = false;
            ok(json!({"Scopes": ["self", "user", "vpn"]}))
        } else {
            state.session_active = false;
            error(422, 8002, "Incorrect login credentials")
        }
    }

    fn refresh(&self, state: &mut State, request: &Request) -> ResponseTemplate {
        let presented = serde_json::from_slice::<Value>(&request.body)
            .ok()
            .and_then(|body| body["RefreshToken"].as_str().map(str::to_owned));
        if !state.session_active
            || header(request, "x-pm-uid") != Some(UID)
            || presented.as_deref() != Some(state.refresh.as_str())
        {
            return error(422, 10013, "Invalid refresh token");
        }
        let access = state.token("fake-access-");
        let refresh = state.token("fake-refresh-");
        state.access.clone_from(&access);
        state.refresh.clone_from(&refresh);
        ok(json!({
            "UID": UID,
            "AccessToken": access,
            "RefreshToken": refresh,
            "TokenType": "Bearer",
            "Scopes": if state.needs_second_factor {
                json!(["twofactor"])
            } else {
                json!(["self", "user", "vpn"])
            },
        }))
    }

    fn certificate(&self, state: &mut State, request: &Request) -> ResponseTemplate {
        let invalid = || error(422, 2001, "Invalid input");
        let Ok(body) = serde_json::from_slice::<Value>(&request.body) else {
            return invalid();
        };
        let Some(pem) = body["ClientPublicKey"].as_str() else {
            return invalid();
        };
        let Ok(key) = VerifyingKey::from_public_key_pem(pem) else {
            return invalid();
        };
        if self
            .config
            .refuse_certificates_after
            .is_some_and(|limit| state.certificates_issued >= limit)
        {
            return error(500, 500, "Certificates refused by the test");
        }
        state.certificates_issued += 1;
        let x25519 = key.to_montgomery().to_bytes();
        state.client_keys.push(x25519);
        if let Some(path) = &self.config.client_key_out
            && let Err(e) = write_atomically(path, BASE64.encode(x25519).as_bytes())
        {
            return error(
                500,
                500,
                &format!("fake Proton cannot write the client key file: {e}"),
            );
        }
        let lifetime = self.config.certificate_lifetime;
        let mut certificate = signed_certificate(&key.to_bytes(), lifetime, lifetime * 3 / 4);
        if !state.certificate_start.is_zero() {
            let now = SystemTime::now();
            certificate.pem = signed_certificate_between(
                &key.to_bytes(),
                now + state.certificate_start,
                now + lifetime,
            )
            .pem;
        }
        let offset = i64::try_from(state.clock_offset.as_secs()).expect("a test offset");
        ok(json!({
            "SerialNumber": "154197323",
            "ClientKeyFingerprint": BASE64.encode(Sha512::digest(x25519)),
            "ClientKey": pem,
            "Certificate": certificate.pem,
            "ExpirationTime": certificate.expiration_time + offset,
            "RefreshTime": certificate.refresh_time + offset,
            "Mode": "session",
        }))
    }

    fn logicals(&self, request: &Request) -> ResponseTemplate {
        if !self.config.always_modified
            && header(request, "if-modified-since") == Some(LAST_MODIFIED)
        {
            return ResponseTemplate::new(304);
        }
        ResponseTemplate::new(200)
            .insert_header("Last-Modified", LAST_MODIFIED)
            .insert_header("Content-Type", "application/json")
            .set_body_bytes(self.logicals.clone())
    }
}

impl Respond for Handler {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let mut state = self.state.lock().unwrap();
        let reply = self.reply(&mut state, request);
        match state.delays.get(request.url.path()) {
            Some(delay) => reply.set_delay(*delay),
            None => reply,
        }
    }
}

impl Handler {
    fn reply(&self, state: &mut State, request: &Request) -> ResponseTemplate {
        let path = request.url.path();
        if let Some((status, code)) = state.failures.get(path) {
            return error(*status, *code, "Failure set by the test");
        }
        let method = request.method.as_str();
        match (method, path) {
            ("GET", "/tests/ping") => return ok(json!({})),
            ("POST", "/auth/info") => return self.auth_info(state),
            ("POST", "/auth") => return self.auth(state, request),
            ("POST", "/auth/refresh") => return self.refresh(state, request),
            _ => {}
        }
        if !self.authorized(state, request) {
            return unauthorized();
        }
        if state.needs_second_factor && !matches!(path, "/auth/2fa" | "/auth") {
            return error(403, 9101, "Access token does not have sufficient scope");
        }
        match (method, path) {
            ("POST", "/auth/2fa") => self.two_factor(state, request),
            ("DELETE", "/auth") => {
                state.session_active = false;
                ok(json!({}))
            }
            ("GET", "/vpn/v2") => ok(json!({
                "VPN": {"MaxTier": self.config.max_tier, "PlanName": "vpnplus"}
            })),
            ("POST", "/vpn/v1/certificate") => self.certificate(state, request),
            ("GET", "/vpn/v1/logicals") => self.logicals(request),
            ("GET", "/vpn/v1/loads") => ResponseTemplate::new(200)
                .insert_header("Content-Type", "application/json")
                .set_body_bytes(loads_body(&self.config, &state.statuses)),
            ("GET", "/vpn/v2/clientconfig") => ok(json!({
                "DefaultPorts": {"WireGuard": {
                    "UDP": [self.config.wireguard_port],
                    "TCP": [443],
                    "TLS": self.config.wireguard_tls_ports
                }},
                "ChangeServerAttemptLimit": self.config.change_server_limits.0,
                "ChangeServerShortDelayInSeconds": self.config.change_server_limits.1,
                "ChangeServerLongDelayInSeconds": self.config.change_server_limits.2
            })),
            ("GET", "/vpn/v1/cities/names") => ok(city_names(header(request, "x-pm-locale"))),
            ("GET", "/vpn/v1/location") => ok(json!({
                "IP": "203.0.113.7",
                "Country": "IT",
                "ISP": "Test ISP",
                "Lat": 45.46,
                "Long": 9.19
            })),
            _ => error(404, 2000, "Not found"),
        }
    }
}

fn write_atomically(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    let mut temporary = path.as_os_str().to_owned();
    temporary.push(".tmp");
    let temporary = PathBuf::from(temporary);
    std::fs::write(&temporary, contents)?;
    std::fs::set_permissions(&temporary, std::fs::Permissions::from_mode(0o644))?;
    std::fs::rename(&temporary, path)
}

/// The configured servers, then the synthetic ones.
fn all_servers(config: &FakeConfig) -> Vec<FakeServer> {
    let synthetic = (0..config.synthetic_servers).map(|i| {
        let digest = Sha512::digest(format!("velia-synthetic-{i}"));
        let mut key = [0_u8; 32];
        key.copy_from_slice(&digest[..32]);
        let country = COUNTRIES[i % COUNTRIES.len()];
        FakeServer {
            name: format!("{country}#{}", 100 + i),
            exit_country: country.into(),
            tier: if i % 2 == 0 { 0 } else { 2 },
            features: 0,
            score: 2.0 + i as f64 / 1000.0,
            entry_ip: Ipv4Addr::new(192, 0, 2, u8::try_from(i % 254 + 1).unwrap_or(1)),
            x25519_public_key: key,
        }
    });
    config.servers.iter().cloned().chain(synthetic).collect()
}

fn logicals_body(config: &FakeConfig) -> Vec<u8> {
    let mut entries: Vec<Value> = all_servers(config)
        .iter()
        .map(|server| {
            let (latitude, longitude) = coordinates(&server.exit_country);
            json!({
                "ID": format!("id-{}", server.name),
                "Name": server.name,
                "EntryCountry": server.exit_country,
                "ExitCountry": server.exit_country,
                "City": null,
                "Tier": server.tier,
                "Features": server.features,
                "Load": 10,
                "Score": server.score,
                "Status": 1,
                "Location": {"Lat": latitude, "Long": longitude},
                "Servers": [{
                    "ID": format!("p-{}", server.name),
                    "EntryIP": server.entry_ip.to_string(),
                    "ExitIP": exit_ip(server.entry_ip).to_string(),
                    "Domain": format!("node-{}.example.net", server.name.replace('#', "-").to_lowercase()),
                    "Label": "",
                    "X25519PublicKey": BASE64.encode(server.x25519_public_key),
                    "Status": 1,
                }],
            })
        })
        .collect();
    entries.extend(config.extra_logicals.iter().cloned());
    serde_json::to_vec(&json!({"Code": 1000, "LogicalServers": entries})).expect("logicals JSON")
}

/// The exit address of a fake server: `198.51.100.x`, with the last octet
/// of its entry address, so that it differs from it.
fn exit_ip(entry_ip: Ipv4Addr) -> Ipv4Addr {
    let [.., last] = entry_ip.octets();
    Ipv4Addr::new(198, 51, 100, last)
}

/// Coordinates of a fake country: the capital's, or a point worked out from
/// the letters of the code for a country not in the table.
fn coordinates(country: &str) -> (f64, f64) {
    match country {
        "CH" => (47.37, 8.54),
        "IT" => (45.46, 9.19),
        "SE" => (59.33, 18.07),
        "US" => (40.71, -74.01),
        "IS" => (64.15, -21.94),
        "NL" => (52.37, 4.9),
        "DE" => (52.52, 13.4),
        _ => {
            let [a, b] = <[u8; 2]>::try_from(country.as_bytes()).unwrap_or(*b"AA");
            let latitude = f64::from(a.wrapping_sub(b'A') % 26) * 4.5 - 50.0;
            let longitude = f64::from(b.wrapping_sub(b'A') % 26) * 13.0 - 160.0;
            (latitude, longitude)
        }
    }
}

/// A logical server with a city and, when given, a state, for
/// [`FakeConfig::extra_logicals`]: one physical server at `entry_ip`, with
/// the key of `name`. The field `State` is the one win-app reads
/// (`LogicalServerResponse.State`, `src/Api/ProtonVPN.Api.Contracts/
/// Servers/LogicalServerResponse.cs` of ProtonVPN/win-app, commit
/// bd8380fe92c2b07f07ee6e48858307f12780fcb9, GPL-3.0-or-later).
pub fn located_logical(
    name: &str,
    country: &str,
    city: &str,
    state: Option<&str>,
    score: f64,
    entry_ip: Ipv4Addr,
) -> Value {
    let digest = Sha512::digest(format!("velia-located-{name}"));
    let (latitude, longitude) = coordinates(country);
    json!({
        "ID": format!("id-{name}"),
        "Name": name,
        "EntryCountry": country,
        "ExitCountry": country,
        "City": city,
        "State": state,
        "Tier": 2,
        "Features": 0,
        "Load": 10,
        "Score": score,
        "Status": 1,
        "Location": {"Lat": latitude, "Long": longitude},
        "Servers": [{
            "ID": format!("p-{name}"),
            "EntryIP": entry_ip.to_string(),
            "ExitIP": exit_ip(entry_ip).to_string(),
            "Domain": format!("node-{}.example.net", name.replace('#', "-").to_lowercase()),
            "Label": "",
            "X25519PublicKey": BASE64.encode(&digest[..32]),
            "Status": 1,
        }],
    })
}

/// The reply of `GET /vpn/v1/cities/names` for the language of
/// `x-pm-locale`, in the format of win-app's `LocalizedLocationsResponse`
/// (`src/Api/ProtonVPN.Api.Contracts/Geographical/
/// LocalizedLocationsResponse.cs` and its converter, commit bd8380fe): by
/// country, the API's name and the local one, `null` without one, `[]` for
/// a country without names. Italian has names; any other language has none.
fn city_names(locale: Option<&str>) -> Value {
    let italian = locale.is_some_and(|l| l.starts_with("it"));
    if italian {
        json!({
            "Language": "it",
            "Cities": {
                "CH": {"Zurich": "Zurigo", "Geneva": "Ginevra"},
                "US": {"New York": "New York", "Los Angeles": null},
                "IS": []
            },
            "States": {"US": {"New York": "New York"}}
        })
    } else {
        json!({"Language": locale.unwrap_or("en"), "Cities": {}, "States": {}})
    }
}

fn loads_body(config: &FakeConfig, statuses: &HashMap<String, u8>) -> Vec<u8> {
    let entries: Vec<Value> = all_servers(config)
        .iter()
        .map(|server| {
            json!({
                "ID": format!("id-{}", server.name),
                "Load": 10,
                "Score": server.score,
                "Status": statuses.get(&server.name).copied().unwrap_or(1),
            })
        })
        .collect();
    serde_json::to_vec(&json!({"Code": 1000, "LogicalServers": entries})).expect("loads JSON")
}
