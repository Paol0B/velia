//! A `Tunnel` in memory, in place of NetworkManager: it records what the
//! daemon asks for and lets a test hold, fail or drop the tunnel.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::watch;
use velia_net::{BoxFuture, NetError, Tunnel, TunnelHandle, TunnelProfile, WireGuardProfile};
use velia_testkit::{Event, EventLog};
use zbus::OwnedObjectPath;

/// A protocol, `wireguard` or `stealth`, and the error of its `up` calls.
pub type ProtocolFailure = (&'static str, fn() -> NetError);

/// How a [`FakeTunnel`] behaves.
#[derive(Default)]
pub struct Knobs {
    /// How long every `up` takes.
    pub up_delay: Duration,
    /// How long every `down` takes.
    pub down_delay: Duration,
    /// How long every `find_existing` takes.
    pub find_delay: Duration,
    /// Every `up` fails with this error once its delay is over.
    pub fail_with: Option<fn() -> NetError>,
    /// Every `up` of this protocol, `wireguard` or `stealth`, fails with
    /// this error once its delay is over.
    pub fail_protocol: Option<ProtocolFailure>,
    /// A failing `up` brings the tunnel up all the same, as NetworkManager
    /// may after a call that timed out.
    pub up_anyway: bool,
    /// The first this many `down` calls fail with `NetError::Timeout` and
    /// leave the tunnel up.
    pub down_failures: usize,
    /// The first this many `down` calls of a Stealth tunnel take it down but
    /// cannot delete its profile, which stays, inactive, until a `sweep`:
    /// velia-net's `down` when the `Delete` fails.
    pub delete_failures: usize,
    /// The first this many `find_existing` calls fail with a D-Bus error;
    /// see also [`FakeTunnel::fail_next_finds`].
    pub find_failures: usize,
    /// A tunnel that is up from the start, until it is dropped or taken down.
    pub preexisting: Option<TunnelHandle>,
    /// A network device named `velia0` that no connection uses is there,
    /// as the TUN of a Stealth plugin that outlived a crash of
    /// NetworkManager: every `up` fails with NetworkManager's `wrong-type`
    /// error until [`Tunnel::remove_stray_device`] removes it.
    pub stray_device: bool,
    /// How long every `remove_stray_device` takes.
    pub stray_delay: Duration,
    /// A log shared with other fakes, such as `velia_testkit::FakeHelper`:
    /// `up-start <protocol>` when an `up` starts, `up <protocol>` and
    /// `down` when one works.
    pub log: Option<EventLog>,
    /// `interface_index` never knows the index, as with NetworkManager
    /// unable to say.
    pub index_unreadable: bool,
}

/// Its records can be read at any time.
pub struct FakeTunnel {
    knobs: Knobs,
    record: Record,
}

struct Record {
    profiles: Mutex<Vec<TunnelProfile>>,
    /// `(settings path, expiry)` of each `set_certificate_expires` call.
    expiry_updates: Mutex<Vec<(String, u64)>>,
    sweeps: AtomicUsize,
    /// `up <protocol> <path>` and `down <path>` of the calls that worked, in
    /// the order they finished, and `find_existing` and `sweep` as they
    /// start.
    events: Mutex<Vec<String>>,
    ups_started: AtomicUsize,
    /// When each `up` started, in order.
    ups_started_at: Mutex<Vec<Instant>>,
    downs_started: AtomicUsize,
    finds: AtomicUsize,
    next: AtomicUsize,
    down_failures: AtomicUsize,
    delete_failures: AtomicUsize,
    /// The active paths of the Stealth tunnels whose profile NetworkManager
    /// still holds, inactive, with the private key.
    inactive: Mutex<Vec<String>>,
    find_failures: AtomicUsize,
    find_error: Mutex<fn() -> NetError>,
    up_failures: AtomicUsize,
    up_error: Mutex<fn() -> NetError>,
    stray_device: std::sync::atomic::AtomicBool,
    /// The tunnels that are up, oldest first. `find_existing` returns the
    /// newest that is not hidden, whatever it is: the daemon must filter it.
    alive: watch::Sender<Vec<TunnelHandle>>,
    /// The active paths of the tunnels `find_existing` no longer returns,
    /// although they are up.
    hidden: Mutex<Vec<String>>,
}

impl FakeTunnel {
    pub fn new(knobs: Knobs) -> Arc<Self> {
        let alive = knobs.preexisting.iter().cloned().collect();
        let record = Record {
            profiles: Mutex::default(),
            expiry_updates: Mutex::default(),
            sweeps: AtomicUsize::new(0),
            events: Mutex::default(),
            ups_started: AtomicUsize::new(0),
            ups_started_at: Mutex::default(),
            downs_started: AtomicUsize::new(0),
            finds: AtomicUsize::new(0),
            next: AtomicUsize::new(0),
            down_failures: AtomicUsize::new(knobs.down_failures),
            delete_failures: AtomicUsize::new(knobs.delete_failures),
            inactive: Mutex::default(),
            find_failures: AtomicUsize::new(knobs.find_failures),
            find_error: Mutex::new(|| {
                NetError::DBus("find_existing failure set by the test".into())
            }),
            up_failures: AtomicUsize::new(0),
            up_error: Mutex::new(|| NetError::ActivationFailed { reason: 1 }),
            stray_device: std::sync::atomic::AtomicBool::new(knobs.stray_device),
            alive: watch::Sender::new(alive),
            hidden: Mutex::default(),
        };
        Arc::new(Self { knobs, record })
    }

    /// A tunnel as NetworkManager describes it, without a certificate expiry.
    pub fn handle(connection_id: &str, conn_type: &str, interface: Option<&str>) -> TunnelHandle {
        TunnelHandle {
            connection_id: connection_id.to_string(),
            active_connection: path("ActiveConnection", 900),
            settings: path("Settings", 900),
            conn_type: conn_type.to_string(),
            interface: interface.map(str::to_string),
            certificate_expires: None,
            vpn_service: None,
            endpoint: None,
        }
    }

    /// Copies of the profiles given to `up`, in order.
    pub fn profiles(&self) -> Vec<TunnelProfile> {
        self.record
            .profiles
            .lock()
            .unwrap()
            .iter()
            .map(copy)
            .collect()
    }

    /// The expiries given to `set_certificate_expires`, in order, with the
    /// settings path of the tunnel each was for.
    pub fn expiry_updates(&self) -> Vec<(String, u64)> {
        self.record.expiry_updates.lock().unwrap().clone()
    }

    /// How many times `sweep` was called.
    pub fn sweeps(&self) -> usize {
        self.record.sweeps.load(Ordering::SeqCst)
    }

    pub fn events(&self) -> Vec<String> {
        self.record.events.lock().unwrap().clone()
    }

    pub fn ups_started(&self) -> usize {
        self.record.ups_started.load(Ordering::SeqCst)
    }

    /// When each `up` started, failed or not, in order.
    pub fn ups_started_at(&self) -> Vec<Instant> {
        self.record.ups_started_at.lock().unwrap().clone()
    }

    /// The `up` calls that brought a tunnel up.
    pub fn ups(&self) -> usize {
        self.count_events("up ")
    }

    pub fn downs_started(&self) -> usize {
        self.record.downs_started.load(Ordering::SeqCst)
    }

    /// The `down` calls that took a tunnel down.
    pub fn downs(&self) -> usize {
        self.count_events("down ")
    }

    pub fn finds(&self) -> usize {
        self.record.finds.load(Ordering::SeqCst)
    }

    /// How many tunnels are up.
    pub fn up_now(&self) -> usize {
        self.record.alive.borrow().len()
    }

    /// The next `count` `find_existing` calls fail with `error`.
    pub fn fail_next_finds(&self, count: usize, error: fn() -> NetError) {
        *self.record.find_error.lock().unwrap() = error;
        self.record.find_failures.store(count, Ordering::SeqCst);
    }

    /// The next `count` `up` calls, of any protocol, fail with `error` once
    /// their delay is over.
    pub fn fail_next_ups(&self, count: usize, error: fn() -> NetError) {
        *self.record.up_error.lock().unwrap() = error;
        self.record.up_failures.store(count, Ordering::SeqCst);
    }

    /// NetworkManager drops every tunnel, as when the peer goes away: each
    /// `wait_down` resolves. The profile of a Stealth tunnel stays, inactive.
    pub fn drop_tunnel(&self) {
        self.record.alive.send_modify(|alive| {
            let mut inactive = self.record.inactive.lock().unwrap();
            for handle in alive.drain(..) {
                if is_stealth(&handle) {
                    inactive.push(handle.active_connection.as_str().to_string());
                }
            }
        });
    }

    /// NetworkManager no longer lists the tunnels that are up now, as if it
    /// forgot them: `find_existing` skips them, and their `wait_down` does
    /// not end.
    pub fn hide_from_listing(&self) {
        let alive = self.record.alive.borrow();
        let mut hidden = self.record.hidden.lock().unwrap();
        hidden.extend(
            alive
                .iter()
                .map(|h| h.active_connection.as_str().to_string()),
        );
    }

    /// A Velia tunnel this daemon does not know comes up, as one another
    /// program brought up.
    pub fn bring_up_unknown(&self, handle: TunnelHandle) {
        self.record.alive.send_modify(|alive| alive.push(handle));
    }

    /// How many inactive Stealth profiles, with the private key, are left.
    pub fn inactive_profiles(&self) -> usize {
        self.record.inactive.lock().unwrap().len()
    }

    fn shared(&self, text: String) {
        if let Some(log) = &self.knobs.log {
            log.push(Event::Tunnel(text));
        }
    }

    fn count_events(&self, prefix: &str) -> usize {
        self.record
            .events
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.starts_with(prefix))
            .count()
    }
}

fn is_stealth(handle: &TunnelHandle) -> bool {
    handle.vpn_service.as_deref() == Some(velia_net::PROTUN_SERVICE)
}

fn path(kind: &str, number: usize) -> OwnedObjectPath {
    OwnedObjectPath::try_from(format!("/org/freedesktop/NetworkManager/{kind}/{number}"))
        .expect("object path")
}

fn copy(profile: &TunnelProfile) -> TunnelProfile {
    match profile {
        TunnelProfile::WireGuard(profile) => TunnelProfile::WireGuard(WireGuardProfile {
            server_name: profile.server_name.clone(),
            private_key: profile.private_key.clone(),
            peer_public_key: profile.peer_public_key,
            endpoint: profile.endpoint,
            ipv6: profile.ipv6,
            dns: profile.dns.clone(),
            owner: profile.owner.clone(),
            certificate_expires: profile.certificate_expires,
        }),
        TunnelProfile::Stealth(profile) => TunnelProfile::Stealth(velia_net::StealthProfile {
            server_name: profile.server_name.clone(),
            private_key: profile.private_key.clone(),
            peer_public_key: profile.peer_public_key,
            endpoint: profile.endpoint,
            ports: profile.ports.clone(),
            ipv6: profile.ipv6,
            dns: profile.dns.clone(),
            owner: profile.owner.clone(),
            certificate_expires: profile.certificate_expires,
        }),
    }
}

fn expires_of(profile: &TunnelProfile) -> u64 {
    match profile {
        TunnelProfile::WireGuard(p) => p.certificate_expires,
        TunnelProfile::Stealth(p) => p.certificate_expires,
    }
}

impl Tunnel for FakeTunnel {
    fn up<'a>(
        &'a self,
        profile: &'a TunnelProfile,
    ) -> BoxFuture<'a, Result<TunnelHandle, NetError>> {
        Box::pin(async move {
            let record = &self.record;
            record.ups_started.fetch_add(1, Ordering::SeqCst);
            record.ups_started_at.lock().unwrap().push(Instant::now());
            record.profiles.lock().unwrap().push(copy(profile));
            self.shared(format!("up-start {}", profile.protocol()));
            tokio::time::sleep(self.knobs.up_delay).await;
            if record.stray_device.load(Ordering::SeqCst) {
                return Err(NetError::DBus(
                    "org.freedesktop.NetworkManager.Device.CreationFailed: velia0 failed to \
                     create resources: Failed to create WireGuard interface 'velia0' for \
                     'Velia CH#1': wrong-type"
                        .into(),
                ));
            }
            let number = record.next.fetch_add(1, Ordering::SeqCst) + 1;
            let handle = TunnelHandle {
                connection_id: profile.connection_id(),
                active_connection: path("ActiveConnection", number),
                settings: path("Settings", number),
                conn_type: match profile {
                    TunnelProfile::WireGuard(_) => "wireguard".to_string(),
                    TunnelProfile::Stealth(_) => "vpn".to_string(),
                },
                interface: Some(velia_net::TUNNEL_INTERFACE.to_string()),
                certificate_expires: Some(expires_of(profile)),
                vpn_service: matches!(profile, TunnelProfile::Stealth(_))
                    .then(|| velia_net::PROTUN_SERVICE.to_string()),
                endpoint: None,
            };
            let protocol = profile.protocol();
            let path = handle.active_connection.as_str();
            let counted = record
                .up_failures
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .is_ok()
                .then(|| *record.up_error.lock().unwrap());
            let of_protocol = self
                .knobs
                .fail_protocol
                .filter(|(failing, _)| *failing == protocol)
                .map(|(_, error)| error);
            if let Some(error) = counted.or(of_protocol) {
                return Err(error());
            }
            if let Some(error) = self.knobs.fail_with {
                if self.knobs.up_anyway {
                    record.alive.send_modify(|alive| alive.push(handle.clone()));
                    let event = format!("up-anyway {protocol} {path}");
                    record.events.lock().unwrap().push(event);
                }
                return Err(error());
            }
            record.alive.send_modify(|alive| alive.push(handle.clone()));
            let event = format!("up {protocol} {path}");
            record.events.lock().unwrap().push(event);
            self.shared(format!("up {protocol}"));
            Ok(handle)
        })
    }

    fn down<'a>(&'a self, handle: &'a TunnelHandle) -> BoxFuture<'a, Result<(), NetError>> {
        Box::pin(async move {
            let record = &self.record;
            record.downs_started.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(self.knobs.down_delay).await;
            let failing =
                record
                    .down_failures
                    .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1));
            if failing.is_ok() {
                return Err(NetError::Timeout);
            }
            record.alive.send_modify(|alive| {
                alive.retain(|h| h.active_connection != handle.active_connection);
            });
            let path = handle.active_connection.as_str().to_string();
            let undeleted = is_stealth(handle)
                && record
                    .delete_failures
                    .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                    .is_ok();
            if undeleted {
                record.inactive.lock().unwrap().push(path);
                return Err(NetError::DBus("delete failure set by the test".into()));
            }
            // A Stealth profile is deleted with its tunnel.
            record.inactive.lock().unwrap().retain(|p| *p != path);
            let event = format!("down {path}");
            record.events.lock().unwrap().push(event);
            self.shared("down".to_string());
            Ok(())
        })
    }

    fn find_existing(&self) -> BoxFuture<'_, Result<Option<TunnelHandle>, NetError>> {
        Box::pin(async move {
            self.record.finds.fetch_add(1, Ordering::SeqCst);
            let event = "find_existing".to_string();
            self.record.events.lock().unwrap().push(event);
            let failing = self
                .record
                .find_failures
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .is_ok();
            tokio::time::sleep(self.knobs.find_delay).await;
            if failing {
                let error = *self.record.find_error.lock().unwrap();
                return Err(error());
            }
            // `alive`, then `hidden`, as in `hide_from_listing`.
            let alive = self.record.alive.borrow();
            let hidden = self.record.hidden.lock().unwrap();
            Ok(alive
                .iter()
                .rev()
                .find(|h| !hidden.contains(&h.active_connection.as_str().to_string()))
                .cloned())
        })
    }

    fn wait_down<'a>(&'a self, handle: &'a TunnelHandle) -> BoxFuture<'a, Result<u32, NetError>> {
        Box::pin(async move {
            let mut alive = self.record.alive.subscribe();
            alive
                .wait_for(|alive| {
                    !alive
                        .iter()
                        .any(|h| h.active_connection == handle.active_connection)
                })
                .await
                .map(|_| 0)
                .map_err(|_| NetError::DBus("the fake tunnel is gone".into()))
        })
    }

    fn set_certificate_expires<'a>(
        &'a self,
        handle: &'a TunnelHandle,
        expires: u64,
    ) -> BoxFuture<'a, Result<(), NetError>> {
        Box::pin(async move {
            let update = (handle.settings.as_str().to_string(), expires);
            self.record.expiry_updates.lock().unwrap().push(update);
            Ok(())
        })
    }

    /// The index of the live `velia0`: 40 plus the `up`s so far, so that a
    /// device made again has a new one; none while no tunnel lives.
    fn interface_index<'a>(
        &'a self,
        _handle: &'a TunnelHandle,
    ) -> BoxFuture<'a, Result<Option<u32>, NetError>> {
        Box::pin(async move {
            if self.knobs.index_unreadable || self.record.alive.borrow().is_empty() {
                return Ok(None);
            }
            Ok(Some(
                40 + self.record.ups_started.load(Ordering::SeqCst) as u32,
            ))
        })
    }

    fn remove_stray_device(&self) -> BoxFuture<'_, Result<bool, NetError>> {
        Box::pin(async move {
            tokio::time::sleep(self.knobs.stray_delay).await;
            // NetworkManager's rule: only a device no connection uses.
            if !self.record.alive.borrow().is_empty() {
                return Ok(false);
            }
            let removed = self.record.stray_device.swap(false, Ordering::SeqCst);
            if removed {
                self.record
                    .events
                    .lock()
                    .unwrap()
                    .push("remove-stray".into());
                self.shared("remove-stray".to_string());
            }
            Ok(removed)
        })
    }

    fn sweep(&self) -> BoxFuture<'_, Result<usize, NetError>> {
        Box::pin(async move {
            self.record.sweeps.fetch_add(1, Ordering::SeqCst);
            self.record.events.lock().unwrap().push("sweep".to_string());
            let mut inactive = self.record.inactive.lock().unwrap();
            let swept = inactive.len();
            inactive.clear();
            Ok(swept)
        })
    }
}
