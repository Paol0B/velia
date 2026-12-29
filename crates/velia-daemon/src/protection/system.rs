//! The clients of `velia-helper`: [`SystemHelper`] on the system bus, and
//! an in-memory stand-in for the tests' configuration.

use std::time::Duration;

use futures_util::StreamExt;
use velia_dbus::helper::{
    BUS_NAME, Helper1Proxy, HelperError, OBJECT_PATH, RECOVERED, RECOVERY_INTERFACE,
};
use zbus::proxy::CacheProperties;

use super::Helper;
use super::policy::{Applied, HelperPolicy};
use crate::BoxFuture;

/// A call whose connection broke goes again once, on a new connection,
/// after this pause: the service exits after 30 s idle and the next call
/// starts it again.
const RECONNECT_PAUSE: Duration = Duration::from_millis(300);

/// What a call is when the service went away after it was sent: it may
/// have done the change. `Unavailable` stays for a service that was never
/// reached (not installed, not activatable), which did nothing.
pub(crate) const LOST_ANSWER: &str =
    "the service went away before it answered; the change may have been made";

/// How long [`SystemHelper`] waits before it watches the bus again after
/// it could not.
const WATCH_RETRY: Duration = Duration::from_secs(30);

/// The standard address of the system bus. [`SystemHelper`] connects here
/// and nowhere else: unlike `zbus::Connection::system`, it never reads
/// `DBUS_SYSTEM_BUS_ADDRESS`.
pub const SYSTEM_BUS_ADDRESS: &str = "unix:path=/run/dbus/system_bus_socket";

/// Which bus [`SystemHelper`] calls.
#[derive(Clone, Debug)]
enum Bus {
    /// The system bus at [`SYSTEM_BUS_ADDRESS`].
    System,
    /// A private bus, for tests only: not in a build without the
    /// `insecure-test-transport` feature.
    #[cfg(any(test, feature = "insecure-test-transport"))]
    Address(String),
}

/// Whether a call that failed after it was sent may go again.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Resend {
    /// `Apply` and `State`: the whole state, so a repeat changes nothing.
    Allowed,
    /// `DisableKillSwitch`: the service may have shown the administrator
    /// dialog already, which a repeat would show again.
    Never,
}

/// `velia-helper` on the system bus, at `io.github.paol0b.Velia.Helper1`. It
/// connects on first use, holds no assumption about a live service (it
/// exits when idle and D-Bus starts it again), and opens a new connection
/// after one breaks. A release build has no way to call another bus or
/// another name: [`SystemHelper::at_address_for_tests`] exists only with the
/// `insecure-test-transport` feature, and no environment variable is read.
pub struct SystemHelper {
    bus: Bus,
    connection: tokio::sync::Mutex<Option<zbus::Connection>>,
}

impl Default for SystemHelper {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemHelper {
    pub fn new() -> Self {
        Self {
            bus: Bus::System,
            connection: tokio::sync::Mutex::new(None),
        }
    }

    /// The service on the private bus at `address`, for tests.
    #[cfg(any(test, feature = "insecure-test-transport"))]
    #[doc(hidden)]
    pub fn at_address_for_tests(address: &str) -> Self {
        Self {
            bus: Bus::Address(address.to_string()),
            connection: tokio::sync::Mutex::new(None),
        }
    }

    /// The only address this client connects to.
    fn address(&self) -> &str {
        match &self.bus {
            Bus::System => SYSTEM_BUS_ADDRESS,
            #[cfg(any(test, feature = "insecure-test-transport"))]
            Bus::Address(address) => address,
        }
    }

    async fn proxy(&self) -> Result<Helper1Proxy<'static>, HelperError> {
        let connection = self.connection().await?;
        Helper1Proxy::builder(&connection)
            .cache_properties(CacheProperties::No)
            .build()
            .await
            .map_err(|e| classify(e).0)
    }

    /// The bus connection, made if there is none.
    async fn connection(&self) -> Result<zbus::Connection, HelperError> {
        let mut held = self.connection.lock().await;
        if let Some(connection) = held.as_ref() {
            return Ok(connection.clone());
        }
        let connection = zbus::connection::Builder::address(self.address())
            .build()
            .await
            .map_err(|e| classify(e).0)?;
        *held = Some(connection.clone());
        Ok(connection)
    }

    /// Returns once the service's name gets an owner.
    async fn wait_for_owner(&self) -> Result<(), HelperError> {
        let connection = self.connection().await?;
        let bus = zbus::fdo::DBusProxy::new(&connection)
            .await
            .map_err(|e| classify(e).0)?;
        let mut changes = bus
            .receive_name_owner_changed_with_args(&[(0, BUS_NAME)])
            .await
            .map_err(|e| classify(e).0)?;
        while let Some(change) = changes.next().await {
            if change.args().is_ok_and(|args| args.new_owner().is_some()) {
                return Ok(());
            }
        }
        // The connection is gone.
        Err(HelperError::Unavailable("the bus connection closed".into()))
    }

    /// Returns at the next hint of `velia-helper --recover`.
    async fn wait_for_recovery(&self) -> Result<(), HelperError> {
        let connection = self.connection().await?;
        let rule = zbus::MatchRule::builder()
            .msg_type(zbus::message::Type::Signal)
            .interface(RECOVERY_INTERFACE)
            .member(RECOVERED)
            .path(OBJECT_PATH)
            .build()
            .map_err(|e| classify(e).0)?;
        let mut hints = zbus::MessageStream::for_match_rule(rule, &connection, None)
            .await
            .map_err(|e| classify(e).0)?;
        match hints.next().await {
            Some(Ok(_)) => Ok(()),
            // The connection is gone.
            _ => Err(HelperError::Unavailable("the bus connection closed".into())),
        }
    }

    async fn forget_connection(&self) {
        *self.connection.lock().await = None;
    }

    /// Runs `call` on the service. A connection that cannot be made is an
    /// error at once: nothing was sent. When the connection broke or the
    /// service went away during the call, the connection is dropped, and
    /// with [`Resend::Allowed`] the call goes once more on a new one.
    async fn call<T, F, Fut>(&self, resend: Resend, call: F) -> Result<T, HelperError>
    where
        F: Fn(Helper1Proxy<'static>) -> Fut,
        Fut: std::future::Future<Output = zbus::Result<T>>,
    {
        let mut again = resend == Resend::Allowed;
        loop {
            let proxy = self.proxy().await?;
            match call(proxy).await {
                Ok(value) => return Ok(value),
                Err(e) => {
                    let (error, transient) = classify(e);
                    if transient {
                        self.forget_connection().await;
                    }
                    if transient && again {
                        again = false;
                        tokio::time::sleep(RECONNECT_PAUSE).await;
                        continue;
                    }
                    if transient {
                        // Sent, and the service or the connection went
                        // away: not a service that is missing.
                        return Err(HelperError::Failed(LOST_ANSWER.into()));
                    }
                    return Err(error);
                }
            }
        }
    }
}

/// The error of a call, and whether the connection or the service went
/// away in the middle (worth one more try on a new connection). The
/// service missing, its activation failing, a masked unit or a timeout of
/// the activation are all `Unavailable`.
fn classify(error: zbus::Error) -> (HelperError, bool) {
    use zbus::fdo::Error as Fdo;
    let unavailable = |text: String| HelperError::Unavailable(text);
    match error {
        zbus::Error::FDO(fdo) => match *fdo {
            Fdo::NoReply(t) | Fdo::Disconnected(t) => (unavailable(t), true),
            Fdo::ServiceUnknown(t)
            | Fdo::NameHasNoOwner(t)
            | Fdo::Timeout(t)
            | Fdo::TimedOut(t)
            | Fdo::SpawnExecFailed(t)
            | Fdo::SpawnForkFailed(t)
            | Fdo::SpawnChildExited(t)
            | Fdo::SpawnChildSignaled(t)
            | Fdo::SpawnFailed(t)
            | Fdo::SpawnFailedToSetup(t)
            | Fdo::SpawnConfigInvalid(t)
            | Fdo::SpawnServiceNotValid(t)
            | Fdo::SpawnServiceNotFound(t)
            | Fdo::SpawnPermissionsInvalid(t)
            | Fdo::SpawnFileInvalid(t)
            | Fdo::SpawnNoMemory(t) => (unavailable(t), false),
            other => (HelperError::from(zbus::Error::FDO(Box::new(other))), false),
        },
        zbus::Error::MethodError(name, text, message) => {
            let text_or_name = || text.clone().unwrap_or_else(|| name.to_string());
            match name.as_str() {
                "org.freedesktop.DBus.Error.NoReply"
                | "org.freedesktop.DBus.Error.Disconnected" => (unavailable(text_or_name()), true),
                n if n.starts_with("org.freedesktop.systemd1.")
                    || n.starts_with("org.freedesktop.DBus.Error.Spawn")
                    || n == "org.freedesktop.DBus.Error.ServiceUnknown"
                    || n == "org.freedesktop.DBus.Error.NameHasNoOwner"
                    || n == "org.freedesktop.DBus.Error.TimedOut"
                    || n == "org.freedesktop.DBus.Error.Timeout" =>
                {
                    (unavailable(text_or_name()), false)
                }
                _ => (
                    HelperError::from(zbus::Error::MethodError(name, text, message)),
                    false,
                ),
            }
        }
        e @ (zbus::Error::InputOutput(_) | zbus::Error::Connection(..)) => {
            (unavailable(e.to_string()), true)
        }
        e @ (zbus::Error::Address(_) | zbus::Error::Handshake(_)) => {
            (unavailable(e.to_string()), false)
        }
        other => (HelperError::from(other), false),
    }
}

impl Helper for SystemHelper {
    fn apply(&self, policy: HelperPolicy) -> BoxFuture<'_, Result<Applied, HelperError>> {
        Box::pin(async move {
            let dict = policy.to_dict();
            let reply = self
                .call(Resend::Allowed, |proxy| {
                    let dict = dict.clone();
                    async move { proxy.apply(dict).await }
                })
                .await?;
            Applied::from_dict(&reply)
        })
    }

    fn disable_kill_switch(&self) -> BoxFuture<'_, Result<(), HelperError>> {
        Box::pin(async move {
            self.call(Resend::Never, |proxy| async move {
                proxy.disable_kill_switch().await
            })
            .await
        })
    }

    fn state(&self) -> BoxFuture<'_, Result<Applied, HelperError>> {
        Box::pin(async move {
            let state = self
                .call(Resend::Allowed, |proxy| async move { proxy.state().await })
                .await?;
            Applied::from_dict(&state)
        })
    }

    fn appeared(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            loop {
                match self.wait_for_owner().await {
                    Ok(()) => return,
                    Err(_) => {
                        self.forget_connection().await;
                        tokio::time::sleep(WATCH_RETRY).await;
                    }
                }
            }
        })
    }

    fn recovered(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            loop {
                match self.wait_for_recovery().await {
                    Ok(()) => return,
                    Err(_) => {
                        self.forget_connection().await;
                        tokio::time::sleep(WATCH_RETRY).await;
                    }
                }
            }
        })
    }
}

/// The configuration of `Config::for_tests`: the policy is kept in memory
/// and answered as the service would, and no bus is ever called. Never
/// chosen by `Config::from_env`, and not in a build without the
/// `test-support` feature.
#[cfg(any(test, feature = "test-support"))]
#[derive(Default)]
pub(crate) struct MemoryHelper {
    state: std::sync::Mutex<Applied>,
}

#[cfg(any(test, feature = "test-support"))]
impl MemoryHelper {
    fn now(&self) -> Applied {
        *self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Helper for MemoryHelper {
    fn apply(&self, policy: HelperPolicy) -> BoxFuture<'_, Result<Applied, HelperError>> {
        Box::pin(async move {
            let policy = policy.into_policy();
            policy.validate()?;
            let applied = Applied {
                blocking: policy.wants_tables(),
                ipv6_blocked: policy.wants_ipv6_table(),
                split: policy.wants_split(),
                api_exception: policy.wants_tables(),
                boot_failed: false,
                boot_blocked: false,
            };
            *self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = applied;
            Ok(applied)
        })
    }

    fn disable_kill_switch(&self) -> BoxFuture<'_, Result<(), HelperError>> {
        Box::pin(async move {
            *self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Applied::default();
            Ok(())
        })
    }

    fn state(&self) -> BoxFuture<'_, Result<Applied, HelperError>> {
        Box::pin(async move { Ok(self.now()) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fdo(error: zbus::fdo::Error) -> zbus::Error {
        zbus::Error::FDO(Box::new(error))
    }

    #[test]
    fn missing_or_broken_service_is_unavailable() {
        let cases = [
            (fdo(zbus::fdo::Error::ServiceUnknown("x".into())), false),
            (fdo(zbus::fdo::Error::NameHasNoOwner("x".into())), false),
            (fdo(zbus::fdo::Error::SpawnChildExited("x".into())), false),
            (fdo(zbus::fdo::Error::TimedOut("x".into())), false),
            (fdo(zbus::fdo::Error::NoReply("x".into())), true),
            (fdo(zbus::fdo::Error::Disconnected("x".into())), true),
            (
                zbus::Error::InputOutput(std::sync::Arc::new(std::io::Error::other("x"))),
                true,
            ),
        ];
        for (error, transient) in cases {
            let text = error.to_string();
            let (mapped, again) = classify(error);
            assert!(matches!(mapped, HelperError::Unavailable(_)), "{text}");
            assert_eq!(again, transient, "{text}");
        }
        let (mapped, again) = classify(fdo(zbus::fdo::Error::InvalidArgs("KillSwitch".into())));
        assert!(matches!(mapped, HelperError::InvalidArgs(_)));
        assert!(!again);
    }

    // ---- On a bus: a stub `Helper1` on a private bus. ----

    use std::collections::HashMap;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use velia_dbus::helper::{BUS_NAME, OBJECT_PATH, Policy, keys};
    use velia_testkit::PrivateBus;
    use zbus::{OwnedVariant, Variant};

    #[derive(Clone, Copy)]
    enum Mode {
        Answer,
        Refuse(fn() -> HelperError),
        /// The call never answers: the test takes the service off the bus.
        Hang,
    }

    #[derive(Clone)]
    struct Stub {
        mode: Arc<std::sync::Mutex<Mode>>,
        applies: Arc<AtomicUsize>,
        disables: Arc<AtomicUsize>,
    }

    impl Stub {
        fn new(mode: Mode) -> Self {
            Stub {
                mode: Arc::new(std::sync::Mutex::new(mode)),
                applies: Arc::default(),
                disables: Arc::default(),
            }
        }

        fn mode(&self) -> Mode {
            *self.mode.lock().unwrap()
        }

        fn set(&self, mode: Mode) {
            *self.mode.lock().unwrap() = mode;
        }

        async fn answer<T>(&self, value: T) -> Result<T, HelperError> {
            match self.mode() {
                Mode::Answer => Ok(value),
                Mode::Refuse(error) => Err(error()),
                Mode::Hang => std::future::pending().await,
            }
        }
    }

    fn dict(blocking: bool, ipv6: bool) -> HashMap<String, OwnedVariant> {
        let flag = |b: bool| OwnedVariant::try_from(Variant::from(b)).unwrap();
        HashMap::from([
            (keys::BLOCKING.to_string(), flag(blocking)),
            (keys::IPV6_BLOCKED.to_string(), flag(ipv6)),
            (keys::SPLIT.to_string(), flag(false)),
            (keys::API_EXCEPTION.to_string(), flag(blocking)),
        ])
    }

    #[zbus::interface(name = "io.github.paol0b.Velia.Helper1")]
    impl Stub {
        #[zbus(out_args("applied"))]
        async fn apply(
            &self,
            policy: HashMap<String, OwnedVariant>,
        ) -> Result<HashMap<String, OwnedVariant>, HelperError> {
            self.applies.fetch_add(1, Ordering::SeqCst);
            let policy = Policy::from_dict(&policy)?;
            self.answer(dict(policy.wants_tables(), policy.wants_ipv6_table()))
                .await
        }

        async fn disable_kill_switch(&self) -> Result<(), HelperError> {
            self.disables.fetch_add(1, Ordering::SeqCst);
            self.answer(()).await
        }

        #[zbus(property)]
        fn version(&self) -> String {
            "0.1.0".into()
        }

        #[zbus(property)]
        fn state(&self) -> HashMap<String, OwnedVariant> {
            dict(true, false)
        }
    }

    async fn serve(bus: &PrivateBus, stub: &Stub) -> zbus::Connection {
        zbus::connection::Builder::address(bus.address())
            .serve_at(OBJECT_PATH, stub.clone())
            .name(BUS_NAME)
            .build()
            .await
            .unwrap()
    }

    fn standard() -> HelperPolicy {
        HelperPolicy::wrap(Policy {
            kill_switch: velia_dbus::helper::KillSwitch::Standard,
            engaged: true,
            ..Policy::off()
        })
    }

    async fn until(what: &str, check: impl Fn() -> bool) {
        for _ in 0..250 {
            if check() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("{what}: not within 5 s");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn replies_state_and_errors_over_the_bus() {
        let bus = PrivateBus::start().unwrap();
        let client = SystemHelper::at_address_for_tests(bus.address());
        // No service on the bus: never sent, `Unavailable`.
        let missing = client.apply(standard()).await.unwrap_err();
        assert!(
            matches!(missing, HelperError::Unavailable(_)),
            "{missing:?}"
        );

        let stub = Stub::new(Mode::Answer);
        let _service = serve(&bus, &stub).await;
        let applied = client.apply(standard()).await.unwrap();
        assert!(applied.blocking && applied.api_exception && !applied.ipv6_blocked);
        let state = client.state().await.unwrap();
        assert!(state.blocking && !state.split);

        // The service's error names, as zbus gives them to the client.
        type Case = (fn() -> HelperError, &'static str);
        let cases: [Case; 4] = [
            (|| HelperError::NotAuthorized("no".into()), "NotAuthorized"),
            (|| HelperError::NotOwner("other".into()), "NotOwner"),
            (|| HelperError::Failed("nft".into()), "Failed"),
            (
                || HelperError::InvalidArgs("KillSwitch".into()),
                "InvalidArgs",
            ),
        ];
        for (error, name) in cases {
            stub.set(Mode::Refuse(error));
            let got = client.apply(standard()).await.unwrap_err();
            assert_eq!(super::super::kind(&got), name, "{got:?}");
        }
        stub.set(Mode::Answer);
        // A policy the service refuses on its own rules.
        let bad = HelperPolicy::wrap(Policy {
            server: velia_dbus::helper::ServerEndpoint {
                ips: vec!["198.18.77.2".parse().unwrap()],
                udp_ports: vec![51820],
                tcp_ports: Vec::new(),
            },
            ..Policy::off()
        });
        let refused = client.apply(bad).await.unwrap_err();
        assert!(
            matches!(refused, HelperError::InvalidArgs(_)),
            "{refused:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_service_that_leaves_and_comes_back_is_called_again() {
        let bus = PrivateBus::start().unwrap();
        let client = SystemHelper::at_address_for_tests(bus.address());
        let first = Stub::new(Mode::Answer);
        let service = serve(&bus, &first).await;
        client.apply(standard()).await.unwrap();
        // The idle exit.
        service.close().await.unwrap();
        let gone = client.apply(standard()).await.unwrap_err();
        assert!(matches!(gone, HelperError::Unavailable(_)), "{gone:?}");
        let second = Stub::new(Mode::Answer);
        let _service = serve(&bus, &second).await;
        client.apply(standard()).await.unwrap();
        assert_eq!(second.applies.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn no_reply_is_sent_again_once_but_never_a_disable() {
        let bus = PrivateBus::start().unwrap();
        let client = Arc::new(SystemHelper::at_address_for_tests(bus.address()));

        // `Apply`: the service leaves without answering; the call goes
        // once more, to the service that took its place.
        let hanging = Stub::new(Mode::Hang);
        let service = serve(&bus, &hanging).await;
        let call = {
            let client = Arc::clone(&client);
            tokio::spawn(async move { client.apply(standard()).await })
        };
        until("the apply reached the service", || {
            hanging.applies.load(Ordering::SeqCst) == 1
        })
        .await;
        service.close().await.unwrap();
        let next = Stub::new(Mode::Answer);
        let _next_service = serve(&bus, &next).await;
        call.await.unwrap().unwrap();
        assert_eq!(next.applies.load(Ordering::SeqCst), 1);

        // `DisableKillSwitch`: the dialog may have shown; no second call.
        let hanging = Stub::new(Mode::Hang);
        drop(_next_service);
        let service = serve(&bus, &hanging).await;
        let call = {
            let client = Arc::clone(&client);
            tokio::spawn(async move { client.disable_kill_switch().await })
        };
        until("the disable reached the service", || {
            hanging.disables.load(Ordering::SeqCst) == 1
        })
        .await;
        service.close().await.unwrap();
        let next = Stub::new(Mode::Answer);
        let _next_service = serve(&bus, &next).await;
        // Sent, then lost: `Failed`, since the service may have done it.
        let error = call.await.unwrap().unwrap_err();
        assert!(
            matches!(&error, HelperError::Failed(text) if text == LOST_ANSWER),
            "{error:?}"
        );
        tokio::time::sleep(Duration::from_millis(600)).await;
        assert_eq!(next.disables.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_service_appearing_on_the_bus_is_seen() {
        let bus = PrivateBus::start().unwrap();
        let client = Arc::new(SystemHelper::at_address_for_tests(bus.address()));
        let watch = {
            let client = Arc::clone(&client);
            tokio::spawn(async move { client.appeared().await })
        };
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!watch.is_finished());
        let stub = Stub::new(Mode::Answer);
        let _service = serve(&bus, &stub).await;
        tokio::time::timeout(Duration::from_secs(5), watch)
            .await
            .expect("seen within 5 s")
            .unwrap();
    }

    /// The hint of `--recover` is seen; a signal of another member is not.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_hint_of_recover_is_seen() {
        let bus = PrivateBus::start().unwrap();
        let client = Arc::new(SystemHelper::at_address_for_tests(bus.address()));
        let watch = {
            let client = Arc::clone(&client);
            tokio::spawn(async move { client.recovered().await })
        };
        tokio::time::sleep(Duration::from_millis(300)).await;
        let sender = zbus::connection::Builder::address(bus.address())
            .build()
            .await
            .unwrap();
        for member in ["Other", RECOVERED] {
            if member == RECOVERED {
                tokio::time::sleep(Duration::from_millis(300)).await;
                assert!(!watch.is_finished(), "woken by another member");
            }
            sender
                .emit_signal(None::<&str>, OBJECT_PATH, RECOVERY_INTERFACE, member, &())
                .await
                .unwrap();
        }
        tokio::time::timeout(Duration::from_secs(5), watch)
            .await
            .expect("seen within 5 s")
            .unwrap();
    }

    /// The address is fixed, whatever `DBUS_SYSTEM_BUS_ADDRESS` says.
    /// [`system_bus_variable_is_ignored`] runs this test again in a child
    /// process with the variable set.
    #[test]
    fn system_address_is_fixed() {
        assert_eq!(SystemHelper::new().address(), SYSTEM_BUS_ADDRESS);
        if let Some(value) = std::env::var_os("VELIA_TEST_EXPECT_SYSTEM_BUS_VAR") {
            assert_eq!(std::env::var_os("DBUS_SYSTEM_BUS_ADDRESS"), Some(value));
        }
    }

    #[test]
    fn system_bus_variable_is_ignored() {
        let elsewhere = "unix:path=/nonexistent/velia-test-bus";
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "protection::system::tests::system_address_is_fixed",
                "--test-threads=1",
            ])
            .env("DBUS_SYSTEM_BUS_ADDRESS", elsewhere)
            .env("VELIA_TEST_EXPECT_SYSTEM_BUS_VAR", elsewhere)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&status.stdout);
        assert!(status.status.success(), "{stdout}");
        // Not a filter that matched nothing.
        assert!(stdout.contains("test result: ok. 1 passed"), "{stdout}");
    }
}
