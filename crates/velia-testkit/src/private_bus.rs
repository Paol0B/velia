//! A private D-Bus bus (and optionally a Secret Service on it) for tests, so
//! that nothing touches the session bus, the system bus or the user's keyring.

use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use tempfile::TempDir;

const SECRETS_NAME: &str = "org.freedesktop.secrets";

/// How long a connection from [`PrivateBus::connect`] waits for the answer to
/// a method call: a call that never gets one fails the test with an error,
/// instead of hanging it. Above the daemon's own waits: `Connect` may wait
/// 30 s for the take-over and 30 s more for the server list.
const METHOD_TIMEOUT: Duration = Duration::from_secs(120);

/// How long [`PrivateBus::start_secret_service`] waits for the keyring, and
/// for each of its checks.
const SECRET_SERVICE_WAIT: Duration = Duration::from_secs(15);
const SECRET_SERVICE_CHECK: Duration = Duration::from_secs(2);

/// A `dbus-daemon` on a socket in a temporary directory. Dropping it stops
/// the daemon.
pub struct PrivateBus {
    child: Child,
    address: String,
    directory: TempDir,
}

/// A keyring daemon on a [`PrivateBus`]. Dropping it stops the daemon.
pub struct SecretServiceGuard {
    child: Child,
    _directory: TempDir,
}

impl PrivateBus {
    /// Starts `dbus-daemon` with a `session` configuration that allows
    /// everything and has no service directory, so nothing starts by itself.
    pub fn start() -> std::io::Result<Self> {
        Self::start_with(
            r#"<policy context="default">
    <allow send_destination="*" eavesdrop="true"/>
    <allow eavesdrop="true"/>
    <allow own="*"/>
  </policy>"#,
        )
    }

    /// Starts `dbus-daemon` with the default policy of the system bus (no
    /// name may be owned and no method called, except on the bus itself;
    /// replies and signals pass), followed by `policies`: for example an
    /// `<include>` of a service's bus policy file, as the system bus loads
    /// it from `system.d`.
    pub fn start_restricted(policies: &str) -> std::io::Result<Self> {
        Self::start_with(&format!(
            r#"<policy context="default">
    <deny own="*"/>
    <deny send_type="method_call"/>
    <allow send_type="signal"/>
    <allow send_requested_reply="true" send_type="method_return"/>
    <allow send_requested_reply="true" send_type="error"/>
    <allow receive_type="method_call"/>
    <allow receive_type="method_return"/>
    <allow receive_type="error"/>
    <allow receive_type="signal"/>
    <allow send_destination="org.freedesktop.DBus" send_interface="org.freedesktop.DBus"/>
    <allow send_destination="org.freedesktop.DBus" send_interface="org.freedesktop.DBus.Introspectable"/>
    <allow send_destination="org.freedesktop.DBus" send_interface="org.freedesktop.DBus.Properties"/>
  </policy>
  {policies}"#
        ))
    }

    fn start_with(policy: &str) -> std::io::Result<Self> {
        let directory = TempDir::new()?;
        let config = directory.path().join("bus.conf");
        std::fs::write(
            &config,
            format!(
                r#"<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>session</type>
  <listen>unix:dir={}</listen>
  <auth>EXTERNAL</auth>
  {policy}
</busconfig>
"#,
                directory.path().display()
            ),
        )?;
        let mut child = Command::new("dbus-daemon")
            .args(["--nofork", "--print-address=1"])
            .arg(format!("--config-file={}", config.display()))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()?;
        let mut address = String::new();
        let read =
            BufReader::new(child.stdout.take().expect("piped stdout")).read_line(&mut address);
        let address = address.trim().to_owned();
        if read.is_err() || address.is_empty() {
            let _ = child.kill();
            let _ = child.wait();
            return Err(std::io::Error::other("dbus-daemon printed no address"));
        }
        Ok(Self {
            child,
            address,
            directory,
        })
    }

    pub fn address(&self) -> &str {
        &self.address
    }

    /// The folder of the bus's socket: what `velia-fake-daemon` looks for
    /// in the address (`VELIA_PRIVATE_BUS_DIR`).
    pub fn directory(&self) -> &Path {
        self.directory.path()
    }

    /// A new connection to the private bus, whose method calls give up after
    /// 2 min.
    pub async fn connect(&self) -> zbus::Result<zbus::Connection> {
        zbus::connection::Builder::address(self.address.as_str())
            .method_timeout(METHOD_TIMEOUT)
            .build()
            .await
    }

    /// Starts `gnome-keyring-daemon` with the Secret Service on this bus. The
    /// keyring is unlocked with an empty password and lives in temporary
    /// `HOME`, `XDG_DATA_HOME` and `XDG_RUNTIME_DIR`. Returns once its
    /// `default` collection exists.
    pub fn start_secret_service(&self) -> std::io::Result<SecretServiceGuard> {
        let directory = TempDir::new()?;
        let home = directory.path().join("home");
        let data = directory.path().join("data");
        let runtime = directory.path().join("run");
        for dir in [&home, &data, &runtime] {
            std::fs::create_dir(dir)?;
        }
        restrict(&runtime)?;
        let mut child = Command::new("gnome-keyring-daemon")
            .args(["--foreground", "--components=secrets", "--unlock"])
            .env_remove("GNOME_KEYRING_CONTROL")
            .env_remove("SSH_AUTH_SOCK")
            .env_remove("GPG_AGENT_INFO")
            .env_remove("DBUS_SESSION_BUS_ADDRESS")
            .env("DBUS_SESSION_BUS_ADDRESS", &self.address)
            .env("HOME", &home)
            .env("XDG_DATA_HOME", &data)
            .env("XDG_RUNTIME_DIR", &runtime)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let mut stdin = child.stdin.take().expect("piped stdin");
        stdin.write_all(b"\n")?;
        drop(stdin);
        let guard = SecretServiceGuard {
            child,
            _directory: directory,
        };
        self.wait_for_default_collection()?;
        Ok(guard)
    }

    /// Polls, from a thread of its own so that it also works inside a tokio
    /// runtime, until the Secret Service runs on the bus with a `default`
    /// collection. A check that gets no answer within 2 s counts as a no.
    fn wait_for_default_collection(&self) -> std::io::Result<()> {
        let address = self.address.clone();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            runtime.block_on(async {
                let deadline = Instant::now() + SECRET_SERVICE_WAIT;
                while Instant::now() < deadline {
                    let check = tokio::time::timeout(
                        SECRET_SERVICE_CHECK,
                        has_default_collection(&address),
                    );
                    if let Ok(Ok(true)) = check.await {
                        return Ok(());
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                Err(std::io::Error::other(format!(
                    "{SECRETS_NAME} did not appear with a default collection"
                )))
            })
        })
        .join()
        .map_err(|_| std::io::Error::other("the wait thread panicked"))?
    }
}

/// Whether `org.freedesktop.secrets` has an owner and its `default` alias
/// names a collection. Without one, a save would have to create a
/// collection, which needs a prompt that nobody answers on this bus.
async fn has_default_collection(address: &str) -> zbus::Result<bool> {
    let connection = zbus::connection::Builder::address(address).build().await?;
    let proxy = zbus::fdo::DBusProxy::new(&connection).await?;
    if !proxy
        .name_has_owner(zbus::names::BusName::try_from(SECRETS_NAME)?)
        .await?
    {
        return Ok(false);
    }
    let reply = connection
        .call_method(
            Some(SECRETS_NAME),
            "/org/freedesktop/secrets",
            Some("org.freedesktop.Secret.Service"),
            "ReadAlias",
            &("default",),
        )
        .await?;
    let collection: zbus::OwnedObjectPath = reply.body().deserialize()?;
    Ok(collection.as_str() != "/")
}

fn restrict(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
}

impl Drop for PrivateBus {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = &self.directory;
    }
}

impl Drop for SecretServiceGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
