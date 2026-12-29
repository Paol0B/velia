//! What every client of `Daemon1` needs besides the proxy: the pipe that
//! carries the password of `Login`, and how long each call may take.

use std::io::Write;
use std::os::fd::OwnedFd;
use std::time::Duration;

use secrecy::{ExposeSecret, SecretString};

/// How long one D-Bus call may take before the client gives up. They sit
/// above the waits of the daemon itself: 30 s for taking over a running
/// tunnel at `Connect`, and for taking the tunnel down at `Logout` and
/// `Disconnect`.
#[derive(Debug, Clone, Copy)]
pub struct CallLimits {
    pub call: Duration,
    /// `Login`: above the daemon's worst case, the search for another route
    /// to the API and the SRP exchange.
    pub login: Duration,
    pub net_shield_stats: Duration,
    pub connect: Duration,
    pub logout: Duration,
    pub disconnect: Duration,
    /// `DisableKillSwitch`: the daemon may wait 120 s for the password of
    /// an administrator, and works before and after it.
    pub kill_switch_off: Duration,
}

impl Default for CallLimits {
    fn default() -> Self {
        Self {
            call: Duration::from_secs(30),
            login: Duration::from_secs(90),
            net_shield_stats: Duration::from_secs(15),
            connect: Duration::from_secs(45),
            logout: Duration::from_secs(45),
            disconnect: Duration::from_secs(45),
            kill_switch_off: Duration::from_secs(150),
        }
    }
}

/// The method timeout of the connection: above every limit of `CallLimits`,
/// the longest being the 150 s of `DisableKillSwitch`.
pub const CONNECTION_METHOD_TIMEOUT: Duration = Duration::from_secs(155);

/// The longest password the pipe takes without a reader: a pipe holds 64 KiB.
const MAX_PASSWORD_BYTES: usize = 16 * 1024;

/// The read end of a closed pipe holding the password, for `Login`.
pub fn password_pipe(password: &SecretString) -> std::io::Result<OwnedFd> {
    let bytes = password.expose_secret().as_bytes();
    if bytes.len() > MAX_PASSWORD_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "the password is too long",
        ));
    }
    let (reader, mut writer) = std::io::pipe()?;
    writer.write_all(bytes)?;
    drop(writer);
    Ok(reader.into())
}
