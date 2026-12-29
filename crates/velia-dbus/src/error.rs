/// Errors of the `Daemon1` methods, named
/// `io.github.paol0b.Velia.Daemon1.Error.<Variant>`.
///
/// The string is a message for people; clients decide on the variant. An
/// error name this version does not know arrives as [`DaemonError::ZBus`],
/// and clients treat it as a failure of unknown kind.
#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "io.github.paol0b.Velia.Daemon1.Error")]
pub enum DaemonError {
    /// A D-Bus failure, or a method error this version does not know.
    #[zbus(error)]
    ZBus(zbus::Error),
    /// An argument is missing, malformed or not allowed.
    InvalidArguments(String),
    /// The call does not fit the current state, such as `SubmitTotp` while
    /// logged out.
    InvalidState(String),
    /// The API refused the username or the password.
    WrongCredentials(String),
    /// The API refused the second factor code.
    WrongTwoFactorCode(String),
    /// The API refuses this client.
    ClientRejected(String),
    /// The API cannot be reached.
    Network(String),
    /// The API answered with an error.
    Api(String),
    /// The API answered something Velia cannot use.
    Protocol(String),
    /// No server fits the request.
    NoServer(String),
    /// NetworkManager is missing or refused the tunnel.
    NetworkManager(String),
    /// A failure inside the daemon.
    Internal(String),
    /// The call needs something this system lacks, such as Stealth without
    /// Proton's `protun` plugin.
    NotSupported(String),
    /// polkit refused the action, such as `DisableKillSwitch` without the
    /// administrator password.
    NotAuthorized(String),
}
