//! Errors of the agent and NAT-PMP clients.

/// An error of the local agent or of the NAT-PMP gateway. The texts never
/// hold the certificate, the key or a value read from a message.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum AgentError {
    /// The connection to the agent did not complete within its time limit,
    /// or a NAT-PMP request could not be sent within its wait.
    #[error("the agent did not answer in time")]
    Timeout,
    #[error("agent connection: {0}")]
    Io(String),
    #[error("agent TLS: {0}")]
    Tls(String),
    /// The client certificate's `notAfter` is past: it is never sent.
    #[error("the client certificate has expired")]
    CertificateExpired,
    /// The client certificate's `notBefore` is still to come: it is never sent.
    #[error("the client certificate is not valid yet")]
    CertificateNotYetValid,
    /// A message length over [`crate::MAX_MESSAGE_LEN`], refused before its
    /// body is read.
    #[error("agent message of {0} bytes, over the limit")]
    MessageTooLarge(u32),
    #[error("agent protocol: {0}")]
    Protocol(String),
    #[error("NAT-PMP port mapping: {0}")]
    PortMapping(String),
}

impl AgentError {
    /// The socket cannot be tied to `interface`, most often because the
    /// interface is gone with its tunnel.
    pub(crate) fn bind_device(interface: &str, err: &std::io::Error) -> Self {
        Self::Io(format!("cannot use the interface {interface}: {err}"))
    }

    /// An I/O error of the TCP or TLS stream: [`Self::Tls`] when rustls
    /// raised it, [`Self::Io`] otherwise.
    pub(crate) fn from_io(err: std::io::Error) -> Self {
        match err
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<rustls::Error>())
        {
            Some(tls) => Self::Tls(tls.to_string()),
            None => Self::Io(err.to_string()),
        }
    }
}
