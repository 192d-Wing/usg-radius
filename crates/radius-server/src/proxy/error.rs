//! Proxy error types

use std::net::AddrParseError;
use thiserror::Error;

/// Proxy operation errors
#[derive(Error, Debug)]
pub enum ProxyError {
    /// IO error during network operations
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    /// RADIUS packet encoding/decoding error
    #[error("Packet error: {0}")]
    Packet(#[from] radius_proto::PacketError),

    /// Configuration error
    #[error("Configuration error: {0}")]
    Configuration(String),

    /// Home server not found
    #[error("Home server not found: {0}")]
    HomeServerNotFound(String),

    /// No home servers available in pool
    #[error("No home servers available in pool: {0}")]
    NoServersAvailable(String),

    /// Proxy cache full (too many outstanding requests)
    #[error("Proxy cache full: {0} outstanding requests")]
    CacheFull(usize),

    /// Every RADIUS Identifier on the path to a home server is held by a
    /// request in flight (RFC 2865 §3, RFC 6613 §2.6.5). The request is not
    /// forwarded.
    #[error("no free RADIUS Identifier towards home server {0}")]
    IdentifiersExhausted(String),

    /// Request correlation failed (Proxy-State not found)
    #[error("Request correlation failed: Proxy-State not found")]
    CorrelationFailed,

    /// Proxy loop detected (too many Proxy-State attributes)
    #[error("Proxy loop detected: {0} Proxy-State attributes (limit: {1})")]
    ProxyLoop(usize, usize),

    /// Request timeout
    #[error("Request timeout after {0}s")]
    Timeout(u64),

    /// Max retries exceeded
    #[error("Max retries exceeded: {0} retries")]
    MaxRetriesExceeded(u8),

    /// Invalid response authenticator from home server
    #[error("Invalid response authenticator from home server")]
    InvalidResponseAuthenticator,

    /// A home server's reply carries a Message-Authenticator that does not
    /// verify, is not 16 octets long or occurs more than once (RFC 3579 §3.2)
    #[error("Invalid Message-Authenticator in response from home server")]
    InvalidMessageAuthenticator,

    /// A home server's reply has no Message-Authenticator although it carries
    /// EAP-Message (RFC 3579 §3.1), answers an EAP request over UDP, or comes
    /// from a home server that is required to send one
    #[error(
        "No Message-Authenticator in response from home server (needed for an EAP login, and \
         by require_message_authenticator)"
    )]
    MissingMessageAuthenticator,

    /// A home server answered an Access-Request with a code that is not an
    /// Access-Accept, Access-Reject or Access-Challenge (RFC 2865 §4.2 to §4.4)
    #[error("Unexpected code {0} in response from home server to an Access-Request")]
    UnexpectedResponseCode(u8),

    /// User-Password from the NAS could not be decrypted under the client secret
    #[error("User-Password from NAS could not be decrypted under the client secret: {0}")]
    InvalidUserPassword(String),

    /// Address parse error
    #[error("Address parse error: {0}")]
    AddressParse(#[from] AddrParseError),

    /// Realm not found
    #[error("Realm not found: {0}")]
    RealmNotFound(String),

    /// Invalid realm pattern
    #[error("Invalid realm pattern: {0}")]
    InvalidRealmPattern(String),

    /// The RadSec link to a home server is not connected (RFC 6614 upstream
    /// transport). Nothing is queued: the request stays in the proxy cache
    /// and the retry manager resends it once the link is back, or moves it to
    /// another server of the pool.
    #[error("RadSec link to home server {0} is not connected")]
    LinkDown(String),

    /// The RadSec link's bounded outbound queue is full.
    #[error("RadSec link to home server {0} is busy (outbound queue full)")]
    LinkBusy(String),

    /// TLS setup error for a RadSec home server at startup (certificate, key,
    /// CA bundle, CRL or server name). Display only; never key material.
    #[error("RadSec TLS error: {0}")]
    Tls(String),
}

impl ProxyError {
    /// Whether a home server's reply refused for this reason closes the TCP
    /// connection it was read on (RFC 6613 §2.6.4): a failed or missing
    /// authenticator does, an invalid code need not.
    #[cfg(feature = "tls")]
    pub(crate) fn closes_connection(&self) -> bool {
        matches!(
            self,
            Self::InvalidResponseAuthenticator
                | Self::InvalidMessageAuthenticator
                | Self::MissingMessageAuthenticator
        )
    }
}

/// Result type for proxy operations
pub type ProxyResult<T> = Result<T, ProxyError>;
