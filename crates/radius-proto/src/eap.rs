//! EAP (Extensible Authentication Protocol) Support
//!
//! This module implements EAP protocol structures as defined in RFC 3748
//! and EAP over RADIUS as defined in RFC 3579.
//!
//! # EAP Packet Format
//!
//! ```text
//!  0                   1                   2                   3
//!  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |     Code      |  Identifier   |            Length             |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |     Type      |  Type-Data ...
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! ```

use crate::attributes::{Attribute, AttributeType};
use crate::packet::Packet;
use thiserror::Error;

/// EAP packet code (first byte of EAP packet)
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum EapCode {
    /// Request packet (Code 1)
    Request = 1,
    /// Response packet (Code 2)
    Response = 2,
    /// Success packet (Code 3)
    Success = 3,
    /// Failure packet (Code 4)
    Failure = 4,
}

impl EapCode {
    /// Convert from u8 to EapCode
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            1 => Some(EapCode::Request),
            2 => Some(EapCode::Response),
            3 => Some(EapCode::Success),
            4 => Some(EapCode::Failure),
            _ => None,
        }
    }

    /// Convert to u8
    pub fn as_u8(self) -> u8 {
        self as u8
    }
}

/// EAP method types (RFC 3748 and IANA registry)
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum EapType {
    /// Identity (Type 1) - RFC 3748
    Identity = 1,
    /// Notification (Type 2) - RFC 3748
    Notification = 2,
    /// Nak (Type 3) - RFC 3748
    /// Response only, sent in response to unacceptable authentication type
    Nak = 3,
    /// MD5-Challenge (Type 4) - RFC 3748
    Md5Challenge = 4,
    /// One-Time Password (Type 5) - RFC 2284 (deprecated)
    OneTimePassword = 5,
    /// Generic Token Card (Type 6) - RFC 2284 (deprecated)
    GenericTokenCard = 6,
    /// EAP-TLS (Type 13) - RFC 5216
    Tls = 13,
    /// EAP-TTLS (Type 21) - RFC 5281
    Ttls = 21,
    /// PEAP (Type 25) - draft-josefsson-pppext-eap-tls-eap
    Peap = 25,
    /// EAP-MSCHAPv2 (Type 26) - draft-kamath-pppext-eap-mschapv2
    MsChapV2 = 26,
    /// EAP-TEAP (Type 55) - RFC 9930 (formerly RFC 7170)
    Teap = 55,
}

impl EapType {
    /// Convert from u8 to EapType
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            1 => Some(EapType::Identity),
            2 => Some(EapType::Notification),
            3 => Some(EapType::Nak),
            4 => Some(EapType::Md5Challenge),
            5 => Some(EapType::OneTimePassword),
            6 => Some(EapType::GenericTokenCard),
            13 => Some(EapType::Tls),
            21 => Some(EapType::Ttls),
            25 => Some(EapType::Peap),
            26 => Some(EapType::MsChapV2),
            55 => Some(EapType::Teap),
            _ => None,
        }
    }

    /// Convert to u8
    pub fn as_u8(self) -> u8 {
        self as u8
    }
}

/// EAP packet structure
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EapPacket {
    /// EAP code (Request, Response, Success, Failure)
    pub code: EapCode,
    /// Identifier for matching requests and responses (0-255)
    pub identifier: u8,
    /// EAP type (only present for Request/Response)
    pub eap_type: Option<EapType>,
    /// Type-specific data
    pub data: Vec<u8>,
}

impl EapPacket {
    /// Create a new EAP packet
    pub fn new(code: EapCode, identifier: u8, eap_type: Option<EapType>, data: Vec<u8>) -> Self {
        EapPacket {
            code,
            identifier,
            eap_type,
            data,
        }
    }

    /// Create an EAP Identity Request
    pub fn identity_request(identifier: u8, message: &str) -> Self {
        EapPacket {
            code: EapCode::Request,
            identifier,
            eap_type: Some(EapType::Identity),
            data: message.as_bytes().to_vec(),
        }
    }

    /// Create an EAP Identity Response
    pub fn identity_response(identifier: u8, identity: &str) -> Self {
        EapPacket {
            code: EapCode::Response,
            identifier,
            eap_type: Some(EapType::Identity),
            data: identity.as_bytes().to_vec(),
        }
    }

    /// Create an EAP Success packet
    pub fn success(identifier: u8) -> Self {
        EapPacket {
            code: EapCode::Success,
            identifier,
            eap_type: None,
            data: Vec::new(),
        }
    }

    /// Create an EAP Failure packet
    pub fn failure(identifier: u8) -> Self {
        EapPacket {
            code: EapCode::Failure,
            identifier,
            eap_type: None,
            data: Vec::new(),
        }
    }

    /// Parse EAP packet from bytes
    ///
    /// # Packet Format
    /// - Code (1 byte)
    /// - Identifier (1 byte)
    /// - Length (2 bytes, network byte order)
    /// - Type (1 byte, only for Request/Response)
    /// - Type-Data (variable length)
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, EapError> {
        if bytes.len() < 4 {
            return Err(EapError::PacketTooShort {
                expected: 4,
                actual: bytes.len(),
            });
        }

        // Parse header
        let code = EapCode::from_u8(bytes[0]).ok_or(EapError::InvalidCode(bytes[0]))?;
        let identifier = bytes[1];
        let length = u16::from_be_bytes([bytes[2], bytes[3]]) as usize;

        // Validate length
        if length < 4 {
            return Err(EapError::InvalidLength(length));
        }
        if bytes.len() < length {
            return Err(EapError::PacketTooShort {
                expected: length,
                actual: bytes.len(),
            });
        }

        // Parse type and data based on code
        let (eap_type, data) = match code {
            EapCode::Request | EapCode::Response => {
                if length < 5 {
                    return Err(EapError::InvalidLength(length));
                }
                let type_byte = bytes[4];
                let eap_type = EapType::from_u8(type_byte);
                let data = bytes[5..length].to_vec();
                (eap_type, data)
            }
            EapCode::Success | EapCode::Failure => {
                // Success and Failure packets have no Type field
                (None, Vec::new())
            }
        };

        Ok(EapPacket {
            code,
            identifier,
            eap_type,
            data,
        })
    }

    /// Encode EAP packet to bytes
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();

        // Add code and identifier
        bytes.push(self.code.as_u8());
        bytes.push(self.identifier);

        // Calculate length
        let length = match self.code {
            EapCode::Request | EapCode::Response => {
                4 + 1 + self.data.len() // header + type + data
            }
            EapCode::Success | EapCode::Failure => {
                4 // header only
            }
        };

        // Add length (network byte order)
        bytes.extend_from_slice(&(length as u16).to_be_bytes());

        // Add type and data for Request/Response
        if let Some(eap_type) = self.eap_type {
            bytes.push(eap_type.as_u8());
            bytes.extend_from_slice(&self.data);
        }

        bytes
    }

    /// Get the total length of the packet
    pub fn length(&self) -> usize {
        match self.code {
            EapCode::Request | EapCode::Response => 4 + 1 + self.data.len(),
            EapCode::Success | EapCode::Failure => 4,
        }
    }
}

/// EAP-related errors
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum EapError {
    #[error("Packet too short: expected at least {expected} bytes, got {actual}")]
    PacketTooShort { expected: usize, actual: usize },

    #[error("Invalid EAP code: {0}")]
    InvalidCode(u8),

    #[error("Invalid packet length: {0}")]
    InvalidLength(usize),

    #[error("Unknown EAP type: {0}")]
    UnknownType(u8),

    #[error("Fragmentation not supported")]
    FragmentationNotSupported,

    #[error("EAP session not found")]
    SessionNotFound,

    #[error("Invalid state for operation")]
    InvalidState,

    #[error("Authentication failed")]
    AuthenticationFailed,

    #[error("Invalid challenge length: {0}")]
    InvalidChallengeLength(usize),

    #[error("Invalid response format")]
    InvalidResponseFormat,

    /// A per-conversation bound on EAP-TEAP Phase 2 state was exceeded
    /// (number of Phase 2 messages). The conversation fails closed.
    #[error("EAP-TEAP Phase 2 limit exceeded: {0}")]
    Phase2LimitExceeded(&'static str),

    #[error("Encoding error: {0}")]
    EncodingError(String),

    #[cfg(feature = "tls")]
    #[error("TLS error: {0}")]
    TlsError(String),

    /// The peer's ClientHello led to TLS 1.2 without the
    /// `extended_master_secret` extension (RFC 7627 §5.1). EAP keys must not
    /// be exported from such a session (§5.4), so the handshake was refused.
    #[cfg(feature = "tls")]
    #[error("TLS 1.2 without Extended Master Secret (RFC 7627) refused")]
    ExtendedMasterSecretRequired,

    #[cfg(feature = "tls")]
    #[error("Certificate error: {0}")]
    CertificateError(String),

    #[cfg(feature = "tls")]
    #[error("IO error: {0}")]
    IoError(String),
}

/// EAP-MD5 Challenge implementation (RFC 3748 Section 5.4)
///
/// EAP-MD5 provides a simple challenge-response authentication using MD5 hash.
/// It is primarily useful for testing and simple deployments.
///
/// Security Note: EAP-MD5 does not provide mutual authentication or key derivation,
/// and should not be used in production wireless environments. It's included here
/// for testing and compatibility with legacy systems.
pub mod eap_md5 {
    use super::*;

    /// EAP-MD5 Challenge value size (typically 16 bytes)
    pub const MD5_CHALLENGE_SIZE: usize = 16;

    /// EAP-MD5 Response value size (16 bytes MD5 hash)
    pub const MD5_RESPONSE_SIZE: usize = 16;

    /// Create an EAP-MD5 Challenge request
    ///
    /// # Arguments
    /// * `identifier` - EAP packet identifier
    /// * `challenge` - Challenge bytes (typically 16 bytes random)
    /// * `message` - Optional message to include after challenge
    ///
    /// # Format
    /// ```text
    /// 0                   1                   2                   3
    /// 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
    /// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    /// | Value-Size    | Value (Challenge) ...
    /// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    /// | Name (optional) ...
    /// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    /// ```
    pub fn create_challenge(identifier: u8, challenge: &[u8], message: &str) -> EapPacket {
        let mut data = Vec::new();
        data.push(challenge.len() as u8); // Value-Size
        data.extend_from_slice(challenge); // Challenge value
        data.extend_from_slice(message.as_bytes()); // Optional name/message

        EapPacket::new(
            EapCode::Request,
            identifier,
            Some(EapType::Md5Challenge),
            data,
        )
    }

    /// Parse an EAP-MD5 Challenge from packet data
    ///
    /// Returns (challenge_bytes, optional_message)
    pub fn parse_challenge(packet: &EapPacket) -> Result<(Vec<u8>, String), EapError> {
        if packet.eap_type != Some(EapType::Md5Challenge) {
            return Err(EapError::InvalidResponseFormat);
        }

        if packet.data.is_empty() {
            return Err(EapError::InvalidChallengeLength(0));
        }

        let value_size = packet.data[0] as usize;
        if packet.data.len() < 1 + value_size {
            return Err(EapError::InvalidChallengeLength(packet.data.len()));
        }

        let challenge = packet.data[1..1 + value_size].to_vec();
        let message = if packet.data.len() > 1 + value_size {
            String::from_utf8_lossy(&packet.data[1 + value_size..]).to_string()
        } else {
            String::new()
        };

        Ok((challenge, message))
    }

    /// Create an EAP-MD5 Response
    ///
    /// # Arguments
    /// * `identifier` - EAP packet identifier (must match challenge)
    /// * `response_hash` - MD5 hash of (identifier + password + challenge)
    /// * `name` - Optional name/identity
    pub fn create_response(identifier: u8, response_hash: &[u8; 16], name: &str) -> EapPacket {
        let mut data = Vec::new();
        data.push(MD5_RESPONSE_SIZE as u8); // Value-Size
        data.extend_from_slice(response_hash); // MD5 hash
        data.extend_from_slice(name.as_bytes()); // Optional name

        EapPacket::new(
            EapCode::Response,
            identifier,
            Some(EapType::Md5Challenge),
            data,
        )
    }

    /// Parse an EAP-MD5 Response from packet data
    ///
    /// Returns (response_hash, optional_name)
    pub fn parse_response(packet: &EapPacket) -> Result<([u8; 16], String), EapError> {
        if packet.eap_type != Some(EapType::Md5Challenge) {
            return Err(EapError::InvalidResponseFormat);
        }

        if packet.data.is_empty() {
            return Err(EapError::InvalidChallengeLength(0));
        }

        let value_size = packet.data[0] as usize;
        if value_size != MD5_RESPONSE_SIZE {
            return Err(EapError::InvalidChallengeLength(value_size));
        }

        if packet.data.len() < 1 + MD5_RESPONSE_SIZE {
            return Err(EapError::PacketTooShort {
                expected: 1 + MD5_RESPONSE_SIZE,
                actual: packet.data.len(),
            });
        }

        let mut response_hash = [0u8; 16];
        response_hash.copy_from_slice(&packet.data[1..1 + MD5_RESPONSE_SIZE]);

        let name = if packet.data.len() > 1 + MD5_RESPONSE_SIZE {
            String::from_utf8_lossy(&packet.data[1 + MD5_RESPONSE_SIZE..]).to_string()
        } else {
            String::new()
        };

        Ok((response_hash, name))
    }

    /// Compute the expected EAP-MD5 response hash
    ///
    /// Hash = MD5(identifier + password + challenge)
    ///
    /// # Arguments
    /// * `identifier` - EAP packet identifier
    /// * `password` - User's password (plain text)
    /// * `challenge` - Challenge bytes from the request
    pub fn compute_response_hash(identifier: u8, password: &str, challenge: &[u8]) -> [u8; 16] {
        // Holds the password: wiped on drop, sized once so it never
        // reallocates.
        let mut data =
            zeroize::Zeroizing::new(Vec::with_capacity(1 + password.len() + challenge.len()));
        data.push(identifier);
        data.extend_from_slice(password.as_bytes());
        data.extend_from_slice(challenge);

        let digest = md5::compute(data.as_slice());
        let mut hash = [0u8; 16];
        hash.copy_from_slice(&digest.0);
        hash
    }

    /// Verify an EAP-MD5 response
    ///
    /// Returns true if the response hash matches the expected hash
    pub fn verify_response(
        identifier: u8,
        password: &str,
        challenge: &[u8],
        response_hash: &[u8; 16],
    ) -> bool {
        let expected = compute_response_hash(identifier, password, challenge);
        crate::auth::constant_time_eq(&expected, response_hash)
    }
}

/// EAP-TLS implementation (RFC 5216)
///
/// EAP-TLS provides certificate-based mutual authentication using TLS.
/// It is one of the most secure EAP methods and is widely used in enterprise
/// wireless networks (802.1X/WPA-Enterprise).
///
/// # Features
/// - Mutual authentication using X.509 certificates
/// - Strong cryptographic protection
/// - Master Session Key (MSK) and Extended MSK (EMSK) derivation
/// - Support for fragmentation and reassembly
///
/// # Security
/// EAP-TLS provides:
/// - Mutual authentication (both client and server authenticate)
/// - Perfect forward secrecy (with appropriate cipher suites)
/// - Protection against man-in-the-middle attacks
/// - Key derivation for wireless encryption
#[cfg(feature = "tls")]
pub mod eap_tls {
    use super::*;
    #[cfg(feature = "tls")]
    use crate::pem::PemError;
    use sha2::Sha256;
    use zeroize::Zeroizing;

    pub use super::peer_identity::{
        AnonymousPeerIdentity, AuthenticatedPeerId, MatchedBy, NoMatchReason, OuterIdentity,
        PeerIdentity, PeerIdentityError, classify_outer_identity, mailbox_realm,
        match_anonymous_peer_identity, match_peer_identity,
    };
    pub use super::tls_identity_verifier::{
        PeerIdentityCheck, TlsIdentityBindingVerifier, TlsIdentityRule,
    };
    pub use super::tls_sessions::AcceptedSession;
    use super::tls_sessions::{
        ConversationSessions, EapSessionCache, ResumptionChecks, TEAP_RESUMES_TLS12,
    };

    /// EAP-TLS flags (first byte of Type-Data)
    ///
    /// ```text
    ///  0 1 2 3 4 5 6 7
    /// +-+-+-+-+-+-+-+-+
    /// |L M S R R R R R|
    /// +-+-+-+-+-+-+-+-+
    /// ```
    ///
    /// - L (Length included) = 0x80
    /// - M (More fragments) = 0x40
    /// - S (Start) = 0x20
    /// - R (Reserved) = Must be zero
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct TlsFlags(u8);

    impl TlsFlags {
        /// Length included flag (L bit)
        pub const LENGTH_INCLUDED: u8 = 0x80;
        /// More fragments flag (M bit)
        pub const MORE_FRAGMENTS: u8 = 0x40;
        /// EAP-TLS start flag (S bit)
        pub const START: u8 = 0x20;

        /// Create new TLS flags
        pub fn new(length_included: bool, more_fragments: bool, start: bool) -> Self {
            let mut flags = 0u8;
            if length_included {
                flags |= Self::LENGTH_INCLUDED;
            }
            if more_fragments {
                flags |= Self::MORE_FRAGMENTS;
            }
            if start {
                flags |= Self::START;
            }
            TlsFlags(flags)
        }

        /// Create from raw byte
        pub fn from_u8(value: u8) -> Self {
            TlsFlags(value & 0xE0) // Mask reserved bits
        }

        /// Get raw byte value
        pub fn as_u8(self) -> u8 {
            self.0
        }

        /// Check if Length included flag is set
        pub fn length_included(self) -> bool {
            (self.0 & Self::LENGTH_INCLUDED) != 0
        }

        /// Check if More fragments flag is set
        pub fn more_fragments(self) -> bool {
            (self.0 & Self::MORE_FRAGMENTS) != 0
        }

        /// Check if Start flag is set
        pub fn start(self) -> bool {
            (self.0 & Self::START) != 0
        }
    }

    /// EAP-TLS packet structure
    ///
    /// ```text
    ///  0                   1                   2                   3
    ///  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
    /// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    /// |     Flags     |               TLS Message Length              |
    /// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    /// |                       TLS Data...
    /// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    /// ```
    ///
    /// - Flags: TLS flags (L, M, S bits)
    /// - TLS Message Length: Total length of TLS message (only if L flag set)
    /// - TLS Data: TLS record(s)
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct EapTlsPacket {
        /// TLS flags
        pub flags: TlsFlags,
        /// Total TLS message length (present if L flag is set)
        pub tls_message_length: Option<u32>,
        /// TLS record data
        pub tls_data: Vec<u8>,
    }

    impl EapTlsPacket {
        /// Maximum TLS record size (RFC 5216 recommends 16384 bytes)
        pub const MAX_RECORD_SIZE: usize = 16384;

        /// Create a new EAP-TLS packet
        pub fn new(flags: TlsFlags, tls_message_length: Option<u32>, tls_data: Vec<u8>) -> Self {
            EapTlsPacket {
                flags,
                tls_message_length,
                tls_data,
            }
        }

        /// Create an EAP-TLS Start packet
        pub fn start() -> Self {
            EapTlsPacket {
                flags: TlsFlags::new(false, false, true),
                tls_message_length: None,
                tls_data: Vec::new(),
            }
        }

        /// Parse EAP-TLS packet from EAP packet data
        pub fn from_eap_data(data: &[u8]) -> Result<Self, EapError> {
            if data.is_empty() {
                return Err(EapError::PacketTooShort {
                    expected: 1,
                    actual: 0,
                });
            }

            let flags = TlsFlags::from_u8(data[0]);
            let mut offset = 1;

            // Parse TLS message length if L flag is set
            let tls_message_length = if flags.length_included() {
                if data.len() < 5 {
                    return Err(EapError::PacketTooShort {
                        expected: 5,
                        actual: data.len(),
                    });
                }
                let length = u32::from_be_bytes([data[1], data[2], data[3], data[4]]);
                offset = 5;
                Some(length)
            } else {
                None
            };

            // Extract TLS data
            let tls_data = if offset < data.len() {
                data[offset..].to_vec()
            } else {
                Vec::new()
            };

            Ok(EapTlsPacket {
                flags,
                tls_message_length,
                tls_data,
            })
        }

        /// Whether this is an acknowledgement: no TLS data, none announced,
        /// and neither M nor S. RFC 5216 §2.1.5 (fragments) and RFC 9190
        /// §2.1.1 (the last Response before EAP-Success) call it an
        /// EAP-Response of the method's Type "with no data".
        pub fn is_acknowledgement(&self) -> bool {
            self.tls_data.is_empty()
                && self.tls_message_length.unwrap_or(0) == 0
                && !self.flags.more_fragments()
                && !self.flags.start()
        }

        /// Convert to EAP packet data
        pub fn to_eap_data(&self) -> Vec<u8> {
            let mut data = Vec::new();
            data.push(self.flags.as_u8());

            if let Some(length) = self.tls_message_length {
                data.extend_from_slice(&length.to_be_bytes());
            }

            data.extend_from_slice(&self.tls_data);
            data
        }

        /// Create an EAP Request with this TLS packet
        pub fn to_eap_request(&self, identifier: u8) -> EapPacket {
            EapPacket::new(
                EapCode::Request,
                identifier,
                Some(EapType::Tls),
                self.to_eap_data(),
            )
        }

        /// Create an EAP Response with this TLS packet
        pub fn to_eap_response(&self, identifier: u8) -> EapPacket {
            EapPacket::new(
                EapCode::Response,
                identifier,
                Some(EapType::Tls),
                self.to_eap_data(),
            )
        }
    }

    /// TLS handshake state for EAP-TLS
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum TlsHandshakeState {
        /// Initial state - waiting for start
        Initial,
        /// Start message sent/received
        Started,
        /// TLS handshake in progress
        Handshaking,
        /// Certificate exchange in progress
        CertificateExchange,
        /// Key exchange in progress
        KeyExchange,
        /// Handshake complete
        Complete,
        /// Handshake failed
        Failed,
    }

    /// Fragment assembler for EAP-TLS
    ///
    /// Handles reassembly of fragmented TLS messages
    #[derive(Debug, Clone)]
    pub struct TlsFragmentAssembler {
        /// Expected total length (from L flag)
        expected_length: Option<u32>,
        /// Accumulated fragments
        fragments: Vec<u8>,
    }

    impl TlsFragmentAssembler {
        /// Upper bound on a reassembled inbound TLS message (the RFC 5216 §3.1
        /// TLS Message Length and the sum of the fragments). The peer is
        /// unauthenticated while it fragments, so the buffer must be bounded;
        /// 64 KiB holds any realistic certificate chain (FreeRADIUS caps the
        /// same buffer at 16 KiB).
        pub const MAX_MESSAGE_LENGTH: usize = 64 * 1024;

        /// Create a new assembler
        pub fn new() -> Self {
            TlsFragmentAssembler {
                expected_length: None,
                fragments: Vec::new(),
            }
        }

        /// Add a fragment
        ///
        /// Returns Some(complete_data) when all fragments are received. Any
        /// error resets the assembler and must end the EAP conversation
        /// (RFC 5216 §2.1.5 / §3.1, fail closed):
        /// - the first fragment of a fragmented message must carry L and a
        ///   non-zero TLS Message Length no larger than [`Self::MAX_MESSAGE_LENGTH`];
        ///   an empty, unfragmented packet (an ACK) may carry L with length 0;
        /// - a fragment may not carry the message past the announced length;
        /// - a fragment with M set must carry data (otherwise the peer could
        ///   hold the session open with ACK round trips that never progress).
        pub fn add_fragment(&mut self, packet: &EapTlsPacket) -> Result<Option<Vec<u8>>, EapError> {
            self.check_fragment(packet).inspect_err(|_| self.reset())?;

            // Set expected length from first packet with L flag
            if packet.flags.length_included() && self.expected_length.is_none() {
                self.expected_length = packet.tls_message_length;
            }

            // Append fragment data
            self.fragments.extend_from_slice(&packet.tls_data);

            // Check if we have all fragments
            if !packet.flags.more_fragments() {
                // Validate length if it was specified
                if let Some(expected) = self.expected_length
                    && self.fragments.len() != expected as usize
                {
                    let got = self.fragments.len();
                    self.reset();
                    return Err(EapError::InvalidLength(got));
                }

                // Take the assembled message and reset for the next inbound
                // exchange. Without clearing here, subsequent EAP-TLS rounds
                // would prepend the previous handshake message to fresh data
                // and confuse the TLS state machine
                // (e.g., rustls would see two stacked ClientHellos).
                let complete = std::mem::take(&mut self.fragments);
                self.expected_length = None;
                Ok(Some(complete))
            } else {
                Ok(None)
            }
        }

        /// Validate a fragment against the RFC 5216 §2.1.5 / §3.1 framing rules
        /// and the reassembly bound before any byte of it is buffered.
        fn check_fragment(&self, packet: &EapTlsPacket) -> Result<(), EapError> {
            let first = self.fragments.is_empty() && self.expected_length.is_none();
            if packet.flags.more_fragments() && packet.tls_data.is_empty() {
                return Err(EapError::InvalidLength(0));
            }
            if first && packet.flags.more_fragments() && !packet.flags.length_included() {
                // RFC 5216 §3.1: L MUST be set on the first fragment of a
                // fragmented message. Without it nothing bounds the buffer.
                return Err(EapError::InvalidLength(0));
            }
            if packet.flags.length_included() {
                let announced = packet.tls_message_length.unwrap_or(0) as usize;
                // RFC 9190 §2.1.9: unfragmented messages MUST be accepted with
                // and without L, so an empty one may announce length 0.
                let empty_message = !packet.flags.more_fragments() && packet.tls_data.is_empty();
                if (announced == 0 && !empty_message) || announced > Self::MAX_MESSAGE_LENGTH {
                    return Err(EapError::InvalidLength(announced));
                }
            }
            let limit = match self.expected_length {
                Some(expected) => expected as usize,
                None if first && packet.flags.length_included() => {
                    packet.tls_message_length.unwrap_or(0) as usize
                }
                None => Self::MAX_MESSAGE_LENGTH,
            };
            let total = self.fragments.len() + packet.tls_data.len();
            if total > limit {
                return Err(EapError::InvalidLength(total));
            }
            Ok(())
        }

        /// Whether some, but not all, fragments of a message have arrived.
        pub fn is_partial(&self) -> bool {
            self.expected_length.is_some() || !self.fragments.is_empty()
        }

        /// Reset the assembler
        pub fn reset(&mut self) {
            self.expected_length = None;
            self.fragments.clear();
        }
    }

    impl Default for TlsFragmentAssembler {
        fn default() -> Self {
            Self::new()
        }
    }

    /// When the L flag (and the four-octet TLS Message Length) goes on the
    /// first packet of an outbound TLS message.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub enum LengthFlagPolicy {
        /// L on the first packet of every message, fragmented or not. RFC
        /// 9190 §2.1.9 forbids this for EAP-TLS and RFC 7170 §3.7 for
        /// EAP-TEAP; the server never uses it. It is kept for library users
        /// with a peer that needs L on every message.
        Always,
        /// L only on the first fragment of a message that is actually split.
        /// RFC 9190 §2.1.9 (EAP-TLS): "Implementations MUST NOT set the L bit
        /// in unfragmented messages". RFC 7170 §3.7 (EAP-TEAP): L "MUST be
        /// set for the first fragment of a fragmented TLS message or set of
        /// messages. It MUST NOT be present for any other message."
        #[default]
        FragmentedOnly,
    }

    /// Fragment a large TLS message into EAP-TLS packets, with the L flag on
    /// the first fragment of a fragmented message only
    /// ([`LengthFlagPolicy::FragmentedOnly`], RFC 9190 §2.1.9).
    ///
    /// # Arguments
    /// * `tls_data` - Complete TLS message to fragment
    /// * `max_fragment_size` - Maximum EAP-TLS Type-Data of each packet: the
    ///   EAP MTU less the 5-octet EAP header (1015 for an EAP MTU of 1020)
    ///
    /// # Returns
    /// Vector of EAP-TLS packets
    pub fn fragment_tls_message(tls_data: &[u8], max_fragment_size: usize) -> Vec<EapTlsPacket> {
        fragment_tls_message_with(tls_data, max_fragment_size, LengthFlagPolicy::default())
    }

    /// [`fragment_tls_message`] with an explicit [`LengthFlagPolicy`].
    ///
    /// Under [`LengthFlagPolicy::FragmentedOnly`] a message that fits in one
    /// packet (at most `max_fragment_size - 1` octets after the flags byte)
    /// is sent without L and without a TLS Message Length; a message that
    /// needs more than one packet carries L and the length on its first
    /// fragment only, exactly as under [`LengthFlagPolicy::Always`].
    ///
    /// A `max_fragment_size` with no room for data (5 or less with a length
    /// field, 1 or less without) is exceeded: each packet carries one octet.
    pub fn fragment_tls_message_with(
        tls_data: &[u8],
        max_fragment_size: usize,
        policy: LengthFlagPolicy,
    ) -> Vec<EapTlsPacket> {
        let mut packets = Vec::new();
        let total_length = tls_data.len() as u32;
        let mut offset = 0;

        // Every fragment carries at least one octet, or the loop would not end.
        let subsequent_fragment_size = max_fragment_size.saturating_sub(1).max(1);
        // Does the first packet carry L and the four-octet length field?
        let length_on_first = match policy {
            LengthFlagPolicy::Always => true,
            LengthFlagPolicy::FragmentedOnly => tls_data.len() > subsequent_fragment_size,
        };
        // Account for flags byte (1) and, when present, length field (4) in
        // the first packet
        let first_fragment_size = if length_on_first {
            max_fragment_size.saturating_sub(5).max(1)
        } else {
            subsequent_fragment_size
        };

        while offset < tls_data.len() {
            let is_first = offset == 0;
            let remaining = tls_data.len() - offset;
            let fragment_size = if is_first {
                first_fragment_size.min(remaining)
            } else {
                subsequent_fragment_size.min(remaining)
            };

            let more_fragments = offset + fragment_size < tls_data.len();
            let fragment_data = tls_data[offset..offset + fragment_size].to_vec();

            let packet = if is_first && length_on_first {
                // First packet has L flag and total length
                EapTlsPacket::new(
                    TlsFlags::new(true, more_fragments, false),
                    Some(total_length),
                    fragment_data,
                )
            } else {
                // Subsequent packets only have M flag if more fragments follow
                EapTlsPacket::new(
                    TlsFlags::new(false, more_fragments, false),
                    None,
                    fragment_data,
                )
            };

            packets.push(packet);
            offset += fragment_size;
        }

        packets
    }

    /// Derive MSK and EMSK from TLS master secret (RFC 5216 Section 2.3)
    ///
    /// ```text
    /// MSK  = First 64 octets of TLS-PRF(master_secret, "client EAP encryption",
    ///                                   client_random + server_random)
    /// EMSK = Next 64 octets of TLS-PRF(...)
    /// ```
    ///
    /// # Arguments
    /// * `master_secret` - TLS master secret (48 bytes)
    /// * `client_random` - Client random from TLS handshake (32 bytes)
    /// * `server_random` - Server random from TLS handshake (32 bytes)
    ///
    /// # Returns
    /// (MSK, EMSK) - Each is 64 bytes, wiped on drop
    pub fn derive_keys(
        master_secret: &[u8],
        client_random: &[u8],
        server_random: &[u8],
    ) -> (Zeroizing<[u8; 64]>, Zeroizing<[u8; 64]>) {
        // Label for key derivation
        let label = b"client EAP encryption";

        // Seed = client_random + server_random
        let mut seed = Vec::new();
        seed.extend_from_slice(client_random);
        seed.extend_from_slice(server_random);

        // Generate 128 bytes using PRF (64 for MSK, 64 for EMSK)
        let key_material = tls_prf_sha256(master_secret, label, &seed, 128);

        // Split into MSK and EMSK
        let mut msk = Zeroizing::new([0u8; 64]);
        let mut emsk = Zeroizing::new([0u8; 64]);
        msk.copy_from_slice(&key_material[0..64]);
        emsk.copy_from_slice(&key_material[64..128]);

        (msk, emsk)
    }

    /// TLS 1.2 PRF using SHA-256
    ///
    /// PRF(secret, label, seed) = P_SHA256(secret, label + seed)
    fn tls_prf_sha256(
        secret: &[u8],
        label: &[u8],
        seed: &[u8],
        output_len: usize,
    ) -> Zeroizing<Vec<u8>> {
        use hmac::digest::FixedOutput;
        use hmac::{Hmac, KeyInit, Mac};
        type HmacSha256 = Hmac<Sha256>;

        const HASH_LENGTH: usize = 32;

        // Combine label and seed
        let mut label_seed = Vec::with_capacity(label.len() + seed.len());
        label_seed.extend_from_slice(label);
        label_seed.extend_from_slice(seed);

        // P_hash implementation. The output holds the keys: sized for whole
        // blocks up front so that it never reallocates.
        let mut output = Zeroizing::new(Vec::with_capacity(output_len + HASH_LENGTH));
        let mut a = Zeroizing::new([0u8; HASH_LENGTH]);
        let mut block = Zeroizing::new([0u8; HASH_LENGTH]);
        let mut first = true;

        while output.len() < output_len {
            // A(i) = HMAC(secret, A(i-1)), A(0) = label + seed
            let mut mac =
                HmacSha256::new_from_slice(secret).expect("HMAC can take key of any size");
            mac.update(if first {
                label_seed.as_slice()
            } else {
                a.as_slice()
            });
            first = false;
            mac.finalize_into((&mut *a).into());

            // HMAC(secret, A(i) + seed)
            let mut mac =
                HmacSha256::new_from_slice(secret).expect("HMAC can take key of any size");
            mac.update(a.as_slice());
            mac.update(&label_seed);
            mac.finalize_into((&mut *block).into());

            output.extend_from_slice(block.as_slice());
        }

        output.truncate(output_len);
        output
    }

    /// EAP-TLS session context
    ///
    /// Manages the TLS handshake state and buffering for a single EAP-TLS session
    pub struct EapTlsContext {
        /// Current handshake state
        pub handshake_state: TlsHandshakeState,
        /// Fragment assembler for incoming TLS messages
        pub assembler: TlsFragmentAssembler,
        /// Outgoing fragments waiting to be sent
        pub outgoing_fragments: Vec<EapTlsPacket>,
        /// Current fragment index being sent
        pub current_fragment_index: usize,
        /// Where the L flag goes on outbound messages (see
        /// [`LengthFlagPolicy`]). EAP-TLS and EAP-TEAP both use the default,
        /// [`LengthFlagPolicy::FragmentedOnly`].
        pub length_flag_policy: LengthFlagPolicy,
        /// Client random from TLS handshake (for key derivation)
        pub client_random: Option<[u8; 32]>,
        /// Server random from TLS handshake (for key derivation)
        pub server_random: Option<[u8; 32]>,
        /// TLS master secret (for key derivation)
        pub master_secret: Option<Zeroizing<Vec<u8>>>,
        /// Derived MSK (Master Session Key)
        pub msk: Option<Zeroizing<[u8; 64]>>,
        /// Derived EMSK (Extended Master Session Key)
        pub emsk: Option<Zeroizing<[u8; 64]>>,
    }

    impl std::fmt::Debug for EapTlsContext {
        /// Never print key material: the master secret, MSK and EMSK appear
        /// as lengths only.
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("EapTlsContext")
                .field("handshake_state", &self.handshake_state)
                .field("assembler", &self.assembler)
                .field("outgoing_fragments", &self.outgoing_fragments.len())
                .field("current_fragment_index", &self.current_fragment_index)
                .field("length_flag_policy", &self.length_flag_policy)
                .field("client_random", &self.client_random.is_some())
                .field("server_random", &self.server_random.is_some())
                .field(
                    "master_secret_len",
                    &self.master_secret.as_ref().map_or(0, |s| s.len()),
                )
                .field("msk_len", &self.msk.as_ref().map_or(0, |k| k.len()))
                .field("emsk_len", &self.emsk.as_ref().map_or(0, |k| k.len()))
                .finish()
        }
    }

    impl EapTlsContext {
        /// Create a new EAP-TLS context
        pub fn new() -> Self {
            EapTlsContext {
                handshake_state: TlsHandshakeState::Initial,
                assembler: TlsFragmentAssembler::new(),
                outgoing_fragments: Vec::new(),
                current_fragment_index: 0,
                length_flag_policy: LengthFlagPolicy::default(),
                client_random: None,
                server_random: None,
                master_secret: None,
                msk: None,
                emsk: None,
            }
        }

        /// Reset the context to initial state
        pub fn reset(&mut self) {
            self.handshake_state = TlsHandshakeState::Initial;
            self.assembler.reset();
            self.outgoing_fragments.clear();
            self.current_fragment_index = 0;
            self.client_random = None;
            self.server_random = None;
            self.master_secret = None;
            self.msk = None;
            self.emsk = None;
        }

        /// Check if there are more outgoing fragments to send
        pub fn has_pending_fragments(&self) -> bool {
            self.current_fragment_index < self.outgoing_fragments.len()
        }

        /// Get the next outgoing fragment
        pub fn get_next_fragment(&mut self) -> Option<&EapTlsPacket> {
            if self.has_pending_fragments() {
                let fragment = &self.outgoing_fragments[self.current_fragment_index];
                self.current_fragment_index += 1;
                Some(fragment)
            } else {
                None
            }
        }

        /// Queue TLS data for sending, fragmenting if necessary (L flag per
        /// [`Self::length_flag_policy`]).
        pub fn queue_tls_data(&mut self, tls_data: Vec<u8>, max_fragment_size: usize) {
            self.outgoing_fragments =
                fragment_tls_message_with(&tls_data, max_fragment_size, self.length_flag_policy);
            self.current_fragment_index = 0;
        }

        /// Process an incoming EAP-TLS packet
        ///
        /// Returns Some(complete_tls_data) when all fragments are received
        pub fn process_incoming(
            &mut self,
            packet: &EapTlsPacket,
        ) -> Result<Option<Vec<u8>>, EapError> {
            // Handle Start packet
            if packet.flags.start() {
                self.handshake_state = TlsHandshakeState::Started;
                self.assembler.reset();
                return Ok(None);
            }

            // Reassemble fragments
            self.assembler.add_fragment(packet)
        }

        /// Derive and store MSK/EMSK from TLS handshake
        pub fn derive_session_keys(&mut self) -> Result<(), EapError> {
            let master_secret = self.master_secret.as_ref().ok_or(EapError::InvalidState)?;
            let client_random = self.client_random.as_ref().ok_or(EapError::InvalidState)?;
            let server_random = self.server_random.as_ref().ok_or(EapError::InvalidState)?;

            let (msk, emsk) = derive_keys(master_secret, client_random, server_random);
            self.msk = Some(msk);
            self.emsk = Some(emsk);

            Ok(())
        }

        /// Get the derived MSK (for RADIUS MS-MPPE keys)
        pub fn get_msk(&self) -> Option<&[u8; 64]> {
            self.msk.as_deref()
        }

        /// Get the derived EMSK
        pub fn get_emsk(&self) -> Option<&[u8; 64]> {
            self.emsk.as_deref()
        }
    }

    impl Default for EapTlsContext {
        fn default() -> Self {
            Self::new()
        }
    }

    /// Certificate configuration for EAP-TLS server
    #[cfg(feature = "tls")]
    #[derive(Debug, Clone)]
    pub struct TlsCertificateConfig {
        /// Server certificate chain (PEM format)
        pub server_cert_path: String,
        /// Server private key (PEM format)
        pub server_key_path: String,
        /// CA certificate for client verification (optional, PEM format)
        pub ca_cert_path: Option<String>,
        /// Require client certificate (mutual TLS)
        pub require_client_cert: bool,
    }

    impl TlsCertificateConfig {
        /// Create a new certificate configuration
        pub fn new(
            server_cert_path: String,
            server_key_path: String,
            ca_cert_path: Option<String>,
            require_client_cert: bool,
        ) -> Self {
            TlsCertificateConfig {
                server_cert_path,
                server_key_path,
                ca_cert_path,
                require_client_cert,
            }
        }

        /// Create a simple configuration (server cert only, no client verification)
        pub fn simple(server_cert_path: String, server_key_path: String) -> Self {
            TlsCertificateConfig {
                server_cert_path,
                server_key_path,
                ca_cert_path: None,
                require_client_cert: false,
            }
        }
    }

    /// Load certificates from PEM file
    ///
    /// Loads X.509 certificates from a PEM-encoded file.
    /// The file may contain one or more certificates.
    ///
    /// # Arguments
    /// * `path` - Path to the PEM file containing certificates
    ///
    /// # Returns
    /// Vector of DER-encoded certificates
    ///
    /// # Example
    /// ```no_run
    /// # use radius_proto::eap::eap_tls::load_certificates_from_pem;
    /// let certs = load_certificates_from_pem("/path/to/server.pem").unwrap();
    /// println!("Loaded {} certificate(s)", certs.len());
    /// ```
    #[cfg(feature = "tls")]
    pub fn load_certificates_from_pem(path: &str) -> Result<Vec<Vec<u8>>, EapError> {
        let certs = crate::pem::load_certificates(path).map_err(|e| match e {
            PemError::Io(e) => {
                EapError::IoError(format!("Failed to open certificate file '{}': {}", path, e))
            }
            e => EapError::CertificateError(format!("Failed to parse certificates: {}", e)),
        })?;

        if certs.is_empty() {
            return Err(EapError::CertificateError(format!(
                "No certificates found in '{}'",
                path
            )));
        }

        // Convert to Vec<Vec<u8>>
        Ok(certs.into_iter().map(|cert| cert.to_vec()).collect())
    }

    /// Load private key from PEM file
    ///
    /// Loads a private key from a PEM-encoded file.
    /// Supports RSA, ECDSA, and Ed25519 keys in PKCS#8 or traditional format.
    ///
    /// # Arguments
    /// * `path` - Path to the PEM file containing the private key
    ///
    /// # Returns
    /// DER-encoded private key, wiped on drop, as are the buffers this crate
    /// reads the file and the key into. The PEM decoder's own copies are not
    /// (see [`crate::pem`]).
    ///
    /// # Example
    /// ```no_run
    /// # use radius_proto::eap::eap_tls::load_private_key_from_pem;
    /// let key = load_private_key_from_pem("/path/to/server-key.pem").unwrap();
    /// println!("Loaded private key ({} bytes)", key.len());
    /// ```
    #[cfg(feature = "tls")]
    pub fn load_private_key_from_pem(path: &str) -> Result<Zeroizing<Vec<u8>>, EapError> {
        let key = crate::pem::load_private_key(path).map_err(|e| match e {
            PemError::Io(e) => {
                EapError::IoError(format!("Failed to open key file '{}': {}", path, e))
            }
            PemError::NoItemsFound => {
                EapError::CertificateError(format!("No private key found in '{}'", path))
            }
            e => EapError::CertificateError(format!("Failed to parse private key: {}", e)),
        })?;

        Ok(Zeroizing::new(key.secret_der().to_vec()))
    }

    /// Validate certificate and key pair
    ///
    /// Performs basic validation to ensure the certificate and key are compatible.
    /// This checks that:
    /// - Certificate is valid X.509
    /// - Certificate is not expired
    /// - Certificate's public key matches the private key
    ///
    /// # Arguments
    /// * `cert_der` - DER-encoded certificate
    /// * `key_der` - DER-encoded private key
    ///
    /// # Returns
    /// Ok(()) if valid, Err otherwise
    #[cfg(feature = "tls")]
    pub fn validate_cert_key_pair(cert_der: &[u8], _key_der: &[u8]) -> Result<(), EapError> {
        use x509_parser::prelude::*;

        // Parse the certificate
        let (_, cert) = X509Certificate::from_der(cert_der)
            .map_err(|e| EapError::CertificateError(format!("Invalid X.509 certificate: {}", e)))?;

        // Check validity period
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|e| EapError::CertificateError(format!("System time error: {}", e)))?;

        let not_before = cert.validity().not_before.timestamp();
        let not_after = cert.validity().not_after.timestamp();
        let now_secs = now.as_secs() as i64;

        if now_secs < not_before {
            return Err(EapError::CertificateError(format!(
                "Certificate is not yet valid (not before: {})",
                cert.validity().not_before
            )));
        }

        if now_secs > not_after {
            return Err(EapError::CertificateError(format!(
                "Certificate has expired (not after: {})",
                cert.validity().not_after
            )));
        }

        // TODO: Verify public key matches private key
        // This would require additional crypto operations to verify the key pair

        Ok(())
    }

    /// Build rustls ServerConfig from certificates
    ///
    /// Creates a rustls ServerConfig suitable for EAP-TLS authentication.
    /// Supports both server-only authentication and mutual TLS with client certificates.
    ///
    /// # Arguments
    /// * `cert_config` - Certificate configuration
    ///
    /// # Returns
    /// rustls::ServerConfig ready for use
    ///
    /// # Example
    /// ```no_run
    /// # use radius_proto::eap::eap_tls::*;
    /// // Server-only authentication
    /// let config = TlsCertificateConfig::simple(
    ///     "server.pem".to_string(),
    ///     "server-key.pem".to_string(),
    /// );
    /// let server_config = build_server_config(&config)?;
    ///
    /// // Mutual TLS with client certificate verification
    /// let mutual_config = TlsCertificateConfig::new(
    ///     "server.pem".to_string(),
    ///     "server-key.pem".to_string(),
    ///     Some("ca.pem".to_string()),
    ///     true,
    /// );
    /// let mutual_server_config = build_server_config(&mutual_config)?;
    /// # Ok::<(), radius_proto::eap::EapError>(())
    /// ```
    #[cfg(feature = "tls")]
    pub fn build_server_config(
        cert_config: &TlsCertificateConfig,
    ) -> Result<rustls::ServerConfig, EapError> {
        build_server_config_with_client_verifier(
            cert_config,
            client_cert_verifier_for(cert_config)?,
        )
    }

    /// The client-certificate verifier [`build_server_config`] uses for
    /// `cert_config`: WebPKI over `ca_cert_path` when client certificates are
    /// required, none otherwise.
    #[cfg(feature = "tls")]
    fn client_cert_verifier_for(
        cert_config: &TlsCertificateConfig,
    ) -> Result<Option<std::sync::Arc<dyn rustls::server::danger::ClientCertVerifier>>, EapError>
    {
        if !cert_config.require_client_cert {
            return Ok(None);
        }
        // Load CA certificates for client verification
        let Some(ca_path) = &cert_config.ca_cert_path else {
            return Err(EapError::CertificateError(
                "Client certificate verification required but no CA certificate path provided"
                    .to_string(),
            ));
        };
        build_client_cert_verifier(ca_path).map(Some)
    }

    /// Load a PEM CA bundle into a rustls [`RootCertStore`](rustls::RootCertStore).
    #[cfg(feature = "tls")]
    pub fn load_root_store(ca_path: &str) -> Result<rustls::RootCertStore, EapError> {
        use pki_types::CertificateDer;

        let ca_cert_ders = load_certificates_from_pem(ca_path)?;
        let mut root_store = rustls::RootCertStore::empty();
        for ca_cert in ca_cert_ders.into_iter().map(CertificateDer::from) {
            root_store.add(ca_cert).map_err(|e| {
                EapError::CertificateError(format!("Failed to add CA certificate: {}", e))
            })?;
        }
        Ok(root_store)
    }

    /// Build the standard WebPKI client-certificate verifier for the CA bundle
    /// at `ca_path` (what [`build_server_config`] uses when client certificates
    /// are required).
    #[cfg(feature = "tls")]
    pub fn build_client_cert_verifier(
        ca_path: &str,
    ) -> Result<std::sync::Arc<dyn rustls::server::danger::ClientCertVerifier>, EapError> {
        let root_store = load_root_store(ca_path)?;
        rustls::server::WebPkiClientVerifier::builder(root_store.into())
            .build()
            .map_err(|e| EapError::TlsError(format!("Failed to build client verifier: {}", e)))
    }

    /// Build a rustls `ServerConfig` from the server certificate and key in
    /// `cert_config`, with the given client-certificate verifier.
    ///
    /// `None` configures server-only authentication (no client certificate is
    /// requested). This is the hook for verifiers that do more than chain
    /// validation, such as CRL/OCSP revocation checking.
    #[cfg(feature = "tls")]
    pub fn build_server_config_with_client_verifier(
        cert_config: &TlsCertificateConfig,
        client_verifier: Option<std::sync::Arc<dyn rustls::server::danger::ClientCertVerifier>>,
    ) -> Result<rustls::ServerConfig, EapError> {
        let (certs, private_key) = load_server_identity(cert_config)?;
        server_config_with_identity(certs, private_key, client_verifier)
    }

    /// Load and check the server certificate chain and private key named by
    /// `cert_config`.
    #[cfg(feature = "tls")]
    fn load_server_identity(
        cert_config: &TlsCertificateConfig,
    ) -> Result<
        (
            Vec<pki_types::CertificateDer<'static>>,
            pki_types::PrivateKeyDer<'static>,
        ),
        EapError,
    > {
        use pki_types::CertificateDer;

        // Load server certificates
        let cert_ders = load_certificates_from_pem(&cert_config.server_cert_path)?;
        let certs: Vec<CertificateDer> = cert_ders.into_iter().map(CertificateDer::from).collect();

        // Load server private key
        let key_der = load_private_key_from_pem(&cert_config.server_key_path)?;

        // Validate server certificate before converting
        let Some(end_entity) = certs.first() else {
            return Err(EapError::CertificateError(
                "No server certificate found".to_string(),
            ));
        };
        validate_cert_key_pair(end_entity, &key_der)?;

        Ok((certs, private_key_from_der(&key_der)?))
    }

    /// The typed private key (PKCS#8, PKCS#1 or SEC1, by its DER shape) for
    /// rustls, which wipes the copy it is given after parsing it.
    ///
    /// Borrows, then copies: `PrivateKeyDer::try_from(Vec)` would drop the
    /// key unwiped on error.
    #[cfg(feature = "tls")]
    pub(super) fn private_key_from_der(
        key_der: &[u8],
    ) -> Result<pki_types::PrivateKeyDer<'static>, EapError> {
        pki_types::PrivateKeyDer::try_from(key_der)
            .map(|key| key.clone_key())
            .map_err(|e| EapError::CertificateError(format!("Invalid private key format: {:?}", e)))
    }

    /// The protocol versions every EAP-TLS / EAP-TEAP server configuration
    /// enables: rustls's defaults, TLS 1.3 and TLS 1.2 (RFC 9190, RFC 5216),
    /// exactly what `ServerConfig::builder()` selects. The base configuration
    /// and every per-conversation configuration of an
    /// [`EapTlsConfigTemplate`] use this one list.
    #[cfg(feature = "tls")]
    fn eap_tls_protocol_versions() -> &'static [&'static rustls::SupportedProtocolVersion] {
        rustls::DEFAULT_VERSIONS
    }

    /// Build the EAP server configuration from a loaded certificate chain
    /// and key, with the process-default CryptoProvider (aws-lc-rs).
    #[cfg(feature = "tls")]
    fn server_config_with_identity(
        certs: Vec<pki_types::CertificateDer<'static>>,
        private_key: pki_types::PrivateKeyDer<'static>,
        client_verifier: Option<std::sync::Arc<dyn rustls::server::danger::ClientCertVerifier>>,
    ) -> Result<rustls::ServerConfig, EapError> {
        server_config_for_profile(
            certs,
            private_key,
            client_verifier,
            eap_tls_protocol_versions(),
            None,
        )
    }

    #[cfg(feature = "tls")]
    fn server_config_for_profile(
        certs: Vec<pki_types::CertificateDer<'static>>,
        private_key: pki_types::PrivateKeyDer<'static>,
        client_verifier: Option<std::sync::Arc<dyn rustls::server::danger::ClientCertVerifier>>,
        versions: &'static [&'static rustls::SupportedProtocolVersion],
        status: Option<Vec<u8>>,
    ) -> Result<rustls::ServerConfig, EapError> {
        use rustls::ServerConfig;

        // Build ServerConfig (equivalent to `ServerConfig::builder()`).
        let config = ServerConfig::builder_with_protocol_versions(versions);

        // Configure client certificate requirements
        let config = match client_verifier {
            Some(verifier) => config.with_client_cert_verifier(verifier),
            None => config.with_no_client_auth(),
        };

        // Rustls sends this response when the peer requests certificate status.
        let mut server_config = config
            .with_single_cert_with_ocsp(certs, private_key, status.unwrap_or_default())
            .map_err(|e| EapError::TlsError(format!("Failed to configure server: {}", e)))?;

        // Enable TLS 1.2 and 1.3
        server_config.alpn_protocols = vec![];
        require_extended_master_secret(&mut server_config);
        disable_resumption(&mut server_config);

        Ok(server_config)
    }

    /// Refuse a TLS 1.2 handshake, full or abbreviated, whose ClientHello has
    /// no `extended_master_secret` extension.
    ///
    /// RFC 7627 §5.4: without it the server MUST NOT export key material from
    /// the master secret for application-level authentication, which is what
    /// the EAP-TLS MSK (RFC 5216 §2.3) and the EAP-TEAP session_key_seed (RFC
    /// 9930 §6.1) are. rustls answers with a fatal `handshake_failure` alert
    /// (§5.2) before it looks for a session to resume. rustls's own default is
    /// off unless the CryptoProvider is a FIPS one. TLS 1.3 does not consult
    /// the setting.
    #[cfg(feature = "tls")]
    fn require_extended_master_secret(config: &mut rustls::ServerConfig) {
        config.require_ems = true;
    }

    /// Turn off every way a rustls server can resume a session: no session
    /// store (TLS 1.2 session IDs, TLS 1.3 stateful tickets), no ticketer
    /// (TLS 1.2 and 1.3 stateless tickets), and no NewSessionTicket, neither
    /// by default nor when the client asks for some (RFC 9149).
    ///
    /// rustls calls no certificate verifier on a resumed session, so with an
    /// ordinary session store a certificate revoked or expired since the full
    /// handshake would still be accepted. This is the state of every EAP
    /// configuration until [`enable_resumption`] gives a conversation a store
    /// that re-checks. Without a PSK there is no 0-RTT either (RFC 8446
    /// §4.2.10).
    #[cfg(feature = "tls")]
    fn disable_resumption(config: &mut rustls::ServerConfig) {
        config.session_storage = std::sync::Arc::new(rustls::server::NoServerSessionStorage {});
        config.ticketer = std::sync::Arc::new(NoTickets);
        config.send_tls13_tickets = 0;
        config.max_tls13_tickets = 0;
    }

    /// Let one conversation resume the sessions `sessions` allows, and
    /// nothing else: no stateless tickets, one stateful TLS 1.3 ticket per
    /// handshake whatever the client asks for, and no 0-RTT (RFC 9190
    /// §2.1.2: one ticket is sufficient, `early_data` MUST NOT be sent).
    #[cfg(feature = "tls")]
    fn enable_resumption(
        config: &mut rustls::ServerConfig,
        sessions: std::sync::Arc<ConversationSessions>,
    ) {
        config.session_storage = sessions;
        config.ticketer = std::sync::Arc::new(NoTickets);
        config.send_tls13_tickets = 1;
        config.max_tls13_tickets = 0;
        config.max_early_data_size = 0;
    }

    /// A ticketer that issues and accepts no ticket. rustls's own is private.
    #[cfg(feature = "tls")]
    #[derive(Debug)]
    struct NoTickets;

    #[cfg(feature = "tls")]
    impl rustls::server::ProducesTickets for NoTickets {
        fn enabled(&self) -> bool {
            false
        }

        fn lifetime(&self) -> u32 {
            0
        }

        fn encrypt(&self, _plain: &[u8]) -> Option<Vec<u8>> {
            None
        }

        fn decrypt(&self, _cipher: &[u8]) -> Option<Vec<u8>> {
            None
        }
    }

    /// The EAP-TLS server configuration plus the client-certificate verifier
    /// it was built with, from which each conversation gets its own
    /// configuration whose verifier also binds the certificate to that
    /// conversation's outer identity (see [`TlsIdentityBindingVerifier`]).
    ///
    /// rustls keeps `ServerConfig`'s verifier private, so a per-conversation
    /// configuration cannot be a clone with the verifier swapped; it is
    /// rebuilt from [`Self::base`] with the same CryptoProvider, protocol
    /// versions and certificate resolver. No file is read and no key is parsed
    /// per conversation.
    ///
    /// EAP-TEAP uses the verifier of [`Self::base`] unchanged: its identity is
    /// only known in Phase 2.
    ///
    /// The template also holds the TLS sessions its conversations may resume,
    /// in one cache per EAP type; clones share them. [`Self::base`] itself
    /// resumes nothing: resumption belongs to the conversations built by
    /// [`EapTlsServer::with_identity_binding`] and
    /// [`EapTeapServer::with_template`](super::eap_teap::EapTeapServer::with_template),
    /// which re-check a session before using it.
    #[cfg(feature = "tls")]
    #[derive(Clone)]
    pub struct EapTlsConfigTemplate {
        base: std::sync::Arc<rustls::ServerConfig>,
        versions: &'static [&'static rustls::SupportedProtocolVersion],
        inner_verifier: Option<std::sync::Arc<dyn rustls::server::danger::ClientCertVerifier>>,
        /// RFC 9427 §4: a session is never resumed across EAP types, so each
        /// type has its own cache (RFC 9190 §5.11).
        tls_sessions: std::sync::Arc<EapSessionCache>,
        teap_sessions: std::sync::Arc<EapSessionCache>,
        /// See [`Self::with_session_resumption`].
        session_resumption: bool,
    }

    /// The conversation [`EapTlsConfigTemplate::conversation_sessions`] is
    /// asked about.
    #[cfg(feature = "tls")]
    pub(crate) enum ResumptionScope {
        /// EAP-TLS, binding the certificate to this outer identity.
        EapTls(TlsIdentityRule),
        /// EAP-TEAP Phase 1.
        EapTeap { client_cert_required: bool },
    }

    #[cfg(feature = "tls")]
    impl std::fmt::Debug for EapTlsConfigTemplate {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            // The base configuration holds the server's signing key.
            f.debug_struct("EapTlsConfigTemplate")
                .field("client_verifier", &self.inner_verifier.is_some())
                .finish_non_exhaustive()
        }
    }

    #[cfg(feature = "tls")]
    impl EapTlsConfigTemplate {
        /// Build the template from the certificate files in `cert_config`
        /// and `client_verifier` (`None`: server-only authentication, no
        /// per-conversation configuration and no in-handshake binding).
        ///
        /// # Errors
        ///
        /// The certificate or key cannot be loaded, or rustls rejects them.
        pub fn new(
            cert_config: &TlsCertificateConfig,
            client_verifier: Option<std::sync::Arc<dyn rustls::server::danger::ClientCertVerifier>>,
        ) -> Result<Self, EapError> {
            let (certs, private_key) = load_server_identity(cert_config)?;
            Self::from_single_cert(certs, private_key, client_verifier)
        }

        /// Build the template as [`build_server_config`] would: a WebPKI
        /// client verifier over `ca_cert_path` when `require_client_cert`.
        ///
        /// # Errors
        ///
        /// As [`build_server_config`].
        pub fn from_cert_config(cert_config: &TlsCertificateConfig) -> Result<Self, EapError> {
            Self::new(cert_config, client_cert_verifier_for(cert_config)?)
        }

        /// Build the template from an already loaded certificate chain and
        /// private key.
        ///
        /// # Errors
        ///
        /// rustls rejects the certificate or key.
        pub fn from_single_cert(
            certs: Vec<pki_types::CertificateDer<'static>>,
            private_key: pki_types::PrivateKeyDer<'static>,
            client_verifier: Option<std::sync::Arc<dyn rustls::server::danger::ClientCertVerifier>>,
        ) -> Result<Self, EapError> {
            let base = server_config_with_identity(certs, private_key, client_verifier.clone())?;
            Ok(Self::with_base(
                base,
                client_verifier,
                eap_tls_protocol_versions(),
            ))
        }

        fn with_base(
            base: rustls::ServerConfig,
            client_verifier: Option<std::sync::Arc<dyn rustls::server::danger::ClientCertVerifier>>,
            versions: &'static [&'static rustls::SupportedProtocolVersion],
        ) -> Self {
            Self {
                base: std::sync::Arc::new(base),
                versions,
                inner_verifier: client_verifier,
                tls_sessions: std::sync::Arc::new(EapSessionCache::new()),
                teap_sessions: std::sync::Arc::new(EapSessionCache::new()),
                session_resumption: true,
            }
        }

        /// Build the RFC 5216 TLS 1.2 profile. Use the status profile to offer
        /// TLS 1.3 on a configured EAP-TLS listener.
        pub fn new_tls12(
            cert_config: &TlsCertificateConfig,
            verifier: std::sync::Arc<dyn rustls::server::danger::ClientCertVerifier>,
        ) -> Result<Self, EapError> {
            let (certs, key) = load_server_identity(cert_config)?;
            const VERSIONS: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS12];
            let versions = VERSIONS;
            let base =
                server_config_for_profile(certs, key, Some(verifier.clone()), versions, None)?;
            Ok(Self::with_base(base, Some(verifier), versions))
        }

        /// Offer TLS 1.3 with verified server certificate status. The TLS
        /// provider staples the leaf only, so the configured trust anchor
        /// must sign the leaf directly and is omitted from the sent chain.
        #[cfg(feature = "revocation")]
        pub fn new_with_server_status(
            cert_config: &TlsCertificateConfig,
            verifier: std::sync::Arc<dyn rustls::server::danger::ClientCertVerifier>,
            issuer_path: &str,
            response_path: &str,
        ) -> Result<Self, EapError> {
            let (certs, key) = load_server_identity(cert_config)?;
            let issuer = crate::pem::load_certificates(issuer_path)
                .map_err(|error| EapError::CertificateError(error.to_string()))?;
            if certs.len() != 1 || issuer.len() != 1 {
                return Err(EapError::CertificateError(
                    "EAP-TLS stapling requires a single leaf and a separate direct trust anchor"
                        .into(),
                ));
            }
            let response = read_staple(response_path)?;
            let provider = rustls::crypto::CryptoProvider::get_default()
                .ok_or_else(|| EapError::TlsError("no process TLS provider".into()))?;
            let expires = verify_leaf_status(
                certs[0].as_ref(),
                issuer[0].as_ref(),
                &response,
                &provider.signature_verification_algorithms,
                std::time::SystemTime::now(),
            )?;
            let versions = eap_tls_protocol_versions();
            let mut base = server_config_for_profile(
                certs,
                key,
                Some(verifier.clone()),
                versions,
                Some(response),
            )?;
            base.cert_resolver = std::sync::Arc::new(CurrentStaple {
                inner: base.cert_resolver.clone(),
                expires,
            });
            Ok(Self::with_base(base, Some(verifier), versions))
        }

        /// Whether conversations of this template may resume TLS sessions,
        /// for EAP-TLS and EAP-TEAP. Default true. When false they store
        /// none, send no ticket and no session ID, and always run a full
        /// handshake.
        pub fn with_session_resumption(mut self, enabled: bool) -> Self {
            self.session_resumption = enabled;
            self
        }

        /// The session store for one conversation, or `None` if it must not
        /// resume. The one place that decides, for both EAP types, whether
        /// this template resumes sessions.
        pub(crate) fn conversation_sessions(
            &self,
            scope: ResumptionScope,
        ) -> Option<std::sync::Arc<ConversationSessions>> {
            if !self.session_resumption {
                return None;
            }
            let verifier = self.inner_verifier.clone();
            let (cache, checks) = match scope {
                ResumptionScope::EapTls(rule) => {
                    // Without a client certificate there is nothing to
                    // authorize a resumption with (RFC 9190 §5.7).
                    verifier.as_ref()?;
                    let checks = ResumptionChecks {
                        verifier,
                        rule: Some(rule),
                        certless_ok: false,
                        tls12_ok: true,
                    };
                    (&self.tls_sessions, checks)
                }
                ResumptionScope::EapTeap {
                    client_cert_required,
                } => {
                    let mandatory = client_cert_required
                        || verifier.as_ref().is_some_and(|v| v.client_auth_mandatory());
                    let checks = ResumptionChecks {
                        verifier,
                        rule: None,
                        certless_ok: !mandatory,
                        tls12_ok: TEAP_RESUMES_TLS12,
                    };
                    (&self.teap_sessions, checks)
                }
            };
            Some(std::sync::Arc::new(ConversationSessions::new(
                std::sync::Arc::clone(cache),
                checks,
                std::sync::Arc::clone(&self.base.time_provider),
            )))
        }

        /// Wipe the stored TLS sessions that are too old to be resumed. They
        /// are refused anyway; call this from time to time so that their
        /// secrets do not stay in memory.
        pub fn purge_expired_sessions(&self) {
            for cache in [&self.tls_sessions, &self.teap_sessions] {
                cache.purge_expired(&*self.base.time_provider);
            }
        }

        /// Number of stored sessions, EAP-TLS and EAP-TEAP.
        #[cfg(test)]
        pub(crate) fn session_counts(&self) -> (usize, usize) {
            (self.tls_sessions.len(), self.teap_sessions.len())
        }

        /// Replace the clock.
        #[cfg(test)]
        pub(crate) fn set_time_provider(
            &mut self,
            time: std::sync::Arc<dyn rustls::time_provider::TimeProvider>,
        ) {
            std::sync::Arc::make_mut(&mut self.base).time_provider = time;
        }

        /// The configuration with the configured verifier alone: the starting
        /// point of every EAP-TEAP conversation, and used as is by EAP-TLS
        /// when there is no client verifier.
        pub fn base(&self) -> &std::sync::Arc<rustls::ServerConfig> {
            &self.base
        }

        /// Whether a client-certificate verifier is configured (and so a
        /// per-conversation configuration is built).
        pub fn has_client_verifier(&self) -> bool {
            self.inner_verifier.is_some()
        }

        /// The per-conversation configuration: [`Self::base`] with
        /// `verifier` as the client-certificate verifier.
        ///
        /// Pinned to rustls 0.23.46's `ServerConfig`: the provider, versions
        /// and certificate resolver go through the builder, and every other
        /// public field is copied below, except the resumption settings, which
        /// are off until [`EapTlsServer`] adds the conversation's session
        /// store. `session_config_copies_template_fields`
        /// fails when a rustls upgrade adds a field this does not carry over.
        pub(crate) fn session_config(
            &self,
            verifier: std::sync::Arc<dyn rustls::server::danger::ClientCertVerifier>,
        ) -> Result<std::sync::Arc<rustls::ServerConfig>, EapError> {
            use std::sync::Arc;

            let base = &*self.base;
            // The template's own provider (no second CryptoProvider) and the
            // versions the base was built with (no widening).
            let mut config =
                rustls::ServerConfig::builder_with_provider(Arc::clone(base.crypto_provider()))
                    .with_protocol_versions(self.versions)
                    .map_err(|e| {
                        EapError::TlsError(format!("Failed to build session TLS config: {}", e))
                    })?
                    .with_client_cert_verifier(verifier)
                    .with_cert_resolver(Arc::clone(&base.cert_resolver));
            config.ignore_client_order = base.ignore_client_order;
            config.max_fragment_size = base.max_fragment_size;
            config.alpn_protocols = base.alpn_protocols.clone();
            config.key_log = Arc::clone(&base.key_log);
            // Never extract traffic secrets, whatever the base says.
            config.enable_secret_extraction = false;
            config.max_early_data_size = base.max_early_data_size;
            config.send_half_rtt_data = base.send_half_rtt_data;
            config.require_ems = base.require_ems;
            config.time_provider = Arc::clone(&base.time_provider);
            config.cert_compressors = base.cert_compressors.clone();
            config.cert_compression_cache = Arc::clone(&base.cert_compression_cache);
            config.cert_decompressors = base.cert_decompressors.clone();
            disable_resumption(&mut config);
            Ok(Arc::new(config))
        }
    }

    #[cfg(feature = "revocation")]
    fn read_staple(path: &str) -> Result<Vec<u8>, EapError> {
        use std::io::Read as _;
        let mut response = Vec::new();
        std::fs::File::open(path)
            .and_then(|file| file.take(65_536).read_to_end(&mut response))
            .map_err(|error| {
                EapError::CertificateError(format!("cannot read EAP-TLS OCSP response: {error}"))
            })?;
        if response.is_empty() || response.len() >= 65_536 {
            return Err(EapError::CertificateError(
                "invalid EAP-TLS OCSP response size".into(),
            ));
        }
        Ok(response)
    }

    #[cfg(feature = "revocation")]
    fn verify_leaf_status(
        leaf: &[u8],
        issuer: &[u8],
        response: &[u8],
        algorithms: &rustls::crypto::WebPkiSupportedAlgorithms,
        now: std::time::SystemTime,
    ) -> Result<std::time::SystemTime, EapError> {
        use crate::revocation::ocsp::{
            CertificateStatus, OcspRequestBuilder, OcspResponse, ResponderAuthorization,
        };
        use crate::revocation::signature::{split_signed, verify_signed_data};
        use x509_parser::prelude::parse_x509_certificate;
        let refuse = || {
            EapError::CertificateError(
                "EAP-TLS server certificate status cannot be verified".into(),
            )
        };
        let (_, leaf_cert) = parse_x509_certificate(leaf).map_err(|_| refuse())?;
        let (_, ca_cert) = parse_x509_certificate(issuer).map_err(|_| refuse())?;
        if !ca_cert.is_ca()
            || ca_cert.issuer() != ca_cert.subject()
            || leaf_cert.issuer() != ca_cert.subject()
        {
            return Err(refuse());
        }
        for certificate in [issuer, leaf] {
            let signed = split_signed(certificate).map_err(|_| refuse())?;
            verify_signed_data(algorithms, ca_cert.public_key().raw, &signed)
                .map_err(|_| refuse())?;
        }
        let id = OcspRequestBuilder::new(leaf, issuer)
            .map_err(|_| refuse())?
            .cert_id();
        if !OcspResponse::uses_named_responder(response).map_err(|_| refuse())? {
            return Err(refuse());
        }
        let (status, authorization) = OcspResponse::parse_verified(
            response,
            &id,
            issuer,
            algorithms,
            now,
            std::time::Duration::from_secs(3600),
        )
        .map_err(|_| refuse())?;
        if status.cert_status != Some(CertificateStatus::Good)
            || !matches!(authorization, ResponderAuthorization::Issuer)
        {
            return Err(refuse());
        }
        // Require an explicit expiration so the listener never serves a
        // stale response. Provision a refreshed staple and restart.
        status.next_update.ok_or_else(refuse)
    }

    #[cfg(feature = "revocation")]
    #[derive(Debug)]
    struct CurrentStaple {
        inner: std::sync::Arc<dyn rustls::server::ResolvesServerCert>,
        expires: std::time::SystemTime,
    }

    #[cfg(feature = "revocation")]
    impl rustls::server::ResolvesServerCert for CurrentStaple {
        fn resolve(
            &self,
            hello: rustls::server::ClientHello<'_>,
        ) -> Option<std::sync::Arc<rustls::sign::CertifiedKey>> {
            if std::time::SystemTime::now() >= self.expires {
                return None;
            }
            self.inner.resolve(hello)
        }
    }

    #[cfg(all(test, feature = "revocation"))]
    mod server_status_tests {
        use super::*;
        use crate::revocation::{
            ocsp::OcspRequestBuilder,
            test_pki::{Ca, OcspAnswer, OcspResponseSpec, subject_of},
        };
        use std::time::{Duration, SystemTime};

        #[derive(Debug)]
        struct StatusDemandingPeer {
            verifier: std::sync::Arc<rustls::client::WebPkiServerVerifier>,
            expected: Vec<u8>,
        }

        impl rustls::client::danger::ServerCertVerifier for StatusDemandingPeer {
            fn verify_server_cert(
                &self,
                end_entity: &pki_types::CertificateDer<'_>,
                intermediates: &[pki_types::CertificateDer<'_>],
                server_name: &pki_types::ServerName<'_>,
                ocsp_response: &[u8],
                now: pki_types::UnixTime,
            ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
                if ocsp_response != self.expected || !intermediates.is_empty() {
                    return Err(rustls::Error::InvalidCertificate(
                        rustls::CertificateError::InvalidOcspResponse,
                    ));
                }
                self.verifier.verify_server_cert(
                    end_entity,
                    intermediates,
                    server_name,
                    ocsp_response,
                    now,
                )
            }

            fn verify_tls12_signature(
                &self,
                message: &[u8],
                cert: &pki_types::CertificateDer<'_>,
                signature: &rustls::DigitallySignedStruct,
            ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
            {
                self.verifier
                    .verify_tls12_signature(message, cert, signature)
            }

            fn verify_tls13_signature(
                &self,
                message: &[u8],
                cert: &pki_types::CertificateDer<'_>,
                signature: &rustls::DigitallySignedStruct,
            ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
            {
                self.verifier
                    .verify_tls13_signature(message, cert, signature)
            }

            fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
                self.verifier.supported_verify_schemes()
            }
        }

        #[test]
        fn tls13_peer_observes_the_staple_and_refuses_missing_or_expired_status() {
            use std::{io::Cursor, sync::Arc};

            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
            let ca = Ca::root("status root");
            let key = rcgen::KeyPair::generate().unwrap();
            let leaf = rcgen::CertificateParams::new(vec!["radius.test".into()])
                .unwrap()
                .signed_by(&key, &ca.issuer())
                .unwrap();
            let id = OcspRequestBuilder::new(leaf.der().as_ref(), &ca.der)
                .unwrap()
                .cert_id();
            let der = OcspResponseSpec::good(&id, subject_of(&ca.der), &ca.key).build();
            let mut roots = rustls::RootCertStore::empty();
            roots.add(ca.der.clone().into()).unwrap();
            let client_verifier = StatusDemandingPeer {
                verifier: rustls::client::WebPkiServerVerifier::builder(Arc::new(roots))
                    .build()
                    .unwrap(),
                expected: der.clone(),
            };
            let client = Arc::new(
                rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::new(client_verifier))
                    .with_no_client_auth(),
            );
            for (with_status, expired, succeeds) in [
                (true, false, true),
                (false, false, false),
                (true, true, false),
            ] {
                let mut server = server_config_for_profile(
                    vec![leaf.der().clone()],
                    pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
                    None,
                    eap_tls_protocol_versions(),
                    with_status.then(|| der.clone()),
                )
                .unwrap();
                let now = SystemTime::now();
                server.cert_resolver = Arc::new(CurrentStaple {
                    inner: server.cert_resolver.clone(),
                    expires: if expired {
                        now
                    } else {
                        now + Duration::from_secs(60)
                    },
                });
                let mut server = rustls::ServerConnection::new(Arc::new(server)).unwrap();
                let mut client = rustls::ClientConnection::new(
                    client.clone(),
                    pki_types::ServerName::try_from("radius.test").unwrap(),
                )
                .unwrap();
                let handshake = (|| -> Result<bool, rustls::Error> {
                    for _ in 0..8 {
                        let mut flight = Vec::new();
                        client.write_tls(&mut flight).unwrap();
                        if !flight.is_empty() {
                            server.read_tls(&mut Cursor::new(&flight)).unwrap();
                            server.process_new_packets()?;
                        }
                        flight.clear();
                        server.write_tls(&mut flight).unwrap();
                        if !flight.is_empty() {
                            client.read_tls(&mut Cursor::new(&flight)).unwrap();
                            client.process_new_packets()?;
                        }
                        if !client.is_handshaking() && !server.is_handshaking() {
                            return Ok(true);
                        }
                    }
                    Ok(false)
                })();
                if succeeds {
                    assert_eq!(
                        handshake,
                        Ok(true),
                        "positive status handshake must complete"
                    );
                } else {
                    assert!(handshake.is_err(), "missing or expired status must fail");
                }
            }
        }

        #[test]
        fn staple_requires_current_good_status_signed_for_the_direct_leaf() {
            let ca = Ca::root("status root");
            let leaf = ca.leaf("radius.test", &[4]);
            let wrong_leaf = ca.leaf("other", &[5]);
            let intermediate = Ca::intermediate("issuing CA", &ca);
            let id = OcspRequestBuilder::new(&leaf, &ca.der).unwrap().cert_id();
            let mut spec = OcspResponseSpec::good(&id, subject_of(&ca.der), &ca.key);
            let now = SystemTime::now();
            let algorithms =
                rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms;
            let verify = |leaf: &[u8], issuer: &[u8], staple: &[u8], instant| {
                verify_leaf_status(leaf, issuer, staple, &algorithms, instant)
            };
            let good = spec.build();
            assert!(verify(&leaf, &ca.der, &good, now).is_ok());
            assert!(verify(&leaf, &ca.der, &good, now + Duration::from_secs(172_800)).is_err());
            assert!(verify(&wrong_leaf, &ca.der, &good, now).is_err());
            assert!(verify(&leaf, &intermediate.der, &good, now).is_err());
            let mut tampered = good.clone();
            *tampered.last_mut().unwrap() ^= 1;
            assert!(verify(&leaf, &ca.der, &tampered, now).is_err());
            spec.answer = OcspAnswer::Revoked;
            assert!(verify(&leaf, &ca.der, &spec.build(), now).is_err());
            spec.answer = OcspAnswer::Unknown;
            assert!(verify(&leaf, &ca.der, &spec.build(), now).is_err());
            spec.answer = OcspAnswer::Good;
            spec.next_update = None;
            assert!(verify(&leaf, &ca.der, &spec.build(), now).is_err());
        }
    }

    /// Take every TLS record rustls has queued, such as the fatal alert it
    /// queues when `process_new_packets` fails (RFC 8446 §6.2). `None` if
    /// writing fails, so a partial record is never forwarded.
    #[cfg(feature = "tls")]
    fn drain_tls(conn: &mut rustls::ServerConnection) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        while conn.wants_write() {
            match conn.write_tls(&mut out) {
                Ok(0) => break,
                Ok(_) => {}
                Err(_) => return None,
            }
        }
        Some(out)
    }

    /// Split `data` behind its first TLS record (RFC 8446 §5.1: a header of 5
    /// octets that ends with the length). An incomplete record is returned
    /// whole. The first part is empty only if `data` is.
    #[cfg(feature = "tls")]
    fn split_first_record(data: &[u8]) -> (&[u8], &[u8]) {
        let end = match data.first_chunk::<5>() {
            Some(&[_, _, _, hi, lo]) => 5 + usize::from(u16::from_be_bytes([hi, lo])),
            None => data.len(),
        };
        data.split_at(end.min(data.len()))
    }

    /// The [`EapError`] for a failed handshake. A peer without Extended Master
    /// Secret gets its own variant, so that the server can log what to fix.
    #[cfg(feature = "tls")]
    fn tls_processing_error(error: &rustls::Error) -> EapError {
        match error {
            rustls::Error::PeerIncompatible(
                rustls::PeerIncompatible::ExtendedMasterSecretExtensionRequired,
            ) => EapError::ExtendedMasterSecretRequired,
            other => EapError::TlsError(format!("TLS processing error: {}", other)),
        }
    }

    /// Whether `records` is a sequence of whole TLS records that ends with an
    /// alert, so that output rustls queued before an error it raised without
    /// an alert (the peer's own fatal alert, for example) is never forwarded
    /// as if it were one.
    ///
    /// A plaintext or TLS 1.2 alert has record type alert(21) (RFC 5246
    /// §6.2.1). A protected TLS 1.3 record always has the outer type
    /// application_data(23), so there the alert is recognised by its length:
    /// 2 octets of alert, 1 of inner content type and the 16-octet AEAD tag
    /// of every TLS 1.3 suite (RFC 8446 §5.2). No handshake message
    /// or application data this server sends has a 2-octet body, and a false
    /// match would only delay the reject by one round.
    #[cfg(feature = "tls")]
    fn ends_with_alert(mut records: &[u8]) -> bool {
        const HEADER_LEN: usize = 5;
        const ALERT: u8 = 21;
        const APPLICATION_DATA: u8 = 23;
        const TLS13_ALERT_LEN: usize = 2 + 1 + 16;

        let mut last_is_alert = false;
        while !records.is_empty() {
            let Some((&[content_type, _, _, hi, lo], rest)) =
                records.split_first_chunk::<HEADER_LEN>()
            else {
                return false;
            };
            let len = usize::from(u16::from_be_bytes([hi, lo]));
            let Some(rest) = rest.get(len..) else {
                return false;
            };
            last_is_alert = content_type == ALERT
                || (content_type == APPLICATION_DATA && len == TLS13_ALERT_LEN);
            records = rest;
        }
        last_is_alert
    }

    #[cfg(all(test, feature = "tls"))]
    mod alert_record_tests {
        use super::ends_with_alert;

        fn record(content_type: u8, len: u8) -> Vec<u8> {
            let mut record = vec![content_type, 3, 3, 0, len];
            record.resize(5 + usize::from(len), 0);
            record
        }

        /// RFC 5246 §6.2.1 record types: only a final alert record counts.
        #[test]
        fn only_a_final_whole_alert_record_counts() {
            let (handshake, plain) = (record(22, 40), record(21, 2));
            let (tls12_encrypted, tls13_encrypted) = (record(21, 26), record(23, 19));
            assert!(ends_with_alert(&plain));
            assert!(ends_with_alert(&tls12_encrypted));
            assert!(ends_with_alert(&tls13_encrypted));
            assert!(ends_with_alert(&[&handshake[..], &plain].concat()));

            assert!(!ends_with_alert(&[]));
            assert!(!ends_with_alert(&handshake));
            assert!(!ends_with_alert(&record(23, 18)));
            assert!(!ends_with_alert(&record(23, 20)));
            assert!(!ends_with_alert(&[&plain[..], &handshake].concat()));
            for cut in 1..plain.len() {
                assert!(!ends_with_alert(&plain[..cut]), "cut at {cut}");
            }
        }
    }

    /// EAP Type-Code of EAP-TLS (RFC 5216): the exporter context octet
    /// RFC 9190 §2.3 prescribes for TLS 1.3 key and Session-Id derivation.
    pub const EAP_TLS_TYPE_CODE: u8 = 13;
    const EAP_TLS_TYPE_CODE_CONTEXT: &[u8] = &[EAP_TLS_TYPE_CODE];

    /// EAP-TLS Server Handler
    ///
    /// Manages TLS handshake for a single EAP-TLS authentication session.
    /// This wraps rustls ServerConnection and integrates with EapTlsContext.
    #[cfg(feature = "tls")]
    pub struct EapTlsServer {
        /// rustls server connection
        connection: Option<rustls::ServerConnection>,
        /// EAP-TLS context
        context: EapTlsContext,
        /// Server configuration
        config: std::sync::Arc<rustls::ServerConfig>,
        /// Whether the RFC 9190 Section 2.5 "protected success indication"
        /// (commitment message) has been emitted. TLS 1.3 EAP-TLS requires the
        /// server to send a TLS application-data record of one `0x00` octet and
        /// have the peer acknowledge it before EAP-Success; the peer derives no
        /// key otherwise. Always false for a TLS 1.2 session.
        commitment_sent: bool,
        /// The server configuration demands a client certificate, so a
        /// completed handshake without one must be rejected rather than
        /// treated as server-only authentication.
        client_cert_required: bool,
        /// The server accepts an anonymous outer identity (RFC 9190 §2.1.8)
        /// on this conversation. Read by the caller; `bind_anonymous_peer`
        /// itself does not check it.
        allow_anonymous_identity: bool,
        /// The Peer-Id bound by [`Self::bind_anonymous_peer`]; `None` on the
        /// named path. There is deliberately no public setter.
        authorized_identity: Option<AuthenticatedPeerId>,
        /// The in-handshake identity binding of this conversation, the same
        /// object as the client verifier in `config`; `None` without one.
        binding_verifier: Option<std::sync::Arc<TlsIdentityBindingVerifier>>,
        /// The session store in `config`; `None` when this conversation
        /// neither resumes nor stores a session.
        sessions: Option<std::sync::Arc<ConversationSessions>>,
        /// The TLS handshake failed: the connection is gone, and nothing
        /// (keys, commitment, Session-Id) can be produced any more.
        aborted: bool,
        /// The output ending in the fatal alert rustls queued when the
        /// handshake failed, until the caller takes it.
        fatal_alert: Option<Vec<u8>>,
    }

    #[cfg(feature = "tls")]
    impl EapTlsServer {
        /// Create a new EAP-TLS server handler (also the EAP-TEAP Phase 1
        /// tunnel).
        ///
        /// Session resumption is turned off whatever `config` says: its
        /// session store, ticketer and ticket counts are ignored, so every
        /// conversation is a full handshake that runs the certificate
        /// verifier. rustls does not give a configuration's verifier back, so
        /// a session could not be re-checked here. For resumption use an
        /// [`EapTlsConfigTemplate`] with [`Self::with_identity_binding`].
        ///
        /// TLS 1.2 without Extended Master Secret is refused, also whatever
        /// `config` says (RFC 7627 §5.4).
        pub fn new(config: std::sync::Arc<rustls::ServerConfig>) -> Self {
            Self::with_sessions(config, None)
        }

        /// [`Self::new`], resuming what `sessions` allows if there is one.
        pub(super) fn with_sessions(
            mut config: std::sync::Arc<rustls::ServerConfig>,
            sessions: Option<std::sync::Arc<ConversationSessions>>,
        ) -> Self {
            // Copies the configuration (handles, no key material) when the
            // caller keeps it.
            let own = std::sync::Arc::make_mut(&mut config);
            // Every EAP conversation passes here, also one over a caller's
            // own configuration.
            require_extended_master_secret(own);
            disable_resumption(own);
            if let Some(sessions) = &sessions {
                enable_resumption(own, std::sync::Arc::clone(sessions));
            }
            EapTlsServer {
                connection: None,
                context: EapTlsContext::new(),
                config,
                commitment_sent: false,
                client_cert_required: false,
                allow_anonymous_identity: false,
                authorized_identity: None,
                binding_verifier: None,
                sessions,
                aborted: false,
                fatal_alert: None,
            }
        }

        /// Create a handler whose handshake binds the client certificate to
        /// `rule` (RFC 5216 §5.2, RFC 9190 §2.1.8): the template's verifier
        /// checks the chain, then [`TlsIdentityBindingVerifier`] applies the
        /// rule, and a mismatch ends the handshake with a fatal
        /// `access_denied` alert (RFC 5216 §2.1.3, RFC 9190 §2.1.4), which
        /// [`Self::take_fatal_alert`] returns.
        ///
        /// A session of an earlier EAP-TLS conversation of `template` is
        /// resumed only after the template's verifier and `rule` have accepted
        /// its certificate chain again; otherwise the handshake is a full one.
        /// This conversation's own session can be resumed only after
        /// [`Self::commit_resumption`].
        ///
        /// Without a client verifier in `template` this is
        /// [`Self::new`] over [`EapTlsConfigTemplate::base`]: no certificate
        /// is requested and only the post-handshake binding applies.
        ///
        /// # Errors
        ///
        /// The per-conversation TLS configuration cannot be built.
        pub fn with_identity_binding(
            template: &EapTlsConfigTemplate,
            rule: TlsIdentityRule,
            client_cert_required: bool,
        ) -> Result<Self, EapError> {
            let Some(inner) = template.inner_verifier.clone() else {
                let mut server = Self::new(std::sync::Arc::clone(template.base()));
                server.set_client_cert_required(client_cert_required);
                return Ok(server);
            };
            let verifier = std::sync::Arc::new(TlsIdentityBindingVerifier::new(
                inner,
                rule.clone(),
                client_cert_required,
            ));
            let config = template.session_config(verifier.clone())?;
            let sessions = template.conversation_sessions(ResumptionScope::EapTls(rule));
            let mut server = Self::with_sessions(config, sessions);
            server.set_client_cert_required(client_cert_required);
            server.binding_verifier = Some(verifier);
            Ok(server)
        }

        /// Record whether this conversation's configuration requires a client
        /// certificate. When set, a caller binding the peer to its identity
        /// (RFC 5216 §5.2) must treat a missing certificate as a failure
        /// instead of as server-only authentication. Defaults to `false`.
        pub fn set_client_cert_required(&mut self, required: bool) {
            self.client_cert_required = required;
        }

        /// Whether a client certificate is required (see
        /// [`Self::set_client_cert_required`]).
        pub fn client_cert_required(&self) -> bool {
            self.client_cert_required
        }

        /// Record whether this conversation accepts an anonymous outer
        /// identity (RFC 9190 §2.1.8). Defaults to `false`. The server, not
        /// this type, decides policy: see [`Self::bind_anonymous_peer`].
        pub fn set_allow_anonymous_identity(&mut self, allow: bool) {
            self.allow_anonymous_identity = allow;
        }

        /// Whether an anonymous outer identity is accepted (see
        /// [`Self::set_allow_anonymous_identity`]).
        pub fn allow_anonymous_identity(&self) -> bool {
            self.allow_anonymous_identity
        }

        /// Initialize TLS connection (called after receiving EAP-TLS Start response)
        pub fn initialize_connection(&mut self) -> Result<(), EapError> {
            let conn = rustls::ServerConnection::new(self.config.clone())
                .map_err(|e| EapError::TlsError(format!("Failed to create connection: {}", e)))?;

            self.connection = Some(conn);
            self.context.handshake_state = TlsHandshakeState::Started;

            Ok(())
        }

        /// Process incoming TLS data from client
        ///
        /// # Arguments
        /// * `eap_tls_packet` - EAP-TLS packet from client
        ///
        /// # Returns
        /// * `Some(response_data)` - TLS response to send back
        /// * `None` - No response needed (waiting for more fragments)
        ///
        /// Once the handshake is complete the peer has nothing more to send:
        /// a TLS alert, `close_notify` included, or any other data is an
        /// error, and the conversation is aborted. That includes data behind
        /// the peer's Finished in the same message.
        pub fn process_client_message(
            &mut self,
            eap_tls_packet: &EapTlsPacket,
        ) -> Result<Option<Vec<u8>>, EapError> {
            self.process_handshake_message(eap_tls_packet, false)
        }

        /// [`Self::process_client_message`] for the TLS handshake of EAP-TLS
        /// and of EAP-TEAP Phase 1. An EAP-TEAP peer may use the tunnel as
        /// soon as its Finished is sent, so `data_behind_finished` allows more
        /// records in that message; Phase 2 reads them. A `close_notify` or an
        /// error alert among them is an error for both.
        pub(super) fn process_handshake_message(
            &mut self,
            eap_tls_packet: &EapTlsPacket,
            data_behind_finished: bool,
        ) -> Result<Option<Vec<u8>>, EapError> {
            // RFC 9190 §2.5: after a fatal alert nothing restarts or resumes
            // the conversation.
            if self.aborted {
                return Err(EapError::InvalidState);
            }
            // RFC 5216 §3.2: the S bit is only meaningful in an EAP-TLS Start
            // sent by the server. A peer that sets it would reset our
            // reassembly state and, with M, be acknowledged forever.
            if eap_tls_packet.flags.start() {
                return Err(EapError::InvalidState);
            }

            // Reassemble fragments if needed
            let tls_data = match self.context.process_incoming(eap_tls_packet)? {
                Some(data) => data,
                None => return Ok(None), // Need more fragments
            };

            let after_handshake = self.is_handshake_complete();

            let behind_finished = self.read_tls_message(&tls_data)?;

            // RFC 9190 §2.1.1, RFC 5216 §2.1.1: after its Finished the peer
            // only acknowledges. rustls accepts some records here without an
            // error, for example a warning alert or a KeyUpdate.
            let refused = if after_handshake && !tls_data.is_empty() {
                Some("TLS data after the end of the handshake")
            } else if behind_finished && !data_behind_finished {
                Some("TLS data behind the Finished of the peer")
            } else {
                None
            };
            if let Some(reason) = refused {
                self.abort(None);
                return Err(EapError::TlsError(reason.to_string()));
            }

            let conn = self.connection.as_mut().ok_or(EapError::InvalidState)?;

            // Update handshake state
            if conn.is_handshaking() {
                self.context.handshake_state = TlsHandshakeState::Handshaking;
            } else {
                self.context.handshake_state = TlsHandshakeState::Complete;
            }

            // Get TLS response data
            let mut response_buffer = Vec::new();
            if let Err(e) = conn.write_tls(&mut response_buffer) {
                self.abort(None);
                return Err(EapError::TlsError(format!("Failed to write TLS: {}", e)));
            }

            if response_buffer.is_empty() {
                Ok(None)
            } else {
                Ok(Some(response_buffer))
            }
        }

        /// Give a reassembled TLS message to rustls. An error of rustls or a
        /// `close_notify` of the peer aborts the conversation. Returns whether
        /// anything followed the record that completed the handshake.
        fn read_tls_message(&mut self, tls_data: &[u8]) -> Result<bool, EapError> {
            let conn = self.connection.as_mut().ok_or(EapError::InvalidState)?;

            // Feed the whole message to rustls, record by record, to see where
            // the handshake ends. rustls takes at most 4096 octets per
            // `read_tls` call, so a long record needs several.
            let mut behind_finished = false;
            let (mut record, mut rest) = split_first_record(tls_data);
            loop {
                let read = match conn.read_tls(&mut record) {
                    Ok(read) => read,
                    Err(e) => {
                        self.abort(None);
                        return Err(EapError::TlsError(format!("Failed to read TLS: {}", e)));
                    }
                };

                // The identity verifier needs the negotiated version (RFC
                // 9190 §2.1.8); the client's Certificate always arrives at
                // least one round after the ServerHello, so it is known by
                // then.
                if let Some(verifier) = &self.binding_verifier {
                    verifier.note_version(conn.protocol_version());
                }

                // Process TLS messages
                let peer_has_closed = match conn.process_new_packets() {
                    Ok(state) => state.peer_has_closed(),
                    Err(e) => {
                        // RFC 9190 §2.5: "After sending or receiving a TLS
                        // Error alert, the EAP-TLS server may only send an
                        // EAP-Failure." rustls queues an alert of its own if
                        // the peer's has the wrong level (RFC 8446 §6).
                        let received_alert = matches!(e, rustls::Error::AlertReceived(_));
                        let queued = if received_alert {
                            None
                        } else {
                            drain_tls(conn)
                        };
                        self.abort(queued);
                        return Err(tls_processing_error(&e));
                    }
                };
                // The same rule for `close_notify`, which rustls reports as a
                // state, not as an error, once the handshake is complete.
                //
                // Not reported at all: during the handshake, `user_canceled`
                // at warning level, and in TLS 1.2 (or before the version is
                // known) every warning alert, `close_notify` included. The
                // first is not a TLS Error alert. In TLS 1.2 a warning can be
                // one (RFC 9190 §2.1.4), `unknown_ca` for example, but the
                // rule above is for TLS 1.3 only, and RFC 5246 §7.2.2 lets the
                // connection continue. Alone in its message such an alert ends
                // the login, because the server has nothing to answer. In
                // front of handshake records it has no effect: the peer must
                // still complete the handshake. The fifth is an error. In
                // EAP-TEAP they are hidden in the tunnel as well. The tests
                // `rustls_hides_only_these_alerts` and
                // `a_hidden_alert_alone_ends_the_login` pin this.
                if peer_has_closed {
                    self.abort(None);
                    return Err(EapError::TlsError(
                        "the peer closed the TLS connection (close_notify)".to_string(),
                    ));
                }
                if record.is_empty() {
                    if rest.is_empty() {
                        break;
                    }
                    behind_finished |= !conn.is_handshaking();
                    (record, rest) = split_first_record(rest);
                } else if read == 0 {
                    // rustls reads nothing after a close_notify.
                    self.abort(None);
                    return Err(EapError::TlsError(
                        "TLS data after the end of the connection".to_string(),
                    ));
                }
            }
            Ok(behind_finished)
        }

        /// End the conversation after a TLS error: drop the connection, and
        /// keep what rustls queued if it ends in a fatal alert.
        pub(super) fn abort(&mut self, queued: Option<Vec<u8>>) {
            self.connection = None;
            self.aborted = true;
            self.commitment_sent = false;
            self.authorized_identity = None;
            self.context.msk = None;
            self.context.emsk = None;
            self.fatal_alert = queued.filter(|q| ends_with_alert(q));
            // RFC 5246 §7.2, RFC 9427 §3: no session outlives a failure.
            if let Some(sessions) = &self.sessions {
                sessions.discard();
            }
        }

        /// Whether the completed handshake resumed an earlier session.
        pub fn is_resumed(&self) -> bool {
            self.is_handshake_complete()
                && self.connection.as_ref().and_then(|c| c.handshake_kind())
                    == Some(rustls::HandshakeKind::Resumed)
        }

        /// A static code for the log if a known session the peer offered was
        /// not resumed, or this conversation's own cannot be stored. Each
        /// refusal is reported once.
        pub fn resumption_refusal(&self) -> Option<&'static str> {
            self.sessions.as_ref().and_then(|s| s.take_refusal())
        }

        /// Make this conversation's TLS session resumable. Call it when the
        /// Access-Accept with the EAP-Success is about to be sent, and only
        /// then: a session of a conversation that ends in EAP-Failure must
        /// not be resumed (RFC 9427 §3). Does nothing if there is no session
        /// to store. Without this call nothing is ever resumed.
        pub fn commit_resumption(&self) {
            if let Some(session) = self.take_accepted_session() {
                session.commit();
            }
        }

        /// The session [`Self::commit_resumption`] would store, for a caller
        /// that releases the conversation before its final decision. At most
        /// once per conversation.
        pub fn take_accepted_session(&self) -> Option<AcceptedSession> {
            self.accepted_session_for(None)
        }

        /// [`Self::take_accepted_session`]; an EAP-TEAP conversation names
        /// its authenticated inner identity.
        pub(super) fn accepted_session_for(
            &self,
            inner_identity: Option<String>,
        ) -> Option<AcceptedSession> {
            if !self.is_handshake_complete() {
                return None;
            }
            let conn = self.connection.as_ref()?;
            self.sessions.as_ref()?.take_accepted(
                conn.handshake_kind(),
                self.is_tls13(),
                self.verified_peer_certificates(),
                inner_identity,
            )
        }

        /// The peer's certificate chain once the handshake has completed. On
        /// a resumed TLS 1.2 handshake rustls reports the stored chain from
        /// the ClientHello on, before the peer has proved anything.
        fn verified_peer_certificates(&self) -> Option<&[pki_types::CertificateDer<'static>]> {
            if !self.is_handshake_complete() {
                return None;
            }
            self.connection.as_ref()?.peer_certificates()
        }

        /// Whether the TLS handshake failed. An aborted conversation has no
        /// connection, keys, commitment or Session-Id; the caller rejects
        /// whatever the peer sends next.
        pub fn is_aborted(&self) -> bool {
            self.aborted
        }

        /// Whether the server has processed a Response of the peer, be it one
        /// fragment of the ClientHello. From then on the peer may not decline
        /// the method any more (RFC 3748 §2.1).
        pub fn has_peer_answered(&self) -> bool {
            self.aborted
                || self.context.assembler.is_partial()
                || !matches!(
                    self.context.handshake_state,
                    TlsHandshakeState::Initial | TlsHandshakeState::Started
                )
        }

        /// The TLS record carrying the fatal alert rustls produced when the
        /// handshake failed (RFC 5216 §2.1.3, RFC 9190 §2.1.4, RFC 9930
        /// §3.9.2), at most once: `access_denied` when the in-handshake
        /// identity binding refused the certificate
        /// ([`Self::identity_reject_reason`] is then set), otherwise the
        /// alert rustls chose for the error (`unknown_ca`,
        /// `certificate_revoked`, `certificate_required`, `decrypt_error`,
        /// `protocol_version` and so on).
        ///
        /// Once handshake keys are in use in TLS 1.3 it is an encrypted
        /// record (outer type application_data), before that and in a full TLS
        /// 1.2 handshake a plaintext alert record. Server handshake records queued in the
        /// same round precede it. `None` when rustls sent no alert: the
        /// failure was an alert of the peer, or not a TLS error.
        ///
        /// The conversation is already aborted ([`Self::is_aborted`]); the
        /// caller sends this and then rejects, whatever the peer answers.
        pub fn take_fatal_alert(&mut self) -> Option<Vec<u8>> {
            self.fatal_alert.take()
        }

        /// The static reason code with which the in-handshake identity
        /// binding refused the certificate (the codes of
        /// [`NoMatchReason::as_str`] / [`PeerIdentityError::as_str`]).
        pub fn identity_reject_reason(&self) -> Option<&'static str> {
            self.binding_verifier
                .as_ref()
                .and_then(|v| v.rejection_reason())
        }

        /// Check if handshake is complete
        pub fn is_handshake_complete(&self) -> bool {
            !self.aborted
                && self
                    .connection
                    .as_ref()
                    .map(|c| !c.is_handshaking())
                    .unwrap_or(false)
        }

        /// The cipher suite negotiated in the handshake, once known. EAP-TEAP
        /// derives its PRF and Compound-MAC hash from it (RFC 9930 §6.2, §6.3).
        pub fn negotiated_cipher_suite(&self) -> Option<rustls::SupportedCipherSuite> {
            self.connection
                .as_ref()
                .and_then(|c| c.negotiated_cipher_suite())
        }

        /// True once the TLS handshake has negotiated TLS 1.3. EAP-TLS over
        /// TLS 1.3 (RFC 9190) needs the commitment-message exchange; EAP-TLS
        /// over TLS 1.2 (RFC 5216) does not.
        pub fn is_tls13(&self) -> bool {
            self.connection.as_ref().and_then(|c| c.protocol_version())
                == Some(rustls::ProtocolVersion::TLSv1_3)
        }

        /// Whether the RFC 9190 Section 2.5 commitment message has been sent.
        pub fn commitment_sent(&self) -> bool {
            self.commitment_sent
        }

        /// Abort a completed TLS 1.3 handshake after an authorization denial.
        /// The encrypted alert is available through `take_fatal_alert`.
        pub fn deny_authorization(&mut self) {
            if self.commitment_sent || !self.is_handshake_complete() || !self.is_tls13() {
                return;
            }
            let mut record = Vec::new();
            let queued = self.connection.as_mut().is_some_and(|conn| {
                conn.send_access_denied()
                    && conn.write_tls(&mut record).is_ok()
                    && !record.is_empty()
            });
            self.abort(None);
            self.fatal_alert = queued.then_some(record);
        }

        /// Emit the RFC 9190 Section 2.5 "protected success indication": a TLS
        /// 1.3 application-data record whose payload is a single `0x00` octet.
        /// The caller fragments the returned record into an EAP-Request and
        /// sends EAP-Success only after the peer acknowledges it. May only be
        /// called once the handshake is complete; sets [`Self::commitment_sent`].
        pub fn write_commitment_record(&mut self) -> Result<Vec<u8>, EapError> {
            use std::io::Write as _;
            // RFC 9190 §2.5: never a commitment after an alert.
            if self.aborted {
                return Err(EapError::InvalidState);
            }
            let conn = self.connection.as_mut().ok_or(EapError::InvalidState)?;
            if conn.is_handshaking() {
                return Err(EapError::InvalidState);
            }
            conn.writer()
                .write_all(&[0x00])
                .map_err(|e| EapError::TlsError(format!("Failed to queue commitment: {}", e)))?;
            let mut record = Vec::new();
            conn.write_tls(&mut record).map_err(|e| {
                EapError::TlsError(format!("Failed to encode commitment record: {}", e))
            })?;
            if record.is_empty() {
                return Err(EapError::TlsError(
                    "commitment message produced no TLS record".to_string(),
                ));
            }
            self.commitment_sent = true;
            Ok(record)
        }

        /// True if there are still outgoing TLS fragments queued from a
        /// previous response that the peer hasn't received yet. The peer
        /// sends an EAP-TLS ACK (empty payload) after each non-final
        /// fragment; the caller should send the next queued fragment in
        /// that case instead of asking rustls for more data.
        pub fn has_pending_fragments(&self) -> bool {
            self.context.has_pending_fragments()
        }

        /// Pop the next outgoing TLS fragment, advancing the cursor.
        /// Returns `None` when no fragments remain.
        pub fn next_outgoing_fragment(&mut self) -> Option<EapTlsPacket> {
            self.context.get_next_fragment().cloned()
        }

        /// Queue a TLS message for transmission, splitting into fragments
        /// of at most `max_fragment_size` bytes. Resets the fragment cursor
        /// to zero. Caller then pulls fragments with `next_outgoing_fragment`.
        pub fn queue_outgoing_tls(&mut self, tls_data: Vec<u8>, max_fragment_size: usize) {
            self.context.queue_tls_data(tls_data, max_fragment_size);
        }

        /// Choose where the L flag goes on outbound messages. The default,
        /// [`LengthFlagPolicy::FragmentedOnly`], is the only one RFC 9190
        /// §2.1.9 (EAP-TLS) and RFC 7170 §3.7 (EAP-TEAP) allow.
        pub fn set_length_flag_policy(&mut self, policy: LengthFlagPolicy) {
            self.context.length_flag_policy = policy;
        }

        /// Extract keys after successful handshake
        ///
        /// Uses RFC 5705 Keying Material Exporter to derive MSK and EMSK
        /// directly from the TLS connection per RFC 5216 Section 2.3.
        ///
        /// This is the production implementation using rustls 0.23's built-in
        /// `export_keying_material()` method, which implements RFC 5705
        /// "Keying Material Exporters for Transport Layer Security (TLS)".
        ///
        /// # RFC 5216 Compliance
        ///
        /// The exporter parameters depend on the negotiated TLS version, and a
        /// peer uses the same rule, so both ends agree on the MSK:
        ///
        /// - **TLS 1.2** (RFC 5216 §2.3): label `"client EAP encryption"`,
        ///   no context, 128 octets.
        /// - **TLS 1.3** (RFC 9190 §2.3): label
        ///   `"EXPORTER_EAP_TLS_Key_Material"`, context = the one-octet EAP
        ///   Type-Code `0x0D`, 128 octets.
        ///
        /// In both cases the first 64 octets are the MSK and the last 64 the
        /// EMSK.
        ///
        /// The RFC 5705 exporter provides cryptographically secure key derivation
        /// that binds the keys to the specific TLS session, preventing key reuse
        /// across different sessions or connections.
        ///
        /// # Security Notes
        ///
        /// - MSK is used for deriving WPA/WPA2 PTK (Pairwise Transient Key)
        /// - EMSK is reserved for future use (e.g., fast re-authentication)
        /// - Keys are derived from TLS master secret + session parameters
        /// - Unique per TLS session (bound to handshake parameters)
        ///
        /// # Returns
        ///
        /// - `Ok(())` - Keys successfully extracted and stored in context
        /// - `Err(EapError::InvalidState)` - Handshake not complete or no connection
        /// - `Err(EapError::TlsError)` - Failed to export keying material
        ///
        /// # Example
        ///
        /// ```no_run
        /// # use radius_proto::eap::eap_tls::EapTlsServer;
        /// # use std::sync::Arc;
        /// # let config = Arc::new(rustls::ServerConfig::builder().with_no_client_auth().with_cert_resolver(Arc::new(rustls::server::ResolvesServerCertUsingSni::new())));
        /// # let mut server = EapTlsServer::new(config);
        /// // After TLS handshake completes...
        /// server.extract_keys()?;
        /// let msk = server.get_msk().expect("MSK should be available");
        /// let emsk = server.get_emsk().expect("EMSK should be available");
        /// # Ok::<(), radius_proto::eap::EapError>(())
        /// ```
        pub fn extract_keys(&mut self) -> Result<(), EapError> {
            if !self.is_handshake_complete() {
                return Err(EapError::InvalidState);
            }

            let conn = self.connection.as_ref().ok_or(EapError::InvalidState)?;

            // RFC 5705 keying material exporter, parameterised per TLS version:
            // RFC 9190 §2.3 for TLS 1.3, RFC 5216 §2.3 for TLS 1.2. Using the
            // TLS 1.2 label on a TLS 1.3 session would produce an MSK the
            // supplicant does not share, and the 4-way handshake would fail.
            let (label, context): (&[u8], Option<&[u8]>) =
                if conn.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3) {
                    (
                        b"EXPORTER_EAP_TLS_Key_Material",
                        Some(EAP_TLS_TYPE_CODE_CONTEXT),
                    )
                } else {
                    (b"client EAP encryption", None)
                };
            let mut keying_material = Zeroizing::new(vec![0u8; 128]);

            conn.export_keying_material(keying_material.as_mut_slice(), label, context)
                .map_err(|e| {
                    EapError::TlsError(format!("Failed to export keying material: {:?}", e))
                })?;

            // Split into MSK (first 64 bytes) and EMSK (last 64 bytes)
            let mut msk = Zeroizing::new([0u8; 64]);
            let mut emsk = Zeroizing::new([0u8; 64]);
            msk.copy_from_slice(&keying_material[..64]);
            emsk.copy_from_slice(&keying_material[64..]);

            self.context.msk = Some(msk);
            self.context.emsk = Some(emsk);

            Ok(())
        }

        /// Get the derived MSK (Master Session Key)
        pub fn get_msk(&self) -> Option<&[u8; 64]> {
            self.context.get_msk()
        }

        /// Get the derived EMSK (Extended Master Session Key)
        pub fn get_emsk(&self) -> Option<&[u8; 64]> {
            self.context.get_emsk()
        }

        /// Negotiated TLS protocol version, once the handshake has chosen one.
        pub fn protocol_version(&self) -> Option<rustls::ProtocolVersion> {
            self.connection.as_ref().and_then(|c| c.protocol_version())
        }

        /// EAP Session-Id (RFC 5247 §5) for the EAP-Key-Name RADIUS attribute.
        ///
        /// Defined by RFC 9190 §2.3 for TLS 1.3 as
        /// `0x0D || TLS-Exporter("EXPORTER_EAP_TLS_Method-Id", 0x0D, 64)`.
        /// The TLS 1.2 form (RFC 5216 §2.3, `0x0D || client.random ||
        /// server.random`) needs the handshake randoms, which rustls does not
        /// expose, so this returns `None` for TLS 1.2 sessions and before the
        /// handshake completes.
        pub fn session_id(&self) -> Option<Vec<u8>> {
            if self.aborted {
                return None;
            }
            let conn = self.connection.as_ref()?;
            if conn.is_handshaking()
                || conn.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3)
            {
                return None;
            }
            let mut method_id = vec![0u8; 64];
            conn.export_keying_material(
                method_id.as_mut_slice(),
                b"EXPORTER_EAP_TLS_Method-Id",
                Some(EAP_TLS_TYPE_CODE_CONTEXT),
            )
            .ok()?;
            let mut session_id = Vec::with_capacity(1 + method_id.len());
            session_id.push(EAP_TLS_TYPE_CODE);
            session_id.extend_from_slice(&method_id);
            Some(session_id)
        }

        /// Export keying material from the TLS connection (RFC 5705)
        ///
        /// Generic wrapper around rustls' `export_keying_material` for callers
        /// that need a labeled exporter other than the EAP-TLS MSK/EMSK derivation
        /// (e.g. EAP-TEAP's `session_key_seed`, RFC 9930 §6.1).
        ///
        /// # Arguments
        /// * `label` - Exporter label, per the consuming RFC
        /// * `context` - Optional context value (None for empty context)
        /// * `length` - Number of bytes of keying material to derive
        ///
        /// # Errors
        /// Returns `EapError::InvalidState` if the TLS handshake is not complete,
        /// or `EapError::TlsError` if the underlying export fails.
        pub fn export_keying_material(
            &self,
            label: &[u8],
            context: Option<&[u8]>,
            length: usize,
        ) -> Result<Zeroizing<Vec<u8>>, EapError> {
            if !self.is_handshake_complete() {
                return Err(EapError::InvalidState);
            }
            let conn = self.connection.as_ref().ok_or(EapError::InvalidState)?;
            // Output buffer; the exporter overwrites every octet, so it starts
            // from random bytes rather than a literal.
            let mut output: Zeroizing<Vec<u8>> =
                Zeroizing::new((0..length).map(|_| rand::random::<u8>()).collect());
            conn.export_keying_material(output.as_mut_slice(), label, context)
                .map_err(|e| {
                    EapError::TlsError(format!("export_keying_material failed: {:?}", e))
                })?;
            Ok(output)
        }

        /// Get reference to the context
        pub fn context(&self) -> &EapTlsContext {
            &self.context
        }

        /// Get mutable reference to the context
        pub fn context_mut(&mut self) -> &mut EapTlsContext {
            &mut self.context
        }

        /// Get client certificate information (if mutual TLS)
        ///
        /// Returns the peer's certificate chain if client certificate
        /// authentication was performed during the TLS handshake, or during the
        /// full handshake of the session this one resumed.
        ///
        /// # Returns
        /// * `Some(Vec<Vec<u8>>)` - Client certificate chain (DER encoded)
        /// * `None` - No client certificate or handshake not complete
        pub fn get_peer_certificates(&self) -> Option<Vec<Vec<u8>>> {
            self.verified_peer_certificates()
                .map(|certs| certs.iter().map(|c| c.as_ref().to_vec()).collect())
        }

        /// Get mutable access to the underlying TLS connection
        ///
        /// This is used by EAP-TEAP to encrypt/decrypt Phase 2 application data.
        ///
        /// # Returns
        /// * `Ok(&mut ServerConnection)` - Mutable reference to TLS connection
        /// * `Err(EapError)` - Connection not initialized
        ///
        /// # Example
        ///
        /// ```no_run
        /// # use radius_proto::eap::eap_tls::EapTlsServer;
        /// # use std::sync::Arc;
        /// # use std::io::Write;
        /// # let config = Arc::new(rustls::ServerConfig::builder().with_no_client_auth().with_single_cert(vec![], rustls::pki_types::PrivateKeyDer::Pkcs8(vec![].into())).unwrap());
        /// # let mut server = EapTlsServer::new(config);
        /// # server.initialize_connection().unwrap();
        /// // After handshake is complete, write application data
        /// let conn = server.get_connection_mut()?;
        /// conn.writer().write_all(b"application data")?;
        /// # Ok::<(), Box<dyn std::error::Error>>(())
        /// ```
        pub fn get_connection_mut(&mut self) -> Result<&mut rustls::ServerConnection, EapError> {
            self.connection.as_mut().ok_or(EapError::TlsError(
                "TLS connection not initialized".to_string(),
            ))
        }

        /// Match the peer's end-entity certificate against the EAP identity.
        ///
        /// RFC 5216 §5.2: the Peer-Id comes from the certificate's
        /// subjectAltName, or from the subject name when it has none. The
        /// rules (see [`match_peer_identity`] for the full list):
        ///
        /// * `rfc822Name` and UPN otherName (1.3.6.1.4.1.311.20.2.3) entries
        ///   are compared with an identity of the form `local@domain`: local
        ///   part exact, domain ASCII case-insensitive.
        /// * `dNSName` entries are compared with an identity without `@`,
        ///   ASCII case-insensitive; wildcards never match.
        /// * The Subject CN is used only when the certificate has no
        ///   `rfc822Name`, `dNSName` or UPN entry, and then must be the only
        ///   CN and equal the identity exactly. This is RFC 5216 §5.2 /
        ///   RFC 9190 §2.2 local policy modelled on RFC 6125 §6.4.4 (RFC 9525
        ///   §6.3); URI, SRV, IP and other SAN types do not block it.
        /// * No realm stripping, decoration removal or substring matching.
        ///
        /// This is the named path only; an anonymous outer identity is bound
        /// with [`Self::bind_anonymous_peer`] instead.
        ///
        /// Returns `Ok(NoMatch(NoPeerCertificate))` when the peer presented
        /// no certificate or the handshake is not complete. Only
        /// `Ok(Matched(_))` may lead to an accept; callers reject on every
        /// other outcome, including `Err`.
        pub fn peer_identity(&self, identity: &str) -> Result<PeerIdentity, PeerIdentityError> {
            let Some(certs) = self.verified_peer_certificates() else {
                return Ok(PeerIdentity::NoMatch(NoMatchReason::NoPeerCertificate));
            };
            // The first certificate is the end-entity certificate.
            match certs.first() {
                Some(end_entity) => match_peer_identity(end_entity.as_ref(), identity),
                None => Ok(PeerIdentity::NoMatch(NoMatchReason::NoPeerCertificate)),
            }
        }

        /// Bind an anonymous outer identity (`@realm`, `anonymous@realm`) to
        /// the peer's certificate and store the resulting Peer-Id.
        ///
        /// RFC 9190 §2.1.8: EAP-TLS 1.3 implementations MUST support
        /// anonymous NAIs; RFC 9190 §2.2: the outer identity is then not used
        /// for authorization, the certificate Peer-Id is (RFC 5216 §5.2).
        /// `realm` is the realm of [`OuterIdentity::Anonymous`].
        ///
        /// Order: any stored Peer-Id is cleared; no or empty certificate
        /// chain → `NoMatch(NoPeerCertificate)` (a certificate is always
        /// required here, whatever [`Self::client_cert_required`] says); a
        /// conversation that is not TLS 1.3 → `NoMatch(AnonymousRequiresTls13)`
        /// (in TLS 1.2 the Certificate travels in clear, so there is no
        /// privacy to gain); otherwise [`match_anonymous_peer_identity`]
        /// against the end-entity certificate. The Peer-Id is stored only on
        /// `Matched`, and is then returned by [`Self::authorized_identity`].
        ///
        /// This method does not check [`Self::allow_anonymous_identity`]:
        /// the caller is the policy point. Callers reject on every outcome
        /// but `Ok(Matched(_))`.
        pub fn bind_anonymous_peer(
            &mut self,
            realm: &str,
        ) -> Result<PeerIdentity, PeerIdentityError> {
            let rule = TlsIdentityRule::Anonymous {
                realm: realm.to_owned(),
            };
            // The anonymous path always applies, so this is always `Some`.
            self.bind_peer_identity(&rule)
                .unwrap_or(Ok(PeerIdentity::NoMatch(NoMatchReason::NoPeerCertificate)))
        }

        /// Bind the peer's end-entity certificate to `rule` once the
        /// handshake has completed: the post-handshake check, which runs even
        /// when the in-handshake [`TlsIdentityBindingVerifier`] already
        /// passed (defence in depth). Same rule, same matchers.
        ///
        /// `None` when the binding does not apply (named path, certificate
        /// optional and none presented: server-only authentication). Any
        /// stored Peer-Id is cleared first and set again only on an
        /// anonymous match. An aborted conversation never matches. Callers
        /// reject on every outcome but `Some(Ok(Matched(_)))`.
        pub fn bind_peer_identity(
            &mut self,
            rule: &TlsIdentityRule,
        ) -> Option<Result<PeerIdentity, PeerIdentityError>> {
            self.authorized_identity = None;
            if self.aborted {
                return Some(Ok(rule.check_without_certificate().outcome()));
            }
            let tls13 = self.is_tls13();
            let certs = self.verified_peer_certificates();
            if !rule.applies(self.client_cert_required, certs.is_some()) {
                return None;
            }
            // The first certificate is the end-entity certificate.
            let check = match certs.and_then(|c| c.first()) {
                Some(end_entity) => rule.check(end_entity.as_ref(), tls13),
                None => Ok(rule.check_without_certificate()),
            };
            Some(check.map(|check| match check {
                PeerIdentityCheck::Matched { by, peer_id } => {
                    self.authorized_identity = peer_id;
                    PeerIdentity::Matched(by)
                }
                PeerIdentityCheck::NoMatch(reason) => PeerIdentity::NoMatch(reason),
            }))
        }

        /// The Peer-Id stored by [`Self::bind_anonymous_peer`]: the identity
        /// to authorize, audit and return as User-Name. `None` on the named
        /// path, where the authorized identity is the RADIUS User-Name.
        pub fn authorized_identity(&self) -> Option<&str> {
            self.authorized_identity
                .as_ref()
                .map(AuthenticatedPeerId::as_str)
        }

        /// Verify that the client certificate identifies the EAP identity.
        ///
        /// A boolean wrapper over [`Self::peer_identity`], which applies
        /// RFC 5216 §5.2 SubjectAltName matching with a strict Subject CN
        /// fallback. Named path only: an anonymous NAI never matches here
        /// (see [`Self::bind_anonymous_peer`]).
        ///
        /// # Arguments
        /// * `expected_identity` - The identity the server authorizes as:
        ///   the RADIUS User-Name (RFC 3579 §2.1), which the NAS copies from
        ///   the EAP-Response/Identity but which may differ from it
        ///
        /// # Returns
        /// * `Ok(true)` - The certificate identifies `expected_identity`
        /// * `Ok(false)` - No certificate, or it names a different identity
        /// * `Err(_)` - The certificate is unusable for identity (unparsable,
        ///   duplicate or unknown critical extension, malformed SAN). The
        ///   error carries only a static reason code, never certificate data.
        pub fn verify_peer_identity(&self, expected_identity: &str) -> Result<bool, EapError> {
            match self.peer_identity(expected_identity) {
                Ok(outcome) => Ok(outcome.is_matched()),
                Err(e) => Err(EapError::CertificateError(e.as_str().into())),
            }
        }
    }

    /// Helper trait for EAP-TLS authentication
    ///
    /// Implement this trait to handle EAP-TLS authentication in your
    /// RADIUS server.
    #[cfg(feature = "tls")]
    pub trait EapTlsAuthHandler: Send + Sync {
        /// Authenticate user with EAP-TLS
        ///
        /// # Arguments
        /// * `username` - User identity from EAP-Identity
        /// * `eap_tls_server` - EAP-TLS server handler
        ///
        /// # Returns
        /// * `Ok(true)` - Authentication successful
        /// * `Ok(false)` - Authentication failed
        /// * `Err(_)` - Error occurred
        fn authenticate_eap_tls(
            &self,
            username: &str,
            eap_tls_server: &EapTlsServer,
        ) -> Result<bool, EapError>;

        /// Get server certificate configuration
        fn get_tls_config(&self) -> &TlsCertificateConfig;
    }
}

/// EAP authentication state
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EapState {
    /// Initial state - awaiting identity request
    Initialize,
    /// Identity request sent, awaiting response
    IdentityRequested,
    /// Identity received, selecting method
    IdentityReceived,
    /// Authentication method selected, awaiting challenge response
    MethodRequested,
    /// Challenge sent, awaiting response
    ChallengeRequested,
    /// Response received, validating
    ResponseReceived,
    /// Authentication succeeded
    Success,
    /// Authentication failed
    Failure,
    /// Timeout occurred
    Timeout,
}

impl EapState {
    /// Check if this is a terminal state
    pub fn is_terminal(&self) -> bool {
        matches!(
            self,
            EapState::Success | EapState::Failure | EapState::Timeout
        )
    }

    /// Check if this state can transition to another state
    pub fn can_transition_to(&self, next: &EapState) -> bool {
        match (self, next) {
            // From Initialize
            (EapState::Initialize, EapState::IdentityRequested) => true,

            // From IdentityRequested
            (EapState::IdentityRequested, EapState::IdentityReceived) => true,
            (EapState::IdentityRequested, EapState::Failure) => true,
            (EapState::IdentityRequested, EapState::Timeout) => true,

            // From IdentityReceived
            (EapState::IdentityReceived, EapState::MethodRequested) => true,
            (EapState::IdentityReceived, EapState::Failure) => true,

            // From MethodRequested
            (EapState::MethodRequested, EapState::ChallengeRequested) => true,
            (EapState::MethodRequested, EapState::Failure) => true,
            (EapState::MethodRequested, EapState::Timeout) => true,

            // From ChallengeRequested
            (EapState::ChallengeRequested, EapState::ResponseReceived) => true,
            (EapState::ChallengeRequested, EapState::Failure) => true,
            (EapState::ChallengeRequested, EapState::Timeout) => true,

            // From ResponseReceived
            (EapState::ResponseReceived, EapState::Success) => true,
            (EapState::ResponseReceived, EapState::Failure) => true,
            (EapState::ResponseReceived, EapState::ChallengeRequested) => true, // For multi-round auth

            // Terminal states can't transition
            _ if self.is_terminal() => false,

            // Default: no transition
            _ => false,
        }
    }
}

/// EAP session state for tracking authentication progress
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone)]
pub struct EapSession {
    /// Session identifier (typically username or session ID)
    pub session_id: String,
    /// Current authentication state
    pub state: EapState,
    /// Current EAP identifier (increments with each request)
    pub current_identifier: u8,
    /// Selected EAP method
    pub eap_method: Option<EapType>,
    /// User identity (from Identity response)
    pub identity: Option<String>,
    /// The EAP-Request sent last, set by [`next_request`](Self::next_request).
    /// It is sent again after an invalid Response
    /// ([`ResponseClaim::UnexpectedType`]).
    pub last_request: Option<EapPacket>,
    /// Challenge data (method-specific)
    pub challenge: Option<Vec<u8>>,
    /// Session creation timestamp (Unix epoch seconds)
    pub created_at: u64,
    /// Last activity timestamp (Unix epoch seconds)
    pub last_activity: u64,
    /// Number of authentication attempts
    pub attempt_count: u32,
    /// Position in the owning [`EapSessionManager`]'s least-recently-used
    /// order (larger = touched more recently). Maintained by the manager.
    #[cfg_attr(feature = "serde", serde(default))]
    pub lru_seq: u64,
    /// Identifier of the EAP-Request this server sent last and has not yet
    /// accepted a Response to (RFC 3748 §4.1). Set by
    /// [`next_identifier`](Self::next_identifier) and consumed by
    /// [`EapSessionManager::claim_response`]; `None` while a Response is
    /// being processed or before the first Request.
    #[cfg_attr(feature = "serde", serde(default))]
    pub outstanding_identifier: Option<u8>,
    /// Opaque binding of the conversation to whoever started it (for the
    /// RADIUS server: the NAS and the User-Name). A Response presented with
    /// a different binding is refused by
    /// [`EapSessionManager::claim_response`] without touching the session.
    #[cfg_attr(feature = "serde", serde(default))]
    pub peer_binding: Vec<u8>,
    /// Largest EAP packet, header included, that may be sent to the peer in
    /// this conversation. Private, so that it can only shrink: it is set by
    /// [`EapSessionManager::create_session_with_limit`] and lowered by
    /// [`limit_eap_packet`](Self::limit_eap_packet).
    #[cfg_attr(
        feature = "serde",
        serde(default = "EapSession::default_max_eap_packet")
    )]
    max_eap_packet: usize,
    /// Responses of a Type the outstanding Request does not allow, counted by
    /// [`EapSessionManager::claim_response`] over the whole conversation.
    #[cfg_attr(feature = "serde", serde(default))]
    invalid_responses: u8,
}

impl EapSession {
    /// Largest EAP packet sent when the link's MTU is not known. RFC 3748
    /// §3.1 \[4\]: a method can assume an EAP MTU of at least 1020 octets
    /// "in the absence of other information".
    pub const DEFAULT_MAX_EAP_PACKET: usize = 1020;

    /// Octets of an EAP Request before its Type-Data: Code, Identifier,
    /// Length (2) and Type (RFC 3748 §4.1).
    pub const REQUEST_HEADER_LEN: usize = 5;

    /// Invalid Responses that a conversation survives. RFC 3579 §2.2: "By
    /// default a value of 5 invalid EAP packets is recommended."
    pub const MAX_INVALID_RESPONSES: u8 = 5;

    #[cfg(feature = "serde")]
    fn default_max_eap_packet() -> usize {
        Self::DEFAULT_MAX_EAP_PACKET
    }

    /// Send no EAP packet above `max_eap_packet` octets from now on. The
    /// limit only shrinks: RFC 3579 §2.4 applies a Framed-MTU to "any
    /// subsequent packet in this EAP conversation".
    pub fn limit_eap_packet(&mut self, max_eap_packet: usize) {
        self.max_eap_packet = self.max_eap_packet.min(max_eap_packet);
    }

    /// Largest EAP packet, header included, that may be sent to the peer.
    pub fn max_eap_packet(&self) -> usize {
        self.max_eap_packet
    }

    /// Largest Type-Data that fits in an EAP Request of
    /// [`max_eap_packet`](Self::max_eap_packet) octets.
    pub fn max_type_data(&self) -> usize {
        self.max_eap_packet.saturating_sub(Self::REQUEST_HEADER_LEN)
    }

    /// Create a new EAP session
    pub fn new(session_id: String) -> Self {
        let now = unix_now_secs();

        Self {
            session_id,
            state: EapState::Initialize,
            current_identifier: 0,
            eap_method: None,
            identity: None,
            last_request: None,
            challenge: None,
            created_at: now,
            last_activity: now,
            attempt_count: 0,
            lru_seq: 0,
            outstanding_identifier: None,
            peer_binding: Vec::new(),
            max_eap_packet: Self::DEFAULT_MAX_EAP_PACKET,
            invalid_responses: 0,
        }
    }

    /// Transition to a new state
    pub fn transition(&mut self, new_state: EapState) -> Result<(), EapError> {
        if !self.state.can_transition_to(&new_state) {
            return Err(EapError::InvalidState);
        }

        self.state = new_state;
        self.update_activity();
        Ok(())
    }

    /// Seed the Identifier sequence from the peer's EAP-Response/Identity.
    ///
    /// The NAS chose the Identifier of its EAP-Request/Identity and the peer
    /// echoed it in the Response; RFC 3748 §4.1 requires every new Request to
    /// carry an Identifier different from the previous one, so the first
    /// Request this server sends must not reuse it. After this call
    /// [`next_identifier`](Self::next_identifier) yields
    /// `response_identifier + 1` (mod 256).
    pub fn seed_identifier_after(&mut self, response_identifier: u8) {
        self.current_identifier = response_identifier.wrapping_add(1);
    }

    /// Identifier for the next EAP-Request, which becomes the outstanding
    /// Request: only a Response carrying this Identifier is accepted next
    /// (RFC 3748 §4.1, see [`EapSessionManager::claim_response`]).
    pub fn next_identifier(&mut self) -> u8 {
        let id = self.current_identifier;
        self.current_identifier = self.current_identifier.wrapping_add(1);
        self.outstanding_identifier = Some(id);
        self.update_activity();
        id
    }

    /// The next EAP-Request, of Type `eap_type` with `data`, under a new
    /// Identifier ([`next_identifier`](Self::next_identifier)). The session
    /// keeps a copy in [`last_request`](Self::last_request).
    pub fn next_request(&mut self, eap_type: EapType, data: Vec<u8>) -> EapPacket {
        let identifier = self.next_identifier();
        let request = EapPacket::new(EapCode::Request, identifier, Some(eap_type), data);
        self.last_request = Some(request.clone());
        request
    }

    /// Update last activity timestamp
    pub fn update_activity(&mut self) {
        self.last_activity = unix_now_secs();
    }

    /// Check if session has timed out
    pub fn is_timed_out(&self, timeout_seconds: u64) -> bool {
        self.is_timed_out_at(unix_now_secs(), timeout_seconds)
    }

    /// Whether the session has been idle for more than `timeout_seconds` as
    /// of `now_secs` (Unix epoch seconds). A `last_activity` in the future
    /// counts as idle for zero seconds.
    pub fn is_timed_out_at(&self, now_secs: u64, timeout_seconds: u64) -> bool {
        now_secs.saturating_sub(self.last_activity) > timeout_seconds
    }

    /// Get session age in seconds
    pub fn age(&self) -> u64 {
        // The clock may have been set back since.
        unix_now_secs().saturating_sub(self.created_at)
    }

    /// Increment attempt counter
    pub fn increment_attempts(&mut self) {
        self.attempt_count += 1;
        self.update_activity();
    }

    /// Check if maximum attempts exceeded
    pub fn is_max_attempts_exceeded(&self, max_attempts: u32) -> bool {
        self.attempt_count >= max_attempts
    }
}

/// Current Unix time in whole seconds.
fn unix_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Outcome of [`EapSessionManager::claim_response`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponseClaim {
    /// The Response may be processed; the outstanding Identifier has been
    /// consumed, so no other Response is accepted until the next Request.
    Claimed,
    /// No live session by that ID.
    UnknownSession,
    /// The session was started by someone else (different binding). The
    /// session is left untouched.
    BindingMismatch,
    /// The Response does not answer the outstanding Request (stale,
    /// duplicated or out of order, or another Response is being processed).
    /// The session is left untouched.
    IdentifierMismatch,
    /// The Response answers the outstanding Request, but with a Type that it
    /// does not allow (RFC 3748 §4.1). It is only counted: the Request stays
    /// outstanding, so the peer's valid Response is still accepted.
    UnexpectedType,
    /// As [`Self::UnexpectedType`], after
    /// [`EapSession::MAX_INVALID_RESPONSES`] others. The outstanding
    /// Identifier has been consumed; the caller ends the conversation.
    TooManyInvalid,
}

/// Why [`EapSessionManager`] evicted a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvictionReason {
    /// Idle for longer than the manager's timeout.
    Idle,
    /// The manager was at its maximum session count and this was the
    /// least recently used session.
    Capacity,
}

/// EAP session manager for tracking multiple concurrent sessions.
///
/// Sessions are kept in least-recently-used order: every lookup through
/// [`get_session_mut`](Self::get_session_mut) moves the session to the most
/// recent end. [`evict`](Self::evict) drops sessions idle for longer than the
/// timeout and, when the store is at [`max_sessions`](Self::max_sessions),
/// the least recently used ones, so the number of live sessions (and the
/// per-session TLS state the caller keeps alongside them) is bounded even
/// when an unauthenticated peer starts conversations and never finishes
/// them.
#[derive(Debug)]
pub struct EapSessionManager {
    /// Active sessions indexed by session ID
    sessions: std::collections::HashMap<String, EapSession>,
    /// Least-recently-used order: `lru_seq` → session ID, oldest first.
    lru: std::collections::BTreeMap<u64, String>,
    /// Next `lru_seq` to hand out.
    next_seq: u64,
    /// Default session timeout in seconds
    default_timeout: u64,
    /// Maximum authentication attempts per session
    #[allow(dead_code)]
    max_attempts: u32,
    /// Upper bound on live sessions enforced by [`Self::evict`].
    max_sessions: usize,
}

impl EapSessionManager {
    /// Default idle timeout, seconds. An EAP conversation that has not
    /// advanced in two minutes has been abandoned by every NAS retransmission
    /// schedule in use (RFC 3748 §4.3 suggests a few retries a few seconds
    /// apart).
    pub const DEFAULT_IDLE_TIMEOUT_SECS: u64 = 120;

    /// Default maximum number of live sessions. Chosen against the server's
    /// default rate limits (100 req/s per client, 1000 req/s global) and the
    /// per-session memory of an EAP-TLS conversation (a rustls connection
    /// plus at most 64 KiB of inbound fragment reassembly): 4096 sessions
    /// bound the store to a few hundred MiB in the worst case while leaving
    /// more than an order of magnitude of headroom over the number of
    /// handshakes the global rate limit lets through in a few seconds.
    pub const DEFAULT_MAX_SESSIONS: usize = 4096;

    /// Create a new session manager
    pub fn new() -> Self {
        Self::with_config(300, 3)
    }

    /// Create a new session manager with custom settings
    pub fn with_config(timeout_seconds: u64, max_attempts: u32) -> Self {
        Self {
            sessions: std::collections::HashMap::new(),
            lru: std::collections::BTreeMap::new(),
            next_seq: 1,
            default_timeout: timeout_seconds,
            max_attempts,
            max_sessions: Self::DEFAULT_MAX_SESSIONS,
        }
    }

    /// Idle timeout in seconds used by [`Self::evict`] and
    /// [`Self::cleanup_timed_out`].
    pub fn idle_timeout_secs(&self) -> u64 {
        self.default_timeout
    }

    /// Set the idle timeout in seconds.
    pub fn set_idle_timeout_secs(&mut self, timeout_seconds: u64) {
        self.default_timeout = timeout_seconds;
    }

    /// Maximum number of live sessions [`Self::evict`] keeps.
    pub fn max_sessions(&self) -> usize {
        self.max_sessions
    }

    /// Set the maximum number of live sessions. Zero is treated as one so
    /// that a session can always be created.
    pub fn set_max_sessions(&mut self, max_sessions: usize) {
        self.max_sessions = max_sessions.max(1);
    }

    /// Move `session_id` to the most-recently-used end of the LRU order.
    fn touch(&mut self, session_id: &str) {
        let Some(session) = self.sessions.get_mut(session_id) else {
            return;
        };
        self.lru.remove(&session.lru_seq);
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        session.lru_seq = seq;
        session.update_activity();
        self.lru.insert(seq, session_id.to_string());
    }

    /// Create a new session
    ///
    /// Does not evict anything; call [`Self::evict`] first to keep the store
    /// within its bounds.
    pub fn create_session(&mut self, session_id: String) -> &mut EapSession {
        self.create_session_with_limit(session_id, EapSession::DEFAULT_MAX_EAP_PACKET)
    }

    /// [`Self::create_session`] for a conversation whose EAP packets, header
    /// included, are at most `max_eap_packet` octets. From then on the limit
    /// can only be lowered ([`EapSession::limit_eap_packet`]).
    pub fn create_session_with_limit(
        &mut self,
        session_id: String,
        max_eap_packet: usize,
    ) -> &mut EapSession {
        if let Some(old) = self.sessions.remove(&session_id) {
            self.lru.remove(&old.lru_seq);
        }
        let mut session = EapSession::new(session_id.clone());
        session.max_eap_packet = max_eap_packet;
        self.sessions.insert(session_id.clone(), session);
        self.touch(&session_id);
        self.sessions.get_mut(&session_id).unwrap()
    }

    /// Get an existing session without changing its LRU position.
    pub fn get_session(&self, session_id: &str) -> Option<&EapSession> {
        self.sessions.get(session_id)
    }

    /// Get a mutable reference to an existing session, marking it as the
    /// most recently used.
    pub fn get_session_mut(&mut self, session_id: &str) -> Option<&mut EapSession> {
        self.touch(session_id);
        self.sessions.get_mut(session_id)
    }

    /// Admit an EAP-Response for processing.
    ///
    /// Checks, in this order and without changing the session's LRU
    /// position or activity time, that `session_id` names a live session,
    /// that the session's [`peer_binding`](EapSession::peer_binding) equals
    /// `binding`, and that `identifier` is the Identifier of the outstanding
    /// Request (RFC 3748 §4.1: a Response whose Identifier does not match is
    /// silently discarded, which also catches stale duplicates). On success the
    /// outstanding Identifier is consumed, so a second copy of the Response
    /// (a duplicate, or one racing it) is refused until the server has sent
    /// its next Request. Any refusal so far leaves the session exactly as it
    /// was.
    ///
    /// Last, `type_allowed` says whether the Type of the Response may answer
    /// the outstanding Request. It sees the session before the Identifier is
    /// consumed. A Response it refuses changes only the count of invalid
    /// ones, up to [`EapSession::MAX_INVALID_RESPONSES`]. Nobody who does not
    /// pass the checks before it can raise that count.
    pub fn claim_response(
        &mut self,
        session_id: &str,
        binding: &[u8],
        identifier: u8,
        type_allowed: impl FnOnce(&EapSession) -> bool,
    ) -> ResponseClaim {
        let Some(session) = self.sessions.get_mut(session_id) else {
            return ResponseClaim::UnknownSession;
        };
        if session.peer_binding != binding {
            return ResponseClaim::BindingMismatch;
        }
        if session.outstanding_identifier != Some(identifier) {
            return ResponseClaim::IdentifierMismatch;
        }
        if !type_allowed(session) {
            if session.invalid_responses < EapSession::MAX_INVALID_RESPONSES {
                session.invalid_responses += 1;
                return ResponseClaim::UnexpectedType;
            }
            session.outstanding_identifier = None;
            return ResponseClaim::TooManyInvalid;
        }
        session.outstanding_identifier = None;
        ResponseClaim::Claimed
    }

    /// Remove a session
    pub fn remove_session(&mut self, session_id: &str) -> Option<EapSession> {
        let session = self.sessions.remove(session_id)?;
        self.lru.remove(&session.lru_seq);
        Some(session)
    }

    /// Get or create a session
    pub fn get_or_create_session(&mut self, session_id: String) -> &mut EapSession {
        if !self.sessions.contains_key(&session_id) {
            self.create_session(session_id.clone());
        }
        self.get_session_mut(&session_id).unwrap()
    }

    /// Evict sessions so that one more can be created within bounds: first
    /// every session idle for longer than the timeout (as of `now_secs`),
    /// then, while the store holds `max_sessions` or more, the least
    /// recently used ones. Returns the evicted session IDs with the reason,
    /// so the caller can drop whatever it keeps per session.
    pub fn evict_at(&mut self, now_secs: u64) -> Vec<(String, EvictionReason)> {
        let mut evicted = self.evict_idle_at(now_secs);

        while self.sessions.len() >= self.max_sessions {
            let Some((_, id)) = self.lru.pop_first() else {
                // Sessions inserted behind the manager's back carry no LRU
                // entry; evict any of them.
                let Some(id) = self.sessions.keys().next().cloned() else {
                    break;
                };
                self.sessions.remove(&id);
                evicted.push((id, EvictionReason::Capacity));
                continue;
            };
            if self.sessions.remove(&id).is_some() {
                evicted.push((id, EvictionReason::Capacity));
            }
        }

        evicted
    }

    /// [`Self::evict_at`] as of the current time.
    pub fn evict(&mut self) -> Vec<(String, EvictionReason)> {
        self.evict_at(unix_now_secs())
    }

    /// Evict every session idle for longer than the timeout as of
    /// `now_secs`, and nothing else: unlike [`Self::evict_at`] this never
    /// displaces a live session for capacity, so it is safe to run on every
    /// incoming packet. Returns the evicted session IDs (reason always
    /// [`EvictionReason::Idle`]).
    pub fn evict_idle_at(&mut self, now_secs: u64) -> Vec<(String, EvictionReason)> {
        let timeout = self.default_timeout;
        let mut evicted = Vec::new();

        // Idle sessions sit at the old end of the LRU order (a session's
        // activity time only moves when it is touched), so stop at the first
        // live one.
        let mut stale = Vec::new();
        for (seq, id) in &self.lru {
            match self.sessions.get(id) {
                Some(s) if s.is_timed_out_at(now_secs, timeout) => stale.push((*seq, id.clone())),
                Some(_) => break,
                None => stale.push((*seq, id.clone())), // dangling index entry
            }
        }
        for (seq, id) in stale {
            self.lru.remove(&seq);
            if self.sessions.remove(&id).is_some() {
                evicted.push((id, EvictionReason::Idle));
            }
        }

        evicted
    }

    /// Clean up timed out sessions
    pub fn cleanup_timed_out(&mut self) -> usize {
        let timeout = self.default_timeout;
        let before_count = self.sessions.len();

        self.sessions
            .retain(|_, session| !session.is_timed_out(timeout));
        let sessions = &self.sessions;
        self.lru.retain(|_, id| sessions.contains_key(id));

        before_count - self.sessions.len()
    }

    /// Clean up terminal sessions (success/failure/timeout)
    pub fn cleanup_terminal(&mut self) -> usize {
        let before_count = self.sessions.len();

        self.sessions
            .retain(|_, session| !session.state.is_terminal());
        let sessions = &self.sessions;
        self.lru.retain(|_, id| sessions.contains_key(id));

        before_count - self.sessions.len()
    }

    /// Get number of active sessions
    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }

    /// Get statistics about sessions
    pub fn stats(&self) -> SessionStats {
        let mut stats = SessionStats::default();

        for session in self.sessions.values() {
            stats.total += 1;

            match session.state {
                EapState::Initialize => stats.initialize += 1,
                EapState::IdentityRequested => stats.identity_requested += 1,
                EapState::IdentityReceived => stats.identity_received += 1,
                EapState::MethodRequested => stats.method_requested += 1,
                EapState::ChallengeRequested => stats.challenge_requested += 1,
                EapState::ResponseReceived => stats.response_received += 1,
                EapState::Success => stats.success += 1,
                EapState::Failure => stats.failure += 1,
                EapState::Timeout => stats.timeout += 1,
            }
        }

        stats
    }
}

impl Default for EapSessionManager {
    fn default() -> Self {
        Self::new()
    }
}

/// Session statistics
#[derive(Debug, Default, Clone)]
pub struct SessionStats {
    pub total: usize,
    pub initialize: usize,
    pub identity_requested: usize,
    pub identity_received: usize,
    pub method_requested: usize,
    pub challenge_requested: usize,
    pub response_received: usize,
    pub success: usize,
    pub failure: usize,
    pub timeout: usize,
}

// =============================================================================
// RADIUS Integration Helpers (RFC 3579)
// =============================================================================

/// Convert an EAP packet to RADIUS EAP-Message attribute(s)
///
/// Per RFC 3579, EAP packets are encapsulated in EAP-Message attributes (Type 79).
/// If the EAP packet is larger than 253 bytes, it MUST be split across multiple
/// EAP-Message attributes.
///
/// # Arguments
/// * `eap_packet` - The EAP packet to encapsulate
///
/// # Returns
/// Vector of EAP-Message attributes. May contain multiple attributes if the
/// EAP packet exceeds the maximum attribute value length (253 bytes).
///
/// # Example
/// ```
/// use radius_proto::eap::{EapPacket, EapCode, eap_to_radius_attributes};
///
/// let eap = EapPacket::new(EapCode::Request, 1, None, vec![]);
/// let attributes = eap_to_radius_attributes(&eap).unwrap();
/// assert_eq!(attributes.len(), 1);
/// assert_eq!(attributes[0].attr_type, 79); // EAP-Message
/// ```
pub fn eap_to_radius_attributes(eap_packet: &EapPacket) -> Result<Vec<Attribute>, EapError> {
    let eap_bytes = eap_packet.to_bytes();
    let mut attributes = Vec::new();

    // Maximum EAP-Message attribute value length is 253 bytes
    const MAX_ATTR_VALUE_LEN: usize = Attribute::MAX_VALUE_LENGTH;

    // Split EAP packet into chunks if necessary
    let mut offset = 0;
    while offset < eap_bytes.len() {
        let chunk_len = std::cmp::min(MAX_ATTR_VALUE_LEN, eap_bytes.len() - offset);
        let chunk = eap_bytes[offset..offset + chunk_len].to_vec();

        let attr = Attribute::new(AttributeType::EapMessage as u8, chunk).map_err(|e| {
            EapError::EncodingError(format!("Failed to create EAP-Message attribute: {}", e))
        })?;

        attributes.push(attr);
        offset += chunk_len;
    }

    Ok(attributes)
}

/// Extract EAP packet from RADIUS packet
///
/// Per RFC 3579, EAP packets may be fragmented across multiple EAP-Message
/// attributes. This function reassembles all EAP-Message attributes into a
/// single EAP packet.
///
/// # Arguments
/// * `radius_packet` - The RADIUS packet containing EAP-Message attribute(s)
///
/// # Returns
/// The reassembled EAP packet, or None if no EAP-Message attributes found
///
/// # Example
/// ```
/// use radius_proto::eap::eap_from_radius_packet;
/// use radius_proto::{Packet, Code, Attribute};
///
/// let mut packet = Packet::new(Code::AccessRequest, 1, [0u8; 16]);
/// // ... add EAP-Message attributes ...
///
/// if let Some(eap) = eap_from_radius_packet(&packet).unwrap() {
///     println!("EAP Code: {:?}", eap.code);
/// }
/// ```
pub fn eap_from_radius_packet(radius_packet: &Packet) -> Result<Option<EapPacket>, EapError> {
    // Collect all EAP-Message attributes (Type 79)
    let eap_message_type = AttributeType::EapMessage as u8;
    let mut eap_bytes = Vec::new();

    for attr in &radius_packet.attributes {
        if attr.attr_type == eap_message_type {
            eap_bytes.extend_from_slice(&attr.value);
        }
    }

    // No EAP-Message attributes found
    if eap_bytes.is_empty() {
        return Ok(None);
    }

    // Decode the reassembled EAP packet
    let eap_packet = EapPacket::from_bytes(&eap_bytes)?;
    Ok(Some(eap_packet))
}

/// Add an EAP packet to a RADIUS packet as EAP-Message attribute(s)
///
/// This is a convenience function that combines `eap_to_radius_attributes`
/// and adding the attributes to a RADIUS packet.
///
/// # Arguments
/// * `radius_packet` - The RADIUS packet to add EAP-Message attributes to
/// * `eap_packet` - The EAP packet to encapsulate
///
/// # Example
/// ```
/// use radius_proto::{Packet, Code};
/// use radius_proto::eap::{EapPacket, EapCode, add_eap_to_radius_packet};
///
/// let mut radius = Packet::new(Code::AccessChallenge, 1, [0u8; 16]);
/// let eap = EapPacket::new(EapCode::Request, 1, None, vec![]);
///
/// add_eap_to_radius_packet(&mut radius, &eap).unwrap();
/// ```
pub fn add_eap_to_radius_packet(
    radius_packet: &mut Packet,
    eap_packet: &EapPacket,
) -> Result<(), EapError> {
    let eap_attributes = eap_to_radius_attributes(eap_packet)?;

    for attr in eap_attributes {
        radius_packet.add_attribute(attr);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_eap_code_conversion() {
        assert_eq!(EapCode::from_u8(1), Some(EapCode::Request));
        assert_eq!(EapCode::from_u8(2), Some(EapCode::Response));
        assert_eq!(EapCode::from_u8(3), Some(EapCode::Success));
        assert_eq!(EapCode::from_u8(4), Some(EapCode::Failure));
        assert_eq!(EapCode::from_u8(5), None);

        assert_eq!(EapCode::Request.as_u8(), 1);
        assert_eq!(EapCode::Response.as_u8(), 2);
        assert_eq!(EapCode::Success.as_u8(), 3);
        assert_eq!(EapCode::Failure.as_u8(), 4);
    }

    #[test]
    fn test_eap_type_conversion() {
        assert_eq!(EapType::from_u8(1), Some(EapType::Identity));
        assert_eq!(EapType::from_u8(4), Some(EapType::Md5Challenge));
        assert_eq!(EapType::from_u8(13), Some(EapType::Tls));
        assert_eq!(EapType::from_u8(255), None);

        assert_eq!(EapType::Identity.as_u8(), 1);
        assert_eq!(EapType::Md5Challenge.as_u8(), 4);
    }

    #[test]
    fn test_identity_request_encode_decode() {
        let packet = EapPacket::identity_request(42, "Enter your username");
        let bytes = packet.to_bytes();

        assert_eq!(bytes[0], 1); // Request code
        assert_eq!(bytes[1], 42); // Identifier
        assert_eq!(bytes[4], 1); // Identity type

        let decoded = EapPacket::from_bytes(&bytes).unwrap();
        assert_eq!(decoded.code, EapCode::Request);
        assert_eq!(decoded.identifier, 42);
        assert_eq!(decoded.eap_type, Some(EapType::Identity));
        assert_eq!(decoded.data, "Enter your username".as_bytes());
    }

    #[test]
    fn test_identity_response_encode_decode() {
        let packet = EapPacket::identity_response(42, "alice@example.com");
        let bytes = packet.to_bytes();

        let decoded = EapPacket::from_bytes(&bytes).unwrap();
        assert_eq!(decoded.code, EapCode::Response);
        assert_eq!(decoded.identifier, 42);
        assert_eq!(decoded.eap_type, Some(EapType::Identity));
        assert_eq!(decoded.data, "alice@example.com".as_bytes());
    }

    #[test]
    fn test_success_encode_decode() {
        let packet = EapPacket::success(99);
        let bytes = packet.to_bytes();

        assert_eq!(bytes.len(), 4); // Success has no type or data
        assert_eq!(bytes[0], 3); // Success code
        assert_eq!(bytes[1], 99); // Identifier

        let decoded = EapPacket::from_bytes(&bytes).unwrap();
        assert_eq!(decoded.code, EapCode::Success);
        assert_eq!(decoded.identifier, 99);
        assert_eq!(decoded.eap_type, None);
        assert_eq!(decoded.data.len(), 0);
    }

    #[test]
    fn test_failure_encode_decode() {
        let packet = EapPacket::failure(123);
        let bytes = packet.to_bytes();

        assert_eq!(bytes.len(), 4);
        assert_eq!(bytes[0], 4); // Failure code

        let decoded = EapPacket::from_bytes(&bytes).unwrap();
        assert_eq!(decoded.code, EapCode::Failure);
        assert_eq!(decoded.identifier, 123);
        assert_eq!(decoded.eap_type, None);
    }

    #[test]
    fn test_packet_too_short() {
        let bytes = vec![1, 2]; // Only 2 bytes
        let result = EapPacket::from_bytes(&bytes);
        assert!(matches!(result, Err(EapError::PacketTooShort { .. })));
    }

    #[test]
    fn test_invalid_code() {
        let bytes = vec![99, 1, 0, 4]; // Invalid code 99
        let result = EapPacket::from_bytes(&bytes);
        assert!(matches!(result, Err(EapError::InvalidCode(99))));
    }

    #[test]
    fn test_packet_length_mismatch() {
        // Length says 10 bytes but only provide 4
        let bytes = vec![1, 1, 0, 10];
        let result = EapPacket::from_bytes(&bytes);
        assert!(matches!(result, Err(EapError::PacketTooShort { .. })));
    }

    #[test]
    fn test_eap_md5_challenge_create_parse() {
        use super::eap_md5;

        let challenge_bytes = b"0123456789abcdef"; // 16 bytes
        let packet = eap_md5::create_challenge(42, challenge_bytes, "Enter password");

        // Verify packet structure
        assert_eq!(packet.code, EapCode::Request);
        assert_eq!(packet.identifier, 42);
        assert_eq!(packet.eap_type, Some(EapType::Md5Challenge));

        // Parse it back
        let (parsed_challenge, message) = eap_md5::parse_challenge(&packet).unwrap();
        assert_eq!(parsed_challenge, challenge_bytes);
        assert_eq!(message, "Enter password");
    }

    #[test]
    fn test_eap_md5_response_create_parse() {
        use super::eap_md5;

        let response_hash = [1u8; 16];
        let packet = eap_md5::create_response(99, &response_hash, "alice");

        // Verify packet structure
        assert_eq!(packet.code, EapCode::Response);
        assert_eq!(packet.identifier, 99);
        assert_eq!(packet.eap_type, Some(EapType::Md5Challenge));

        // Parse it back
        let (parsed_hash, name) = eap_md5::parse_response(&packet).unwrap();
        assert_eq!(parsed_hash, response_hash);
        assert_eq!(name, "alice");
    }

    #[test]
    fn test_eap_md5_compute_and_verify() {
        use super::eap_md5;

        let identifier = 42;
        let password = "secret123";
        let challenge = b"random_challenge";

        // Compute response hash
        let response_hash = eap_md5::compute_response_hash(identifier, password, challenge);

        // Verify it
        assert!(eap_md5::verify_response(
            identifier,
            password,
            challenge,
            &response_hash
        ));

        // Verify wrong password fails
        assert!(!eap_md5::verify_response(
            identifier,
            "wrong_password",
            challenge,
            &response_hash
        ));

        // Verify wrong identifier fails
        assert!(!eap_md5::verify_response(
            99,
            password,
            challenge,
            &response_hash
        ));
    }

    #[test]
    fn test_eap_md5_full_flow() {
        use super::eap_md5;

        // Server creates challenge
        let challenge_bytes = b"1234567890abcdef";
        let challenge_packet = eap_md5::create_challenge(1, challenge_bytes, "");

        // Encode and decode challenge
        let challenge_bytes_encoded = challenge_packet.to_bytes();
        let challenge_decoded = EapPacket::from_bytes(&challenge_bytes_encoded).unwrap();

        // Client parses challenge
        let (received_challenge, _) = eap_md5::parse_challenge(&challenge_decoded).unwrap();

        // Client computes response
        let password = "my_password";
        let response_hash = eap_md5::compute_response_hash(
            challenge_decoded.identifier,
            password,
            &received_challenge,
        );

        // Client sends response
        let response_packet =
            eap_md5::create_response(challenge_decoded.identifier, &response_hash, "user123");

        // Encode and decode response
        let response_bytes = response_packet.to_bytes();
        let response_decoded = EapPacket::from_bytes(&response_bytes).unwrap();

        // Server verifies response
        let (received_hash, username) = eap_md5::parse_response(&response_decoded).unwrap();
        assert_eq!(username, "user123");

        let is_valid = eap_md5::verify_response(
            response_decoded.identifier,
            password,
            challenge_bytes,
            &received_hash,
        );

        assert!(is_valid);
    }

    // ===== State Machine Tests =====

    #[test]
    fn test_eap_state_transitions() {
        // Test valid transitions
        assert!(EapState::Initialize.can_transition_to(&EapState::IdentityRequested));
        assert!(EapState::IdentityRequested.can_transition_to(&EapState::IdentityReceived));
        assert!(EapState::IdentityReceived.can_transition_to(&EapState::MethodRequested));
        assert!(EapState::MethodRequested.can_transition_to(&EapState::ChallengeRequested));
        assert!(EapState::ChallengeRequested.can_transition_to(&EapState::ResponseReceived));
        assert!(EapState::ResponseReceived.can_transition_to(&EapState::Success));
        assert!(EapState::ResponseReceived.can_transition_to(&EapState::Failure));

        // Test invalid transitions
        assert!(!EapState::Initialize.can_transition_to(&EapState::Success));
        assert!(!EapState::IdentityRequested.can_transition_to(&EapState::Success));
        assert!(!EapState::Success.can_transition_to(&EapState::Failure));
        assert!(!EapState::Failure.can_transition_to(&EapState::Success));

        // Test terminal states
        assert!(EapState::Success.is_terminal());
        assert!(EapState::Failure.is_terminal());
        assert!(EapState::Timeout.is_terminal());
        assert!(!EapState::Initialize.is_terminal());
        assert!(!EapState::MethodRequested.is_terminal());
    }

    #[test]
    fn test_eap_state_multi_round_auth() {
        // Multi-round authentication: ResponseReceived -> ChallengeRequested
        assert!(EapState::ResponseReceived.can_transition_to(&EapState::ChallengeRequested));
    }

    #[test]
    fn test_eap_state_failure_from_any() {
        // Can fail from most states
        assert!(EapState::IdentityRequested.can_transition_to(&EapState::Failure));
        assert!(EapState::IdentityReceived.can_transition_to(&EapState::Failure));
        assert!(EapState::MethodRequested.can_transition_to(&EapState::Failure));
        assert!(EapState::ChallengeRequested.can_transition_to(&EapState::Failure));
        assert!(EapState::ResponseReceived.can_transition_to(&EapState::Failure));
    }

    #[test]
    fn test_eap_state_timeout_transitions() {
        // Can timeout from specific states
        assert!(EapState::IdentityRequested.can_transition_to(&EapState::Timeout));
        assert!(EapState::MethodRequested.can_transition_to(&EapState::Timeout));
        assert!(EapState::ChallengeRequested.can_transition_to(&EapState::Timeout));
    }

    // ===== Session Tests =====

    #[test]
    fn test_eap_session_creation() {
        let session = EapSession::new("test_session".to_string());

        assert_eq!(session.session_id, "test_session");
        assert_eq!(session.state, EapState::Initialize);
        assert_eq!(session.current_identifier, 0);
        assert_eq!(session.eap_method, None);
        assert_eq!(session.identity, None);
        assert_eq!(session.last_request, None);
        assert_eq!(session.challenge, None);
        assert_eq!(session.attempt_count, 0);
        assert!(session.created_at > 0);
        assert!(session.last_activity > 0);
    }

    #[test]
    fn test_eap_session_transition_valid() {
        let mut session = EapSession::new("test".to_string());

        // Valid transition
        assert!(session.transition(EapState::IdentityRequested).is_ok());
        assert_eq!(session.state, EapState::IdentityRequested);

        assert!(session.transition(EapState::IdentityReceived).is_ok());
        assert_eq!(session.state, EapState::IdentityReceived);
    }

    #[test]
    fn test_eap_session_transition_invalid() {
        let mut session = EapSession::new("test".to_string());

        // Invalid transition
        let result = session.transition(EapState::Success);
        assert!(result.is_err());
        assert_eq!(session.state, EapState::Initialize); // State unchanged
    }

    #[test]
    fn test_eap_session_identifier_increment() {
        let mut session = EapSession::new("test".to_string());

        assert_eq!(session.next_identifier(), 0);
        assert_eq!(session.next_identifier(), 1);
        assert_eq!(session.next_identifier(), 2);
        assert_eq!(session.current_identifier, 3);
    }

    #[test]
    fn test_eap_session_identifier_wrapping() {
        let mut session = EapSession::new("test".to_string());
        session.current_identifier = 255;

        assert_eq!(session.next_identifier(), 255);
        assert_eq!(session.current_identifier, 0); // Wrapped around
    }

    /// RFC 3748 §4.1: the first Request after the peer's Identity Response
    /// follows the NAS's Identifier instead of starting at 0.
    #[test]
    fn seed_identifier_after_identity_response() {
        let mut session = EapSession::new("test".to_string());
        session.seed_identifier_after(0x2A);
        assert_eq!(session.next_identifier(), 0x2B);
        assert_eq!(session.next_identifier(), 0x2C);

        session.seed_identifier_after(255);
        assert_eq!(session.next_identifier(), 0); // wraps
        assert_eq!(session.next_identifier(), 1);

        // Every seed yields a first Request that differs from the Response.
        for id in 0..=255u8 {
            session.seed_identifier_after(id);
            assert_ne!(session.next_identifier(), id);
        }
    }

    #[test]
    fn next_identifier_marks_the_request_outstanding() {
        let mut session = EapSession::new("test".to_string());
        assert_eq!(session.outstanding_identifier, None);
        session.seed_identifier_after(9);
        assert_eq!(session.next_identifier(), 10);
        assert_eq!(session.outstanding_identifier, Some(10));
        assert_eq!(session.next_identifier(), 11);
        assert_eq!(session.outstanding_identifier, Some(11));
    }

    /// RFC 3748 §4.1, RFC 3579 §2.2: a Response of the wrong Type is counted
    /// and leaves the Request outstanding, five times. Only a Response that
    /// passed the other checks gets that far.
    #[test]
    fn claim_response_counts_only_the_wrong_type() {
        let mut manager = EapSessionManager::new();
        let session = manager.create_session("s".to_string());
        session.peer_binding = b"nas-a/alice".to_vec();
        let request = session.next_request(EapType::Tls, vec![0x20]);
        assert_eq!(request.to_bytes(), [1, 0, 0, 6, 13, 0x20]);
        assert_eq!(session.last_request, Some(request));
        let id = session.outstanding_identifier.unwrap();
        let (lru_seq, last_activity) = (session.lru_seq, session.last_activity);

        let not_asked = |_: &EapSession| -> bool { panic!("the Type must be checked last") };
        for (session, binding, id) in [
            ("nobody", "nas-a/alice", id),
            ("s", "nas-b/alice", id),
            ("s", "nas-a/alice", id + 1),
        ] {
            let claim = manager.claim_response(session, binding.as_bytes(), id, not_asked);
            assert_ne!(claim, ResponseClaim::Claimed);
        }

        for _ in 0..5 {
            assert_eq!(
                manager.claim_response("s", b"nas-a/alice", id, |_| false),
                ResponseClaim::UnexpectedType
            );
        }
        let session = manager.get_session("s").unwrap();
        assert_eq!(session.outstanding_identifier, Some(id));
        assert_eq!(
            (session.lru_seq, session.last_activity),
            (lru_seq, last_activity)
        );

        // A valid Response is still accepted, and does not reset the count.
        assert_eq!(
            manager.claim_response("s", b"nas-a/alice", id, |_| true),
            ResponseClaim::Claimed
        );
        let next = manager.get_session_mut("s").unwrap();
        let id = next.next_request(EapType::Tls, vec![0]).identifier;
        assert_eq!(
            manager.claim_response("s", b"nas-a/alice", id, |_| false),
            ResponseClaim::TooManyInvalid
        );
        // Nothing can slip in before the caller ends the conversation.
        assert_eq!(
            manager.claim_response("s", b"nas-a/alice", id, |_| true),
            ResponseClaim::IdentifierMismatch
        );
    }

    /// RFC 3748 §4.1: only a Response carrying the outstanding
    /// Request's Identifier, from the binding that started the session, is
    /// admitted, once; every refusal leaves the session untouched.
    #[test]
    fn claim_response_checks_binding_then_identifier_and_consumes_it() {
        let mut manager = EapSessionManager::new();
        let session = manager.create_session("s".to_string());
        session.peer_binding = b"nas-a/alice".to_vec();
        let id = session.next_identifier();
        let (seq, activity) = (session.lru_seq, session.last_activity);

        assert_eq!(
            manager.claim_response("nobody", b"nas-a/alice", id, |_| true),
            ResponseClaim::UnknownSession
        );
        assert_eq!(
            manager.claim_response("s", b"nas-b/alice", id, |_| true),
            ResponseClaim::BindingMismatch
        );
        assert_eq!(
            manager.claim_response("s", b"nas-a/alice", id.wrapping_add(1), |_| true),
            ResponseClaim::IdentifierMismatch
        );
        let s = manager.get_session("s").unwrap();
        assert_eq!(
            s.outstanding_identifier,
            Some(id),
            "refusals consume nothing"
        );
        assert_eq!((s.lru_seq, s.last_activity), (seq, activity));

        assert_eq!(
            manager.claim_response("s", b"nas-a/alice", id, |_| true),
            ResponseClaim::Claimed
        );
        // A duplicate of the claimed Response is refused.
        assert_eq!(
            manager.claim_response("s", b"nas-a/alice", id, |_| true),
            ResponseClaim::IdentifierMismatch
        );
        assert_eq!(manager.get_session("s").unwrap().lru_seq, seq);

        // The next Request re-arms it.
        let next = manager.get_session_mut("s").unwrap().next_identifier();
        assert_eq!(
            manager.claim_response("s", b"nas-a/alice", next, |_| true),
            ResponseClaim::Claimed
        );
    }

    #[test]
    fn test_eap_session_timeout_check() {
        let mut session = EapSession::new("test".to_string());

        // Set last_activity to 400 seconds ago
        session.last_activity = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            - 400;

        assert!(!session.is_timed_out(500)); // Not timed out
        assert!(session.is_timed_out(300)); // Timed out
    }

    #[test]
    fn test_eap_session_age() {
        let mut session = EapSession::new("test".to_string());

        // Set created_at to 100 seconds ago
        session.created_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            - 100;

        let age = session.age();
        assert!((100..=102).contains(&age)); // Allow small timing variations
    }

    #[test]
    fn test_eap_session_attempts() {
        let mut session = EapSession::new("test".to_string());

        assert_eq!(session.attempt_count, 0);
        assert!(!session.is_max_attempts_exceeded(3));

        session.increment_attempts();
        assert_eq!(session.attempt_count, 1);

        session.increment_attempts();
        session.increment_attempts();
        assert_eq!(session.attempt_count, 3);
        assert!(session.is_max_attempts_exceeded(3));
        assert!(!session.is_max_attempts_exceeded(5));
    }

    #[test]
    fn test_eap_session_activity_update() {
        let mut session = EapSession::new("test".to_string());
        let initial_activity = session.last_activity;

        // Sleep briefly to ensure time difference
        std::thread::sleep(std::time::Duration::from_millis(100));

        session.update_activity();
        assert!(session.last_activity >= initial_activity);
    }

    // ===== Session Manager Tests =====

    #[test]
    fn test_session_manager_creation() {
        let manager = EapSessionManager::new();
        assert_eq!(manager.session_count(), 0);
        assert_eq!(manager.default_timeout, 300);
        assert_eq!(manager.max_attempts, 3);
    }

    #[test]
    fn test_session_manager_with_config() {
        let manager = EapSessionManager::with_config(600, 5);
        assert_eq!(manager.default_timeout, 600);
        assert_eq!(manager.max_attempts, 5);
    }

    #[test]
    fn test_session_manager_create_session() {
        let mut manager = EapSessionManager::new();

        let session = manager.create_session("session1".to_string());
        assert_eq!(session.session_id, "session1");
        assert_eq!(manager.session_count(), 1);
    }

    #[test]
    fn test_session_manager_get_session() {
        let mut manager = EapSessionManager::new();
        manager.create_session("session1".to_string());

        let session = manager.get_session("session1");
        assert!(session.is_some());
        assert_eq!(session.unwrap().session_id, "session1");

        let missing = manager.get_session("nonexistent");
        assert!(missing.is_none());
    }

    #[test]
    fn test_session_manager_get_session_mut() {
        let mut manager = EapSessionManager::new();
        manager.create_session("session1".to_string());

        {
            let session = manager.get_session_mut("session1").unwrap();
            session.increment_attempts();
        }

        let session = manager.get_session("session1").unwrap();
        assert_eq!(session.attempt_count, 1);
    }

    #[test]
    fn test_session_manager_remove_session() {
        let mut manager = EapSessionManager::new();
        manager.create_session("session1".to_string());
        assert_eq!(manager.session_count(), 1);

        let removed = manager.remove_session("session1");
        assert!(removed.is_some());
        assert_eq!(manager.session_count(), 0);

        let missing = manager.remove_session("session1");
        assert!(missing.is_none());
    }

    #[test]
    fn test_session_manager_get_or_create() {
        let mut manager = EapSessionManager::new();

        // First call creates
        let session1 = manager.get_or_create_session("session1".to_string());
        assert_eq!(session1.session_id, "session1");
        assert_eq!(manager.session_count(), 1);

        // Second call returns existing
        let session1_again = manager.get_or_create_session("session1".to_string());
        assert_eq!(session1_again.session_id, "session1");
        assert_eq!(manager.session_count(), 1); // Still 1
    }

    #[test]
    fn test_session_manager_cleanup_timed_out() {
        let mut manager = EapSessionManager::with_config(300, 3);

        // Create sessions with different ages
        let mut session1 = EapSession::new("session1".to_string());
        session1.last_activity = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            - 400; // 400 seconds ago - timed out

        let session2 = EapSession::new("session2".to_string());
        // session2 has current timestamp - not timed out

        manager.sessions.insert("session1".to_string(), session1);
        manager.sessions.insert("session2".to_string(), session2);

        assert_eq!(manager.session_count(), 2);

        let removed = manager.cleanup_timed_out();
        assert_eq!(removed, 1); // Removed 1 timed out session
        assert_eq!(manager.session_count(), 1); // 1 remaining
        assert!(manager.get_session("session2").is_some());
        assert!(manager.get_session("session1").is_none());
    }

    #[test]
    fn test_session_manager_cleanup_terminal() {
        let mut manager = EapSessionManager::new();

        // Create sessions with different states
        let mut session1 = EapSession::new("session1".to_string());
        session1.state = EapState::Success; // Terminal

        let mut session2 = EapSession::new("session2".to_string());
        session2.state = EapState::Failure; // Terminal

        let mut session3 = EapSession::new("session3".to_string());
        session3.state = EapState::ChallengeRequested; // Not terminal

        manager.sessions.insert("session1".to_string(), session1);
        manager.sessions.insert("session2".to_string(), session2);
        manager.sessions.insert("session3".to_string(), session3);

        assert_eq!(manager.session_count(), 3);

        let removed = manager.cleanup_terminal();
        assert_eq!(removed, 2); // Removed 2 terminal sessions
        assert_eq!(manager.session_count(), 1); // 1 remaining
        assert!(manager.get_session("session3").is_some());
    }

    // ===== Session Manager Eviction Tests =====

    #[test]
    fn session_manager_evicts_least_recently_used_at_capacity() {
        let mut manager = EapSessionManager::with_config(300, 3);
        manager.set_max_sessions(2);
        assert_eq!(manager.max_sessions(), 2);

        manager.create_session("a".to_string());
        manager.create_session("b".to_string());
        // Touch "a": "b" is now the least recently used.
        assert!(manager.get_session_mut("a").is_some());

        let evicted = manager.evict();
        assert_eq!(evicted, vec![("b".to_string(), EvictionReason::Capacity)]);
        assert_eq!(manager.session_count(), 1);
        manager.create_session("c".to_string());
        assert_eq!(manager.session_count(), 2);

        // Nothing idle, store exactly full: one more eviction, "a" this time.
        let evicted = manager.evict();
        assert_eq!(evicted, vec![("a".to_string(), EvictionReason::Capacity)]);
        assert!(manager.get_session("c").is_some());

        // Below capacity: nothing to evict.
        assert!(manager.evict().is_empty());
    }

    #[test]
    fn session_manager_evicts_idle_sessions_first() {
        let mut manager = EapSessionManager::with_config(10, 3);
        manager.set_max_sessions(100);
        manager.create_session("old".to_string());
        manager.create_session("new".to_string());
        let now = manager.get_session("new").unwrap().last_activity;

        // Exactly at the timeout: still live.
        assert!(manager.evict_at(now + 10).is_empty());
        // Both idle past the timeout: both go, with the idle reason.
        let mut evicted = manager.evict_at(now + 11);
        evicted.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(
            evicted,
            vec![
                ("new".to_string(), EvictionReason::Idle),
                ("old".to_string(), EvictionReason::Idle)
            ]
        );
        assert_eq!(manager.session_count(), 0);
    }

    #[test]
    fn session_manager_idle_eviction_stops_at_first_live_session() {
        let mut manager = EapSessionManager::with_config(10, 3);
        manager.create_session("stale".to_string());
        manager.create_session("live".to_string());
        // Backdate "stale" below the timeout; "live" was touched after it.
        manager.get_session_mut("stale").unwrap().last_activity -= 60;
        // Re-touch "live" so it is the most recent in LRU order.
        let now = manager.get_session_mut("live").unwrap().last_activity;
        // "stale" was touched by get_session_mut, so restore its backdate.
        manager.sessions.get_mut("stale").unwrap().last_activity = now - 60;

        let evicted = manager.evict_at(now);
        assert_eq!(evicted, vec![("stale".to_string(), EvictionReason::Idle)]);
        assert!(manager.get_session("live").is_some());
    }

    /// `evict_idle_at` drops idle sessions only; a full store is left alone
    /// (capacity eviction is for making room before a create, not for every
    /// packet).
    #[test]
    fn session_manager_evict_idle_at_never_evicts_for_capacity() {
        let mut manager = EapSessionManager::with_config(10, 3);
        manager.set_max_sessions(2);
        manager.create_session("stale".to_string());
        manager.create_session("live".to_string());
        let now = manager.get_session("live").unwrap().last_activity;
        manager.sessions.get_mut("stale").unwrap().last_activity = now - 60;
        assert_eq!(manager.session_count(), manager.max_sessions());

        let evicted = manager.evict_idle_at(now);
        assert_eq!(evicted, vec![("stale".to_string(), EvictionReason::Idle)]);
        assert!(manager.get_session("live").is_some());
        assert_eq!(manager.lru.len(), 1);

        // Full again, nothing idle: evict_idle_at is a no-op where evict_at
        // would displace the least recently used session.
        manager.create_session("other".to_string());
        assert_eq!(manager.session_count(), 2);
        assert!(manager.evict_idle_at(now).is_empty());
        assert_eq!(manager.session_count(), 2);
        assert_eq!(manager.evict_at(now).len(), 1);
        assert_eq!(manager.session_count(), 1);
    }

    #[test]
    fn session_manager_remove_and_recreate_keep_lru_consistent() {
        let mut manager = EapSessionManager::with_config(300, 3);
        manager.set_max_sessions(2);
        manager.create_session("a".to_string());
        manager.create_session("b".to_string());
        assert!(manager.remove_session("a").is_some());
        assert_eq!(manager.lru.len(), 1);
        // Recreating an existing id replaces it without a dangling LRU entry.
        manager.create_session("b".to_string());
        assert_eq!(manager.lru.len(), 1);
        manager.create_session("c".to_string());
        assert_eq!(manager.session_count(), 2);
        assert!(
            manager
                .evict()
                .iter()
                .all(|(_, r)| *r == EvictionReason::Capacity)
        );
        assert_eq!(manager.session_count(), 1);
    }

    #[test]
    fn session_manager_zero_capacity_is_raised_to_one() {
        let mut manager = EapSessionManager::new();
        manager.set_max_sessions(0);
        assert_eq!(manager.max_sessions(), 1);
        manager.create_session("a".to_string());
        assert_eq!(manager.evict().len(), 1);
    }

    #[test]
    fn test_session_manager_stats() {
        let mut manager = EapSessionManager::new();

        // Create sessions in various states
        let mut s1 = EapSession::new("s1".to_string());
        s1.state = EapState::Initialize;

        let mut s2 = EapSession::new("s2".to_string());
        s2.state = EapState::IdentityRequested;

        let mut s3 = EapSession::new("s3".to_string());
        s3.state = EapState::ChallengeRequested;

        let mut s4 = EapSession::new("s4".to_string());
        s4.state = EapState::Success;

        let mut s5 = EapSession::new("s5".to_string());
        s5.state = EapState::Failure;

        manager.sessions.insert("s1".to_string(), s1);
        manager.sessions.insert("s2".to_string(), s2);
        manager.sessions.insert("s3".to_string(), s3);
        manager.sessions.insert("s4".to_string(), s4);
        manager.sessions.insert("s5".to_string(), s5);

        let stats = manager.stats();
        assert_eq!(stats.total, 5);
        assert_eq!(stats.initialize, 1);
        assert_eq!(stats.identity_requested, 1);
        assert_eq!(stats.challenge_requested, 1);
        assert_eq!(stats.success, 1);
        assert_eq!(stats.failure, 1);
    }

    #[test]
    fn test_session_manager_multiple_sessions() {
        let mut manager = EapSessionManager::new();

        for i in 0..10 {
            manager.create_session(format!("session_{}", i));
        }

        assert_eq!(manager.session_count(), 10);

        // Verify all sessions exist
        for i in 0..10 {
            assert!(manager.get_session(&format!("session_{}", i)).is_some());
        }
    }

    #[test]
    fn test_session_full_authentication_flow() {
        let mut manager = EapSessionManager::new();
        let session = manager.create_session("user_session".to_string());

        // Initial state
        assert_eq!(session.state, EapState::Initialize);

        // Request identity
        assert!(session.transition(EapState::IdentityRequested).is_ok());
        let id1 = session.next_identifier();
        assert_eq!(id1, 0);

        // Receive identity
        assert!(session.transition(EapState::IdentityReceived).is_ok());
        session.identity = Some("alice@example.com".to_string());

        // Select method
        assert!(session.transition(EapState::MethodRequested).is_ok());
        session.eap_method = Some(EapType::Md5Challenge);

        // Send challenge
        assert!(session.transition(EapState::ChallengeRequested).is_ok());
        let id2 = session.next_identifier();
        assert_eq!(id2, 1);
        session.challenge = Some(vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]);

        // Receive response
        assert!(session.transition(EapState::ResponseReceived).is_ok());

        // Success
        assert!(session.transition(EapState::Success).is_ok());

        // Verify final state
        assert_eq!(session.state, EapState::Success);
        assert_eq!(session.identity, Some("alice@example.com".to_string()));
        assert_eq!(session.eap_method, Some(EapType::Md5Challenge));
        assert!(session.state.is_terminal());
    }

    // =========================================================================
    // RADIUS Integration Helper Tests
    // =========================================================================

    #[test]
    fn test_eap_to_radius_attributes_small_packet() {
        // Small EAP packet that fits in one attribute
        let eap = EapPacket::new(EapCode::Request, 1, Some(EapType::Identity), vec![]);
        let attributes = eap_to_radius_attributes(&eap).unwrap();

        assert_eq!(attributes.len(), 1);
        assert_eq!(attributes[0].attr_type, AttributeType::EapMessage as u8);

        // Verify the attribute contains the encoded EAP packet
        let expected_eap_bytes = eap.to_bytes();
        assert_eq!(attributes[0].value, expected_eap_bytes);
    }

    #[test]
    fn test_eap_to_radius_attributes_large_packet() {
        // Create a large EAP packet that requires multiple attributes
        // Each EAP-Message attribute can hold max 253 bytes
        let large_data = vec![0x42; 500]; // 500 bytes of data
        let eap = EapPacket::new(EapCode::Request, 1, Some(EapType::Md5Challenge), large_data);
        let attributes = eap_to_radius_attributes(&eap).unwrap();

        // Should be split across multiple attributes
        assert!(attributes.len() > 1);

        // All attributes should be EAP-Message type
        for attr in &attributes {
            assert_eq!(attr.attr_type, AttributeType::EapMessage as u8);
        }

        // Reassemble and verify
        let mut reassembled = Vec::new();
        for attr in &attributes {
            reassembled.extend_from_slice(&attr.value);
        }

        let expected_eap_bytes = eap.to_bytes();
        assert_eq!(reassembled, expected_eap_bytes);
    }

    #[test]
    fn test_eap_from_radius_packet_single_attribute() {
        use crate::packet::Code;

        let eap = EapPacket::new(
            EapCode::Response,
            5,
            Some(EapType::Identity),
            b"alice".to_vec(),
        );
        let eap_bytes = eap.to_bytes();

        // Create RADIUS packet with EAP-Message attribute
        let mut radius = Packet::new(Code::AccessRequest, 1, [0u8; 16]);
        let eap_attr = Attribute::new(AttributeType::EapMessage as u8, eap_bytes.clone()).unwrap();
        radius.add_attribute(eap_attr);

        // Extract EAP packet
        let extracted = eap_from_radius_packet(&radius).unwrap();
        assert!(extracted.is_some());

        let extracted_eap = extracted.unwrap();
        assert_eq!(extracted_eap.code, EapCode::Response);
        assert_eq!(extracted_eap.identifier, 5);
        assert_eq!(extracted_eap.eap_type, Some(EapType::Identity));
        assert_eq!(extracted_eap.data, b"alice");
    }

    #[test]
    fn test_eap_from_radius_packet_multiple_attributes() {
        use crate::packet::Code;

        // Create a large EAP packet
        let large_data = vec![0xAA; 400];
        let eap = EapPacket::new(
            EapCode::Request,
            10,
            Some(EapType::Md5Challenge),
            large_data.clone(),
        );

        // Convert to RADIUS attributes (will be split)
        let eap_attributes = eap_to_radius_attributes(&eap).unwrap();
        assert!(eap_attributes.len() > 1);

        // Create RADIUS packet with fragmented EAP-Message attributes
        let mut radius = Packet::new(Code::AccessChallenge, 10, [0u8; 16]);
        for attr in eap_attributes {
            radius.add_attribute(attr);
        }

        // Extract and verify
        let extracted = eap_from_radius_packet(&radius).unwrap();
        assert!(extracted.is_some());

        let extracted_eap = extracted.unwrap();
        assert_eq!(extracted_eap.code, EapCode::Request);
        assert_eq!(extracted_eap.identifier, 10);
        assert_eq!(extracted_eap.eap_type, Some(EapType::Md5Challenge));
        assert_eq!(extracted_eap.data, large_data);
    }

    #[test]
    fn test_eap_from_radius_packet_no_eap_message() {
        use crate::packet::Code;

        // RADIUS packet without EAP-Message attributes
        let mut radius = Packet::new(Code::AccessRequest, 1, [0u8; 16]);
        radius.add_attribute(Attribute::string(AttributeType::UserName as u8, "alice").unwrap());

        let extracted = eap_from_radius_packet(&radius).unwrap();
        assert!(extracted.is_none());
    }

    #[test]
    fn test_add_eap_to_radius_packet() {
        use crate::packet::Code;

        let mut radius = Packet::new(Code::AccessChallenge, 2, [0u8; 16]);
        let eap = EapPacket::new(
            EapCode::Request,
            2,
            Some(EapType::Md5Challenge),
            vec![1, 2, 3, 4],
        );

        // Initially no attributes
        assert_eq!(radius.attributes.len(), 0);

        // Add EAP packet
        add_eap_to_radius_packet(&mut radius, &eap).unwrap();

        // Should have EAP-Message attribute(s)
        assert!(!radius.attributes.is_empty());

        // All added attributes should be EAP-Message
        for attr in &radius.attributes {
            assert_eq!(attr.attr_type, AttributeType::EapMessage as u8);
        }

        // Verify we can extract it back
        let extracted = eap_from_radius_packet(&radius).unwrap().unwrap();
        assert_eq!(extracted.code, eap.code);
        assert_eq!(extracted.identifier, eap.identifier);
        assert_eq!(extracted.eap_type, eap.eap_type);
        assert_eq!(extracted.data, eap.data);
    }

    #[test]
    fn test_radius_integration_round_trip() {
        use crate::packet::Code;

        // Test various EAP packet types
        let test_cases = vec![
            EapPacket::new(EapCode::Request, 1, Some(EapType::Identity), vec![]),
            EapPacket::new(
                EapCode::Response,
                2,
                Some(EapType::Identity),
                b"user@example.com".to_vec(),
            ),
            EapPacket::new(
                EapCode::Request,
                3,
                Some(EapType::Md5Challenge),
                vec![0x11; 16],
            ),
            EapPacket::new(EapCode::Success, 4, None, vec![]),
            EapPacket::new(EapCode::Failure, 5, None, vec![]),
        ];

        for original_eap in test_cases {
            let mut radius = Packet::new(Code::AccessRequest, 1, [0u8; 16]);

            // Add EAP to RADIUS
            add_eap_to_radius_packet(&mut radius, &original_eap).unwrap();

            // Extract EAP from RADIUS
            let extracted_eap = eap_from_radius_packet(&radius).unwrap().unwrap();

            // Verify round-trip
            assert_eq!(extracted_eap.code, original_eap.code);
            assert_eq!(extracted_eap.identifier, original_eap.identifier);
            assert_eq!(extracted_eap.eap_type, original_eap.eap_type);
            assert_eq!(extracted_eap.data, original_eap.data);
        }
    }

    #[test]
    fn test_radius_integration_with_other_attributes() {
        use crate::packet::Code;

        // RADIUS packet with both EAP-Message and other attributes
        let mut radius = Packet::new(Code::AccessRequest, 7, [0u8; 16]);

        // Add non-EAP attributes
        radius.add_attribute(Attribute::string(AttributeType::UserName as u8, "bob").unwrap());
        radius
            .add_attribute(Attribute::string(AttributeType::NasIdentifier as u8, "nas1").unwrap());

        // Add EAP packet
        let eap = EapPacket::new(
            EapCode::Response,
            7,
            Some(EapType::Identity),
            b"bob@example.com".to_vec(),
        );
        add_eap_to_radius_packet(&mut radius, &eap).unwrap();

        // Add more attributes after EAP
        radius.add_attribute(Attribute::integer(AttributeType::NasPort as u8, 1234).unwrap());

        // Should have all attributes (2 before + EAP + 1 after = at least 4)
        assert!(radius.attributes.len() >= 4);

        // Should still be able to extract EAP correctly
        let extracted = eap_from_radius_packet(&radius).unwrap().unwrap();
        assert_eq!(extracted.code, EapCode::Response);
        assert_eq!(extracted.identifier, 7);
        assert_eq!(extracted.data, b"bob@example.com");
    }

    // EAP-TLS Tests
    #[cfg(feature = "tls")]
    mod eap_tls_tests {
        use super::super::eap_tls::*;
        use super::*;
        use zeroize::Zeroizing;

        #[test]
        fn test_tls_flags_creation() {
            // Test individual flags
            let flags = TlsFlags::new(true, false, false);
            assert!(flags.length_included());
            assert!(!flags.more_fragments());
            assert!(!flags.start());

            let flags = TlsFlags::new(false, true, false);
            assert!(!flags.length_included());
            assert!(flags.more_fragments());
            assert!(!flags.start());

            let flags = TlsFlags::new(false, false, true);
            assert!(!flags.length_included());
            assert!(!flags.more_fragments());
            assert!(flags.start());

            // Test all flags set
            let flags = TlsFlags::new(true, true, true);
            assert!(flags.length_included());
            assert!(flags.more_fragments());
            assert!(flags.start());
            assert_eq!(flags.as_u8(), 0xE0);
        }

        #[test]
        fn test_tls_flags_from_u8() {
            // Test Start flag (0x20)
            let flags = TlsFlags::from_u8(0x20);
            assert!(flags.start());
            assert!(!flags.length_included());
            assert!(!flags.more_fragments());

            // Test Length flag (0x80)
            let flags = TlsFlags::from_u8(0x80);
            assert!(flags.length_included());
            assert!(!flags.more_fragments());
            assert!(!flags.start());

            // Test More fragments flag (0x40)
            let flags = TlsFlags::from_u8(0x40);
            assert!(flags.more_fragments());
            assert!(!flags.length_included());
            assert!(!flags.start());

            // Test L + M flags (0xC0)
            let flags = TlsFlags::from_u8(0xC0);
            assert!(flags.length_included());
            assert!(flags.more_fragments());
            assert!(!flags.start());

            // Test reserved bits are masked
            let flags = TlsFlags::from_u8(0xFF); // All bits set
            assert_eq!(flags.as_u8(), 0xE0); // Only L, M, S bits
        }

        #[test]
        fn test_eap_tls_start_packet() {
            let start = EapTlsPacket::start();
            assert!(start.flags.start());
            assert!(!start.flags.length_included());
            assert!(!start.flags.more_fragments());
            assert!(start.tls_data.is_empty());
            assert!(start.tls_message_length.is_none());

            // Test encoding
            let data = start.to_eap_data();
            assert_eq!(data.len(), 1); // Just flags byte
            assert_eq!(data[0], 0x20); // Start flag
        }

        #[test]
        fn test_eap_tls_packet_with_data() {
            let tls_data = vec![0x16, 0x03, 0x03, 0x00, 0x05]; // Fake TLS handshake record
            let packet =
                EapTlsPacket::new(TlsFlags::new(false, false, false), None, tls_data.clone());

            let encoded = packet.to_eap_data();
            assert_eq!(encoded[0], 0x00); // No flags set
            assert_eq!(&encoded[1..], &tls_data[..]);
        }

        #[test]
        fn test_eap_tls_packet_with_length() {
            let tls_data = vec![1, 2, 3, 4, 5];
            let total_length = 1000u32;
            let packet = EapTlsPacket::new(
                TlsFlags::new(true, false, false),
                Some(total_length),
                tls_data.clone(),
            );

            let encoded = packet.to_eap_data();
            assert_eq!(encoded[0], 0x80); // Length flag
            // Check length field (4 bytes, big-endian)
            let length = u32::from_be_bytes([encoded[1], encoded[2], encoded[3], encoded[4]]);
            assert_eq!(length, 1000);
            assert_eq!(&encoded[5..], &tls_data[..]);
        }

        #[test]
        fn test_eap_tls_packet_parsing() {
            // Test parsing start packet
            let data = vec![0x20]; // Start flag only
            let packet = EapTlsPacket::from_eap_data(&data).unwrap();
            assert!(packet.flags.start());
            assert!(packet.tls_data.is_empty());
            assert!(packet.tls_message_length.is_none());

            // Test parsing packet with length
            let data = vec![
                0x80, // Length flag
                0x00, 0x00, 0x10, 0x00, // Length = 4096
                0x16, 0x03, 0x03, // TLS data
            ];
            let packet = EapTlsPacket::from_eap_data(&data).unwrap();
            assert!(packet.flags.length_included());
            assert_eq!(packet.tls_message_length, Some(4096));
            assert_eq!(packet.tls_data, vec![0x16, 0x03, 0x03]);
        }

        #[test]
        fn test_eap_tls_packet_round_trip() {
            let original = EapTlsPacket::new(
                TlsFlags::new(true, true, false),
                Some(5000),
                vec![1, 2, 3, 4, 5, 6, 7, 8],
            );

            let encoded = original.to_eap_data();
            let decoded = EapTlsPacket::from_eap_data(&encoded).unwrap();

            assert_eq!(decoded.flags.as_u8(), original.flags.as_u8());
            assert_eq!(decoded.tls_message_length, original.tls_message_length);
            assert_eq!(decoded.tls_data, original.tls_data);
        }

        #[test]
        fn test_eap_tls_packet_error_empty() {
            let data = vec![];
            let result = EapTlsPacket::from_eap_data(&data);
            assert!(matches!(result, Err(EapError::PacketTooShort { .. })));
        }

        #[test]
        fn test_eap_tls_packet_error_length_truncated() {
            // Length flag set but not enough bytes for length field
            let data = vec![0x80, 0x00, 0x00]; // Only 3 bytes of length
            let result = EapTlsPacket::from_eap_data(&data);
            assert!(matches!(result, Err(EapError::PacketTooShort { .. })));
        }

        #[test]
        fn test_fragment_assembler() {
            let mut assembler = TlsFragmentAssembler::new();

            // First fragment with length and more fragments
            let frag1 =
                EapTlsPacket::new(TlsFlags::new(true, true, false), Some(10), vec![1, 2, 3, 4]);
            let result = assembler.add_fragment(&frag1).unwrap();
            assert!(result.is_none()); // Not complete yet

            // Second fragment with more fragments
            let frag2 = EapTlsPacket::new(TlsFlags::new(false, true, false), None, vec![5, 6, 7]);
            let result = assembler.add_fragment(&frag2).unwrap();
            assert!(result.is_none()); // Still not complete

            // Last fragment
            let frag3 = EapTlsPacket::new(TlsFlags::new(false, false, false), None, vec![8, 9, 10]);
            let result = assembler.add_fragment(&frag3).unwrap();
            assert!(result.is_some()); // Complete!

            let complete = result.unwrap();
            assert_eq!(complete, vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
        }

        #[test]
        fn test_fragment_assembler_reset() {
            let mut assembler = TlsFragmentAssembler::new();

            let frag1 =
                EapTlsPacket::new(TlsFlags::new(true, true, false), Some(10), vec![1, 2, 3]);
            assembler.add_fragment(&frag1).unwrap();

            // Reset
            assembler.reset();

            // Should be able to start fresh
            let frag2 = EapTlsPacket::new(
                TlsFlags::new(true, false, false),
                Some(5),
                vec![4, 5, 6, 7, 8],
            );
            let result = assembler.add_fragment(&frag2).unwrap();
            assert!(result.is_some());
            assert_eq!(result.unwrap(), vec![4, 5, 6, 7, 8]);
        }

        #[test]
        fn test_fragment_assembler_length_mismatch() {
            let mut assembler = TlsFragmentAssembler::new();

            // First fragment claims 10 bytes total
            let frag1 =
                EapTlsPacket::new(TlsFlags::new(true, true, false), Some(10), vec![1, 2, 3]);
            assembler.add_fragment(&frag1).unwrap();

            // Last fragment but total is only 8 bytes (not 10)
            let frag2 = EapTlsPacket::new(
                TlsFlags::new(false, false, false),
                None,
                vec![4, 5, 6, 7, 8],
            );
            let result = assembler.add_fragment(&frag2);
            assert!(matches!(result, Err(EapError::InvalidLength(_))));
        }

        /// RFC 5216 §3.1: the first fragment of a fragmented message MUST
        /// carry L and the TLS Message Length. Without it there is no bound.
        #[test]
        fn fragment_assembler_rejects_first_fragment_without_length() {
            let mut assembler = TlsFragmentAssembler::new();
            let frag = EapTlsPacket::new(TlsFlags::new(false, true, false), None, vec![1, 2, 3]);
            assert!(matches!(
                assembler.add_fragment(&frag),
                Err(EapError::InvalidLength(0))
            ));
            // The assembler is clean afterwards: an unfragmented message works.
            let whole = EapTlsPacket::new(TlsFlags::new(false, false, false), None, vec![9]);
            assert_eq!(assembler.add_fragment(&whole).unwrap(), Some(vec![9]));
        }

        #[test]
        fn fragment_assembler_rejects_absurd_or_zero_announced_length() {
            let mut assembler = TlsFragmentAssembler::new();
            let huge = EapTlsPacket::new(
                TlsFlags::new(true, true, false),
                Some(u32::MAX),
                vec![1, 2, 3],
            );
            assert!(matches!(
                assembler.add_fragment(&huge),
                Err(EapError::InvalidLength(_))
            ));
            let over = EapTlsPacket::new(
                TlsFlags::new(true, true, false),
                Some(TlsFragmentAssembler::MAX_MESSAGE_LENGTH as u32 + 1),
                vec![1, 2, 3],
            );
            assert!(matches!(
                assembler.add_fragment(&over),
                Err(EapError::InvalidLength(_))
            ));
            let zero = EapTlsPacket::new(TlsFlags::new(true, true, false), Some(0), vec![1]);
            assert!(matches!(
                assembler.add_fragment(&zero),
                Err(EapError::InvalidLength(0))
            ));
            // Exactly the maximum is allowed.
            let max = EapTlsPacket::new(
                TlsFlags::new(true, true, false),
                Some(TlsFragmentAssembler::MAX_MESSAGE_LENGTH as u32),
                vec![0u8; 1000],
            );
            assert_eq!(assembler.add_fragment(&max).unwrap(), None);
        }

        /// A non-final fragment that carries the message past the announced
        /// length is rejected at once, not when (if ever) M clears.
        #[test]
        fn fragment_assembler_rejects_overrun_before_final_fragment() {
            let mut assembler = TlsFragmentAssembler::new();
            let first = EapTlsPacket::new(TlsFlags::new(true, true, false), Some(5), vec![1, 2, 3]);
            assert_eq!(assembler.add_fragment(&first).unwrap(), None);
            let overrun = EapTlsPacket::new(TlsFlags::new(false, true, false), None, vec![4, 5, 6]);
            assert!(matches!(
                assembler.add_fragment(&overrun),
                Err(EapError::InvalidLength(6))
            ));
            // Reset on error: the next message starts from scratch.
            let whole = EapTlsPacket::new(TlsFlags::new(false, false, false), None, vec![7]);
            assert_eq!(assembler.add_fragment(&whole).unwrap(), Some(vec![7]));
        }

        /// M set with no data would let a peer hold the session with ACK
        /// round trips that never progress.
        #[test]
        fn fragment_assembler_rejects_empty_non_final_fragment() {
            let mut assembler = TlsFragmentAssembler::new();
            let first =
                EapTlsPacket::new(TlsFlags::new(true, true, false), Some(10), vec![1, 2, 3]);
            assert_eq!(assembler.add_fragment(&first).unwrap(), None);
            let empty = EapTlsPacket::new(TlsFlags::new(false, true, false), None, Vec::new());
            assert!(matches!(
                assembler.add_fragment(&empty),
                Err(EapError::InvalidLength(0))
            ));
            let empty_first = EapTlsPacket::new(TlsFlags::new(true, true, false), Some(10), vec![]);
            assert!(matches!(
                assembler.add_fragment(&empty_first),
                Err(EapError::InvalidLength(0))
            ));
        }

        /// An unfragmented message larger than the bound is rejected too
        /// (nothing on the wire can exceed a 4096-byte RADIUS packet, but the
        /// assembler should not rely on that).
        #[test]
        fn fragment_assembler_bounds_unfragmented_message() {
            let mut assembler = TlsFragmentAssembler::new();
            let big = EapTlsPacket::new(
                TlsFlags::new(false, false, false),
                None,
                vec![0u8; TlsFragmentAssembler::MAX_MESSAGE_LENGTH + 1],
            );
            assert!(matches!(
                assembler.add_fragment(&big),
                Err(EapError::InvalidLength(_))
            ));
        }

        #[test]
        fn test_fragment_tls_message_small() {
            // Small message that fits in one fragment
            let data = vec![1, 2, 3, 4, 5];
            let fragments = fragment_tls_message(&data, 1000);

            assert_eq!(fragments.len(), 1);
            // RFC 9190 §2.1.9: no L bit on an unfragmented message.
            assert!(!fragments[0].flags.length_included());
            assert!(!fragments[0].flags.more_fragments());
            assert_eq!(fragments[0].tls_message_length, None);
            assert_eq!(fragments[0].tls_data, data);
        }

        /// RFC 7170 §3.7: under `FragmentedOnly` an unfragmented message
        /// carries neither L nor a TLS Message Length, and it may use the
        /// four octets the length field would have taken.
        #[test]
        fn fragmented_only_policy_omits_length_on_unfragmented_message() {
            let data = vec![1, 2, 3, 4, 5];
            let fragments =
                fragment_tls_message_with(&data, 1000, LengthFlagPolicy::FragmentedOnly);
            assert_eq!(fragments.len(), 1);
            assert!(!fragments[0].flags.length_included());
            assert!(!fragments[0].flags.more_fragments());
            assert!(!fragments[0].flags.start());
            assert_eq!(fragments[0].tls_message_length, None);
            assert_eq!(fragments[0].tls_data, data);

            // Exactly max_fragment_size - 1 octets still fits in one packet.
            let edge = vec![0x42u8; 999];
            let fragments =
                fragment_tls_message_with(&edge, 1000, LengthFlagPolicy::FragmentedOnly);
            assert_eq!(fragments.len(), 1);
            assert!(!fragments[0].flags.length_included());
            assert_eq!(fragments[0].tls_data, edge);
            assert!(fragments[0].to_eap_data().len() <= 1000);

            // Empty message: nothing to send under either policy.
            assert!(
                fragment_tls_message_with(&[], 1000, LengthFlagPolicy::FragmentedOnly).is_empty()
            );
            assert!(fragment_tls_message(&[], 1000).is_empty());
        }

        /// RFC 7170 §3.7: L (and the length) on the first fragment of a
        /// fragmented message only; the split is the same as for EAP-TLS.
        #[test]
        fn fragmented_only_policy_sets_length_on_first_fragment_only() {
            let data = vec![0x42u8; 2500];
            let fragments =
                fragment_tls_message_with(&data, 1000, LengthFlagPolicy::FragmentedOnly);
            assert_eq!(fragments.len(), 3);
            assert!(fragments[0].flags.length_included());
            assert!(fragments[0].flags.more_fragments());
            assert_eq!(fragments[0].tls_message_length, Some(2500));
            assert_eq!(fragments[0].tls_data.len(), 995);
            for fragment in &fragments[1..] {
                assert!(!fragment.flags.length_included());
                assert!(fragment.tls_message_length.is_none());
            }
            assert!(fragments[1].flags.more_fragments());
            assert!(!fragments[2].flags.more_fragments());
            assert_eq!(fragments, fragment_tls_message(&data, 1000));

            let mut assembler = TlsFragmentAssembler::new();
            let mut out = None;
            for fragment in &fragments {
                out = assembler.add_fragment(fragment).unwrap();
            }
            assert_eq!(out, Some(data));
        }

        /// RFC 9190 §2.1.9: "Implementations MUST NOT set the L bit in
        /// unfragmented messages". The default policy, and with it a context
        /// created with `new()`, omits L there and keeps it on the first
        /// fragment of a split message (RFC 5216 §2.1.5). `Always` is opt-in.
        #[test]
        fn default_policy_omits_length_on_unfragmented_eap_tls_message() {
            assert_eq!(
                LengthFlagPolicy::default(),
                LengthFlagPolicy::FragmentedOnly
            );
            let mut context = EapTlsContext::new();
            assert_eq!(context.length_flag_policy, LengthFlagPolicy::FragmentedOnly);
            context.queue_tls_data(vec![9, 9, 9], 1000);
            // Flags 0x00, then the TLS data at once.
            let first = context.get_next_fragment().unwrap();
            assert_eq!(first.to_eap_data(), [0x00, 9, 9, 9]);
            assert!(!context.has_pending_fragments());

            // Flags L|M and the four-octet length on the first of several.
            context.queue_tls_data(vec![9; 12], 10);
            let first = context.get_next_fragment().unwrap();
            assert_eq!(first.to_eap_data(), [0xC0, 0, 0, 0, 12, 9, 9, 9, 9, 9]);
            let last = context.get_next_fragment().unwrap();
            assert_eq!(last.to_eap_data(), [0x00, 9, 9, 9, 9, 9, 9, 9]);

            let mut context = EapTlsContext::new();
            context.length_flag_policy = LengthFlagPolicy::Always;
            context.queue_tls_data(vec![9, 9, 9], 1000);
            let first = context.get_next_fragment().unwrap();
            assert_eq!(first.to_eap_data(), [0x80, 0, 0, 0, 3, 9, 9, 9]);
        }

        /// RFC 9190 §2.1.9: unfragmented messages are accepted with and
        /// without L, the empty one (an ACK) included. Length 0 stays an
        /// error on anything else.
        #[test]
        fn fragment_assembler_accepts_empty_message_with_zero_length() {
            let packet = |raw: &[u8]| EapTlsPacket::from_eap_data(raw).unwrap();
            let mut assembler = TlsFragmentAssembler::new();
            for ack in [&[0x00][..], &[0x80, 0, 0, 0, 0]] {
                assert_eq!(
                    assembler.add_fragment(&packet(ack)).unwrap(),
                    Some(Vec::new())
                );
            }
            // Nothing is left over from it: the next message is whole.
            assert_eq!(
                assembler.add_fragment(&packet(&[0x00, 7])).unwrap(),
                Some(vec![7])
            );
            for bad in [
                &[0x80, 0, 0, 0, 0, 1][..], // data
                &[0xC0, 0, 0, 0, 0],        // M
                &[0xC0, 0, 0, 0, 0, 1],     // M and data
                &[0x80, 0, 0, 0, 1],        // announces data it does not have
            ] {
                assert!(
                    matches!(
                        assembler.add_fragment(&packet(bad)),
                        Err(EapError::InvalidLength(_))
                    ),
                    "{bad:?}"
                );
            }
            // It does not end a fragmented message early either.
            let first = packet(&[0xC0, 0, 0, 0, 5, 1, 2]);
            assert_eq!(assembler.add_fragment(&first).unwrap(), None);
            assert!(
                assembler
                    .add_fragment(&packet(&[0x80, 0, 0, 0, 0]))
                    .is_err()
            );
        }

        /// The master secret, MSK and EMSK never appear in `Debug` output.
        #[test]
        fn eap_tls_context_debug_prints_key_lengths_only() {
            let mut context = EapTlsContext::new();
            context.master_secret = Some(Zeroizing::new(vec![0xA5; 48]));
            context.msk = Some(Zeroizing::new([0x5A; 64]));
            context.emsk = Some(Zeroizing::new([0xC3; 64]));
            let printed = format!("{context:?}");
            assert!(printed.contains("master_secret_len: 48"), "{printed}");
            assert!(printed.contains("msk_len: 64"), "{printed}");
            assert!(printed.contains("emsk_len: 64"), "{printed}");
            for octet in ["a5", "A5", "5a", "5A", "c3", "C3", "165", "90", "195"] {
                assert!(
                    !printed.contains(&format!("{octet}, {octet}")),
                    "key bytes leaked: {printed}"
                );
            }
        }

        /// A size without room for data must still end, with nothing lost.
        #[test]
        fn fragmenting_ends_for_every_size() {
            let data: Vec<u8> = (0..40).collect();
            for policy in [LengthFlagPolicy::Always, LengthFlagPolicy::FragmentedOnly] {
                for size in 0..=48 {
                    let fragments = fragment_tls_message_with(&data, size, policy);
                    let sent: Vec<u8> = fragments.iter().flat_map(|f| f.tls_data.clone()).collect();
                    assert_eq!(sent, data, "size {size}");
                    assert!(fragments.iter().all(|f| !f.tls_data.is_empty()));
                }
            }
        }

        #[test]
        fn test_fragment_tls_message_large() {
            // Create a large message that needs fragmentation
            let data = vec![0x42u8; 2000]; // 2000 bytes
            let max_fragment = 1000;
            let fragments = fragment_tls_message(&data, max_fragment);

            // Should have multiple fragments
            assert!(fragments.len() > 1);

            // First fragment should have L flag and total length
            assert!(fragments[0].flags.length_included());
            assert!(fragments[0].flags.more_fragments());
            assert_eq!(fragments[0].tls_message_length, Some(2000));

            // Middle fragments should have M flag
            for fragment in &fragments[1..fragments.len() - 1] {
                assert!(!fragment.flags.length_included());
                assert!(fragment.flags.more_fragments());
                assert!(fragment.tls_message_length.is_none());
            }

            // Last fragment should have no M flag
            let last = &fragments[fragments.len() - 1];
            assert!(!last.flags.more_fragments());

            // Reassemble and verify
            let mut reassembled = Vec::new();
            for frag in &fragments {
                reassembled.extend_from_slice(&frag.tls_data);
            }
            assert_eq!(reassembled, data);
        }

        #[test]
        fn test_fragment_then_reassemble() {
            // Test fragmentation and reassembly round-trip
            let original_data = vec![0xAAu8; 5000];
            let fragments = fragment_tls_message(&original_data, 1000);

            let mut assembler = TlsFragmentAssembler::new();
            let mut complete_data = None;

            for frag in fragments {
                if let Some(data) = assembler.add_fragment(&frag).unwrap() {
                    complete_data = Some(data);
                }
            }

            assert!(complete_data.is_some());
            assert_eq!(complete_data.unwrap(), original_data);
        }

        #[test]
        fn test_derive_keys() {
            // Test key derivation with known values
            let master_secret = vec![0x42u8; 48];
            let client_random = vec![0xAAu8; 32];
            let server_random = vec![0xBBu8; 32];

            let (msk, emsk) = derive_keys(&master_secret, &client_random, &server_random);

            // Verify sizes
            assert_eq!(msk.len(), 64);
            assert_eq!(emsk.len(), 64);

            // MSK and EMSK should be different
            assert!(msk != emsk, "MSK and EMSK are equal");

            // Should be deterministic
            let (msk2, emsk2) = derive_keys(&master_secret, &client_random, &server_random);
            assert!(msk == msk2, "the MSKs differ");
            assert!(emsk == emsk2, "the EMSKs differ");
        }

        /// `derive_keys` (RFC 5216 §2.3) agrees with the TEAP TLS-PRF, which
        /// is pinned by a published P_SHA256 vector.
        #[test]
        fn derive_keys_matches_the_pinned_tls_prf() {
            let master_secret: [u8; 48] = std::array::from_fn(|_| rand::random());
            let client_random: [u8; 32] = rand::random();
            let server_random: [u8; 32] = rand::random();
            let (msk, emsk) = derive_keys(&master_secret, &client_random, &server_random);
            let expected = crate::eap::eap_teap::CryptoBinding::tls_prf_sha256(
                &master_secret,
                b"client EAP encryption",
                &[client_random, server_random].concat(),
                128,
            );
            assert!(msk[..] == expected[..64], "MSK differs from the TLS-PRF");
            assert!(emsk[..] == expected[64..], "EMSK differs from the TLS-PRF");
        }

        /// The derived keys and every key field of the context wipe on drop.
        #[test]
        fn derived_keys_zeroize_on_drop() {
            fn zod<T: zeroize::ZeroizeOnDrop>(_: &T) {}
            let secret: [u8; 32] = rand::random();
            let randoms: [u8; 32] = rand::random();
            let mut context = EapTlsContext::new();
            context.master_secret = Some(Zeroizing::new(secret.to_vec()));
            context.client_random = Some(randoms);
            context.server_random = Some(randoms);
            context.derive_session_keys().unwrap();
            zod(context.master_secret.as_ref().unwrap());
            zod(context.msk.as_ref().unwrap());
            zod(context.emsk.as_ref().unwrap());
        }

        /// A key keeps the encoding it was recognised as; anything else is an
        /// error that does not quote the input.
        #[test]
        fn private_key_from_der_keeps_the_key_kind() {
            use crate::eap::eap_tls::private_key_from_der;
            use pki_types::PrivateKeyDer;
            // Just enough DER for the kind to be recognised, around random
            // key octets: SEQUENCE { INTEGER version, <next element> }.
            let der = |version: u8, tag: u8| {
                let body: [u8; 32] = rand::random();
                let mut der = vec![0x30, 37, 0x02, 0x01, version, tag, 32];
                der.extend_from_slice(&body);
                der
            };
            let pkcs8 = der(0, 0x30);
            let pkcs1 = der(0, 0x02);
            let sec1 = der(1, 0x04);
            let key = private_key_from_der(&pkcs8).unwrap();
            assert!(matches!(&key, PrivateKeyDer::Pkcs8(_)));
            assert!(key.secret_der() == pkcs8, "PKCS#8 octets changed");
            let key = private_key_from_der(&pkcs1).unwrap();
            assert!(matches!(&key, PrivateKeyDer::Pkcs1(_)));
            assert!(key.secret_der() == pkcs1, "PKCS#1 octets changed");
            let key = private_key_from_der(&sec1).unwrap();
            assert!(matches!(&key, PrivateKeyDer::Sec1(_)));
            assert!(key.secret_der() == sec1, "SEC1 octets changed");

            assert!(matches!(
                private_key_from_der(&sec1[1..]),
                Err(EapError::CertificateError(m))
                    if m == "Invalid private key format: \"unknown or invalid key format\""
            ));
        }

        #[test]
        fn test_derive_keys_different_inputs() {
            let master_secret = vec![0x42u8; 48];
            let client_random1 = vec![0xAAu8; 32];
            let client_random2 = vec![0xBBu8; 32];
            let server_random = vec![0xCCu8; 32];

            let (msk1, emsk1) = derive_keys(&master_secret, &client_random1, &server_random);
            let (msk2, emsk2) = derive_keys(&master_secret, &client_random2, &server_random);

            // Different inputs should produce different keys
            assert!(msk1 != msk2, "MSK ignores the client random");
            assert!(emsk1 != emsk2, "EMSK ignores the client random");
        }

        #[test]
        fn test_eap_tls_to_eap_packet() {
            let tls_packet = EapTlsPacket::start();

            // Test to_eap_request
            let eap_request = tls_packet.to_eap_request(42);
            assert_eq!(eap_request.code, EapCode::Request);
            assert_eq!(eap_request.identifier, 42);
            assert_eq!(eap_request.eap_type, Some(EapType::Tls));

            // Test to_eap_response
            let eap_response = tls_packet.to_eap_response(43);
            assert_eq!(eap_response.code, EapCode::Response);
            assert_eq!(eap_response.identifier, 43);
            assert_eq!(eap_response.eap_type, Some(EapType::Tls));
        }

        #[test]
        fn test_tls_handshake_state() {
            // Just verify the enum exists and can be used
            let state = TlsHandshakeState::Initial;
            assert_eq!(state, TlsHandshakeState::Initial);

            let state = TlsHandshakeState::Complete;
            assert_eq!(state, TlsHandshakeState::Complete);
        }

        #[test]
        fn test_eap_tls_context_new() {
            let ctx = EapTlsContext::new();
            assert_eq!(ctx.handshake_state, TlsHandshakeState::Initial);
            assert_eq!(ctx.current_fragment_index, 0);
            assert!(ctx.outgoing_fragments.is_empty());
            assert!(ctx.client_random.is_none());
            assert!(ctx.server_random.is_none());
            assert!(ctx.master_secret.is_none());
            assert!(ctx.msk.is_none());
            assert!(ctx.emsk.is_none());
        }

        #[test]
        fn test_eap_tls_context_reset() {
            let mut ctx = EapTlsContext::new();
            ctx.handshake_state = TlsHandshakeState::Complete;
            ctx.client_random = Some([0xAAu8; 32]);
            ctx.server_random = Some([0xBBu8; 32]);
            ctx.master_secret = Some(Zeroizing::new(vec![0x42u8; 48]));

            ctx.reset();

            assert_eq!(ctx.handshake_state, TlsHandshakeState::Initial);
            assert!(ctx.client_random.is_none());
            assert!(ctx.server_random.is_none());
            assert!(ctx.master_secret.is_none());
        }

        #[test]
        fn test_eap_tls_context_queue_and_fragments() {
            let mut ctx = EapTlsContext::new();
            let data = vec![0x42u8; 2000];

            // Queue data for fragmentation
            ctx.queue_tls_data(data, 1000);

            // Should have multiple fragments
            assert!(ctx.outgoing_fragments.len() > 1);
            assert_eq!(ctx.current_fragment_index, 0);

            // Get fragments one by one
            assert!(ctx.has_pending_fragments());
            let frag1 = ctx.get_next_fragment();
            assert!(frag1.is_some());
            assert_eq!(ctx.current_fragment_index, 1);

            // Get next fragment
            assert!(ctx.has_pending_fragments());
            let frag2 = ctx.get_next_fragment();
            assert!(frag2.is_some());

            // Continue until all fragments are retrieved
            while ctx.has_pending_fragments() {
                ctx.get_next_fragment();
            }

            // No more fragments
            assert!(!ctx.has_pending_fragments());
            assert!(ctx.get_next_fragment().is_none());
        }

        #[test]
        fn test_eap_tls_context_process_start() {
            let mut ctx = EapTlsContext::new();
            let start_packet = EapTlsPacket::start();

            let result = ctx.process_incoming(&start_packet).unwrap();
            assert!(result.is_none()); // Start packet doesn't contain data
            assert_eq!(ctx.handshake_state, TlsHandshakeState::Started);
        }

        #[test]
        fn test_eap_tls_context_process_fragments() {
            let mut ctx = EapTlsContext::new();

            // First fragment
            let frag1 =
                EapTlsPacket::new(TlsFlags::new(true, true, false), Some(10), vec![1, 2, 3, 4]);
            let result = ctx.process_incoming(&frag1).unwrap();
            assert!(result.is_none()); // Not complete yet

            // Last fragment
            let frag2 = EapTlsPacket::new(
                TlsFlags::new(false, false, false),
                None,
                vec![5, 6, 7, 8, 9, 10],
            );
            let result = ctx.process_incoming(&frag2).unwrap();
            assert!(result.is_some()); // Complete!
            assert_eq!(result.unwrap(), vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
        }

        #[test]
        fn test_eap_tls_context_derive_keys() {
            let mut ctx = EapTlsContext::new();

            // Set up handshake parameters
            ctx.master_secret = Some(Zeroizing::new(vec![0x42u8; 48]));
            ctx.client_random = Some([0xAAu8; 32]);
            ctx.server_random = Some([0xBBu8; 32]);

            // Derive keys
            let result = ctx.derive_session_keys();
            assert!(result.is_ok());

            // Verify MSK and EMSK are set
            assert!(ctx.msk.is_some());
            assert!(ctx.emsk.is_some());

            let msk = ctx.get_msk().unwrap();
            let emsk = ctx.get_emsk().unwrap();
            assert_eq!(msk.len(), 64);
            assert_eq!(emsk.len(), 64);
            assert!(msk != emsk, "MSK and EMSK are equal"); // Should be different
        }

        #[test]
        fn test_eap_tls_context_derive_keys_missing_params() {
            let mut ctx = EapTlsContext::new();

            // Try to derive without setting parameters
            let result = ctx.derive_session_keys();
            assert!(matches!(result, Err(EapError::InvalidState)));

            // Set only master secret
            ctx.master_secret = Some(Zeroizing::new(vec![0x42u8; 48]));
            let result = ctx.derive_session_keys();
            assert!(matches!(result, Err(EapError::InvalidState)));
        }

        #[test]
        fn test_tls_certificate_config() {
            let config = TlsCertificateConfig::new(
                "/path/to/cert.pem".to_string(),
                "/path/to/key.pem".to_string(),
                Some("/path/to/ca.pem".to_string()),
                true,
            );

            assert_eq!(config.server_cert_path, "/path/to/cert.pem");
            assert_eq!(config.server_key_path, "/path/to/key.pem");
            assert_eq!(config.ca_cert_path, Some("/path/to/ca.pem".to_string()));
            assert!(config.require_client_cert);
        }

        #[test]
        fn test_tls_certificate_config_simple() {
            let config = TlsCertificateConfig::simple(
                "/path/to/cert.pem".to_string(),
                "/path/to/key.pem".to_string(),
            );

            assert_eq!(config.server_cert_path, "/path/to/cert.pem");
            assert_eq!(config.server_key_path, "/path/to/key.pem");
            assert!(config.ca_cert_path.is_none());
            assert!(!config.require_client_cert);
        }

        #[test]
        fn test_load_certificates_nonexistent() {
            // Should return IoError for nonexistent files
            let result = load_certificates_from_pem("/nonexistent/cert.pem");
            assert!(result.is_err());
            assert!(matches!(result.unwrap_err(), EapError::IoError(_)));

            let result = load_private_key_from_pem("/nonexistent/key.pem");
            assert!(result.is_err());
            assert!(matches!(result.unwrap_err(), EapError::IoError(_)));
        }

        #[test]
        fn test_validate_cert_invalid_der() {
            // Invalid DER data should return CertificateError
            let invalid_cert = vec![0xFF, 0xFF, 0xFF, 0xFF];
            let dummy_key = vec![0x00; 32];

            let result = validate_cert_key_pair(&invalid_cert, &dummy_key);
            assert!(result.is_err());
            assert!(matches!(result.unwrap_err(), EapError::CertificateError(_)));
        }

        #[test]
        fn test_eap_tls_server_creation() {
            use rustls::ServerConfig;
            use std::sync::Arc;

            // Create minimal server config
            let config = ServerConfig::builder()
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(rustls::server::ResolvesServerCertUsingSni::new()));

            let arc_config = Arc::new(config);
            let server = EapTlsServer::new(arc_config);

            assert!(!server.is_handshake_complete());
            assert_eq!(server.context().handshake_state, TlsHandshakeState::Initial);
        }

        #[test]
        fn test_eap_tls_server_state_tracking() {
            use rustls::ServerConfig;
            use std::sync::Arc;

            let config = ServerConfig::builder()
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(rustls::server::ResolvesServerCertUsingSni::new()));

            let mut server = EapTlsServer::new(Arc::new(config));

            // Initially not handshaking
            assert!(!server.is_handshake_complete());

            // Initialize connection
            let result = server.initialize_connection();
            // May fail without proper cert, but state should update
            if result.is_ok() {
                assert_eq!(server.context().handshake_state, TlsHandshakeState::Started);
            }
        }

        #[test]
        fn test_eap_tls_server_key_extraction_requires_complete() {
            use rustls::ServerConfig;
            use std::sync::Arc;

            let config = ServerConfig::builder()
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(rustls::server::ResolvesServerCertUsingSni::new()));

            let mut server = EapTlsServer::new(Arc::new(config));

            // Should fail before handshake complete
            let result = server.extract_keys();
            assert!(matches!(result, Err(EapError::InvalidState)));
        }

        /// RFC 5216 §2.1.5: an acknowledgement has no data. L may be set if
        /// the length is 0 (RFC 9190 §2.1.9); reserved flag bits are ignored.
        #[test]
        fn only_an_empty_packet_is_an_acknowledgement() {
            let cases: [(&[u8], bool); 9] = [
                (&[0x00], true),
                (&[0x80, 0, 0, 0, 0], true),
                (&[0x1F], true),
                (&[0x00, 0x15], false),
                (&[0x80, 0, 0, 0, 1, 0x15], false),
                (&[0x80, 0, 0, 0, 1], false),
                (&[0x40], false),
                (&[0x20], false),
                (&[0x80, 0, 0, 0, 0, 0x15], false),
            ];
            for (data, expected) in cases {
                let packet = EapTlsPacket::from_eap_data(data).unwrap();
                assert_eq!(packet.is_acknowledgement(), expected, "{data:02x?}");
            }
        }

        /// A TLS 1.2 ClientHello record (RFC 5246 §7.4.1.2), with or without
        /// `extended_master_secret` (RFC 7627 §5.1).
        fn tls12_client_hello(with_ems: bool) -> Vec<u8> {
            let mut extensions = vec![
                0x00, 0x0a, 0x00, 0x04, 0x00, 0x02, 0x00, 0x17, // groups: secp256r1
                0x00, 0x0b, 0x00, 0x02, 0x01, 0x00, // point formats: uncompressed
                0x00, 0x0d, 0x00, 0x04, 0x00, 0x02, 0x04, 0x03, // ecdsa_secp256r1_sha256
            ];
            if with_ems {
                extensions.extend([0x00, 0x17, 0x00, 0x00]);
            }
            let len = |n: usize| u16::try_from(n).unwrap().to_be_bytes();
            let mut body = vec![0x03, 0x03];
            body.extend(rand::random::<[u8; 32]>());
            body.push(0); // no session ID
            body.extend([0x00, 0x02, 0xc0, 0x2c]); // ECDHE-ECDSA-AES256-GCM-SHA384
            body.extend([0x01, 0x00]); // null compression
            body.extend(len(extensions.len()));
            body.extend(extensions);
            let mut record = vec![0x16, 0x03, 0x01];
            record.extend(len(body.len() + 4));
            record.extend([0x01, 0x00]);
            record.extend(len(body.len()));
            record.extend(body);
            record
        }

        /// RFC 7627 §5.4 for a library caller: the caller's `ServerConfig`
        /// does not require the extension, the handshake is refused all the
        /// same, and no exporter gives anything afterwards.
        #[test]
        fn tls12_without_extended_master_secret_exports_no_keys() {
            use std::sync::Arc;

            let key = rcgen::KeyPair::generate().unwrap();
            let cert = rcgen::CertificateParams::new(vec!["server.test".to_string()])
                .unwrap()
                .self_signed(&key)
                .unwrap();
            let mut config = rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(
                    vec![cert.der().clone()],
                    pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
                )
                .unwrap();
            config.require_ems = false;
            let config = Arc::new(config);

            let hello = |with_ems| {
                EapTlsPacket::new(
                    TlsFlags::new(false, false, false),
                    None,
                    tls12_client_hello(with_ems),
                )
            };

            // Control: the hello is acceptable once it has the extension.
            let mut server = EapTlsServer::new(Arc::clone(&config));
            server.initialize_connection().unwrap();
            let answer = server.process_client_message(&hello(true)).unwrap();
            assert_eq!(answer.unwrap()[0], 0x16, "ServerHello");

            let mut server = EapTlsServer::new(config);
            server.initialize_connection().unwrap();
            assert_eq!(
                server.process_client_message(&hello(false)),
                Err(EapError::ExtendedMasterSecretRequired)
            );
            assert!(server.is_aborted());
            assert_eq!(server.extract_keys(), Err(EapError::InvalidState));
            assert!(
                server
                    .export_keying_material(b"client EAP encryption", None, 64)
                    .is_err()
            );
            assert!(server.session_id().is_none());
        }

        #[test]
        fn test_build_server_config_without_client_auth() {
            // Create test certificates directory (would exist in real scenario)
            let config = TlsCertificateConfig::simple(
                "test_certs/server.pem".to_string(),
                "test_certs/server-key.pem".to_string(),
            );

            // Note: This test will fail without actual certificate files
            // In real usage, certificates would be generated first
            // Just testing the configuration structure
            assert_eq!(config.server_cert_path, "test_certs/server.pem");
            assert_eq!(config.server_key_path, "test_certs/server-key.pem");
            assert_eq!(config.ca_cert_path, None);
            assert!(!config.require_client_cert);
        }

        #[test]
        fn test_build_server_config_with_client_auth() {
            let config = TlsCertificateConfig::new(
                "test_certs/server.pem".to_string(),
                "test_certs/server-key.pem".to_string(),
                Some("test_certs/ca.pem".to_string()),
                true,
            );

            assert_eq!(config.server_cert_path, "test_certs/server.pem");
            assert_eq!(config.server_key_path, "test_certs/server-key.pem");
            assert_eq!(config.ca_cert_path, Some("test_certs/ca.pem".to_string()));
            assert!(config.require_client_cert);
        }

        #[test]
        fn test_build_server_config_missing_ca_error() {
            // Config requiring client cert but no CA path
            let config = TlsCertificateConfig::new(
                "test_certs/server.pem".to_string(),
                "test_certs/server-key.pem".to_string(),
                None, // No CA cert path
                true, // But requiring client cert
            );

            // build_server_config should fail with this configuration
            // (can't test actual call without cert files, but structure is validated)
            assert!(config.require_client_cert);
            assert_eq!(config.ca_cert_path, None);
        }

        #[test]
        fn test_eap_tls_server_peer_certificates_empty() {
            use rustls::ServerConfig;
            use std::sync::Arc;

            let config = ServerConfig::builder()
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(rustls::server::ResolvesServerCertUsingSni::new()));

            let server = EapTlsServer::new(Arc::new(config));

            // No peer certificates before handshake
            assert_eq!(server.get_peer_certificates(), None);
        }

        #[test]
        fn test_eap_tls_server_verify_peer_identity_no_cert() {
            use rustls::ServerConfig;
            use std::sync::Arc;

            let config = ServerConfig::builder()
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(rustls::server::ResolvesServerCertUsingSni::new()));

            let server = EapTlsServer::new(Arc::new(config));

            // Should return Ok(false) when no peer certificate
            let result = server.verify_peer_identity("test@example.com");
            assert!(result.is_ok());
            assert!(!result.unwrap());
            assert_eq!(
                server.peer_identity("test@example.com"),
                Ok(PeerIdentity::NoMatch(NoMatchReason::NoPeerCertificate))
            );
        }

        #[test]
        fn bind_anonymous_peer_without_certificate() {
            use rustls::ServerConfig;
            use std::sync::Arc;

            let config = ServerConfig::builder()
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(rustls::server::ResolvesServerCertUsingSni::new()));

            let mut server = EapTlsServer::new(Arc::new(config));
            assert!(!server.allow_anonymous_identity());
            server.set_allow_anonymous_identity(true);
            assert!(server.allow_anonymous_identity());
            // A certificate is required on the anonymous path even when the
            // configuration does not require one.
            assert!(!server.client_cert_required());
            assert_eq!(
                server.bind_anonymous_peer("usg.test"),
                Ok(PeerIdentity::NoMatch(NoMatchReason::NoPeerCertificate))
            );
            assert_eq!(server.authorized_identity(), None);
            server.initialize_connection().unwrap();
            assert_eq!(
                server.bind_anonymous_peer("usg.test"),
                Ok(PeerIdentity::NoMatch(NoMatchReason::NoPeerCertificate))
            );
            assert_eq!(server.authorized_identity(), None);
        }
    }
}

/// EAP-TEAP (Tunneled Extensible Authentication Protocol)
///
/// RFC 9930 (formerly RFC 7170) - Tunnel Extensible Authentication Protocol (TEAP) Version 1
///
/// TEAP is a modern tunneled authentication protocol that supersedes legacy
/// methods like EAP-TTLS, PEAP, and EAP-MSCHAPv2. It provides:
///
/// - Two-phase authentication (TLS tunnel + inner method)
/// - TLV-based inner authentication protocol
/// - Cryptographic binding between inner and outer authentication
/// - Support for multiple inner authentication methods
/// - Protected Access Credential (PAC) support for fast reconnect
#[cfg(feature = "tls")]
pub mod eap_teap;

/// EAP-TLS peer identity binding: match the peer certificate's
/// SubjectAltName (or, for SAN-less certificates, Subject CN) against the EAP
/// identity (RFC 5216 §5.2).
#[cfg(feature = "tls")]
pub mod peer_identity;

/// EAP-TLS identity binding inside the TLS handshake: one identity rule for
/// the in-handshake verifier and the post-handshake binding, so a mismatch
/// ends the handshake with a fatal `access_denied` alert (RFC 5216 §2.1.3,
/// RFC 9190 §2.1.4).
#[cfg(feature = "tls")]
pub mod tls_identity_verifier;

/// TLS session resumption for EAP-TLS and EAP-TEAP that re-checks the client
/// certificate before a session is resumed (RFC 9190 §5.7, RFC 9427 §4).
#[cfg(feature = "tls")]
mod tls_sessions;
