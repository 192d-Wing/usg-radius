//! PEM file loading for certificates and private keys, shared by EAP-TLS and
//! the server's TLS listeners and clients.
//!
//! Two properties hold for every loader here, because operators do point a
//! certificate or CA setting at a file that also holds a private key:
//!
//! * No error carries file content. The `pem::Error` of `pki-types` owns a copy
//!   of the offending line and prints it, and in a file that lost its line
//!   breaks that line is the whole key (CWE-532). [`PemError`] has no
//!   field that could hold it.
//! * The file contents and every decoded section that is not a certificate are
//!   wiped when dropped. The PEM decoder's own buffers are not: it frees its
//!   base64 copy of each section, and on an error the octets decoded so far
//!   and its copy of the section label, unwiped.

use pki_types::pem::{self, PemObject, SectionKind};
use pki_types::{CertificateDer, PrivateKeyDer};
use thiserror::Error;
use zeroize::Zeroizing;

/// Error loading a PEM file. Never contains any of the file's content.
#[derive(Debug, Error)]
pub enum PemError {
    /// The file could not be read.
    #[error("I/O error: {0}")]
    Io(std::io::Error),
    /// The file has no section of the wanted kind.
    #[error("no items found")]
    NoItemsFound,
    /// A section is not closed.
    #[error("a section has no END line of its own (are the line breaks missing?)")]
    MissingSectionEnd,
    /// A BEGIN line is malformed.
    #[error("a BEGIN line is malformed (are the line breaks missing?)")]
    IllegalSectionStart,
    /// The body of a section is not base64.
    #[error("base64 decode error")]
    Base64Decode,
    /// A section is larger than the decoder accepts.
    #[error("a section is too large")]
    SectionTooLarge,
    /// An error this version does not know.
    #[error("malformed PEM")]
    Malformed,
}

impl From<pem::Error> for PemError {
    fn from(error: pem::Error) -> Self {
        match error {
            pem::Error::Io(e) => Self::Io(e),
            pem::Error::NoItemsFound => Self::NoItemsFound,
            // These two own a copy of the line, which can be the key.
            pem::Error::MissingSectionEnd { end_marker } => {
                drop(Zeroizing::new(end_marker));
                Self::MissingSectionEnd
            }
            pem::Error::IllegalSectionStart { line } => {
                drop(Zeroizing::new(line));
                Self::IllegalSectionStart
            }
            // The text names the character that was refused.
            pem::Error::Base64Decode(text) => {
                drop(Zeroizing::new(text));
                Self::Base64Decode
            }
            pem::Error::SectionTooLarge => Self::SectionTooLarge,
            _ => Self::Malformed,
        }
    }
}

/// Read a file into one wiped buffer. `fs::read` sizes it from the file
/// length; a `BufReader` would free its buffer unwiped.
fn read_wiped(path: &str) -> Result<Zeroizing<Vec<u8>>, PemError> {
    std::fs::read(path)
        .map(Zeroizing::new)
        .map_err(PemError::Io)
}

/// Load the certificates of a PEM file, in file order. Other sections are
/// skipped, and wiped. A file without certificates gives an empty list.
///
/// # Errors
/// [`PemError`] if the file cannot be read or any section is malformed.
pub fn load_certificates(path: &str) -> Result<Vec<CertificateDer<'static>>, PemError> {
    let contents = read_wiped(path)?;
    let mut certificates = Vec::new();
    for section in <(SectionKind, Vec<u8>)>::pem_slice_iter(&contents) {
        let (kind, der) = section?;
        if kind == SectionKind::Certificate {
            certificates.push(CertificateDer::from(der));
        } else {
            drop(Zeroizing::new(der));
        }
    }
    Ok(certificates)
}

/// Load the first private key (PKCS#8, PKCS#1 or SEC1) of a PEM file. It is
/// wiped on drop.
///
/// # Errors
/// [`PemError`] if the file cannot be read, is malformed before the first
/// private key, or holds none ([`PemError::NoItemsFound`]).
pub fn load_private_key(path: &str) -> Result<Zeroizing<PrivateKeyDer<'static>>, PemError> {
    let contents = read_wiped(path)?;
    Ok(PrivateKeyDer::from_pem_slice(&contents).map(Zeroizing::new)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each upstream error that carries a line of the file loses it.
    #[test]
    fn errors_drop_the_line_they_carry() {
        let line: Vec<u8> = (0..64).map(|_| rand::random()).collect();
        let decimal = format!("{line:?}");
        let decimal = decimal.trim_matches(['[', ']']);
        for upstream in [
            pem::Error::MissingSectionEnd {
                end_marker: line.clone(),
            },
            pem::Error::IllegalSectionStart { line: line.clone() },
            pem::Error::Base64Decode(decimal.to_string()),
        ] {
            assert!(
                format!("{upstream} {upstream:?}").contains(decimal),
                "the upstream error no longer prints the line"
            );
            let ours = PemError::from(upstream);
            assert!(
                !format!("{ours} {ours:?}").contains(&decimal[..12]),
                "the error prints the line"
            );
        }
    }
}
