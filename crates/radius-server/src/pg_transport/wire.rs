//! PostgreSQL frontend/backend protocol v3 framing the TLS bridge needs: the
//! `SSLRequest`, its one-byte answer, and just enough of the backend message
//! stream to refuse password methods that would expose the password before
//! sqlx sees them. Pure functions, no I/O.

use super::PgTlsFailure;

/// PostgreSQL protocol, "SSL Session Encryption" / "Message Formats"
/// (SSLRequest): Int32 length 8, then Int32 80877103 (1234 << 16 | 5679).
pub(crate) const SSL_REQUEST: [u8; 8] = [0x00, 0x00, 0x00, 0x08, 0x04, 0xD2, 0x16, 0x2F];

/// Largest backend message the authentication gate buffers (length field,
/// which counts itself). Authentication requests are a few dozen octets; a
/// SASL mechanism list or ErrorResponse is well under this.
pub(crate) const MAX_GATED_MSG: usize = 64 * 1024;

/// Backend messages the gate reads before giving up: SASL needs four
/// (`R` 10, 11, 12, then 0), plus any NegotiateProtocolVersion/Notice.
pub(crate) const MAX_GATED_MESSAGES: usize = 16;

/// AuthenticationCleartextPassword (`R`, Int32 3).
pub(crate) const AUTH_CLEARTEXT_PASSWORD: u32 = 3;
/// AuthenticationMD5Password (`R`, Int32 5).
pub(crate) const AUTH_MD5_PASSWORD: u32 = 5;
/// AuthenticationOk (`R`, Int32 0).
pub(crate) const AUTH_OK: u32 = 0;

/// Classify the server's one-byte answer to `SSLRequest`.
///
/// PostgreSQL protocol, "SSL Session Encryption": the server answers a
/// single `S` (proceed with the TLS handshake) or `N` (refused); a server
/// that predates SSL support answers with an ErrorResponse (`E`). The
/// frontend must not trust anything else the server sent before the
/// handshake, so an `E` body is never read or shown (CVE-2024-10977 class),
/// and only `S` continues.
pub(crate) fn classify_ssl_response(b: u8) -> Result<(), PgTlsFailure> {
    match b {
        b'S' => Ok(()),
        b'N' => Err(PgTlsFailure::ServerRefusedTls),
        b'E' => Err(PgTlsFailure::ServerErrorBeforeTls),
        other => Err(PgTlsFailure::UnexpectedSslResponse(other)),
    }
}

/// Parse a backend message header: Byte1 type, Int32 length (which counts
/// itself but not the type byte). Returns the type and the body length.
pub(crate) fn parse_backend_header(h: [u8; 5]) -> Result<(u8, usize), PgTlsFailure> {
    let [msg_type, a, b, c, d] = h;
    let len = usize::try_from(u32::from_be_bytes([a, b, c, d]))
        .map_err(|_| PgTlsFailure::Malformed("backend message length"))?;
    if !(4..=MAX_GATED_MSG).contains(&len) {
        return Err(PgTlsFailure::Malformed("backend message length"));
    }
    let body_len = len
        .checked_sub(4)
        .ok_or(PgTlsFailure::Malformed("backend message length"))?;
    Ok((msg_type, body_len))
}

/// The Int32 request code at the start of an Authentication (`R`) body.
pub(crate) fn auth_request_code(body: &[u8]) -> Result<u32, PgTlsFailure> {
    let code: [u8; 4] = body
        .get(..4)
        .and_then(|s| s.try_into().ok())
        .ok_or(PgTlsFailure::Malformed("authentication request too short"))?;
    Ok(u32::from_be_bytes(code))
}

/// What the gate does with one backend message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GateStep {
    /// Pass it to sqlx and keep inspecting.
    Forward,
    /// Pass it to sqlx and stop inspecting: authentication finished, the
    /// rest of the stream is relayed transparently.
    ForwardAndOpen,
    /// Pass it to sqlx and end the server-to-sqlx direction: authentication
    /// failed (ErrorResponse), so nothing the server sends after it reaches
    /// sqlx, whatever sqlx would do with it.
    ForwardAndClose,
    /// Drop the connection without passing it on: the server asked for a
    /// password method that would expose the password (or an MD5 hash of it).
    Refuse(u32),
}

/// Decide what to do with one backend message received before
/// authentication completes.
///
/// PostgreSQL protocol, "Message Formats": `R` with 0 is AuthenticationOk,
/// 3 AuthenticationCleartextPassword, 5 AuthenticationMD5Password, 10/11/12
/// the SASL exchange (SCRAM-SHA-256, RFC 5802 / RFC 7677). `E` is an
/// ErrorResponse, after which the server closes; the bridge forwards it and
/// ends the relay rather than trusting the server to stop. Anything else
/// (NegotiateProtocolVersion `v`, NoticeResponse `N`) is passed through.
pub(crate) fn gate_step(msg_type: u8, body: &[u8]) -> Result<GateStep, PgTlsFailure> {
    match msg_type {
        b'R' => match auth_request_code(body)? {
            AUTH_OK => Ok(GateStep::ForwardAndOpen),
            code @ (AUTH_CLEARTEXT_PASSWORD | AUTH_MD5_PASSWORD) => Ok(GateStep::Refuse(code)),
            _ => Ok(GateStep::Forward),
        },
        b'E' => Ok(GateStep::ForwardAndClose),
        _ => Ok(GateStep::Forward),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Split a hand-built message into its header and body.
    fn split(msg: &[u8]) -> ([u8; 5], &[u8]) {
        let (h, b) = msg.split_at(5);
        (h.try_into().expect("5-byte header"), b)
    }

    fn step(msg: &[u8]) -> Result<GateStep, PgTlsFailure> {
        let (h, body) = split(msg);
        let (ty, len) = parse_backend_header(h)?;
        assert_eq!(len, body.len(), "vector length field");
        gate_step(ty, body)
    }

    // KAT from the protocol docs: Int32(8), Int32(80877103).
    #[test]
    fn ssl_request_kat() {
        assert_eq!(
            SSL_REQUEST,
            [0x00, 0x00, 0x00, 0x08, 0x04, 0xD2, 0x16, 0x2F]
        );
        assert_eq!(0x04D2_162F_u32, 80_877_103);
        assert_eq!(0x04D2_162F_u32, (1234 << 16) | 5679);
    }

    #[test]
    fn classify_ssl_response_vectors() {
        assert!(classify_ssl_response(b'S').is_ok());
        assert!(matches!(
            classify_ssl_response(b'N'),
            Err(PgTlsFailure::ServerRefusedTls)
        ));
        assert!(matches!(
            classify_ssl_response(b'E'),
            Err(PgTlsFailure::ServerErrorBeforeTls)
        ));
        assert!(matches!(
            classify_ssl_response(0x00),
            Err(PgTlsFailure::UnexpectedSslResponse(0x00))
        ));
        assert!(matches!(
            classify_ssl_response(0x42),
            Err(PgTlsFailure::UnexpectedSslResponse(0x42))
        ));
    }

    #[test]
    fn parse_backend_header_bounds() {
        assert!(matches!(
            parse_backend_header([b'R', 0, 0, 0, 3]),
            Err(PgTlsFailure::Malformed(_))
        ));
        assert_eq!(
            parse_backend_header([b'R', 0, 0, 0, 4]).ok(),
            Some((b'R', 0))
        );
        // 65 536: the largest accepted length field.
        assert_eq!(
            parse_backend_header([b'R', 0, 1, 0, 0]).ok(),
            Some((b'R', 65_532))
        );
        // 65 541 = 0x0001_0005.
        assert!(matches!(
            parse_backend_header([b'R', 0, 1, 0, 5]),
            Err(PgTlsFailure::Malformed(_))
        ));
        assert!(matches!(
            parse_backend_header([b'R', 0xFF, 0xFF, 0xFF, 0xFF]),
            Err(PgTlsFailure::Malformed(_))
        ));
    }

    #[test]
    fn gate_step_auth_ok_opens() {
        let msg = [0x52, 0, 0, 0, 8, 0, 0, 0, 0];
        assert_eq!(step(&msg).ok(), Some(GateStep::ForwardAndOpen));
    }

    #[test]
    fn gate_step_cleartext_refused() {
        let msg = [0x52, 0, 0, 0, 8, 0, 0, 0, 3];
        assert_eq!(step(&msg).ok(), Some(GateStep::Refuse(3)));
    }

    #[test]
    fn gate_step_md5_refused() {
        let msg = [0x52, 0, 0, 0, 0x0C, 0, 0, 0, 5, 0x01, 0x02, 0x03, 0x04];
        assert_eq!(step(&msg).ok(), Some(GateStep::Refuse(5)));
    }

    #[test]
    fn gate_step_sasl_forwarded() {
        // AuthenticationSASL: code 10, mechanism list "SCRAM-SHA-256\0" + "\0".
        let mut msg = vec![0x52, 0, 0, 0, 0x17, 0, 0, 0, 0x0A];
        msg.extend_from_slice(b"SCRAM-SHA-256\0\0");
        assert_eq!(msg.len(), 1 + 0x17);
        assert_eq!(step(&msg).ok(), Some(GateStep::Forward));

        // AuthenticationSASLContinue (11) and AuthenticationSASLFinal (12).
        let msg = [0x52, 0, 0, 0, 0x0A, 0, 0, 0, 0x0B, b'r', b'='];
        assert_eq!(step(&msg).ok(), Some(GateStep::Forward));
        let msg = [0x52, 0, 0, 0, 0x0A, 0, 0, 0, 0x0C, b'v', b'='];
        assert_eq!(step(&msg).ok(), Some(GateStep::Forward));
    }

    #[test]
    fn gate_step_error_response_closes() {
        // ErrorResponse: 'S' "FATAL\0" terminator.
        let mut msg = vec![0x45, 0, 0, 0, 0x0C, b'S'];
        msg.extend_from_slice(b"FATAL\0\0");
        assert_eq!(step(&msg).ok(), Some(GateStep::ForwardAndClose));
    }

    #[test]
    fn gate_step_negotiate_protocol_version_forwarded() {
        // NegotiateProtocolVersion: Int32 minor (0), Int32 count (0).
        let msg = [0x76, 0, 0, 0, 0x0C, 0, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(step(&msg).ok(), Some(GateStep::Forward));
    }

    #[test]
    fn gate_step_short_auth_body_is_malformed() {
        let msg = [0x52, 0, 0, 0, 6, 0, 0];
        assert!(matches!(step(&msg), Err(PgTlsFailure::Malformed(_))));
    }

    // QA: every byte other than `S` stops the connection; only `N` and `E`
    // get their own variants, and lower-case `s` is not `S`.
    #[test]
    fn classify_ssl_response_only_s_continues() {
        for b in 0u8..=255 {
            let r = classify_ssl_response(b);
            match b {
                b'S' => assert!(r.is_ok()),
                b'N' => assert!(matches!(r, Err(PgTlsFailure::ServerRefusedTls))),
                b'E' => assert!(matches!(r, Err(PgTlsFailure::ServerErrorBeforeTls))),
                other => assert!(
                    matches!(r, Err(PgTlsFailure::UnexpectedSslResponse(x)) if x == other),
                    "0x{other:02x}"
                ),
            }
        }
    }

    // QA: length-field boundaries around both ends of the accepted range.
    #[test]
    fn parse_backend_header_boundaries() {
        // 0 and 1: shorter than the length field itself.
        for len in [0u32, 1, 2, 3] {
            let [a, b, c, d] = len.to_be_bytes();
            assert!(
                matches!(
                    parse_backend_header([b'R', a, b, c, d]),
                    Err(PgTlsFailure::Malformed(_))
                ),
                "{len}"
            );
        }
        // 5: one body octet.
        assert_eq!(
            parse_backend_header([b'E', 0, 0, 0, 5]).ok(),
            Some((b'E', 1))
        );
        // 65 537 = 0x0001_0001: one past the limit.
        assert!(matches!(
            parse_backend_header([b'R', 0, 1, 0, 1]),
            Err(PgTlsFailure::Malformed(_))
        ));
        // 0x8000_0000: would be negative as a PostgreSQL Int32.
        assert!(matches!(
            parse_backend_header([b'R', 0x80, 0, 0, 0]),
            Err(PgTlsFailure::Malformed(_))
        ));
        // The type byte is not interpreted by the header parser.
        assert_eq!(
            parse_backend_header([0x00, 0, 0, 0, 4]).ok(),
            Some((0x00, 0))
        );
    }

    // QA: request codes the gate does not refuse. Protocol docs: 2
    // KerberosV5, 7 GSS, 8 GSSContinue, 9 SSPI. They do not carry the
    // password (sqlx does not implement them and fails on its own).
    #[test]
    fn gate_step_other_auth_codes_are_forwarded() {
        for code in [2u8, 7, 8, 9] {
            let msg = [0x52, 0, 0, 0, 8, 0, 0, 0, code];
            assert_eq!(step(&msg).ok(), Some(GateStep::Forward), "code {code}");
        }
        // A code with high bytes set is not mistaken for 0, 3 or 5.
        let msg = [0x52, 0, 0, 0, 8, 0x01, 0, 0, 3];
        assert_eq!(step(&msg).ok(), Some(GateStep::Forward));
        let msg = [0x52, 0, 0, 0, 8, 0, 0, 0x01, 0];
        assert_eq!(step(&msg).ok(), Some(GateStep::Forward));
    }

    // QA: trailing octets do not hide a refused code; the code is the first
    // Int32 of the body whatever follows.
    #[test]
    fn gate_step_refuses_with_trailing_bytes() {
        let msg = [0x52, 0, 0, 0, 0x0A, 0, 0, 0, 3, 0xAA, 0xBB];
        assert_eq!(step(&msg).ok(), Some(GateStep::Refuse(3)));
        // MD5 with a 4-octet salt is the documented form; a short salt is
        // still MD5 and still refused.
        let msg = [0x52, 0, 0, 0, 0x09, 0, 0, 0, 5, 0x01];
        assert_eq!(step(&msg).ok(), Some(GateStep::Refuse(5)));
    }

    // QA: `R` with an empty or 3-octet body is malformed; exactly 4 octets
    // is enough.
    #[test]
    fn auth_request_code_length_boundary() {
        assert!(matches!(
            auth_request_code(&[]),
            Err(PgTlsFailure::Malformed(_))
        ));
        assert!(matches!(
            auth_request_code(&[0, 0, 0]),
            Err(PgTlsFailure::Malformed(_))
        ));
        assert_eq!(auth_request_code(&[0, 0, 0, 0x0A]).ok(), Some(10));
        let msg = [0x52, 0, 0, 0, 4];
        assert!(matches!(step(&msg), Err(PgTlsFailure::Malformed(_))));
    }

    // QA: NoticeResponse ('N') and ParameterStatus ('S') before
    // authentication ends are forwarded and keep the gate shut.
    #[test]
    fn gate_step_notice_and_parameter_status_forwarded() {
        let mut notice = vec![0x4E, 0, 0, 0, 0x0D, b'S'];
        notice.extend_from_slice(b"NOTICE\0\0");
        assert_eq!(notice.len(), 1 + 0x0D);
        assert_eq!(step(&notice).ok(), Some(GateStep::Forward));
        let mut status = vec![0x53, 0, 0, 0, 0x08];
        status.extend_from_slice(b"a\0b\0");
        assert_eq!(step(&status).ok(), Some(GateStep::Forward));
    }
}
