use crate::packet::Packet;
use rand::RngExt;
use zeroize::Zeroizing;

/// Generate a random Request Authenticator (16 bytes) per RFC 2865 Section 3
pub fn generate_request_authenticator() -> [u8; 16] {
    let mut rng = rand::rng();
    let mut authenticator = [0u8; 16];
    rng.fill(&mut authenticator);
    authenticator
}

/// Calculate Accounting Request Authenticator per RFC 2866 Section 3
///
/// Request Authenticator = MD5(Code + ID + Length + 16 zero octets + Attributes + Secret)
///
/// This is used for Accounting-Request packets (Code 4), and — by the same
/// algorithm (RFC 5176 §2.3) — for Disconnect-Request (40) and CoA-Request (43).
/// The function keys off `packet.code`, so it is correct for all of them.
/// The authenticator field should be set to all zeros before calling this function.
pub fn calculate_accounting_request_authenticator(packet: &Packet, secret: &[u8]) -> [u8; 16] {
    // Holds the shared secret: wiped on drop, sized once so that it never
    // reallocates and frees an unwiped copy.
    let length = packet.length();
    let mut data = Zeroizing::new(Vec::with_capacity(length + secret.len()));

    // Code (1 byte)
    data.push(packet.code.as_u8());

    // Identifier (1 byte)
    data.push(packet.identifier);

    // Length (2 bytes)
    data.push((length >> 8) as u8);
    data.push((length & 0xff) as u8);

    // 16 zero octets (placeholder for authenticator)
    data.extend_from_slice(&[0u8; 16]);

    // Attributes
    for attr in &packet.attributes {
        let encoded = attr.encode().expect("Failed to encode attribute");
        data.extend_from_slice(&encoded);
    }

    // Secret
    data.extend_from_slice(secret);

    // Calculate MD5
    let digest = md5::compute(data.as_slice());
    let mut authenticator = [0u8; 16];
    authenticator.copy_from_slice(&digest.0);
    authenticator
}

/// Calculate Response Authenticator per RFC 2865 Section 3
///
/// Response Authenticator = MD5(Code + ID + Length + Request Authenticator + Attributes + Secret)
///
/// This is used for Access-Accept, Access-Reject, and Access-Challenge packets.
pub fn calculate_response_authenticator(
    packet: &Packet,
    request_authenticator: &[u8; 16],
    secret: &[u8],
) -> [u8; 16] {
    // Holds the shared secret: wiped on drop, sized once so that it never
    // reallocates and frees an unwiped copy.
    let length = packet.length();
    let mut data = Zeroizing::new(Vec::with_capacity(length + secret.len()));

    // Code (1 byte)
    data.push(packet.code.as_u8());

    // Identifier (1 byte)
    data.push(packet.identifier);

    // Length (2 bytes)
    data.push((length >> 8) as u8);
    data.push((length & 0xff) as u8);

    // Request Authenticator (16 bytes)
    data.extend_from_slice(request_authenticator);

    // Attributes
    for attr in &packet.attributes {
        let encoded = attr.encode().expect("Failed to encode attribute");
        data.extend_from_slice(&encoded);
    }

    // Secret
    data.extend_from_slice(secret);

    // Calculate MD5
    let digest = md5::compute(data.as_slice());
    let mut authenticator = [0u8; 16];
    authenticator.copy_from_slice(&digest.0);
    authenticator
}

/// Verify Request Authenticator for Access-Request packets
///
/// Per RFC 2865 Section 3, the Request Authenticator in Access-Request is a random value.
/// We don't verify it directly, but we use it to verify the Response Authenticator.
pub fn verify_request_authenticator(packet: &Packet) -> bool {
    // For Access-Request, the authenticator should be 16 bytes of random data
    // We just verify it's the correct length, actual verification happens in response
    packet.authenticator.len() == 16
}

/// Verify Response Authenticator
///
/// Verifies that the Response Authenticator matches the expected value
/// calculated from the request and secret. The comparison is constant-time
/// (CWE-208): the digest is keyed by the shared secret, so an early-exit
/// compare would leak how many leading octets of a guess were right.
pub fn verify_response_authenticator(
    response: &Packet,
    request_authenticator: &[u8; 16],
    secret: &[u8],
) -> bool {
    let calculated = calculate_response_authenticator(response, request_authenticator, secret);
    constant_time_eq(&response.authenticator, &calculated)
}

/// Verify the Request Authenticator of an Accounting-Request (RFC 2866 §3),
/// Disconnect-Request or CoA-Request (RFC 5176 §2.3): recompute
/// `MD5(Code + ID + Length + 16 zero octets + Attributes + Secret)` and compare
/// it with the packet's Authenticator field in constant time. The packet's own
/// Authenticator is not part of the input, so no copy is needed.
pub fn verify_accounting_request_authenticator(packet: &Packet, secret: &[u8]) -> bool {
    let calculated = calculate_accounting_request_authenticator(packet, secret);
    constant_time_eq(&packet.authenticator, &calculated)
}

/// Constant-time equality of two byte strings (false if lengths differ). Used
/// wherever a keyed digest or MAC is compared against a value a peer sent.
///
/// The length check exits early, so the length of `b` is not hidden; that is
/// harmless for digests and MACs, whose lengths the protocol fixes. The
/// content comparison must not exit early, so each XOR and the
/// accumulator pass through `core::hint::black_box`. That hides their values
/// from the optimiser, which then cannot prove that the remaining iterations
/// are redundant once a difference is seen and turn the loop into an
/// early-exit compare (CWE-208). `black_box` is a best-effort hint, not a
/// guarantee, but it is the barrier `std` offers.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= core::hint::black_box(x ^ y);
    }
    core::hint::black_box(diff) == 0
}

/// One keystream block of the RFC 2865 §5.2 User-Password chain:
/// `MD5(secret || previous)`, where `previous` is the Request Authenticator
/// or the previous ciphertext block. The MD5 input (which holds the secret)
/// and the keystream are wiped on drop.
fn user_password_keystream(secret: &[u8], previous: &[u8]) -> Zeroizing<[u8; 16]> {
    let mut data = Zeroizing::new(Vec::with_capacity(secret.len() + previous.len()));
    data.extend_from_slice(secret);
    data.extend_from_slice(previous);
    Zeroizing::new(md5::compute(data.as_slice()).0)
}

/// Longest User-Password in octets, before and after hiding (RFC 2865 §5.2:
/// "between 16 and 128 octets long, inclusive").
pub const MAX_USER_PASSWORD_LEN: usize = 128;

/// The RFC 2865 §5.2 chain over whole blocks: `c(i) = p(i) xor MD5(S + c(i-1))`
/// with `c(0)` the Request Authenticator.
fn hide_user_password(padded: &[[u8; 16]], secret: &[u8], authenticator: &[u8; 16]) -> Vec<u8> {
    let mut result = Vec::with_capacity(padded.len() * 16);
    let mut previous_block = *authenticator;
    for chunk in padded {
        let keystream = user_password_keystream(secret, &previous_block);
        for ((c, p), k) in previous_block.iter_mut().zip(chunk).zip(keystream.iter()) {
            *c = p ^ k;
        }
        result.extend_from_slice(&previous_block);
    }
    result
}

/// The inverse of [`hide_user_password`], padding included. Refuses a value
/// that is not 1 to 8 blocks of 16 octets (RFC 2865 §5.2).
fn unhide_user_password(
    encrypted: &[u8],
    secret: &[u8],
    authenticator: &[u8; 16],
) -> Result<Zeroizing<Vec<u8>>, String> {
    if !encrypted.len().is_multiple_of(16)
        || encrypted.is_empty()
        || encrypted.len() > MAX_USER_PASSWORD_LEN
    {
        return Err("Invalid encrypted password length".to_string());
    }

    let mut result = Zeroizing::new(Vec::with_capacity(encrypted.len()));
    let mut previous_block = authenticator;
    for chunk in encrypted.as_chunks::<16>().0 {
        let keystream = user_password_keystream(secret, previous_block);
        result.extend(chunk.iter().zip(keystream.iter()).map(|(c, k)| c ^ k));
        previous_block = chunk;
    }
    Ok(result)
}

/// Encrypt User-Password attribute per RFC 2865 Section 5.2
///
/// The password is octets (a `&str` is taken as its UTF-8 octets). It is first
/// padded to a multiple of 16 bytes, then XORed with
/// MD5(secret + request_authenticator) for the first 16 bytes, and
/// MD5(secret + previous_block) for subsequent blocks.
///
/// # Errors
/// The password is longer than [`MAX_USER_PASSWORD_LEN`].
pub fn encrypt_user_password(
    password: impl AsRef<[u8]>,
    secret: &[u8],
    authenticator: &[u8; 16],
) -> Result<Vec<u8>, String> {
    let password = password.as_ref();
    if password.len() > MAX_USER_PASSWORD_LEN {
        return Err("Password longer than 128 octets".to_string());
    }

    // Pad password to multiple of 16 bytes (an empty password to one block)
    let padded_len = password.len().div_ceil(16).max(1) * 16;
    let mut padded = Zeroizing::new(Vec::with_capacity(padded_len));
    padded.extend_from_slice(password);
    padded.resize(padded_len, 0);

    Ok(hide_user_password(
        padded.as_chunks::<16>().0,
        secret,
        authenticator,
    ))
}

/// Decrypt User-Password attribute per RFC 2865 Section 5.2, for a password
/// that is text.
///
/// The password is returned in [`Zeroizing`] and wiped when dropped, as is
/// everything decrypted on the error paths.
///
/// # Errors
/// The value is not 1 to 8 blocks of 16 octets, or the password is not UTF-8.
pub fn decrypt_user_password(
    encrypted: &[u8],
    secret: &[u8],
    authenticator: &[u8; 16],
) -> Result<Zeroizing<String>, String> {
    let mut result = unhide_user_password(encrypted, secret, authenticator)?;

    // Remove padding (null bytes at the end)
    while result.last() == Some(&0) {
        result.pop();
    }

    // Checked by reference: `String::from_utf8` would move the bytes into its
    // error, out of the wiped buffer. The text carries positions only.
    std::str::from_utf8(&result)
        .map(|password| Zeroizing::new(password.to_owned()))
        .map_err(|e| format!("Invalid UTF-8 in password: {}", e))
}

/// Re-encrypt a User-Password from one shared secret to another under the same
/// Request Authenticator, as a proxy does (RFC 2865 §2.3).
///
/// The password is octets of any value and is not interpreted. The padding is
/// kept, so the result has the length of the input and a password that ends in
/// zero octets survives. The plaintext exists only in a buffer that is wiped.
///
/// # Errors
/// The value is not 1 to 8 blocks of 16 octets (RFC 2865 §5.2).
pub fn rekey_user_password(
    encrypted: &[u8],
    from_secret: &[u8],
    to_secret: &[u8],
    authenticator: &[u8; 16],
) -> Result<Vec<u8>, String> {
    let padded = unhide_user_password(encrypted, from_secret, authenticator)?;
    Ok(hide_user_password(
        padded.as_chunks::<16>().0,
        to_secret,
        authenticator,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::Code;

    /// RFC 2865 §5.2: the password is octets. Re-keying keeps every value,
    /// its length and its padding, at each allowed length.
    #[test]
    fn rekey_user_password_is_octet_transparent() {
        use rand::RngExt;
        let from: [u8; 16] = rand::random();
        let to: [u8; 24] = rand::random();
        let authenticator: [u8; 16] = rand::random();
        for blocks in 1..=8 {
            // Never UTF-8 (no sequence has an octet from 0xF8 up) and ending
            // in a zero octet.
            let mut password: Vec<u8> = (0..blocks * 16).map(|_| rand::random()).collect();
            password[0] = rand::rng().random_range(0xf8..=0xff);
            *password.last_mut().unwrap() = 0;
            let hidden = encrypt_user_password(&password, &from, &authenticator).unwrap();
            let rekeyed = rekey_user_password(&hidden, &from, &to, &authenticator).unwrap();
            assert!(
                rekeyed == encrypt_user_password(&password, &to, &authenticator).unwrap(),
                "re-keyed value differs, {blocks} blocks"
            );
            assert!(decrypt_user_password(&rekeyed, &to, &authenticator).is_err());
        }
    }

    /// RFC 2865 §5.2: 16 to 128 octets in whole blocks, for every function.
    #[test]
    fn user_password_length_limits() {
        let secret: [u8; 16] = rand::random();
        let authenticator: [u8; 16] = rand::random();
        let password: [u8; 129] = rand::random();
        assert!(encrypt_user_password(&password[..128], &secret, &authenticator).is_ok());
        assert!(encrypt_user_password(password, &secret, &authenticator).is_err());
        for len in [0, 1, 15, 17, 127, 129, 144, 240] {
            let value = vec![0u8; len];
            assert!(
                rekey_user_password(&value, &secret, &secret, &authenticator).is_err(),
                "re-key accepts {len} octets"
            );
            assert!(
                decrypt_user_password(&value, &secret, &authenticator).is_err(),
                "decrypt accepts {len} octets"
            );
        }
    }

    #[test]
    fn test_generate_authenticator() {
        let auth1 = generate_request_authenticator();
        let auth2 = generate_request_authenticator();
        assert_eq!(auth1.len(), 16);
        assert_eq!(auth2.len(), 16);
        // Should be random
        assert_ne!(auth1, auth2);
    }

    #[test]
    fn test_password_encryption_decryption() {
        use rand::RngExt;
        // Exactly one block, so without padding.
        let password: String = (0..16)
            .map(|_| char::from(rand::rng().random_range(b'!'..=b'~')))
            .collect();
        let secret = b"sharedsecret";
        let authenticator = [1u8; 16];

        let encrypted = encrypt_user_password(&password, secret, &authenticator).unwrap();
        let decrypted = decrypt_user_password(&encrypted, secret, &authenticator).unwrap();

        assert!(
            password == decrypted.as_str(),
            "round trip changed the password"
        );
    }

    /// Every password length from 0 to the RFC 2865 §5.2 maximum of 128
    /// octets pads to whole blocks and round-trips.
    #[test]
    fn password_round_trips_at_every_length() {
        use rand::RngExt;
        let secret: [u8; 16] = rand::random();
        let authenticator: [u8; 16] = rand::random();
        for len in 0..=128usize {
            let password: String = (0..len)
                .map(|_| char::from(rand::rng().random_range(b'!'..=b'~')))
                .collect();
            let encrypted = encrypt_user_password(&password, &secret, &authenticator).unwrap();
            assert_eq!(encrypted.len(), len.div_ceil(16).max(1) * 16);
            // RFC 2865 §5.2: b1 = MD5(S + RA), c(1) = p1 xor b1.
            let b1 = md5::compute([secret, authenticator].concat()).0;
            let first = encrypted[0] ^ b1[0];
            assert!(
                first == password.as_bytes().first().copied().unwrap_or(0),
                "first octet, len {len}"
            );
            let decrypted = decrypt_user_password(&encrypted, &secret, &authenticator).unwrap();
            assert!(decrypted.as_str() == password, "round trip, len {len}");
        }
    }

    /// The decrypted password wipes on drop, and a decryption error reports a
    /// position, never the octets.
    #[test]
    fn decrypted_password_is_wiped_and_errors_do_not_quote_it() {
        fn zod<T: zeroize::ZeroizeOnDrop>(_: &T) {}
        let secret: [u8; 16] = rand::random();
        let authenticator: [u8; 16] = rand::random();
        let password = char::from(b'a' + rand::random::<u8>() % 26).to_string();
        let encrypted = encrypt_user_password(&password, &secret, &authenticator).unwrap();
        zod(&decrypt_user_password(&encrypted, &secret, &authenticator).unwrap());
        zod(&user_password_keystream(&secret, &authenticator));

        // Makes the first plaintext octet 0xFF, never valid in UTF-8.
        let mut invalid = encrypted.clone();
        invalid[0] ^= password.as_bytes()[0] ^ 0xFF;
        assert_eq!(
            decrypt_user_password(&invalid, &secret, &authenticator).unwrap_err(),
            "Invalid UTF-8 in password: invalid utf-8 sequence of 1 bytes from index 0"
        );
        for bad in [0usize, 15] {
            assert_eq!(
                decrypt_user_password(&encrypted[..bad], &secret, &authenticator).unwrap_err(),
                "Invalid encrypted password length"
            );
        }
    }

    #[test]
    fn test_password_encryption_empty() {
        let password = String::new();
        let secret = b"sharedsecret";
        let authenticator = [1u8; 16];

        let encrypted = encrypt_user_password(password, secret, &authenticator).unwrap();
        assert_eq!(encrypted.len(), 16); // Should be padded to 16 bytes
    }

    #[test]
    fn test_response_authenticator() {
        let secret = b"sharedsecret";
        let request_auth = [1u8; 16];
        let mut packet = Packet::new(Code::AccessAccept, 42, [0u8; 16]);

        let response_auth = calculate_response_authenticator(&packet, &request_auth, secret);
        packet.authenticator = response_auth;

        assert!(verify_response_authenticator(
            &packet,
            &request_auth,
            secret
        ));
    }

    #[test]
    fn test_accounting_request_authenticator() {
        use crate::Attribute;

        let secret = b"testing123";

        // Create a packet with zero authenticator
        let mut packet = Packet::new(Code::AccountingRequest, 1, [0u8; 16]);

        // Add some attributes (like in the integration test)
        packet.add_attribute(Attribute::new(40, vec![0, 0, 0, 1]).unwrap()); // Acct-Status-Type = Start
        packet.add_attribute(Attribute::string(44, "session123").unwrap()); // Acct-Session-Id
        packet.add_attribute(Attribute::string(1, "testuser").unwrap()); // User-Name

        // Calculate authenticator on client side
        let client_auth = calculate_accounting_request_authenticator(&packet, secret);
        packet.authenticator = client_auth;

        // Server side validation: create copy with zero authenticator
        let mut validation_packet = packet.clone();
        validation_packet.authenticator = [0u8; 16];
        let server_auth = calculate_accounting_request_authenticator(&validation_packet, secret);

        // They should match
        assert_eq!(client_auth, server_auth);
        assert_eq!(packet.authenticator, server_auth);
    }

    #[test]
    fn test_constant_time_eq_rejects_any_difference() {
        let a: Vec<u8> = (0u8..16).map(|b| b.wrapping_mul(37)).collect();
        assert!(constant_time_eq(&a, &a.clone()));
        assert!(constant_time_eq(&[], &[]));
        for byte in 0..a.len() {
            for bit in 0..8 {
                let mut b = a.clone();
                b[byte] ^= 1 << bit;
                assert!(!constant_time_eq(&a, &b), "octet {byte} bit {bit}");
            }
        }
        assert!(!constant_time_eq(&a, &a[..15]));
        assert!(!constant_time_eq(&a[..15], &a));
    }

    /// The User-Password of the published example in RFC 2865 §7.1 ("User
    /// Telnet to Specified Host"), kept in `testdata/`.
    #[test]
    fn user_password_matches_the_rfc_2865_section_7_1_example() {
        let mut example = include_str!("../testdata/rfc2865-7.1-user-password.txt")
            .lines()
            .filter(|line| !line.starts_with('#'));
        let secret = example.next().unwrap().as_bytes();
        let password = example.next().unwrap();
        let authenticator: [u8; 16] = hex::decode(example.next().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let ciphertext = hex::decode(example.next().unwrap()).unwrap();

        assert!(
            encrypt_user_password(password, secret, &authenticator).unwrap() == ciphertext,
            "ciphertext differs from the RFC 2865 §7.1 example"
        );
        assert!(
            decrypt_user_password(&ciphertext, secret, &authenticator)
                .is_ok_and(|p| *p == password),
            "plaintext differs from the RFC 2865 §7.1 example"
        );
    }

    /// MD5 from the RustCrypto crate, a second implementation next to the
    /// `md5` crate that the code under test uses.
    fn other_md5(parts: &[&[u8]]) -> [u8; 16] {
        use md5_digest::Digest;
        let mut hasher = md5_digest::Md5::new();
        for part in parts {
            hasher.update(part);
        }
        hasher.finalize().into()
    }

    /// Every block of the RFC 2865 §5.2 chain, not only the first, for
    /// secrets shorter and longer than one MD5 block:
    /// `b1 = MD5(S + RA)`, `b(i) = MD5(S + c(i-1))`, `c(i) = p(i) xor b(i)`.
    #[test]
    fn user_password_chain_matches_the_rfc_2865_formula() {
        use rand::RngExt;
        for secret_len in [1usize, 16, 48, 64, 200] {
            let secret: Vec<u8> = (0..secret_len).map(|_| rand::random()).collect();
            let authenticator: [u8; 16] = rand::random();
            for len in [0usize, 1, 15, 16, 17, 32, 33, 100, 128] {
                let password: String = (0..len)
                    .map(|_| char::from(rand::rng().random_range(b'!'..=b'~')))
                    .collect();
                let mut padded = password.clone().into_bytes();
                padded.resize(len.div_ceil(16).max(1) * 16, 0);

                let mut expected: Vec<u8> = Vec::new();
                let mut previous = authenticator.to_vec();
                for block in padded.chunks(16) {
                    let b = other_md5(&[&secret, &previous]);
                    previous = block.iter().zip(b).map(|(p, k)| p ^ k).collect();
                    expected.extend(&previous);
                }

                assert!(
                    encrypt_user_password(&password, &secret, &authenticator).unwrap() == expected,
                    "ciphertext differs from the formula, password length {len}"
                );
                assert!(
                    decrypt_user_password(&expected, &secret, &authenticator)
                        .is_ok_and(|p| *p == password),
                    "plaintext differs from the formula, password length {len}"
                );
            }
        }
    }

    /// RFC 2865 §3, RFC 2866 §3 and RFC 5176 §2.3 computed over the encoded
    /// packet: `MD5(Code + ID + Length + Authenticator + Attributes + Secret)`,
    /// with the Request Authenticator for a reply, or 16 zero octets for an
    /// Accounting-Request, Disconnect-Request or CoA-Request.
    #[test]
    fn authenticators_match_the_formula_over_the_encoded_packet() {
        use crate::attributes::Attribute;
        for attributes in [0usize, 1, 15] {
            let secret: [u8; 24] = rand::random();
            let request_authenticator: [u8; 16] = rand::random();
            let mut packet = Packet::new(Code::AccessAccept, rand::random(), [0u8; 16]);
            for _ in 0..attributes {
                let value: [u8; 250] = rand::random();
                packet.add_attribute(Attribute::new(18, value.to_vec()).unwrap());
            }
            for code in [
                Code::AccessAccept,
                Code::DisconnectAck,
                Code::DisconnectNak,
                Code::CoaAck,
                Code::CoaNak,
            ] {
                packet.code = code;
                let wire = packet.encode().unwrap();
                packet.authenticator =
                    other_md5(&[&wire[..4], &request_authenticator, &wire[20..], &secret]);
                assert!(
                    verify_response_authenticator(&packet, &request_authenticator, &secret),
                    "Response Authenticator, {code:?}, {attributes} attributes"
                );
            }
            for code in [
                Code::AccountingRequest,
                Code::DisconnectRequest,
                Code::CoaRequest,
            ] {
                packet.code = code;
                let wire = packet.encode().unwrap();
                let expected = other_md5(&[&wire[..4], &[0u8; 16], &wire[20..], &secret]);
                assert!(
                    calculate_accounting_request_authenticator(&packet, &secret) == expected,
                    "Request Authenticator, {code:?}, {attributes} attributes"
                );
                packet.authenticator = expected;
                assert!(verify_accounting_request_authenticator(&packet, &secret));
                packet.authenticator[15] ^= 1;
                assert!(!verify_accounting_request_authenticator(&packet, &secret));
            }
        }
    }
}
