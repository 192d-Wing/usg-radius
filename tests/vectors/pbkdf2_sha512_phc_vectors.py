#!/usr/bin/env python3
"""Known-answer vectors for the stored-password verifier the PostgreSQL
authentication backend accepts: PHC strings for PBKDF2-HMAC-SHA-512
(NIST SP 800-132) with 210000 iterations and a 64-octet derived key, written
with only the Python standard library. It shares no code with the Rust
implementation; the Rust tests in crates/radius-server/src/postgres_auth.rs
pin its output.

    python3 -I tests/vectors/pbkdf2_sha512_phc_vectors.py          # print vectors
    python3 -I tests/vectors/pbkdf2_sha512_phc_vectors.py --rust   # as Rust consts

PHC string format (password-hashing competition string format, as the
RustCrypto `password-hash` crate reads it):

    $pbkdf2-sha512$i=<iterations>,l=<key length>$<salt B64>$<key B64>

B64 is the standard base64 alphabet without '=' padding. The salt is fed to
PBKDF2 as the octets its B64 text decodes to (pbkdf2 0.12
`hash_password_customized`: `salt.decode_b64`), not as the B64 text itself;
these vectors follow that convention, so a mismatch fails the Rust test.

The passwords are fixed octet strings defined here (test data, not
credentials); the Rust side rebuilds them from the same octets at run time.
"""
import base64
import hashlib
import sys

ITERATIONS = 210000
KEY_LENGTH = 64

# (name, password octets (UTF-8), salt octets)
VECTORS = [
    (
        "ASCII",
        bytes.fromhex("7573672d726164697573206b6174206f6e65"),
        bytes.fromhex("000102030405060708090a0b0c0d0e0f"),
    ),
    (
        "UTF8",
        bytes.fromhex("70c3a4737377c3b672642de29883"),
        bytes.fromhex("f0e1d2c3b4a5968778695a4b3c2d1e0f"),
    ),
    # The empty password: PBKDF2 with a zero-length HMAC key (RFC 8018 5.2
    # allows any octet string as P).
    (
        "EMPTY",
        b"",
        bytes.fromhex("000102030405060708090a0b0c0d0e0f"),
    ),
]

# A verifier with no parameter field at all: the reader's defaults apply
# (pbkdf2 0.12 `Params::default()`: i = 600000, l = 32). ASCII password and
# salt of the first vector.
DEFAULTS_ITERATIONS = 600000
DEFAULTS_KEY_LENGTH = 32


# Policy vectors: correct verifiers the backend must still REFUSE (the policy
# is checked before any derivation), plus one it must accept. Same ASCII
# password as above; the salt is the ASCII vector's, cut to `salt length`
# octets. The policy floors are a 16-octet salt (SP 800-132 5.1) and a
# 32-octet derived key.
# (name, PHC id, hashlib digest, iterations, key length, salt length)
POLICY_VECTORS = [
    ("BELOW_FLOOR", "pbkdf2-sha512", "sha512", ITERATIONS - 1, KEY_LENGTH, 16),
    ("SHA256", "pbkdf2-sha256", "sha256", 600000, 32, 16),
    ("SHA512_L32", "pbkdf2-sha512", "sha512", ITERATIONS, 32, 16),
    ("SHORT_SALT", "pbkdf2-sha512", "sha512", ITERATIONS, KEY_LENGTH, 15),
    ("SHORT_KEY", "pbkdf2-sha512", "sha512", ITERATIONS, 31, 16),
]


def b64(data):
    return base64.b64encode(data).decode("ascii").rstrip("=")


def phc(password, salt):
    key = hashlib.pbkdf2_hmac("sha512", password, salt, ITERATIONS, KEY_LENGTH)
    return "$pbkdf2-sha512$i=%d,l=%d$%s$%s" % (ITERATIONS, KEY_LENGTH, b64(salt), b64(key))


def policy_phc(phc_id, digest, iterations, key_length, salt_length):
    password, salt = VECTORS[0][1], VECTORS[0][2][:salt_length]
    key = hashlib.pbkdf2_hmac(digest, password, salt, iterations, key_length)
    return "$%s$i=%d,l=%d$%s$%s" % (phc_id, iterations, key_length, b64(salt), b64(key))


def defaults_phc():
    password, salt = VECTORS[0][1], VECTORS[0][2]
    key = hashlib.pbkdf2_hmac(
        "sha512", password, salt, DEFAULTS_ITERATIONS, DEFAULTS_KEY_LENGTH
    )
    return "$pbkdf2-sha512$%s$%s" % (b64(salt), b64(key))


def rust_bytes(data):
    return "&[" + ", ".join("0x%02x" % b for b in data) + "]"


def main():
    rust = "--rust" in sys.argv[1:]
    for name, password, salt in VECTORS:
        hashed = phc(password, salt)
        if rust:
            print("const KAT_%s_PASSWORD: &[u8] = %s;" % (name, rust_bytes(password)))
            print('const KAT_%s_PHC: &str = "%s";' % (name, hashed))
        else:
            print("%s password=%s salt=%s" % (name, password.hex(), salt.hex()))
            print("  " + hashed)
    for name, phc_id, digest, iterations, key_length, salt_length in POLICY_VECTORS:
        hashed = policy_phc(phc_id, digest, iterations, key_length, salt_length)
        if rust:
            print('const POLICY_%s_PHC: &str = "%s";' % (name, hashed))
        else:
            print("POLICY_%s (ASCII password)" % name)
            print("  " + hashed)
    hashed = defaults_phc()
    if rust:
        print('const DEFAULTS_PHC: &str = "%s";' % hashed)
    else:
        print("DEFAULTS (ASCII password, no params: i=%d, l=%d)"
              % (DEFAULTS_ITERATIONS, DEFAULTS_KEY_LENGTH))
        print("  " + hashed)


if __name__ == "__main__":
    main()
