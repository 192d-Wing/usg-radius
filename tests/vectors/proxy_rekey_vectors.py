#!/usr/bin/env python3
"""Known-answer vectors for the attributes a proxy re-encrypts, written from the
RFC text with only the Python standard library. It shares no code with the Rust
implementation; Rust tests in crates/radius-proto/src/{mppe,tunnel_password}.rs
and crates/radius-server/src/proxy/handler.rs pin its output.

    python3 -I tests/vectors/proxy_rekey_vectors.py crates/radius-server/testdata/proxy-ms-chap-keys.txt

writes that file; the other vectors go to stdout.

References:
  RFC 2865 §5.2        User-Password chain, used by RFC 2548 §2.4.1 for
                       MS-CHAP-MPPE-Keys
  RFC 2548 §2.4.2/3    salted chain of MS-MPPE-Send-Key and MS-MPPE-Recv-Key
  RFC 2868 §3.5        the same chain for Tunnel-Password
  RFC 2865 §3, RFC 3579 §3.2  Response Authenticator, Message-Authenticator
"""
import hashlib, hmac, struct, sys

md5 = lambda *p: hashlib.md5(b"".join(p)).digest()
xor = lambda a, b: bytes(x ^ y for x, y in zip(a, b))


def chain(plain, secret, start):
    assert len(plain) % 16 == 0
    out, prev = b"", start
    for i in range(0, len(plain), 16):
        prev = xor(plain[i:i + 16], md5(secret, prev))
        out += prev
    return out


def salted(key, secret, ra, salt):
    p = bytes([len(key)]) + key
    p += bytes(-len(p) % 16)
    return salt + chain(p, secret, ra + salt)


def attr(t, v):
    return bytes([t, len(v) + 2]) + v


def vsa(vendor, *subs):
    return attr(26, struct.pack(">I", vendor) + b"".join(attr(t, v) for t, v in subs))


def packet(code, ident, auth, attrs):
    body = b"".join(attrs)
    return struct.pack(">BBH", code, ident, 20 + len(body)) + auth + body


ZERO_MA = attr(80, bytes(16))


def with_ma(code, ident, ra, attrs, secret):
    mac = hmac.new(secret, packet(code, ident, ra, attrs), "md5").digest()
    return [attr(80, mac) if a == ZERO_MA else a for a in attrs]


def request(ident, ra, attrs, secret):
    return packet(1, ident, ra, with_ma(1, ident, ra, attrs, secret))


def reply(code, ident, ra, attrs, secret):
    attrs = with_ma(code, ident, ra, attrs, secret)
    return packet(code, ident, md5(packet(code, ident, ra, attrs), secret), attrs)


ra = bytes(range(0xA0, 0xB0))
nas, home = b"nas-side-secret", b"home-side-secret"
state = b"\x50" * 16
upstream, ident = 7, 0x2A
# LM-Key (8), NT-Key (16), padding (8)
keys = bytes(range(0x01, 0x09)) + bytes(range(0xE0, 0xF0)) + bytes(8)

req = [ZERO_MA, attr(1, b"u@home.test"),
       vsa(311, (11, bytes(range(0x10, 0x18)))),                      # MS-CHAP-Challenge
       vsa(311, (1, b"\x01\x01" + bytes(24) + bytes(range(0x40, 0x58))))]  # MS-CHAP-Response
ans = lambda s: [ZERO_MA,
                 vsa(311, (7, struct.pack(">I", 1)), (12, chain(keys, s, ra)), (8, struct.pack(">I", 6))),
                 vsa(9, (1, b"shell:priv-lvl=1")), attr(25, b"class")]
lines = [nas.decode(), home.decode(), state.hex(), "%02x" % upstream,
         request(ident, ra, req, nas).hex(),
         request(upstream, ra, req + [attr(33, state)], home).hex(),
         reply(2, upstream, ra, ans(home) + [attr(33, state)], home).hex(),
         reply(2, ident, ra, ans(nas), nas).hex()]
header = """\
# One MS-CHAP exchange through the proxy, computed outside this codebase (Python
# hashlib and hmac) from RFC 2548 section 2.4.1, RFC 2865 sections 3 and 5.2 and
# RFC 3579 section 3.2. The reply has MS-CHAP-MPPE-Keys between two other
# sub-attributes of one Microsoft attribute, with another vendor's attribute
# behind it. The lines are those of proxy-hop.txt. Written by
# tests/vectors/proxy_rekey_vectors.py.
"""
open(sys.argv[1], "w").write(header + "\n".join(lines) + "\n")

print("mppe.rs: type 12, RA 00..0f, keys 01..18 + 8 zero octets")
ra0 = bytes(range(16))
k0 = bytes(range(1, 25)) + bytes(8)
print(" from testing123:", chain(k0, b"testing123", ra0).hex())
print(" to   radsec    :", chain(k0, b"radsec", ra0).hex())
print("tunnel_password.rs: tag 20, 'tunnel-pass', RA 00..0f")
print(" testing123, salt 8001:", (b"\x20" + salted(b"tunnel-pass", b"testing123", ra0, b"\x80\x01")).hex())
print(" radsec,     salt 9abc:", (b"\x20" + salted(b"tunnel-pass", b"radsec", ra0, b"\x9a\xbc")).hex())
print("handler.rs: lone Recv-Key 21..40, RA a0..af")
print(" home_secret, salt 8123:", salted(bytes(range(0x21, 0x41)), b"home_secret", ra, b"\x81\x23").hex())
