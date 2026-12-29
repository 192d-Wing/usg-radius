# Independent TLS 1.3 TEAP reference peer

The test uses Go's standard `crypto/tls` implementation over UDP RADIUS.
Its peer implements the Basic-Password-Auth profile from RFC 9930 and the
TLS 1.3 exporters from RFC 9427. It shares no TLS, TEAP, RADIUS or key
schedule code with the server. It is a reference fixture scoped to one
non-key-deriving inner method, with no Outer TLVs or Phase 1 client certificate.
The test checks both Compound MAC directions, protected Result, EAP-Success,
RADIUS response authenticators and both MS-MPPE keys. A second conversation
changes one byte of the peer Compound MAC and checks protected failure,
EAP-Failure and no key attributes.

From the repository root, with Go 1.22 or later, Python 3 and OpenSSL installed:

```sh
cargo build --locked --offline -p radius-server --all-features --bin usg-radius
python3 tests/interop/teap13/run.py target/debug/usg-radius
```

The runner generates a test PKI and credentials, binds only loopback on
temporary UDP ports, and cleans up the process and fixture files. Pass an
optimized executable to test that build. The runner reports the negotiated
hash. The Rust expected-answer suite covers SHA-256 and SHA-384 separately.
