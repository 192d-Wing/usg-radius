# Workspace TLS dependency

`rustls-0.23.46` was extracted from the crates.io archive pinned by the
workspace before the local override. Its SHA-256 is
`48e13bd8c0e9365c43cfa5c9e8f9ad49d3c8444926c9aac819e0e4dc503c8fdf` and the
upstream VCS commit is `f04804fa13341a9b1dc02b5d1dd8a746f2c4b7fb`.
Upstream licenses and package metadata are included. [Upstream release](https://crates.io/crates/rustls/0.23.46)

The local change adds `ServerConnection::send_access_denied` in
`src/server/server_conn.rs`. It queues one fatal alert for a completed TLS 1.3
handshake using rustls's record layer. EAP-TLS drains the alert and drops the
connection. No traffic secret leaves the TLS stack.

The workspace resolves all rustls users through this source. The security
workflow projects the pinned crates.io identity into its audit input so
RustSec still checks the upstream version. When changing the pin, update
that audit identity and repeat the protected-denial and interoperability
checks. Remove the override once an upstream API can send the alert.
