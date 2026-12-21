# Interop test: usg-radius proxy and EAP-TLS / EAP-TEAP home server (with CRL checking) vs FreeRADIUS and eapol_test; PostgreSQL TLS vs PostgreSQL 18

```bash
tests/interop/run.sh
```

Builds four images (FreeRADIUS 3.2.7 from the Debian trixie package, eapol_test
from wpa_supplicant 2.12, usg-radius from this checkout, PostgreSQL 18 from
`postgres:18-trixie`), starts FreeRADIUS and
four usg-radius instances (proxy, EAP-TLS / EAP-TEAP home server, an
EAP-TLS home server whose CRL is forged, and an EAP-TEAP home server that
requires a Phase 1 client certificate) on a compose network with fixed host
addresses, runs the checks from the `nas` container and tears down. The proxy
reaches FreeRADIUS twice: over UDP (realm `freeradius.test`) and over RadSec,
RFC 6614 (realm `radsec.test`: TLS 1.3, ML-KEM-1024, mutual certificates, fixed
hop secret `radsec`); `run.sh` proves the second path from the FreeRADIUS and
proxy logs. It then starts two PostgreSQL 18 servers and runs scenario 18,
radius-server's PostgreSQL TLS bridge (TLS 1.3, ML-KEM-1024, SCRAM-SHA-256),
from the `pg-probe` container; `INTEROP_SUITE=pg tests/interop/run.sh` runs
only that scenario. Exit status 0 means every check passed. Runs from different
worktrees can share one Docker host: each run has its own compose project,
image tag, /24 and run directory, and teardown (also on failure or `^C`)
removes only its own containers, network, volumes and images. See
[docs/docs/development/INTEROP_TESTING.md](../../docs/docs/development/INTEROP_TESTING.md)
for what each check proves, the secrets per hop, how to debug a failure, and
the CI job (`.github/workflows/interop.yml`) that runs this on pull requests,
nightly and on demand.

Topology (`compose.yaml` has the same picture with the secrets):

```
nas 10.77.0.40 --UDP--> usg-proxy 10.77.0.20 --UDP 1812-------------------> freeradius 10.77.0.10  (realm freeradius.test)
                                             --RadSec 2083 (TLS 1.3, mTLS)--> freeradius 10.77.0.10  (realm radsec.test)
                                             --UDP 1812-------------------> usg-home   10.77.0.30  (realm usg.test)
nas 10.77.0.40 --UDP--> usg-home 10.77.0.30 (EAP-TLS / EAP-TEAP home server, accounting on 1813)
nas 10.77.0.40 --UDP--> usg-home-teapcert 10.77.0.32 (EAP-TEAP, Phase 1 client certificate, anonymous outer identity)
pg-probe 10.77.0.52 --TLS 1.3, ML-KEM-1024--> postgres         10.77.0.50:5432 (pg.interop.test)
                    --must fail----------> postgres-classic 10.77.0.51:5432 (pg-classic.interop.test, classical groups)
```

Layout:

| Path | Role |
|------|------|
| `run.sh` | Host driver (docker, or a running Lima VM with docker). After the `nas` run (165 assertions in scenarios 1–17 and 19–24) it checks, from the logs, that usg-home-badcrl refused `ca-wrongkey.crl` for its signature, the proxy's Status-Server probes to every home server, and the RadSec hop: TLS 1.3, `TLS_AES_256_GCM_SHA384`, client certificate `CN=usg-proxy`, `papuser@radsec.test` received on 2083 and never on 1812, `RadSec link established` with `group=Some(MLKEM1024)` on the proxy, and usg-home's EAP-TLS peer identity and anonymous-NAI decisions and the EAP-TEAP identity decisions of usg-home-teapcert and usg-home (reason codes, `matched_by`, `authorized_identity`, no certificate or inner identity in the log) and that usg-home-teapcert runs as UID/GID 65534 (37 host-side checks). Then scenario 18: the `pg-probe` run (30 assertions) and 10 checks of the PostgreSQL servers' logs; 242 checks in all. `INTEROP_SUITE=pg` runs only scenario 18 |
| `gen-certs.sh` | Test PKI → the run directory's `certs/`: CA, server certificates for FreeRADIUS (EAP-TLS and the RadSec listener) and usg-home, the proxy's RadSec client certificate `usg-proxy.crt` (EKU clientAuth), EAP-TLS client certificates (including `client-usg-san` with an rfc822Name SAN, `client-usg-san-mismatch` whose SAN names someone else, and `client-usg-upn` with a UPN otherName, for scenarios 19–23), `ca.crl`, which revokes `client-usg-revoked.crt`, and `ca-wrongkey.crl`, which names the CA but is signed by another key |
| `compose.yaml` | Network `$INTEROP_NET.0/24` (default 10.77.0, `run.sh` picks a free 10.77.N per run): freeradius .10 (UDP 1812/1813, RadSec 2083), usg-proxy .20, usg-home .30, usg-home-badcrl .31, usg-home-teapcert .32 (runs as nobody), nas .40, postgres .50, postgres-classic .51, pg-probe .52 |
| `.runs/<project>/` | Per-run directory (git-ignored): `certs/`, `net-<prefix>-<pid>/` (configs rendered for the run's /24 — including `sites-radsec` and `proxy.json` — and `compose.env`), `logs/`; deleted after a passing run |
| `freeradius/` | Dockerfile (trixie: OpenSSL 3.5 for ML-KEM; runs `-fxx`, threaded, because TLS sockets need threads), `clients.conf` (UDP client), `sites-radsec` (RFC 6614 listener on 2083 with `ecdh_curve = "MLKEM1024"`, client `usg-proxy-tls` with secret `radsec`), `eap` (mods-available), `authorize` |
| `usg-radius/` | Dockerfile (Debian build of this checkout, features `observability,tls,revocation`), `proxy.json` (realms `freeradius.test` → FreeRADIUS over UDP, `radsec.test` → FreeRADIUS over RadSec with `"transport": "radsec"` and a `tls` block, `usg.test` → usg-home), `home.json` (EAP-TLS with `eap.tls.revocation`, static CRL, fail-closed; EAP-TEAP with `eap.teap_tls`, Basic-Password-Auth users, anonymous outer identities allowed; `realmuser@other.test` for the no-certificate realm check, scenario 24e), `home-badcrl.json` (EAP-TLS whose only static CRL is `ca-wrongkey.crl`, fail-closed), `home-teapcert.json` (EAP-TEAP only, `eap.teap_tls.require_client_cert` and `allow_anonymous_identity`, scenarios 24a–24c) |
| `eapol_test/` | Dockerfile, wpa_supplicant `config`, supplicant `*.conf` (`eap-tls-radsec.conf` is the RadSec realm), `run-tests.sh` (the assertions; scenarios 22–24 use `anonymous_identity` and check the User-Names in eapol_test's RADIUS dump), `retransmit-tests.sh` (scenario 15: a bash NAS that retransmits signed Access-Requests) |
| `postgres/` | Scenario 18 server image: Dockerfile (`postgres:18-trixie`, asserts PostgreSQL 18 and an OpenSSL with `MLKEM1024`), `entrypoint.sh` (`ssl_groups=MLKEM1024`, TLS 1.3 only, `TLS_AES_256_GCM_SHA384`, `scram-sha-256`, `log_connections`), `pg_hba.conf` (`hostssl` SCRAM for `radius`/`radius_acct`, `password` and `md5` negative roles, `hostnossl … reject`), `init.sh` (roles with per-run passwords, `users` table, accounting schema) |
| `pg-probe/` | `pg-tls-tests.sh`: the 30 scenario-18 assertions, run in the `pg-probe` container against `pg_tls_probe` (`crates/radius-server/examples/pg_tls_probe.rs`); `run.sh` adds 10 checks of the PostgreSQL servers' logs |
