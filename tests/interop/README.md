# Interop test: usg-radius proxy and EAP-TLS / EAP-TEAP home server (with CRL checking) vs FreeRADIUS and eapol_test; PostgreSQL TLS vs PostgreSQL 18; LDAP and PostgreSQL authentication backends vs OpenLDAP and PostgreSQL 18

```bash
tests/interop/run.sh
```

Builds five images (FreeRADIUS 3.2.7 from the Debian trixie package, eapol_test
from wpa_supplicant 2.12, usg-radius from this checkout, PostgreSQL 18 from
`postgres:18-trixie`, OpenLDAP 2.6 on Alpine 3.22), starts FreeRADIUS and
seven usg-radius instances (proxy, EAP-TLS / EAP-TEAP home server, an
EAP-TLS home server whose CRL is forged, an EAP-TEAP home server that
requires a Phase 1 client certificate, and three home servers with an
authorization policy) on a compose network with fixed host
addresses, runs the checks from the `nas` container and tears down. The proxy
reaches FreeRADIUS twice: over UDP (realm `freeradius.test`) and over RadSec,
RFC 6614 (realm `radsec.test`: TLS 1.3, ML-KEM-1024, mutual certificates, fixed
hop secret `radsec`); `run.sh` proves the second path from the FreeRADIUS and
proxy logs. It then starts two PostgreSQL 18 servers and runs scenario 18,
radius-server's PostgreSQL TLS bridge (TLS 1.3, ML-KEM-1024, SCRAM-SHA-256),
from the `pg-probe` container; `INTEROP_SUITE=pg tests/interop/run.sh` runs
only that scenario. Finally it runs scenarios 25–28: usg-radius with
`auth_backend = "ldap"` against OpenLDAP and with `auth_backend = "postgres"`
against PostgreSQL 18 (PAP, CHAP, typed attributes, refused verifiers and
attribute rows), two more instances that must refuse to start against
classical-only peers, and the fail-closed result with both backends stopped;
`INTEROP_SUITE=backends tests/interop/run.sh` runs only those. Exit status 0 means every check passed. Runs from different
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
                                             --UDP 1812-------------------> usg-home-policy-pap 10.77.0.41  (realm pap.test)
                                             --UDP 1813-------------------> usg-home   10.77.0.30  (realm silent.test: no answer)
                                             --pool: silent port, then freeradius UDP 1812     (realm failover.test)
                                             --pool: silent port, then freeradius RadSec 2083  (realm failover-radsec.test)
                                             --round_robin pool: freeradius, usg-home UDP 1812 (realm roundrobin.test)
nas 10.77.0.40 --UDP--> usg-home 10.77.0.30 (EAP-TLS / EAP-TEAP home server, accounting on 1813)
nas 10.77.0.40 --UDP--> usg-home-teapcert 10.77.0.32 (EAP-TEAP, Phase 1 client certificate, anonymous outer identity)
nas 10.77.0.40 --UDP--> usg-home-policy 10.77.0.39 (EAP-TLS, authorization policy)
nas 10.77.0.40 --UDP--> usg-home-policy-pap 10.77.0.41, usg-home-policy-default 10.77.0.42 (PAP, authorization policy)
pg-probe 10.77.0.52 --TLS 1.3, ML-KEM-1024--> postgres         10.77.0.50:5432 (pg.interop.test)
                    --must fail----------> postgres-classic 10.77.0.51:5432 (pg-classic.interop.test, classical groups)
nas 10.77.0.40 --UDP--> usg-home-ldap 10.77.0.33 --ldaps, TLS 1.3, ML-KEM-1024--> ldap 10.77.0.53:1636 (auth_backend ldap)
nas 10.77.0.40 --UDP--> usg-home-pg   10.77.0.34 --TLS bridge--> postgres 10.77.0.50:5432 (auth_backend postgres)
usg-ldap-classic 10.77.0.35 --must fail at startup--> ldap-classic 10.77.0.54:1636 (classical groups)
usg-pg-classic   10.77.0.36 --must fail at startup--> postgres-classic 10.77.0.51:5432
usg-pg-acct-priv   10.77.0.37 --must fail at startup (role in the schema owner role)--> postgres 10.77.0.50:5432
usg-pg-acct-optout 10.77.0.38 --same role, allow_privileged_role: starts with a warning--> postgres 10.77.0.50:5432
```

Layout:

| Path | Role |
|------|------|
| `run.sh` | Host driver (docker, or a running Lima VM with docker). After the `nas` run (515 assertions in scenarios 1–17, 19–24 and 31–45, including the proxy realm-matching scenarios 3a–3b) it checks, from the logs, that usg-home-badcrl refused `ca-wrongkey.crl` for its signature, the proxy's Status-Server probes to every home server, the Identifiers FreeRADIUS saw from the proxy (scenarios 32–33), that it got the requests of scenarios 42b and 42c once and the refused one of 44a never, that the proxy listens on `[::]`, which home server got which request of scenario 43, and the RadSec hop: TLS 1.3, `TLS_AES_256_GCM_SHA384`, client certificate `CN=usg-proxy`, `papuser@radsec.test` received on 2083 and never on 1812, `RadSec link established` with `group=Some(MLKEM1024)` on the proxy, and usg-home's EAP-TLS peer identity and anonymous-NAI decisions and the EAP-TEAP identity decisions of usg-home-teapcert and usg-home (reason codes, `matched_by`, `authorized_identity`, no certificate or inner identity in the log), that usg-home sent exactly four `access_denied` TLS alerts on its EAP-TLS identity rejects and six of rustls's own on other failed handshakes, one alert on EAP-TEAP (scenario 37b), and usg-home-teapcert exactly two (failed Phase 1 handshakes, none on identity rejects), that usg-home logged exactly two resumed EAP-TLS logins (scenarios 35b, 35c), that usg-home-teapcert runs as UID/GID 65534, and that the authorization policy servers refused logins that had authenticated, for the expected reason and without logging a Called-Station-Id value (scenario 36), and that usg-home logged exactly two `extended_master_secret_missing` refusals, one per EAP method and none with a User-Name (scenario 37), and that usg-home-policy-pap discarded the request without a Message-Authenticator for that reason and named only `usg-proxy` in its startup warning (scenario 41) (78 host-side checks). Then scenario 18: the `pg-probe` run (30 assertions) and 10 checks of the PostgreSQL servers' logs. Then scenarios 25–28: `backend-tests.sh up` in the `nas` container (27 assertions), 13 checks of the slapd, PostgreSQL and usg-radius logs, 9 startup-refusal checks (27a/27b) and `backend-tests.sh outage` after stopping `ldap` and `postgres` (4 assertions). The accounting scenarios add 82 checks: 28c (no Accounting-Response while the database is stopped, Status-Server still answered), 29 (`accounting_backend: "postgres"` on usg-home-pg: Start/Interim/Stop rows read back from PostgreSQL 18, cached replay of a retransmission, a NUL in User-Name, and a CHECK constraint that refuses one insert, giving no Accounting-Response, no row, the not-stored log line and metric, then recovery once it is dropped; 29r–29ae, append-only records (NIST SP 800-53 AU-9): the writer role `radius_acct` is refused DELETE, TRUNCATE and UPDATE and the purge, the retention role is refused DELETE but its purge removes exactly the aged records, a Start reusing a stopped session's id is answered and adds a row, a server whose role belongs to the schema owner refuses to start, and with `allow_privileged_role` it starts with a warning; 29af–29aj, three NASes behind one address with Acct-Delay-Time, Accounting-On and Accounting-Off) and 30 (`accounting_backend: "file"` on usg-home-ldap: one 0600 JSON line per event, hostile User-Name escaped, NAS identity and event time), 33 in the `nas` container (`backend-tests.sh up`, `acct-refused`, `acct-recovered`, `acct-nas`, `outage`) and 49 host-side; 703 checks in all. `INTEROP_SUITE=pg` runs only scenario 18, `INTEROP_SUITE=backends` only scenarios 25–30 |
| `gen-certs.sh` | Test PKI → the run directory's `certs/`: CA, server certificates for FreeRADIUS (EAP-TLS and the RadSec listener) and usg-home, the proxy's RadSec client certificate `usg-proxy.crt` (EKU clientAuth), EAP-TLS client certificates (including `client-usg-san` with an rfc822Name SAN, `client-usg-san-mismatch` whose SAN names someone else, and `client-usg-upn` with a UPN otherName, for scenarios 19–23, and `client-roundrobin`, ECDSA P-384, for both home servers in scenario 43d), `ca.crl`, which revokes `client-usg-revoked.crt`, and `ca-wrongkey.crl`, which names the CA but is signed by another key; `ldap-server.crt` (ECDSA P-384, SANs `ldap.interop.test` and `ldap-classic.interop.test`) for scenarios 25–28 |
| `compose.yaml` | Network `$INTEROP_NET.0/24` (default 10.77.0, `run.sh` picks a free 10.77.N per run): freeradius .10 (UDP 1812/1813, RadSec 2083), usg-proxy .20, usg-home .30, usg-home-badcrl .31, usg-home-teapcert .32 (runs as nobody), usg-home-policy .39, usg-home-policy-pap .41 and usg-home-policy-default .42 (as nobody, scenario 36), usg-home-ldap .33, usg-home-pg .34, usg-ldap-classic .35 and usg-pg-classic .36 (all four as nobody; the two classic ones under profile `test`, run once), usg-pg-acct-priv .37 and usg-pg-acct-optout .38 (as nobody, profile `test`, scenarios 29ad and 29ae), nas .40, postgres .50, postgres-classic .51, pg-probe .52, ldap .53, ldap-classic .54 |
| `.runs/<project>/` | Per-run directory (git-ignored): `certs/`, `net-<prefix>-<pid>/` (configs rendered for the run's /24 — including `sites-radsec` and `proxy.json` — and `compose.env`), `logs/`; deleted after a passing run |
| `freeradius/` | Dockerfile (trixie: OpenSSL 3.5 for ML-KEM; runs `-fxx`, threaded, because TLS sockets need threads), `clients.conf` (UDP client), `sites-radsec` (RFC 6614 listener on 2083 with `ecdh_curve = "MLKEM1024"`, client `usg-proxy-tls` with secret `radsec`), `eap` (mods-available), `authorize` |
| `usg-radius/` | Dockerfile (Debian build of this checkout, features `observability,tls,revocation`), `proxy.json` (realms `freeradius.test` → FreeRADIUS over UDP, `radsec.test` → FreeRADIUS over RadSec with `"transport": "radsec"` and a `tls` block, `usg.test` → usg-home, `pap.test` → usg-home-policy-pap, `silent.test` → usg-home's accounting port, which answers the probes and no Access-Request, scenario 40; `failover.test` and `failover-radsec.test` → that silent port first and FreeRADIUS second, over UDP and over RadSec, and `roundrobin.test` → FreeRADIUS and usg-home in turn, scenario 43), `home.json` (EAP-TLS with `eap.tls.revocation`, static CRL, fail-closed; EAP-TEAP with `eap.teap_tls`, Basic-Password-Auth users, anonymous outer identities allowed; `realmuser@other.test` for the no-certificate realm check, scenario 24e), `home-badcrl.json` (EAP-TLS whose only static CRL is `ca-wrongkey.crl`, fail-closed), `home-teapcert.json` (EAP-TEAP only, `eap.teap_tls.require_client_cert` and `allow_anonymous_identity`, scenarios 24a–24c), `home-policy.json` (EAP-TLS) and `home-policy-pap.json` (PAP, no `eap` block; also the proxy's home server in scenario 39, and requires a Message-Authenticator from the `nas` client, scenario 41) with the authorization policies `policy-station.json` (a rule on Called-Station-Id, which must be decided; `present` for a NAS that does not send it) and `policy-default.json` (only a default profile), named in `POLICY_FILE` by `compose.yaml` (scenario 36), `home-ldap.json` / `ldap-classic.json` (`auth_backend` ldap, scenarios 25, 27a, 28a; `home-ldap.json` also `accounting_backend` file, scenario 30), `home-pg.json` / `pg-classic-auth.json` (`auth_backend` postgres, scenarios 26, 27b, 28b; `home-pg.json` also `accounting_backend` postgres, scenarios 28c and 29), `acct-priv.json` / `acct-optout.json` (`accounting_backend` postgres as an over-privileged role, without and with `allow_privileged_role`, scenarios 29ad and 29ae) |
| `eapol_test/` | Dockerfile, wpa_supplicant `config`, supplicant `*.conf` (`eap-tls-radsec.conf` is the RadSec realm, `eap-tls-failover.conf` and `eap-tls-roundrobin.conf` are scenarios 43b and 43d), `run-tests.sh` (the assertions; scenarios 22–24 use `anonymous_identity` and check the User-Names in eapol_test's RADIUS dump), `retransmit-tests.sh` (scenario 15: a bash NAS that retransmits signed Access-Requests), `proxy-tests.sh` (scenarios 32–34 and 39–43: two NASes with the same Identifier at once over UDP and RadSec, a User-Password that is not UTF-8, PAP without Message-Authenticator, EAP and PAP to a home server that never answers, a client that must send a Message-Authenticator, a NAS that retransmits after the proxy's answer, and a pool whose first home server never answers and EAP-TLS in a `round_robin` pool), `refusal-tests.sh` (scenario 44: requests that get an Access-Reject without a reason, those that get no answer, and a Status-Server with invalid attributes), `backend-tests.sh` (scenarios 25, 26 and 28: radclient PAP and CHAP against the backend servers) |
| `postgres/` | Scenario 18 server image: Dockerfile (`postgres:18-trixie`, asserts PostgreSQL 18 and an OpenSSL with `MLKEM1024`), `entrypoint.sh` (`ssl_groups=MLKEM1024`, TLS 1.3 only, `TLS_AES_256_GCM_SHA384`, `scram-sha-256`, `log_connections`), `pg_hba.conf` (`hostssl` SCRAM for `radius`/`radius_acct`/`radius_acct_priv`, `password` and `md5` negative roles, `hostnossl … reject`), `init.sh` (roles with per-run passwords, `users` table with PBKDF2-HMAC-SHA-512 verifiers built by `openssl kdf`, `user_attributes` rows, and the accounting roles and schema from the shipped `crates/radius-server/migrations/accounting/` files, bind-mounted) |
| `ldap/` | Scenarios 25–28 directory image: Dockerfile (Alpine 3.22 OpenLDAP 2.6, asserts OpenSSL 3.5 lists `MLKEM1024`), `entrypoint.sh` (profiles `cnsa`: TLS 1.3, `MLKEM1024`, `TLS_AES_256_GCM_SHA384`; `classic`: TLS 1.2+, X25519 and P-256; `{SSHA512}` hashes of the per-run passwords), `slapd.conf.in` (no anonymous bind, only the service account reads), `directory.ldif.in` (service account and `ldapuser`) |
| `pg-probe/` | `pg-tls-tests.sh`: the 30 scenario-18 assertions, run in the `pg-probe` container against `pg_tls_probe` (`crates/radius-server/examples/pg_tls_probe.rs`); `run.sh` adds 10 checks of the PostgreSQL servers' logs |
