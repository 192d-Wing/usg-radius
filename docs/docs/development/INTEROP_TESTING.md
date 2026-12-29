# Interoperability test: proxy, EAP-TLS and EAP-TEAP against FreeRADIUS and eapol_test, PostgreSQL TLS against PostgreSQL 18, authentication and accounting backends against OpenLDAP and PostgreSQL 18

Everything in `crates/radius-server/src/proxy` and `radius_proto::mppe` is
unit-tested against this codebase's own encoder and decoder. This test closes
the gap: it runs usg-radius against two independent RADIUS implementations and
asserts outcomes those implementations compute on their own.

- **FreeRADIUS 3.2.7** (Debian trixie package, OpenSSL 3.5.7) as the home
  server behind the usg-radius proxy, with EAP-TLS and a PAP user, reached over
  UDP and — for a second realm — over RadSec (RFC 6614: TLS 1.3, ML-KEM-1024,
  mutual certificates). FreeRADIUS runs `-fxx -l stdout` (foreground, full
  debug, threaded) because its TLS listener refuses to start single-threaded
  (`-X`).
- **eapol_test** from wpa_supplicant 2.12 as NAS + supplicant. It derives the
  EAP MSK from its own TLS stack (and, for TEAP, its own RFC 9930 key
  schedule), decrypts the MS-MPPE keys in the Access-Accept with *its* shared
  secret, and fails the run if the two do not agree (`MPPE keys OK: 1
  mismatch: 0` / `SUCCESS`). 2.12 is the first release whose EAP-TEAP follows
  RFC 9930; see scenario 10 for why 2.11 cannot be used for TEAP.
- **radclient** (FreeRADIUS utils) for the PAP checks.
- **PostgreSQL 18.7** (`postgres:18-trixie`, OpenSSL 3.5.10) for scenario 18:
  radius-server's PostgreSQL TLS bridge (TLS 1.3, ML-KEM-1024,
  `TLS_AES_256_GCM_SHA384`, SCRAM-SHA-256) as seen by the server's own
  `pg_stat_ssl` and connection log; in scenarios 26–28, as the user store
  of the `usg-radius` binary with `auth_backend = "postgres"`; and, in
  scenarios 28c and 29, as its accounting store with
  `accounting_backend = "postgres"` (role `radius_acct`).
- **OpenLDAP 2.6** (Alpine 3.22, OpenSSL 3.5) for scenarios 25, 27a and 28a:
  the `usg-radius` binary with `auth_backend = "ldap"` over `ldaps://`, as
  seen by slapd's own stats log.

The shared secret differs on every hop, so nothing passes by accident:

```
nas 10.77.0.40 ──[nas-proxy-secret-1]──▶ usg-proxy 10.77.0.20 ──[proxy-freeradius-secret-2, UDP 1812]──▶ freeradius 10.77.0.10  (realm freeradius.test)
                                                               ──[RadSec 2083: TLS 1.3, ML-KEM-1024, mTLS, "radsec"]──▶ freeradius 10.77.0.10  (realm radsec.test)
                                                               ──[proxy-usghome-secret-4, UDP 1812]────▶ usg-home 10.77.0.30    (realm usg.test)
                                                               ──[proxy-usghomepap-secret-6, UDP 1812]─▶ usg-home-policy-pap 10.77.0.41 (realm pap.test)
                                                               ──[proxy-usghome-secret-4, UDP 1813]────▶ usg-home 10.77.0.30    (realm silent.test: no answer)
                                                               ──[pool: silent port above, then freeradius UDP 1812]    (realm failover.test)
                                                               ──[pool: silent port above, then freeradius RadSec 2083] (realm failover-radsec.test)
                                                               ──[round_robin pool: freeradius and usg-home, UDP 1812]  (realm roundrobin.test)
nas 10.77.0.40 ──[nas-usghome-secret-3]─▶ usg-home 10.77.0.30   (usg-radius as EAP-TLS / EAP-TEAP home server, no proxy)
nas 10.77.0.40 ──[nas-usghome-secret-3]─▶ usg-home-badcrl 10.77.0.31 (EAP-TLS home server whose CRL is signed by the wrong key)
nas 10.77.0.40 ──[nas-usghome-secret-3]─▶ usg-home-teapcert 10.77.0.32 (EAP-TEAP home server requiring a Phase 1 client certificate; runs as UID/GID 65534)
nas 10.77.0.40 ──[nas-usghome-secret-3]─▶ usg-home-policy 10.77.0.39 (EAP-TLS home server with an authorization policy; UID/GID 65534)
nas 10.77.0.40 ──[nas-usghome-secret-3]─▶ usg-home-policy-pap 10.77.0.41, usg-home-policy-default 10.77.0.42 (PAP, authorization policy; UID/GID 65534)
nas 10.77.0.40 ──[nas-backend-secret-5]──▶ usg-home-ldap 10.77.0.33 ──[ldaps, TLS 1.3, ML-KEM-1024]──▶ ldap 10.77.0.53:1636     (auth_backend ldap)
nas 10.77.0.40 ──[nas-backend-secret-5]──▶ usg-home-pg   10.77.0.34 ──[TLS bridge, TLS 1.3, ML-KEM-1024]──▶ postgres 10.77.0.50:5432 (auth_backend postgres)
usg-ldap-classic 10.77.0.35 ──[must fail at startup]──▶ ldap-classic 10.77.0.54:1636      (classical groups only)
usg-pg-classic   10.77.0.36 ──[must fail at startup]──▶ postgres-classic 10.77.0.51:5432 (classical groups only)
```

On the RadSec hop the secret is the fixed `"radsec"` of RFC 6614 §2.3 and the
certificates authenticate the hop: the proxy presents `certs/usg-proxy.crt`
(EKU clientAuth), FreeRADIUS presents `certs/freeradius-server.crt` (SAN
`freeradius`, verified by the proxy with `server_name: "freeradius"`), both
under `certs/ca.crt`. FreeRADIUS's listener (`freeradius/sites-radsec`) pins
`tls_min_version`/`tls_max_version = "1.3"`, `ecdh_curve = "MLKEM1024"` and
`require_client_cert = yes`; that needs OpenSSL 3.5, which is why the
FreeRADIUS image moved from Debian bookworm to trixie (the eapol_test image
stays on bookworm so that its ClientHello, without hybrid key shares, fits one
EAP fragment). The EAP module's own TLS configuration keeps `prime256v1`, so
EAP-TLS inside RADIUS is unaffected.

## Running it

```bash
tests/interop/run.sh
```

Requirements: `docker` with the compose plugin, or (as on a Mac without Docker
Desktop) a running [Lima](https://lima-vm.io) VM that has docker; `run.sh`
finds it and runs `docker` through `limactl shell`. OpenSSL on the host for the
test PKI. The first run builds three images, the usg-radius one from this
checkout (a Debian build with the `observability,tls,revocation` features, cached across
runs). Exit status 0 means every check passed; on failure the script prints the
tail of each eapol_test / radclient log and the three servers' logs.

| Variable | Effect |
|----------|--------|
| `KEEP=1` | leave the servers running for manual poking; `run.sh` prints the `docker compose ... down` command that stops them |
| `LOGS=1` | print the servers' logs even on success (`LOG_TAIL` lines, default 400) |
| `INTEROP_VERBOSE=1` | on failure, print the complete eapol_test logs instead of the tails |
| `DOCKER="limactl shell myvm docker"` | use an explicit docker CLI |
| `INTEROP_PROJECT=name` | compose project name (default `usg-radius-interop-<path hash>-<pid>`, unique per run) |
| `INTEROP_NET=10.77.5` | the /24 for the compose network (default: the first free `10.77.N`) |
| `INTEROP_REGEN_CERTS=1` | regenerate the certificates of a reused `INTEROP_PROJECT` |
| `INTEROP_SUITE=backends` | run only scenarios 25–30 (the binary's LDAP and PostgreSQL authentication backends and its PostgreSQL and file accounting stores) |
| `INTEROP_SUITE=pg` | run only scenario 18 (PostgreSQL TLS): builds only the `postgres` and usg-radius images and starts no FreeRADIUS, eapol_test or RADIUS server. The default, `all`, runs every scenario |

### Concurrent runs

Several worktrees can run `run.sh` at the same time against one Docker host
(the shared Lima VM, say) without seeing each other. Each run gets:

- its own compose project, `usg-radius-interop-<hash of the checkout path>-<pid>`
  unless `INTEROP_PROJECT` is set, so its containers, network and volumes are
  its own;
- its own image tag (`usg-radius-interop/<image>:<project>`), so a run never
  starts another worktree's usg-radius build;
- its own /24. Docker refuses overlapping subnets, so a fixed `10.77.0.0/24`
  would stop a second run. `run.sh` skips the `10.77.N.0/24` networks already
  on the host, starts from a point derived from the project name, and moves to
  the next one if a concurrent run claims the same /24 first. The servers'
  configs and the `nas` container's targets use `.10`/`.20`/`.30`/`.40` in that
  /24; `run.sh` renders `freeradius/` and `usg-radius/` with the prefix
  replaced;
- its own run directory, `tests/interop/.runs/<project>/` (git-ignored):
  `certs/` (the test PKI), `net-<prefix>-<pid>/` (the rendered configs and
  `compose.env`, the values compose interpolates; a file because `limactl
  shell` does not forward the environment) and, at teardown,
  `logs/<service>.log`. `run.sh` writes a new `net-*` directory per subnet
  attempt instead of rewriting files: Lima's virtiofs mount can hand the VM the
  old size of a file rewritten a moment earlier, which truncates it.

No container names and no host ports are fixed: the `nas` container talks to
the servers over the compose network. A future scenario that needs a host port
should publish the container port alone (`"1812/udp"`) and read the ephemeral
host port back with `docker compose -p <project> port <service> 1812/udp`.

Teardown runs on success, failure, `^C` and `SIGTERM`, and removes only this
run's containers (including the `nas` one-off), network, volumes and images.
The run directory is deleted after a passing run and kept, with the server
logs, after a failing or interrupted one; delete `tests/interop/.runs/` at any
time when no run is in progress.

Files are under `tests/interop/`: `compose.yaml`, `gen-certs.sh`, the
FreeRADIUS configuration (`freeradius/`), the two usg-radius configurations
(`usg-radius/proxy.json`, `usg-radius/home.json`), the eapol_test build and
supplicant configs (`eapol_test/`), and `eapol_test/run-tests.sh`, which runs
inside the `nas` container and holds every RADIUS assertion. Scenario 18 uses
`postgres/` (the PostgreSQL 18 image: `Dockerfile`, `entrypoint.sh` with the
TLS settings, `pg_hba.conf`, and `init.sh`, which creates the roles with
passwords `run.sh` generates per run) and `pg-probe/pg-tls-tests.sh`, which
runs inside the `pg-probe` container and drives
`crates/radius-server/examples/pg_tls_probe.rs`. Scenarios 25–28 use `ldap/`
(the OpenLDAP image: `Dockerfile`, `entrypoint.sh` with the `cnsa` and
`classic` TLS profiles, `slapd.conf.in`, `directory.ldif.in`), the four
usg-radius configurations `usg-radius/home-ldap.json`, `ldap-classic.json`,
`home-pg.json` and `pg-classic-auth.json`, and `eapol_test/backend-tests.sh`,
which runs inside the `nas` container (modes `up` and `outage`).

## In CI

The GitHub Actions workflow `.github/workflows/interop.yml` (job **Interop /
FreeRADIUS + eapol_test**) runs `tests/interop/run.sh` on `ubuntu-latest`:

- on every pull request that touches `crates/**`, `tests/interop/**`,
  `Cargo.toml`, `Cargo.lock`, any `Dockerfile` or the workflow itself;
- nightly at 05:23 UTC on the default branch;
- on demand from the Actions tab (`workflow_dispatch`).

The job fails when any assertion fails (`run.sh` exits non-zero as soon as one
check does). On failure it uploads an `interop-logs` artifact holding
`run.log` (the full `run.sh` output: the PASS/FAIL line per assertion, the
eapol_test and radclient summaries and the per-check log tails) and the
complete `freeradius.log`, `usg-proxy.log`, `usg-home.log`,
`usg-home-badcrl.log`, `usg-home-teapcert.log`, `usg-home-policy.log`,
`usg-home-policy-pap.log`, `usg-home-policy-default.log`, `postgres.log` and
`postgres-classic.log`.

The four harness images build from public Debian, `rust:*-slim-bookworm` and
`postgres:18-trixie` images, not from the Iron Bank base the shipping `Dockerfile` uses, so the job
needs no registry login and has no public-image fallback: Dependabot and fork
pull requests run the same build as everything else.

Two caches keep the runtime reasonable. The cargo registry and target dir
inside the usg-radius image build are BuildKit cache mounts, saved across runs
with `actions/cache` (keyed on `Cargo.lock`, so dependencies compile once per
lockfile change) and copied into the builder by `buildkit-cache-dance`; the
image layers (apt installs, the wpa_supplicant build, the FreeRADIUS package)
are cached through buildx's `type=gha` backend. The workflow exports
`CARGO_BUILD_JOBS=4` for the 4-vCPU runner; `compose.yaml` passes it to the
image build (default 2).

## What is checked

597 assertions inside the `nas` container across scenarios 1–17, 19–24 and 31–46:
the 450 of v0.15.0 (114 in scenarios 1–17, including 9 in scenarios 3a–3b; 58 in scenarios
19–23; 41 in scenario 24; 49 in scenario 31; 10 in scenarios 32–34; 45 in
scenario 35; 51 in scenario 36; 24 in scenario 37; 4 in scenario 38; 6 in
scenario 39; 10 in scenario 40; 3 in scenario 41; 12 in scenario 42; 23 in scenario 43) and 147 *(unreleased)* in scenarios 4, 6, 10,
11, 13, 15, 24 and 44–46, plus 85
host-side checks in `run.sh` (the proxy's probes to its eleven home server entries,
§14, §40 and §43; that the RadSec link was established once and never lost, §17; that refused requests were not forwarded, and why PAP was refused, §44; the Identifiers FreeRADIUS saw from the proxy, §32–33; the number of requests it got, §42; which home server got which request, §43; usg-home-badcrl's CRL signature failure, §16; the RadSec hop, §17;
usg-home's peer identity decisions, §19–21; its anonymous-NAI decisions and
the count of TLS alerts it sent, §5, §7, §20–23, §31 and §37; its two resumed
EAP-TLS logins, §35; its Extended Master Secret refusals, §37; the decisions of the three authorization policy servers, §36; the discard and the startup warning of usg-home-policy-pap, §40; and the EAP-TEAP
identity decisions of usg-home-teapcert and usg-home, the TLS alerts of
usg-home-teapcert (§31d and §31e only) and of usg-home (on EAP-TEAP only §37b), and the three checks that usg-home-teapcert runs
unprivileged, §24). Scenario 18 adds thirty assertions inside the `pg-probe` container and
ten host-side checks of the PostgreSQL servers' logs. Scenarios 25–28 add 53:
27 radclient assertions in the `nas` container (`backend-tests.sh up`), 13
host-side checks of the directory's, the database's and the servers' logs,
9 startup-refusal checks against classical-only peers and 4 outage
assertions (`backend-tests.sh outage`). The accounting scenarios 28c, 29
and 30 add 82: 33 in the `nas` container (`backend-tests.sh up`,
`acct-refused`, `acct-recovered`, `acct-nas` and `outage`) and 49 host-side checks of the
PostgreSQL rows and privileges, the accounting file, the servers' logs, the
startup of over-privileged roles and the not-stored metric: 857 in all.
`tests/interop/run.sh` passed 195/0 on 2026-12-21 with scenarios 19–23 in
place, 242/0 the same day with scenarios 24a–24e and the UID/GID checks,
295/0 the same day with scenarios 25–28, then, on separate branches, 304/0
with scenarios 3a–3b and 317/0 with the TLS alert assertions (scenarios 4,
13, 20, 23a–23c and 24b), and 326/0 on 2026-12-22 on the tree that merges
both, after the final review fix. On the accounting branch: 342/0 with
scenarios 28c, 29 and 30, and 373/0 on 2026-12-22 on the tree merged with all
of the above. With the append-only checks 29r–29ae: 393/0 on 2026-12-22 on
the tree merged with the log-escaping and secret-wiping changes. With the
alerts of failed handshakes (scenarios 31a–31e and the alert checks in 5, 7
and 16): 451/0 on 2026-12-22. With the NAS identity and Acct-Delay-Time checks (29af–29aj, 30g): 467/0 on
2026-12-22 on the tree merged with those alerts. With scenarios 32–34, on the
tree merged with all of the above: 481/0 on 2026-12-22. With the
reauthentication scenarios 35a–35e: 527/0 on 2026-12-22. With the
authorization policy scenarios 36a–36g: 578/0 on 2026-12-23. With the Extended
Master Secret scenarios 37a–37d: 605/0 on 2026-12-23. With the Reply-Message
checks (scenarios 23, 24, 31, 36 and 37a) and scenario 38, on the tree merged
with those: 630/0 on 2026-12-23. With scenario 39: 585/0 on 2026-12-23
before the merge with scenarios 37 and 38, and
637/0 the same day after it. With scenario 40: 647/0 on 2026-12-26.
With scenario 41: 652/0 the same day. With scenario 42: 666/0 the same day.
With the default timers in scenario 40: 667/0 the same day.
With scenario 43: 703/0 on 2026-12-27.
With scenarios 44 (without 44g and 44h) and 45: 771/0 on 2026-12-28. With 44g, 44h, 46, the third and
fourth part of 15 and the User-Name checks in 4, 6, 10 and 11: 857/0 on 2026-12-28, and
again on 2026-12-29 on the tree with all fixes.

**Not covered by any scenario** (unit tests only, *unreleased* changes included):

- **Windows and Apple supplicants. None was tested.** The only supplicant here is
  eapol_test of wpa_supplicant 2.12
- a TLS alert or other data in place of the EAP-TLS acknowledgement, data behind the
  peer's Finished message, and `close_notify` in EAP-TEAP: eapol_test cannot send them
- a home server that does not answer Status-Server, answers late or goes silent on
  RadSec. The check that the RadSec link was never lost guards against regressions; it
  passes with the old watchdog too, because FreeRADIUS answers every probe
- the inbound RadSec listener at all: no container connects to it as a NAS. RadSec is tested
  only from the proxy to FreeRADIUS. This includes closing on protocol faults, and a NAS
  whose certificate was revoked between two connections
- CoA and Disconnect at all: there is no peer that receives them
- MS-CHAP-MPPE-Keys and a single MS-MPPE key through the proxy
- EAP-TLS with `strip_realm`, and `strip_realm` with FreeRADIUS as the home server

### 1 & 2 — EAP-TLS through the proxy to FreeRADIUS

eapol_test authenticates as `eaptls@freeradius.test`; the proxy routes the
realm to FreeRADIUS, which runs the EAP-TLS method and returns MS-MPPE keys
encrypted under the proxy↔home secret. The proxy decrypts them and re-encrypts
under the NAS↔proxy secret (RFC 2548). Proven:

- eapol_test exits 0 and prints `SUCCESS`; EAP-Success arrives through the proxy.
- `MPPE keys OK: 1  mismatch: 0` — the MS-MPPE keys eapol_test decrypted with
  the **NAS** secret equal the MSK it derived from its own TLS stack. This
  exercises the full request leg (Message-Authenticator recomputed for the home
  secret) and the response leg (keys re-encrypted for the NAS), against two
  independent implementations.
- TLS 1.3 is negotiated end to end.

### 3 — PAP through the proxy (request-leg User-Password re-encryption)

- `papuser@freeradius.test` with the correct password gets Access-Accept and
  FreeRADIUS's `Reply-Message` is relayed back: the proxy decrypted
  User-Password under the NAS secret and re-encrypted it under the home secret,
  or FreeRADIUS's PAP compare would have failed.
- A wrong password gets Access-Reject (not a timeout, not an accept).
- Control: the NAS secret presented **directly** to FreeRADIUS is rejected,
  confirming the secrets genuinely differ per hop, so nothing above passed by a
  shared secret.

### 3a & 3b — Proxy realm matching: case and label boundary (RFC 7542 §3)

The proxy's realm rule for FreeRADIUS is `suffix` `freeradius.test`; the
proxy has no local users and `default_realm: "local"`, so only FreeRADIUS can
accept. FreeRADIUS's users file (`freeradius/authorize`) has two extra
entries, and rlm_files compares User-Name keys case-sensitively.

**3a** sends `mixedcase@FreeRADIUS.Test` (PAP) to the proxy:

- radclient exits 0 and gets Access-Accept: the mixed-case realm was routed to
  FreeRADIUS (on the old, case-sensitive matcher it fell to `local` and was
  rejected).
- FreeRADIUS's Reply-Message, `PAP via usg-radius proxy for %{User-Name}`,
  comes back expanded as `... for mixedcase@FreeRADIUS.Test`: the proxy
  forwarded the User-Name without changing its case.
- Control: `mixedcase@freeradius.test` (same local part, lower-case realm)
  reaches FreeRADIUS but gets Access-Reject with neither the mixed-case
  Reply-Message nor the proxy's own `Reply-Message = "Authentication failed"`:
  the reject came from FreeRADIUS, which shows rlm_files compares keys
  case-sensitively, so the match above is itself evidence of the case.

**3b** sends `mixedcase@notfreeradius.test`, which has a FreeRADIUS users-file
entry that answers `label-boundary misroute`:

- Access-Reject carrying the proxy's own `Reply-Message = "Authentication
  failed"`: the proxy decided locally (default realm `local`) and FreeRADIUS
  was never asked.
- No `label-boundary misroute` Reply-Message: the `suffix` rule did not match
  across the label boundary (the old `ends_with` matcher routed this realm to
  FreeRADIUS).

The UDP hop with `strip_realm: false` is the only path tested here; mixed-case
realms over the RadSec hop and U-label realms are unit-tested only. For
`strip_realm` see scenario 46.

### 4 — EAP-TLS directly against usg-radius as the home server

eapol_test authenticates as `eaptls@usg.test` straight to usg-radius (no proxy),
validating usg-radius's own EAP endpoint. `home.json` enables
`eap.tls.revocation` (mode `crl_only`, `on_error` `fail_closed`, static CRL
`certs/ca.crl`, no fetching), so this success also shows that an unrevoked
certificate passes the CRL check:

- eapol_test exits 0 and prints `SUCCESS`; TLS 1.3 is negotiated.
- `MPPE keys OK: 1  mismatch: 0` — usg-radius's MS-MPPE keys match the peer's
  MSK, validating both the RFC 9190 §2.3 exporter (label
  `EXPORTER_EAP_TLS_Key_Material`, context `0x0D`) and the MS-MPPE encoding.
- The EAP-Key-Name usg-radius sends equals the peer's locally derived
  Session-Id, validating the RFC 9190 §2.3 Method-Id exporter
  (`EXPORTER_EAP_TLS_Method-Id`).
- Controls for the TLS-alert checks of scenarios 20 and 23a–23c: the peer
  logs `EAP-TLS: ACKing protected success indication` (it received the
  RFC 9190 commitment, so the "never received the commitment" check there
  matches a real log line), and it received no TLS alert.

### 5 — Revoked supplicant certificate directly against usg-radius

`gen-certs.sh` issues `client-usg-revoked.crt` (CN `revoked@usg.test`) and a
CRL from the test CA that revokes it (`openssl ca -revoke` / `-gencrl`; the
script checks the CRL lists the certificate's serial). eapol_test authenticates
with it straight to usg-radius:

- eapol_test exits non-zero and prints `FAILURE`, never `SUCCESS`: rustls
  completes chain validation, `RevocationCheckingVerifier` finds the serial in
  the static CRL and the handshake is aborted with
  `invalid peer certificate: Revoked`.
- `EAP: Status notification: completion (param=failure)`: the Access-Reject
  carries an EAP-Failure (RFC 3579 §2.6.3), so the supplicant terminates the
  method on the reject rather than by timeout.
- Before that EAP-Failure the supplicant's OpenSSL read the server's fatal
  `certificate revoked` alert (RFC 5216 §2.1.3, RFC 9190 §2.1.4).

### 6 — EAP-TLS through the proxy to usg-radius as the home server

`proxy.json` routes realm `usg.test` to usg-home (secret
`proxy-usghome-secret-4`; usg-home lists the proxy as a client). The valid
`eaptls@usg.test` goes through the proxy:

- eapol_test exits 0 and prints `SUCCESS`.
- `MPPE keys OK: 1  mismatch: 0` — the MS-MPPE keys usg-home emitted were
  re-encrypted by the proxy under the NAS secret (usg-radius on both legs).

### 7 — Revoked supplicant certificate through the proxy

The same revoked identity through the proxy: `FAILURE`, non-zero exit, and the
EAP-Failure relayed by the proxy (`completion (param=failure)`), after the
same `certificate revoked` alert. Together with
scenario 6 this shows the CRL check is enforced by the home server regardless
of the path the request took.

### 8 — Supplicant-side EAP-TLS fragmentation against usg-radius

`eapol_test/eap-tls-usg-frag.conf` is scenario 4's configuration with
`fragment_size=300`, so wpa_supplicant splits its TLS flights across several
EAP-TLS Responses: the first carries the L and M bits and the TLS Message
Length, the rest the M bit, the last neither (RFC 5216 §2.1.5 / §3.1). The
client Certificate/CertificateVerify/Finished flight (about 1.2 KB with the
P-256 test certificate) becomes five fragments, four of which the server must
acknowledge with an EAP-TLS Request carrying no data before the peer sends the
next one:

- Control: the eapol_test log contains `more fragments will follow`, so the
  supplicant really fragmented (the count of such lines is printed).
- eapol_test exits 0 and prints `SUCCESS`; TLS 1.3 is negotiated.
- `MPPE keys OK: 1  mismatch: 0` after the fragmented flight.

Without the fragment ACK (PR 79) the server answered the first fragment with
Access-Reject + EAP-Failure (`continue_eap_tls: no outbound TLS, handshake
incomplete`); this scenario is the regression test for that.

### 9 — Supplicant-side fragmentation through the proxy

The same configuration through the proxy to usg-home: `SUCCESS`, and the
MS-MPPE keys re-encrypted by the proxy match the supplicant's MSK, so the ACK
round trips survive the proxy hop.

### 10 — EAP-TEAP (RFC 9930) directly against usg-radius: TLS 1.3, Basic-Password-Auth

`home.json` enables EAP-TEAP next to EAP-TLS and gives the TEAP tunnel its own
TLS block (`eap.teap_tls`: the same server certificate, no client certificate),
with the user `teapuser@usg.test` in `users`. `eapol_test/eap-teap-usg.conf`
authenticates with `eap=TEAP`, identity + password, `ca_cert`, `domain_match`
and `phase1="tls_disable_tlsv1_3=0"` (wpa_supplicant disables TLS 1.3 for TEAP
by default). Because usg-home proposes TEAP first, this scenario and the
EAP-TLS ones together also prove RFC 3748 §5.3.1 EAP-Nak method switching:
eapol_test's EAP-TLS configurations answer the TEAP/Start with a Nak for Type
13 and are switched to EAP-TLS. Proven:

- eapol_test exits 0 and prints `SUCCESS`; TLS 1.3 is negotiated for the tunnel.
- `EAP-TEAP: Using TEAP version 1`: the Start carried Version 1 (§3.1).
- `Crypto-Binding TLV: Version 1 Received Version 1 Flags 2 Sub-Type 0`: the
  peer parsed and accepted the server's 76-octet Binding Request (§4.2.13),
  with the MSK Compound-MAC only (no inner EMSK).
- `MAC algorithm: HMAC-SHA384` and no `Compound MAC did not match`: rustls
  negotiated `TLS_AES_256_GCM_SHA384`, so both sides derived the IMCK/CMK with
  the SHA-384 TLS-PRF and the Compound-MAC with HMAC-SHA384 (§6.2, §6.3), and
  the peer's independent computation over the §6.3 BUFFER matched ours.
- `EAP-TEAP: Authentication completed successfully`: the peer saw
  Intermediate-Result (Success), Result (Success) and a valid Crypto-Binding in
  one message and answered in kind (§3.6.6); EAP-Success followed.
- `MPPE keys OK: 1  mismatch: 0`: the MS-MPPE keys equal the MSK eapol_test
  derived itself as TLS-PRF(S-IMCK[1], "Session Key Generating Function") with
  the zero IMSK of Basic-Password-Auth (§6.2.1, §6.4). RFC 9930 is ambiguous
  about S-IMCK[0] or S-IMCK[1] here; the choice rests on this interoperability.
- **This does not show conformance over TLS 1.3.** RFC 9930 §1 requires the key
  derivations of RFC 9427 there. Both this server and wpa_supplicant 2.12 use the
  TLS 1.2 schedule instead. Accepted gap, see
  [RFC-COMPLIANCE.md](../protocol/RFC-COMPLIANCE.md).

wpa_supplicant 2.11 cannot pass this scenario: it derived the
Basic-Password-Auth MSK from S-IMCK[0] (`eap_teap_derive_cmk_basic_pw_auth`,
removed upstream by "EAP-TEAP: Fix S-IMCK derivation based on RFC 7170bis",
2024-12-31) and would report `MPPE keys OK: 0  mismatch: 1` against this
server even though the Crypto-Binding exchange succeeds. The harness
therefore builds eapol_test from 2.12.

### 11 — EAP-TEAP through the proxy

The same configuration through the proxy to usg-home: `SUCCESS`, Phase 2
completed, and the MS-MPPE keys re-encrypted by the proxy match the
supplicant's TEAP MSK. The TEAP Start, version bits, fragments and Phase 2
messages all survive the proxy hop.

### 12 — EAP-TEAP over TLS 1.2 with a SHA-256 cipher suite

`eapol_test/eap-teap-usg-tls12.conf` leaves TLS 1.3 disabled (wpa_supplicant's
TEAP default) and forces `ECDHE-*-AES128-GCM-SHA256`, so the key schedule runs
with the other hash the server must select from the negotiated suite: `Using
TLS version TLSv1.2`, `MAC algorithm: HMAC-SHA256`, `SUCCESS` and
`MPPE keys OK: 1  mismatch: 0`. Together with scenario 10 this covers both
branches of the cipher-suite-dependent TLS-PRF / HMAC selection.

### 13 — EAP-TEAP with the wrong password

`eapol_test/eap-teap-usg-badpass.conf`: the server answers the
Basic-Password-Auth-Resp with Result (Failure) inside the tunnel
(`EAP-TEAP: Server rejected authentication`), the peer acknowledges with its
own Result (Failure), and the server sends Access-Reject + EAP-Failure
(`completion (param=failure)`): non-zero exit, `FAILURE`, no `MS-MPPE-*` in the
reject. The peer logs no TLS alert: a Phase 2 failure is signalled only by the
protected Result=Failure (RFC 9930 §3.6.6, §3.9).

### 14 — Status-Server (RFC 5997) and the accounting port (RFC 2866)

radclient (FreeRADIUS's client) is the independent implementation here: it
computes the Message-Authenticator on each Status-Server it sends and, before
it prints `Received ...`, verifies the reply's Response Authenticator under
the hop secret and — when the reply carries one — its Message-Authenticator.
A `Received` line therefore proves the Response Authenticator and proves the
Message-Authenticator *if present*; it does not by itself prove one was sent,
so the positive Status-Server cases add a separate check on radclient's `-x`
attribute dump of the reply (`Message-Authenticator = 0x...` after the
`Received` line). The checks:

- Status-Server to the proxy on 1812 → `Received Access-Accept`, and the
  reply carries a Message-Authenticator (RFC 5997 §4.2). That the proxy
  answers this itself rather than forwarding (§4.3) is true by construction —
  Status-Server is dispatched before any routing in `process_request` — and
  is not something radclient can distinguish from a forwarded, re-keyed
  reply; the unit tests cover the dispatch order.
- Status-Server to usg-home on 1812 → `Received Access-Accept`, and the reply
  carries a Message-Authenticator (§4.1, §4.2).
- Status-Server to usg-home on 1813 → `Received Accounting-Response`, and the
  reply carries a Message-Authenticator (§4.2).
- Accounting-Request (Start) to usg-home on 1813 → `Received
  Accounting-Response` from the dedicated accounting socket (RFC 2866 §2).
- Accounting-Request (Stop) for a session usg-home never saw → `Received
  Accounting-Response`: with `accounting_backend` `memory` the live session
  view's "unknown session" no longer suppresses the response (before the
  accounting persistence change it got no answer).
- Status-Server signed with the wrong secret → `No reply`: silent discard
  (§4.1).
- Access-Request to the accounting port → `No reply` (RFC 2865 §3 discard of
  a code the socket does not serve; RFC 2866 §2 assigns the port).
- Accounting-Request to the authentication port → `No reply`: with a dedicated
  accounting socket (`accounting_port: 1813`, as both interop configs set),
  Code 4 on 1812 is discarded; `"accounting_port": "shared"` restores the old
  single-socket behaviour.

The proxy's own probes are covered from the host side: `proxy.json` runs with
`health_check` enabled (every 6 s, with a jitter of 2 s; 6 is the smallest interval
with a RadSec home server), and after the eapol_test/radclient suite
`run.sh` asserts that the proxy's Status-Server probes against every home
server entry — FreeRADIUS over UDP, FreeRADIUS over RadSec (inside the TLS
connection, with the fixed `"radsec"` secret), usg-home, usg-home-policy-pap usg-home's accounting port (scenario 40) and the six entries of scenario 43's pools — succeeded (the
`nas` container cannot see the proxy's log, so the assertion runs on the
host). FreeRADIUS answering the probe is the independent check of what the
probe puts on the wire — random Request Authenticator and a
Message-Authenticator under the home secret; the unit tests in
`crates/radius-server/src/proxy/health.rs` additionally run the probe against
a fake home server that verifies the Message-Authenticator and signs its
reply.

### 32, 33 & 34 — The proxy's own Identifiers and User-Password octets (RFC 2865 §3, §5.2; RFC 6613 §2.6.5)

`eapol_test/proxy-tests.sh` is a raw NAS in bash (helpers in `rawnas.sh`), because
radclient chooses its own Identifiers and takes text passwords.

- **31** (UDP, `freeradius.test`) and **32** (RadSec, `radsec.test`): two
  sockets send an Access-Request with the same Identifier, 77. The first has a
  wrong password; FreeRADIUS holds its Access-Reject back for `reject_delay`
  (1 s), so it is still in progress when the second arrives. Each socket must
  get its own answer (Access-Reject, Access-Accept) under Identifier 77 with a
  valid Response Authenticator and Message-Authenticator (four assertions per
  transport). With the NAS's Identifier forwarded unchanged, FreeRADIUS takes
  the second UDP request for a conflicting packet and never answers the first
  (checked against the code before this change); over RadSec it answers both,
  so there the Identifiers in its log are what shows the change. `run.sh` then
  checks FreeRADIUS's log: different Identifiers for the two, no conflicting
  packet, and on the RadSec connection Identifier 0 for Status-Server only
  (four host checks).
- **33**: a User-Password of 20 octets that is not UTF-8 (two blocks) is
  accepted by FreeRADIUS after re-keying (two assertions).

### 39 — PAP without Message-Authenticator through the proxy (RFC 3579 §3.2, CVE-2024-3596)

`eapol_test/proxy-tests.sh` sends a PAP Access-Request without a
Message-Authenticator, which radclient would always add, to a
`freeradius.test` and to a `pap.test` user (three assertions each): the answer
is an Access-Accept, both of its authenticators verify with `openssl`, and the
Message-Authenticator is its first attribute.

- The proxy added the attribute to the request: FreeRADIUS drops an
  Access-Request without it (`require_message_authenticator = yes` in
  `clients.conf`).
- The home server sent it: the proxy drops a UDP reply without it (the
  default). For `pap.test` this shows that a usg-radius home server signs its
  PAP replies. That server (usg-home-policy-pap) has no `eap` block: one that
  has rejects PAP (44g).

No scenario forges a reply; the unit tests in `proxy/handler.rs` do.

### 40 — A home server that never answers (RFC 3579 §2.6.3)

The realm `silent.test` goes to usg-home's accounting port. That port answers
the proxy's Status-Server probes, so the home server stays up, and discards an
Access-Request without an answer. `eapol_test/proxy-tests.sh` sends an EAP and a
PAP Access-Request at the same time; the proxy gives up on both. `proxy.json`
sets no `proxy_timeout` and no `retry` block, so the default timers apply: two
resends, and the reject after 15 to 18 s. Ten assertions:

- EAP: an Access-Reject whose two authenticators verify with `openssl`, with the
  EAP-Failure `04770004`. The Identifier `77` is only in the second EAP-Message
  of the request. There is no Reply-Message, and no second answer. The reject
  comes at least 14 s and less than 20 s after the request (15.5 s in the run of
  2026-12-26).
- PAP: an Access-Reject whose two authenticators verify, without EAP-Message, and
  no second answer.

`run.sh` checks from the proxy's log that this home server answered a probe. The
scenario does not make a reply and the timeout coincide; the unit tests in
`proxy/retry.rs` do. `proxy.json` sets `cache_ttl` to 5 s (default: 30), equal to
the default `proxy_timeout`, so that a server that still drops a request silently
after `cache_ttl` fails all ten assertions. This also caps `proxy_timeout`: the
scenario does not notice a default above 5 s. The unit tests in `proxy/mod.rs`
and `tests/config_schema.rs` do. RadSec with a silent home server is not tested
here.

### 41 — A client that must send a Message-Authenticator (RFC 5080 §2.2.2, CVE-2024-3596)

usg-home-policy-pap has `require_message_authenticator: true` on the `nas`
client and leaves it unset on `usg-proxy`. `eapol_test/proxy-tests.sh` sends it
two PAP Access-Requests directly, with the same user, password and attributes
(three assertions):

- Identifier 82, without a Message-Authenticator: no reply.
- Identifier 83, with one computed by `openssl`: Access-Accept, and both
  authenticators of the reply verify. This rules out the secret, the address,
  the password and the policy as the cause of the silence.

`run.sh` then checks the server's log (two host checks): the reason for
Identifier 82 is `missing_message_authenticator`, and the startup warning names
`usg-proxy` but not the `nas` client.

The scenario does not cover CHAP, EAP, a client behind the proxy or the warning
about an entry behind a wider one; the unit tests in `server.rs` and `config.rs`
do.

### 42 — A NAS that lost the proxy's answer (RFC 5080 §2.2.2)

`eapol_test/proxy-tests.sh` sends each of four Access-Requests to the proxy
twice from one socket: the same bytes, source port and Identifier. Three
assertions each: the expected code, both authenticators verify with `openssl`,
and the second reply is identical to the first. What shows that the second reply
is the kept one, and not the result of a second forward:

- **42a**: Access-Challenge from usg-home (`usg.test`). Its State is random, so a
  second forward would give another one.
- **42b** and **42c**: Access-Accept and Access-Reject from FreeRADIUS
  (`freeradius.test`). The bytes could be the same after a second forward, so
  `run.sh` checks in FreeRADIUS's log that it got each request once (two host
  checks).
- **42d**: the proxy's own Access-Reject (`silent.test`). The second reply comes
  within 3 s; a second timeout takes at least 10 s.

The scenario does not cover a retransmission after `request_cache_ttl`, other
bytes, another address or port, or the limit of 8 replays; the unit tests in
`cache.rs` and `server.rs` do.

### 43 — A silent first home server, and EAP in a `round_robin` pool (RFC 2865 §2, §5.24; RFC 6613 §2.6.1)

In the pools of 43a to 43c the first server is the silent port of scenario 40.
It answers the probes, so it stays up: the scenario tests the failover and not
the health check. The second server is FreeRADIUS. The two have different
secrets, so an Access-Accept shows that the proxy encrypted the User-Password
again and signed the request again. `proxy.json` sets no timers, so the login
moves at the second timeout, after 10 to 12 s. The checks accept 9 to 14 s.

- **43a** (`failover.test`, PAP, FreeRADIUS over UDP) and **43c**
  (`failover-radsec.test`, PAP, FreeRADIUS over RadSec), five assertions each:
  Access-Accept, the time (11.0 s in both runs of 2026-12-27), both
  authenticators verify with `openssl`, the Reply-Message is FreeRADIUS's, and no
  second answer follows.
- **43b** (`failover.test`, EAP-TLS with eapol_test), four assertions: exit status
  0, `SUCCESS`, matching MS-MPPE keys, and 11.0 s for the whole login: only its
  first request waited.
- **43d** (`roundrobin.test`, EAP-TLS), nine assertions: four logins through a
  `round_robin` pool of FreeRADIUS and usg-home succeed with matching keys, two at
  each server. The two servers do not know each other's State, so one request at
  the wrong server would end the login. The certificate is
  `client-roundrobin.crt` (ECDSA P-384), whose CN is the identity.

`run.sh` checks the logs (seven host checks): two moves from the silent server to
FreeRADIUS over UDP and one over RadSec; the silent server of the `failover` pool
got only the two first requests, none with a State; the later requests of the
EAP-TLS login went straight to FreeRADIUS; and FreeRADIUS got each PAP login on the
expected port.

With `failover_on_timeout` `false` in `proxy.json`, ten checks of 43a to 43c fail,
and 43d still passes, because the conversation memory does not depend on that
setting (tried once by hand).

The scenario has no failover away from a RadSec server; a unit test in
`proxy/retry.rs` with a live TLS link covers that. It also has no failover when all
servers are silent, no late answer from the first server and no server that dies in
the middle of a conversation; the unit tests in `proxy/retry.rs` and `server.rs`
cover the first two, and the third as a request with a State that does not move.

### 44 — Requests that are refused (RFC 2865 §2.2, §4.3, §5.44; RFC 3579 §3.3)

*(unreleased)* `eapol_test/refusal-tests.sh` builds requests that must not be accepted.
Each expected Access-Reject must have valid authenticators and no reason.

- **44a**: Service-Type 17 for a FreeRADIUS realm: the proxy refuses it. `run.sh` checks
  that FreeRADIUS never got it.
- **44b**: a CHAP-Password of 16 octets: Access-Reject.
- **44c**: a State without credentials: Access-Reject with a Message-Authenticator, no
  reply without one.
- **44d**: EAP with Service-Type 17: the Access-Reject has an EAP-Failure.
- **44e, 44f**: a Status-Server with invalid attributes is answered; the refusals again
  with radclient.
- **44g**: a server with an `eap` block rejects PAP, also with the right password, and
  verifies CHAP. `run.sh` finds the reason in the log for each refused PAP request.
- **44h**: two CHAP-Challenges are refused by the proxy; one is forwarded and accepted.

### 45 — Framed-MTU (RFC 3579 §2.4)

*(unreleased)* With Framed-MTU 500 no EAP packet of the server has more than 496 octets:
EAP-TLS (45a), EAP-TEAP (45b), and EAP-TLS through the proxy, which relays the attribute (45c).
**45d**: EAP-TEAP with a wrong password and Framed-MTU 200; the protected failure still
arrives.

### 46 — EAP-TEAP through a realm with `strip_realm` (RFC 3579 §3)

*(unreleased)* `stripuser@strip.test` goes through the proxy to usg-home as `stripuser`. The
login succeeds, and the Access-Accept has exactly one User-Name, `stripuser@strip.test`.

### 15 — Retransmitted Access-Requests get the cached reply (RFC 5080 §2.2.2)

radclient and eapol_test never resend an Access-Request that was answered,
so the NAS here is `eapol_test/retransmit-tests.sh`, a bash script that
builds each Access-Request itself (User-Name, NAS-Identifier, EAP-Message,
and a Message-Authenticator computed with `openssl` HMAC-MD5 under the NAS
secret, RFC 3579 §3.2) and sends it twice from one `/dev/udp` socket: a true
retransmission, same source port, RADIUS Identifier, Request Authenticator
and bytes. Against usg-home:

- EAP-Response/Identity → Access-Challenge whose Response Authenticator
  (RFC 2865 §3) and Message-Authenticator (RFC 3579 §3.2) verify, carrying a 16-octet State that does not contain the
  User-Name; the retransmission gets the **identical** Access-Challenge. The
  State is random per conversation, so an identical second reply can only be
  the cached one: processing the request again would have started a second
  conversation with a different State. Before this change the retransmission
  got no reply at all (the duplicate cache dropped it).
- An EAP-Nak (RFC 3748 §5.3.1) answering the outstanding Request, offering no
  method, ends the conversation: Access-Reject with an EAP-Failure carrying
  the Nak's Identifier (RFC 3579 §2.6.3), both authenticators verified; its
  retransmission gets the **identical** final Access-Reject, although the
  conversation no longer exists.

The final Access-Accept of a full EAP-TLS conversation, and the binding of
the State to the NAS and User-Name, are covered by unit tests in
`crates/radius-server/src/eap_auth.rs` (`retransmitted_requests_get_the_cached_reply_byte_for_byte`,
`state_from_another_nas_or_user_is_rejected_without_touching_the_conversation`).

Two more parts send EAP-Responses of the wrong Type *(unreleased)* (RFC 3579 §2.2):

- **Third part** (34 assertions): after EAP-TEAP began, five Responses that the
  outstanding Request does not allow, one of them an Identity, each get an
  Access-Challenge with Error-Cause 202, the same EAP-Request and the same State. The sixth gets
  an Access-Reject with an EAP-Failure.
- **Fourth part** (18 assertions): `nak-relay.pl` stands between eapol_test and usg-home
  and sends three forged Naks with the State and Identifier of the running login. The
  EAP-TLS login still succeeds.

### 16 — CRL signed by the wrong key (fail-closed)

`gen-certs.sh` also writes `ca-wrongkey.crl`: an OpenSSL CRL whose issuer is
the test CA's Name, with a higher crlNumber and **no** revoked certificates,
signed by an unrelated key (the script checks the issuer Name matches and that
`openssl crl -CAfile ca.crt` refuses it). A third usg-radius instance,
`usg-home-badcrl` (`home-badcrl.json`, same image and server certificate as
usg-home), loads it as its only static CRL with `on_error` `fail_closed`.
eapol_test authenticates as `eaptls@usg.test`, the certificate scenario 4
accepts:

- eapol_test exits non-zero and prints `FAILURE`, never `SUCCESS`: the CRL
  signature does not verify with the CA's key (RFC 5280 §6.3.3), so the CRL is
  unusable, the status is undeterminable and fail-closed aborts the handshake.
  Without signature verification this forged "nothing is revoked" CRL would
  have admitted every certificate the CA issued, including the revoked one.
- `EAP: Status notification: completion (param=failure)`: rejected with
  EAP-Failure, not by timeout, after a fatal `certificate unknown` alert.
- Host side, from `run.sh`: usg-home-badcrl's log carries `ca-wrongkey.crl:
  CRL from …: signature does not verify with the issuer\'s key` (the log
  escapes the apostrophe), so the rejection is for the forged signature and not
  for a configuration mistake that would also end in EAP-Failure.

Scenario 4's success doubles as the positive control: the OpenSSL-signed
`ca.crl` verifies with the CA key in usg-radius.

### 17 — EAP-TLS and PAP through the proxy to FreeRADIUS over RadSec (RFC 6614)

`proxy.json` routes realm `radsec.test` to the same FreeRADIUS as scenarios
1–3, but through a home server entry with `"transport": "radsec"` and a `tls`
block (`/certs/ca.crt`, `/certs/usg-proxy.crt`, `/certs/usg-proxy.key`,
`server_name: "freeradius"`) and no `secret`: the proxy keeps one TLS 1.3
connection to `<INTEROP_NET>.10:2083` (`10.77.0.10` by default) and re-keys User-Password, the MS-MPPE keys
and both authenticators between `nas-proxy-secret-1` and the fixed `"radsec"`.
FreeRADIUS's client entry for the proxy (`clients radsec`) has
`require_message_authenticator = yes`, so nothing on that hop is accepted
without a Message-Authenticator computed under `"radsec"`. Proven inside the
`nas` container (nine assertions):

- `eapol_test/eap-tls-radsec.conf` (identity `eaptls@radsec.test`): exits 0,
  prints `SUCCESS`, EAP-Success arrives through the proxy, `MPPE keys OK: 1
  mismatch: 0` and no PMK mismatch — the MS-MPPE keys FreeRADIUS encrypted
  under `"radsec"` were decrypted by the proxy, re-encrypted under the NAS
  secret and match the MSK eapol_test derived itself.
- `papuser@radsec.test` with the correct password (radclient to the proxy):
  exit 0, `Received Access-Accept`, and the RadSec realm's `Reply-Message`
  (`PAP via usg-radius proxy over RadSec OK`) relayed — the request leg's
  User-Password and Message-Authenticator were re-keyed to `"radsec"`, or
  FreeRADIUS's PAP compare and Message-Authenticator check would have failed.
- A wrong password gets `Received Access-Reject` (not a timeout, not an
  accept).

The `nas` container sees only the UDP side, so `run.sh` proves the hop from
the FreeRADIUS and proxy logs (nine host-side checks, after the three probe
checks above):

- FreeRADIUS logged `RADIUS/TLS - Handshake state - SSL negotiation finished
  successfully`, `RADIUS/TLS - send TLS 1.3 Handshake, ServerHello` and
  `TLS-Client-Cert-Subject … CN=usg-proxy` (the proxy's client certificate
  verified against `ca.crt`). Its closing summary (`Connection Established`,
  `TLS-Session-*`) is not checked: FreeRADIUS leaves it out when the proxy's
  first Status-Server arrives together with the end of the handshake.
- `papuser@radsec.test` was received on port 2083 and never on UDP 1812 (no
  UDP fallback); control: `papuser@freeradius.test` still arrives on UDP 1812.
  FreeRADIUS's `-fxx` output prints `(N) Received Access-Request Id I from
  10.77.0.20:P to ADDR:PORT length L` per request followed by `(N)   Attr =
  value` lines; `run.sh` maps request counters to ports and User-Names (the
  TLS listener is bound to `*`, so its address prints as `0.0.0.0:2083`).
- usg-proxy logged `RadSec link established` for `server=freeradius-radsec`
  with `suite=Some(TLS13_AES_256_GCM_SHA384)` (the only suite the proxy offers)
  and `group=Some(MLKEM1024)` — rustls's own record of the negotiated
  key-exchange group, so the ML-KEM-1024 claim is interop evidence rather than
  an inference from "nothing else is offered".

Together these show, against an independent implementation, RFC 6614 §2.1
(TCP 2083), §2.3 (TLS 1.3, mutual X.509 authentication, fixed `"radsec"`
secret), §2.5 (Access-Request and Status-Server on one connection) and §3.4
(`Length`-delimited packets on the stream), plus the proxy's per-hop re-keying
with `"radsec"` as the home secret. Not exercised here: a FreeRADIUS-initiated
idle close and the reconnect that follows (the probes, 4 to 8 s apart, keep the connection
inside FreeRADIUS's 30 s `idle_timeout`; reconnect is covered by the unit tests
against an in-tree TLS home server), and `tls.revocation` on the RadSec hop
(proven with rcgen-generated CRLs in the unit tests only).

### 18 — PostgreSQL TLS from the authentication and accounting backends (ML-KEM-1024)

radius-server's PostgreSQL backends cannot hand sqlx a TLS configuration, so
an in-process bridge sends the `SSLRequest` and runs TLS itself (see
[POSTGRES_INTEGRATION.md](../backends/POSTGRES_INTEGRATION.md#transport-security)).
This scenario checks the bridge against an independent TLS stack: PostgreSQL
18.7 on OpenSSL 3.5.10. Topology (same /24 as the RADIUS scenarios):

```
pg-probe .52 ──[TLS 1.3, ML-KEM-1024, AES-256-GCM, SCRAM-SHA-256]──▶ postgres         .50:5432  (pg.interop.test)
             ──[must fail: classical groups only]────────────────────▶ postgres-classic .51:5432  (pg-classic.interop.test)
```

- `postgres` runs with `ssl_groups=MLKEM1024`, `ssl_min_protocol_version=TLSv1.3`,
  `ssl_tls13_ciphers=TLS_AES_256_GCM_SHA384`, `password_encryption=scram-sha-256`
  and `log_connections=on`. Its pg_hba admits `radius` and `radius_acct` only
  with `hostssl … scram-sha-256`, `radius_clear` with `password` and
  `radius_md5` (an MD5 verifier) with `md5`, and rejects everything else,
  including every `hostnossl` connection. No port is published to the host.
- `postgres-classic` is the same image with `ssl_groups=X25519:prime256v1` and
  TLS 1.2 allowed: a typical non-CNSA server.
- Both present `pg-server.crt` (ECDSA P-384, SHA-384, SAN
  `pg.interop.test` and `pg-classic.interop.test`, no IP SAN) issued by
  `pg-ca`; `gen-certs.sh` also makes `pg-other-ca`, an unrelated P-384 CA.
- The role passwords are generated per run (`openssl rand -hex 18`) and reach
  the containers only through the run's compose env file.
- `pg-probe` runs `pg-tls-tests.sh` in the usg-radius image, which drives
  `pg_tls_probe` (built from `crates/radius-server/examples/pg_tls_probe.rs`
  with the `tls` feature) through the public library API only.

Thirty assertions inside `pg-probe`:

- **P1–P3** (`connect_pool` with `ca_path` = `pg-ca`): the probe exits 0, the
  bridge reports `version=Some(TLSv1_3)`, `suite=Some(TLS13_AES_256_GCM_SHA384)`
  and `group=Some(MLKEM1024)`; the server's `pg_stat_ssl` for the probe's own
  backend reports `ssl=t`, `TLSv1.3` and `TLS_AES_256_GCM_SHA384`; and
  `current_setting('ssl_groups')` is `MLKEM1024`, so there was no classical
  group to fall back to.
- **P4** (`PostgresAuthHandler`): the probe seeds a user with a bcrypt hash of
  a random password, then authenticates with the right password
  (`auth_ok=true`) and a wrong one (`auth_bad=false`), over SCRAM-SHA-256
  inside TLS.
- **P5** (`PostgresAccountingHandler::connect`): the accounting pool negotiated
  the same three parameters, and the schema and role check plus an
  active-session query succeed. `init.sh` installed the schema from the shipped
  migration files.
- **N1–N5**, each refused at pool construction (probe exit 2) with the named
  reason and no session line printed: N1 `ca_path` = `pg-other-ca` →
  `invalid peer certificate: UnknownIssuer`; N2 connecting by IP (no IP SAN) →
  `not valid for name`; N3 `postgres-classic` → `TLS handshake failed` with a
  `HandshakeFailure` alert, no fallback to a classical group or TLS 1.2; N4
  `radius_clear` → the bridge refused `cleartext password authentication (code 3)`
  before sqlx sent the password; N5 `radius_md5` → it refused
  `MD5 password authentication (code 5)` before sqlx sent the hash.

Ten host-side checks in `run.sh`, from the servers' own logs: `radius` and
`radius_acct` were authorized over `TLSv1.3` / `TLS_AES_256_GCM_SHA384` and
only inside TLS; `radius_clear` and `radius_md5` were never authorized on
`postgres`, nor `radius` on `postgres-classic`; and the server's OpenSSL saw
the bridge abort N1 with `tlsv1 alert unknown ca`, N2 with
`ssl/tls alert bad certificate`, and N3 with `no suitable key share`.

The bridge sends close_notify on every connection it ends, including the N4/N5
refusals: the server log for those backends has no `unexpected eof`. That was
checked by hand on a `KEEP=1` run, not by an assertion.

Not exercised here: certificate revocation of the database certificate (not
implemented), SCRAM channel binding (sqlx does not support it), a local peer
of another uid on the bridge socket (unit-tested on the pure check only), and
the `allow_cleartext` lab path.

`INTEROP_SUITE=pg tests/interop/run.sh` runs this scenario alone.

### 19–21 — EAP-TLS peer identity bound to the SubjectAltName (RFC 5216 §5.2)

`gen-certs.sh` issues three more client certificates under the test CA, all
directly against usg-home (`eapol_test/eap-tls-usg-{san,san-mismatch,upn}.conf`,
TLS 1.3 allowed):

| Scenario | Certificate | eapol_test identity | Expected |
|----------|-------------|---------------------|----------|
| 19 | `client-usg-san`: CN `usg san test device`, SAN `email:sanuser@usg.test` | `sanuser@usg.test` | Accept: the rfc822Name matches although the CN differs |
| 20 | `client-usg-san-mismatch`: CN `sanmismatch@usg.test`, SAN `email:someone-else@usg.test` | `sanmismatch@usg.test` | Reject: a SAN is present and does not match, so the equal CN is not used |
| 21 | `client-usg-upn`: CN `usg upn test device`, UPN `upnuser@USG.test` (OpenSSL `otherName:1.3.6.1.4.1.311.20.2.3;UTF8:`) | `upnuser@usg.test` | Accept: UPN domain compared case-insensitively |

Proven inside the `nas` container (three assertions each for 19 and 21,
seven for 20): 19 and 21 exit 0, print `SUCCESS` and
`MPPE keys OK: 1  mismatch: 0`; 20 exits non-zero, prints `FAILURE` and not
`SUCCESS`, and receives an EAP-Failure (`completion (param=failure)`), so it
is rejected, not timed out. OpenSSL encodes the certificates, including the
UPN otherName, independently of the server's parser.

Scenario 20 also checks the TLS alert the server sends on an identity reject
(RFC 5216 §2.1.3, RFC 9190 §2.1.4; four assertions, the shared helper
`check_access_denied_alert` in `run-tests.sh`). The peer logged
`EAP: Status notification: remote TLS alert (param=access denied)`, and
OpenSSL logged
`SSL: SSL3 alert: read (remote end reported an error):fatal:access denied`.
The first alert line comes before the first EAP-Failure line, and the peer
never logged the commitment ACK. Under TLS 1.3 the alert is encrypted, so
OpenSSL decrypting it under its own key schedule is the independent check of
the alert record. No ciphertext known-answer vector exists for it.

Host side, from usg-home's log (eight checks): scenario 20's reject carries
`reason=san_mismatch`; accepts carry `matched_by=rfc822_name` (19),
`matched_by=upn` (21) and, as the CN-fallback control, `matched_by=subject_cn`
(scenario 4's CN-only `client-usg`); and the log contains none of the
certificate-only values `someone-else@usg.test`, `usg san test device`,
`usg upn test device` and `upnuser@USG.test`, so certificate identities are
never logged.

### 22–23 — Anonymous NAI (RFC 9190 §2.1.8)

`home.json` sets `eap.tls.allow_anonymous_identity: true`, so scenarios 4 and
19–21 also show that named identities are bound as before with the option on.
Each supplicant sends its permanent identity only inside TLS
(`anonymous_identity` in the eapol_test configuration). A helper in
`run-tests.sh` reads the User-Name attributes from eapol_test's own RADIUS
message dump, so the User-Name checks are made by an independent decoder.

- **22a** (`eap-tls-usg-anon.conf`, `@usg.test`, certificate `client-usg-san`,
  directly to usg-home; nine assertions): exit 0, `SUCCESS`, TLS 1.3,
  `MPPE keys OK: 1  mismatch: 0`; wpa_supplicant logged that it used its
  anonymous identity; every Access-Request carries User-Name `@usg.test` and
  none the permanent identity; the Access-Accept carries exactly one
  User-Name, `sanuser@usg.test`, the certificate Peer-Id (RFC 2865 §5.1).
- **22b** (`eap-tls-usg-anon-proxy.conf`, `anonymous@usg.test`, through
  usg-proxy to usg-home; eight assertions): the same outcome through the
  proxy, with the MS-MPPE keys re-keyed by the proxy matching the supplicant's
  MSK and the relayed Access-Accept carrying exactly one User-Name,
  `sanuser@usg.test`.
- **23a** (`@other.test`, a realm the certificate does not name), **23b**
  (`@usg.test` with the CN-only `client-usg`) and **23c** (`@usg.test` with
  `tls_disable_tlsv1_3=1`): each exits non-zero, prints `FAILURE`, receives an
  EAP-Failure and no Access-Accept, and runs the four TLS-alert checks of
  scenario 20 (nine assertions each, plus "TLS 1.2 negotiated" in 23c). In
  23c the alert is the plaintext TLS 1.2 record, sent before the server's
  ChangeCipherSpec.

Host side, from usg-home's log (six checks): a verified line with both
`matched_by=rfc822_name` and `anonymous=true` (22a/22b); an `Authentication
successful` line with `authorized_identity="sanuser@usg.test"` (22a); reject
reasons `anonymous_realm_mismatch` (23a), `anonymous_no_peer_id` (23b) and
`anonymous_requires_tls13` (23c); and no `anonymous_*` reject line contains
`sanuser`, `usg san test device` or `eaptls@usg.test`.

One more host check covers scenarios 20 and 23a–23c together. usg-home logged
exactly four `continue_eap_tls: sent TLS alert before EAP-Failure` lines with
`alert="access_denied"`. Failures that are not identity rejects, such as the
revoked certificates of scenarios 5 and 7, are counted separately (§31).

Not exercised here (unit and end-to-end tests only): dNSName SANs, the
ambiguous-mailbox and realm-less anonymous cases, UPN on the anonymous path,
the option switched off, and TLS 1.2 named identities.
The same applies to the TLS alert on a TLS 1.2 named reject, the alert
fragmented at a small MTU, and the replies to the alert other than an ACK.
Reauthentication is covered by scenario 35. An identity reject through the proxy,
and one after a client Certificate flight sent in several fragments, are not
tested at all. The peer's missing commitment ACK shows that it never received
the commitment message. That no key is exported is shown by the end-to-end
tests in `eap_auth.rs`.

### 24 — EAP-TEAP identity: inner identity authorized, Phase 1 certificate bound (RFC 9930 §2, §3.7)

A fourth usg-radius instance, `usg-home-teapcert` (`.32`,
`usg-radius/home-teapcert.json`), runs EAP-TEAP only with
`eap.teap_tls.require_client_cert` and `allow_anonymous_identity` on; its
users are `sanuser@usg.test`, `otheruser@usg.test` and
`realmuser@other.test`. `home.json` (usg-home) now also sets
`eap.teap_tls.allow_anonymous_identity: true`, so scenarios 10–13 show that
named TEAP identities work as before with the option on, and adds
`realmuser@other.test` for 24e. The certificate is the OpenSSL-issued
`client-usg-san` (rfc822Name `sanuser@usg.test`, CN `usg san test device`),
so the server's matcher is checked against an independent encoder. Each
supplicant sends `anonymous_identity` as its outer identity and its inner
identity only inside the tunnel.

| Scenario | Path | Outer / inner identity | Certificate | Expected |
|----------|------|------------------------|-------------|----------|
| 24a | nas → usg-home-teapcert | `@usg.test` / `sanuser@usg.test` | `client-usg-san` | Accept |
| 24b | nas → usg-home-teapcert | `@usg.test` / `otheruser@usg.test` (correct password) | `client-usg-san` | Reject: the certificate names another user |
| 24c | nas → usg-home-teapcert | `@usg.test` / `realmuser@other.test` (correct password) | `client-usg-san` | Reject: inner identity outside the outer realm |
| 24d | nas → usg-proxy → usg-home | `anonymous@usg.test` / `teapuser@usg.test` | none | Accept |
| 24e | nas → usg-home | `@usg.test` / `realmuser@other.test` (correct password) | none | Reject: inner identity outside the outer realm |

Proven inside the `nas` container (41 assertions):

- **24a** (ten): exit 0, `SUCCESS`, TLS 1.3, wpa_supplicant used its
  anonymous identity, `EAP-TEAP: Authentication completed successfully`,
  `MPPE keys OK: 1  mismatch: 0`; every Access-Request carries User-Name
  `@usg.test` and none the inner identity; the Access-Accept carries exactly
  one User-Name, `sanuser@usg.test`, the inner identity (RFC 2865 §5.1).
- **24b**, **24c** (eight and seven): non-zero exit, `FAILURE`, an EAP-Failure,
  no Access-Accept and no Reply-Message in the Access-Reject; the peer saw the server's Result TLV (Failure) inside the
  tunnel (`EAP-TEAP: Server rejected authentication`); no `MS-MPPE-` key. In
  24b the peer also logged no TLS alert: the certificate mismatch is a Phase 2
  decision, signalled only by the protected Result=Failure (RFC 9930 §3.6.6),
  so it looks the same as a wrong password (scenario 13).
- **24d** (eight): exit 0, `SUCCESS`, anonymous identity sent, MS-MPPE keys
  re-keyed by the proxy match the supplicant's TEAP MSK; every Access-Request
  carries `anonymous@usg.test` and none the inner identity; the relayed
  Access-Accept carries exactly one User-Name, `teapuser@usg.test`.
- **24e** (eight): as 24c, plus "anonymous identity sent". usg-home requires
  no certificate, and the user exists with the password the peer sends, so
  only the realm rule can refuse the conversation. 24c cannot show that on
  its own, because its certificate also fails the binding.

Host side (eight checks of scenario 24, from the servers' logs):
usg-home-teapcert logged `matched_by=rfc822_name` (24a), `reason=san_mismatch`
(24b) and `reason=anonymous_realm_mismatch` (24c); usg-home logged
`authorized_identity="teapuser@usg.test"` (24d) and
`reason=anonymous_realm_mismatch` (24e); and no TEAP refusal line on either
server names `sanuser`, `otheruser`, `realmuser` or the certificate CN; and
usg-home-teapcert logged a `sent TLS alert before EAP-Failure` line only for
its two failed Phase 1 handshakes (§31), none for 24b or 24c.

`usg-home-teapcert` is the one usg-radius service that runs unprivileged
(`user: "65534:65534"` in `compose.yaml`; the image has no `USER`). Three
more host checks read this from the running container, not the compose
file: `docker inspect` reports `Config.User` `65534:65534`, and
`/proc/1/status` of the server process shows `Uid:` and `Gid:` 65534 for the
real, effective, saved and filesystem IDs.

Not exercised here (unit and handler tests only): UPN and CN-only
certificates, the `eap.tls` fallback when `eap.teap_tls` is absent, a
required certificate missing after the handshake, malformed certificates,
realm-less and invalid anonymous outer identities, realm case, the option
switched off, a named outer identity with a different inner identity, and
the policy and audit records (`eap_teap_*` tests in `eap_auth.rs`). TLS 1.2
with a Phase 1 certificate and an anonymous outer identity is not tested at
all. TEAP reauthentication is covered by scenario 35d.

### 31 — TLS alerts of failed handshakes (RFC 5216 §2.1.3, RFC 9190 §2.1.4, RFC 9930 §3.9.2)

Each handshake is refused by rustls. The server must send rustls's fatal alert
in an EAP-Request and the EAP-Failure only after the supplicant answered.
`gen-certs.sh` issues `client-usg-untrusted` from a CA that is then discarded
and that no server trusts.

| Scenario | Path | Failure | Alert the peer read |
|----------|------|---------|---------------------|
| 31a | nas → usg-home, TLS 1.3 | Untrusted CA; the client flight arrives in fragments (`fragment_size=300`) | `unknown CA` |
| 31b | nas → usg-proxy → usg-home, TLS 1.2 | Untrusted CA, fragmented | `unknown CA` |
| 31c | nas → usg-home | ClientHello offers TLS 1.1 only | `handshake failure` |
| 31d | nas → usg-home-teapcert (EAP-TEAP) | Required Phase 1 certificate missing | `unknown` (see below) |
| 31e | nas → usg-home-teapcert (EAP-TEAP) | Phase 1 certificate from the untrusted CA | `unknown CA` |

Every scenario (49 assertions) checks a non-zero exit, `FAILURE`, no
Access-Accept, no `MS-MPPE-` key, the alert description in OpenSSL's own log
line, and that the alert came before the EAP-Failure. 31a and 31b also check
that the client flight really was fragmented. In 31c rustls answers
`handshake_failure`, not `protocol_version`, because a TLS 1.1 ClientHello has
no `signature_algorithms`, which rustls checks first. OpenSSL 3.0 has no name
for `certificate_required` (116) and logs `unknown`, so 31d shows only that a
fatal alert without a name arrived; the unit test
`eap_teap_phase1_failures_send_their_alert_then_reject` proves which one.

Host side: usg-home logged exactly four `access_denied` alerts (20, 23a–23c)
and six of rustls's own (5, 7, 31a–31c, 37a), and on EAP-TEAP only that of 37b; usg-home-teapcert
logged exactly two (31d, 31e).

### 35 — Reauthentication and TLS session resumption (RFC 9190 §2.1.3, RFC 9427 §4, RFC 9930 §3.5)

`eapol_test -r 1` authenticates and then reauthenticates in the same process.
wpa_supplicant keeps an EAP-TLS session and offers it on the second round if
the server made it resumable. It never offers an EAP-TEAP session.

| Scenario | Path | Expected second handshake |
|----------|------|---------------------------|
| 35a (control) | nas → usg-proxy → FreeRADIUS, EAP-TLS, TLS 1.3 | Resumed |
| 35b | nas → usg-home, EAP-TLS, TLS 1.3 | Resumed, after a NewSessionTicket |
| 35c | nas → usg-home, EAP-TLS, TLS 1.2 | Resumed by session ID, no NewSessionTicket |
| 35d | nas → usg-home, EAP-TEAP, TLS 1.3 | Full; Phase 2 runs again |
| 35e | nas → usg-home-teapcert (`eap.tls_session_resumption = false`), EAP-TLS, TLS 1.3 | Full, no NewSessionTicket |

The checks (45 assertions) read OpenSSL's `Handshake finished - resumed=`
line, the peer's verification of the server certificate and its log of a
NewSessionTicket. Every scenario also requires exit 0 and
`MPPE keys OK: 2  mismatch: 0`, that is, matching keys both times. A host-side
check requires usg-home to log exactly two resumed EAP-TLS logins.

Limits: the server's refusals are covered by unit tests only
(`eap_auth.rs`, `tls_sessions.rs`): a certificate revoked or expired since the
first login, another identity, the 8-hour limit, a session offered to the other
EAP method. The harness loads its CRLs at start-up, and a restart would empty
the session store. EAP-TEAP resumption has no interop evidence.

### 36 — Authorization policy with missing and repeated attributes (RFC 2865 §2, §4.3)

Three usg-radius servers run with a `POLICY_FILE`. `policy-station.json` refuses
Called-Station-Id `guest` and gives every other station VLAN 10. The NAS named
`no-station-id` is known not to send the attribute; a rule with `present` gives
it VLAN 20. The last rule is `always`, so a server that skipped a reject rule it
cannot decide would accept 36c, 36d and the second login of 36f.
`policy-default.json` has no policy sets, only a reject profile as default.

| Scenario | Request | Expected |
|----------|---------|----------|
| 36a | EAP-TLS, station `staff` | Access-Accept, VLAN 10 |
| 36b | EAP-TLS, station `guest` | Access-Reject by the rule |
| 36c | EAP-TLS, no station | Access-Reject, the rule cannot be decided |
| 36d | EAP-TLS, stations `staff` and `guest` in one request | Access-Reject, the rule cannot be decided |
| 36e | EAP-TLS, NAS `no-station-id`, no station | Access-Accept, VLAN 20 |
| 36f | PAP, station `staff`, then no station | Access-Accept with VLAN 10, then Access-Reject |
| 36g | PAP, correct password, policy with only a default profile | Access-Reject with that profile's Reply-Message |

The 51 assertions check that the MS-MPPE keys match on each EAP accept. On each
EAP reject they check that the EAP-TLS login itself succeeded, that the
Access-Reject carries exactly one EAP-Message, an EAP-Failure, and that it
carries no vendor attribute, so no key. 36c, 36d and 36e also check how many
Called-Station-Ids the requests carry.

The profiles for VLAN 10 and for the reject have a `reply_message`. No reply to
an EAP login may carry a Reply-Message (RFC 3579 §2.6.5); the PAP logins of 36f
get the text, as a control.

Nine host-side checks read the servers' logs: the number of successful logins and
policy denials, the rule and the cause (`missing`, `repeated`) of each undecided
denial, no Called-Station-Id value in those lines, and no user password.

Limits: the EAP-Failure identifier and the attributes Tunnel-Type and
Tunnel-Medium-Type are not compared here. Attributes of a wrong length are
covered by unit tests only.

### 37 — TLS 1.2 without Extended Master Secret (RFC 7627 §5.4)

The supplicants of scenarios 35c, 12 and 4 run again with
`OPENSSL_CONF=/etc/eapol_test/openssl-no-ems.conf`, whose
`Options = -ExtendedMasterSecret` (OpenSSL 3.0) removes the extension from the
ClientHello. Those three scenarios are the controls with the extension.

| Scenario | Path | Expected |
|----------|------|----------|
| 37a | nas → usg-home, EAP-TLS, TLS 1.2 | Alert `handshake failure`, then EAP-Failure |
| 37b | nas → usg-home, EAP-TEAP, TLS 1.2 | Alert `handshake failure`; the peer stops there |
| 37c (control) | nas → usg-proxy → FreeRADIUS, EAP-TLS, TLS 1.2 | Accepted: FreeRADIUS does not require the extension |
| 37d | nas → usg-home, EAP-TLS, TLS 1.3 | Accepted, matching keys |

24 assertions. 37a and 37b also check that no Access-Accept and no `MS-MPPE-`
key arrived. Four host-side checks require exactly two
`extended_master_secret_missing` lines in usg-home's log, one for each method
and none with a User-Name.

Limits, covered by unit tests only: resumption without the extension, and the
EAP-Failure on EAP-TEAP. In 37b wpa_supplicant 2.12 ends the conversation when it
reads the alert and never answers it, so the server, which can only reply to an
Access-Request, sends no EAP-Failure. `eap_teap_tls12_requires_the_extension`
covers the reject after an answer, and `eap_access_reject_carries_eap_failure`
the EAP-Failure in the Access-Reject.

### 38 — EAP-Message split after its first octet (RFC 3579 §3.1, §2.6.3)

radclient sends the policy server of 36a an EAP-Success in two EAP-Message
attributes, `03` and `2a0004`. The server refuses an EAP-Success from the peer.
The four assertions check that the request has two EAP-Messages, that an
Access-Reject arrives (radclient verifies its authenticators), that it carries
the EAP-Failure `042a0004`, whose Identifier is only in the second attribute, and
that it has no Reply-Message.

### 25–28 — The binary's authentication backends against OpenLDAP and PostgreSQL 18

Two more usg-radius instances run the release binary with a directory or a
database as the user store, both over UDP from the `nas` container with
`nas-backend-secret-5`, both as UID/GID 65534:

- `usg-home-ldap` (`.33`, `usg-radius/home-ldap.json`): `auth_backend = "ldap"`
  against `ldap` (`.53`, OpenLDAP 2.6 on OpenSSL 3.5, profile `cnsa`: TLS 1.3
  only, `MLKEM1024` only, `TLS_AES_256_GCM_SHA384` only) over
  `ldaps://ldap.interop.test:1636`, the directory certificate (ECDSA P-384,
  `certs/ldap-server.crt`) checked against the test CA. A service account
  searches `(uid={username})`; `ldapuser` binds as itself. Its
  `businessCategory` group maps to Filter-Id `wifi-users`.
  `bind_password` is `${LDAP_BIND_PASSWORD}`.
- `usg-home-pg` (`.34`, `usg-radius/home-pg.json`): `auth_backend = "postgres"`
  against scenario 18's `postgres` over the TLS bridge, with its socket
  directory on a 0700 tmpfs. `pguser` has a PHC `pbkdf2-sha512` verifier at
  210000 iterations built by `openssl kdf` in `postgres/init.sh` (an
  independent producer) and five attribute rows (Filter-Id, Session-Timeout,
  the VLAN triple). `pgbadattr` has the same password and a raw
  Vendor-Specific row; `pgweak` has a correct verifier at 209999 iterations.
- `usg-ldap-classic` (`.35`) and `usg-pg-classic` (`.36`) are started once each
  against `ldap-classic` (`.54`, profile `classic`: TLS 1.2+, X25519 and P-256)
  and `postgres-classic`.

All passwords are generated per run and reach the containers only through the
run's env file.

In the `nas` container (`backend-tests.sh up`, 27 assertions; each Reject
check also asserts that no Access-Accept arrived within radclient's 10 s, so
silence fails the check):

- **25a–e** (LDAP): correct PAP password → Access-Accept carrying
  `Filter-Id = "wifi-users"`; wrong password, unknown user, CHAP with the
  correct password (no cleartext in the directory) and User-Name `*` with the
  user's password → Access-Reject.
- **26a–d** (PostgreSQL): the same for `pguser`, with Filter-Id `pg-users`.
- **26g**: radclient, decoding with FreeRADIUS's own dictionary, prints
  `Session-Timeout = 3600`, `Tunnel-Type:1 = VLAN`,
  `Tunnel-Medium-Type:1 = IEEE-802` and `Tunnel-Private-Group-Id:1 = "100"` on
  the 26a Accept: the database rows are encoded by data type, with tag 1.
- **26h**: `pgbadattr`'s correct password → Access-Reject without Filter-Id
  (an off-list attribute row fails the authorization lookup).
- **26i**: `pgweak`'s correct password → Access-Reject (verifier below the
  210000-iteration floor).

Host-side in `run.sh` (13 checks), from the servers' own logs, correlated by
slapd connection id or PostgreSQL backend pid:

- **25f**: every connection from usg-home-ldap negotiated TLS 1.3 /
  `TLS_AES_256_GCM_SHA384`; the service account and `ldapuser` each bound with
  a simple Bind inside TLS.
- **25d**: the User-Name `*` reached slapd escaped, `filter="(uid=\2A)"`
  (RFC 4515 §3).
- **25g / 26f**: usg-home-ldap's and usg-home-pg's logs hold neither the
  service or role password nor the user password.
- **26e**: PostgreSQL authorized `radius` from usg-home-pg over TLS 1.3 /
  `TLS_AES_256_GCM_SHA384`.
- **26h / 26i**: usg-home-pg logged `Access-Reject sent: authorization
  attributes unavailable`, named attribute type 26 but never the row's value,
  and refused the verifier with `fewer than 210000 PBKDF2 iterations`.

Scenario 27 (9 checks): `usg-ldap-classic` and `usg-pg-classic` each exit
non-zero at startup with `Authentication backend could not be started`, with no
password in their output; ldap-classic logged `no suitable key share` and
closed the connection in the TLS handshake (27a), and postgres-classic found no
usable key share (27b).

Scenario 28 (`backend-tests.sh outage`, 4 assertions): `run.sh` stops `ldap`
and `postgres`; a correct password to usg-home-ldap (28a) and usg-home-pg (28b)
then gets Access-Reject, not silence and not an Accept. The same mode also runs the accounting check 28c (below).

Not exercised here: StartTLS against a real directory, Active Directory,
the PBKDF2 concurrency limit and timing equalization.
The fixes after this run that bounded backend integer ranges and widened the
`CHANGE_ME` refusal were covered by unit tests; the fixture values stay
inside the new ranges.

`INTEROP_SUITE=backends tests/interop/run.sh` runs these scenarios, and 29
and 30 below, alone.

### 28c, 29, 30 — The binary's accounting stores (RFC 2866 §2) against PostgreSQL 18 and a file

`usg-home-pg` also runs `accounting_backend = "postgres"` against scenario
18's `postgres` as role `radius_acct` (`${PG_ACCT_PASSWORD}`). `init.sh` sets up
the owner, writer and retention roles and the `radius_acct` schema with the
shipped files from `crates/radius-server/migrations/accounting/`, bind-mounted
read-only. Meanwhile `usg-home-ldap` runs
`accounting_backend = "file"` with
`/var/log/radius/accounting/accounting.jsonl` on a 0700 tmpfs owned by its
UID 65534. Both are reached over UDP from the `nas` container. Two
independent clients check the replies: radclient, which verifies the
Accounting-Response's Response Authenticator before it prints `Received`, and
a raw NAS in bash (`eapol_test/rawnas.sh`) that builds the Accounting-Request
with its own RFC 2866 §3 Request Authenticator over the exact octets, sends
each packet twice from one socket, checks code 5, verifies the Response
Authenticator itself and compares the two replies byte for byte.

In the `nas` container (33 assertions):

- **29a–c**: radclient Start, Interim-Update and Stop to usg-home-pg, each
  answered.
- **29d**: a raw Start sent twice: Accounting-Response, Response
  Authenticator verifies, and the retransmission gets the identical bytes
  (replayed from the cache).
- **29p**: a raw Start whose User-Name contains a NUL octet: answered,
  verified and replayed (PostgreSQL text cannot hold NUL; see 29q).
- **30a**: Start, Interim-Update and Stop to usg-home-ldap from the raw NAS,
  with the User-Name `acct-file` LF `{"event":"forged"}` U+2028 `x`, each sent
  twice: answered, verified and replayed (9 assertions).
- **29j** (`acct-refused`): with a CHECK constraint that makes
  `radius_acct.radius_accounting_events` refuse `acct-fail-user`, a raw Start
  and its retransmission get **no** reply.
- **29n** (`acct-recovered`): after the CHECK is dropped, a new Start is
  answered.
- **29ac** (`acct-recovered`): a Start that reuses the id of the stopped session
  acct-pg-1 is answered.
- **29af–29ai** (`acct-nas`, 9 assertions): radclient as three NASes behind the
  container's one address, told apart by NAS-IP-Address. NAS A and NAS B start
  the same id and NAS A stops it; NAS A's Start of that id arrives again with
  Acct-Delay-Time 30; NAS A starts `nas-old` (Acct-Delay-Time 120) and
  `nas-new`, then sends an Accounting-On with Acct-Delay-Time 60; NAS C sends a
  Start and an Accounting-Off. Each is answered.
- **28c** (`outage`, with `postgres` stopped): an Accounting-Request gets no
  Accounting-Response, radclient reports no reply, and usg-home-pg still
  answers Status-Server.

Host-side in `run.sh` (49 checks), with `psql` over the database's local
socket and from the servers' own logs:

- **29e**: the `radius_sessions` row of acct-pg-1 is stopped, with `nas_ip`
  and `framed_ip` stored as `INET` (read with `host()`), gigawords combined
  (`4294968296`) and terminate cause 1.
- **29f**: its `radius_accounting_events` rows are `start`,
  `interim_update`, `stop` in order, each with the NAS's address.
- **29g**: the retransmitted Start of 29d left one event row.
- **29q**: the NUL in 29p's User-Name is stored as the text `\u0000`, with one
  event.
- **29h**: PostgreSQL authorized `radius_acct` from usg-home-pg over TLS 1.3 /
  `TLS_AES_256_GCM_SHA384`.
- **29i**: usg-home-pg's log holds no accounting database password.
- **29o** (2 checks): usg-home-pg logged `accounting store is append-only for the
  accounting_database role`, and no `allow_privileged_role` warning.
- **29r–29v**: as the writer role, DELETE and TRUNCATE on both record tables and
  UPDATE on `radius_accounting_events` are refused (`permission denied`).
- **29w**: as the writer role, an UPDATE of the closed session acct-pg-1 is
  refused by the trigger (`closed session record is append-only`).
- **29x**: after 29r–29w, acct-pg-1's closed row and its three events are
  unchanged.
- **29y**: the writer role may not run `radius_accounting_purge()`.
- **29z**: the retention role may not DELETE events itself.
- **29aa**: with a period of one day, and one closed session and one event three
  days old added as a superuser, the retention role's purge deletes exactly
  those two.
- **29ab**: after the purge, every other session and event is still there.
- **30b** (3 checks): the file has exactly three lines (the retransmissions
  were replayed, not written), in the order start, interim update, stop, and
  the stop line records `input_octets` `4294968296`.
- **30c** (4 checks): no line starts with the forged record, the line feed is
  stored as a JSON escape inside the string, U+2028 is stored as a `\u` escape,
  and the file holds no raw U+2028 octets.
- **30d**: the file is mode `600`, owned by UID 65534.
- **30e**: usg-home-ldap logged `Accounting backend: file` at startup.
- **30f**: usg-home-ldap's log has no line forged by the User-Name (CWE-117).
- **29k**: the refused request of 29j left neither a session row nor an event
  row (the session upsert rolled back with the event insert).
- **29l** (2 checks): usg-home-pg logged `accounting record not stored; no
  Accounting-Response` for both copies of request 211, and did not drop the
  retransmission as a duplicate (the cache entry was released).
- **29m**: `radius_accounting_records_not_stored_total` is at least 2.
- **29n**: after recovery, one active session and one start event for
  acct-fail-user.
- **29ac**: the reused id acct-pg-1 has a new active row, and its closed row is
  unchanged.
- **29ad** (4 checks): `usg-pg-acct-priv`, whose role is a member of the owner
  role, exits non-zero with `Accounting backend could not be started`, names the
  ownership and `allow_privileged_role`, and prints no password.
- **29ae** (3 checks): `usg-pg-acct-optout`, the same role with
  `allow_privileged_role: true`, starts, logs the warning and prints no password.
- **29af**: NAS A's Stop closed NAS A's session; NAS B's, with the same id and
  source address, is still active.
- **29ag**: the delayed Accounting-On closed `nas-old`, with its own event time as
  the stop time, and left `nas-new` active.
- **29ah**: the Start that arrived after the Stop is a third event and no second
  session row.
- **29ai**: the Accounting-Off closed NAS C's session and left those of NAS A and
  NAS B active.
- **29aj**: the delayed Start's event has the source address, `nas_id`,
  `acct_delay_time` 120 and an `event_time` 120 s before `timestamp`, which is
  also the session's start time.
- **30g** (2 checks): every line of the file has `nas_id` `id:interop-nas`; the
  stop line has `acct_delay_time` 5 and an `event_time` 5 s before `timestamp`.

Not exercised here: RadSec accounting (the close on an unrecorded request and
the cache purge on close are covered by unit tests in `radsec.rs`),
NAS-IPv6-Address as the NAS identity (unit tests), the live session view, the file store's failure path (`/dev/full`, a Linux unit
test), the PostgreSQL reporting queries, the upgrade script and its rollback
(covered by the live tests, which the `PostgreSQL Live Tests` job of `ci.yml`
runs, and by hand), `pg_cron`, and PostgreSQL
versions other than 18.

### Server fixes this test drove out

All were invisible to the unit tests (which drive rustls against a rustls
supplicant) and only appeared against OpenSSL-based peers:

1. **RFC 9190 §2.5 commitment message.** usg-radius's EAP-TLS 1.3 server sent
   EAP-Success immediately after the handshake, skipping the protected success
   indication (a TLS application-data record of one `0x00` octet that the peer
   acknowledges). wpa_supplicant's TLS 1.3 peer derives no MSK without it, so
   scenario 4 failed with `MPPE keys OK: 0  mismatch: 1` and a Session-Id
   mismatch even though the TLS handshake succeeded. Fixed in
   `crates/radius-proto` (`EapTlsServer::write_commitment_record`) and
   `crates/radius-server/src/eap_auth.rs` (the EAP-TLS state machine now sends
   the commitment and sends EAP-Success only on the peer's ACK), with a unit
   test. The EAP-Success Identifier now also echoes the peer's last
   EAP-Response (RFC 3748 §4.2).
2. **Proxy reply source port.** The proxy sent relayed responses and timeout
   rejects from its upstream (home-server) socket, a different source port than
   the NAS sent to. A NAS whose RADIUS socket is `connect()`ed to the proxy
   (eapol_test, most embedded NASes) drops those datagrams. The proxy now
   replies from its listening socket, with unit tests.
3. **EAP Access-Rejects carried no EAP-Failure.** When an EAP method failed in
   the handler (here: the revoked certificate aborting the TLS handshake), the
   generic reject path sent a bare Access-Reject; eapol_test logged
   `could not extract EAP-Message from RADIUS message` and scenarios 5/7 could
   only be asserted by exit status. RFC 3579 §2.6.3 requires the EAP-Failure;
   `crates/radius-server/src/server.rs` now attaches it (Identifier echoing the
   peer's last EAP-Response) to every Access-Reject that ends an EAP
   conversation, with a unit test.

## Debugging a failure

`run.sh` prints, on failure, the tail of each eapol_test / radclient log and
the three servers' logs. `INTEROP_VERBOSE=1` prints the full eapol_test logs.
To iterate by hand, `INTEROP_PROJECT=dbg INTEROP_NET=10.77.0 KEEP=1
tests/interop/run.sh` leaves the servers up under a name and addresses you
chose, then:

```bash
cd tests/interop
docker compose -p dbg --env-file .runs/dbg/net-10.77.0-*/compose.env run --rm --no-deps --entrypoint eapol_test nas \
    -c /etc/eapol_test/eap-tls-usg.conf -a 10.77.0.30 -p 1812 \
    -s nas-usghome-secret-3 -r 0 -t 12 -e
```

eapol_test at this debug level prints the TLS version, the decrypted MS-MPPE
keys, the derived PMK/MSK, and `MPPE keys OK: N  mismatch: M`; a mismatch there
isolates the break to the key material rather than the RADIUS transport.

For the RadSec hop, `docker compose -f tests/interop/compose.yaml logs
freeradius` shows the TLS handshake as FreeRADIUS saw it: a failed one logs
`(TLS) Failed reading from OpenSSL: ... no suitable key share` (the client
offered no group FreeRADIUS accepts — check `ecdh_curve`) or `peer did not
return a certificate` (no client certificate), and the connection is closed. A
clean close by the proxy logs `Unable to recover from TLS error, closing
socket`, which is a normal `close_notify`, not a failure. The proxy's side is
`RadSec link established` / `RadSec link lost` in `logs usg-proxy`.
