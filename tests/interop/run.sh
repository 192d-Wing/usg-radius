#!/usr/bin/env bash
# Interop test driver. Generates the test PKI, builds the images, starts
# FreeRADIUS and the usg-radius instances (proxy, home, home with a forged CRL,
# EAP-TEAP home with client certificates), runs the checks in the `nas`
# container (eapol_test + radclient), starts the two PostgreSQL 18 servers and
# runs the PostgreSQL TLS bridge checks in the `pg-probe` container (scenario
# 18), and tears everything down.
#
#   tests/interop/run.sh            # build, run, tear down; exit 0 iff all checks pass
#   INTEROP_SUITE=pg tests/interop/run.sh   # only the PostgreSQL TLS scenario (no FreeRADIUS/eapol_test)
#   KEEP=1 tests/interop/run.sh     # leave the servers running afterwards
#   LOGS=1 tests/interop/run.sh     # always print the servers' logs
#   DOCKER="limactl shell myvm docker" tests/interop/run.sh   # explicit docker CLI
#
# Runs are isolated, so several worktrees can run this at once on one Docker
# host: each run has its own compose project (INTEROP_PROJECT, default
# usg-radius-interop-<hash of this directory>-<pid>), its own /24 on the
# Docker host (INTEROP_NET, default the first free 10.77.N), its own image tag
# and its own run directory (.runs/<project>: certs, rendered configs, logs).
# Teardown, also on failure or interrupt, removes that project's containers,
# network, volumes and images and nothing else. The run directory is deleted
# after a passing run and kept (with the server logs) otherwise.
#
# Needs `docker` with the compose plugin. Without a docker CLI on PATH, a running
# Lima instance (limactl) that has docker is used, which works because Lima
# mounts the home directory at the same path inside the VM.
set -euo pipefail
cd "$(dirname "$0")"

if [[ -z "${DOCKER:-}" ]]; then
    if command -v docker >/dev/null 2>&1; then
        DOCKER=docker
    elif command -v limactl >/dev/null 2>&1; then
        inst=${LIMA_INSTANCE:-}
        if [[ -z "$inst" ]]; then
            # First running instance that actually has docker.
            for candidate in $(limactl list -f '{{.Name}} {{.Status}}' 2>/dev/null | awk '$2 == "Running" {print $1}'); do
                if limactl shell "$candidate" -- sh -c 'command -v docker >/dev/null 2>&1'; then
                    inst=$candidate; break
                fi
            done
        fi
        [[ -n "$inst" ]] || { echo "run.sh: no docker CLI and no running Lima instance with docker (set LIMA_INSTANCE)" >&2; exit 2; }
        echo "run.sh: using docker in Lima instance '$inst'"
        DOCKER="limactl shell $inst docker"
    else
        echo "run.sh: need docker (or a running Lima VM with docker)" >&2
        exit 2
    fi
fi

# all: the RADIUS/EAP scenarios and the PostgreSQL TLS scenario; pg: the latter only.
INTEROP_SUITE=${INTEROP_SUITE:-all}
case $INTEROP_SUITE in
    all | pg) ;;
    *) echo "run.sh: INTEROP_SUITE must be 'all' or 'pg' (got '$INTEROP_SUITE')" >&2; exit 2 ;;
esac
suite_has_radius() { [[ $INTEROP_SUITE == all ]]; }
suite_has_pg() { [[ $INTEROP_SUITE == all || $INTEROP_SUITE == pg ]]; }

INTEROP_PROJECT=${INTEROP_PROJECT:-usg-radius-interop-$(printf '%08x' "$(printf %s "$PWD" | cksum | cut -d' ' -f1)")-$$}
RUN_DIR=$PWD/.runs/$INTEROP_PROJECT
# Compose reads the per-run values from an env file rather than the
# environment, which `limactl shell` does not forward into the VM. Files the VM
# reads are written once and never rewritten: Lima's virtiofs mount can serve
# the old size of a file rewritten a moment earlier, which truncates it.
# The PostgreSQL role passwords (scenario 18) are made here, per run, so none
# is written in the repository; the env file is all that carries them, to the
# postgres containers (init.sh) and the pg-probe container.
pg_password() { openssl rand -hex 18; }
PG_SUPERUSER_PASSWORD=$(pg_password) PG_RADIUS_PASSWORD=$(pg_password) PG_ACCT_PASSWORD=$(pg_password)
PG_CLEAR_PASSWORD=$(pg_password) PG_MD5_PASSWORD=$(pg_password)
write_env() { # write_env <file>
    ENV_FILE=$1
    mkdir -p "$(dirname "$ENV_FILE")"
    (
        umask 077
        printf 'INTEROP_PROJECT=%s\nINTEROP_CERTS=%s\nINTEROP_CONF=%s\nINTEROP_NET=%s\n' \
            "$INTEROP_PROJECT" "$RUN_DIR/certs" "${NET_DIR:-.}" "${INTEROP_NET:-10.77.0}"
        printf 'PG_SUPERUSER_PASSWORD=%s\nPG_RADIUS_PASSWORD=%s\nPG_ACCT_PASSWORD=%s\nPG_CLEAR_PASSWORD=%s\nPG_MD5_PASSWORD=%s\n' \
            "$PG_SUPERUSER_PASSWORD" "$PG_RADIUS_PASSWORD" "$PG_ACCT_PASSWORD" "$PG_CLEAR_PASSWORD" "$PG_MD5_PASSWORD"
    ) > "$ENV_FILE"
}
write_env "$RUN_DIR/build.env"
compose() { ${DOCKER} compose -p "$INTEROP_PROJECT" --env-file "$ENV_FILE" -f "$PWD/compose.yaml" "$@"; }
# Drops the ANSI colour codes compose adds to service logs.
strip_ansi() { perl -pe 's/\e\[[0-9;]*m//g'; }
echo "run.sh: compose project $INTEROP_PROJECT, suite $INTEROP_SUITE, run directory $RUN_DIR"
SERVICES=()
suite_has_radius && SERVICES+=(freeradius usg-proxy usg-home usg-home-badcrl usg-home-teapcert)
suite_has_pg && SERVICES+=(postgres postgres-classic)

./gen-certs.sh "$RUN_DIR/certs"

cleanup() {
    status=$?
    trap '' INT TERM HUP # a second ^C must not cut the teardown short
    mkdir -p "$RUN_DIR/logs"
    for service in "${SERVICES[@]}"; do
        compose logs --no-color --timestamps "$service" > "$RUN_DIR/logs/$service.log" 2>&1 || true
    done
    if [[ $status -ne 0 || -n "${LOGS:-}" ]]; then
        echo; echo "===== server logs (${SERVICES[*]}) ====="
        compose logs --no-color --tail="${LOG_TAIL:-400}" "${SERVICES[@]}" || true
    fi
    if [[ -z "${KEEP:-}" ]]; then
        compose --profile test down --remove-orphans --volumes --rmi all --timeout 2 >/dev/null 2>&1 || true
        if [[ $status -eq 0 ]]; then
            rm -rf "$RUN_DIR"
        else
            echo "run directory kept: $RUN_DIR (certs, configs, logs/)"
        fi
    else
        echo "KEEP set: containers left running in project $INTEROP_PROJECT (network ${INTEROP_NET:-none}.0/24). Stop with:"
        echo "  ${DOCKER} compose -p $INTEROP_PROJECT --env-file $ENV_FILE -f $PWD/compose.yaml --profile test down --volumes --rmi all"
    fi
    exit $status
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP

echo "== building images"
if suite_has_radius; then
    compose --profile test build
else
    # pg-probe and usg-proxy share the usg-radius image; postgres-classic uses postgres's.
    compose build postgres usg-proxy
fi
echo "== starting ${SERVICES[*]}"
# The servers' configs hold the addresses, so they are rendered for the /24
# this run gets, into a new directory per attempt (net-<prefix>-<pid>/, with
# its compose.env). Docker refuses a subnet that overlaps an existing network,
# which is what makes the claim safe against a concurrent run: skip the /24s
# already in use, start from a point derived from the project name, and move on
# if another run takes the same one first.
render_configs() {
    local f
    find freeradius usg-radius -type f | while IFS= read -r f; do
        mkdir -p "$NET_DIR/$(dirname "$f")"
        sed "s/10\.77\.0\./$INTEROP_NET./g" "$f" > "$NET_DIR/$f"
    done
    chmod -R a+rX "$RUN_DIR"
}
if [[ -n "${INTEROP_NET:-}" ]]; then
    candidates=("$INTEROP_NET")
else
    # shellcheck disable=SC2046 # one argument per network ID
    in_use=" $(${DOCKER} network inspect --format '{{range .IPAM.Config}}{{.Subnet}} {{end}}' $(${DOCKER} network ls -q) 2>/dev/null | tr '\n' ' ') "
    start=$(( $(printf %s "$INTEROP_PROJECT" | cksum | cut -d' ' -f1) % 256 ))
    candidates=()
    for ((k = 0; k < 256 && ${#candidates[@]} < 16; k++)); do
        n=$(( (start + k) % 256 ))
        [[ $in_use == *" 10.77.$n.0/24 "* ]] || candidates+=("10.77.$n")
    done
fi
started=
for INTEROP_NET in ${candidates[@]+"${candidates[@]}"}; do
    NET_DIR=$RUN_DIR/net-$INTEROP_NET-$$ # new even when INTEROP_PROJECT is reused
    render_configs
    write_env "$NET_DIR/compose.env"
    # --force-recreate: a fresh container per run even with a reused
    # INTEROP_PROJECT, so the probe check below reads this run's proxy log.
    if out=$(compose up -d --force-recreate "${SERVICES[@]}" 2>&1); then
        echo "$out"; started=1; break
    fi
    if ! grep -qi 'overlaps' <<<"$out"; then echo "$out" >&2; exit 1; fi
    echo "run.sh: $INTEROP_NET.0/24 is taken, trying the next one"
    compose down --remove-orphans --timeout 2 >/dev/null 2>&1 || true
done
[[ -n "$started" ]] || { echo "run.sh: no free 10.77.N.0/24 for the compose network (set INTEROP_NET)" >&2; exit 1; }
echo "run.sh: network $INTEROP_NET.0/24"

# Scenarios 1-17 and 19-24 (body left unindented to keep it diffable against history).
radius_checks() {
echo "== running checks in the nas container"
compose run --rm --no-deps nas

# Scenario 16's reason, from the server side: usg-home-badcrl must have refused
# the forged CRL because its signature does not verify with the CA key, not
# for some other reason (unreadable file, bad ca_path) that also ends in an
# EAP-Failure. Scraped from its log, which the nas container cannot see.
echo "== checking usg-home-badcrl rejected the CRL for its signature"
badcrl_log=$(compose logs --no-color usg-home-badcrl 2>/dev/null | strip_ansi) || true
if grep -q "ca-wrongkey.crl: CRL from .*: signature does not verify with the issuer's key" <<<"$badcrl_log"; then
    echo "PASS  usg-home-badcrl logged the CRL signature failure (RFC 5280 6.3.3)"
else
    echo "FAIL  usg-home-badcrl log has no 'signature does not verify with the issuer's key' line for ca-wrongkey.crl" >&2
    exit 1
fi

# The proxy's own RFC 5997 probes against real home servers: proxy.json enables
# health checks, so usg-proxy sends a signed Status-Server to FreeRADIUS and to
# usg-home every 5 s, and to FreeRADIUS again inside the RadSec connection (the
# RFC 5997 probe is the application-layer watchdog of that TCP/TLS link). The only observable is the
# proxy's debug line, which the nas container cannot see, so it is scraped from
# the proxy's log here. Polled for up to 20 s in case the last probe interval
# has not elapsed yet.
echo "== checking the proxy's Status-Server probes were answered by all three home servers"
probe_answered() { # <home server name>: the proxy logged a verified reply from it
    # Captured first, then grepped: with pipefail a grep -q that exits early would
    # SIGPIPE the compose/ssh pipeline and turn a match into a failure.
    local log
    log=$(compose logs --no-color usg-proxy 2>/dev/null | strip_ansi) || true
    grep -q "Status-Server check successful.*server=$1" <<<"$log"
}
for home in freeradius freeradius-radsec usg-home; do
    i=0
    until probe_answered "$home"; do
        i=$((i + 1))
        if [[ $i -ge 20 ]]; then
            echo "FAIL  usg-proxy log has no 'Status-Server check successful' line for server=$home" >&2
            echo "      (the proxy's RFC 5997 probe was not answered, or its reply failed verification)" >&2
            exit 1
        fi
        sleep 1
    done
    echo "PASS  proxy Status-Server probe answered by $home"
done

# RadSec hop proof (scenario 17 ran through it, but the nas container only sees
# UDP). Both logs are captured first, then grepped, for the pipefail reason above.
echo "== checking the RadSec hop from the FreeRADIUS and proxy logs"
fr_log=$(compose logs --no-color freeradius 2>/dev/null | strip_ansi) || true
proxy_log=$(compose logs --no-color usg-proxy 2>/dev/null | strip_ansi) || true
host_check() { # <description> <command...>: PASS, or FAIL and exit 1
    local desc=$1; shift
    if "$@" >/dev/null 2>&1; then echo "PASS  $desc"; else echo "FAIL  $desc" >&2; exit 1; fi
}
absent() { ! grep -qx "$1" <<<"$2"; }                     # <line> <text>: line not in text
link_established() { # <proxy log>: one line has both the message and the server field
    grep "RadSec link established" <<<"$1" | grep -q "server=freeradius-radsec"
}
# The same line carries the negotiated key-exchange group as rustls renders
# `Option<NamedGroup>` in Debug: `group=Some(MLKEM1024)` (an unknown code point
# would render `NamedGroup(0x...)`). ML-KEM-1024 is the only group the proxy
# offers, so anything else here means the FIPS/PQ gate did not run.
link_negotiated_mlkem1024() { # <proxy log>
    grep "RadSec link established" <<<"$1" | grep "server=freeradius-radsec" \
        | grep -q 'group=Some(MLKEM1024)'
}
# FreeRADIUS (-fxx) logs one block per accepted TLS connection: the handshake
# summary, the TLS-Session-* and TLS-Client-Cert-* attributes it derived, then
# "(TLS) RADIUS/TLS - Connection Established".
host_check "FreeRADIUS accepted a RADIUS/TLS connection from the proxy (RFC 6614 2.3)" \
    grep -q 'RADIUS/TLS - Connection Established' <<<"$fr_log"
host_check "FreeRADIUS negotiated TLS 1.3 on it" \
    grep -q 'TLS-Session-Version = "TLS 1.3"' <<<"$fr_log"
host_check "FreeRADIUS negotiated TLS_AES_256_GCM_SHA384 on it (the only suite the proxy offers)" \
    grep -q 'TLS-Session-Cipher-Suite = "TLS_AES_256_GCM_SHA384"' <<<"$fr_log"
host_check "FreeRADIUS verified the proxy's client certificate (subject CN=usg-proxy)" \
    grep -q 'TLS-Client-Cert-Subject.*CN=usg-proxy' <<<"$fr_log"
# Per request FreeRADIUS logs "(N) Received Access-Request Id I from
# 10.77.0.20:P to ADDR:PORT length L" followed by "(N)   Attr = value" lines, N
# being its request counter (ADDR is 10.77.0.10 for the UDP socket and 0.0.0.0
# for the TLS listener bound to *). Map the counters that arrived on 2083 and on
# 1812 to the User-Names seen under them, and require papuser@radsec.test to
# appear only under a 2083 one. `compose logs` prefixes each line with the
# container name, so nothing is anchored to the start of the line.
requests_for() { # <port>: User-Names of the requests FreeRADIUS received on that port
    awk -v port="$1" '
        match($0, /\([0-9]+\) Received Access-Request Id [0-9]+ from [0-9.]+:[0-9]+ to [0-9.]+:[0-9]+ length/) {
            n = substr($0, RSTART + 1, index(substr($0, RSTART), ")") - 2)
            on_port[n] = (substr($0, RSTART, RLENGTH) ~ (":" port " length$"))
        }
        match($0, /\([0-9]+\)   User-Name = "/) {
            n = substr($0, RSTART + 1, index(substr($0, RSTART), ")") - 2)
            if (on_port[n]) { sub(/^.*User-Name = "/, ""); sub(/".*$/, ""); print }
        }' <<<"$fr_log"
}
on_2083=$(requests_for 2083)
on_1812=$(requests_for 1812)
host_check "papuser@radsec.test reached FreeRADIUS on port 2083 (over the RadSec connection)" \
    grep -qx 'papuser@radsec.test' <<<"$on_2083"
host_check "papuser@radsec.test never reached FreeRADIUS on UDP 1812 (fail closed, no UDP fallback)" \
    absent "papuser@radsec.test" "$on_1812"
host_check "control: papuser@freeradius.test still arrives on UDP 1812" \
    grep -qx 'papuser@freeradius.test' <<<"$on_1812"
host_check "usg-proxy logged the RadSec link to freeradius-radsec as established" \
    link_established "$proxy_log"
host_check "usg-proxy negotiated ML-KEM-1024 on that link (group=Some(MLKEM1024), FIPS 203)" \
    link_negotiated_mlkem1024 "$proxy_log"

# Peer identity binding (scenarios 19-21), from usg-home's side: which rule
# admitted or refused each peer. tracing renders a &str field as
# reason="san_mismatch" (quoted), so the patterns allow an optional quote.
# Certificate identities (SAN values, CNs) must never appear in the log; the
# User-Name may (escaped), so the negative checks use values that exist only
# inside the certificates.
echo "== checking usg-home's peer identity decisions (scenarios 19-21)"
home_log=$(compose logs --no-color usg-home 2>/dev/null | strip_ansi) || true
# Lines are selected first, then grepped (no pipe), for the pipefail reason above.
identity_rejected_san_mismatch() { # <log>: scenario 20's server-side reason
    local log=$1 lines
    lines=$(grep -F "peer identity verification failed" <<<"$log") || return 1
    grep -Eq 'reason="?san_mismatch"?([^a-z0-9_]|$)' <<<"$lines"
}
identity_matched_by() { # <log> <code>: an accept logged matched_by=<code>
    local log=$1 code=$2 lines
    lines=$(grep -F "peer identity verified" <<<"$log") || return 1
    grep -Eq "matched_by=\"?$code\"?([^a-z0-9_]|\$)" <<<"$lines"
}
not_in_log() { # <fixed string> <text>
    local needle=$1 text=$2
    ! grep -qF -- "$needle" <<<"$text"
}
host_check "usg-home rejected the SAN-mismatch peer with reason san_mismatch (RFC 9190 2.2 policy, scenario 20)" \
    identity_rejected_san_mismatch "$home_log"
host_check "usg-home admitted a peer by its rfc822Name SAN (matched_by=rfc822_name, scenario 19)" \
    identity_matched_by "$home_log" rfc822_name
host_check "usg-home admitted a peer by its UPN otherName SAN (matched_by=upn, scenario 21)" \
    identity_matched_by "$home_log" upn
host_check "control: usg-home still admits CN-only certificates (matched_by=subject_cn, scenario 4)" \
    identity_matched_by "$home_log" subject_cn
for cert_only in 'someone-else@usg.test' 'usg san test device' 'usg upn test device' 'upnuser@USG.test'; do
    host_check "usg-home log does not contain the certificate identity '$cert_only'" \
        not_in_log "$cert_only" "$home_log"
done

# Anonymous NAI (RFC 9190 2.1.8, scenarios 22-23), from usg-home's side. The
# rejected conversations must log only a static reason and the (anonymous)
# User-Name, never the certificate's mailbox or CN.
echo "== checking usg-home's anonymous-NAI decisions (scenarios 22-23)"
identity_rejected_with() { # <log> <reason>: a reject logged reason=<reason>
    local log=$1 reason=$2 lines
    lines=$(grep -F "peer identity verification failed" <<<"$log") || return 1
    grep -Eq "reason=\"?$reason\"?([^a-z0-9_]|\$)" <<<"$lines"
}
anonymous_matched_by_rfc822() { # <log>: one verified line has both fields
    local log=$1 lines
    lines=$(grep -F "peer identity verified" <<<"$log") || return 1
    lines=$(grep -E 'anonymous=true([^a-z]|$)' <<<"$lines") || return 1
    grep -Eq 'matched_by="?rfc822_name"?([^a-z0-9_]|$)' <<<"$lines"
}
accept_authorized_as() { # <log> <peer-id>: an Authentication successful line names it
    local log=$1 peer_id=$2 lines
    lines=$(grep -F "Authentication successful" <<<"$log") || return 1
    grep -Eq "authorized_identity=\"?$peer_id\"?([^A-Za-z0-9_.@-]|\$)" <<<"$lines"
}
anonymous_rejects_hide_cert() { # <log>: no anonymous_* reject line names the certificate
    local log=$1 lines
    lines=$(grep -F "peer identity verification failed" <<<"$log") || return 1
    lines=$(grep -E 'reason="?anonymous_' <<<"$lines") || return 1
    ! grep -qF -e 'sanuser' -e 'usg san test device' -e 'eaptls@usg.test' <<<"$lines"
}
host_check "usg-home bound an anonymous NAI by its rfc822Name SAN (matched_by=rfc822_name anonymous=true, scenarios 22a/22b)" \
    anonymous_matched_by_rfc822 "$home_log"
host_check "usg-home authorized the anonymous NAI as the certificate Peer-Id (authorized_identity=sanuser@usg.test, scenario 22a)" \
    accept_authorized_as "$home_log" 'sanuser@usg\.test'
host_check "usg-home rejected the wrong-realm anonymous NAI (reason anonymous_realm_mismatch, scenario 23a)" \
    identity_rejected_with "$home_log" anonymous_realm_mismatch
host_check "usg-home rejected the CN-only certificate for an anonymous NAI (reason anonymous_no_peer_id, scenario 23b)" \
    identity_rejected_with "$home_log" anonymous_no_peer_id
host_check "usg-home rejected the anonymous NAI over TLS 1.2 (reason anonymous_requires_tls13, scenario 23c)" \
    identity_rejected_with "$home_log" anonymous_requires_tls13
host_check "usg-home's anonymous-NAI reject lines carry no certificate identity" \
    anonymous_rejects_hide_cert "$home_log"

# EAP-TEAP identity binding (scenario 24), from the servers' side: the Phase 1
# certificate bound to the inner identity, the reason for each refusal, and
# no inner identity or certificate value on any refusal line (the outer
# User-Name there is "@usg.test").
echo "== checking the EAP-TEAP identity decisions (scenario 24)"
teapcert_log=$(compose logs --no-color usg-home-teapcert 2>/dev/null | strip_ansi) || true
teap_lines_with() { # <log> <message> <field regex>: a line with the message matches the field
    local log=$1 message=$2 field=$3 lines
    lines=$(grep -F "$message" <<<"$log") || return 1
    grep -Eq "$field" <<<"$lines"
}
teap_refusals_hide_identities() { # <log>: no refusal line names an inner or certificate identity
    local log=$1 lines
    lines=$(grep -F -e "continue_eap_teap: peer identity verification failed" \
        -e "continue_eap_teap: inner identity refused" <<<"$log") || return 1
    ! grep -qF -e 'sanuser' -e 'otheruser' -e 'realmuser' -e 'usg san test device' <<<"$lines"
}
host_check "usg-home-teapcert bound the Phase 1 certificate to the inner identity (matched_by=rfc822_name, scenario 24a)" \
    teap_lines_with "$teapcert_log" "continue_eap_teap: peer identity verified" 'matched_by="?rfc822_name"?([^a-z0-9_]|$)'
host_check "usg-home-teapcert rejected a certificate naming another user (reason san_mismatch, scenario 24b)" \
    teap_lines_with "$teapcert_log" "continue_eap_teap: peer identity verification failed" 'reason="?san_mismatch"?([^a-z0-9_]|$)'
host_check "usg-home-teapcert refused an inner identity outside the outer realm (reason anonymous_realm_mismatch, scenario 24c)" \
    teap_lines_with "$teapcert_log" "continue_eap_teap: inner identity refused" 'reason="?anonymous_realm_mismatch"?([^a-z0-9_]|$)'
host_check "usg-home-teapcert's refusal lines carry no inner or certificate identity" \
    teap_refusals_hide_identities "$teapcert_log"
host_check "usg-home authorized the anonymous EAP-TEAP conversation as the inner identity (authorized_identity=teapuser@usg.test, scenario 24d)" \
    accept_authorized_as "$home_log" 'teapuser@usg\.test'
host_check "usg-home refused an inner identity outside the outer realm without a client certificate (reason anonymous_realm_mismatch, scenario 24e)" \
    teap_lines_with "$home_log" "continue_eap_teap: inner identity refused" 'reason="?anonymous_realm_mismatch"?([^a-z0-9_]|$)'
host_check "usg-home's EAP-TEAP refusal lines carry no inner identity (scenario 24e)" \
    teap_refusals_hide_identities "$home_log"

# usg-home-teapcert is the one usg-radius service that runs unprivileged
# (compose.yaml user 65534:65534; the image has no USER). Read it back from the
# running container rather than trusting the compose file: the configured user,
# and the real, effective, saved and filesystem UID/GID of PID 1, the server.
echo "== checking usg-home-teapcert runs as nobody (UID/GID 65534)"
teapcert_id=$(compose ps -q usg-home-teapcert 2>/dev/null) || true
teapcert_user=$(${DOCKER} inspect -f '{{.Config.User}}' "$teapcert_id" 2>/dev/null) || true
teapcert_status=$(compose exec -T usg-home-teapcert cat /proc/1/status 2>/dev/null) || true
proc_ids_are() { # <proc status> <Uid|Gid> <id>: all four ids on that line equal <id>
    local status=$1 field=$2 id=$3
    grep -Eq "^${field}:[[:space:]]+${id}[[:space:]]+${id}[[:space:]]+${id}[[:space:]]+${id}[[:space:]]*\$" <<<"$status"
}
host_check "usg-home-teapcert's container is configured as user 65534:65534" \
    test "$teapcert_user" = "65534:65534"
host_check "usg-home-teapcert's server process runs with UID 65534 (real, effective, saved, fs)" \
    proc_ids_are "$teapcert_status" Uid 65534
host_check "usg-home-teapcert's server process runs with GID 65534 (real, effective, saved, fs)" \
    proc_ids_are "$teapcert_status" Gid 65534
}

# Scenario 18: radius-server's PostgreSQL TLS bridge (pg_tls_probe in the
# pg-probe container) against postgres (CNSA profile) and postgres-classic.
pg_checks() {
echo "== waiting for postgres and postgres-classic to accept TCP connections"
compose up -d --wait --wait-timeout 180 postgres postgres-classic
echo "== running PostgreSQL TLS checks in the pg-probe container"
compose run --rm --no-deps pg-probe

# The server's own record of the sessions (log_connections), which the probe
# cannot see: every role that authenticated did so inside a TLS 1.3 /
# TLS_AES_256_GCM_SHA384 session, and the roles the bridge's gate refused
# (cleartext and MD5 password requests) never authenticated at all.
echo "== checking the PostgreSQL servers' connection logs"
local pg_log classic_log
pg_log=$(compose logs --no-color postgres 2>/dev/null | strip_ansi) || true
classic_log=$(compose logs --no-color postgres-classic 2>/dev/null | strip_ansi) || true
pg_check() { # <description> <command...>: PASS, or FAIL and exit 1
    local desc=$1; shift
    if "$@" >/dev/null 2>&1; then echo "PASS  $desc"; else echo "FAIL  $desc" >&2; exit 1; fi
}
authorized_tls13() { # <role>: a connection authorized for it over TLS 1.3 + AES-256-GCM-SHA384
    local role=$1
    grep -E "connection authorized: user=$role database=radius .*SSL enabled \(protocol=TLSv1\.3, cipher=TLS_AES_256_GCM_SHA384" <<<"$pg_log"
}
only_tls() { # <role>: every connection authorized for it says "SSL enabled"
    # Captured, then grepped (no pipe): see probe_answered for the pipefail reason.
    local lines
    lines=$(grep -E "connection authorized: user=$1 " <<<"$pg_log") || return 0
    ! grep -qv "SSL enabled" <<<"$lines"
}
never_authorized() { # <role> <log>
    local role=$1 log=$2
    ! grep -qE "connection authorized: user=$role " <<<"$log"
}
pg_check "postgres authorized radius over TLSv1.3 / TLS_AES_256_GCM_SHA384 (server log)" authorized_tls13 radius
pg_check "postgres authorized radius_acct over TLSv1.3 / TLS_AES_256_GCM_SHA384 (server log)" authorized_tls13 radius_acct
pg_check "postgres authorized radius only inside TLS" only_tls radius
pg_check "postgres authorized radius_acct only inside TLS" only_tls radius_acct
pg_check "postgres never authorized radius_clear (the bridge dropped the cleartext-password request, code 3)" \
    never_authorized radius_clear "$pg_log"
pg_check "postgres never authorized radius_md5 (the bridge dropped the MD5 request, code 5)" \
    never_authorized radius_md5 "$pg_log"
pg_check "postgres-classic never authorized radius (no ML-KEM-1024, so no TLS session and no fallback)" \
    never_authorized radius "$classic_log"
# The TLS alerts the bridge sent, as the server's OpenSSL saw them: N1 aborted
# with unknown_ca, N2 with bad_certificate (rustls's alert for a name
# mismatch), and the classic server found no key share it could use (N3).
pg_check "postgres saw the bridge abort with an unknown_ca alert (N1, server side)" \
    grep -q 'could not accept SSL connection: tlsv1 alert unknown ca' <<<"$pg_log"
pg_check "postgres saw the bridge abort with a bad_certificate alert (N2, server side)" \
    grep -q 'could not accept SSL connection: ssl/tls alert bad certificate' <<<"$pg_log"
pg_check "postgres-classic found no usable key share in the bridge's ClientHello (N3, server side)" \
    grep -q 'could not accept SSL connection: no suitable key share' <<<"$classic_log"
}

if suite_has_radius; then radius_checks; fi
if suite_has_pg; then pg_checks; fi
