#!/usr/bin/env bash
# Interop test driver. Generates the test PKI, builds the images, starts
# FreeRADIUS and the usg-radius instances (proxy, home, home with a forged CRL,
# EAP-TEAP home with client certificates, three with an authorization policy),
# runs the checks in the `nas` container (eapol_test + radclient), starts the
# two PostgreSQL 18 servers and runs the PostgreSQL TLS bridge checks in the
# `pg-probe` container (scenario 18), then the backend scenarios (25-28: usg-radius with auth_backend ldap
# against OpenLDAP and auth_backend postgres against PostgreSQL 18, both over
# the CNSA TLS profile; 29-30: accounting_backend postgres and file), and
# tears everything down.
#
#   tests/interop/run.sh            # build, run, tear down; exit 0 iff all checks pass
#   INTEROP_SUITE=pg tests/interop/run.sh   # only the PostgreSQL TLS scenario (no FreeRADIUS/eapol_test)
#   INTEROP_SUITE=backends tests/interop/run.sh   # only the backend scenarios (25-30)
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

# all: the RADIUS/EAP scenarios, the PostgreSQL TLS scenario and the
# authentication backend scenarios; pg: the PostgreSQL TLS scenario only;
# backends: the authentication backend scenarios only.
INTEROP_SUITE=${INTEROP_SUITE:-all}
case $INTEROP_SUITE in
    all | pg | backends) ;;
    *) echo "run.sh: INTEROP_SUITE must be 'all', 'pg' or 'backends' (got '$INTEROP_SUITE')" >&2; exit 2 ;;
esac
suite_has_radius() { [[ $INTEROP_SUITE == all ]]; }
suite_has_pg() { [[ $INTEROP_SUITE == all || $INTEROP_SUITE == pg ]]; }
suite_has_backends() { [[ $INTEROP_SUITE == all || $INTEROP_SUITE == backends ]]; }

INTEROP_PROJECT=${INTEROP_PROJECT:-usg-radius-interop-$(printf '%08x' "$(printf %s "$PWD" | cksum | cut -d' ' -f1)")-$$}
RUN_DIR=$PWD/.runs/$INTEROP_PROJECT
# Compose reads the per-run values from an env file rather than the
# environment, which `limactl shell` does not forward into the VM. Files the VM
# reads are written once and never rewritten: Lima's virtiofs mount can serve
# the old size of a file rewritten a moment earlier, which truncates it.
# The PostgreSQL role passwords (scenario 18) and the backend scenarios'
# passwords (25-28: the LDAP service account, the LDAP and PostgreSQL users)
# and that of the authorization policy scenarios' PAP user (36) are made here,
# per run, so none is written in the repository; the env file is all that
# carries them, to the postgres and ldap containers (init.sh,
# entrypoint.sh), the pg-probe and nas containers and the usg-radius
# services whose configs reference them as ${VAR}.
gen_password() { openssl rand -hex 18; }
PG_SUPERUSER_PASSWORD=$(gen_password) PG_RADIUS_PASSWORD=$(gen_password) PG_ACCT_PASSWORD=$(gen_password)
PG_CLEAR_PASSWORD=$(gen_password) PG_MD5_PASSWORD=$(gen_password) PG_USER_PASSWORD=$(gen_password)
LDAP_BIND_PASSWORD=$(gen_password) LDAP_USER_PASSWORD=$(gen_password)
POLICY_USER_PASSWORD=$(gen_password)
write_env() { # write_env <file>
    ENV_FILE=$1
    mkdir -p "$(dirname "$ENV_FILE")"
    (
        umask 077
        printf 'INTEROP_PROJECT=%s\nINTEROP_CERTS=%s\nINTEROP_CONF=%s\nINTEROP_NET=%s\n' \
            "$INTEROP_PROJECT" "$RUN_DIR/certs" "${NET_DIR:-.}" "${INTEROP_NET:-10.77.0}"
        printf 'PG_SUPERUSER_PASSWORD=%s\nPG_RADIUS_PASSWORD=%s\nPG_ACCT_PASSWORD=%s\nPG_CLEAR_PASSWORD=%s\nPG_MD5_PASSWORD=%s\n' \
            "$PG_SUPERUSER_PASSWORD" "$PG_RADIUS_PASSWORD" "$PG_ACCT_PASSWORD" "$PG_CLEAR_PASSWORD" "$PG_MD5_PASSWORD"
        printf 'PG_USER_PASSWORD=%s\nLDAP_BIND_PASSWORD=%s\nLDAP_USER_PASSWORD=%s\n' \
            "$PG_USER_PASSWORD" "$LDAP_BIND_PASSWORD" "$LDAP_USER_PASSWORD"
        printf 'POLICY_USER_PASSWORD=%s\n' "$POLICY_USER_PASSWORD"
    ) > "$ENV_FILE"
}
write_env "$RUN_DIR/build.env"
compose() { ${DOCKER} compose -p "$INTEROP_PROJECT" --env-file "$ENV_FILE" -f "$PWD/compose.yaml" "$@"; }
# Drops the ANSI colour codes compose adds to service logs.
strip_ansi() { perl -pe 's/\e\[[0-9;]*m//g'; }
echo "run.sh: compose project $INTEROP_PROJECT, suite $INTEROP_SUITE, run directory $RUN_DIR"
SERVICES=()
suite_has_radius && SERVICES+=(freeradius usg-proxy usg-home usg-home-badcrl usg-home-teapcert
    usg-home-policy usg-home-policy-pap usg-home-policy-default)
suite_has_pg && SERVICES+=(postgres postgres-classic)
if suite_has_backends; then
    suite_has_pg || SERVICES+=(postgres postgres-classic)
    SERVICES+=(ldap ldap-classic usg-home-ldap usg-home-pg)
fi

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
    # pg-probe, usg-proxy and the usg-home-* services share the usg-radius
    # image; postgres-classic uses postgres's, ldap-classic ldap's.
    BUILD=(postgres usg-proxy)
    if suite_has_backends; then BUILD+=(ldap nas); fi
    compose --profile test build "${BUILD[@]}"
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

# Scenarios 1-17, 19-24 and 31-46 (body left unindented to keep it diffable against history).
radius_checks() {
echo "== running checks in the nas container"
compose run --rm --no-deps nas

# Scenario 16's reason, from the server side: usg-home-badcrl must have refused
# the forged CRL because its signature does not verify with the CA key, not
# for some other reason (unreadable file, bad ca_path) that also ends in an
# EAP-Failure. Scraped from its log, which the nas container cannot see.
echo "== checking usg-home-badcrl rejected the CRL for its signature"
badcrl_log=$(compose logs --no-color usg-home-badcrl 2>/dev/null | strip_ansi) || true
# The error field is escaped and quoted (CWE-117), so the apostrophe is logged
# as \'.
if grep -q "ca-wrongkey.crl: CRL from .*: signature does not verify with the issuer\\\\'s key" <<<"$badcrl_log"; then
    echo "PASS  usg-home-badcrl logged the CRL signature failure (RFC 5280 6.3.3)"
else
    echo "FAIL  usg-home-badcrl log has no 'signature does not verify with the issuer's key' line for ca-wrongkey.crl" >&2
    exit 1
fi

# The proxy's own RFC 5997 probes against real home servers: proxy.json enables
# health checks, so usg-proxy sends a signed Status-Server to FreeRADIUS, to
# usg-home, to usg-home-policy-pap (usg-home-pap in proxy.json) and to
# usg-home's accounting port (silent in proxy.json, scenario 40) every 4 to 8 s, and to FreeRADIUS again inside the RadSec connection (the RFC 5997 probe
# is the application-layer watchdog of that TCP/TLS link), and the same for the
# six entries of scenario 43's pools: the silent one must count as up, or its
# logins would go to FreeRADIUS at once. The only observable
# is the proxy's debug line, which the nas container cannot see, so it is scraped from
# the proxy's log here. Polled for up to 20 s in case the last probe interval
# has not elapsed yet.
echo "== checking the proxy's Status-Server probes were answered by every configured home server"
probe_answered() { # <home server name>: the proxy logged a verified reply from it
    # Captured first, then grepped: with pipefail a grep -q that exits early would
    # SIGPIPE the compose/ssh pipeline and turn a match into a failure.
    local log
    log=$(compose logs --no-color usg-proxy 2>/dev/null | strip_ansi) || true
    grep -q "Status-Server check successful.*server=$1" <<<"$log"
}
for home in freeradius freeradius-radsec usg-home usg-home-pap silent failover-silent failover-freeradius \
    failover-radsec-silent failover-radsec-freeradius roundrobin-freeradius roundrobin-usg-home; do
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
link_negotiated_aes256gcm() { # <proxy log>
    local log=$1
    grep "RadSec link established" <<<"$log" | grep "server=freeradius-radsec" \
        | grep -q 'suite=Some(TLS13_AES_256_GCM_SHA384)'
}
# FreeRADIUS (-fxx) logs each handshake step of a RADIUS/TLS connection as
# "(TLS) RADIUS/TLS - ...". Its closing summary ("Connection Established" and
# the TLS-Session-* attributes) is not used: FreeRADIUS leaves it out when the
# proxy's first Status-Server arrives together with the client's Finished. The
# cipher suite is only in that summary, so it is read from the proxy's log.
# "RADIUS/TLS" keeps the lines of the EAP-TLS logins ("eap_tls: ...") out.
host_check "FreeRADIUS accepted a RADIUS/TLS connection from the proxy (RFC 6614 2.3)" \
    grep -q 'RADIUS/TLS - Handshake state - SSL negotiation finished successfully' <<<"$fr_log"
host_check "FreeRADIUS negotiated TLS 1.3 on it" \
    grep -q 'RADIUS/TLS - send TLS 1.3 Handshake, ServerHello' <<<"$fr_log"
host_check "usg-proxy negotiated TLS_AES_256_GCM_SHA384 on it (the only suite it offers)" \
    link_negotiated_aes256gcm "$proxy_log"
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
# The watchdog (RFC 3539 3.4.1) must not close a connection that works.
link_lines() { # <message>: number of the proxy's log lines with it about freeradius-radsec
    local message=$1 lines
    lines=$(grep -F "$message" <<<"$proxy_log") || true
    grep -cE 'server=freeradius-radsec( |$)' <<<"$lines" || true
}
established=$(link_lines 'RadSec link established') lost=$(link_lines 'RadSec link lost')
host_check "that link stayed up through the run (established: $established, lost: $lost)" \
    test "$established,$lost" = 1,0

# The Identifiers on the upstream hop (scenarios 32 and 33), which the NAS
# cannot see. proxy-tests.sh names its two NASes twin-<transport>-a and -b;
# both used Identifier 77 at once.
echo "== checking the proxy's own Identifiers in the FreeRADIUS log (scenarios 32-33)"
upstream_id() { # <NAS-Identifier>: Identifier of the last request that carried it
    awk -v nas="NAS-Identifier = \"$1\"" '
        match($0, /\([0-9]+\) Received Access-Request Id [0-9]+ /) {
            split(substr($0, RSTART, RLENGTH), f, " "); id[f[1]] = f[5]
        }
        index($0, nas) && match($0, /\([0-9]+\)   NAS-Identifier/) {
            split(substr($0, RSTART, RLENGTH), f, " "); if (f[1] in id) found = id[f[1]]
        }
        END { print found }' <<<"$fr_log"
}
distinct_ids() { [[ -n "$1" && -n "$2" && "$1" != "$2" ]]; }
for transport in udp radsec; do
    id_a=$(upstream_id "twin-$transport-a") id_b=$(upstream_id "twin-$transport-b")
    host_check "FreeRADIUS saw two different Identifiers for the two NASes over $transport (${id_a:-none}, ${id_b:-none})" \
        distinct_ids "$id_a" "$id_b"
done
no_conflicting_packet() { ! grep -qi 'conflicting packet' <<<"$fr_log"; }
host_check "FreeRADIUS reported no conflicting packet (RFC 2865 3)" no_conflicting_packet
only_id_0() { # Status-Server on the RadSec connection has Identifier 0, nothing else does
    local lines
    lines=$(grep -E 'Received [A-Za-z-]+ Id [0-9]+ from .*:2083 length' <<<"$fr_log") || return 1
    grep -q 'Received Status-Server Id 0 ' <<<"$lines" \
        && ! grep -Eq 'Received Status-Server Id [1-9]|Received Access-Request Id 0 ' <<<"$lines"
}
host_check "on the RadSec connection Identifier 0 is Status-Server's alone (RFC 6613 2.6.5)" only_id_0

# A replayed answer costs the home server nothing (scenarios 42b and 42c). The
# NAS cannot see this: a second forward could give the same bytes.
echo "== checking that a retransmission was not forwarded again (scenario 42)"
requests_from() { # <NAS-Identifier>: number of requests that carried it
    local nas_id=$1
    awk -v nas="NAS-Identifier = \"$nas_id\"" '
        index($0, nas) && match($0, /\([0-9]+\)   NAS-Identifier/) {
            split(substr($0, RSTART, RLENGTH), f, " "); if (!(f[1] in seen)) { seen[f[1]]; count++ }
        }
        END { print count + 0 }' <<<"$fr_log"
}
for nas_id in replay-accept replay-reject; do
    count=$(requests_from "$nas_id")
    host_check "FreeRADIUS got the request of $nas_id once (${count})" test "$count" -eq 1
done

# A request the proxy refuses never reaches the home server (scenario 44a). The
# control differs from it only in the Service-Type.
echo "== checking that the refused requests of scenario 44 were not forwarded"
count=$(requests_from refused-nas)
host_check "FreeRADIUS got no request of refused-nas (${count})" test "$count" -eq 0
count=$(requests_from refused-control)
host_check "control: FreeRADIUS got the request of refused-control once (${count})" test "$count" -eq 1
count=$(requests_from refused-challenges)
host_check "FreeRADIUS got no request of refused-challenges (44h: ${count})" test "$count" -eq 0
count=$(requests_from one-challenge)
host_check "control: FreeRADIUS got the request of one-challenge once (44h: ${count})" test "$count" -eq 1
# Every UDP home server is IPv4, so the answered probes and logins above show
# RFC-PROXY-001 only if the proxy's socket is dual-stack.
host_check "control: usg-proxy listens on [::]:1812" \
    grep -qF 'RADIUS server listening on [::]:1812' <<<"$proxy_log"

# Failover (scenarios 43a to 43c) and the round-robin pool (43d), from the
# servers' side. The NAS sees only that the logins succeed.
echo "== checking which home server got which request (scenario 43)"
forwarded_to() { # <home server name>: number of the NAS's requests that went there first
    local server=$1 lines
    lines=$(grep -F 'Request forwarded to home server' <<<"$proxy_log") || true
    grep -cE "home_server=$server( |\$)" <<<"$lines" || true
}
moved() { # <from> <to>: number of requests moved between them
    local from=$1 to=$2 lines
    lines=$(grep -F 'sending the request to another one' <<<"$proxy_log") || true
    grep -cE " from=$from .* home_server=$to( |\$)" <<<"$lines" || true
}
count=$(moved failover-silent failover-freeradius)
host_check "usg-proxy moved two logins from the silent server to FreeRADIUS (43a, 43b: $count)" test "$count" -eq 2
count=$(moved failover-radsec-silent failover-radsec-freeradius)
host_check "usg-proxy moved one login from the silent server to FreeRADIUS over RadSec (43c: $count)" test "$count" -eq 1
count=$(forwarded_to failover-silent)
host_check "the silent server got only the first request of each login, none with a State (43a, 43b: $count)" test "$count" -eq 2
count=$(forwarded_to failover-freeradius)
host_check "the other requests of the EAP-TLS login went straight to FreeRADIUS (43b: $count)" test "$count" -ge 3
host_check "papuser@failover.test reached FreeRADIUS on UDP 1812 (43a)" grep -qx 'papuser@failover.test' <<<"$on_1812"
host_check "papuser@failover-radsec.test reached FreeRADIUS on port 2083 (43c)" grep -qx 'papuser@failover-radsec.test' <<<"$on_2083"
host_check "papuser@failover-radsec.test never reached FreeRADIUS on UDP 1812" absent 'papuser@failover-radsec.test' "$on_1812"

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
host_check "usg-home logged two resumed EAP-TLS logins (scenarios 35b and 35c)" \
    test "$(grep -F 'continue_eap_tls: success' <<<"$home_log" | grep -c 'resumed=true')" -eq 2
host_check "control: usg-home still admits CN-only certificates (matched_by=subject_cn, scenario 4)" \
    identity_matched_by "$home_log" subject_cn
for cert_only in 'someone-else@usg.test' 'usg san test device' 'usg upn test device' 'upnuser@USG.test'; do
    host_check "usg-home log does not contain the certificate identity '$cert_only'" \
        not_in_log "$cert_only" "$home_log"
done

# PAP to a server with an eap block (scenario 44g): one warning per request, none
# for a retransmission, which gets the cached reply.
pap_refused=$(grep -F 'Access-Request without EAP-Message on an EAP server; rejecting' <<<"$home_log") || true
count=$(grep -cF 'PAP (User-Password) is not accepted' <<<"$pap_refused") || true
host_check "usg-home logged why it refused each PAP request (44g: $count)" test "$count" -eq 3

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

# TLS alerts before the EAP-Failure (RFC 5216 2.1.3, RFC 9190 2.1.4, RFC 9930
# 3.9.2): one debug line per alert. usg-home has exactly four identity rejects
# (alert="access_denied": scenarios 20, 23a, 23b, 23c) and six handshakes
# rustls refused itself (alert="from_tls_stack": 5, 7, 31a, 31b, 31c, 37a).
ALERT_SENT_MSG='sent TLS alert before EAP-Failure'
ALERT_SENT_COUNT=4
STACK_ALERT_COUNT=6
alerts_sent() { # <log> <method> <alert> <count>: exactly <count> alert lines of that kind
    local log=$1 method=$2 alert=$3 want=$4 lines
    lines=$(grep -F "$method: $ALERT_SENT_MSG" <<<"$log") || return 1
    [[ $(grep -cE "alert=\"?$alert\"?([^a-z0-9_]|\$)" <<<"$lines") -eq $want ]]
}
host_check "usg-home sent an access_denied TLS alert on each EAP-TLS identity reject ($ALERT_SENT_COUNT: scenarios 20, 23a-23c)" \
    alerts_sent "$home_log" continue_eap_tls access_denied "$ALERT_SENT_COUNT"
host_check "usg-home sent rustls's own TLS alert on each other failed EAP-TLS handshake ($STACK_ALERT_COUNT: scenarios 5, 7, 31a-31c, 37a)" \
    alerts_sent "$home_log" continue_eap_tls from_tls_stack "$STACK_ALERT_COUNT"

# TLS 1.2 without Extended Master Secret (RFC 7627 5.4, scenario 37), from
# usg-home's side: one line per refused client that names the cause, without
# the User-Name.
echo "== checking usg-home's Extended Master Secret refusals (scenario 37)"
ems_refused=$(grep -E 'reason="?extended_master_secret_missing"?([^a-z0-9_]|$)' <<<"$home_log") || true
host_check "usg-home logged the missing extension for each refused client (2: scenarios 37a, 37b)" \
    test "$(grep -c 'Extended Master Secret extension (RFC 7627)' <<<"$ems_refused")" -eq 2
for method in EAP-TLS EAP-TEAP; do
    host_check "usg-home named the method $method on one of them" \
        test "$(grep -cE "method=\"?$method\"?([^A-Z-]|\$)" <<<"$ems_refused")" -eq 1
done
host_check "those lines carry no User-Name" not_in_log '@usg.test' "$ems_refused"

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
# Its two failed Phase 1 handshakes send one alert each; its identity rejects
# (24b, 24c) send none, so the count is exact.
host_check "usg-home-teapcert sent a TLS alert on its two failed Phase 1 handshakes only (scenarios 31d, 31e; none on 24b, 24c)" \
    alerts_sent "$teapcert_log" continue_eap_teap from_tls_stack 2
only_ems_teap_alert() { # <log>: one TEAP alert in all, rustls's own (37b)
    [[ $(grep -cF "continue_eap_teap: $ALERT_SENT_MSG" <<<"$1") -eq 1 ]] \
        && alerts_sent "$1" continue_eap_teap from_tls_stack 1
}
host_check "usg-home sent one TLS alert on EAP-TEAP, for the refused handshake of 37b (none on scenarios 13, 24e)" \
    only_ems_teap_alert "$home_log"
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

# Authorization policy (scenario 36), from the servers' side: each reject came
# from the policy, after a successful authentication, for the expected reason.
echo "== checking the authorization policy decisions (scenario 36)"
policy_log=$(service_log usg-home-policy)
policy_pap_log=$(service_log usg-home-policy-pap)
policy_default_log=$(service_log usg-home-policy-default)
MSG_AUTHENTICATED='Authentication successful'
MSG_POLICY_DENIED='Authorization policy denied access'
MSG_UNDECIDED='could not be decided'
RULE_BLOCKED="rule \\'Blocked station\\'" # the log escapes the quotes
authenticated_and_denied() { # <log> <logins> <denials>: exact counts of both lines
    [[ $(grep -cF "$MSG_AUTHENTICATED" <<<"$1") -eq $2 && $(grep -cF "$MSG_POLICY_DENIED" <<<"$1") -eq $3 ]]
}
undecided_denials() { # <log>: the denials whose reason is an undecided condition
    local lines
    lines=$(grep -F "$MSG_POLICY_DENIED" <<<"$1") || return 1
    grep -F "$MSG_UNDECIDED" <<<"$lines"
}
denied_undecided_once() { # <log> <attribute and cause>: exactly one such denial names them
    local lines
    lines=$(undecided_denials "$1") || return 1
    [[ $(grep -cF "$2" <<<"$lines") -eq 1 ]]
}
undecided_hides_values() { # <log>: no line about an undecided condition has a Called-Station-Id value
    local lines
    lines=$(grep -F "$MSG_UNDECIDED" <<<"$1") || return 1
    ! grep -qF -e staff -e guest <<<"$lines"
}
denied_by_default_profile() { # <log>: the denial names the default profile and follows the login
    awk -v ok="$MSG_AUTHENTICATED" -v denied="$MSG_POLICY_DENIED" '
        index($0, ok) { seen = 1 }
        seen && index($0, denied) && index($0, "default profile") { found = 1 }
        END { exit !found }' <<<"$1"
}
host_check "usg-home-policy authenticated five logins and its policy denied three (scenarios 36a-36e)" \
    authenticated_and_denied "$policy_log" 5 3
host_check "usg-home-policy denied one login because Called-Station-Id was missing (scenario 36c)" \
    denied_undecided_once "$policy_log" "$RULE_BLOCKED (Called-Station-Id missing)"
host_check "usg-home-policy denied one login because Called-Station-Id was repeated (scenario 36d)" \
    denied_undecided_once "$policy_log" "$RULE_BLOCKED (Called-Station-Id repeated)"
host_check "usg-home-policy's undecided lines carry no Called-Station-Id value" \
    undecided_hides_values "$policy_log"
host_check "usg-home-policy-pap authenticated four logins and its policy denied one (scenarios 36f, 39 and 41)" \
    authenticated_and_denied "$policy_pap_log" 4 1
host_check "usg-home-policy-pap denied it because Called-Station-Id was missing (scenario 36f)" \
    denied_undecided_once "$policy_pap_log" "$RULE_BLOCKED (Called-Station-Id missing)"
host_check "usg-home-policy-default authenticated one login and its policy denied it (scenario 36g)" \
    authenticated_and_denied "$policy_default_log" 1 1
host_check "usg-home-policy-default denied it by the default profile (scenario 36g)" \
    denied_by_default_profile "$policy_default_log"
host_check "the PAP policy servers' logs hold no user password" \
    lacks_secret POLICY_USER_PASSWORD "$policy_pap_log$policy_default_log"

# A client that must send a Message-Authenticator (scenario 41): why the server
# did not answer, and which clients its start named as not required to send it.
echo "== checking the required Message-Authenticator (scenario 41)"
discarded_unsigned_once() { # <log> <Identifier>: one line has both the reason and the Identifier
    local log=$1 identifier=$2 lines
    lines=$(grep -F 'missing_message_authenticator' <<<"$log") || return 1
    [[ $(grep -cF "request_id=Some($identifier)" <<<"$lines") -eq 1 ]]
}
warned_about_only() { # <log> <client> <other client>: the startup warning names the first, not the second
    local log=$1 client=$2 other=$3 lines
    lines=$(grep -F 'Clients not required to send a Message-Authenticator' <<<"$log") || return 1
    grep -qF "$client" <<<"$lines" && ! grep -qF "$other" <<<"$lines"
}
host_check "usg-home-policy-pap discarded Identifier 82 because it had no Message-Authenticator" \
    discarded_unsigned_once "$policy_pap_log" 82
host_check "usg-home-policy-pap's startup warning names usg-proxy and not the client that must send it" \
    warned_about_only "$policy_pap_log" 'usg-proxy' 'nas (radclient)'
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

# Scenarios 25-28: usg-radius's authentication backends end to end. Small
# helpers, each with one job; repeated literals are named once.
PAT_TLS13_AES256='tls_proto=TLSv1.3 tls_cipher=TLS_AES_256_GCM_SHA384'
PAT_PG_TLS13_AES256='SSL enabled (protocol=TLSv1.3, cipher=TLS_AES_256_GCM_SHA384'
PAT_KEY_SHARE='no suitable key share'
MSG_BACKEND_NOT_STARTED='Authentication backend could not be started'
LDAP_USER_DN='uid=ldapuser,ou=people,dc=interop,dc=test'
LDAP_SERVICE_DN='cn=radius-svc,ou=services,dc=interop,dc=test'

backend_check() { # <description> <command...>: PASS, or FAIL and exit 1
    local desc=$1; shift
    if "$@" >/dev/null 2>&1; then echo "PASS  $desc"; else echo "FAIL  $desc" >&2; exit 1; fi
}
service_log() { # <service>: its log without colour codes
    compose logs --no-color "$1" 2>/dev/null | strip_ansi || true
}
has_line() { # <fixed string> <text>
    grep -qF -- "$1" <<<"$2"
}
lacks_secret() { # <variable name> <text>: the variable's value (non-empty) is not in the text
    local value=${!1}
    # The value reaches grep through a pattern file, not its argv.
    [[ -n $value ]] && ! grep -qF -f <(printf '%s\n' "$value") <<<"$2"
}
ldap_lines_from() { # <client ip> <slapd log>: the stats lines of connections accepted from that ip
    awk -v ip="$1" '
        { c = ""; if (match($0, /conn=[0-9]+ /)) c = substr($0, RSTART + 5, RLENGTH - 6) }
        c != "" && index($0, "ACCEPT from IP=" ip ":") { from[c] = 1 }
        c != "" && (c in from) { print }
    ' <<<"$2"
}
pg_lines_from() { # <client ip> <postgres log>: the lines of the backends that served that ip
    # The default log_line_prefix ("%m [%p] ") carries the backend pid.
    awk -v ip="$1" '
        { p = ""; if (match($0, /\[[0-9]+\]/)) p = substr($0, RSTART + 1, RLENGTH - 2) }
        p != "" && index($0, "connection received: host=" ip " ") { from[p] = 1 }
        p != "" && (p in from) { print }
    ' <<<"$2"
}
pg_authorized_tls13() { # <postgres lines> [role, default radius]: authorized inside TLS 1.3 / AES-256-GCM
    local authorized
    authorized=$(grep -F "connection authorized: user=${2:-radius} database=radius" <<<"$1") || return 1
    has_line "$PAT_PG_TLS13_AES256" "$authorized"
}
every_accept_tls13() { # <slapd lines>: each accepted connection established TLS 1.3 / AES-256-GCM
    local accepts tls
    accepts=$(grep -c 'ACCEPT from IP=' <<<"$1") || return 1
    tls=$(grep -c "TLS established .*$PAT_TLS13_AES256" <<<"$1") || return 1
    [[ $accepts -gt 0 && $accepts -eq $tls ]]
}

ldap_log_checks() { # 25d/25f/25g, server side
    echo "== checking the directory's and usg-home-ldap's logs (scenario 25)"
    local lines home_log
    lines=$(ldap_lines_from "$INTEROP_NET.33" "$(service_log ldap)")
    home_log=$(service_log usg-home-ldap)
    backend_check "slapd: every connection from usg-home-ldap negotiated TLS 1.3 / TLS_AES_256_GCM_SHA384 (25f)" \
        every_accept_tls13 "$lines"
    backend_check "slapd: usg-home-ldap's service account bound (simple bind inside TLS)" \
        has_line "BIND dn=\"$LDAP_SERVICE_DN\" mech=SIMPLE" "$lines"
    backend_check "slapd: the user bound as itself from usg-home-ldap (25f)" \
        has_line "BIND dn=\"$LDAP_USER_DN\" mech=SIMPLE" "$lines"
    backend_check "slapd: User-Name * reached the directory escaped as \\2A (RFC 4515 3, 25d)" \
        has_line 'filter="(uid=\2A)"' "$lines"
    backend_check "usg-home-ldap's log holds no LDAP service-account password (25g)" \
        lacks_secret LDAP_BIND_PASSWORD "$home_log"
    backend_check "usg-home-ldap's log holds no LDAP user password (25g)" \
        lacks_secret LDAP_USER_PASSWORD "$home_log"
}

pg_backend_log_checks() { # 26e/26f, server side
    echo "== checking PostgreSQL's and usg-home-pg's logs (scenario 26)"
    local lines home_log
    lines=$(pg_lines_from "$INTEROP_NET.34" "$(service_log postgres)")
    home_log=$(service_log usg-home-pg)
    backend_check "postgres authorized radius from usg-home-pg over TLS 1.3 / TLS_AES_256_GCM_SHA384 (26e)" \
        pg_authorized_tls13 "$lines"
    backend_check "usg-home-pg's log holds no database password (26f)" \
        lacks_secret PG_RADIUS_PASSWORD "$home_log"
    backend_check "usg-home-pg's log holds no user password (26f)" \
        lacks_secret PG_USER_PASSWORD "$home_log"
    # The value of pgbadattr's off-list row (tests/interop/postgres/init.sh).
    # shellcheck disable=SC2034  # read through lacks_secret's indirection
    local badattr_value=usg-interop-offlist-26h
    backend_check "usg-home-pg logged the Reject for the unusable attribute row (26h)" \
        has_line "Access-Reject sent: authorization attributes unavailable" "$home_log"
    backend_check "usg-home-pg named the refused attribute type, not its value (26h)" \
        has_line "attribute type 26 may not be set by a backend" "$home_log"
    backend_check "usg-home-pg's log holds no value of the refused row (26h)" \
        lacks_secret badattr_value "$home_log"
    backend_check "usg-home-pg refused the verifier below the iteration floor (26i)" \
        has_line "fewer than 210000 PBKDF2 iterations" "$home_log"
}

STARTUP_OUTPUT= # the last startup_refusal_check's output, for further checks
startup_refusal_check() { # <service> <secret variable> [message]: run once; must exit non-zero, cleanly
    local service=$1 secret=$2 message=${3:-$MSG_BACKEND_NOT_STARTED} out rc
    if out=$(compose run --rm --no-deps "$service" 2>&1); then rc=0; else rc=$?; fi
    out=$(strip_ansi <<<"$out")
    STARTUP_OUTPUT=$out
    printf '%s\n' "$out" | grep -F "$message" | sed 's/^/    /' || true
    backend_check "$service exited non-zero at startup (rc=$rc)" test "$rc" -ne 0
    backend_check "$service named the backend failure ($message)" \
        has_line "$message" "$out"
    backend_check "$service's output holds no password" lacks_secret "$secret" "$out"
}

classic_refusal_checks() { # 27a/27b: a peer without ML-KEM-1024 stops the start
    echo "== starting servers without ML-KEM-1024 against classical peers (scenario 27)"
    compose up -d --wait --wait-timeout 180 ldap-classic postgres-classic
    startup_refusal_check usg-ldap-classic LDAP_BIND_PASSWORD
    backend_check "ldap-classic closed usg-ldap-classic's connection in the TLS handshake (27a)" \
        has_line "closed (TLS negotiation failure)" "$(ldap_lines_from "$INTEROP_NET.35" "$(service_log ldap-classic)")"
    backend_check "ldap-classic logged $PAT_KEY_SHARE (27a)" has_line "$PAT_KEY_SHARE" "$(service_log ldap-classic)"
    startup_refusal_check usg-pg-classic PG_RADIUS_PASSWORD
    backend_check "postgres-classic found no usable key share from usg-pg-classic (27b)" \
        has_line "$PAT_KEY_SHARE" "$(pg_lines_from "$INTEROP_NET.36" "$(service_log postgres-classic)")"
}

# Scenarios 29-30: accounting_backend postgres (usg-home-pg) and file
# (usg-home-ldap). The nas container sends the Accounting-Requests
# (backend-tests.sh); the rows, the file and the logs are read here.
# ACCT_FAIL_USER and ACCT_FAIL_REQUEST_ID are passed to the nas container,
# which uses them for the refused record (29j).
ACCT_FAIL_USER=acct-fail-user
ACCT_FAIL_REQUEST_ID=211
ACCT_PG_SESSION=acct-pg-1
ACCT_PG_RETX_SESSION=acct-pg-2
ACCT_PG_NUL_SESSION=acct-pg-3
ACCT_NUL_USER=acct-nul
ACCT_FILE_SESSION=acct-file-1
ACCT_FRAMED_IP=192.0.2.10
ACCT_NAS_A=198.51.100.1 ACCT_NAS_B=198.51.100.2 ACCT_NAS_C=198.51.100.3 # as in backend-tests.sh
ACCT_FILE_DELAY=5
ACCT_SESSIONS=radius_acct.radius_sessions
ACCT_EVENTS=radius_acct.radius_accounting_events
ACCT_REFUSE_CHECK=interop_refuse_acct_fail_user
ACCT_LOG_PATH=/var/log/radius/accounting/accounting.jsonl
# The not-stored error line, up to the RFC citation (whose section sign is
# left out so the match does not depend on the locale).
MSG_NOT_STORED='accounting record not stored; no Accounting-Response'
# The startup check of the accounting role (NIST SP 800-53 AU-9).
ACCT_SETTINGS=radius_acct.radius_accounting_settings
ACCT_PURGE='radius_acct.radius_accounting_purge()'
ACCT_WRITER=radius_acct
ACCT_OWNER=radius_acct_owner
ACCT_RETENTION=radius_acct_retention
ACCT_AGED_SESSION=acct-aged-1
MSG_ACCT_NOT_STARTED='Accounting backend could not be started'
MSG_ACCT_STARTED='Accounting backend: postgres'
MSG_APPEND_ONLY_OK='accounting store is append-only for the accounting_database role'
MSG_PRIVILEGED_OPT_OUT='accounting_database.allow_privileged_role is set'
PAT_DENIED='permission denied for table'
METRIC_NOT_STORED=radius_accounting_records_not_stored_total
METRICS_PORT=3812 # main.rs default: listen_port 1812 + 2000
FORGED_JSON='{"event":"forged"}'

nas_backend() { # <mode>: backend-tests.sh <mode> in the nas container
    compose run --rm --no-deps -e ACCT_FAIL_USER="$ACCT_FAIL_USER" \
        -e ACCT_FAIL_REQUEST_ID="$ACCT_FAIL_REQUEST_ID" \
        --entrypoint /usr/local/bin/backend-tests.sh nas "$1"
}
acct_sql() { # <query>: rows from the radius database as the superuser (local socket, trust)
    compose exec -T postgres psql -X -q -v ON_ERROR_STOP=1 -U postgres -d radius -Atc "$1"
}
expect_rows() { # <description> <expected> <query>: PASS if the query returns exactly <expected>
    local desc=$1 want=$2 got
    got=$(acct_sql "$3" 2>&1) || true
    if [[ $got == "$want" ]]; then echo "PASS  $desc"; else
        echo "FAIL  $desc" >&2
        echo "      expected: $want" >&2
        echo "      got:      $got" >&2
        exit 1
    fi
}
lines_with_request_id() { # <fixed string> <request id> <text>: lines with both, one per line
    local lines
    lines=$(grep -F -- "$1" <<<"$3") || return 0
    grep -E "request_id=$2([^0-9]|\$)" <<<"$lines" || true
}
at_least_lines() { # <count> <text>: the text has at least <count> non-empty lines
    [[ $(grep -c . <<<"$2") -ge $1 ]]
}
metric_at_least() { # <metric> <min> <exposition text>
    awk -v m="$1" -v min="$2" '$1 == m && $2 + 0 >= min { found = 1 } END { exit !found }' <<<"$3"
}
home_pg_metrics() { # usg-home-pg's /metrics, fetched inside its container (bash /dev/tcp; no curl in the image)
    # shellcheck disable=SC2016 # expanded by the container's bash
    compose exec -T -e METRICS_PORT="$METRICS_PORT" usg-home-pg bash -c '
        exec 3<>"/dev/tcp/127.0.0.1/$METRICS_PORT" || exit 1
        printf "GET /metrics HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n" >&3
        timeout 5 cat <&3' 2>/dev/null | tr -d '\r' || true
}

acct_pg_db_checks() { # 29e-29g, 29q: what usg-home-pg wrote, read back as the superuser
    echo "== checking the accounting rows usg-home-pg stored (scenario 29)"
    local nas_ip=$INTEROP_NET.40
    # 29e: host() reads INET as text; the values were bound as text::inet.
    expect_rows "radius_sessions $ACCT_PG_SESSION: stopped, nas_ip/framed_ip as INET, gigawords combined, cause 1 (29e)" \
        "f|$nas_ip|$ACCT_FRAMED_IP|4294968296|2000|30|1|t" \
        "SELECT is_active, host(nas_ip), host(framed_ip), input_octets, output_octets, session_time,
                terminate_cause, stop_time IS NOT NULL
           FROM $ACCT_SESSIONS WHERE session_id = '$ACCT_PG_SESSION'"
    expect_rows "radius_accounting_events $ACCT_PG_SESSION: start, interim_update, stop in order, each from the NAS (29f)" \
        "start@$nas_ip,interim_update@$nas_ip,stop@$nas_ip" \
        "SELECT string_agg(event_type || '@' || host(nas_ip), ',' ORDER BY id)
           FROM $ACCT_EVENTS WHERE session_id = '$ACCT_PG_SESSION'"
    expect_rows "radius_accounting_events $ACCT_PG_RETX_SESSION: one row, the retransmission was replayed, not stored again (29g)" \
        "1" "SELECT count(*) FROM $ACCT_EVENTS WHERE session_id = '$ACCT_PG_RETX_SESSION'"
    # 29q: PostgreSQL text cannot hold U+0000; the NUL sent in 29p is stored
    # as the text \u0000 (as the file store writes it), once.
    expect_rows "radius_sessions $ACCT_PG_NUL_SESSION: User-Name NUL stored as the text \\u0000, one event (29q)" \
        "$ACCT_NUL_USER\\u0000x|1" \
        "SELECT s.username, (SELECT count(*) FROM $ACCT_EVENTS e WHERE e.session_id = s.session_id)
           FROM $ACCT_SESSIONS s WHERE s.session_id = '$ACCT_PG_NUL_SESSION'"
}

acct_pg_log_checks() { # 29h, 29i, 29o
    echo "== checking PostgreSQL's and usg-home-pg's logs for the accounting pool (scenario 29)"
    local lines home_log
    lines=$(pg_lines_from "$INTEROP_NET.34" "$(service_log postgres)")
    home_log=$(service_log usg-home-pg)
    backend_check "postgres authorized radius_acct from usg-home-pg over TLS 1.3 / TLS_AES_256_GCM_SHA384 (29h)" \
        pg_authorized_tls13 "$lines" radius_acct
    backend_check "usg-home-pg's log holds no accounting database password (29i)" \
        lacks_secret PG_ACCT_PASSWORD "$home_log"
    backend_check "usg-home-pg checked its database role at startup ($MSG_APPEND_ONLY_OK, 29o)" \
        has_line "$MSG_APPEND_ONLY_OK" "$home_log"
    backend_check "usg-home-pg runs without the opt-out (no '$MSG_PRIVILEGED_OPT_OUT' warning, 29o)" \
        not_in_text "$MSG_PRIVILEGED_OPT_OUT" "$home_log"
}

expect_refused() { # <description> <role> <sql> <error substring>: PASS if PostgreSQL refuses it to that role
    local desc=$1 role=$2 sql=$3 want=$4 out rc
    if out=$(acct_sql "SET ROLE $role; $sql" 2>&1); then rc=0; else rc=$?; fi
    if [[ $rc -ne 0 ]] && has_line "$want" "$out"; then echo "PASS  $desc"; else
        echo "FAIL  $desc" >&2
        echo "      expected a refusal with: $want" >&2
        echo "      got (rc=$rc): $out" >&2
        exit 1
    fi
}
# The closed row of $ACCT_PG_SESSION (29e) and its events (29f), on one line.
ACCT_CLOSED_ROW="is_active || '|' || username || '|' || input_octets || '|' || output_octets || '|' || session_time || '|' || terminate_cause"
ACCT_CLOSED_WANT='false|acct-user|4294968296|2000|30|1'

acct_append_only_checks() { # 29r-29ab: PostgreSQL enforces AU-9 on the shipped schema and grants
    echo "== checking the accounting records are append-only for $ACCT_WRITER (scenario 29)"
    expect_refused "$ACCT_WRITER may not DELETE events (29r)" "$ACCT_WRITER" \
        "DELETE FROM $ACCT_EVENTS" "$PAT_DENIED radius_accounting_events"
    expect_refused "$ACCT_WRITER may not TRUNCATE events (29s)" "$ACCT_WRITER" \
        "TRUNCATE $ACCT_EVENTS" "$PAT_DENIED radius_accounting_events"
    expect_refused "$ACCT_WRITER may not UPDATE events (29t)" "$ACCT_WRITER" \
        "UPDATE $ACCT_EVENTS SET username = 'x'" "$PAT_DENIED radius_accounting_events"
    expect_refused "$ACCT_WRITER may not DELETE sessions (29u)" "$ACCT_WRITER" \
        "DELETE FROM $ACCT_SESSIONS" "$PAT_DENIED radius_sessions"
    expect_refused "$ACCT_WRITER may not TRUNCATE sessions (29v)" "$ACCT_WRITER" \
        "TRUNCATE $ACCT_SESSIONS" "$PAT_DENIED radius_sessions"
    expect_refused "$ACCT_WRITER may not UPDATE the closed session $ACCT_PG_SESSION (trigger, 29w)" "$ACCT_WRITER" \
        "UPDATE $ACCT_SESSIONS SET input_octets = 0 WHERE session_id = '$ACCT_PG_SESSION'" \
        "closed session record is append-only"
    expect_rows "$ACCT_PG_SESSION's closed row and three events are unchanged after 29r-29w (29x)" \
        "$ACCT_CLOSED_WANT#start,interim_update,stop" \
        "SELECT (SELECT $ACCT_CLOSED_ROW FROM $ACCT_SESSIONS WHERE session_id = '$ACCT_PG_SESSION') || '#' ||
                (SELECT string_agg(event_type, ',' ORDER BY id) FROM $ACCT_EVENTS
                  WHERE session_id = '$ACCT_PG_SESSION' AND username = 'acct-user')"
    expect_refused "$ACCT_WRITER may not run the purge (29y)" "$ACCT_WRITER" \
        "SELECT * FROM $ACCT_PURGE" "permission denied for function radius_accounting_purge"
    expect_refused "$ACCT_RETENTION may not DELETE events itself (29z)" "$ACCT_RETENTION" \
        "DELETE FROM $ACCT_EVENTS" "$PAT_DENIED radius_accounting_events"
    acct_age_fixture
    expect_rows "$ACCT_RETENTION's purge deletes the one aged closed session and the one aged event (29aa)" \
        "1|1" "SET ROLE $ACCT_RETENTION; SELECT * FROM $ACCT_PURGE"
    expect_rows "after the purge: the aged records are gone, every record of today is kept (29ab)" \
        "$ACCT_PG_SESSION,$ACCT_PG_RETX_SESSION,$ACCT_PG_NUL_SESSION#$ACCT_PG_SESSION:3,$ACCT_PG_RETX_SESSION:1,$ACCT_PG_NUL_SESSION:1" \
        "SELECT (SELECT string_agg(session_id, ',' ORDER BY session_id) FROM $ACCT_SESSIONS) || '#' ||
                (SELECT string_agg(session_id || ':' || n, ',' ORDER BY session_id)
                   FROM (SELECT session_id, count(*) AS n FROM $ACCT_EVENTS GROUP BY session_id) e)"
}
acct_age_fixture() { # a closed session and an event 3 days old, and a 1-day retention period
    # The guard trigger sets closed_at itself, so it is off inside this one
    # transaction (psql -c with several statements), which only the owner or a
    # superuser can do.
    acct_sql "ALTER TABLE $ACCT_SESSIONS DISABLE TRIGGER radius_sessions_append_only;
              INSERT INTO $ACCT_SESSIONS (session_id, username, nas_ip, start_time, last_update, is_active, closed_at)
              VALUES ('$ACCT_AGED_SESSION', 'acct-aged', '$ACCT_FRAMED_IP', 0, 0, false, now() - interval '3 days');
              ALTER TABLE $ACCT_SESSIONS ENABLE ALWAYS TRIGGER radius_sessions_append_only;
              INSERT INTO $ACCT_EVENTS (timestamp, event_type, session_id, nas_ip)
              VALUES (extract(epoch FROM now())::bigint - 3 * 86400, 'stop', '$ACCT_AGED_SESSION', '$ACCT_FRAMED_IP')"
    acct_sql "SET ROLE $ACCT_OWNER; UPDATE $ACCT_SETTINGS SET retention_days = 1"
}

acct_privilege_startup_checks() { # 29ad, 29ae: a role that could erase records stops the start
    echo "== starting servers whose accounting role belongs to $ACCT_OWNER (scenario 29)"
    startup_refusal_check usg-pg-acct-priv PG_ACCT_PASSWORD "$MSG_ACCT_NOT_STARTED"
    backend_check "usg-pg-acct-priv named the ownership and the opt-out key (29ad)" \
        names_owner_and_opt_out "$STARTUP_OUTPUT"

    local service=usg-pg-acct-optout log='' i=0
    SERVICES+=("$service") # its log is kept if a check fails
    compose up -d --no-deps "$service"
    until has_line "$MSG_ACCT_STARTED" "$log" || [[ $i -ge 60 ]]; do
        i=$((i + 1)); sleep 1
        log=$(service_log "$service")
    done
    backend_check "$service started with allow_privileged_role ($MSG_ACCT_STARTED, 29ae)" \
        has_line "$MSG_ACCT_STARTED" "$log"
    backend_check "$service warned that the role is not append-only (29ae)" \
        warned_opt_out "$log"
    backend_check "$service's log holds no accounting database password (29ae)" \
        lacks_secret PG_ACCT_PASSWORD "$log"
    compose stop --timeout 5 "$service"
}
names_owner_and_opt_out() { # <output>: the refusal line has both
    local line
    line=$(grep -F "$MSG_ACCT_NOT_STARTED" <<<"$1") || return 1
    has_line "is a member of the owner of radius_sessions" "$line" \
        && has_line "accounting_database.allow_privileged_role" "$line"
}
warned_opt_out() { # <log>: a WARN line with the opt-out message
    local lines
    lines=$(grep -F "$MSG_PRIVILEGED_OPT_OUT" <<<"$1") || return 1
    has_line WARN "$lines"
}

file_events_in_order() { # <file>: the session's events are start, interim update, stop
    local lines events
    lines=$(grep -F "\"session_id\":\"$ACCT_FILE_SESSION\"" <<<"$1") || return 1
    events=$(grep -oE '"event":"[a-z_]+"' <<<"$lines" | tr '\n' ' ')
    # AccountingEvent is serialized snake_case, like PostgreSQL's event_type.
    local want='^"event":"start" "event":"interim_update" "event":"stop" $'
    [[ $events =~ $want ]]
}
no_forged_line() { # <text>: no line starts with the forged record (also after a compose log prefix)
    ! grep -qE '(^|\| )\{"event":"forged"' <<<"$1"
}
has_line_ci() { # <fixed string> <text>, case-insensitive
    grep -qiF -- "$1" <<<"$2"
}
not_in_text() { # <fixed string> <text>
    ! grep -qF -- "$1" <<<"$2"
}

file_nas_ids() { # <file text>: every line names the NAS by its NAS-Identifier
    local file=$1
    [[ $(grep -cF '"nas_id":"id:interop-nas"' <<<"$file") -eq 3 ]]
}
file_stop_is_delayed() { # <file text>: the stop line has the delay, and event_time is that much before timestamp
    local file=$1 line arrival event
    line=$(grep -F '"event":"stop"' <<<"$file") || return 1
    arrival=$(sed -n 's/.*"timestamp":\([0-9]*\).*/\1/p' <<<"$line")
    event=$(sed -n 's/.*"event_time":\([0-9]*\).*/\1/p' <<<"$line")
    [[ $line == *"\"acct_delay_time\":$ACCT_FILE_DELAY"[,\}]* && -n $arrival && -n $event ]] &&
        [[ $((arrival - event)) -eq $ACCT_FILE_DELAY ]]
}

acct_file_checks() { # 30b-30g: the JSON Lines file usg-home-ldap wrote
    echo "== checking usg-home-ldap's accounting file (scenario 30)"
    local file mode home_log
    file=$(compose exec -T usg-home-ldap cat "$ACCT_LOG_PATH" 2>/dev/null) || true
    mode=$(compose exec -T usg-home-ldap stat -c '%a %u' "$ACCT_LOG_PATH" 2>/dev/null | tr -d '\r') || true
    home_log=$(service_log usg-home-ldap)
    printf '%s\n' "$file" | sed 's/^/    /'
    backend_check "the file has exactly 3 lines: one per event, the retransmissions replayed (30b)" \
        test "$(grep -c . <<<"$file")" -eq 3
    backend_check "the lines of $ACCT_FILE_SESSION are start, interim update, stop in order (30b)" \
        file_events_in_order "$file"
    backend_check "the stop line records input_octets 4294968296 (Acct-Input-Gigawords combined, RFC 2869 5.1)" \
        has_line '"event":"stop"' "$(grep -F '"input_octets":4294968296' <<<"$file")"
    backend_check "no line starts with the forged record $FORGED_JSON (30c)" \
        no_forged_line "$file"
    backend_check "the line feed in User-Name is stored as the JSON escape, inside the string (30c)" \
        has_line 'acct-file\n{\"event\":\"forged\"}' "$file"
    backend_check "U+2028 (LINE SEPARATOR) in User-Name is stored as a \\u escape (30c)" \
        has_line_ci 'forged\"}\u2028x' "$file"
    backend_check "the file holds no raw U+2028 octets (30c)" \
        not_in_text "$(printf '\342\200\250')" "$file"
    backend_check "the file is mode 0600, owned by the server's user 65534 (30d, got '$mode')" \
        test "$mode" = "600 65534"
    backend_check "usg-home-ldap logged its accounting backend at startup (Accounting backend: file, 30e)" \
        has_line "Accounting backend: file" "$home_log"
    backend_check "usg-home-ldap's log has no line forged by the User-Name (30f, CWE-117)" \
        no_forged_line "$home_log"
    backend_check "every line names the NAS by its NAS-Identifier (nas_id, 30g)" \
        file_nas_ids "$file"
    backend_check "the stop line has acct_delay_time $ACCT_FILE_DELAY, and event_time is that much before timestamp (30g)" \
        file_stop_is_delayed "$file"
}

acct_refuse_setup() { # 29j: the events table refuses ACCT_FAIL_USER's rows
    echo "== making $ACCT_EVENTS refuse $ACCT_FAIL_USER (scenario 29j)"
    acct_sql "ALTER TABLE $ACCT_EVENTS ADD CONSTRAINT $ACCT_REFUSE_CHECK
                CHECK (username IS DISTINCT FROM '$ACCT_FAIL_USER')"
}
acct_refuse_teardown() {
    echo "== dropping that CHECK again (scenario 29n)"
    acct_sql "ALTER TABLE $ACCT_EVENTS DROP CONSTRAINT IF EXISTS $ACCT_REFUSE_CHECK"
}
acct_refused_server_checks() { # 29k-29m
    echo "== checking the refused record left no row and no reply (scenario 29)"
    local home_log not_stored duplicates metrics
    expect_rows "no radius_sessions row and no events row for $ACCT_FAIL_USER (the session upsert rolled back, 29k)" \
        "0|0" "SELECT (SELECT count(*) FROM $ACCT_SESSIONS WHERE username = '$ACCT_FAIL_USER')
                || '|' || (SELECT count(*) FROM $ACCT_EVENTS WHERE username = '$ACCT_FAIL_USER')"
    home_log=$(service_log usg-home-pg)
    not_stored=$(lines_with_request_id "$MSG_NOT_STORED" "$ACCT_FAIL_REQUEST_ID" "$home_log")
    duplicates=$(lines_with_request_id "Rejected duplicate request" "$ACCT_FAIL_REQUEST_ID" "$home_log")
    backend_check "usg-home-pg logged '$MSG_NOT_STORED' for both copies of request $ACCT_FAIL_REQUEST_ID (29l)" \
        at_least_lines 2 "$not_stored"
    backend_check "the retransmission was processed again, not dropped as a duplicate (cache entry released, 29l)" \
        test -z "$duplicates"
    metrics=$(home_pg_metrics)
    backend_check "usg-home-pg's $METRIC_NOT_STORED is at least 2 (29m)" \
        metric_at_least "$METRIC_NOT_STORED" 2 "$metrics"
}
acct_refused_checks() { # 29j-29n
    acct_refuse_setup
    nas_backend acct-refused
    acct_refused_server_checks
    acct_refuse_teardown
    nas_backend acct-recovered
    expect_rows "after the CHECK is dropped: one active session and one start event for $ACCT_FAIL_USER (29n)" \
        "1|1" "SELECT (SELECT count(*) FROM $ACCT_SESSIONS WHERE username = '$ACCT_FAIL_USER' AND is_active)
                || '|' || (SELECT count(*) FROM $ACCT_EVENTS WHERE username = '$ACCT_FAIL_USER')"
    expect_rows "a Start reusing $ACCT_PG_SESSION added an active row and left the closed one unchanged (29ac)" \
        "$ACCT_CLOSED_WANT,true" \
        "SELECT string_agg(CASE WHEN is_active THEN 'true' ELSE $ACCT_CLOSED_ROW END, ',' ORDER BY id)
           FROM $ACCT_SESSIONS WHERE session_id = '$ACCT_PG_SESSION'"
}

acct_nas_checks() { # 29af-29aj: NAS identity, Acct-Delay-Time, Accounting-On and -Off
    nas_backend acct-nas
    echo "== checking the rows of three NASes behind one address (scenario 29)"
    expect_rows "two NASes behind one address use nas-shared: NAS A's Stop closed only NAS A's (29af)" \
        "ip:$ACCT_NAS_A|false,ip:$ACCT_NAS_B|true" \
        "SELECT string_agg(nas_id || '|' || is_active, ',' ORDER BY nas_id)
           FROM $ACCT_SESSIONS WHERE session_id = 'nas-shared'"
    expect_rows "a delayed Accounting-On closed the session started before it, at its event time, not the later one (29ag)" \
        "nas-new|true|,nas-old|false|0" \
        "SELECT string_agg(concat_ws('|', session_id, is_active::text,
                coalesce((stop_time - (SELECT event_time FROM $ACCT_EVENTS WHERE event_type = 'accounting_on'))::text, '')),
                ',' ORDER BY session_id)
           FROM $ACCT_SESSIONS WHERE nas_id = 'ip:$ACCT_NAS_A' AND session_id IN ('nas-old', 'nas-new')"
    expect_rows "a Start delivered after the Stop is an event but no second session row (29ah)" \
        "1|start,stop,start" \
        "SELECT (SELECT count(*) FROM $ACCT_SESSIONS WHERE nas_id = 'ip:$ACCT_NAS_A' AND session_id = 'nas-shared')
                || '|' || string_agg(event_type, ',' ORDER BY id)
           FROM $ACCT_EVENTS WHERE nas_id = 'ip:$ACCT_NAS_A' AND session_id = 'nas-shared'"
    expect_rows "NAS C's Accounting-Off closed NAS C's session and left those of NAS A and NAS B (29ai)" \
        "ip:$ACCT_NAS_A|nas-new,ip:$ACCT_NAS_B|nas-shared#false" \
        "SELECT string_agg(nas_id || '|' || session_id, ',' ORDER BY nas_id) FILTER (WHERE is_active) || '#' ||
                string_agg(is_active::text, ',') FILTER (WHERE nas_id = 'ip:$ACCT_NAS_C')
           FROM $ACCT_SESSIONS WHERE nas_id LIKE 'ip:%'"
    expect_rows "the delayed Start of nas-old is stored with its NAS, Acct-Delay-Time and event time (29aj)" \
        "$INTEROP_NET.40|ip:$ACCT_NAS_A|120|120|true" \
        "SELECT concat_ws('|', host(e.nas_ip), e.nas_id, e.acct_delay_time, e.timestamp - e.event_time,
                (s.start_time = e.event_time)::text)
           FROM $ACCT_EVENTS e JOIN $ACCT_SESSIONS s USING (nas_id, session_id) WHERE session_id = 'nas-old'"
}

backend_checks() {
    echo "== running backend checks (scenarios 25, 26, 29, 30) in the nas container"
    nas_backend up
    ldap_log_checks
    pg_backend_log_checks
    acct_pg_db_checks
    acct_pg_log_checks
    acct_append_only_checks
    acct_file_checks
    acct_refused_checks
    acct_nas_checks
    acct_privilege_startup_checks
    classic_refusal_checks
    echo "== stopping ldap and postgres (scenario 28)"
    compose stop --timeout 5 ldap postgres
    nas_backend outage
}

if suite_has_radius; then radius_checks; fi
if suite_has_pg; then pg_checks; fi
if suite_has_backends; then backend_checks; fi
