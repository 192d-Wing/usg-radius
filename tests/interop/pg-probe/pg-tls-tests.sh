#!/bin/sh
# Scenario 18: radius-server's PostgreSQL TLS bridge against PostgreSQL 18.
# Runs inside the `pg-probe` container (the usg-radius interop image) and
# drives /usr/local/bin/pg_tls_probe (crates/radius-server/examples) against
#
#   postgres          pg.interop.test          TLS 1.3 only, ssl_groups=MLKEM1024,
#                                              TLS_AES_256_GCM_SHA384, scram-sha-256,
#                                              hostnossl reject
#   postgres-classic  pg-classic.interop.test  ssl_groups=X25519:prime256v1, TLS 1.2 allowed
#
# Both present certs/pg-server.crt (ECDSA P-384, SAN pg.interop.test and
# pg-classic.interop.test, no IP SAN) under certs/pg-ca.crt. Exit status 0 only
# if every check passed. The role passwords come from the environment (run.sh
# generates them per run) and are handed to the probe as PG_PROBE_PASSWORD.
set -u

PG_HOST=${PG_HOST:-pg.interop.test}
PG_CLASSIC_HOST=${PG_CLASSIC_HOST:-pg-classic.interop.test}
PG_IP=${PG_IP:?PG_IP (the postgres service address) is required}
CA=${PG_CA:-/certs/pg-ca.crt}
OTHER_CA=${PG_OTHER_CA:-/certs/pg-other-ca.crt}
LOGDIR=${LOGDIR:-/tmp/pg-interop}
mkdir -p "$LOGDIR"
for v in PG_RADIUS_PASSWORD PG_ACCT_PASSWORD PG_CLEAR_PASSWORD PG_MD5_PASSWORD; do
    eval "val=\${$v:-}"
    [ -n "$val" ] || { echo "ERROR: $v is not set" >&2; exit 2; }
done

failures=0
pass() { printf 'PASS  %s\n' "$*"; }
fail() { printf 'FAIL  %s\n' "$*"; failures=$((failures + 1)); }
check() { # check <description> <command...>: run quietly, PASS/FAIL on exit status
    desc=$1; shift
    if "$@" >/dev/null 2>&1; then pass "$desc"; else fail "$desc"; fi
}
section() { printf '\n== %s ==\n' "$*"; }
has() { # has <log> <fixed string>
    has_log=$1 has_text=$2
    grep -qF -- "$has_text" "$has_log"
}

probe() { # probe <log> <password> <args...>: run pg_tls_probe, keep its output, echo it indented
    log=$1 pw=$2; shift 2
    PG_PROBE_PASSWORD=$pw pg_tls_probe "$@" >"$log" 2>"$log.stderr"
    rc=$?
    sed 's/^/    /' "$log"
    return $rc
}

section "readiness"
# The compose healthcheck already waited for the TCP listener; this only
# rides out a server that is still finishing its start-up.
i=0
until PG_PROBE_PASSWORD=$PG_RADIUS_PASSWORD pg_tls_probe raw --host "$PG_HOST" --user radius --ca "$CA" \
    >"$LOGDIR/ready.log" 2>&1; do
    i=$((i + 1))
    if [ $i -ge 30 ]; then
        echo "ERROR: $PG_HOST did not accept a TLS session within 30 s:" >&2
        sed 's/^/    /' "$LOGDIR/ready.log" >&2
        exit 2
    fi
    sleep 1
done
echo "ready: $PG_HOST"

# ---------------------------------------------------------------------------
section "18a. raw pool over the TLS bridge: radius@$PG_HOST, CA pg-ca"
LOG=$LOGDIR/raw.log
probe "$LOG" "$PG_RADIUS_PASSWORD" raw --host "$PG_HOST" --user radius --ca "$CA"
rc=$?
check "P1 probe exit status 0 (rc=$rc)" test "$rc" -eq 0
check "P1 client negotiated TLS 1.3 (RFC 8446)" has "$LOG" "version=Some(TLSv1_3)"
check "P1 client negotiated TLS_AES_256_GCM_SHA384" has "$LOG" "suite=Some(TLS13_AES_256_GCM_SHA384)"
check "P1 client negotiated ML-KEM-1024 (FIPS 203, group=Some(MLKEM1024))" has "$LOG" "group=Some(MLKEM1024)"
check "P2 server pg_stat_ssl: ssl=t for this backend" has "$LOG" "server_ssl=t "
check "P2 server pg_stat_ssl: version TLSv1.3" has "$LOG" "server_version=TLSv1.3 "
check "P2 server pg_stat_ssl: cipher TLS_AES_256_GCM_SHA384" has "$LOG" "server_cipher=TLS_AES_256_GCM_SHA384"
check "P3 server ssl_groups is MLKEM1024 only (no classical group to fall back to)" \
    grep -qx 'ssl_groups=MLKEM1024' "$LOG"

# ---------------------------------------------------------------------------
section "18b. PostgresAuthHandler over TLS (bcrypt row seeded through the bridge)"
LOG=$LOGDIR/auth.log
probe "$LOG" "$PG_RADIUS_PASSWORD" auth --host "$PG_HOST" --user radius --ca "$CA"
rc=$?
check "P4 probe exit status 0 (rc=$rc)" test "$rc" -eq 0
check "P4 right password accepted (auth_ok=true)" has "$LOG" "auth_ok=true"
check "P4 wrong password rejected (auth_bad=false)" has "$LOG" "auth_bad=false"

# ---------------------------------------------------------------------------
section "18c. PostgresAccountingHandler over TLS as radius_acct"
LOG=$LOGDIR/acct.log
probe "$LOG" "$PG_ACCT_PASSWORD" acct --host "$PG_HOST" --user radius_acct --ca "$CA"
rc=$?
check "P5 probe exit status 0 (rc=$rc)" test "$rc" -eq 0
check "P5 accounting pool negotiated ML-KEM-1024 / TLS_AES_256_GCM_SHA384 / TLS 1.3" \
    grep -q 'acct_negotiated version=Some(TLSv1_3) suite=Some(TLS13_AES_256_GCM_SHA384) group=Some(MLKEM1024)' "$LOG"
check "P5 role check (append-only) + active-session query succeeded (acct_ok=true)" has "$LOG" "acct_ok=true"

# ---------------------------------------------------------------------------
# Negative cases: each must fail closed at pool construction (exit 2) with the
# named reason, and must not print any negotiated or server-side line.
refused() { # refused <id> <description> <expected text> <log> <password> <probe args...>
    # Own variable names: sh has no locals, and check/probe set desc, log and rc.
    r_id=$1 r_desc=$2 r_want=$3 r_log=$4 r_pw=$5; shift 5
    probe "$r_log" "$r_pw" "$@"
    r_rc=$?
    check "$r_id probe refused the connection (exit 2, rc=$r_rc)" test "$r_rc" -eq 2
    check "$r_id $r_desc" has "$r_log" "$r_want"
    check "$r_id no session was reported" sh -c "! grep -q '^server_ssl=\\|^negotiated ' '$r_log'"
}

section "18d. N1 wrong trust anchor: the server chain is not under pg-other-ca"
refused N1 "rustls rejected the chain (UnknownIssuer)" "invalid peer certificate: UnknownIssuer" \
    "$LOGDIR/n1-wrong-ca.log" "$PG_RADIUS_PASSWORD" raw --host "$PG_HOST" --user radius --ca "$OTHER_CA"

section "18e. N2 host name mismatch: connect by IP $PG_IP (the certificate has no IP SAN)"
refused N2 "rustls rejected the name (certificate not valid for name)" "not valid for name" \
    "$LOGDIR/n2-hostname.log" "$PG_RADIUS_PASSWORD" raw --host "$PG_IP" --user radius --ca "$CA"

section "18f. N3 classic server ($PG_CLASSIC_HOST: X25519/P-256, TLS 1.2 allowed): no ML-KEM-1024"
refused N3 "the TLS handshake failed (no fallback to a classical group or TLS 1.2)" "TLS handshake failed" \
    "$LOGDIR/n3-classic.log" "$PG_RADIUS_PASSWORD" raw --host "$PG_CLASSIC_HOST" --user radius --ca "$CA"
check "N3 the server answered with a handshake_failure alert" has "$LOGDIR/n3-classic.log" "HandshakeFailure"

section "18g. N4 server asks for the cleartext password (pg_hba 'password', code 3)"
refused N4 "the auth gate refused code 3 before sqlx sent the password" "cleartext password authentication (code 3)" \
    "$LOGDIR/n4-cleartext.log" "$PG_CLEAR_PASSWORD" raw --host "$PG_HOST" --user radius_clear --ca "$CA"

section "18h. N5 server asks for MD5 (pg_hba 'md5', MD5 verifier, code 5)"
refused N5 "the auth gate refused code 5 before sqlx sent the MD5 hash" "MD5 password authentication (code 5)" \
    "$LOGDIR/n5-md5.log" "$PG_MD5_PASSWORD" raw --host "$PG_HOST" --user radius_md5 --ca "$CA"

# ---------------------------------------------------------------------------
section "summary"
if [ "$failures" -eq 0 ]; then
    echo "all PostgreSQL TLS checks passed"
    exit 0
fi
echo "$failures PostgreSQL TLS check(s) failed; probe stderr follows"
for f in "$LOGDIR"/*.stderr; do
    [ -s "$f" ] || continue
    echo "--- $f"; tail -n 40 "$f" | sed 's/^/    /'
done
exit 1
