#!/bin/bash
# Runs inside the `nas` container for the backend scenarios: radclient PAP
# and CHAP against usg-home-ldap (auth_backend ldap, scenario 25) and
# usg-home-pg (auth_backend postgres, scenario 26), and Accounting-Requests
# against usg-home-pg (accounting_backend postgres, scenario 29) and
# usg-home-ldap (accounting_backend file, scenario 30). run.sh checks the
# rows, the file and the servers' logs.
#
#   backend-tests.sh up              # directory and database running (25, 26, 29a-d, 29p, 30a)
#   backend-tests.sh acct-refused    # run.sh made the events table refuse ACCT_FAIL_USER (29j)
#   backend-tests.sh acct-recovered  # run.sh dropped that CHECK again (29n); a closed session's id reused (29ac)
#   backend-tests.sh acct-nas        # three NASes behind this address: identity, Acct-Delay-Time, On and Off (29af-29aj)
#   backend-tests.sh outage          # after run.sh stopped both (28): Reject, never Accept, never silence;
#                                    # no Accounting-Response without the database (28c)
#
# The users' passwords come from the environment (run.sh generates them per
# run). Exit status 0 only if every check passed. bash, not sh: the
# hand-built Accounting-Requests (rawnas.sh) use /dev/udp.
set -u

MODE=${1:-up}
USG_HOME_LDAP=${USG_HOME_LDAP:-10.77.0.33}
USG_HOME_PG=${USG_HOME_PG:-10.77.0.34}
NAS_BACKEND_SECRET=${NAS_BACKEND_SECRET:-nas-backend-secret-5}
LDAP_USER=ldapuser
PG_USER=pguser
LOGDIR=${LOGDIR:-/tmp/interop-backends}
ACCT_PORT=1813
# Accounting identities shared with run.sh, which reads them back from the
# database and the file; run.sh passes the two it also writes into SQL.
ACCT_FAIL_USER=${ACCT_FAIL_USER:-acct-fail-user}
ACCT_FAIL_REQUEST_ID=${ACCT_FAIL_REQUEST_ID:-211}
ACCT_FAIL_SESSION=acct-fail-1
ACCT_USER=acct-user
ACCT_PG_SESSION=acct-pg-1
ACCT_PG_RETX_SESSION=acct-pg-2
ACCT_PG_NUL_SESSION=acct-pg-3
ACCT_NUL_USER=acct-nul
ACCT_FILE_SESSION=acct-file-1
ACCT_FRAMED_IP=192.0.2.10
# NAS-IP-Address of the three NASes of 29af-29aj (RFC 5737), all sent from
# this container's one address. run.sh reads their rows.
ACCT_NAS_A=198.51.100.1
ACCT_NAS_B=198.51.100.2
ACCT_NAS_C=198.51.100.3
ACCT_FILE_DELAY=5
for v in LDAP_USER_PASSWORD PG_USER_PASSWORD; do
    eval "val=\${$v:-}"
    [ -n "$val" ] || { echo "ERROR: $v is not set" >&2; exit 2; }
done
mkdir -p "$LOGDIR"

# radclient output lines and check labels that several scenarios share.
PAT_ACCEPT='Received Access-Accept'
PAT_REJECT='Received Access-Reject'
MSG_REJECT='Access-Reject received (not a timeout, not an accept)'
MSG_NO_ACCEPT='no Access-Accept received'
PAT_ACCT_RESPONSE='Received Accounting-Response'
PAT_NO_REPLY='No reply'
MSG_ACCT_RESPONSE='Accounting-Response received (radclient verified its Response Authenticator)'
MSG_RAW_RESPONSE='Accounting-Response (code 5)'
MSG_RAW_AUTH='Response Authenticator verifies (RFC 2866 3)'
MSG_RAW_REPLAY='retransmission: the identical Accounting-Response'

failures=0
pass() { printf 'PASS  %s\n' "$*"; }
fail() { printf 'FAIL  %s\n' "$*"; failures=$((failures + 1)); }
check() { # check <description> <command...>: run quietly, PASS/FAIL on exit status
    desc=$1; shift
    if "$@" >/dev/null 2>&1; then pass "$desc"; else fail "$desc"; fi
}
section() { printf '\n== %s ==\n' "$*"; }
absent() { # absent <log> <fixed string>
    ! grep -qF -- "$2" "$1"
}

# Status-Server probe until a server answers (up to ~30 s).
wait_ready() { # wait_ready <name> <ip>
    i=0
    while [ $i -lt 30 ]; do
        if printf 'Message-Authenticator = 0x00\n' |
            radclient -t 1 -r 1 "$2" status "$NAS_BACKEND_SECRET" >/dev/null 2>&1; then
            echo "ready: $1 ($2)"; return 0
        fi
        i=$((i + 1)); sleep 1
    done
    echo "ERROR: $1 ($2) did not answer Status-Server within 30 s"; return 1
}

# One Access-Request; the radclient transcript goes to <log>. One try with a
# 10 s timeout: longer than the backends' 3 s connect/operation bounds, so a
# backend failure must show up as a Reject, not as silence.
radius_auth() { # radius_auth <log> <server> <attribute lines>
    printf '%s\nNAS-Identifier = "interop-nas"\nMessage-Authenticator = 0x00\n' "$3" |
        radclient -x -t 10 -r 1 "$2" auth "$NAS_BACKEND_SECRET" >"$1" 2>&1
    grep -E 'Received|Filter-Id|Session-Timeout|Tunnel-|Reply-Message|No reply' "$1" | sed 's/^/    /'
}
pap() { # pap <log> <server> <user> <password>
    radius_auth "$1" "$2" "$(printf 'User-Name = "%s"\nUser-Password = "%s"' "$3" "$4")"
}
# radclient turns a cleartext CHAP-Password into the CHAP response (RFC 1994
# MD5 over ident, password and the Request Authenticator as challenge).
chap() { # chap <log> <server> <user> <password>
    radius_auth "$1" "$2" "$(printf 'User-Name = "%s"\nCHAP-Password = "%s"' "$3" "$4")"
}
expect_reject() { # expect_reject <log> <description>
    check "$2: $MSG_REJECT" grep -q "$PAT_REJECT" "$1"
    check "$2: $MSG_NO_ACCEPT" absent "$1" "$PAT_ACCEPT"
}

# Scenarios 25a-c/e and 26a-d: the checks both backends share.
backend_up_checks() { # backend_up_checks <id> <CHAP label> <name> <server> <user> <password> <Filter-Id>
    id=$1 chap_id=$2 name=$3 server=$4 user=$5 password=$6 filter_id=$7
    log=$LOGDIR/$name-pap-ok.log
    pap "$log" "$server" "$user" "$password"
    check "${id}a correct password: Access-Accept" grep -q "$PAT_ACCEPT" "$log"
    check "${id}a the Accept carries the backend's Filter-Id \"$filter_id\"" \
        grep -q "Filter-Id = \"$filter_id\"" "$log"

    log=$LOGDIR/$name-pap-wrong.log
    pap "$log" "$server" "$user" "${password}x"
    expect_reject "$log" "${id}b wrong password"

    log=$LOGDIR/$name-pap-unknown.log
    pap "$log" "$server" "nobody-$id" "$password"
    expect_reject "$log" "${id}c unknown user"

    log=$LOGDIR/$name-chap.log
    chap "$log" "$server" "$user" "$password"
    expect_reject "$log" "$chap_id CHAP with the correct password (no cleartext password in the backend)"
}

up_checks() {
    section "readiness"
    wait_ready usg-home-ldap "$USG_HOME_LDAP" || exit 2
    wait_ready usg-home-pg "$USG_HOME_PG" || exit 2

    section "25. PAP/CHAP -> usg-radius auth_backend ldap -> OpenLDAP (TLS 1.3, ML-KEM-1024)"
    backend_up_checks 25 25e ldap "$USG_HOME_LDAP" "$LDAP_USER" "$LDAP_USER_PASSWORD" wifi-users
    # RFC 4515 3: the User-Name is escaped into the filter, so "*" matches no
    # entry even with a real user's password (run.sh checks slapd saw \2A).
    log=$LOGDIR/ldap-pap-wildcard.log
    pap "$log" "$USG_HOME_LDAP" '*' "$LDAP_USER_PASSWORD"
    expect_reject "$log" "25d User-Name * with the LDAP user's password"

    section "26. PAP/CHAP -> usg-radius auth_backend postgres -> PostgreSQL 18 (PBKDF2-HMAC-SHA-512)"
    backend_up_checks 26 26d pg "$USG_HOME_PG" "$PG_USER" "$PG_USER_PASSWORD" pg-users
    pg_typed_attribute_checks "$LOGDIR/pg-pap-ok.log"

    # 26h: correct password, but an attribute row off the allow-list: the
    # authorization lookup fails and the reply is a Reject, not an Accept
    # without attributes and not silence (run.sh checks the server's log).
    log=$LOGDIR/pg-pap-badattr.log
    pap "$log" "$USG_HOME_PG" pgbadattr "$PG_USER_PASSWORD"
    expect_reject "$log" "26h correct password, attribute row off the allow-list"
    check "26h the Reject carries no Filter-Id from the user's rows" absent "$log" 'Filter-Id'
    # 26i: a correct verifier below the 210000-iteration floor is refused.
    log=$LOGDIR/pg-pap-weak.log
    pap "$log" "$USG_HOME_PG" pgweak "$PG_USER_PASSWORD"
    expect_reject "$log" "26i correct password, stored verifier at 209999 iterations"

    acct_pg_checks
    acct_file_checks
}

# 26g: the user_attributes rows reach the NAS encoded by data type, as
# radclient decodes them with its own dictionary: an integer (RFC 2865 5.27)
# and the RFC 2868 VLAN triple, each with tag 1.
pg_typed_attribute_checks() { # pg_typed_attribute_checks <log of the 26a Accept>
    for want in 'Session-Timeout = 3600' 'Tunnel-Type:1 = VLAN' \
        'Tunnel-Medium-Type:1 = IEEE-802' 'Tunnel-Private-Group-Id:1 = "100"'; do
        check "26g the Accept carries $want" grep -qF "$want" "$1"
    done
}

outage_checks() {
    section "28. backends stopped: fail closed"
    log=$LOGDIR/ldap-outage.log
    pap "$log" "$USG_HOME_LDAP" "$LDAP_USER" "$LDAP_USER_PASSWORD"
    expect_reject "$log" "28a directory stopped, correct password"
    log=$LOGDIR/pg-outage.log
    pap "$log" "$USG_HOME_PG" "$PG_USER" "$PG_USER_PASSWORD"
    expect_reject "$log" "28b database stopped, correct password"

    # 28c: the accounting store is down too. RFC 2866 2: no Accounting-Response
    # unless the record was stored, so the NAS keeps the record and retries.
    # radclient waits 10 s, longer than the pool's 3 s connect and acquire
    # bounds, so the server has given up on the database within the wait.
    log=$LOGDIR/acct-pg-outage.log
    radius_acct "$log" "$USG_HOME_PG" 10 "$(acct_attrs Start acct-pg-outage "$ACCT_USER")"
    check "28c database stopped: no Accounting-Response (RFC 2866 2)" absent "$log" "$PAT_ACCT_RESPONSE"
    check "28c database stopped: radclient saw no reply" grep -qF "$PAT_NO_REPLY" "$log"
    check "28c usg-home-pg still answers Status-Server (the store failure did not stop the server)" \
        status_answered "$USG_HOME_PG"
}

# --- Accounting (scenarios 28c, 29, 30) -------------------------------------

# One Accounting-Request through radclient, which signs it (RFC 2866 3) and
# verifies the Response Authenticator before it prints "Received ...".
radius_acct() { # radius_acct <log> <server> <timeout s> <attribute lines>
    printf '%s\nNAS-Identifier = "interop-nas"\n' "$4" |
        radclient -x -t "$3" -r 1 "$2:$ACCT_PORT" acct "$NAS_BACKEND_SECRET" >"$1" 2>&1
    grep -E 'Received|No reply' "$1" | sed 's/^/    /'
}
acct_attrs() { # acct_attrs <status> <session id> <user> [more attribute lines]
    printf 'Acct-Status-Type = %s\nAcct-Session-Id = "%s"\nUser-Name = "%s"' "$1" "$2" "$3"
    [ -z "${4:-}" ] || printf '\n%s' "$4"
}
status_answered() { # status_answered <server>: Status-Server on 1812 gets a reply
    printf 'Message-Authenticator = 0x00\n' |
        radclient -t 3 -r 1 "$1" status "$NAS_BACKEND_SECRET" >/dev/null 2>&1
}
# The counters 29b/29c send. Acct-Input-Gigawords 1 (RFC 2869 5.1) makes the
# stored input_octets 2^32 + 1000 = 4294968296.
ACCT_COUNTERS='Acct-Session-Time = 30
Acct-Input-Octets = 1000
Acct-Input-Gigawords = 1
Acct-Output-Octets = 2000'

# Raw NAS (rawnas.sh) for what radclient cannot do: retransmit an answered
# request, and put a line feed or U+2028 in a User-Name.
# shellcheck source=rawnas.sh
. "$(dirname "$0")/rawnas.sh"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
STATUS_START=1 STATUS_STOP=2 STATUS_INTERIM=3 # RFC 2866 5.1, RFC 2869 2.1
raw_acct_attrs() { # raw_acct_attrs <status> <session id> <user name hex> [more attributes hex]
    printf '%s%s%s%s%s' "$(int_attr 40 "$1")" "$(attr 44 "$(hex "$2")")" "$(attr 1 "$3")" \
        "$(attr 32 "$(hex interop-nas)")" "${4:-}"
}
# raw_acct_twice <server> <id> <name> <attributes hex>: sign, send twice from
# one socket; the packet hex is kept in $WORK/<name>.pkt.
raw_acct_twice() {
    local pkt
    SERVER=$1 SECRET=$NAS_BACKEND_SECRET
    pkt=$(accounting_request "$2" "$4")
    printf '%s' "$pkt" >"$WORK/$3.pkt"
    send_twice "$pkt" "$3" "$ACCT_PORT"
}
raw_response_checks() { # raw_response_checks <label> <name>: answered, signed, replayed
    local req_auth
    req_auth=$(request_auth "$(cat "$WORK/$2.pkt")")
    check "$1: $MSG_RAW_RESPONSE" code_is "$2" 05
    check "$1: $MSG_RAW_AUTH" response_auth_ok "$(cat "$WORK/$2.1")" "$req_auth"
    check "$1: $MSG_RAW_REPLAY (cached, not recorded twice)" same_reply "$2"
}

acct_pg_checks() { # 29a-29d, 29p
    section "29. Accounting -> usg-radius accounting_backend postgres -> PostgreSQL 18 (radius_acct)"
    local log framed="Framed-IP-Address = $ACCT_FRAMED_IP"
    log=$LOGDIR/acct-pg-start.log
    radius_acct "$log" "$USG_HOME_PG" 5 "$(acct_attrs Start "$ACCT_PG_SESSION" "$ACCT_USER" "$framed")"
    check "29a Start: $MSG_ACCT_RESPONSE" grep -qF "$PAT_ACCT_RESPONSE" "$log"
    log=$LOGDIR/acct-pg-interim.log
    radius_acct "$log" "$USG_HOME_PG" 5 \
        "$(acct_attrs Interim-Update "$ACCT_PG_SESSION" "$ACCT_USER" "$framed
$ACCT_COUNTERS")"
    check "29b Interim-Update: $MSG_ACCT_RESPONSE" grep -qF "$PAT_ACCT_RESPONSE" "$log"
    log=$LOGDIR/acct-pg-stop.log
    radius_acct "$log" "$USG_HOME_PG" 5 \
        "$(acct_attrs Stop "$ACCT_PG_SESSION" "$ACCT_USER" "$framed
$ACCT_COUNTERS
Acct-Terminate-Cause = User-Request")"
    check "29c Stop: $MSG_ACCT_RESPONSE" grep -qF "$PAT_ACCT_RESPONSE" "$log"

    raw_acct_twice "$USG_HOME_PG" 201 acct-pg-retx \
        "$(raw_acct_attrs "$STATUS_START" "$ACCT_PG_RETX_SESSION" "$(hex "$ACCT_USER")")"
    raw_response_checks "29d Start sent twice from one socket" acct-pg-retx

    # 29p: a User-Name holding a NUL octet (U+0000), which PostgreSQL text
    # cannot store as is; run.sh checks the row holds it as \u0000.
    raw_acct_twice "$USG_HOME_PG" 202 acct-pg-nul \
        "$(raw_acct_attrs "$STATUS_START" "$ACCT_PG_NUL_SESSION" "$(hex "$ACCT_NUL_USER")00$(hex x)")"
    raw_response_checks "29p Start, User-Name with a NUL octet" acct-pg-nul
}

# 30a: a User-Name that tries to end the JSON line and forge a record: a
# line feed, a JSON object, and U+2028 (LINE SEPARATOR, e2 80 a8), which
# serde_json leaves raw. run.sh checks the file holds three lines, escaped.
ACCT_FORGED_JSON='{"event":"forged"}'
acct_file_checks() {
    section "30. Accounting -> usg-radius accounting_backend file (JSON Lines, 0600)"
    local user common n=0 status
    user=$(hex acct-file)0a$(hex "$ACCT_FORGED_JSON")e280a8$(hex x)
    common=$(ipv4_attr 8 "$ACCT_FRAMED_IP")
    for status in "$STATUS_START" "$STATUS_INTERIM" "$STATUS_STOP"; do
        n=$((n + 1))
        local extra=$common
        if [ "$status" != "$STATUS_START" ]; then
            extra+=$(int_attr 46 30)$(int_attr 42 1000)$(int_attr 52 1)$(int_attr 43 2000)
            extra+=$(int_attr 41 "$ACCT_FILE_DELAY") # Acct-Delay-Time, read back in 30g
        fi
        raw_acct_twice "$USG_HOME_LDAP" $((220 + n)) "acct-file-$n" \
            "$(raw_acct_attrs "$status" "$ACCT_FILE_SESSION" "$user" "$extra")"
        raw_response_checks "30a event $n (Acct-Status-Type $status, hostile User-Name)" "acct-file-$n"
    done
}

acct_refused_checks() { # 29j: the store refuses the record
    section "29j. Accounting -> usg-radius -> PostgreSQL refuses the event row"
    wait_ready usg-home-pg "$USG_HOME_PG" || exit 2
    raw_acct_twice "$USG_HOME_PG" "$ACCT_FAIL_REQUEST_ID" acct-refused \
        "$(raw_acct_attrs "$STATUS_START" "$ACCT_FAIL_SESSION" "$(hex "$ACCT_FAIL_USER")")"
    check "29j refused insert: no Accounting-Response to the request or its retransmission (RFC 2866 2)" \
        no_reply acct-refused
}

acct_recovered_checks() { # 29n: no sticky failure once the store accepts again
    section "29n. Accounting -> usg-radius -> PostgreSQL accepts again"
    wait_ready usg-home-pg "$USG_HOME_PG" || exit 2
    local log=$LOGDIR/acct-pg-recovered.log
    radius_acct "$log" "$USG_HOME_PG" 5 "$(acct_attrs Start "$ACCT_FAIL_SESSION" "$ACCT_FAIL_USER")"
    check "29n CHECK dropped, new Start for $ACCT_FAIL_USER: $MSG_ACCT_RESPONSE" \
        grep -qF "$PAT_ACCT_RESPONSE" "$log"
    # A Start naming a session that was stopped (29c). The stored record is
    # append-only, so a statement addressing it would fail and leave the NAS
    # without a response; run.sh checks a second row was added.
    log=$LOGDIR/acct-pg-reused.log
    radius_acct "$log" "$USG_HOME_PG" 5 "$(acct_attrs Start "$ACCT_PG_SESSION" "$ACCT_USER")"
    check "29ac Start reusing the id of a stopped session: $MSG_ACCT_RESPONSE" \
        grep -qF "$PAT_ACCT_RESPONSE" "$log"
}

# nas_event <label> <NAS-IP-Address> <status> <session id> <Acct-Delay-Time>
nas_event() {
    local label=$1 nas=$2 status=$3 session=$4 delay=$5
    local log=$LOGDIR/acct-nas-$nas-$status-$session-$delay.log
    radius_acct "$log" "$USG_HOME_PG" 5 "$(acct_attrs "$status" "$session" "nas-$nas" "NAS-IP-Address = $nas
Acct-Delay-Time = $delay")"
    check "$label: $MSG_ACCT_RESPONSE" grep -qF "$PAT_ACCT_RESPONSE" "$log"
}
acct_nas_checks() { # 29af-29aj: run.sh checks the rows these leave
    section "29af-29aj. Three NASes behind one address -> usg-radius -> PostgreSQL (RFC 2866 5.1, 5.2, 5.5)"
    wait_ready usg-home-pg "$USG_HOME_PG" || exit 2
    nas_event "29af NAS A starts nas-shared" "$ACCT_NAS_A" Start nas-shared 0
    nas_event "29af NAS B starts nas-shared" "$ACCT_NAS_B" Start nas-shared 0
    nas_event "29af NAS A stops nas-shared" "$ACCT_NAS_A" Stop nas-shared 0
    nas_event "29ah NAS A's Start of the stopped nas-shared arrives 30 s late" "$ACCT_NAS_A" Start nas-shared 30
    nas_event "29ag NAS A started nas-old 120 s ago" "$ACCT_NAS_A" Start nas-old 120
    nas_event "29ag NAS A starts nas-new" "$ACCT_NAS_A" Start nas-new 0
    nas_event "29ag NAS A's Accounting-On arrives 60 s late" "$ACCT_NAS_A" Accounting-On nas-boot 60
    nas_event "29ai NAS C starts nas-off" "$ACCT_NAS_C" Start nas-off 0
    nas_event "29ai NAS C's Accounting-Off" "$ACCT_NAS_C" Accounting-Off nas-boot 0
}

case $MODE in
    up) up_checks ;;
    acct-refused) acct_refused_checks ;;
    acct-recovered) acct_recovered_checks ;;
    acct-nas) acct_nas_checks ;;
    outage) outage_checks ;;
    *) echo "usage: backend-tests.sh up|acct-refused|acct-recovered|acct-nas|outage" >&2; exit 2 ;;
esac

section "result"
if [ "$failures" -eq 0 ]; then
    echo "ALL BACKEND CHECKS PASSED ($MODE)"
else
    echo "$failures BACKEND CHECK(S) FAILED ($MODE)"
    for f in "$LOGDIR"/*.log; do echo "----- $f (tail)"; tail -30 "$f"; done
fi
exit "$failures"
