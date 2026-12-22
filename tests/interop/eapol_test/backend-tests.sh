#!/bin/sh
# Runs inside the `nas` container for the authentication backend scenarios:
# radclient PAP and CHAP against usg-home-ldap (auth_backend ldap, scenario
# 25) and usg-home-pg (auth_backend postgres, scenario 26).
#
#   backend-tests.sh up       # directory and database running (25, 26)
#   backend-tests.sh outage   # after run.sh stopped both (28): Reject, never Accept, never silence
#
# The users' passwords come from the environment (run.sh generates them per
# run). Exit status 0 only if every check passed.
set -u

MODE=${1:-up}
USG_HOME_LDAP=${USG_HOME_LDAP:-10.77.0.33}
USG_HOME_PG=${USG_HOME_PG:-10.77.0.34}
NAS_BACKEND_SECRET=${NAS_BACKEND_SECRET:-nas-backend-secret-5}
LDAP_USER=ldapuser
PG_USER=pguser
LOGDIR=${LOGDIR:-/tmp/interop-backends}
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
}

case $MODE in
    up) up_checks ;;
    outage) outage_checks ;;
    *) echo "usage: backend-tests.sh up|outage" >&2; exit 2 ;;
esac

section "result"
if [ "$failures" -eq 0 ]; then
    echo "ALL BACKEND CHECKS PASSED ($MODE)"
else
    echo "$failures BACKEND CHECK(S) FAILED ($MODE)"
    for f in "$LOGDIR"/*.log; do echo "----- $f (tail)"; tail -30 "$f"; done
fi
exit "$failures"
