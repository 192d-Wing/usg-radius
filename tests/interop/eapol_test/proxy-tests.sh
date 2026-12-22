#!/bin/bash
# Scenarios 31 to 33, run by run-tests.sh: what radclient cannot show about the
# proxy. Two NAS sockets use the same RADIUS Identifier at the same time, over
# UDP (31) and RadSec (32) towards FreeRADIUS, and a User-Password that is not
# UTF-8 is re-keyed (33). The packets are built by hand (rawnas.sh). Prints
# PASS/FAIL lines like run-tests.sh and exits with the number of failed checks.
#
# FreeRADIUS holds an Access-Reject back for reject_delay (1 s by default), so
# the first request, with a wrong password, is still in progress there when the
# second one arrives. Under one shared Identifier FreeRADIUS would call that a
# conflicting packet over UDP, give up on the first and answer only the second.
set -u

SERVER=${PROXY:-10.77.0.20}
SECRET=${NAS_PROXY_SECRET:-nas-proxy-secret-1}
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

failures=0
pass() { printf 'PASS  %s\n' "$*"; }
fail() { printf 'FAIL  %s\n' "$*"; failures=$((failures + 1)); }
check() { # check <description> <command...>
    local desc=$1; shift
    if "$@" >/dev/null 2>&1; then pass "$desc"; else fail "$desc"; fi
}

# shellcheck source=rawnas.sh
. "$(dirname "$0")/rawnas.sh"

# pap <id> <authenticator hex> <user> <password hex> <NAS-Identifier>
pap() {
    access_request "$1" "$2" \
        "$(attr 1 "$(hex "$3")")$(user_password "$2" "$4")$(attr 32 "$(hex "$5")")"
}
read_reply() { timeout 5 dd bs=4096 count=1 status=none | od -An -tx1 -v | tr -d ' \n'; }
reply_is() { [ "${1:0:4}" = "$2" ]; } # <reply hex> <code and Identifier hex>
verified() { response_auth_ok "$1" "$2" && message_auth_ok "$1" "$2"; }

GOOD=$(hex 'pap-password-123')
WRONG=$(hex 'wrong-password-1')

# twins <user> <label>: the same Identifier (0x4d) from two sockets.
twins() {
    local auth_a auth_b reply_a reply_b
    auth_a=$(random_hex 16); auth_b=$(random_hex 16)
    unhex "$(pap 77 "$auth_a" "$1" "$WRONG" "twin-$2-a")" >"$WORK/a.req"
    unhex "$(pap 77 "$auth_b" "$1" "$GOOD" "twin-$2-b")" >"$WORK/b.req"
    exec 3<>"/dev/udp/$SERVER/1812" 4<>"/dev/udp/$SERVER/1812"
    dd if="$WORK/a.req" bs=4096 count=1 status=none >&3
    sleep 0.2
    dd if="$WORK/b.req" bs=4096 count=1 status=none >&4
    reply_b=$(read_reply <&4)
    reply_a=$(read_reply <&3)
    exec 3<&- 4<&-
    check "$2: the second NAS gets Access-Accept under its own Identifier 77" reply_is "$reply_b" 024d
    check "$2: its Response Authenticator and Message-Authenticator verify" verified "$reply_b" "$auth_b"
    check "$2: the first NAS gets Access-Reject under its own Identifier 77" reply_is "$reply_a" 034d
    check "$2: its Response Authenticator and Message-Authenticator verify" verified "$reply_a" "$auth_a"
}

printf '\n== %s ==\n' "31. Two NASes with the same Identifier at once -> usg-radius proxy -> FreeRADIUS over UDP (RFC 2865 3)"
twins papuser@freeradius.test udp

printf '\n== %s ==\n' "32. The same over one RadSec connection (RFC 6613 2.6.5)"
twins papuser@radsec.test radsec

printf '\n== %s ==\n' "33. User-Password that is not UTF-8, two blocks -> usg-radius proxy -> FreeRADIUS (RFC 2865 5.2: octets)"
# "n" E9 "t-" FF "utf8-0123456789", as in freeradius/authorize.
auth=$(random_hex 16)
send_twice "$(pap 78 "$auth" octets@freeradius.test "6ee9742dff$(hex 'utf8-0123456789')" octets-nas)" octets
check "FreeRADIUS accepts the re-keyed octets" code_is octets 02
check "the reply verifies" verified "$(cat "$WORK/octets.1")" "$auth"

exit "$failures"
