#!/bin/bash
# Scenarios 32 to 34, 39 and 40, run by run-tests.sh: what radclient cannot show about the
# proxy. Two NAS sockets use the same RADIUS Identifier at the same time, over
# UDP (32) and RadSec (33) towards FreeRADIUS, and a User-Password that is not
# UTF-8 is re-keyed (34). A NAS that sends no Message-Authenticator (39), which
# radclient always adds, and one that must send it (40, without the proxy). The packets are built by hand (rawnas.sh). Prints
# PASS/FAIL lines like run-tests.sh and exits with the number of failed checks.
#
# FreeRADIUS holds an Access-Reject back for reject_delay (1 s by default), so
# the first request, with a wrong password, is still in progress there when the
# second one arrives. Under one shared Identifier FreeRADIUS would call that a
# conflicting packet over UDP, give up on the first and answer only the second.
set -u
[[ -n "${POLICY_USER_PASSWORD:-}" ]] || { echo "ERROR: POLICY_USER_PASSWORD is not set" >&2; exit 2; }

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

printf '\n== %s ==\n' "32. Two NASes with the same Identifier at once -> usg-radius proxy -> FreeRADIUS over UDP (RFC 2865 3)"
twins papuser@freeradius.test udp

printf '\n== %s ==\n' "33. The same over one RadSec connection (RFC 6613 2.6.5)"
twins papuser@radsec.test radsec

printf '\n== %s ==\n' "34. User-Password that is not UTF-8, two blocks -> usg-radius proxy -> FreeRADIUS (RFC 2865 5.2: octets)"
# "n" E9 "t-" FF "utf8-0123456789", as in freeradius/authorize.
auth=$(random_hex 16)
send_twice "$(pap 78 "$auth" octets@freeradius.test "6ee9742dff$(hex 'utf8-0123456789')" octets-nas)" octets
check "FreeRADIUS accepts the re-keyed octets" code_is octets 02
check "the reply verifies" verified "$(cat "$WORK/octets.1")" "$auth"

# FreeRADIUS drops a request without the attribute
# (require_message_authenticator = yes in clients.conf), and the proxy drops a
# reply without it, so an answer shows it was there on both legs.
printf '\n== %s ==\n' "39. PAP without Message-Authenticator -> usg-radius proxy -> FreeRADIUS and usg-radius over UDP (RFC 3579 3.2, CVE-2024-3596)"
# The usg-radius home server has no eap block: one that has would start an EAP
# conversation, whose replies are not the PAP case. Its policy wants a
# Called-Station-Id.
unsigned_pap() { # <name> <user> <password hex>
    local name=$1 user=$2 password=$3 auth attrs reply
    auth=$(random_hex 16)
    attrs="$(attr 1 "$(hex "$user")")$(user_password "$auth" "$password")$(attr 32 "$(hex unsigned-nas)")$(attr 30 "$(hex staff)")"
    send_twice "$(printf '014f%04x%s%s' $((20 + ${#attrs} / 2)) "$auth" "$attrs")" "$name"
    reply=$(cat "$WORK/$name.1")
    check "$name: Access-Accept" code_is "$name" 02
    check "$name: both authenticators of the reply verify" verified "$reply" "$auth"
    check "$name: Message-Authenticator is the first attribute" [ "${reply:40:4}" = 5012 ]
}
unsigned_pap freeradius papuser@freeradius.test "$GOOD"
unsigned_pap usg-home-pap policyuser@pap.test "$(hex "$POLICY_USER_PASSWORD")"

# The client entry of this NAS has require_message_authenticator. The two
# requests differ only in the Identifier, the Request Authenticator, the
# attribute, and what follows from them (Length, the hidden User-Password), so
# the Access-Accept rules out every other cause of the silence. run.sh checks
# the reason in the server's log.
printf '\n== %s ==\n' "40. PAP from a client that must send a Message-Authenticator, without and with it -> usg-radius (RFC 5080 2.2.2, CVE-2024-3596)"
SERVER=${USG_HOME_POLICY_PAP:-10.77.0.41}
SECRET=${NAS_USGHOME_SECRET:-nas-usghome-secret-3}
required_attrs() { # <request authenticator hex>
    printf '%s' "$(attr 1 "$(hex policyuser@pap.test)")$(user_password "$1" "$(hex "$POLICY_USER_PASSWORD")")$(attr 32 "$(hex required-nas)")$(attr 30 "$(hex staff)")"
}
auth=$(random_hex 16)
attrs=$(required_attrs "$auth")
send_twice "$(printf '0150%04x%s%s' $((20 + ${#attrs} / 2)) "$auth" "$attrs")" required-unsigned
check "without Message-Authenticator: no reply" no_reply required-unsigned
auth=$(random_hex 16)
send_twice "$(access_request 81 "$auth" "$(required_attrs "$auth")")" required-signed
check "with Message-Authenticator: Access-Accept" code_is required-signed 02
check "both authenticators of the reply verify" verified "$(cat "$WORK/required-signed.1")" "$auth"

exit "$failures"
