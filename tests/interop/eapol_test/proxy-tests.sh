#!/bin/bash
# Scenarios 32 to 34 and 39 to 43, run by run-tests.sh: what radclient cannot show about the
# proxy. Two NAS sockets use the same RADIUS Identifier at the same time, over
# UDP (32) and RadSec (33) towards FreeRADIUS, and a User-Password that is not
# UTF-8 is re-keyed (34). A NAS that sends no Message-Authenticator (39), which
# radclient always adds. A home server that never answers (40). A NAS that must
# send one (41, without the proxy). A NAS that retransmits because it lost the
# proxy's answer (42). A home server that never answers beside one that does, and
# EAP in a round-robin pool (43). The packets are built by hand (rawnas.sh), the
# EAP-TLS logins of 43 are eapol_test's. Prints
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
heading() { local title=$1; printf '\n== %s ==\n' "$title"; }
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
read_reply() { timeout "${1:-5}" dd bs=4096 count=1 status=none | od -An -tx1 -v | tr -d ' \n'; }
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

heading "32. Two NASes with the same Identifier at once -> usg-radius proxy -> FreeRADIUS over UDP (RFC 2865 3)"
twins papuser@freeradius.test udp

heading "33. The same over one RadSec connection (RFC 6613 2.6.5)"
twins papuser@radsec.test radsec

heading "34. User-Password that is not UTF-8, two blocks -> usg-radius proxy -> FreeRADIUS (RFC 2865 5.2: octets)"
# "n" E9 "t-" FF "utf8-0123456789", as in freeradius/authorize.
auth=$(random_hex 16)
send_twice "$(pap 78 "$auth" octets@freeradius.test "6ee9742dff$(hex 'utf8-0123456789')" octets-nas)" octets
check "FreeRADIUS accepts the re-keyed octets" code_is octets 02
check "the reply verifies" verified "$(cat "$WORK/octets.1")" "$auth"

# FreeRADIUS drops a request without the attribute
# (require_message_authenticator = yes in clients.conf), and the proxy drops a
# reply without it, so an answer shows it was there on both legs.
heading "39. PAP without Message-Authenticator -> usg-radius proxy -> FreeRADIUS and usg-radius over UDP (RFC 3579 3.2, CVE-2024-3596)"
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

# usg-home's accounting port answers the proxy's Status-Server probes, so the
# home server stays up, and discards Access-Requests without an answer.
# proxy.json sets no proxy_timeout and no retry block, so these are the default
# timers: the proxy gives up after proxy_timeout (5 s) three times, each noticed
# up to retry_interval (1 s) later, so after 15 to 18 s. Both requests wait at
# the same time.
heading "40. EAP and PAP -> usg-radius proxy -> a home server that never answers (RFC 3579 2.6.3)"
lacks() { # <reply hex> <type hex>
    local reply=$1 type=$2
    [[ -n "$reply" ]] && ! find_attr "$reply" "$type"
}
eap_attr_is() { # <reply hex> <EAP packet hex>
    local reply=$1 eap=$2
    [[ "$(find_attr "$reply" 4f)" == "$eap" ]]
}
only_answer() { # <first reply> <second reply>
    local first=$1 second=$2
    [[ -n "$first" && -z "$second" ]]
}
now_ms() { local us=${EPOCHREALTIME/[.,]/}; printf '%s' $((us / 1000)); }
between() { # <value> <at least> <less than>
    local value=$1 low=$2 high=$3
    [[ "$value" -ge "$low" && "$value" -lt "$high" ]]
}
eap_auth=$(random_hex 16); pap_auth=$(random_hex 16)
# EAP-Response/Identity "a@silent.test", EAP Identifier 0x77, split so that the
# Identifier is in the second EAP-Message.
eap_user=$(hex a@silent.test)
unhex "$(access_request 80 "$eap_auth" \
    "$(attr 1 "$eap_user")$(attr 79 02)$(attr 79 "77001201$eap_user")$(attr 32 "$(hex silent-eap)")")" >"$WORK/a.req"
unhex "$(pap 81 "$pap_auth" b@silent.test "$WRONG" silent-pap)" >"$WORK/b.req"
exec 3<>"/dev/udp/$SERVER/1812" 4<>"/dev/udp/$SERVER/1812"
eap_sent=$(now_ms)
dd if="$WORK/a.req" bs=4096 count=1 status=none >&3
dd if="$WORK/b.req" bs=4096 count=1 status=none >&4
eap_reply=$(read_reply 25 <&3); eap_waited=$(($(now_ms) - eap_sent))
pap_reply=$(read_reply 25 <&4)
eap_second=$(read_reply 3 <&3); pap_second=$(read_reply 1 <&4)
exec 3<&- 4<&-
check "EAP: the proxy answers with Access-Reject" reply_is "$eap_reply" 0350
check "EAP: the default timers take 15 to 18 s (1 s and 2 s of tolerance; took $eap_waited ms)" between "$eap_waited" 14000 20000
check "EAP: both authenticators of the reject verify" verified "$eap_reply" "$eap_auth"
check "EAP: it carries EAP-Failure with the Identifier of the EAP-Response" eap_attr_is "$eap_reply" 04770004
check "EAP: no Reply-Message beside it (RFC 3579 2.6.5)" lacks "$eap_reply" 12
check "EAP: it is the only answer" only_answer "$eap_reply" "$eap_second"
check "PAP: the proxy answers with Access-Reject" reply_is "$pap_reply" 0351
check "PAP: both authenticators of the reject verify" verified "$pap_reply" "$pap_auth"
check "PAP: no EAP-Message" lacks "$pap_reply" 4f
check "PAP: it is the only answer" only_answer "$pap_reply" "$pap_second"

# The client entry of this NAS has require_message_authenticator. The two
# requests differ only in the Identifier, the Request Authenticator, the
# attribute, and what follows from them (Length, the hidden User-Password), so
# the Access-Accept rules out every other cause of the silence. run.sh checks
# the reason in the server's log.
heading "41. PAP from a client that must send a Message-Authenticator, without and with it -> usg-radius (RFC 5080 2.2.2, CVE-2024-3596)"
SERVER=${USG_HOME_POLICY_PAP:-10.77.0.41}
SECRET=${NAS_USGHOME_SECRET:-nas-usghome-secret-3}
required_attrs() { # <request authenticator hex>
    local auth=$1
    printf '%s' "$(attr 1 "$(hex policyuser@pap.test)")$(user_password "$auth" "$(hex "$POLICY_USER_PASSWORD")")$(attr 32 "$(hex required-nas)")$(attr 30 "$(hex staff)")"
}
auth=$(random_hex 16)
attrs=$(required_attrs "$auth")
send_twice "$(printf '0152%04x%s%s' $((20 + ${#attrs} / 2)) "$auth" "$attrs")" required-unsigned
check "without Message-Authenticator: no reply" no_reply required-unsigned
auth=$(random_hex 16)
send_twice "$(access_request 83 "$auth" "$(required_attrs "$auth")")" required-signed
check "with Message-Authenticator: Access-Accept" code_is required-signed 02
check "both authenticators of the reply verify" verified "$(cat "$WORK/required-signed.1")" "$auth"

# Each request is sent twice from one socket. The second answer must be the
# first one again, and not come from asking the home server again: another
# Access-Challenge would have another random State (42a), run.sh counts the
# requests FreeRADIUS got (42b, 42c), and a second timeout takes at least 15 s,
# more than the 3 s that send_twice waits (42d).
heading "42. A NAS that lost the proxy's answer -> usg-radius proxy -> usg-radius and FreeRADIUS over UDP (RFC 5080 2.2.2)"
SERVER=${PROXY:-10.77.0.20}
SECRET=${NAS_PROXY_SECRET:-nas-proxy-secret-1}
answered_twice() { # <name> <request authenticator hex> <code hex> <code name>
    local name=$1 auth=$2 code=$3 code_name=$4
    check "$name: $code_name" code_is "$name" "$code"
    check "$name: both authenticators of the reply verify" verified "$(cat "$WORK/$name.1")" "$auth"
    check "$name: the retransmission gets the identical reply" same_reply "$name"
}
auth=$(random_hex 16)
# EAP-Response/Identity, EAP Identifier 0x42.
eap_user=$(hex teapuser@usg.test)
eap_identity=$(printf '0242%04x01%s' $((5 + ${#eap_user} / 2)) "$eap_user")
send_twice "$(access_request 84 "$auth" \
    "$(attr 1 "$eap_user")$(attr 79 "$eap_identity")$(attr 32 "$(hex replay-challenge)")")" replay-challenge
answered_twice replay-challenge "$auth" 0b "Access-Challenge from the home server (42a)"
auth=$(random_hex 16)
send_twice "$(pap 85 "$auth" papuser@freeradius.test "$GOOD" replay-accept)" replay-accept
answered_twice replay-accept "$auth" 02 "Access-Accept from the home server (42b)"
auth=$(random_hex 16)
send_twice "$(pap 86 "$auth" papuser@freeradius.test "$WRONG" replay-reject)" replay-reject
answered_twice replay-reject "$auth" 03 "Access-Reject from the home server (42c)"
auth=$(random_hex 16)
send_twice "$(pap 87 "$auth" c@silent.test "$WRONG" replay-timeout)" replay-timeout 1812 25
answered_twice replay-timeout "$auth" 03 "the proxy's own Access-Reject (42d)"

# In the pools of 43a to 43c the first server is the silent port of scenario 40
# and the second one FreeRADIUS. The login goes to the first one at 0 s and again
# at the first timeout, and to FreeRADIUS at the second, after 10 to 12 s (default
# timers). The two have different secrets, so an Access-Accept shows that the proxy
# re-keyed the User-Password and signed the request again. run.sh checks in the
# logs which server got what.
heading "43. The first home server of a pool never answers -> usg-radius proxy -> FreeRADIUS (failover; RFC 2865 2 and 2.3, RFC 6613 2.6.1)"
LOGDIR=${LOGDIR:-/tmp/interop}; mkdir -p "$LOGDIR"
udp_auth=$(random_hex 16); radsec_auth=$(random_hex 16)
unhex "$(pap 88 "$udp_auth" papuser@failover.test "$GOOD" failover-udp)" >"$WORK/a.req"
unhex "$(pap 89 "$radsec_auth" papuser@failover-radsec.test "$GOOD" failover-radsec)" >"$WORK/b.req"
exec 3<>"/dev/udp/$SERVER/1812" 4<>"/dev/udp/$SERVER/1812"
sent=$(now_ms)
dd if="$WORK/a.req" bs=4096 count=1 status=none >&3
dd if="$WORK/b.req" bs=4096 count=1 status=none >&4
# Each reply is read as it comes, so that both times are right.
{ read_reply 25 <&4 >"$WORK/b.reply"; now_ms >"$WORK/b.time"; } &
udp_reply=$(read_reply 25 <&3); udp_waited=$(($(now_ms) - sent))
wait "$!"
radsec_reply=$(cat "$WORK/b.reply"); radsec_waited=$(($(cat "$WORK/b.time") - sent))
udp_second=$(read_reply 8 <&3); radsec_second=$(read_reply 1 <&4)
exec 3<&- 4<&-
failed_over() { # <label> <reply> <code and Identifier hex> <request authenticator> <ms> <second reply> <Reply-Message>
    local label=$1 reply=$2 code_id=$3 auth=$4 waited=$5 second=$6 message=$7
    check "$label: Access-Accept" reply_is "$reply" "$code_id"
    check "$label: after the second timeout, 10 to 12 s (1 s and 2 s of tolerance; took $waited ms)" between "$waited" 9000 14000
    check "$label: both authenticators of the reply verify" verified "$reply" "$auth"
    check "$label: it is FreeRADIUS's (its Reply-Message)" [ "$(find_attr "$reply" 12)" = "$(hex "$message")" ]
    check "$label: it is the only answer, also when the reject would be due" only_answer "$reply" "$second"
}
failed_over "43a, PAP to UDP" "$udp_reply" 0258 "$udp_auth" "$udp_waited" "$udp_second" "PAP after a failover OK"
failed_over "43c, PAP to RadSec" "$radsec_reply" 0259 "$radsec_auth" "$radsec_waited" "$radsec_second" "PAP after a failover to RadSec OK"

eap_tls() { # <config> <log>: exit status of eapol_test
    local config=$1 log=$2
    eapol_test -c "/etc/eapol_test/$config" -a "$SERVER" -p 1812 -s "$SECRET" -r 0 -t 30 -e >"$log" 2>&1
}
keys_match() { local log=$1; grep -q 'MPPE keys OK: 1  mismatch: 0' "$log"; }
log=$LOGDIR/eap-tls-failover.log
sent=$(now_ms)
eap_tls eap-tls-failover.conf "$log"; rc=$?
waited=$(($(now_ms) - sent))
check "43b, EAP-TLS: eapol_test exit status 0 (rc=$rc)" [ "$rc" -eq 0 ]
check "43b, EAP-TLS: eapol_test printed SUCCESS" grep -qx SUCCESS "$log"
check "43b, EAP-TLS: MS-MPPE keys match the supplicant MSK" keys_match "$log"
check "43b, EAP-TLS: only its first request waited (10 to 12 s for the login, 1 s and 2 s of tolerance; took $waited ms)" between "$waited" 9000 14000

# Each login has several rounds. A round at the other server ends it: that one
# does not know the State. The logins start at each server in turn.
heading "43d. EAP-TLS -> usg-radius proxy -> a round_robin pool of FreeRADIUS and usg-radius (RFC 2865 5.24: State)"
for n in 1 2 3 4; do
    log=$LOGDIR/eap-tls-roundrobin-$n.log
    eap_tls eap-tls-roundrobin.conf "$log"; rc=$?
    check "43d, login $n: eapol_test exit status 0 and SUCCESS (rc=$rc)" sh -c "[ $rc -eq 0 ] && grep -qx SUCCESS '$log'"
    check "43d, login $n: MS-MPPE keys match the supplicant MSK" keys_match "$log"
done
logins_at() { # <server certificate CN>: number of 43d logins that saw it
    local cn=$1
    grep -lE "EAP-PEER-CERT depth=0 .*CN=$cn'" "$LOGDIR"/eap-tls-roundrobin-[1-4].log | wc -l
}
at_freeradius=$(logins_at freeradius); at_usg=$(logins_at usg-home)
check "43d: two logins at each server (FreeRADIUS $((at_freeradius)), usg-radius $((at_usg)))" \
    [ "$((at_freeradius)),$((at_usg))" = 2,2 ]

exit "$failures"
