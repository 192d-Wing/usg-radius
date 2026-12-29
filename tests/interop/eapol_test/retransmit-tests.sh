#!/bin/bash
# Scenario 15, run by run-tests.sh: a NAS retransmission of an Access-Request
# gets the cached reply (RFC 5080 §2.2.2). radclient and eapol_test never
# resend a request that was answered, so this NAS is bash itself: it builds
# and signs each Access-Request (openssl for MD5 / HMAC-MD5) and sends it
# twice from one /dev/udp socket, a true retransmission (same source port,
# RADIUS Identifier, Request Authenticator and bytes). Also: EAP-Responses of the
# wrong Type after the method began (RFC 3748 §2.1, §4.1), alone and beside a login
# of eapol_test. Prints PASS/FAIL lines like run-tests.sh and exits with the number of
# failed checks.
set -u

SERVER=${USG_HOME:-10.77.0.30}
SECRET=${NAS_USGHOME_SECRET:-nas-usghome-secret-3}
USER_NAME=teapuser@usg.test
NAS_ID=interop-nas
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

failures=0
pass() { printf 'PASS  %s\n' "$*"; }
fail() { printf 'FAIL  %s\n' "$*"; failures=$((failures + 1)); }
check() { # check <description> <command...>
    desc=$1; shift
    if "$@" >/dev/null 2>&1; then pass "$desc"; else fail "$desc"; fi
}

# hex, attr, random_hex, access_request, send_twice, find_attr,
# response_auth_ok, message_auth_ok, same_reply, code_is (rawnas.sh, installed
# next to this script).
# shellcheck source=rawnas.sh
. "$(dirname "$0")/rawnas.sh"

common=$(attr 1 "$(hex "$USER_NAME")")$(attr 32 "$(hex "$NAS_ID")")

# 1) EAP-Response/Identity (Identifier 7): starts a conversation. The reply
#    is an Access-Challenge with a fresh random State, so an identical second
#    reply can only be the cached one, not a second processing.
eap_identity=$(printf '0207%04x01%s' $((5 + ${#USER_NAME})) "$(hex "$USER_NAME")")
auth1=$(random_hex 16)
send_twice "$(access_request 90 "$auth1" "$common$(attr 79 "$eap_identity")")" identity
r1=$(cat "$WORK/identity.1")
state=$(find_attr "$r1" 18 || true)
eap=$(find_attr "$r1" 4f || true)
check "Identity Response: Access-Challenge" code_is identity 0b
check "Access-Challenge Response Authenticator verifies (RFC 2865 3)" response_auth_ok "$r1" "$auth1"
check "Access-Challenge Message-Authenticator verifies (RFC 3579 3.2)" message_auth_ok "$r1" "$auth1"
check "State is 16 octets (opaque CSPRNG value, not the User-Name)" sh -c "[ ${#state} -eq 32 ] && ! printf '%s' '$state' | grep -q '$(hex teapuser)'"
check "retransmitted Identity Response: the identical Access-Challenge, same random State (RFC 5080 2.2.2)" same_reply identity

# 2) EAP-Nak (RFC 3748 §5.3.1) offering no method, answering the outstanding
#    Request: the conversation ends in Access-Reject + EAP-Failure. Its
#    retransmission must get that final reply again, not a reject for a
#    conversation that no longer exists.
eap_id=${eap:2:2}
auth2=$(random_hex 16)
send_twice "$(access_request 91 "$auth2" "$common$(attr 24 "$state")$(attr 79 "02${eap_id}00060300")")" nak
r2=$(cat "$WORK/nak.1")
check "Nak answering the outstanding Request ends the conversation: Access-Reject" code_is nak 03
check "Access-Reject carries EAP-Failure with the Nak's Identifier (RFC 3579 2.6.3)" \
    sh -c "[ '$(find_attr "$r2" 4f || true)' = '04${eap_id}0004' ]"
check "Access-Reject Response Authenticator verifies" response_auth_ok "$r2" "$auth2"
check "Access-Reject Message-Authenticator verifies (RFC 3579 3.2)" message_auth_ok "$r2" "$auth2"
check "retransmitted final Access-Request: the identical Access-Reject (RFC 5080 2.2.2)" same_reply nak

# 3) An EAP-Response of the wrong Type after EAP-TEAP began (RFC 3748 §2.1, §4.1)
#    is ignored, five times: Access-Challenge with the same State, the same
#    EAP-Request and Error-Cause 202 (RFC 3579 §2.2). The sixth ends the
#    conversation. Four are Naks, the third is an Identity.
#    Response data 37 c1 00000040 16030100: EAP-TEAP, L and M, version 1, the
#    first 4 of 64 octets. The server acknowledges it: the method has begun.
wrong_type_ignored() { # wrong_type_ignored <label> <reply hex> <request authenticator hex> <State hex> <EAP-Request hex>
    local label=$1 reply=$2 auth=$3 state=$4 request=$5
    check "$label: Access-Challenge, not a reject" [ "${reply:0:2}" = 0b ]
    check "$label: Error-Cause 202 (RFC 3579 2.2)" [ "$(find_attr "$reply" 65 || true)" = 000000ca ]
    check "$label: the same EAP-Request, same Identifier" sh -c "[ -n '$request' ] && [ '$(eap_packet "$reply")' = '$request' ]"
    check "$label: the same State" sh -c "[ -n '$state' ] && [ '$(find_attr "$reply" 18 || true)' = '$state' ]"
    check "$label: both authenticators of the reply verify" eval 'response_auth_ok "$reply" "$auth" && message_auth_ok "$reply" "$auth"'
}
send_twice "$(access_request 92 "$(random_hex 16)" "$common$(attr 79 "$eap_identity")")" begin
state=$(find_attr "$(cat "$WORK/begin.1")" 18 || true)
eap=$(find_attr "$(cat "$WORK/begin.1")" 4f || true)
check "control: the home server proposes EAP-TEAP" [ "${eap:8:2}" = 37 ]
send_twice "$(access_request 93 "$(random_hex 16)" "$common$(attr 24 "$state")$(attr 79 "02${eap:2:2}000d37c10000004016030100")")" fragment
outstanding=$(find_attr "$(cat "$WORK/fragment.1")" 4f || true)
eap_id=${outstanding:2:2}
check "control: the first fragment of the peer is acknowledged, EAP-TEAP has begun" code_is fragment 0b
for n in 1 2 3 4 5; do
    auth3=$(random_hex 16)
    data=030d what="late Nak"
    if [ "$n" -eq 3 ]; then data=0161 what="late Identity"; fi
    send_twice "$(access_request $((93 + n)) "$auth3" "$common$(attr 24 "$state")$(attr 79 "02${eap_id}0006$data")")" "late$n"
    wrong_type_ignored "$what (wrong Type $n of 5)" "$(cat "$WORK/late$n.1")" "$auth3" "$state" "$outstanding"
    check "$what (wrong Type $n of 5): a retransmission gets the identical reply" same_reply "late$n"
done
send_twice "$(access_request 99 "$(random_hex 16)" "$common$(attr 24 "$state")$(attr 79 "02${eap_id}0006030d")")" late6
check "the sixth wrong Type ends the conversation: Access-Reject" code_is late6 03
check "it carries EAP-Failure with the outstanding Identifier" [ "$(find_attr "$(cat "$WORK/late6.1")" 4f || true)" = "04${eap_id}0004" ]

# 4) The same beside a genuine login: nak-relay.pl stands between eapol_test and
#    the server and, once EAP-TLS has begun, sends a forged Nak with the same State
#    and Identifier before each Response of the peer. The login must still succeed.
#    The peer sends three such Responses over TLS 1.3: its certificate flight and the
#    acknowledgements of the session ticket and of the commitment message (RFC 9190
#    §2.1.1, §2.5).
LOGDIR=${LOGDIR:-/tmp/interop}; mkdir -p "$LOGDIR"
LOG=$LOGDIR/eap-tls-forged-nak.log
nak-relay.pl 11812 "$SERVER" "$SECRET" "$WORK" &
relay=$!
i=0
until [ -e "$WORK/relay.ready" ] || [ "$i" -ge 50 ]; do sleep 0.1; i=$((i + 1)); done
eapol_test -c /etc/eapol_test/eap-tls-usg.conf -a 127.0.0.1 -p 11812 -s "$SECRET" -r 0 -t 15 -e >"$LOG" 2>&1
rc=$?
kill "$relay" 2>/dev/null
wait "$relay" 2>/dev/null
forged=$(find "$WORK" -name 'forged.*.reply' | wc -l)
check "control: a forged Nak was sent before three Responses of the genuine peer ($((forged)))" [ "$((forged))" -eq 3 ]
for n in 1 2; do
    wrong_type_ignored "forged Nak $n beside a login" "$(cat "$WORK/forged.$n.reply")" "$(cat "$WORK/forged.$n.auth")" \
        "$(cat "$WORK/forged.$n.state")" "$(cat "$WORK/forged.$n.outstanding")"
done
check "wrong EAP type after commitment is silently discarded (RFC 9190 2.5)" [ ! -s "$WORK/forged.3.reply" ]
check "the genuine login still succeeds: eapol_test exit status 0 and SUCCESS (rc=$rc)" sh -c "[ $rc -eq 0 ] && grep -qx SUCCESS '$LOG'"
check "its MS-MPPE keys match the supplicant MSK" grep -q 'MPPE keys OK: 1  mismatch: 0' "$LOG"

exit "$failures"
