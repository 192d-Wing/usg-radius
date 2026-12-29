#!/bin/bash
# Scenario 44, run by run-tests.sh: an Access-Request that is authentic but cannot
# be accepted, whatever its credentials, gets an Access-Reject without a reason
# (RFC 2865 4.1, 4.3); one that is not authentic gets nothing; a Status-Server is
# answered whatever else it carries (RFC 5997 3). A server with an eap block refuses
# PAP (44g), and the proxy a request with two CHAP-Challenges (44h). radclient sends what it can; it
# always adds a Message-Authenticator and builds CHAP-Password itself, so the rest
# is built by hand (rawnas.sh) and openssl verifies the replies. Prints PASS/FAIL
# lines like run-tests.sh and exits with the number of failed checks.
set -u

PROXY=${PROXY:-10.77.0.20}
NAS_PROXY_SECRET=${NAS_PROXY_SECRET:-nas-proxy-secret-1}
USG_HOME=${USG_HOME:-10.77.0.30}
USG_HOME_POLICY_PAP=${USG_HOME_POLICY_PAP:-10.77.0.41}
NAS_USGHOME_SECRET=${NAS_USGHOME_SECRET:-nas-usghome-secret-3}
LOGDIR=${LOGDIR:-/tmp/interop}; mkdir -p "$LOGDIR"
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

verified() { response_auth_ok "$1" "$2" && message_auth_ok "$1" "$2"; }
# Every attribute type of a reply, in order, in hex.
attr_types() { # attr_types <reply hex>
    local r=$1 i=40 types=''
    while [ "$i" -lt "${#r}" ]; do
        types+="${r:$i:2} "
        i=$((i + 16#${r:$((i + 2)):2} * 2))
    done
    printf '%s' "${types% }"
}
# The refusal has a Message-Authenticator and <other attribute types>, no
# Reply-Message or anything else that names a reason, and a retransmission gets
# the same octets.
refused() { # refused <name> <request authenticator hex> <attribute types>
    local name=$1 auth=$2 types=$3 reply
    reply=$(cat "$WORK/$name.1")
    check "$name: Access-Reject" code_is "$name" 03
    check "$name: both authenticators of the reply verify" verified "$reply" "$auth"
    check "$name: its attributes are $types, so it gives no reason" [ "$(attr_types "$reply")" = "$types" ]
    check "$name: the retransmission gets the identical reply" same_reply "$name"
}

GOOD=$(hex 'pap-password-123')
INVALID_SERVICE_TYPE=$(int_attr 6 17) # RFC 2865 5.6 ends at 13 (this server's strict mode)

heading "44a. Service-Type 17 for a realm of FreeRADIUS -> usg-radius proxy (refused by the proxy, not forwarded; RFC 2865 4.3)"
SERVER=$PROXY SECRET=$NAS_PROXY_SECRET
pap_attrs() { # pap_attrs <request authenticator hex> <NAS-Identifier>
    printf '%s' "$(attr 1 "$(hex papuser@freeradius.test)")$(user_password "$1" "$GOOD")$(attr 32 "$(hex "$2")")"
}
auth=$(random_hex 16)
send_twice "$(access_request 100 "$auth" "$(pap_attrs "$auth" refused-nas)$INVALID_SERVICE_TYPE$(attr 33 aa)$(attr 33 bb)")" proxied
refused proxied "$auth" "50 21 21"
auth=$(random_hex 16)
send_twice "$(access_request 101 "$auth" "$(pap_attrs "$auth" refused-control)$(int_attr 6 2)")" proxied-control
check "control: the same login with Service-Type 2 is accepted" code_is proxied-control 02

heading "44b. CHAP-Password of 16 octets -> usg-radius (RFC 2865 5.3)"
# A NAS that must send a Message-Authenticator, to a server without EAP. With 17
# octets the CHAP response is checked and wrong: that reject is the one of a
# failed login, with its Reply-Message (12).
SERVER=$USG_HOME_POLICY_PAP SECRET=$NAS_USGHOME_SECRET
chap_attrs() { # chap_attrs <octets>
    printf '%s' "$(attr 1 "$(hex policyuser@pap.test)")$(attr 32 "$(hex refused-chap)")$(attr 30 "$(hex staff)")$(attr 3 "$(random_hex "$1")")"
}
auth=$(random_hex 16)
send_twice "$(access_request 102 "$auth" "$(chap_attrs 16)")" chap-16
refused chap-16 "$auth" "50"
auth=$(random_hex 16)
send_twice "$(access_request 103 "$auth" "$(chap_attrs 17)")" chap-17
check "control: with 17 octets it is a failed login, with a Reply-Message" \
    sh -c "[ '$(head -c 2 "$WORK/chap-17.1")' = 03 ] && [ -n '$(find_attr "$(cat "$WORK/chap-17.1")" 12)' ]"

heading "44c. State without credentials -> usg-radius (RFC 2865 4.1; without Message-Authenticator RFC 3579 3.3 Note 1)"
SERVER=$USG_HOME
state_only=$(attr 1 "$(hex teapuser@usg.test)")$(attr 32 "$(hex refused-state)")$(attr 24 0102)
auth=$(random_hex 16)
send_twice "$(access_request 104 "$auth" "$state_only")" state-only
refused state-only "$auth" "50"
auth=$(random_hex 16)
send_twice "$(printf '0169%04x%s%s' $((20 + ${#state_only} / 2)) "$auth" "$state_only")" state-unsigned
check "state-only without Message-Authenticator: no reply" no_reply state-unsigned

heading "44d. EAP with Service-Type 17 -> usg-radius (EAP-Failure in the reject, RFC 3579 2.6.3)"
eap_attrs=$(attr 1 "$(hex a)")$(attr 32 "$(hex refused-eap)")$(attr 79 "025a00060161")$INVALID_SERVICE_TYPE
auth=$(random_hex 16)
send_twice "$(access_request 106 "$auth" "$eap_attrs")" eap
refused eap "$auth" "50 4f"
check "eap: EAP-Failure with the Identifier of the EAP-Response" \
    [ "$(find_attr "$(cat "$WORK/eap.1")" 4f)" = 045a0004 ]
# The same request under another secret: the refusal must not be an oracle for it.
SECRET=not-the-secret
send_twice "$(access_request 107 "$(random_hex 16)" "$eap_attrs")" eap-wrong-secret
check "eap with a wrong Message-Authenticator: no reply" no_reply eap-wrong-secret

heading "44e. Status-Server with Service-Type 17 and a 1-octet NAS-Port -> usg-radius (answered, RFC 5997 3)"
SECRET=$NAS_USGHOME_SECRET
probe_attrs=$INVALID_SERVICE_TYPE$(attr 5 01)
auth=$(random_hex 16)
send_twice "$(access_request 108 "$auth" "$probe_attrs" 0c)" status
check "status: Access-Accept" code_is status 02
check "status: both authenticators of the reply verify" verified "$(cat "$WORK/status.1")" "$auth"
SECRET=not-the-secret
send_twice "$(access_request 109 "$(random_hex 16)" "$probe_attrs" 0c)" status-wrong-secret
check "status with a wrong Message-Authenticator: no reply" no_reply status-wrong-secret

heading "44f. The same with radclient, which verifies the replies itself"
rad() { # rad <name> <code> <attribute lines>
    local name=$1 code=$2 lines=$3
    printf '%s\nMessage-Authenticator = 0x00\n' "$lines" |
        radclient -x -t 3 -r 1 "$USG_HOME:1812" "$code" "$NAS_USGHOME_SECRET" >"$LOGDIR/refused-$name.log" 2>&1
    grep -E 'Received|No reply' "$LOGDIR/refused-$name.log" | sed 's/^/    /'
}
login='User-Name = "teapuser@usg.test"
NAS-Identifier = "refused-radclient"'
rad service-type auth "$login
User-Password = \"teap-password-456\"
Service-Type = 17"
check "Service-Type 17: Access-Reject received" grep -q 'Received Access-Reject' "$LOGDIR/refused-service-type.log"
rad state auth "$login
State = 0x0102"
check "State without credentials: Access-Reject received" grep -q 'Received Access-Reject' "$LOGDIR/refused-state.log"
rad status status 'Service-Type = 17'
check "Status-Server with Service-Type 17: Access-Accept received" \
    grep -q 'Received Access-Accept' "$LOGDIR/refused-status.log"

heading "44g. PAP and CHAP -> usg-radius with an eap block (PAP rejected, RFC 2865 2.2; CHAP verified)"
SERVER=$USG_HOME SECRET=$NAS_USGHOME_SECRET
eap_server_pap() { # eap_server_pap <name> <Identifier> <password> [more attributes, hex]
    local name=$1 identifier=$2 password=$3 more=${4:-} auth reply
    auth=$(random_hex 16)
    send_twice "$(access_request "$identifier" "$auth" "$(attr 1 "$(hex teapuser@usg.test)")$(user_password "$auth" "$(hex "$password")")$(attr 32 "$(hex pap-to-eap)")$more")" "$name"
    reply=$(cat "$WORK/$name.1")
    check "$name: Access-Reject, not a challenge" code_is "$name" 03
    check "$name: both authenticators of the reply verify" verified "$reply" "$auth"
    check "$name: no State and no EAP-Message" sh -c "[ -n '$reply' ] && [ -z '$(find_attr "$reply" 18 || true)' ] && [ -z '$(find_attr "$reply" 4f || true)' ]"
}
eap_server_pap pap-right 110 teap-password-456
eap_server_pap pap-wrong 111 not-the-password
eap_server_pap pap-state 112 teap-password-456 "$(attr 24 0102)"
rad chap auth 'User-Name = "teapuser@usg.test"
NAS-Identifier = "chap-to-eap"
CHAP-Password = "teap-password-456"'
check "control: CHAP with the right password: Access-Accept" grep -q 'Received Access-Accept' "$LOGDIR/refused-chap.log"
rad chap-wrong auth 'User-Name = "teapuser@usg.test"
NAS-Identifier = "chap-to-eap"
CHAP-Password = "not-the-password"'
check "control: CHAP with a wrong password: Access-Reject" grep -q 'Received Access-Reject' "$LOGDIR/refused-chap-wrong.log"

heading "44h. Two CHAP-Challenges -> usg-radius proxy (refused by the proxy, not forwarded; RFC 2865 5.44)"
# The response fits the first challenge, so a proxy that forwards the request lets
# the home server choose which one counts.
SERVER=$PROXY SECRET=$NAS_PROXY_SECRET
challenge=$(random_hex 16)
chap_login=$(attr 1 "$(hex papuser@freeradius.test)")$(chap_password 01 "$GOOD" "$challenge")$(attr 60 "$challenge")
auth=$(random_hex 16)
send_twice "$(access_request 113 "$auth" "$chap_login$(attr 60 "$(random_hex 16)")$(attr 32 "$(hex refused-challenges)")")" challenges
refused challenges "$auth" "50"
auth=$(random_hex 16)
send_twice "$(access_request 114 "$auth" "$chap_login$(attr 32 "$(hex one-challenge)")")" one-challenge
check "control: the same login with one CHAP-Challenge is accepted" code_is one-challenge 02

exit "$failures"
