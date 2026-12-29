#!/bin/bash
# Helpers for a hand-built RADIUS NAS, sourced by retransmit-tests.sh
# (scenario 15), proxy-tests.sh (scenarios 32 to 34 and 39 to 43), refusal-tests.sh
# (scenario 44) and backend-tests.sh (scenarios 29 and 30). radclient and
# eapol_test never resend a request that was answered and cannot put
# arbitrary octets in a string attribute, so these build, sign and send the
# packets themselves (openssl for MD5 / HMAC-MD5) over a bash /dev/udp
# socket.
#
# The sourcing script sets:
#   SERVER  the server's IP address
#   SECRET  the shared secret with that server
#   WORK    a private scratch directory for the request and reply files
# Secrets go on openssl's command line, visible in the process list:
# acceptable only for these throwaway interop secrets, never a pattern for a
# real one.

hex() { printf '%s' "$1" | od -An -tx1 -v | tr -d ' \n'; }
unhex() { printf '%b' "$(printf '%s' "$1" | sed 's/../\\x&/g')"; }
attr() { printf '%02x%02x%s' "$1" $((${#2} / 2 + 2)) "$2"; } # attr <type> <hex value>
int_attr() { attr "$1" "$(printf '%08x' "$2")"; }            # int_attr <type> <integer>: RFC 2865 5 "integer", 4 octets
ipv4_attr() { # ipv4_attr <type> <dotted quad>: RFC 2865 5 "address", 4 octets
    local a b c d
    IFS=. read -r a b c d <<<"$2"
    attr "$1" "$(printf '%02x%02x%02x%02x' "$a" "$b" "$c" "$d")"
}
random_hex() { od -An -tx1 -N"$1" /dev/urandom | tr -d ' \n'; }

# send_twice <packet hex> <name> [port] [first wait]: send the packet twice over one
# socket to $SERVER:<port> (default 1812), a true retransmission (same
# source port, Identifier, Request Authenticator and bytes), and store each
# reply's hex in $WORK/<name>.1 and $WORK/<name>.2 (empty when no reply came
# in time: <first wait> seconds, default 3, for the first and 3 for the second).
send_twice() {
    local packet=$1 name=$2 port=${3:-1812} seconds=${4:-3} n
    unhex "$packet" >"$WORK/$name.req"
    exec 3<>"/dev/udp/$SERVER/$port"
    for n in 1 2; do
        dd if="$WORK/$name.req" bs=4096 count=1 status=none >&3
        timeout "$seconds" dd bs=4096 count=1 status=none <&3 | od -An -tx1 -v | tr -d ' \n' >"$WORK/$name.$n"
        seconds=3
    done
    exec 3<&-
}

# find_attr <reply hex> <type hex>: value of the first such attribute.
find_attr() {
    local r=$1 i=40 t l
    while [ "$i" -lt "${#r}" ]; do
        t=${r:$i:2}; l=$((16#${r:$((i + 2)):2}))
        if [ "$t" = "$2" ]; then printf '%s' "${r:$((i + 4)):$((l * 2 - 4))}"; return 0; fi
        i=$((i + l * 2))
    done
    return 1
}

# eap_packet <reply hex>: its EAP packet, the values of all EAP-Message attributes
# joined (RFC 3579 §3.1).
eap_packet() {
    local r=$1 i=40 l
    while [ "$i" -lt "${#r}" ]; do
        l=$((16#${r:$((i + 2)):2}))
        if [ "${r:$i:2}" = 4f ]; then printf '%s' "${r:$((i + 4)):$((l * 2 - 4))}"; fi
        i=$((i + l * 2))
    done
}

# response_auth_ok <reply hex> <request authenticator hex>: RFC 2865 §3 /
# RFC 2866 §3 Response Authenticator =
# MD5(Code+ID+Length+RequestAuth+Attributes+Secret).
response_auth_ok() {
    local r=$1
    local want
    want=$({ unhex "${r:0:8}$2${r:40}"; printf '%s' "$SECRET"; } | openssl dgst -md5 | awk '{print $NF}')  # NOSONAR(S4790): RFC 2865 §3 / RFC 2866 §3 mandate MD5 for the Response Authenticator; interop test only
    [ "${r:8:32}" = "$want" ]
}

# access_request <id> <request authenticator hex> <attributes hex> [code hex]: an
# Access-Request, or a packet with the given code (0c: Status-Server, RFC 5997
# §3), whose last attribute is a Message-Authenticator (RFC 3579 §3.2)
# computed under $SECRET.
access_request() {
    local attrs
    attrs="$3$(attr 80 00000000000000000000000000000000)"
    local pkt
    pkt=$(printf '%s%02x%04x%s%s' "${4:-01}" "$1" $((20 + ${#attrs} / 2)) "$2" "$attrs")
    local mac
    mac=$(unhex "$pkt" | openssl dgst -md5 -mac HMAC -macopt "key:$SECRET" | awk '{print $NF}')
    printf '%s%s' "${pkt:0:$((${#pkt} - 32))}" "$mac"
}

# message_auth_ok <reply hex> <request authenticator hex>: RFC 3579 §3.2 /
# RFC 2869 §5.14: HMAC-MD5 under the secret over the reply with the Request
# Authenticator in the header and its Message-Authenticator value zeroed.
message_auth_ok() {
    local r=$1 i=40 t l mac=
    local zeroed=${r:0:8}$2
    while [ "$i" -lt "${#r}" ]; do
        t=${r:$i:2}; l=$((16#${r:$((i + 2)):2}))
        if [ "$t" = 50 ]; then
            mac=${r:$((i + 4)):32}
            zeroed+=${r:$i:4}00000000000000000000000000000000
        else
            zeroed+=${r:$i:$((l * 2))}
        fi
        i=$((i + l * 2))
    done
    [ -n "$mac" ] || return 1
    local want
    want=$(unhex "$zeroed" | openssl dgst -md5 -mac HMAC -macopt "key:$SECRET" | awk '{print $NF}')
    [ "$mac" = "$want" ]
}

# user_password <request authenticator hex> <password hex>: the User-Password
# attribute under $SECRET (RFC 2865 §5.2): c(i) = p(i) xor MD5(secret + c(i-1)),
# c(0) the Request Authenticator, over the password padded with zero octets.
user_password() {
    local previous=$1 plain=$2 out='' key i j
    while [ -z "$plain" ] || [ $((${#plain} % 32)) -ne 0 ]; do plain+='00'; done
    for ((i = 0; i < ${#plain}; i += 32)); do
        key=$({ printf '%s' "$SECRET"; unhex "$previous"; } | openssl dgst -md5 | awk '{print $NF}')  # NOSONAR(S4790): RFC 2865 §5.2 mandates MD5 for User-Password; interop test only
        previous=
        for ((j = 0; j < 32; j += 2)); do
            previous+=$(printf '%02x' $((16#${plain:$((i + j)):2} ^ 16#${key:$j:2})))
        done
        out+=$previous
    done
    attr 2 "$out"
}

# chap_password <CHAP Identifier hex> <password hex> <CHAP-Challenge hex>: the
# CHAP-Password attribute (RFC 2865 §5.3; RFC 1994 §4.1: MD5(Identifier + secret + challenge)).
chap_password() {
    attr 3 "$1$(unhex "$1$2$3" | openssl dgst -md5 | awk '{print $NF}')"  # NOSONAR(S4790): RFC 1994 §4.1 mandates MD5 for CHAP; interop test only
}

# accounting_request <id> <attributes hex>: an Accounting-Request (code 4)
# with the RFC 2866 §3 Request Authenticator
# MD5(Code+ID+Length+16 zero octets+Attributes+Secret) under $SECRET.
accounting_request() {
    local zeroed
    zeroed=$(printf '04%02x%04x%s%s' "$1" $((20 + ${#2} / 2)) 00000000000000000000000000000000 "$2")
    local auth
    auth=$({ unhex "$zeroed"; printf '%s' "$SECRET"; } | openssl dgst -md5 | awk '{print $NF}')  # NOSONAR(S4790): RFC 2866 §3 mandates MD5 for the Accounting-Request Request Authenticator; interop test only
    printf '%s%s%s' "${zeroed:0:8}" "$auth" "$2"
}

# request_auth <packet hex>: its Request Authenticator.
request_auth() { printf '%s' "${1:8:32}"; }

# Reply files of send_twice.
same_reply() { [ -s "$WORK/$1.1" ] && cmp -s "$WORK/$1.1" "$WORK/$1.2"; }
code_is() { [ "$(head -c 2 "$WORK/$1.1")" = "$2" ]; }
no_reply() { [ ! -s "$WORK/$1.1" ] && [ ! -s "$WORK/$1.2" ]; }
