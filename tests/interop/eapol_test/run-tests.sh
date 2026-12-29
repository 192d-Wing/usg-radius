#!/bin/sh
# Runs inside the `nas` container. Drives eapol_test (wpa_supplicant) and
# radclient (FreeRADIUS) against the proxy and the two home servers and asserts
# the outcomes. Exit status 0 only if every check passed.
set -u

PROXY=${PROXY:-10.77.0.20}
USG_HOME=${USG_HOME:-10.77.0.30}
USG_HOME_BADCRL=${USG_HOME_BADCRL:-10.77.0.31}
USG_HOME_TEAPCERT=${USG_HOME_TEAPCERT:-10.77.0.32}
USG_HOME_POLICY=${USG_HOME_POLICY:-10.77.0.39}
USG_HOME_POLICY_PAP=${USG_HOME_POLICY_PAP:-10.77.0.41}
USG_HOME_POLICY_DEFAULT=${USG_HOME_POLICY_DEFAULT:-10.77.0.42}
FREERADIUS=${FREERADIUS:-10.77.0.10}
NAS_PROXY_SECRET=${NAS_PROXY_SECRET:-nas-proxy-secret-1}
NAS_USGHOME_SECRET=${NAS_USGHOME_SECRET:-nas-usghome-secret-3}
LOGDIR=${LOGDIR:-/tmp/interop}
# Generated per run by run.sh (scenario 36).
[ -n "${POLICY_USER_PASSWORD:-}" ] || { echo "ERROR: POLICY_USER_PASSWORD is not set" >&2; exit 2; }

# Log lines and identities that several scenarios assert on.
TLS13_NEGOTIATED='Using TLS version TLSv1.3'
TLS12_NEGOTIATED='Using TLS version TLSv1.2'
# sed script that indents the log lines shown under a scenario.
SED_INDENT='s/^/    /'
ANON_IDENTITY_SENT='EAP: using anonymous identity'
ANON_IDENTITY_CHECK="wpa_supplicant sent its anonymous identity"
SAN_USER='sanuser@usg.test'
PAT_ACCT_RESPONSE='Received Accounting-Response'
# PAP users for the realm-matching scenarios (3a, 3b) and what they assert on.
PAP_PASSWORD='pap-password-123'
MIXED_CASE_USER='mixedcase@FreeRADIUS.Test'
LABEL_BOUNDARY_USER='mixedcase@notfreeradius.test'
# Same local part, lower-case realm: routed to FreeRADIUS, whose users-file key
# (mixedcase@FreeRADIUS.Test) differs in case, so rlm_files must not match it.
LOWER_REALM_USER='mixedcase@freeradius.test'
PAT_MIXED_CASE_REPLY='PAP via usg-radius proxy for'
PAT_ACCESS_ACCEPT='Received Access-Accept'
PAT_ACCESS_REJECT='Received Access-Reject'
# Reply-Message usg-radius puts on its own local Access-Reject; FreeRADIUS's
# reject for an unmatched users-file key carries none. Tells the two apart.
PAT_LOCAL_REJECT_REPLY='Reply-Message = "Authentication failed"'
mkdir -p "$LOGDIR"

failures=0
pass() { printf 'PASS  %s\n' "$*"; }
fail() { printf 'FAIL  %s\n' "$*"; failures=$((failures + 1)); }
check() { # check <description> <command...>: run quietly, PASS/FAIL on exit status
    desc=$1; shift
    if "$@" >/dev/null 2>&1; then pass "$desc"; else fail "$desc"; fi
}
section() { printf '\n== %s ==\n' "$*"; }

# Status-Server probe until a server answers (up to ~30 s).
wait_ready() { # wait_ready <name> <ip> <secret>
    i=0
    while [ $i -lt 30 ]; do
        if printf 'Message-Authenticator = 0x00\n' |
            radclient -t 1 -r 1 "$2" status "$3" >/dev/null 2>&1; then
            echo "ready: $1 ($2)"; return 0
        fi
        i=$((i + 1)); sleep 1
    done
    echo "ERROR: $1 ($2) did not answer Status-Server within 30 s"; return 1
}

# Lines worth keeping from an eapol_test run: outcome, TLS version, key material,
# and for TEAP the version, Compound MAC algorithm and Phase 2 outcome.
summarize_eapol() {
    grep -E '^(SUCCESS|FAILURE)$|SSL: SSL3 alert|MPPE keys OK|Using TLS version|EAP: Status notification|EAP-Key-Name|PMK mismatch|MS-MPPE-(Send|Recv)-Key|EAP-TLS: Derived key|PMK from (EAPOL|AS)|RADIUS message: code=|EAP-TEAP: (Using TEAP version|TLS cipher suite|MAC algorithm|Crypto-Binding TLV: Version|Authentication completed|Server rejected|Result:|Intermediate Result:|No username|.*did not match|Invalid)' "$1" |
        sed "$SED_INDENT"
}

# Check labels and the log pattern shared by the rejected-conversation scenarios.
MSG_PRINTED_FAILURE='eapol_test printed FAILURE, not SUCCESS'
MSG_EAP_FAILURE='EAP-Failure received (rejected, not timed out)'
PAT_EAP_FAILURE='EAP: Status notification: completion (param=failure)'

# The server's fatal TLS alert (access_denied on an EAP-TLS identity reject,
# otherwise the one rustls chose), as wpa_supplicant 2.12 logs it (eap.c
# TLS_ALERT status event; tls_openssl.c ssl_info_cb), and the peer's ACK of the RFC 9190 commitment (eap_tls.c),
# which a rejected peer must never log.
PAT_REMOTE_ALERT='EAP: Status notification: remote TLS alert'
PAT_SSL_FATAL_ALERT='SSL: SSL3 alert: read (remote end reported an error):fatal'
PAT_COMMITMENT_ACK='EAP-TLS: ACKing protected success indication'
MSG_ALERT_BEFORE_FAILURE='the TLS alert arrived before the EAP-Failure'
MSG_NO_COMMITMENT='peer never received the RFC 9190 commitment'
MSG_NO_TLS_ALERT='peer received no TLS alert (Phase 2 failure is the protected Result=Failure, RFC 9930 3.9)'

# The first line of <log> containing <first> comes before the first line
# containing <second>, and both occur (fixed strings, not regexes).
first_line_precedes() { # first_line_precedes <log> <first> <second>
    _flp_log=$1 _flp_first=$2 _flp_second=$3
    awk -v a="$_flp_first" -v b="$_flp_second" '
        !fa && index($0, a) { fa = NR }
        !fb && index($0, b) { fb = NR }
        END { exit !(fa && fb && fa < fb) }
    ' "$_flp_log"
}
# The peer logged the server's fatal alert <description> (OpenSSL's wording),
# in wpa_supplicant and in OpenSSL, before the EAP-Failure.
check_tls_alert() { # check_tls_alert <log> <description>
    _cta_log=$1 _cta_desc=$2
    _cta_status="$PAT_REMOTE_ALERT (param=$_cta_desc)"
    check "peer received the server's fatal TLS alert: $_cta_desc (RFC 5216 2.1.3, RFC 9190 2.1.4, RFC 9930 3.9.2)" \
        grep -qF "$_cta_status" "$_cta_log"
    check "OpenSSL reported the alert as fatal $_cta_desc" \
        grep -qxF "$PAT_SSL_FATAL_ALERT:$_cta_desc" "$_cta_log"
    check "$MSG_ALERT_BEFORE_FAILURE" \
        first_line_precedes "$_cta_log" "$_cta_status" "$PAT_EAP_FAILURE"
}
# The same for a rejected EAP-TLS conversation, which never got the commitment.
check_eap_tls_alert() { # check_eap_tls_alert <log> <description>
    _ceta_log=$1 _ceta_desc=$2
    check_tls_alert "$_ceta_log" "$_ceta_desc"
    check "$MSG_NO_COMMITMENT" sh -c "! grep -qF '$PAT_COMMITMENT_ACK' '$_ceta_log'"
}
check_access_denied_alert() { check_eap_tls_alert "$1" 'access denied'; } # <log>
# EAP-TEAP Phase 2 rejects send no TLS alert by design (RFC 9930 3.6.6, 3.9; #113).
check_no_tls_alert() { # check_no_tls_alert <log>
    _cnta_log=$1
    check "$MSG_NO_TLS_ALERT" sh -c "! grep -qF '$PAT_REMOTE_ALERT' '$_cnta_log'"
}

# The server's failure inside the EAP-TEAP tunnel: a failed inner method gets an
# Intermediate-Result TLV (Failure) with the Result TLV (Failure), RFC 9930 3.6.3
# and 4.2.11. wpa_supplicant logs each as it reads it.
PAT_INTERMEDIATE_FAILURE='EAP-TEAP: Intermediate Result: Failure'
check_teap_failure() { # check_teap_failure <log>
    _ctf_log=$1
    check "peer saw the server's Result TLV (Failure) inside the tunnel" \
        grep -q 'EAP-TEAP: Server rejected authentication' "$_ctf_log"
    check "peer saw the server's Intermediate-Result TLV (Failure) inside the tunnel (RFC 9930 4.2.11)" \
        grep -qF "$PAT_INTERMEDIATE_FAILURE" "$_ctf_log"
}

# RADIUS attribute types.
ATTR_REPLY_MESSAGE=18
ATTR_VENDOR=26
ATTR_CALLED_STATION=30
ATTR_EAP_MESSAGE=79
ATTR_TUNNEL_GROUP=81

# Values of attribute <type> in the messages with code <code> of an eapol_test
# log, one per line as dumped: text in quotes, octets as hex digits.
radius_attr_values() { # radius_attr_values <log> <code> <type>
    _rav_log=$1 _rav_code=$2 _rav_type=$3
    awk -v want="$_rav_code" -v attr="Attribute $_rav_type (" '
        /RADIUS message: code=/ { inmsg = index($0, "code=" want " "); hit = 0; next }
        inmsg && index($0, attr) { hit = 1; next }
        hit && /Value: / { v = $0; sub(/.*Value: /, "", v); sub(/[ \t\r]+$/, "", v); print v }
        { hit = 0 }
    ' "$_rav_log"
}
# Every message with code <code> has exactly <count> attributes <type>, and
# there is at least one such message.
attr_count_is() { # attr_count_is <log> <code> <type> <count>
    _aci_log=$1 _aci_code=$2 _aci_type=$3 _aci_count=$4
    awk -v want="$_aci_code" -v attr="Attribute $_aci_type (" -v count="$_aci_count" '
        function flush() { if (inmsg) { n++; if (cnt != count) bad = 1 } }
        /RADIUS message: code=/ { flush(); inmsg = index($0, "code=" want " "); cnt = 0; next }
        inmsg && index($0, attr) { cnt++ }
        END { flush(); exit !(n > 0 && !bad) }
    ' "$_aci_log"
}
# The EAP packet of each Access-Challenge in an eapol_test log, one per line in
# hex: the values of the message's EAP-Message attributes, joined (RFC 3579 3.1).
server_eap_packets() { # server_eap_packets <log>
    _sep_log=$1
    awk -v attr="Attribute $ATTR_EAP_MESSAGE (" '
        function flush() { if (eap != "") print eap; eap = "" }
        /RADIUS message: code=/ { flush(); inmsg = index($0, "code=11 "); hit = 0; next }
        inmsg && index($0, attr) { hit = 1; next }
        hit && /Value: / { v = $0; sub(/.*Value: /, "", v); sub(/[ \t\r]+$/, "", v); eap = eap v }
        { hit = 0 }
        END { flush() }
    ' "$_sep_log"
}
# Octets of the server's largest EAP packet.
largest_server_eap() { # largest_server_eap <log>
    _lse_log=$1
    server_eap_packets "$_lse_log" | awk '{ n = length($0) / 2; if (n > max) max = n } END { print max + 0 }'
}
# The L bit is set on the first fragment of each fragmented server message and on
# no other packet (RFC 9190 2.1.9, RFC 5216 2.1.5, RFC 9930 3.3), and every EAP
# Length is the packet's. Prints "ok" or "wrong", and how many messages came whole
# and how many in fragments.
l_bit_summary() { # l_bit_summary <log>
    _lbf_log=$1
    server_eap_packets "$_lbf_log" | awk '
        function hex(s,  i, n) {
            n = 0
            for (i = 1; i <= length(s); i++) n = n * 16 + index("0123456789abcdef", substr(s, i, 1)) - 1
            return n
        }
        { if (hex(substr($0, 5, 4)) != length($0) / 2) bad = 1 }
        substr($0, 9, 2) == "0d" || substr($0, 9, 2) == "37" {
            flags = hex(substr($0, 11, 1))
            l = flags >= 8; m = flags % 8 >= 4
            first = m && !within
            if (l != first) bad = 1
            if (first) nsplit++
            if (!m && !within && length($0) > 12) nwhole++
            within = m
        }
        END { print (bad ? "wrong" : "ok"), nwhole + 0, nsplit + 0 }
    '
}
check_l_bit() { # check_l_bit <log> <fragmented|whole>: what the certificate flight must be
    _clb_log=$1 _clb_flight=$2
    # shellcheck disable=SC2046 # three words
    set -- $(l_bit_summary "$_clb_log")
    _clb_state=$1 _clb_whole=$2 _clb_split=$3
    check "the server set the L bit on first fragments only (messages: $_clb_whole whole, $_clb_split fragmented; RFC 9190 2.1.9, RFC 9930 3.3)" \
        test "$_clb_state" = ok -a "$_clb_whole" -gt 0
    if [ "$_clb_flight" = fragmented ]; then
        check "control: the server fragmented a message" test "$_clb_split" -gt 0
    else
        check "control: the server fragmented no message" test "$_clb_split" -eq 0
    fi
}
check_server_eap_size() { # check_server_eap_size <log> <largest EAP packet allowed>
    _cse_log=$1 _cse_limit=$2
    _cse_largest=$(largest_server_eap "$_cse_log")
    check "no EAP packet of the server exceeds $_cse_limit octets, and one is that large (largest: $_cse_largest)" \
        test "$_cse_largest" -eq "$_cse_limit"
}
MSG_NO_REPLY_MESSAGE='no Reply-Message in the reply to an EAP login (RFC 3579 2.6.5)'

# User-Name values of the RADIUS messages with code <code> in an eapol_test
# log, one per line. eapol_test dumps every message it sends and receives
# (hostap radius_msg_dump):
#   RADIUS message: code=2 (Access-Accept) identifier=5 length=257
#      Attribute 1 (User-Name) length=18
#         Value: "$SAN_USER"
# The value is taken between the quotes; leading timestamps are tolerated.
radius_user_names() { # radius_user_names <log> <code>
    _run_log=$1 _run_code=$2
    awk -v want="$_run_code" '
        /RADIUS message: code=/ {
            c = $0; sub(/.*RADIUS message: code=/, "", c); sub(/[^0-9].*/, "", c)
            inmsg = (c == want); un = 0; next
        }
        inmsg && /Attribute 1 \(User-Name\)/ { un = 1; next }
        un && /Value: / {
            v = $0; sub(/.*Value: /, "", v); sub(/[ \t\r]+$/, "", v)
            print substr(v, 2, length(v) - 2); un = 0; next
        }
        { un = 0 }
    ' "$_run_log"
}
# Every User-Name of <code> messages in <log> equals <value>, and there is at
# least one.
all_user_names_are() { # all_user_names_are <log> <code> <value>
    _aun_log=$1 _aun_code=$2 _aun_value=$3
    names=$(radius_user_names "$_aun_log" "$_aun_code")
    [ -n "$names" ] && ! printf '%s\n' "$names" | grep -qvxF -- "$_aun_value"
}
# Every <code> message in <log> carries exactly one User-Name, and there is at
# least one such message (RFC 2865 5.1, RFC 3579 3: the Access-Accept carries one
# User-Name: the Peer-Id if another identity than the outer one was authorized,
# without a copy of the outer one, else the User-Name of the request).
one_user_name_per_message() { # one_user_name_per_message <log> <code>
    _oun_log=$1 _oun_code=$2
    awk -v want="$_oun_code" '
        function flush() { if (inmsg) { n++; if (cnt != 1) bad = 1 } }
        /RADIUS message: code=/ {
            flush()
            c = $0; sub(/.*RADIUS message: code=/, "", c); sub(/[^0-9].*/, "", c)
            inmsg = (c == want); cnt = 0; next
        }
        inmsg && /Attribute 1 \(User-Name\)/ { cnt++ }
        END { flush(); exit !(n > 0 && !bad) }
    ' "$_oun_log"
}
# No <code> message in <log> has User-Name <value>.
no_user_name() { # no_user_name <log> <code> <value>
    _nun_log=$1 _nun_code=$2 _nun_value=$3
    ! radius_user_names "$_nun_log" "$_nun_code" | grep -qxF -- "$_nun_value"
}
# The rejected anonymous-NAI scenarios share their checks: a clean EAP-Failure
# and no Access-Accept at all.
check_anon_rejected() { # check_anon_rejected <log> <rc>
    _car_log=$1 _car_rc=$2
    check "eapol_test exit status non-zero (rc=$_car_rc)" test "$_car_rc" -ne 0
    check "$MSG_PRINTED_FAILURE" sh -c "grep -qx 'FAILURE' '$_car_log' && ! grep -qx 'SUCCESS' '$_car_log'"
    check "$MSG_EAP_FAILURE" grep -q "$PAT_EAP_FAILURE" "$_car_log"
    check "no Access-Accept received" sh -c "! grep -q 'RADIUS message: code=2 ' '$_car_log'"
    check "$MSG_NO_REPLY_MESSAGE (Access-Reject)" attr_count_is "$_car_log" 3 $ATTR_REPLY_MESSAGE 0
}

# PAP Access-Request with the interop password through the proxy; prints the
# outcome lines and returns radclient's exit status.
pap_via_proxy() { # pap_via_proxy <log> <user-name>
    _pvp_log=$1 _pvp_user=$2
    printf 'User-Name = "%s"\nUser-Password = "%s"\nNAS-Identifier = "interop-nas"\nMessage-Authenticator = 0x00\n' \
        "$_pvp_user" "$PAP_PASSWORD" |
        radclient -x -t 3 -r 1 "$PROXY" auth "$NAS_PROXY_SECRET" >"$_pvp_log" 2>&1
    _pvp_rc=$?
    grep -E 'Received|Reply-Message|Sent|No reply' "$_pvp_log" | sed "$SED_INDENT"
    return $_pvp_rc
}

section "readiness"
wait_ready usg-proxy "$PROXY" "$NAS_PROXY_SECRET" || exit 2
wait_ready usg-home "$USG_HOME" "$NAS_USGHOME_SECRET" || exit 2
wait_ready usg-home-badcrl "$USG_HOME_BADCRL" "$NAS_USGHOME_SECRET" || exit 2
wait_ready usg-home-teapcert "$USG_HOME_TEAPCERT" "$NAS_USGHOME_SECRET" || exit 2
wait_ready usg-home-policy "$USG_HOME_POLICY" "$NAS_USGHOME_SECRET" || exit 2
wait_ready usg-home-policy-pap "$USG_HOME_POLICY_PAP" "$NAS_USGHOME_SECRET" || exit 2
wait_ready usg-home-policy-default "$USG_HOME_POLICY_DEFAULT" "$NAS_USGHOME_SECRET" || exit 2
# FreeRADIUS only accepts the proxy as a client; probe it through nothing and
# just give it a moment to finish starting (the proxy test below covers it).
sleep 1

# ---------------------------------------------------------------------------
section "1+2. EAP-TLS: eapol_test -> usg-radius proxy -> FreeRADIUS"
LOG=$LOGDIR/eap-tls-via-proxy.log
eapol_test -c /etc/eapol_test/eap-tls-freeradius.conf -a "$PROXY" -p 1812 \
    -s "$NAS_PROXY_SECRET" -r 0 -t 15 -e >"$LOG" 2>&1
rc=$?
summarize_eapol "$LOG"
check "eapol_test exit status 0 (rc=$rc)" test "$rc" -eq 0
check "eapol_test printed SUCCESS" grep -qx 'SUCCESS' "$LOG"
check "EAP-Success received through the proxy" grep -q 'EAP: Status notification: completion (param=success)' "$LOG"
check "MS-MPPE keys decrypted with the NAS secret match the supplicant MSK (MPPE keys OK: 1  mismatch: 0)" \
    grep -q 'MPPE keys OK: 1  mismatch: 0' "$LOG"
check "no PMK mismatch reported" sh -c "! grep -q 'PMK mismatch' '$LOG'"
tlsver=$(grep -o 'Using TLS version [^ ]*' "$LOG" | tail -1)
echo "    negotiated with FreeRADIUS: ${tlsver:-unknown}"

# ---------------------------------------------------------------------------
section "3. PAP: radclient -> usg-radius proxy -> FreeRADIUS (User-Password re-keyed)"
LOG=$LOGDIR/pap-via-proxy.log
printf 'User-Name = "papuser@freeradius.test"\nUser-Password = "pap-password-123"\nNAS-Identifier = "interop-nas"\nMessage-Authenticator = 0x00\n' |
    radclient -x -t 3 -r 1 "$PROXY" auth "$NAS_PROXY_SECRET" >"$LOG" 2>&1
rc=$?
grep -E 'Received|Reply-Message|Sent|No reply' "$LOG" | sed "$SED_INDENT"
check "radclient exit status 0 (rc=$rc)" test "$rc" -eq 0
check "Access-Accept received" grep -q "$PAT_ACCESS_ACCEPT" "$LOG"
check "FreeRADIUS Reply-Message relayed" grep -q 'PAP via usg-radius proxy OK' "$LOG"

LOG=$LOGDIR/pap-wrong-password-via-proxy.log
printf 'User-Name = "papuser@freeradius.test"\nUser-Password = "not-the-password"\nNAS-Identifier = "interop-nas"\nMessage-Authenticator = 0x00\n' |
    radclient -x -t 3 -r 1 "$PROXY" auth "$NAS_PROXY_SECRET" >"$LOG" 2>&1
grep -E 'Received|No reply' "$LOG" | sed "$SED_INDENT"
check "wrong password: Access-Reject received (not a timeout, not an accept)" grep -q "$PAT_ACCESS_REJECT" "$LOG"

LOG=$LOGDIR/pap-direct-with-nas-secret.log
printf 'User-Name = "papuser@freeradius.test"\nUser-Password = "pap-password-123"\nNAS-Identifier = "interop-nas"\nMessage-Authenticator = 0x00\n' |
    radclient -x -t 2 -r 1 "$FREERADIUS" auth "$NAS_PROXY_SECRET" >"$LOG" 2>&1
check "control: NAS secret is not accepted by FreeRADIUS directly (secrets really differ per hop)" \
    sh -c "! grep -q '$PAT_ACCESS_ACCEPT' '$LOG'"

# ---------------------------------------------------------------------------
section "3a. PAP: mixed-case realm -> usg-radius proxy -> FreeRADIUS (ASCII case-insensitive realm, RFC 7542 3 MAY for all-ASCII realms, octets per RFC 4343 3)"
# The proxy has no local users, so only FreeRADIUS (realm rule suffix
# freeradius.test) can accept; its Reply-Message echoes the User-Name it
# received, which proves the proxy forwarded it without changing its case.
LOG=$LOGDIR/pap-mixed-case-realm-via-proxy.log
pap_via_proxy "$LOG" "$MIXED_CASE_USER"
rc=$?
check "radclient exit status 0 (rc=$rc)" test "$rc" -eq 0
check "Access-Accept received (mixed-case realm routed to FreeRADIUS)" grep -q "$PAT_ACCESS_ACCEPT" "$LOG"
check "FreeRADIUS Reply-Message echoes the User-Name with its case intact" \
    grep -qF "$PAT_MIXED_CASE_REPLY $MIXED_CASE_USER" "$LOG"
# Control for the harness assumption: rlm_files compares User-Name keys
# case-sensitively, so a lower-case realm reaches FreeRADIUS but not this entry.
LOG=$LOGDIR/pap-lower-case-realm-via-proxy.log
pap_via_proxy "$LOG" "$LOWER_REALM_USER"
check "control: Access-Reject for the users-file key in another case" \
    grep -q "$PAT_ACCESS_REJECT" "$LOG"
# The proxy's local reject carries a Reply-Message, FreeRADIUS's does not: its
# absence shows FreeRADIUS rejected (rlm_files is case-sensitive), not the proxy.
check "control: the reject came from FreeRADIUS (rlm_files is case-sensitive), not the proxy" \
    sh -c "! grep -qF '$PAT_LOCAL_REJECT_REPLY' '$LOG'"
check "control: no mixed-case Reply-Message for the users-file key in another case" \
    sh -c "! grep -qF '$PAT_MIXED_CASE_REPLY' '$LOG'"

section "3b. PAP: realm notfreeradius.test is not routed by suffix freeradius.test (label boundary)"
LOG=$LOGDIR/pap-label-boundary-via-proxy.log
pap_via_proxy "$LOG" "$LABEL_BOUNDARY_USER"
check "Access-Reject received (default realm local, no local users)" grep -q "$PAT_ACCESS_REJECT" "$LOG"
# Origin of the reject: the proxy's own local reject, so FreeRADIUS was never asked.
check "the reject is the proxy's local reject (its Reply-Message), not FreeRADIUS's" \
    grep -qF "$PAT_LOCAL_REJECT_REPLY" "$LOG"
check "FreeRADIUS did not answer (no misroute Reply-Message)" \
    sh -c "! grep -q 'label-boundary misroute' '$LOG'"

# ---------------------------------------------------------------------------
section "4. EAP-TLS: eapol_test -> usg-radius as home server (no proxy, TLS 1.3, strict OCSP stapling and client CRL)"
LOG=$LOGDIR/eap-tls-usg-home.log
# wpa_supplicant's ocsp=2 requires a valid server staple.
REQUIRE_STAPLE="$LOGDIR/eap-tls-usg-require-staple.conf"
awk '/^[[:space:]]*domain_match=/ { print "    ocsp=2" } 1' /etc/eapol_test/eap-tls-usg.conf >"$REQUIRE_STAPLE"
eapol_test -c "$REQUIRE_STAPLE" -a "$USG_HOME" -p 1812 \
    -s "$NAS_USGHOME_SECRET" -r 0 -t 15 -e >"$LOG" 2>&1
rc=$?
summarize_eapol "$LOG"
check "eapol_test exit status 0 (rc=$rc)" test "$rc" -eq 0
check "eapol_test printed SUCCESS" grep -qx 'SUCCESS' "$LOG"
check "TLS 1.3 negotiated" grep -q "$TLS13_NEGOTIATED" "$LOG"
check "peer verified the OCSP staple and reports Good status" sh -c \
    "grep -qF 'OCSP response verification succeeded' '$LOG' && grep -qF 'OCSP status for server certificate: good' '$LOG'"
check "MS-MPPE keys from usg-radius match the supplicant MSK (RFC 9190 exporter)" \
    grep -q 'MPPE keys OK: 1  mismatch: 0' "$LOG"
check "EAP-Key-Name from usg-radius matches the supplicant's Session-Id (Method-Id exporter)" \
    grep -q 'Locally derived EAP Session-Id matches EAP-Key-Name from server' "$LOG"
# Control for the no-commitment checks of scenarios 20 and 23a-23c: a TLS 1.3
# success logs the commitment ACK.
check "peer ACKed the RFC 9190 commitment (control for the rejected scenarios)" \
    grep -qF "$PAT_COMMITMENT_ACK" "$LOG"
# The certificate flight includes the staple and spans multiple EAP packets.
check "the Access-Accept carries the User-Name of the request, eaptls@usg.test (RFC 3579 3)" \
    all_user_names_are "$LOG" 2 'eaptls@usg.test'
check "the Access-Accept carries exactly one User-Name" one_user_name_per_message "$LOG" 2
check_l_bit "$LOG" fragmented
check "peer received no TLS alert on success" sh -c "! grep -qF '$PAT_REMOTE_ALERT' '$LOG'"
# usg-home enforces certs/ca.crl (fail-closed), so this success also shows the
# unrevoked certificate passes the CRL check; scenario 5 shows the revoked one fails.

# ---------------------------------------------------------------------------
section "5. EAP-TLS: revoked supplicant certificate -> usg-radius home server (CRL, fail-closed)"
LOG=$LOGDIR/eap-tls-revoked-usg-home.log
eapol_test -c /etc/eapol_test/eap-tls-usg-revoked.conf -a "$USG_HOME" -p 1812 \
    -s "$NAS_USGHOME_SECRET" -r 0 -t 15 -e >"$LOG" 2>&1
rc=$?
summarize_eapol "$LOG"
check "eapol_test exit status non-zero (rc=$rc)" test "$rc" -ne 0
check "$MSG_PRINTED_FAILURE" sh -c "grep -qx 'FAILURE' '$LOG' && ! grep -qx 'SUCCESS' '$LOG'"
check "$MSG_EAP_FAILURE" grep -q "$PAT_EAP_FAILURE" "$LOG"
check_eap_tls_alert "$LOG" 'certificate revoked'

# ---------------------------------------------------------------------------
section "6. EAP-TLS: eapol_test -> usg-radius proxy -> usg-radius home server (valid certificate)"
LOG=$LOGDIR/eap-tls-usg-home-via-proxy.log
eapol_test -c /etc/eapol_test/eap-tls-usg.conf -a "$PROXY" -p 1812 \
    -s "$NAS_PROXY_SECRET" -r 0 -t 15 -e >"$LOG" 2>&1
rc=$?
summarize_eapol "$LOG"
check "eapol_test exit status 0 (rc=$rc)" test "$rc" -eq 0
check "eapol_test printed SUCCESS" grep -qx 'SUCCESS' "$LOG"
check "MS-MPPE keys re-keyed by the proxy match the supplicant MSK (MPPE keys OK: 1  mismatch: 0)" \
    grep -q 'MPPE keys OK: 1  mismatch: 0' "$LOG"
check "the Access-Accept relayed by the proxy carries the User-Name of the request, eaptls@usg.test (RFC 3579 3)" \
    all_user_names_are "$LOG" 2 'eaptls@usg.test'
check "the relayed Access-Accept carries exactly one User-Name" one_user_name_per_message "$LOG" 2

# ---------------------------------------------------------------------------
section "7. EAP-TLS: revoked supplicant certificate -> usg-radius proxy -> usg-radius home server"
LOG=$LOGDIR/eap-tls-revoked-via-proxy.log
eapol_test -c /etc/eapol_test/eap-tls-usg-revoked.conf -a "$PROXY" -p 1812 \
    -s "$NAS_PROXY_SECRET" -r 0 -t 15 -e >"$LOG" 2>&1
rc=$?
summarize_eapol "$LOG"
check "eapol_test exit status non-zero (rc=$rc)" test "$rc" -ne 0
check "$MSG_PRINTED_FAILURE" sh -c "grep -qx 'FAILURE' '$LOG' && ! grep -qx 'SUCCESS' '$LOG'"
check "EAP-Failure relayed through the proxy (rejected, not timed out)" grep -q "$PAT_EAP_FAILURE" "$LOG"
check_eap_tls_alert "$LOG" 'certificate revoked'

# ---------------------------------------------------------------------------
section "8. EAP-TLS: supplicant-side fragmentation (fragment_size=300) -> usg-radius home server"
LOG=$LOGDIR/eap-tls-frag-usg-home.log
eapol_test -c /etc/eapol_test/eap-tls-usg-frag.conf -a "$USG_HOME" -p 1812 \
    -s "$NAS_USGHOME_SECRET" -r 0 -t 15 -e >"$LOG" 2>&1
rc=$?
summarize_eapol "$LOG"
grep -c 'more fragments will follow' "$LOG" | sed 's/^/    supplicant fragments that needed an ACK: /'
check "control: the supplicant really fragmented (logged a fragment with more to follow)" \
    grep -q 'more fragments will follow' "$LOG"
check "eapol_test exit status 0 (rc=$rc)" test "$rc" -eq 0
check "eapol_test printed SUCCESS (every non-final fragment was ACKed, RFC 5216 2.1.5)" grep -qx 'SUCCESS' "$LOG"
check "TLS 1.3 negotiated" grep -q "$TLS13_NEGOTIATED" "$LOG"
check "MS-MPPE keys match the supplicant MSK after a fragmented client flight" \
    grep -q 'MPPE keys OK: 1  mismatch: 0' "$LOG"

# ---------------------------------------------------------------------------
section "9. EAP-TLS: supplicant-side fragmentation -> usg-radius proxy -> usg-radius home server"
LOG=$LOGDIR/eap-tls-frag-via-proxy.log
eapol_test -c /etc/eapol_test/eap-tls-usg-frag.conf -a "$PROXY" -p 1812 \
    -s "$NAS_PROXY_SECRET" -r 0 -t 15 -e >"$LOG" 2>&1
rc=$?
summarize_eapol "$LOG"
check "control: the supplicant really fragmented" grep -q 'more fragments will follow' "$LOG"
check "eapol_test exit status 0 (rc=$rc)" test "$rc" -eq 0
check "eapol_test printed SUCCESS (fragment ACKs relayed by the proxy)" grep -qx 'SUCCESS' "$LOG"
check "MS-MPPE keys re-keyed by the proxy match the supplicant MSK" \
    grep -q 'MPPE keys OK: 1  mismatch: 0' "$LOG"

# ---------------------------------------------------------------------------
section "10. EAP-TEAP (RFC 9930): eapol_test -> usg-radius home server (TLS 1.2, Basic-Password-Auth)"
LOG=$LOGDIR/eap-teap-usg-home.log
eapol_test -c /etc/eapol_test/eap-teap-usg.conf -a "$USG_HOME" -p 1812 \
    -s "$NAS_USGHOME_SECRET" -r 0 -t 15 >"$LOG" 2>&1
rc=$?
summarize_eapol "$LOG"
check "eapol_test exit status 0 (rc=$rc)" test "$rc" -eq 0
check "eapol_test printed SUCCESS" grep -qx 'SUCCESS' "$LOG"
check "TLS 1.2 negotiated for the TEAP tunnel" grep -q "$TLS12_NEGOTIATED" "$LOG"
check "TEAP version 1 negotiated (RFC 9930 3.1)" grep -q 'EAP-TEAP: Using TEAP version 1' "$LOG"
check "server Crypto-Binding TLV accepted: Version 1, Received Version 1, Flags 2 (MSK), Sub-Type 0 (RFC 9930 4.2.13)" \
    grep -q 'EAP-TEAP: Crypto-Binding TLV: Version 1 Received Version 1 Flags 2 Sub-Type 0' "$LOG"
check "Compound MAC uses the negotiated HMAC (RFC 9930 6.3)" \
    grep -Eq 'EAP-TEAP: MAC algorithm: HMAC-SHA(256|384)' "$LOG"
check "no Compound MAC mismatch" sh -c "! grep -q 'Compound MAC did not match' '$LOG'"
check "peer completed Phase 2 (Result and Intermediate-Result Success after a verified Crypto-Binding)" \
    grep -q 'EAP-TEAP: Authentication completed successfully' "$LOG"
check "EAP-Success received" grep -q 'EAP: Status notification: completion (param=success)' "$LOG"
check "MS-MPPE keys from usg-radius match the supplicant TEAP MSK (RFC 9930 6.4, S-IMCK[1] from the zero IMSK)" \
    grep -q 'MPPE keys OK: 1  mismatch: 0' "$LOG"
check "the Access-Accept carries the User-Name of the request, teapuser@usg.test (RFC 3579 3)" \
    all_user_names_are "$LOG" 2 'teapuser@usg.test'
check "the Access-Accept carries exactly one User-Name" one_user_name_per_message "$LOG" 2

check_l_bit "$LOG" whole

# ---------------------------------------------------------------------------
section "11. EAP-TEAP: eapol_test -> usg-radius proxy -> usg-radius home server"
LOG=$LOGDIR/eap-teap-via-proxy.log
eapol_test -c /etc/eapol_test/eap-teap-usg.conf -a "$PROXY" -p 1812 \
    -s "$NAS_PROXY_SECRET" -r 0 -t 15 >"$LOG" 2>&1
rc=$?
summarize_eapol "$LOG"
check "eapol_test exit status 0 (rc=$rc)" test "$rc" -eq 0
check "eapol_test printed SUCCESS" grep -qx 'SUCCESS' "$LOG"
check "peer completed Phase 2 through the proxy" grep -q 'EAP-TEAP: Authentication completed successfully' "$LOG"
check "MS-MPPE keys re-keyed by the proxy match the supplicant TEAP MSK" \
    grep -q 'MPPE keys OK: 1  mismatch: 0' "$LOG"
check "the Access-Accept relayed by the proxy carries the User-Name of the request, teapuser@usg.test (RFC 3579 3)" \
    all_user_names_are "$LOG" 2 'teapuser@usg.test'
check "the relayed Access-Accept carries exactly one User-Name" one_user_name_per_message "$LOG" 2

# ---------------------------------------------------------------------------
section "12. EAP-TEAP: TLS 1.2 with AES-128-GCM-SHA256 -> usg-radius home server (SHA-256 key schedule)"
LOG=$LOGDIR/eap-teap-tls12-usg-home.log
eapol_test -c /etc/eapol_test/eap-teap-usg-tls12.conf -a "$USG_HOME" -p 1812 \
    -s "$NAS_USGHOME_SECRET" -r 0 -t 15 >"$LOG" 2>&1
rc=$?
summarize_eapol "$LOG"
check "eapol_test exit status 0 (rc=$rc)" test "$rc" -eq 0
check "eapol_test printed SUCCESS" grep -qx 'SUCCESS' "$LOG"
check "TLS 1.2 negotiated for the TEAP tunnel" grep -q 'Using TLS version TLSv1.2' "$LOG"
check "Compound MAC computed with HMAC-SHA256 for an AES-128-GCM-SHA256 suite (RFC 9930 6.3)" \
    grep -q 'EAP-TEAP: MAC algorithm: HMAC-SHA256' "$LOG"
check "MS-MPPE keys match the supplicant TEAP MSK (SHA-256 TLS-PRF)" \
    grep -q 'MPPE keys OK: 1  mismatch: 0' "$LOG"

# ---------------------------------------------------------------------------
section "13. EAP-TEAP: wrong password -> usg-radius home server (protected failure, RFC 9930 3.6.6)"
LOG=$LOGDIR/eap-teap-badpass-usg-home.log
eapol_test -c /etc/eapol_test/eap-teap-usg-badpass.conf -a "$USG_HOME" -p 1812 \
    -s "$NAS_USGHOME_SECRET" -r 0 -t 15 >"$LOG" 2>&1
rc=$?
summarize_eapol "$LOG"
check "eapol_test exit status non-zero (rc=$rc)" test "$rc" -ne 0
check "$MSG_PRINTED_FAILURE" sh -c "grep -qx 'FAILURE' '$LOG' && ! grep -qx 'SUCCESS' '$LOG'"
check_teap_failure "$LOG"
check "$MSG_EAP_FAILURE" grep -q "$PAT_EAP_FAILURE" "$LOG"
check "no key material was emitted" sh -c "! grep -q 'MS-MPPE-' '$LOG'"
check_no_tls_alert "$LOG"

# ---------------------------------------------------------------------------
section "14. Status-Server (RFC 5997) and the accounting port (RFC 2866)"
# radclient signs the Status-Server with the secret and verifies both the
# Response Authenticator and the reply's Message-Authenticator before it prints
# "Received ...", so the positive checks also cover the reply's authenticators.
# reply_has_ma proves the reply actually carries one: radclient -x prints the
# reply's attributes after the "Received ..." line (the request's own
# "Message-Authenticator = 0x00" is printed before it).
reply_has_ma() { sed -n '/Received /,$p' "$1" | grep -q 'Message-Authenticator = 0x'; }
ss() { printf 'Message-Authenticator = 0x00\n' | radclient -x -t 3 -r 1 "$1" status "$2"; }
LOG=$LOGDIR/status-server-proxy.log;      ss "$PROXY:1812"    "$NAS_PROXY_SECRET"   >"$LOG" 2>&1
check "Status-Server to the proxy (1812): Access-Accept (RFC 5997 4.2)" grep -q "$PAT_ACCESS_ACCEPT" "$LOG"
check "Status-Server to the proxy (1812): the reply carries a Message-Authenticator radclient verified (RFC 5997 5, RFC 2869 5.14)" reply_has_ma "$LOG"
LOG=$LOGDIR/status-server-home-auth.log;  ss "$USG_HOME:1812" "$NAS_USGHOME_SECRET" >"$LOG" 2>&1
check "Status-Server to usg-home 1812: Access-Accept (RFC 5997 4.2)" grep -q "$PAT_ACCESS_ACCEPT" "$LOG"
check "Status-Server to usg-home 1812: the reply carries a Message-Authenticator radclient verified (RFC 5997 5, RFC 2869 5.14)" reply_has_ma "$LOG"
LOG=$LOGDIR/status-server-home-acct.log;  ss "$USG_HOME:1813" "$NAS_USGHOME_SECRET" >"$LOG" 2>&1
check "Status-Server to usg-home 1813: Accounting-Response (RFC 5997 4.2)" grep -q "$PAT_ACCT_RESPONSE" "$LOG"
check "Status-Server to usg-home 1813: the reply carries a Message-Authenticator radclient verified (RFC 5997 5, RFC 2869 5.14)" reply_has_ma "$LOG"
LOG=$LOGDIR/acct-start-home-1813.log
printf 'Acct-Status-Type = Start\nAcct-Session-Id = "interop-acct-0001"\nUser-Name = "teapuser@usg.test"\nNAS-Identifier = "interop-nas"\n' |
    radclient -x -t 3 -r 1 "$USG_HOME:1813" acct "$NAS_USGHOME_SECRET" >"$LOG" 2>&1
check "Accounting-Request Start to usg-home 1813: Accounting-Response (RFC 2866)" grep -q "$PAT_ACCT_RESPONSE" "$LOG"
# usg-home keeps the default accounting_backend "memory": the in-memory live
# view has no session interop-acct-never-started, which must not suppress
# the Accounting-Response for a Stop (RFC 2866 2: the record was received).
LOG=$LOGDIR/acct-stop-unknown-home-1813.log
printf 'Acct-Status-Type = Stop\nAcct-Session-Id = "interop-acct-never-started"\nUser-Name = "teapuser@usg.test"\nAcct-Session-Time = 5\nNAS-Identifier = "interop-nas"\n' |
    radclient -x -t 3 -r 1 "$USG_HOME:1813" acct "$NAS_USGHOME_SECRET" >"$LOG" 2>&1
check "Accounting-Request Stop for a session never started (memory backend): Accounting-Response (RFC 2866 2)" grep -q "$PAT_ACCT_RESPONSE" "$LOG"
LOG=$LOGDIR/status-server-wrong-secret.log; ss "$USG_HOME:1812" "not-the-secret" >"$LOG" 2>&1
check "Status-Server with the wrong secret: silently discarded (RFC 5997 4.2)" grep -q 'No reply' "$LOG"
LOG=$LOGDIR/access-request-on-1813.log
printf 'User-Name = "teapuser@usg.test"\nUser-Password = "teap-password-456"\nNAS-Identifier = "interop-nas"\nMessage-Authenticator = 0x00\n' |
    radclient -x -t 2 -r 1 "$USG_HOME:1813" auth "$NAS_USGHOME_SECRET" >"$LOG" 2>&1
check "Access-Request to the accounting port: silently discarded (accounting has its own port, RFC 2866 2)" grep -q 'No reply' "$LOG"
LOG=$LOGDIR/acct-start-on-1812.log
printf 'Acct-Status-Type = Start\nAcct-Session-Id = "interop-acct-0002"\nUser-Name = "teapuser@usg.test"\nNAS-Identifier = "interop-nas"\n' |
    radclient -x -t 2 -r 1 "$USG_HOME:1812" acct "$NAS_USGHOME_SECRET" >"$LOG" 2>&1
check "Accounting-Request to the authentication port with a dedicated accounting socket: silently discarded" grep -q 'No reply' "$LOG"

# ---------------------------------------------------------------------------
section "15. Retransmitted Access-Requests get the cached reply (RFC 5080 2.2.2): bash NAS -> usg-radius home server"
# retransmit-tests.sh builds, signs and sends each request twice from one
# socket (radclient and eapol_test never resend an answered request) and
# exits with its number of failed checks. It also forges Naks in conversations
# whose method has begun, in one of them beside a real login of eapol_test.
USG_HOME=$USG_HOME NAS_USGHOME_SECRET=$NAS_USGHOME_SECRET retransmit-tests.sh
failures=$((failures + $?))

# ---------------------------------------------------------------------------
section "16. EAP-TLS: valid supplicant -> usg-radius home server whose CRL is signed by the wrong key (fail-closed)"
# usg-home-badcrl's only CRL names the test CA and revokes nothing, but is not
# signed by the CA's key. Trusting it would admit everyone; verifying it
# (RFC 5280 6.3.3) leaves the status undeterminable, so fail-closed rejects the
# same certificate that scenario 4 accepts.
LOG=$LOGDIR/eap-tls-forged-crl-usg-home.log
eapol_test -c /etc/eapol_test/eap-tls-usg.conf -a "$USG_HOME_BADCRL" -p 1812 \
    -s "$NAS_USGHOME_SECRET" -r 0 -t 15 -e >"$LOG" 2>&1
rc=$?
summarize_eapol "$LOG"
check "eapol_test exit status non-zero (rc=$rc)" test "$rc" -ne 0
check "$MSG_PRINTED_FAILURE" sh -c "grep -qx 'FAILURE' '$LOG' && ! grep -qx 'SUCCESS' '$LOG'"
check "$MSG_EAP_FAILURE" grep -q "$PAT_EAP_FAILURE" "$LOG"
# An undeterminable status is not "revoked": certificate_unknown (RFC 8446 6.2).
check_eap_tls_alert "$LOG" 'certificate unknown'

# ---------------------------------------------------------------------------
section "17. EAP-TLS and PAP: eapol_test/radclient -> usg-radius proxy -> FreeRADIUS over RadSec (RFC 6614)"
# Realm radsec.test goes to the same FreeRADIUS as scenarios 1-3, but over the
# proxy's persistent TLS 1.3 connection to 10.77.0.10:2083 (mutual certificates,
# ML-KEM-1024) instead of UDP 1812. The hop secret is the fixed "radsec" (RFC
# 6614 2.3), so the proxy re-keys User-Password, the MS-MPPE keys and both
# authenticators between nas-proxy-secret-1 and "radsec". The nas container sees
# only the UDP side; run.sh proves from the logs that the requests arrived on
# port 2083 over TLS 1.3 / TLS_AES_256_GCM_SHA384 and never on 1812.
LOG=$LOGDIR/eap-tls-via-proxy-radsec.log
eapol_test -c /etc/eapol_test/eap-tls-radsec.conf -a "$PROXY" -p 1812 \
    -s "$NAS_PROXY_SECRET" -r 0 -t 15 -e >"$LOG" 2>&1
rc=$?
summarize_eapol "$LOG"
check "eapol_test exit status 0 (rc=$rc)" test "$rc" -eq 0
check "eapol_test printed SUCCESS" grep -qx 'SUCCESS' "$LOG"
check "EAP-Success received through the proxy over RadSec" grep -q 'EAP: Status notification: completion (param=success)' "$LOG"
check "MS-MPPE keys re-keyed from the RadSec hop to the NAS secret match the supplicant MSK (MPPE keys OK: 1  mismatch: 0)" \
    grep -q 'MPPE keys OK: 1  mismatch: 0' "$LOG"
check "no PMK mismatch reported" sh -c "! grep -q 'PMK mismatch' '$LOG'"

LOG=$LOGDIR/pap-via-proxy-radsec.log
printf 'User-Name = "papuser@radsec.test"\nUser-Password = "pap-password-123"\nNAS-Identifier = "interop-nas"\nMessage-Authenticator = 0x00\n' |
    radclient -x -t 3 -r 1 "$PROXY" auth "$NAS_PROXY_SECRET" >"$LOG" 2>&1
rc=$?
grep -E 'Received|Reply-Message|Sent|No reply' "$LOG" | sed "$SED_INDENT"
check "radclient exit status 0 (rc=$rc)" test "$rc" -eq 0
check "Access-Accept received (User-Password re-encrypted to the RadSec secret, RFC 6614 2.3)" grep -q "$PAT_ACCESS_ACCEPT" "$LOG"
check "FreeRADIUS Reply-Message from the RadSec realm relayed" grep -q 'PAP via usg-radius proxy over RadSec OK' "$LOG"

LOG=$LOGDIR/pap-wrong-password-via-proxy-radsec.log
printf 'User-Name = "papuser@radsec.test"\nUser-Password = "not-the-password"\nNAS-Identifier = "interop-nas"\nMessage-Authenticator = 0x00\n' |
    radclient -x -t 3 -r 1 "$PROXY" auth "$NAS_PROXY_SECRET" >"$LOG" 2>&1
grep -E 'Received|No reply' "$LOG" | sed "$SED_INDENT"
check "wrong password over RadSec: Access-Reject received (not a timeout, not an accept)" grep -q "$PAT_ACCESS_REJECT" "$LOG"

# ---------------------------------------------------------------------------
section "19. EAP-TLS: SAN rfc822Name equals the identity, CN differs -> usg-radius home server (RFC 5216 5.2)"
# client-usg-san's CN is "usg san test device"; its rfc822Name SAN is the EAP
# identity. usg-radius takes the Peer-Id from the SAN, so the CN does not
# matter. run.sh checks the server logged matched_by=rfc822_name.
LOG=$LOGDIR/eap-tls-san-usg-home.log
eapol_test -c /etc/eapol_test/eap-tls-usg-san.conf -a "$USG_HOME" -p 1812 \
    -s "$NAS_USGHOME_SECRET" -r 0 -t 15 -e >"$LOG" 2>&1
rc=$?
summarize_eapol "$LOG"
check "eapol_test exit status 0 (rc=$rc)" test "$rc" -eq 0
check "eapol_test printed SUCCESS" grep -qx 'SUCCESS' "$LOG"
check "MS-MPPE keys from usg-radius match the supplicant MSK" \
    grep -q 'MPPE keys OK: 1  mismatch: 0' "$LOG"

# ---------------------------------------------------------------------------
section "20. EAP-TLS: SAN present but naming someone else, CN equals the identity -> usg-radius home server (rejected)"
# Local policy (RFC 5216 5.2 / RFC 9190 2.2, modelled on RFC 6125 6.4.4): once the certificate carries an rfc822Name, dNSName or UPN,
# the CN is not consulted. client-usg-san-mismatch's CN equals the identity but
# its rfc822Name does not, so the handshake ends on its Certificate with a
# fatal access_denied TLS alert, sent before the EAP-Failure and without the
# RFC 9190 commitment (RFC 5216 2.1.3, RFC 9190 2.1.4). run.sh checks the
# reason code san_mismatch and the server's alert line.
LOG=$LOGDIR/eap-tls-san-mismatch-usg-home.log
eapol_test -c /etc/eapol_test/eap-tls-usg-san-mismatch.conf -a "$USG_HOME" -p 1812 \
    -s "$NAS_USGHOME_SECRET" -r 0 -t 15 -e >"$LOG" 2>&1
rc=$?
summarize_eapol "$LOG"
check "eapol_test exit status non-zero (rc=$rc)" test "$rc" -ne 0
check "$MSG_PRINTED_FAILURE" sh -c "grep -qx 'FAILURE' '$LOG' && ! grep -qx 'SUCCESS' '$LOG'"
check "$MSG_EAP_FAILURE" grep -q "$PAT_EAP_FAILURE" "$LOG"
check_access_denied_alert "$LOG"

# ---------------------------------------------------------------------------
section "21. EAP-TLS: UPN otherName equals the identity (domain case differs), CN differs -> usg-radius home server"
# client-usg-upn carries otherName 1.3.6.1.4.1.311.20.2.3;UTF8:upnuser@USG.test
# (encoded by OpenSSL, independently of usg-radius); the identity is
# upnuser@usg.test. The domain part compares case-insensitively (RFC 7542 2.4),
# the local part exactly. run.sh checks the server logged matched_by=upn.
LOG=$LOGDIR/eap-tls-upn-usg-home.log
eapol_test -c /etc/eapol_test/eap-tls-usg-upn.conf -a "$USG_HOME" -p 1812 \
    -s "$NAS_USGHOME_SECRET" -r 0 -t 15 -e >"$LOG" 2>&1
rc=$?
summarize_eapol "$LOG"
check "eapol_test exit status 0 (rc=$rc)" test "$rc" -eq 0
check "eapol_test printed SUCCESS" grep -qx 'SUCCESS' "$LOG"
check "MS-MPPE keys from usg-radius match the supplicant MSK" \
    grep -q 'MPPE keys OK: 1  mismatch: 0' "$LOG"

# ---------------------------------------------------------------------------
section "22a. EAP-TLS: anonymous NAI @usg.test, TLS 1.3 -> usg-radius home server (RFC 9190 2.1.8)"
# The outer identity (EAP-Response/Identity and so User-Name) is "@usg.test";
# the permanent identity sanuser@usg.test is only in the client certificate,
# inside the encrypted TLS 1.3 handshake. usg-radius authorizes the
# certificate's rfc822Name in the realm and returns it as User-Name in the
# Access-Accept (RFC 2865 5.1). run.sh checks matched_by=rfc822_name and
# anonymous=true in usg-home's log.
LOG=$LOGDIR/eap-tls-anon-usg-home.log
eapol_test -c /etc/eapol_test/eap-tls-usg-anon.conf -a "$USG_HOME" -p 1812 \
    -s "$NAS_USGHOME_SECRET" -r 0 -t 15 -e >"$LOG" 2>&1
rc=$?
summarize_eapol "$LOG"
echo "    Access-Request User-Name(s): $(radius_user_names "$LOG" 1 | sort -u | tr '\n' ' ')"
echo "    Access-Accept User-Name(s): $(radius_user_names "$LOG" 2 | tr '\n' ' ')"
check "eapol_test exit status 0 (rc=$rc)" test "$rc" -eq 0
check "eapol_test printed SUCCESS" grep -qx 'SUCCESS' "$LOG"
check "TLS 1.3 negotiated" grep -q "$TLS13_NEGOTIATED" "$LOG"
check "MS-MPPE keys from usg-radius match the supplicant MSK" \
    grep -q 'MPPE keys OK: 1  mismatch: 0' "$LOG"
check "$ANON_IDENTITY_CHECK" grep -q "$ANON_IDENTITY_SENT" "$LOG"
check "every Access-Request carries User-Name @usg.test" all_user_names_are "$LOG" 1 '@usg.test'
check "no Access-Request carries the permanent identity" no_user_name "$LOG" 1 "$SAN_USER"
check "the Access-Accept carries User-Name sanuser@usg.test (certificate Peer-Id)" \
    all_user_names_are "$LOG" 2 "$SAN_USER"
check "the Access-Accept carries exactly one User-Name" one_user_name_per_message "$LOG" 2

# ---------------------------------------------------------------------------
section "22b. EAP-TLS: anonymous NAI anonymous@usg.test -> usg-radius proxy -> usg-radius home server"
# The proxy routes on the realm, re-keys the MS-MPPE keys for the NAS hop and
# relays the Access-Accept's User-Name unchanged.
LOG=$LOGDIR/eap-tls-anon-via-proxy.log
eapol_test -c /etc/eapol_test/eap-tls-usg-anon-proxy.conf -a "$PROXY" -p 1812 \
    -s "$NAS_PROXY_SECRET" -r 0 -t 15 -e >"$LOG" 2>&1
rc=$?
summarize_eapol "$LOG"
echo "    Access-Accept User-Name(s): $(radius_user_names "$LOG" 2 | tr '\n' ' ')"
check "eapol_test exit status 0 (rc=$rc)" test "$rc" -eq 0
check "eapol_test printed SUCCESS" grep -qx 'SUCCESS' "$LOG"
check "MS-MPPE keys re-keyed by the proxy match the supplicant MSK (MPPE keys OK: 1  mismatch: 0)" \
    grep -q 'MPPE keys OK: 1  mismatch: 0' "$LOG"
check "every Access-Request carries User-Name anonymous@usg.test" \
    all_user_names_are "$LOG" 1 'anonymous@usg.test'
check "the Access-Accept relayed by the proxy carries User-Name sanuser@usg.test" \
    all_user_names_are "$LOG" 2 "$SAN_USER"
check "the relayed Access-Accept carries exactly one User-Name" one_user_name_per_message "$LOG" 2
check "$ANON_IDENTITY_CHECK" grep -q "$ANON_IDENTITY_SENT" "$LOG"
check "no Access-Request carries the permanent identity" no_user_name "$LOG" 1 "$SAN_USER"

# ---------------------------------------------------------------------------
section "23a. EAP-TLS: anonymous NAI in a realm the certificate does not name (@other.test) -> usg-radius home server (rejected)"
# RFC 9190 2.1.7: the anonymous realm is derived from the certificate NAI.
# run.sh checks reason=anonymous_realm_mismatch.
LOG=$LOGDIR/eap-tls-anon-wrongrealm-usg-home.log
eapol_test -c /etc/eapol_test/eap-tls-usg-anon-wrongrealm.conf -a "$USG_HOME" -p 1812 \
    -s "$NAS_USGHOME_SECRET" -r 0 -t 15 -e >"$LOG" 2>&1
rc=$?
summarize_eapol "$LOG"
check_anon_rejected "$LOG" "$rc"
check_access_denied_alert "$LOG"

# ---------------------------------------------------------------------------
section "23b. EAP-TLS: anonymous NAI with a CN-only certificate -> usg-radius home server (rejected)"
# The Subject CN is never a Peer-Id for an anonymous NAI. run.sh checks
# reason=anonymous_no_peer_id.
LOG=$LOGDIR/eap-tls-anon-cnonly-usg-home.log
eapol_test -c /etc/eapol_test/eap-tls-usg-anon-cnonly.conf -a "$USG_HOME" -p 1812 \
    -s "$NAS_USGHOME_SECRET" -r 0 -t 15 -e >"$LOG" 2>&1
rc=$?
summarize_eapol "$LOG"
check_anon_rejected "$LOG" "$rc"
check_access_denied_alert "$LOG"

# ---------------------------------------------------------------------------
section "23c. EAP-TLS: anonymous NAI over TLS 1.2 -> usg-radius home server (rejected)"
# Over TLS 1.2 the client Certificate is sent in clear, so the anonymous mode
# is TLS 1.3 only. run.sh checks reason=anonymous_requires_tls13.
LOG=$LOGDIR/eap-tls-anon-tls12-usg-home.log
eapol_test -c /etc/eapol_test/eap-tls-usg-anon-tls12.conf -a "$USG_HOME" -p 1812 \
    -s "$NAS_USGHOME_SECRET" -r 0 -t 15 -e >"$LOG" 2>&1
rc=$?
summarize_eapol "$LOG"
check "TLS 1.2 negotiated" grep -q 'Using TLS version TLSv1.2' "$LOG"
check_anon_rejected "$LOG" "$rc"
check_access_denied_alert "$LOG"

# ---------------------------------------------------------------------------
section "24a. EAP-TEAP: anonymous outer identity @usg.test + Phase 1 client certificate -> usg-radius (RFC 9930 2, 3.7)"
# The outer identity (User-Name) is "@usg.test"; the certificate
# (rfc822Name sanuser@usg.test) travels in the TLS 1.2 handshake and the inner
# identity sanuser@usg.test inside the tunnel. usg-home-teapcert binds the
# certificate to the inner identity and authorizes the inner identity, which
# it returns as User-Name in the Access-Accept. run.sh checks
# matched_by=rfc822_name in usg-home-teapcert's log.
LOG=$LOGDIR/eap-teap-cert-anon-usg-home.log
eapol_test -c /etc/eapol_test/eap-teap-usg-cert-anon.conf -a "$USG_HOME_TEAPCERT" -p 1812 \
    -s "$NAS_USGHOME_SECRET" -r 0 -t 15 >"$LOG" 2>&1
rc=$?
summarize_eapol "$LOG"
echo "    Access-Request User-Name(s): $(radius_user_names "$LOG" 1 | sort -u | tr '\n' ' ')"
echo "    Access-Accept User-Name(s): $(radius_user_names "$LOG" 2 | tr '\n' ' ')"
check "eapol_test exit status 0 (rc=$rc)" test "$rc" -eq 0
check "eapol_test printed SUCCESS" grep -qx 'SUCCESS' "$LOG"
check "TLS 1.2 negotiated for the TEAP tunnel" grep -q "$TLS12_NEGOTIATED" "$LOG"
check "$ANON_IDENTITY_CHECK" grep -q "$ANON_IDENTITY_SENT" "$LOG"
check "peer completed Phase 2 after the certificate was bound to the inner identity" \
    grep -q 'EAP-TEAP: Authentication completed successfully' "$LOG"
check "MS-MPPE keys from usg-radius match the supplicant TEAP MSK" \
    grep -q 'MPPE keys OK: 1  mismatch: 0' "$LOG"
check "every Access-Request carries User-Name @usg.test" all_user_names_are "$LOG" 1 '@usg.test'
check "no Access-Request carries the inner identity" no_user_name "$LOG" 1 "$SAN_USER"
check "the Access-Accept carries User-Name sanuser@usg.test (inner identity)" \
    all_user_names_are "$LOG" 2 "$SAN_USER"
check "the Access-Accept carries exactly one User-Name" one_user_name_per_message "$LOG" 2

# ---------------------------------------------------------------------------
section "24b. EAP-TEAP: Phase 1 certificate naming another user than the inner identity -> usg-radius (rejected)"
# Inner identity otheruser@usg.test with its correct password, certificate for
# sanuser@usg.test. run.sh checks reason=san_mismatch.
LOG=$LOGDIR/eap-teap-cert-mismatch-usg-home.log
eapol_test -c /etc/eapol_test/eap-teap-usg-cert-mismatch.conf -a "$USG_HOME_TEAPCERT" -p 1812 \
    -s "$NAS_USGHOME_SECRET" -r 0 -t 15 >"$LOG" 2>&1
rc=$?
summarize_eapol "$LOG"
check_anon_rejected "$LOG" "$rc"
check_teap_failure "$LOG"
check "no key material was emitted" sh -c "! grep -q 'MS-MPPE-' '$LOG'"
check_no_tls_alert "$LOG"

# ---------------------------------------------------------------------------
section "24c. EAP-TEAP: anonymous outer identity @usg.test, inner identity in another realm -> usg-radius (rejected)"
# Inner identity realmuser@other.test with its correct password. run.sh checks
# reason=anonymous_realm_mismatch.
LOG=$LOGDIR/eap-teap-cert-wrongrealm-usg-home.log
eapol_test -c /etc/eapol_test/eap-teap-usg-cert-wrongrealm.conf -a "$USG_HOME_TEAPCERT" -p 1812 \
    -s "$NAS_USGHOME_SECRET" -r 0 -t 15 >"$LOG" 2>&1
rc=$?
summarize_eapol "$LOG"
check_anon_rejected "$LOG" "$rc"
check_teap_failure "$LOG"
check "no key material was emitted" sh -c "! grep -q 'MS-MPPE-' '$LOG'"

# ---------------------------------------------------------------------------
section "24d. EAP-TEAP: anonymous outer identity anonymous@usg.test -> usg-radius proxy -> usg-radius home server"
# No client certificate. usg-home authorizes the inner identity
# teapuser@usg.test; the proxy relays the Access-Accept's User-Name unchanged
# and re-keys the MS-MPPE keys. run.sh checks authorized_identity in
# usg-home's log.
LOG=$LOGDIR/eap-teap-anon-via-proxy.log
eapol_test -c /etc/eapol_test/eap-teap-usg-anon-proxy.conf -a "$PROXY" -p 1812 \
    -s "$NAS_PROXY_SECRET" -r 0 -t 15 >"$LOG" 2>&1
rc=$?
summarize_eapol "$LOG"
echo "    Access-Accept User-Name(s): $(radius_user_names "$LOG" 2 | tr '\n' ' ')"
check "eapol_test exit status 0 (rc=$rc)" test "$rc" -eq 0
check "eapol_test printed SUCCESS" grep -qx 'SUCCESS' "$LOG"
check "$ANON_IDENTITY_CHECK" grep -q "$ANON_IDENTITY_SENT" "$LOG"
check "MS-MPPE keys re-keyed by the proxy match the supplicant TEAP MSK" \
    grep -q 'MPPE keys OK: 1  mismatch: 0' "$LOG"
check "every Access-Request carries User-Name anonymous@usg.test" \
    all_user_names_are "$LOG" 1 'anonymous@usg.test'
check "no Access-Request carries the inner identity" no_user_name "$LOG" 1 'teapuser@usg.test'
check "the Access-Accept relayed by the proxy carries User-Name teapuser@usg.test (inner identity)" \
    all_user_names_are "$LOG" 2 'teapuser@usg.test'
check "the relayed Access-Accept carries exactly one User-Name" one_user_name_per_message "$LOG" 2

# ---------------------------------------------------------------------------
section "24e. EAP-TEAP: anonymous outer identity @usg.test, no client certificate, inner identity in another realm -> usg-radius (rejected)"
# The realm rule in isolation (24c also presents a certificate that names
# another user): usg-home does not require a Phase 1 certificate, none is
# sent, and realmuser@other.test has a stored password there that the peer
# sends correctly. Only RFC 9930 4.2.6 (code 1021) / RFC 7542 2.6 can refuse
# it. run.sh checks reason=anonymous_realm_mismatch in usg-home's log.
LOG=$LOGDIR/eap-teap-anon-wrongrealm-usg-home.log
eapol_test -c /etc/eapol_test/eap-teap-usg-anon-wrongrealm.conf -a "$USG_HOME" -p 1812 \
    -s "$NAS_USGHOME_SECRET" -r 0 -t 15 >"$LOG" 2>&1
rc=$?
summarize_eapol "$LOG"
check_anon_rejected "$LOG" "$rc"
check "$ANON_IDENTITY_CHECK" grep -q "$ANON_IDENTITY_SENT" "$LOG"
check_teap_failure "$LOG"
check "no key material was emitted" sh -c "! grep -q 'MS-MPPE-' '$LOG'"

# ---------------------------------------------------------------------------
section "31a. EAP-TLS: certificate from an untrusted CA, fragmented client flight, TLS 1.3 -> usg-radius home server (rejected)"
# TLS failures rustls detects itself (31a-31e): its alert reaches the peer
# before the EAP-Failure. run.sh counts them in the servers' logs.
LOG=$LOGDIR/eap-tls-untrusted-usg-home.log
eapol_test -c /etc/eapol_test/eap-tls-usg-untrusted.conf -a "$USG_HOME" -p 1812 \
    -s "$NAS_USGHOME_SECRET" -r 0 -t 15 -e >"$LOG" 2>&1
rc=$?
summarize_eapol "$LOG"
check_anon_rejected "$LOG" "$rc"
check "control: the supplicant really fragmented" grep -q 'more fragments will follow' "$LOG"
check "TLS 1.3 negotiated" grep -q "$TLS13_NEGOTIATED" "$LOG"
check_eap_tls_alert "$LOG" 'unknown CA'

# ---------------------------------------------------------------------------
section "31b. EAP-TLS: certificate from an untrusted CA, TLS 1.2 -> usg-radius proxy -> usg-radius home server (rejected)"
LOG=$LOGDIR/eap-tls-untrusted-tls12-via-proxy.log
eapol_test -c /etc/eapol_test/eap-tls-usg-untrusted-tls12.conf -a "$PROXY" -p 1812 \
    -s "$NAS_PROXY_SECRET" -r 0 -t 15 -e >"$LOG" 2>&1
rc=$?
summarize_eapol "$LOG"
check_anon_rejected "$LOG" "$rc"
check "control: the supplicant really fragmented" grep -q 'more fragments will follow' "$LOG"
check "TLS 1.2 negotiated" grep -q 'Using TLS version TLSv1.2' "$LOG"
check_eap_tls_alert "$LOG" 'unknown CA'

# ---------------------------------------------------------------------------
section "31c. EAP-TLS: ClientHello offering TLS 1.1 only -> usg-radius home server (rejected)"
# A TLS 1.1 ClientHello has no signature_algorithms extension, which rustls
# checks before the version, so its alert is handshake_failure rather than
# protocol_version. Nothing is encrypted yet: the alert is a plaintext record.
LOG=$LOGDIR/eap-tls-tls11-usg-home.log
eapol_test -c /etc/eapol_test/eap-tls-usg-tls11.conf -a "$USG_HOME" -p 1812 \
    -s "$NAS_USGHOME_SECRET" -r 0 -t 15 -e >"$LOG" 2>&1
rc=$?
summarize_eapol "$LOG"
check_anon_rejected "$LOG" "$rc"
check_eap_tls_alert "$LOG" 'handshake failure'

# ---------------------------------------------------------------------------
section "31d. EAP-TEAP: required Phase 1 client certificate missing -> usg-radius (rejected)"
# The alert is certificate_required(116), for which this OpenSSL (3.0) has no
# name; the unit test eap_teap_phase1_failures_send_their_alert_then_reject
# checks the description.
LOG=$LOGDIR/eap-teap-nocert-usg-home.log
eapol_test -c /etc/eapol_test/eap-teap-usg-nocert.conf -a "$USG_HOME_TEAPCERT" -p 1812 \
    -s "$NAS_USGHOME_SECRET" -r 0 -t 15 >"$LOG" 2>&1
rc=$?
summarize_eapol "$LOG"
check_anon_rejected "$LOG" "$rc"
check "no key material was emitted" sh -c "! grep -q 'MS-MPPE-' '$LOG'"
check_tls_alert "$LOG" 'unknown'

# ---------------------------------------------------------------------------
section "31e. EAP-TEAP: Phase 1 certificate from an untrusted CA -> usg-radius (rejected)"
LOG=$LOGDIR/eap-teap-untrusted-usg-home.log
eapol_test -c /etc/eapol_test/eap-teap-usg-untrusted.conf -a "$USG_HOME_TEAPCERT" -p 1812 \
    -s "$NAS_USGHOME_SECRET" -r 0 -t 15 >"$LOG" 2>&1
rc=$?
summarize_eapol "$LOG"
check_anon_rejected "$LOG" "$rc"
check "no key material was emitted" sh -c "! grep -q 'MS-MPPE-' '$LOG'"
check_tls_alert "$LOG" 'unknown CA'

# ---------------------------------------------------------------------------
# Scenarios 32 to 34 and 39 to 43 (proxy-tests.sh prints their headings): two NASes with
# the same Identifier at once over UDP and RadSec, a non-UTF-8 User-Password, a NAS
# without Message-Authenticator, a home server that never answers, and a NAS that must
# send a Message-Authenticator (41, to usg-home-policy-pap without the proxy), and a
# NAS that retransmits after the proxy's answer (42), and failover to another home
# server and EAP in a round-robin pool (43).
# run.sh checks the Identifiers FreeRADIUS saw, how many requests of 42 it got, and
# which server got the requests of 43.
PROXY=$PROXY NAS_PROXY_SECRET=$NAS_PROXY_SECRET \
    USG_HOME_POLICY_PAP=$USG_HOME_POLICY_PAP NAS_USGHOME_SECRET=$NAS_USGHOME_SECRET proxy-tests.sh
failures=$((failures + $?))

# ---------------------------------------------------------------------------
# TLS session resumption (scenario 35). `eapol_test -r 1` authenticates, then
# reauthenticates in the same process. wpa_supplicant keeps the TLS session of
# an EAP-TLS conversation and offers it the second time if the server made it
# resumable (TLS 1.3: a NewSessionTicket; TLS 1.2: a session ID or ticket). It
# never offers one for EAP-TEAP, so 35d stays a full handshake. 35a is the
# control against another server that resumes. That a revoked or expired
# certificate is not resumed is covered by unit tests: this harness loads its
# CRLs at start-up, and a restart would empty the session cache.
PAT_REAUTH='eapol_test: Triggering EAP reauthentication'
PAT_RESUMED='OpenSSL: Handshake finished - resumed=1'
PAT_NOT_RESUMED='OpenSSL: Handshake finished - resumed=0'
PAT_TICKET='(handshake/new session ticket)'
PAT_SERVER_CERT_VERIFIED='EAP: Status notification: remote certificate verification (param=success)'
# Both conversations of a -r 1 run succeeded with matching keys.
check_reauth_succeeded() { # check_reauth_succeeded <log> <rc>
    _crs_log=$1 _crs_rc=$2
    check "eapol_test exit status 0 (rc=$_crs_rc)" test "$_crs_rc" -eq 0
    check "eapol_test printed SUCCESS" grep -qx 'SUCCESS' "$_crs_log"
    check "the peer reauthenticated once" test "$(grep -cF "$PAT_REAUTH" "$_crs_log")" -eq 1
    check "MS-MPPE keys match the supplicant MSK in both conversations (MPPE keys OK: 2  mismatch: 0)" \
        grep -q 'MPPE keys OK: 2  mismatch: 0' "$_crs_log"
}
# The part of <log> after the reauthentication started, in <log>.reauth.
split_reauth() { # split_reauth <log>
    _sr_log=$1
    awk -v p="$PAT_REAUTH" 'seen { print } index($0, p) { seen = 1 }' "$_sr_log" >"$_sr_log.reauth"
}
# The second handshake was a full one.
check_full_reauth() { # check_full_reauth <log>
    _cfr_log=$1
    split_reauth "$_cfr_log"
    check "the reauthentication was a full TLS handshake" grep -qF "$PAT_NOT_RESUMED" "$_cfr_log.reauth"
    check "no handshake was resumed" sh -c "! grep -qF '$PAT_RESUMED' '$_cfr_log'"
    check "the peer verified the server certificate again" grep -qF "$PAT_SERVER_CERT_VERIFIED" "$_cfr_log.reauth"
}
# The second handshake resumed the session of the first, which was a full one.
check_resumed_reauth() { # check_resumed_reauth <log>
    _crr_log=$1
    split_reauth "$_crr_log"
    check "the first login was a full TLS handshake" grep -qF "$PAT_NOT_RESUMED" "$_crr_log"
    check "the reauthentication resumed the TLS session" grep -qF "$PAT_RESUMED" "$_crr_log.reauth"
    check "the reauthentication was not a full handshake" sh -c "! grep -qF '$PAT_NOT_RESUMED' '$_crr_log.reauth'"
    check "no server certificate in the resumed handshake" \
        sh -c "! grep -qF '$PAT_SERVER_CERT_VERIFIED' '$_crr_log.reauth'"
}

section "35a. Control: EAP-TLS reauthentication -> usg-radius proxy -> FreeRADIUS with its session cache on (resumed)"
LOG=$LOGDIR/eap-tls-reauth-freeradius.log
eapol_test -c /etc/eapol_test/eap-tls-freeradius.conf -a "$PROXY" -p 1812 \
    -s "$NAS_PROXY_SECRET" -r 1 -t 20 >"$LOG" 2>&1
rc=$?
summarize_eapol "$LOG"
check_reauth_succeeded "$LOG" "$rc"
split_reauth "$LOG"
check "control: FreeRADIUS sent a NewSessionTicket" grep -qF "$PAT_TICKET" "$LOG"
check "control: the reauthentication resumed the TLS session" grep -qF "$PAT_RESUMED" "$LOG.reauth"
check "control: no server certificate in the resumed handshake" \
    sh -c "! grep -qF '$PAT_SERVER_CERT_VERIFIED' '$LOG.reauth'"

# ---------------------------------------------------------------------------
section "35b. EAP-TLS reauthentication, TLS 1.3 -> usg-radius home server (resumed, RFC 9190 2.1.3)"
LOG=$LOGDIR/eap-tls-reauth-usg-home.log
eapol_test -c /etc/eapol_test/eap-tls-usg.conf -a "$USG_HOME" -p 1812 \
    -s "$NAS_USGHOME_SECRET" -r 1 -t 20 >"$LOG" 2>&1
rc=$?
summarize_eapol "$LOG"
check_reauth_succeeded "$LOG" "$rc"
check "TLS 1.3 negotiated" grep -q "$TLS13_NEGOTIATED" "$LOG"
check "the server sent a NewSessionTicket" grep -qF "$PAT_TICKET" "$LOG"
check_resumed_reauth "$LOG"
check "peer ACKed the RFC 9190 commitment of the reauthentication" grep -qF "$PAT_COMMITMENT_ACK" "$LOG.reauth"

# ---------------------------------------------------------------------------
section "35c. EAP-TLS reauthentication, TLS 1.2 -> usg-radius home server (resumed by session ID)"
LOG=$LOGDIR/eap-tls-reauth-tls12-usg-home.log
eapol_test -c /etc/eapol_test/eap-tls-usg-reauth-tls12.conf -a "$USG_HOME" -p 1812 \
    -s "$NAS_USGHOME_SECRET" -r 1 -t 20 >"$LOG" 2>&1
rc=$?
summarize_eapol "$LOG"
check_reauth_succeeded "$LOG" "$rc"
check "TLS 1.2 negotiated" grep -q 'Using TLS version TLSv1.2' "$LOG"
check "the server sent no NewSessionTicket (TLS 1.2 resumes by session ID)" \
    sh -c "! grep -qF '$PAT_TICKET' '$LOG'"
check_resumed_reauth "$LOG"

# ---------------------------------------------------------------------------
section "35d. EAP-TEAP reauthentication, TLS 1.2 -> usg-radius home server (the peer offers no session: full Phase 1 handshake)"
LOG=$LOGDIR/eap-teap-reauth-usg-home.log
eapol_test -c /etc/eapol_test/eap-teap-usg.conf -a "$USG_HOME" -p 1812 \
    -s "$NAS_USGHOME_SECRET" -r 1 -t 20 >"$LOG" 2>&1
rc=$?
summarize_eapol "$LOG"
check_reauth_succeeded "$LOG" "$rc"
check_full_reauth "$LOG"
check "peer completed Phase 2 again" grep -q 'EAP-TEAP: Authentication completed successfully' "$LOG.reauth"

# ---------------------------------------------------------------------------
section "35e. EAP-TLS reauthentication, TLS 1.3 -> usg-radius with eap.tls_session_resumption = false (full handshake, no ticket)"
LOG=$LOGDIR/eap-tls-reauth-off-usg-home.log
eapol_test -c /etc/eapol_test/eap-tls-usg.conf -a "$USG_HOME_TEAPCERT" -p 1812 \
    -s "$NAS_USGHOME_SECRET" -r 1 -t 20 >"$LOG" 2>&1
rc=$?
summarize_eapol "$LOG"
check_reauth_succeeded "$LOG" "$rc"
check "TLS 1.3 negotiated" grep -q "$TLS13_NEGOTIATED" "$LOG"
check_full_reauth "$LOG"
check "the server sent no NewSessionTicket" sh -c "! grep -qF '$PAT_TICKET' '$LOG'"

# ---------------------------------------------------------------------------
# Authorization policy (scenario 36), usg-radius/policy-station.json: station
# "guest" is refused, any other gets VLAN 10, and the NAS "no-station-id", which
# is known not to send Called-Station-Id, gets VLAN 20. A policy must be
# decided on what the request holds, so a missing or contradictory attribute
# is an Access-Reject (RFC 2865 4.3). eapol_test sends no Called-Station-Id
# of its own. run.sh checks the reasons in the servers' logs.
POLICY_USER='policyuser@usg.test'
policy_eap() { # policy_eap <log> <eapol_test -N options...>: sets rc
    LOG=$1; shift
    eapol_test -c /etc/eapol_test/eap-tls-usg.conf -a "$USG_HOME_POLICY" -p 1812 \
        -s "$NAS_USGHOME_SECRET" -r 0 -t 15 -e "$@" >"$LOG" 2>&1
    rc=$?
    summarize_eapol "$LOG"
}
check_policy_accept() { # check_policy_accept <log> <rc> <VLAN> <hex of tag 1 and VLAN>
    _cpa_log=$1 _cpa_rc=$2 _cpa_vlan=$3 _cpa_hex=$4
    check "eapol_test exit status 0 (rc=$_cpa_rc)" test "$_cpa_rc" -eq 0
    check "eapol_test printed SUCCESS" grep -qx 'SUCCESS' "$_cpa_log"
    check "MS-MPPE keys from usg-radius match the supplicant MSK" \
        grep -q 'MPPE keys OK: 1  mismatch: 0' "$_cpa_log"
    check "the Access-Accept carries Tunnel-Private-Group-Id $_cpa_vlan" \
        test "$(radius_attr_values "$_cpa_log" 2 $ATTR_TUNNEL_GROUP)" = "$_cpa_hex"
    check "$MSG_NO_REPLY_MESSAGE (Access-Accept)" attr_count_is "$_cpa_log" 2 $ATTR_REPLY_MESSAGE 0
    check "$MSG_NO_REPLY_MESSAGE (Access-Challenge)" attr_count_is "$_cpa_log" 11 $ATTR_REPLY_MESSAGE 0
}
check_policy_reject() { # check_policy_reject <log> <rc>
    _cpr_log=$1 _cpr_rc=$2
    check_anon_rejected "$_cpr_log" "$_cpr_rc"
    check_access_denied_alert "$_cpr_log"
    radius_attr_values "$_cpr_log" 3 $ATTR_EAP_MESSAGE >"$_cpr_log.reject-eap"
    check "the Access-Reject carries one EAP-Message" attr_count_is "$_cpr_log" 3 $ATTR_EAP_MESSAGE 1
    check "the Access-Reject carries an EAP-Failure (RFC 3579 2.6.3)" \
        grep -qx '04[0-9a-f][0-9a-f]0004' "$_cpr_log.reject-eap"
    check "the Access-Reject carries no vendor attribute, so no MS-MPPE key" \
        attr_count_is "$_cpr_log" 3 $ATTR_VENDOR 0
}
# PAP with the correct password. The transcript is kept without the password.
policy_pap() { # policy_pap <log> <server> [attribute line]
    _pp_log=$1 _pp_server=$2 _pp_line=${3:-}
    printf 'User-Name = "%s"\nUser-Password = "%s"\nNAS-Identifier = "interop-nas"\nMessage-Authenticator = 0x00\n%s\n' \
        "$POLICY_USER" "$POLICY_USER_PASSWORD" "$_pp_line" |
        radclient -x -t 5 -r 1 "$_pp_server" auth "$NAS_USGHOME_SECRET" 2>&1 | grep -v 'Password = ' >"$_pp_log"
    grep -E 'Received|Reply-Message|Tunnel-|No reply' "$_pp_log" | sed "$SED_INDENT"
}
check_policy_pap_reject() { # check_policy_pap_reject <log>
    _cppr_log=$1
    check "Access-Reject received (not a timeout, not an accept)" grep -q "$PAT_ACCESS_REJECT" "$_cppr_log"
    check "it is not the reject of a failed authentication (its Reply-Message is absent)" \
        sh -c "! grep -qF '$PAT_LOCAL_REJECT_REPLY' '$_cppr_log'"
}

section "36a. Authorization policy, EAP-TLS: Called-Station-Id staff -> usg-radius (accepted, VLAN 10)"
policy_eap "$LOGDIR/policy-eap-staff.log" -N 32:s:interop-nas -N 30:s:staff
check_policy_accept "$LOG" "$rc" 10 013130

section "36b. Authorization policy, EAP-TLS: Called-Station-Id guest -> usg-radius (rejected by the rule)"
policy_eap "$LOGDIR/policy-eap-guest.log" -N 32:s:interop-nas -N 30:s:guest
check_policy_reject "$LOG" "$rc"

section "36c. Authorization policy, EAP-TLS: no Called-Station-Id -> usg-radius (rejected, the rule cannot be decided)"
policy_eap "$LOGDIR/policy-eap-missing.log" -N 32:s:interop-nas
check "control: no Access-Request carries a Called-Station-Id" attr_count_is "$LOG" 1 $ATTR_CALLED_STATION 0
check_policy_reject "$LOG" "$rc"

section "36d. Authorization policy, EAP-TLS: Called-Station-Id staff and guest in one request -> usg-radius (rejected)"
policy_eap "$LOGDIR/policy-eap-repeated.log" -N 32:s:interop-nas -N 30:s:staff -N 30:s:guest
check "control: every Access-Request carries two Called-Station-Ids" attr_count_is "$LOG" 1 $ATTR_CALLED_STATION 2
check_policy_reject "$LOG" "$rc"

section "36e. Authorization policy, EAP-TLS: a NAS the policy knows to send no Called-Station-Id -> usg-radius (accepted, VLAN 20)"
policy_eap "$LOGDIR/policy-eap-present.log" -N 32:s:no-station-id
check "control: no Access-Request carries a Called-Station-Id" attr_count_is "$LOG" 1 $ATTR_CALLED_STATION 0
check_policy_accept "$LOG" "$rc" 20 013230

section "36f. Authorization policy, PAP: with and without Called-Station-Id -> usg-radius"
LOG=$LOGDIR/policy-pap-staff.log
policy_pap "$LOG" "$USG_HOME_POLICY_PAP" 'Called-Station-Id = "staff"'
check "Called-Station-Id staff: Access-Accept received" grep -q "$PAT_ACCESS_ACCEPT" "$LOG"
check "the Access-Accept carries Tunnel-Private-Group-Id 10" grep -qF 'Tunnel-Private-Group-Id:1 = "10"' "$LOG"
check "control: without EAP the Access-Accept carries the profile's Reply-Message" \
    grep -qF 'Reply-Message = "welcome to VLAN 10"' "$LOG"
# The same user and password, so only the missing attribute can cause the reject.
LOG=$LOGDIR/policy-pap-missing.log
policy_pap "$LOG" "$USG_HOME_POLICY_PAP"
check_policy_pap_reject "$LOG"
check "control: without EAP the Access-Reject carries the profile's Reply-Message" \
    grep -qF 'Reply-Message = "refused by the station rule"' "$LOG"

section "36g. Authorization policy, PAP: a default profile without policy sets -> usg-radius (rejected)"
LOG=$LOGDIR/policy-pap-default.log
policy_pap "$LOG" "$USG_HOME_POLICY_DEFAULT"
check_policy_pap_reject "$LOG"
check "the Access-Reject carries the default profile's Reply-Message" \
    grep -qF 'Reply-Message = "refused by the default profile"' "$LOG"

# ---------------------------------------------------------------------------
# A TLS 1.2 client without the Extended Master Secret extension (RFC 7627 5.4,
# scenario 37): the supplicants of scenarios 35c, 12 and 4, with an OpenSSL
# configuration that leaves the extension out. Those scenarios are the controls
# with the extension; 37c shows that this client is otherwise able to log in.
# run.sh checks the reason in usg-home's log.
NO_EMS=/etc/eapol_test/openssl-no-ems.conf
# The peer read a TLS alert and sent no Access-Request after it.
no_request_after_alert() { # no_request_after_alert <log>
    _nra_log=$1
    awk -v a="$PAT_REMOTE_ALERT" '
        index($0, a) { alert = 1 }
        alert && /RADIUS message: code=1 / { bad = 1 }
        END { exit !(alert && !bad) }
    ' "$_nra_log"
}
PAT_TLS12='Using TLS version TLSv1.2'

section "37a. EAP-TLS: TLS 1.2 client without Extended Master Secret -> usg-radius home server (rejected, RFC 7627 5.4)"
LOG=$LOGDIR/eap-tls-no-ems-usg-home.log
OPENSSL_CONF=$NO_EMS eapol_test -c /etc/eapol_test/eap-tls-usg-reauth-tls12.conf -a "$USG_HOME" -p 1812 \
    -s "$NAS_USGHOME_SECRET" -r 0 -t 15 >"$LOG" 2>&1
rc=$?
summarize_eapol "$LOG"
check_anon_rejected "$LOG" "$rc"
check "no key material was emitted" sh -c "! grep -q 'MS-MPPE-' '$LOG'"
check_eap_tls_alert "$LOG" 'handshake failure'

section "37b. EAP-TEAP: TLS 1.2 client without Extended Master Secret -> usg-radius home server (rejected, RFC 7627 5.4)"
LOG=$LOGDIR/eap-teap-no-ems-usg-home.log
OPENSSL_CONF=$NO_EMS eapol_test -c /etc/eapol_test/eap-teap-usg-tls12.conf -a "$USG_HOME" -p 1812 \
    -s "$NAS_USGHOME_SECRET" -r 0 -t 15 >"$LOG" 2>&1
rc=$?
summarize_eapol "$LOG"
# wpa_supplicant's EAP-TEAP gives up on an alert that arrives this early and
# does not answer it, so the server has no Response to send the EAP-Failure to
# (its EAP-TLS does answer, 37a). Unit tests cover that part:
# eap_teap_tls12_requires_the_extension the reject after an answer,
# eap_access_reject_carries_eap_failure the EAP-Failure in the packet.
check "eapol_test exit status non-zero (rc=$rc)" test "$rc" -ne 0
check "$MSG_PRINTED_FAILURE" sh -c "grep -qx 'FAILURE' '$LOG' && ! grep -qx 'SUCCESS' '$LOG'"
check "no Access-Accept received" sh -c "! grep -q 'RADIUS message: code=2 ' '$LOG'"
check "no key material was emitted" sh -c "! grep -q 'MS-MPPE-' '$LOG'"
check "peer received the server's fatal TLS alert: handshake failure (RFC 9930 3.9.2)" \
    grep -qF "$PAT_REMOTE_ALERT (param=handshake failure)" "$LOG"
check "OpenSSL reported the alert as fatal handshake failure" \
    grep -qxF "$PAT_SSL_FATAL_ALERT:handshake failure" "$LOG"
check "the peer ended the conversation on the alert, without an answer" \
    no_request_after_alert "$LOG"

section "37c. Control: the same TLS 1.2 client -> usg-radius proxy -> FreeRADIUS, which does not require the extension (accepted)"
LOG=$LOGDIR/eap-tls-no-ems-freeradius.log
OPENSSL_CONF=$NO_EMS eapol_test -c /etc/eapol_test/eap-tls-freeradius-tls12.conf -a "$PROXY" -p 1812 \
    -s "$NAS_PROXY_SECRET" -r 0 -t 15 >"$LOG" 2>&1
rc=$?
summarize_eapol "$LOG"
check "eapol_test exit status 0 (rc=$rc)" test "$rc" -eq 0
check "eapol_test printed SUCCESS" grep -qx 'SUCCESS' "$LOG"
check "TLS 1.2 negotiated" grep -q "$PAT_TLS12" "$LOG"

section "37d. EAP-TLS: the same client over TLS 1.3 -> usg-radius home server (accepted, TLS 1.3 needs no extension)"
LOG=$LOGDIR/eap-tls-no-ems-tls13-usg-home.log
OPENSSL_CONF=$NO_EMS eapol_test -c /etc/eapol_test/eap-tls-usg.conf -a "$USG_HOME" -p 1812 \
    -s "$NAS_USGHOME_SECRET" -r 0 -t 15 -e >"$LOG" 2>&1
rc=$?
summarize_eapol "$LOG"
check "eapol_test exit status 0 (rc=$rc)" test "$rc" -eq 0
check "eapol_test printed SUCCESS" grep -qx 'SUCCESS' "$LOG"
check "TLS 1.3 negotiated" grep -q "$TLS13_NEGOTIATED" "$LOG"
check "MS-MPPE keys match the supplicant MSK" grep -q 'MPPE keys OK: 1  mismatch: 0' "$LOG"

# RFC 3579 3.1: an EAP packet may be split over several EAP-Message attributes.
# An EAP-Success from the peer is rejected; the EAP-Failure must carry its
# Identifier, 0x2a, which only the second attribute holds.
section "38. EAP-Message with one octet in the first attribute -> usg-radius (rejected, EAP-Failure with the peer's Identifier)"
LOG=$LOGDIR/eap-split.log
printf 'User-Name = "%s"\nNAS-Identifier = "interop-nas"\nEAP-Message = 0x03\nEAP-Message += 0x2a0004\nMessage-Authenticator = 0x00\n' \
    "$POLICY_USER" | radclient -x -t 5 -r 1 "$USG_HOME_POLICY" auth "$NAS_USGHOME_SECRET" >"$LOG" 2>&1
grep -E 'Sent|Received|EAP-Message|Reply-Message|No reply' "$LOG" | sed "$SED_INDENT"
sed -n '/^Received /,$p' "$LOG" >"$LOG.reply"
check "control: the Access-Request carries two EAP-Messages" \
    test "$(sed '/^Received /,$d' "$LOG" | grep -c 'EAP-Message')" -eq 2
check "Access-Reject received (radclient verified its authenticators)" grep -q "$PAT_ACCESS_REJECT" "$LOG.reply"
check "the Access-Reject carries EAP-Failure with Identifier 0x2a" grep -qE 'EAP-Message = 0x042a0004$' "$LOG.reply"
check "the Access-Reject carries no Reply-Message (RFC 3579 2.6.5)" sh -c "! grep -q 'Reply-Message' '$LOG.reply'"

# ---------------------------------------------------------------------------
# Requests that are authentic but cannot be accepted get an Access-Reject, the
# others nothing (scenario 44; refusal-tests.sh prints its headings). run.sh
# checks that the proxy did not forward those of 44a.
PROXY=$PROXY NAS_PROXY_SECRET=$NAS_PROXY_SECRET USG_HOME=$USG_HOME \
    USG_HOME_POLICY_PAP=$USG_HOME_POLICY_PAP NAS_USGHOME_SECRET=$NAS_USGHOME_SECRET refusal-tests.sh
failures=$((failures + $?))

# ---------------------------------------------------------------------------
# Framed-MTU (scenario 45): no EAP packet of the server is larger than Framed-MTU
# less the 4 octets of the IEEE 802.1X header (RFC 3579 2.4). -N replaces the
# Framed-MTU 1400 that eapol_test sends by itself. The certificate flight is
# smaller than the 1020 octets a server sends without a limit (956 for EAP-TLS),
# so the values here are well below that: the flight fills at least one packet,
# and the largest one is exactly the limit.
ATTR_FRAMED_MTU=12
framed_mtu_login() { # framed_mtu_login <log> <config> <server> <secret> <Framed-MTU>: sets rc
    LOG=$1 _fml_mtu=$5
    eapol_test -c "/etc/eapol_test/$2" -a "$3" -p 1812 -s "$4" -r 0 -t 15 \
        -N "$ATTR_FRAMED_MTU:d:$_fml_mtu" >"$LOG" 2>&1
    rc=$?
    summarize_eapol "$LOG"
    check "control: every Access-Request carries one Framed-MTU, $_fml_mtu" sh -c \
        "[ '$(radius_attr_values "$LOG" 1 $ATTR_FRAMED_MTU | sort -u)' = '$_fml_mtu' ]"
    check "control: no Access-Request has a second Framed-MTU" attr_count_is "$LOG" 1 $ATTR_FRAMED_MTU 1
    check_server_eap_size "$LOG" $((_fml_mtu - 4))
    check_l_bit "$LOG" fragmented
}
check_framed_mtu_accept() { # check_framed_mtu_accept <log> <rc>
    _cfa_log=$1 _cfa_rc=$2
    check "eapol_test exit status 0 and SUCCESS (rc=$_cfa_rc)" \
        sh -c "[ $_cfa_rc -eq 0 ] && grep -qx 'SUCCESS' '$_cfa_log'"
    check "MS-MPPE keys match the supplicant MSK" grep -q 'MPPE keys OK: 1  mismatch: 0' "$_cfa_log"
}
section "45a. EAP-TLS with Framed-MTU 500 -> usg-radius home server (RFC 3579 2.4)"
framed_mtu_login "$LOGDIR/eap-tls-mtu-usg-home.log" eap-tls-usg.conf "$USG_HOME" "$NAS_USGHOME_SECRET" 500
check_framed_mtu_accept "$LOG" "$rc"

section "45b. EAP-TEAP with Framed-MTU 500 -> usg-radius home server"
framed_mtu_login "$LOGDIR/eap-teap-mtu-usg-home.log" eap-teap-usg.conf "$USG_HOME" "$NAS_USGHOME_SECRET" 500
check_framed_mtu_accept "$LOG" "$rc"

section "45c. EAP-TLS with Framed-MTU 500 -> usg-radius proxy, which relays the attribute -> usg-radius home server"
framed_mtu_login "$LOGDIR/eap-tls-mtu-via-proxy.log" eap-tls-usg.conf "$PROXY" "$NAS_PROXY_SECRET" 500
check_framed_mtu_accept "$LOG" "$rc"

section "45d. EAP-TEAP, wrong password, Framed-MTU 200 -> usg-radius home server (the protected failure arrives)"
framed_mtu_login "$LOGDIR/eap-teap-mtu-badpass-usg-home.log" eap-teap-usg-badpass.conf "$USG_HOME" "$NAS_USGHOME_SECRET" 200
check "eapol_test exit status non-zero (rc=$rc)" test "$rc" -ne 0
check_teap_failure "$LOG"
check "$MSG_EAP_FAILURE" grep -q "$PAT_EAP_FAILURE" "$LOG"

# ---------------------------------------------------------------------------
section "46. EAP-TEAP: a realm with strip_realm, stripuser@strip.test -> usg-radius proxy -> usg-radius home server"
# The proxy forwards User-Name "stripuser". usg-home admits only an inner identity
# equal to the User-Name it got, and the inner one here has no realm, so the login
# succeeds only if the realm was removed. usg-home returns that User-Name (RFC
# 3579 3), and the proxy gives the NAS its own one back.
LOG=$LOGDIR/eap-teap-strip-realm-via-proxy.log
eapol_test -c /etc/eapol_test/eap-teap-usg-strip.conf -a "$PROXY" -p 1812 \
    -s "$NAS_PROXY_SECRET" -r 0 -t 15 >"$LOG" 2>&1
rc=$?
summarize_eapol "$LOG"
echo "    Access-Accept User-Name(s): $(radius_user_names "$LOG" 2 | tr '\n' ' ')"
check "eapol_test exit status 0 (rc=$rc)" test "$rc" -eq 0
check "eapol_test printed SUCCESS (usg-home got the User-Name without its realm)" grep -qx 'SUCCESS' "$LOG"
check "MS-MPPE keys re-keyed by the proxy match the supplicant TEAP MSK" \
    grep -q 'MPPE keys OK: 1  mismatch: 0' "$LOG"
check "control: every Access-Request of the NAS carries User-Name stripuser@strip.test" \
    all_user_names_are "$LOG" 1 'stripuser@strip.test'
check "the Access-Accept carries the User-Name that the NAS sent, stripuser@strip.test" \
    all_user_names_are "$LOG" 2 'stripuser@strip.test'
check "the relayed Access-Accept carries exactly one User-Name" one_user_name_per_message "$LOG" 2

# ---------------------------------------------------------------------------
section "result"
if [ "$failures" -eq 0 ]; then
    echo "ALL CHECKS PASSED"
else
    echo "$failures CHECK(S) FAILED"
    if [ -n "${INTEROP_VERBOSE:-}" ]; then
        for f in "$LOGDIR"/*.log; do echo "----- $f"; cat "$f"; done
    else
        for f in "$LOGDIR"/*.log; do echo "----- $f (tail)"; tail -40 "$f"; done
    fi
fi
exit "$failures"
