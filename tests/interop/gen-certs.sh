#!/usr/bin/env sh
# Generate the throw-away test PKI for the interop run: one CA, two RADIUS
# server certificates (FreeRADIUS home server, usg-radius home server; the
# FreeRADIUS one also serves its RadSec listener), one RadSec client certificate
# for the usg-radius proxy (usg-proxy, EKU clientAuth), four EAP-TLS client
# certificates whose CN is the EAP identity each run uses, three EAP-TLS client
# certificates with a SubjectAltName for the peer identity scenarios (19-21:
# client-usg-san with an rfc822Name equal to the identity and an unrelated CN,
# client-usg-san-mismatch whose CN equals the identity but whose rfc822Name
# names someone else, client-usg-upn with a UPN otherName whose domain differs
# in case from the identity), a CRL from the CA
# that revokes one of them (client-usg-revoked), and a forged CRL
# (ca-wrongkey.crl) that names the CA as issuer and revokes nothing but is
# signed by a different key. client-usg-untrusted (scenarios 31a, 31b, 31e) is
# an EAP-TLS client certificate from an unrelated CA whose key is discarded.
# For the PostgreSQL TLS scenario (18) it also
# writes a separate ECDSA P-384 CA (pg-ca), a P-384 server certificate for both
# interop PostgreSQL servers (pg-server, SAN pg.interop.test and
# pg-classic.interop.test, no IP SAN) and an unrelated P-384 CA certificate
# (pg-other-ca) whose key is discarded. For the LDAP backend scenarios (25,
# 27a) it writes an ECDSA P-384 directory certificate under the main CA
# (ldap-server, SAN ldap.interop.test and ldap-classic.interop.test).
#
#   gen-certs.sh [out-dir]    # default tests/interop/certs/; run.sh passes .runs/<project>/certs
#
# Everything lands in the output directory (git-ignored) with mode 0644: the
# files are bind-mounted read-only into containers that run as unprivileged
# users (freerad, radius), and nothing here is a real secret.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
out=${1:-$here/certs}
mkdir -p "$out" && out=$(cd "$out" && pwd)
days=${INTEROP_CERT_DAYS:-30}

# usg-proxy.crt, ca-wrongkey.crl, pg-server.crt, client-usg-upn.crt,
# ldap-server.crt, client-usg-untrusted.crt and client-roundrobin.crt are the newest files in the set: a certs/ dir from before any
# of them was added is regenerated instead of reused.
if [ -s "$out/ca.crt" ] && [ -s "$out/usg-proxy.crt" ] && [ -s "$out/ca-wrongkey.crl" ] \
    && [ -s "$out/pg-server.crt" ] && [ -s "$out/client-usg-upn.crt" ] \
    && [ -s "$out/ldap-server.crt" ] && [ -s "$out/client-usg-untrusted.crt" ] \
    && [ -s "$out/client-roundrobin.crt" ] && [ -s "$out/usg-home-server.ocsp" ] \
    && [ -z "${INTEROP_REGEN_CERTS:-}" ]; then
    echo "gen-certs: reusing $out (set INTEROP_REGEN_CERTS=1 to regenerate)"
    exit 0
fi

rm -rf "$out"
mkdir -p "$out"
cd "$out"

# openssl req -x509 -subj ... needs an extension file for SAN/EKU; write it once.
# OpenSSL expands every ${ENV::...} in the file when it loads it, so each call
# that reads ext.cnf needs SAN_DNS and SAN_VALUE set; SAN_VALUE gets a default.
SAN_VALUE=unused
export SAN_VALUE
cat > ext.cnf <<'CNF'
[ca]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash

[server]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth, 1.3.6.1.5.5.7.3.13
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
subjectAltName = DNS:${ENV::SAN_DNS}

[client]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = clientAuth, 1.3.6.1.5.5.7.3.14
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid

# EAP-TLS peer identity in the SubjectAltName (RFC 5216 5.2): an rfc822Name,
# or the Microsoft UPN otherName (1.3.6.1.4.1.311.20.2.3, [0] UTF8String).
[client_san_email]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = clientAuth, 1.3.6.1.5.5.7.3.14
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
subjectAltName = email:${ENV::SAN_VALUE}

[client_san_upn]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = clientAuth, 1.3.6.1.5.5.7.3.14
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
subjectAltName = otherName:1.3.6.1.4.1.311.20.2.3;UTF8:${ENV::SAN_VALUE}

[pg_server]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
subjectAltName = DNS:pg.interop.test, DNS:pg-classic.interop.test

[ldap_server]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
subjectAltName = DNS:ldap.interop.test, DNS:ldap-classic.interop.test
CNF

# CA (ECDSA P-256; both FreeRADIUS/OpenSSL and rustls accept it).
SAN_DNS=ca openssl ecparam -name prime256v1 -genkey -noout -out ca.key
SAN_DNS=ca openssl req -new -x509 -key ca.key -out ca.crt -days "$days" \
    -subj "/C=US/O=usg-radius interop/CN=usg-radius interop test CA" \
    -config ext.cnf -extensions ca

issue() { # issue <name> <subject CN> <section>
    name=$1 cn=$2 section=$3
    openssl ecparam -name prime256v1 -genkey -noout -out "$name.key"
    openssl req -new -key "$name.key" -out "$name.csr" \
        -subj "/C=US/O=usg-radius interop/CN=$cn"
    SAN_DNS=$cn openssl x509 -req -in "$name.csr" -CA ca.crt -CAkey ca.key \
        -CAcreateserial -out "$name.crt" -days "$days" \
        -extfile ext.cnf -extensions "$section"
    rm -f "$name.csr"
}

issue_san() { # issue_san <name> <subject CN> <section> <SAN value>
    san_name=$1 san_cn=$2 san_section=$3 san_value=$4
    SAN_VALUE=$san_value issue "$san_name" "$san_cn" "$san_section"
}

# Server certificates (SAN = the compose service name).
issue freeradius-server freeradius server
issue usg-home-server   usg-home   server

# RadSec client certificate for the proxy -> FreeRADIUS hop (RFC 6614 section
# 2.3: mutual TLS). FreeRADIUS checks the chain against ca.crt, not the CN.
issue usg-proxy usg-proxy client

# Client certificates without a SubjectAltName: the CN must equal the EAP
# identity. usg-radius checks that (EapTlsServer::peer_identity, Subject CN
# fallback); FreeRADIUS does not by default.
issue client-freeradius eaptls@freeradius.test client
issue client-usg        eaptls@usg.test        client
issue client-usg-revoked revoked@usg.test      client
# For both home servers (scenario 43d): ECDSA P-384 with SHA-384.
openssl ecparam -name secp384r1 -genkey -noout -out client-roundrobin.key
openssl req -new -sha384 -key client-roundrobin.key -out client-roundrobin.csr \
    -subj "/C=US/O=usg-radius interop/CN=eaptls@roundrobin.test"
SAN_DNS=unused openssl x509 -req -sha384 -in client-roundrobin.csr -CA ca.crt -CAkey ca.key \
    -CAcreateserial -out client-roundrobin.crt -days "$days" -extfile ext.cnf -extensions client
rm -f client-roundrobin.csr

# Client certificates with a SubjectAltName (scenarios 19-21). usg-radius takes
# the peer identity from the SAN and ignores the CN once an rfc822Name, dNSName
# or UPN is present (local policy under RFC 5216 5.2 / RFC 9190 2.2,
# modelled on RFC 6125 6.4.4), so client-usg-san-mismatch is rejected
# although its CN equals the identity it is used with.
issue_san client-usg-san          "usg san test device"  client_san_email sanuser@usg.test
issue_san client-usg-san-mismatch sanmismatch@usg.test   client_san_email someone-else@usg.test
issue_san client-usg-upn          "usg upn test device"  client_san_upn   upnuser@USG.test

# Client certificate from a CA the servers do not trust (scenarios 31a, 31b,
# 31e). The CA has its own name, so the chain fails on the unknown issuer
# (alert unknown_ca), not on a signature.
openssl ecparam -name prime256v1 -genkey -noout -out untrusted-ca.key
SAN_DNS=ca openssl req -new -x509 -key untrusted-ca.key -out untrusted-ca.crt -days "$days" \
    -subj "/C=US/O=usg-radius interop other/CN=untrusted client CA" \
    -config ext.cnf -extensions ca
openssl ecparam -name prime256v1 -genkey -noout -out client-usg-untrusted.key
openssl req -new -key client-usg-untrusted.key -out client-usg-untrusted.csr \
    -subj "/C=US/O=usg-radius interop/CN=untrusted@usg.test"
SAN_DNS=unused openssl x509 -req -in client-usg-untrusted.csr -CA untrusted-ca.crt \
    -CAkey untrusted-ca.key -CAcreateserial -out client-usg-untrusted.crt -days "$days" \
    -extfile ext.cnf -extensions client
rm -f client-usg-untrusted.csr untrusted-ca.key untrusted-ca.crt untrusted-ca.srl

# LDAP directory certificate (scenarios 25, 27a): ECDSA P-384 with SHA-384,
# DNS SANs only, under the main test CA, which radius-server's LDAP backend
# trusts through ldap.ca_path. Both interop directories present it.
openssl ecparam -name secp384r1 -genkey -noout -out ldap-server.key
openssl req -new -sha384 -key ldap-server.key -out ldap-server.csr \
    -subj "/C=US/O=usg-radius interop/CN=ldap.interop.test"
SAN_DNS=unused openssl x509 -req -sha384 -in ldap-server.csr -CA ca.crt -CAkey ca.key \
    -CAcreateserial -out ldap-server.crt -days "$days" -extfile ext.cnf -extensions ldap_server
rm -f ldap-server.csr
openssl verify -CAfile ca.crt ldap-server.crt >/dev/null \
    || { echo "gen-certs: ldap-server.crt does not verify under ca.crt" >&2; exit 1; }

# CRL: revoke client-usg-revoked. `openssl ca` needs a database and config even
# for a CA whose certificates were issued with `openssl x509 -req`; it records
# the revocation in index.txt and signs the CRL with the CA key. usg-home loads
# it as a static CRL file (eap.tls.revocation.crl.static_files).
cat > crl.cnf <<CNF
[ca]
default_ca = interop_ca

[interop_ca]
database = $out/index.txt
new_certs_dir = $out
certificate = $out/ca.crt
private_key = $out/ca.key
serial = $out/ca.srl
crlnumber = $out/crlnumber
default_md = sha256
default_crl_days = $days
policy = any_policy
unique_subject = no

[any_policy]
commonName = supplied
CNF
: > index.txt
echo 01 > crlnumber
openssl ca -config crl.cnf -revoke client-usg-revoked.crt -crl_reason keyCompromise 2>/dev/null
# Staple a current SHA-256 CertID response for the directly issued server leaf.
openssl ca -config crl.cnf -valid usg-home-server.crt 2>/dev/null
openssl ocsp -index index.txt -rsigner ca.crt -rkey ca.key -CA ca.crt \
    -sha256 -issuer ca.crt -cert usg-home-server.crt -no_nonce \
    -respout usg-home-server.ocsp -ndays "$days" >/dev/null 2>&1
openssl ca -config crl.cnf -gencrl -out ca.crl 2>/dev/null
openssl crl -in ca.crl -noout -text | grep -q "Serial Number: $(openssl x509 -in client-usg-revoked.crt -noout -serial | cut -d= -f2)" \
    || { echo "gen-certs: CRL does not list client-usg-revoked" >&2; exit 1; }

# Forged CRL: same issuer Name as the CA, empty revocation list, a higher
# crlNumber, signed by an unrelated key. Without signature verification it
# would vouch for every certificate (including client-usg-revoked); usg-home-
# badcrl loads it and must reject even the valid supplicant (fail-closed).
openssl ecparam -name prime256v1 -genkey -noout -out wrongkey.key
SAN_DNS=ca openssl req -new -x509 -key wrongkey.key -out wrongkey.crt -days "$days" \
    -subj "/C=US/O=usg-radius interop/CN=usg-radius interop test CA" \
    -config ext.cnf -extensions ca
sed -e "s#^certificate = .*#certificate = $out/wrongkey.crt#" \
    -e "s#^private_key = .*#private_key = $out/wrongkey.key#" \
    -e "s#^database = .*#database = $out/wrongkey-index.txt#" crl.cnf > wrongkey.cnf
: > wrongkey-index.txt
echo 10 > crlnumber
openssl ca -config wrongkey.cnf -gencrl -out ca-wrongkey.crl 2>/dev/null
[ "$(openssl crl -in ca-wrongkey.crl -noout -issuer)" = "$(openssl x509 -in ca.crt -noout -subject | sed 's/^subject=/issuer=/')" ] \
    || { echo "gen-certs: forged CRL does not name the CA as issuer" >&2; exit 1; }
# `openssl crl -CAfile` reports the signature check as a "verify OK" or
# "verify failure" line, but its exit status differs by version (OpenSSL 3.0
# exits 0 on "verify failure", 3.5+ exits 1), so read the line, not the status.
crl_verify_result() { # crl_verify_result <crl>: prints OK, failure or the openssl error
    openssl crl -in "$1" -CAfile ca.crt -noout 2>&1 |
        sed -n -e 's/^verify OK$/OK/p' -e 's/^verify failure$/failure/p' | head -n 1
}
[ "$(crl_verify_result ca.crl)" = OK ] \
    || { echo "gen-certs: ca.crl does not verify with the CA key" >&2; exit 1; }
[ "$(crl_verify_result ca-wrongkey.crl)" = failure ] \
    || { echo "gen-certs: forged CRL verifies with the CA key (or could not be checked)" >&2; exit 1; }

# PostgreSQL TLS (scenario 18). Its own CA, so the radius-server TLS bridge
# trusts exactly one P-384 anchor; ECDSA P-384 with SHA-384 throughout (CNSA
# 2.0 transition profile for classical certificates). The server certificate
# has DNS SANs only: connecting by IP address must fail the name check (N2).
SAN_DNS=ca openssl ecparam -name secp384r1 -genkey -noout -out pg-ca.key
SAN_DNS=ca openssl req -new -x509 -sha384 -key pg-ca.key -out pg-ca.crt -days "$days" \
    -subj "/C=US/O=usg-radius interop/CN=usg-radius interop PostgreSQL CA" \
    -config ext.cnf -extensions ca
openssl ecparam -name secp384r1 -genkey -noout -out pg-server.key
openssl req -new -sha384 -key pg-server.key -out pg-server.csr \
    -subj "/C=US/O=usg-radius interop/CN=pg.interop.test"
SAN_DNS=unused openssl x509 -req -sha384 -in pg-server.csr -CA pg-ca.crt -CAkey pg-ca.key \
    -CAcreateserial -out pg-server.crt -days "$days" -extfile ext.cnf -extensions pg_server
rm -f pg-server.csr
# Unrelated CA (different key and subject): a bridge that trusts only it must
# fail the chain with UnknownIssuer (N1).
openssl ecparam -name secp384r1 -genkey -noout -out pg-other-ca.key
SAN_DNS=ca openssl req -new -x509 -sha384 -key pg-other-ca.key -out pg-other-ca.crt -days "$days" \
    -subj "/C=US/O=usg-radius interop other/CN=unrelated PostgreSQL CA" \
    -config ext.cnf -extensions ca
openssl verify -CAfile pg-ca.crt pg-server.crt >/dev/null \
    || { echo "gen-certs: pg-server.crt does not verify under pg-ca.crt" >&2; exit 1; }
if openssl verify -CAfile pg-other-ca.crt pg-server.crt >/dev/null 2>&1; then
    echo "gen-certs: pg-server.crt verifies under pg-other-ca.crt" >&2; exit 1
fi

rm -f ext.cnf crl.cnf wrongkey.cnf ca.srl index.txt index.txt.* wrongkey-index.txt wrongkey-index.txt.* \
    crlnumber crlnumber.old wrongkey.key wrongkey.crt pg-ca.srl pg-other-ca.key
chmod 0644 ./*
echo "gen-certs: wrote test PKI to $out"
ls -1 "$out"
