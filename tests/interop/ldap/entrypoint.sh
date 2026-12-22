#!/bin/sh
# Renders the slapd configuration for LDAP_TLS_PROFILE (cnsa, the default, or
# classic), loads the directory with {SSHA512} hashes of the per-run
# passwords from the environment, and runs slapd in the foreground on
# ldaps://0.0.0.0:1636 with the stats log on stderr.
set -eu
: "${LDAP_BIND_PASSWORD:?LDAP_BIND_PASSWORD is not set}"
: "${LDAP_USER_PASSWORD:?LDAP_USER_PASSWORD is not set}"
TEMPLATES=/etc/openldap/interop
RUN=/var/lib/openldap/run
DATA=/var/lib/openldap/openldap-data
umask 077

case ${LDAP_TLS_PROFILE:-cnsa} in
    # TLS 1.3 only, ML-KEM-1024 only, TLS_AES_256_GCM_SHA384 only.
    cnsa) protocol_min=3.4 groups=MLKEM1024 ciphers=TLS_AES_256_GCM_SHA384 ;;
    # A typical directory without ML-KEM: classical groups, TLS 1.2 allowed.
    classic) protocol_min=3.3 groups=X25519:prime256v1 ciphers=DEFAULT ;;
    *) echo "ldap: unknown LDAP_TLS_PROFILE ${LDAP_TLS_PROFILE}" >&2; exit 2 ;;
esac

# slapd refuses a group- or world-readable key; the mounted test PKI is 0644.
install -m 0600 /certs/ldap-server.key "$RUN/ldap-server.key"
sed -e "s|@TLS_PROTOCOL_MIN@|$protocol_min|" -e "s|@TLS_GROUPS@|$groups|" \
    -e "s|@TLS_CIPHERS@|$ciphers|" "$TEMPLATES/slapd.conf.in" > "$RUN/slapd.conf"

ssha512() { # ssha512 <password>: the {SSHA512} userPassword value (read from a 0600 file, not argv)
    printf %s "$1" > "$RUN/pw.tmp"
    slappasswd -o module-path=/usr/lib/openldap -o module-load=pw-sha2.so -h '{SSHA512}' -T "$RUN/pw.tmp"
    rm -f "$RUN/pw.tmp"
}
bind_hash=$(ssha512 "$LDAP_BIND_PASSWORD")
# The compose healthcheck binds with `ldapwhoami -y`: the whole file is the
# password, so no trailing newline. 0600 under umask 077, owned by ldap.
printf %s "$LDAP_BIND_PASSWORD" > "$RUN/health.pw"
user_hash=$(ssha512 "$LDAP_USER_PASSWORD")

# A fresh database on every start, so a restarted container loads once.
rm -rf "${DATA:?}"/*
sed -e "s|@BIND_HASH@|$bind_hash|" -e "s|@USER_HASH@|$user_hash|" "$TEMPLATES/directory.ldif.in" |
    slapadd -q -f "$RUN/slapd.conf"

exec /usr/sbin/slapd -d stats -h "ldaps://0.0.0.0:1636/" -f "$RUN/slapd.conf"
