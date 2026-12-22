# OpenLDAP directory for the interop backend scenarios (25, 27a, 28a): the
# directory radius-server's LDAP backend must interoperate with over its CNSA
# TLS profile (TLS 1.3, ML-KEM-1024, TLS_AES_256_GCM_SHA384, the directory
# certificate verified against the test CA). The same image started with
# LDAP_TLS_PROFILE=classic (classical groups, TLS 1.2 allowed) is the
# directory the server must refuse at startup (compose service ldap-classic).
#
# Alpine because its slapd links OpenSSL (Debian's links GnuTLS, which has no
# pure ML-KEM-1024 group) and Alpine 3.22 ships OpenSSL 3.5, the first with
# ML-KEM groups. The asserts below fail the build if a future tag drops
# either requirement; move to the next Alpine release that has both.
FROM alpine:3.22
RUN apk add --no-cache openldap openldap-back-mdb openldap-clients openldap-passwd-sha2 openssl \
    && openssl list -tls-groups | tr ':' '\n' | grep -qx MLKEM1024 \
    && ldd /usr/sbin/slapd | grep -q 'libssl\.so\.3' \
    && install -d -o ldap -g ldap -m 0700 /var/lib/openldap/run /var/lib/openldap/openldap-data
COPY slapd.conf.in directory.ldif.in /etc/openldap/interop/
COPY entrypoint.sh /usr/local/bin/ldap-interop-entrypoint.sh
RUN chmod 0644 /etc/openldap/interop/slapd.conf.in /etc/openldap/interop/directory.ldif.in \
    && chmod 0755 /usr/local/bin/ldap-interop-entrypoint.sh
# Unprivileged: ldaps on 1636, data, key copy and rendered config under
# /var/lib/openldap, owned by the package's ldap user.
USER ldap
EXPOSE 1636
ENTRYPOINT ["/usr/local/bin/ldap-interop-entrypoint.sh"]
