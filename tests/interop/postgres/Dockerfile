# PostgreSQL server for the interop PostgreSQL TLS scenario (18): the server
# radius-server's TLS bridge must interoperate with (TLS 1.3, ML-KEM-1024,
# TLS_AES_256_GCM_SHA384, SCRAM-SHA-256). The same image, started with a
# classical group list and TLS 1.2 allowed, is the "classic" server the bridge
# must refuse (compose service postgres-classic).
#
# PostgreSQL 18 is the first release with ssl_groups (a group list passed to
# SSL_CTX_set1_groups_list; 17's ssl_ecdh_curve takes one EC curve), and the
# Debian 13 (trixie) build links OpenSSL 3.5, the first with ML-KEM groups.
# The image already ships the openssl CLI; the asserts below fail the build if
# a future tag drops either requirement.
FROM postgres:18-trixie
RUN postgres --version | grep -q ' 18\.' \
    && openssl list -tls-groups | tr ':' '\n' | grep -qx MLKEM1024
COPY pg_hba.conf /etc/postgresql/pg_hba.conf
COPY init.sh /docker-entrypoint-initdb.d/10-radius-interop.sh
COPY entrypoint.sh /usr/local/bin/pg-interop-entrypoint.sh
RUN chmod 0644 /etc/postgresql/pg_hba.conf \
    && chmod 0755 /usr/local/bin/pg-interop-entrypoint.sh /docker-entrypoint-initdb.d/10-radius-interop.sh
# Run as the image's unprivileged postgres user rather than root: the official
# entrypoint supports a non-root start when PGDATA and /var/run/postgresql are
# writable by that user, which they are in this image.
USER postgres
ENTRYPOINT ["/usr/local/bin/pg-interop-entrypoint.sh"]
