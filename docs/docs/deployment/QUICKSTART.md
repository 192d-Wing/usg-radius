# Quick Start Guide

This guide gets you from zero to a running, stateless USG RADIUS deployment on Kubernetes
(k3s or k8s) with a Cilium BGP L3 anycast VIP. Kubernetes + Cilium is the only supported
deployment path. The canonical reference is [`deploy/README.md`](../../../deploy/README.md).

## Table of Contents

1. [Prerequisites](#prerequisites)
2. [Deploy to Kubernetes](#deploy-to-kubernetes)
3. [Verify](#verify)
4. [Test Authentication](#test-authentication)
5. [Authentication Backends](#authentication-backends)
6. [Accounting](#accounting)
7. [Next Steps](#next-steps)

---

## Prerequisites

- A **k3s** or **k8s** cluster with the **Cilium** CNI.
- `kubectl` and `cilium` CLIs configured against the cluster.
- A container registry reachable by the cluster, plus `docker buildx` for multi-arch builds.
- An upstream router peering BGP with the nodes (for the anycast VIP), and a VIP CIDR
  (one IPv4 + one IPv6 prefix) you can advertise.
- **Rust 1.75+** only if you want to build/test the binary locally (see
  [installation.md](../getting-started/installation.md)).

---

## Deploy to Kubernetes

### 1. Install Cilium with the provided values

Install (or reconfigure) Cilium using the values for your distribution. These enable
DSR mode (no SNAT), the BGP control plane, and dual-stack:

```bash
helm upgrade --install cilium cilium/cilium -n kube-system \
  -f deploy/cilium/values-k3s.yaml    # or deploy/cilium/values-k8s.yaml
```

See [`deploy/overlays/k3s/README.md`](../../../deploy/overlays/k3s) or
[`deploy/overlays/k8s/README.md`](../../../deploy/overlays/k8s) for distribution-specific
notes.

### 2. Build and push the image (multi-arch)

The image is `usg-radius-server` (binary: `usg-radius`), built with the `observability`
feature for health and metrics endpoints:

```bash
docker buildx build --platform linux/amd64,linux/arm64 \
  -t <registry>/usg-radius-server:<tag> --push .
```

### 3. Edit the overlay

In `deploy/overlays/<env>` set the image reference, VIP CIDRs, and BGP ASNs/peers, and
replace the placeholder RADIUS config Secret in `deploy/base/radius-config.secret.yaml`
(clients, secrets, users / auth backend). The base refuses to start while any secret or
password still starts with `CHANGE_ME`, and it ships no users. It runs plain UDP
(`udp-insecure`) only so it starts without certificates; use RadSec in production, as
described in [Deployment: Production Transport](./DEPLOYMENT.md#production-transport-radsec).

### 4. Apply

```bash
kubectl apply -k deploy/overlays/k8s     # or deploy/overlays/k3s
```

---

## Verify

```bash
# Dual-stack VIP assigned (IPv4 + IPv6 EXTERNAL-IP):
kubectl -n radius get svc usg-radius-server -o wide

# BGP is up and the VIP is advertised from pod-bearing nodes:
cilium bgp peers
cilium bgp routes advertised ipv4 unicast
cilium bgp routes advertised ipv6 unicast

# Health (per pod, TCP 2812):
kubectl -n radius port-forward deploy/usg-radius-server 2812:2812
curl http://localhost:2812/health/ready
```

Node-selective advertisement check: cordon and delete the radius pod on one node — that
node withdraws the VIP route while pod-bearing nodes keep advertising it.

---

## Test Authentication

After adding a user (here `alice`) to the config Secret, send an Access-Request to the VIP from a host whose source IP matches a configured client (UDP base only; a RadSec deployment needs a RadSec-capable test client). A server with an `eap` block refuses PAP with an Access-Reject *(unreleased)*, so `radtest` works only without that block.

```bash
# radtest from freeradius-utils
radtest alice <alice's password> <VIP> 0 <client shared secret>

# Expected:
# Received Access-Accept ...
```

Because of `externalTrafficPolicy: Local` + Cilium DSR, the server logs the **real NAS
source IP** (not a node/pod IP), which is what client authorization is matched against.

---

## Authentication Backends

`auth_backend` in the RADIUS config Secret selects exactly one backend: `users` (the
default), `ldap` or `postgres`. See
[Backend Integrations](../backends/BACKEND_INTEGRATIONS.md#selecting-the-backend-auth_backend)
for what each serves and the combinations that are refused.

### PostgreSQL

```json
{
  "auth_backend": "postgres",
  "postgres": {
    "connection": {
      "host": "db.example.mil",
      "database": "radiusdb",
      "username": "radius",
      "password": "${DB_PASSWORD}",
      "ca_path": "/etc/radius-backend-ca/pg-ca.pem",
      "socket_dir": "/run/usg-radius/pg"
    },
    "query": "SELECT username, password_hash FROM users WHERE username = $1 AND enabled = true",
    "password_hash": "pbkdf2"
  }
}
```

PAP only (CHAP is rejected). Stored passwords must be PBKDF2-HMAC-SHA-512 PHC verifiers
at 210000 iterations; see
[PostgreSQL Integration: Password Hashing](../backends/POSTGRES_INTEGRATION.md#password-hashing).
Connections always use TLS 1.3 with ML-KEM-1024 and are verified against `ca_path`, so the
database must be PostgreSQL 18 or later built with OpenSSL 3.5 or later, with
`scram-sha-256` authentication. The base Deployment already creates `/run/usg-radius/pg`
for the TLS bridge and mounts the optional `radius-backend-ca` Secret at
`/etc/radius-backend-ca`. An `eap` block cannot be combined with PostgreSQL.

See the schema in [`examples/postgres-schema.sql`](../../../examples/postgres-schema.sql).

### LDAP / Active Directory

```json
{
  "auth_backend": "ldap",
  "ldap": {
    "urls": ["ldaps://ldap1.example.com:636", "ldaps://ldap2.example.com:636"],
    "base_dn": "DC=example,DC=com",
    "bind_dn": "CN=radius,CN=Users,DC=example,DC=com",
    "bind_password": "${LDAP_BIND_PASSWORD}",
    "search_filter": "(&(objectClass=user)(sAMAccountName={username}))",
    "group_attribute": "memberOf",
    "ca_path": "/etc/radius-backend-ca/ldap-ca.pem",
    "max_connections": 10
  }
}
```

PAP only; an `eap` block cannot be combined with LDAP. The directory must negotiate
TLS 1.3 with ML-KEM-1024, which Active Directory (SChannel) cannot; see
[LDAP Integration](../backends/LDAP_INTEGRATION.md#directory-server-requirements).

### EAP-TLS (certificate-based)

Configure the `eap` block (with `auth_backend = "users"`; EAP is refused with `ldap` and `postgres`) as described in
[Server Configuration: EAP Settings](../configuration/server.md#eap-settings), and mount
the EAP certificates as an additional Secret in your overlay (`deploy/overlays/uk8w` shows one).

---

## Accounting

*(v0.14.0)* The base records accounting to a per-pod file:

```json
{
  "accounting_backend": "file",
  "accounting_log_path": "/var/log/radius/accounting/accounting.jsonl"
}
```

The file (mode 0600, one JSON line per event) lives on the pod's `logs` emptyDir, so it is
lost with the pod and is not rotated in the pod; ship it off the pod or rotate it
externally. With more than one replica, use PostgreSQL so every pod writes to one store:

```json
{
  "accounting_backend": "postgres",
  "accounting_database": {
    "connection": {
      "host": "db.example.mil",
      "database": "radiusdb",
      "username": "radius_acct",
      "password": "${DB_ACCT_PASSWORD}",
      "ca_path": "/etc/radius-backend-ca/pg-ca.pem",
      "socket_dir": "/run/usg-radius/pg"
    }
  }
}
```

Install the accounting schema and its three roles before the first start: the server creates
no tables and refuses a role that could erase records. See
[Installing the Accounting Schema](../backends/POSTGRES_INTEGRATION.md#installing-the-accounting-schema).

Remove `accounting_log_path` when you switch: a key of a store that is not selected is
refused at load. The server answers an Accounting-Request only after the record is
stored, so a NAS whose store is down sees no Accounting-Response and retransmits; use
RadSec for accounting where the NAS supports it. See
[PostgreSQL Integration: Accounting Store](../backends/POSTGRES_INTEGRATION.md#accounting-store).

---

## Next Steps

- **Scale**: increase the Deployment's replica count to add throughput — pods are
  stateless and scale independently; use PostgreSQL accounting before running more
  than one replica if you need complete records. See [HIGH_AVAILABILITY.md](./HIGH_AVAILABILITY.md).
- **Observability**: scrape `/metrics` (TCP 3812) with Prometheus; an optional Grafana
  dashboard ships under `deploy/monitoring/`.
- **Migrating from FreeRADIUS**: see [FREERADIUS_MIGRATION.md](./FREERADIUS_MIGRATION.md).
- **Tuning & benchmarking**: see [PERFORMANCE.md](./PERFORMANCE.md).
- **Full deployment reference**: [`deploy/README.md`](../../../deploy/README.md).
