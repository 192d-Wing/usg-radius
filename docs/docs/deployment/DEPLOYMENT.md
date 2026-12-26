# USG RADIUS Deployment Guide

USG RADIUS is deployed **only** on Kubernetes (k3s or k8s) with the Cilium CNI. The server
runs as a stateless `Deployment`; scaling and availability come from the ReplicaSet plus an
L3 anycast VIP advertised by Cilium's BGP control plane. Compose-based deployments, systemd
units, external load balancers, and bare-metal installs are no longer supported.

This guide covers the server's CLI and configuration. For deployment mechanics see the
canonical reference [`deploy/README.md`](../../../deploy/README.md), the
[Quick Start](./QUICKSTART.md), and [Availability & Scaling](./HIGH_AVAILABILITY.md).

## Table of Contents

- [Command Line Interface](#command-line-interface)
- [Deploying on Kubernetes](#deploying-on-kubernetes)
- [Configuration](#configuration)
- [What the Base Ships](#what-the-base-ships)
- [Production Transport: RadSec](#production-transport-radsec)
- [LDAP or PostgreSQL Backend](#ldap-or-postgresql-backend)
- [Security Hardening](#security-hardening)
- [Monitoring](#monitoring)
- [Troubleshooting](#troubleshooting)

---

## Command Line Interface

The container image is `usg-radius-server` and the binary inside it is `usg-radius`. The
same binary is used for local development and validation.

### Usage

```text
usg-radius [OPTIONS] [CONFIG]
```

### Arguments

- `CONFIG` - Path to configuration file (default: `config.json`)

### Options

- `-v, --validate` - Validate configuration and exit (doesn't start server)
- `-V, --version` - Print version information and exit
- `-h, --help` - Print help message

### Examples

**Check version:**

```bash
usg-radius --version
```

**Validate configuration:**

```bash
usg-radius --validate /etc/radius/config.json
```

**Output:**

```text
✓ Configuration validated successfully!

Configuration summary:
  Listen: :::1812
  Clients: 4
  Users: 2
  Log level: info
  Strict RFC compliance: true
  Audit log: /var/log/radius/audit.log

Authorized clients:
  ✓ 192.168.1.0/24 - Internal Network
  ✓ 10.0.0.1 - VPN Gateway
  ✓ 172.16.0.0/16 - Wireless Controllers
  ✗ 203.0.113.100 - Remote NAS (disabled for testing)
```

**Start server with a config file:**

```bash
usg-radius /etc/radius/config.json
```

For local development you can run the same binary via Cargo:

```bash
cargo run --release -- --validate config.json
cargo run --release -- config.json
```

---

## Deploying on Kubernetes

The full flow is documented in [`deploy/README.md`](../../../deploy/README.md). In brief:

1. Install Cilium with the provided values
   ([`deploy/cilium/values-k3s.yaml`](../../../deploy/cilium/values-k3s.yaml) or
   [`values-k8s.yaml`](../../../deploy/cilium/values-k8s.yaml)) — these enable DSR mode
   (no SNAT), the BGP control plane, and dual-stack.
2. Build and push the multi-arch image:

   ```bash
   docker buildx build --platform linux/amd64,linux/arm64 \
     -t <registry>/usg-radius-server:<tag> --push .
   ```

3. Edit the overlay (`deploy/overlays/k3s` or `deploy/overlays/k8s`): image, VIP CIDRs,
   BGP ASNs/peers, and the RADIUS config Secret.
4. Apply:

   ```bash
   kubectl apply -k deploy/overlays/k8s    # or deploy/overlays/k3s
   ```

Why the networking settings matter: RADIUS authorizes clients by **source IP**, so the NAS
address must reach the server unchanged. `externalTrafficPolicy: Local` preserves the
source IP and makes Cilium advertise the VIP only from nodes with a Ready pod, and Cilium
**DSR mode (no SNAT)** keeps the original source IP on the load-balanced path. See
[Availability & Scaling](./HIGH_AVAILABILITY.md) for the full model.

### Ports

| Port | Proto | Purpose                | Exposed on VIP |
|------|-------|------------------------|----------------|
| 1812 | UDP   | RADIUS authentication (base, `udp-insecure`) | yes |
| 1813 | UDP   | RADIUS accounting (base, `udp-insecure`)     | yes |
| 2083 | TCP   | RadSec (production; added by your overlay, see below) | yes |
| 2812 | TCP   | health (`/health/*`)   | no (ClusterIP) |
| 3812 | TCP   | metrics (`/metrics`)   | no (ClusterIP) |

Health and metrics endpoints are served by the binary when built with the `observability`
cargo feature.

---

## Configuration

Configuration is supplied as a JSON file, mounted into the pod from a Kubernetes Secret.
Generate strong secrets and never commit them to version control:

```bash
openssl rand -base64 32
```

Validate any config before rolling it out:

```bash
usg-radius --validate config.json
```

**Rate limiting** (per-pod; there is no cluster-wide rate limiting in the stateless model):

```json
{
  "rate_limit_per_client_rps": 100,
  "rate_limit_per_client_burst": 200,
  "rate_limit_global_rps": 1000,
  "rate_limit_global_burst": 2000,
  "max_concurrent_connections": 100
}
```

The limits apply per source IP on UDP and RadSec. On RadSec the listener also
caps connections (`radsec_max_connections`) and closes connections whose
handshake, idle period or writes exceed their timeouts; see
[Server Configuration](../configuration/server.md#rate-limits-and-connection-caps).
`max_bandwidth_bps` is deprecated and ignored.

**Hardening options**:

```json
{
  "strict_rfc_compliance": true,
  "request_cache_ttl": 60,
  "audit_log_path": "/var/log/radius/audit.log"
}
```

Secrets can be injected via environment variables referenced in the config (e.g.
`RADIUS_SECRET`), sourced from a Kubernetes Secret. `${VAR}` is expanded in every
secret-bearing key: `secret`, `clients[].secret`, `users[].password`,
`proxy.pools[].servers[].secret`, `ldap.bind_password` and the PostgreSQL `password`
fields; an unset or empty variable stops the start.

---

## What the Base Ships

`deploy/base` is a starting point, not a deployable production configuration
*(v0.14.0 changes)*:

- **It does not start as shipped.** The `radius-config` Secret carries
  `CHANGE_ME_…` shared secrets, and the server refuses to load any shared secret, user
  password or backend password that starts with `CHANGE_ME`
  (`secret is still a CHANGE_ME placeholder: …`). Replace them, for example with
  `"secret": "${RADIUS_SECRET}"` and an `env` entry from a Secret you create, a
  SealedSecret, or an external secrets operator.
- **No user ships.** `"auth_backend": "users"` with `"users": []` rejects every request
  until you add users (each with a real password) or select `ldap` / `postgres`.
- **It runs plain UDP.** `"transport": "udp-insecure"` is set explicitly only so the base
  starts without certificates (config files otherwise default to RadSec). UDP RADIUS is
  **not FIPS-approved** and is spoofable: User-Password hiding and the authenticators are
  protected only by MD5 and the shared secret. **Production must use RadSec**; see the
  next section.
- **Accounting goes to a per-pod file.** The base sets `"accounting_backend": "file"`
  with `accounting_log_path` `/var/log/radius/accounting/accounting.jsonl` *(v0.14.0)*.
  The file is on the pod's `logs` emptyDir: it is **lost with the pod**, the volume has
  a 2 GiB `sizeLimit` (past it the kubelet evicts the pod, taking the file with it),
  and nothing rotates it in the pod. Ship it off the pod (a sidecar or node log agent)
  and rotate it (`logrotate` with `copytruncate`), size the limit to your shipping
  interval (about 300 bytes per event), or use PostgreSQL below. An Accounting-Response
  is sent only after the record is written; when the write fails the NAS gets no
  response and retransmits.
- **PostgreSQL accounting for more than one replica.** Each replica writes its own
  file, so with several replicas select `"accounting_backend": "postgres"` with an
  `accounting_database` block: `connection.socket_dir` `/run/usg-radius/pg`, `ca_path`
  under `/etc/radius-backend-ca`, `password` `"${DB_ACCT_PASSWORD}"` from an env
  Secret. Install the schema and roles first: the server creates no tables and refuses
  a role that could erase records. Retention is a scheduled job in the database. See
  [PostgreSQL Integration: Accounting Store](../backends/POSTGRES_INTEGRATION.md#accounting-store).
- **Prepared for LDAP and PostgreSQL.** The pod has an in-memory `run` volume at
  `/run/usg-radius` with a non-root initContainer (`private-dirs`, formerly
  `pg-socket-dir`; UID/GID 999, read-only root filesystem, all capabilities dropped)
  that creates `/run/usg-radius/pg` (PostgreSQL TLS bridge) and
  `/var/log/radius/accounting` (accounting file) with mode 0700, and an optional
  Secret `radius-backend-ca` mounted read-only at `/etc/radius-backend-ca`. Both
  containers and the pod run as non-root UID/GID 999. The base starts without the CA
  Secret.

Always run `usg-radius --validate` on the final config before rolling it out; it prints
the selected authentication and accounting backends and any backend warning.

---

## Production Transport: RadSec

RadSec (RFC 6614: RADIUS over mutually authenticated TLS 1.3 with ML-KEM-1024) replaces
the shared-secret and source-IP trust of UDP with certificates. Use it for every NAS that
supports it. Three pieces:

**1. A certificate Secret** with the server chain, its key and the CA that issues the NAS
client certificates:

```bash
kubectl -n radius create secret generic radius-radsec-cert \
  --from-file=server.pem --from-file=server-key.pem --from-file=nas-ca.pem
```

**2. The config** in the `radius-config` Secret (replace `"transport": "udp-insecure"`):

```json
{
  "transport": "radsec",
  "radsec": {
    "listen_address": "::",
    "listen_port": 2083,
    "cert_path": "/etc/radius-radsec/server.pem",
    "key_path": "/etc/radius-radsec/server-key.pem",
    "client_ca_path": "/etc/radius-radsec/nas-ca.pem"
  }
}
```

Under RadSec the UDP listeners are not used: authentication, accounting and
Status-Server share the TLS connection on 2083/tcp. RadSec also matters for accounting:
when a record cannot be stored, the server closes the connection so the NAS resends it on
a new one, and a captured Accounting-Request cannot be replayed from off path. See
[Transport Security (RadSec)](../security/overview.md#transport-security-radsec) for the
optional `radsec.revocation` block and the connection limits.

**3. An overlay patch** that mounts the Secret (outside the read-only `/etc/radius`
mount), exposes 2083/TCP on the container and puts 2083/TCP on the VIP Service:

```yaml
patches:
  - target:
      kind: Deployment
      name: usg-radius-server
    patch: |-
      - op: add
        path: /spec/template/spec/volumes/-
        value:
          name: radsec-cert
          secret:
            secretName: radius-radsec-cert
            defaultMode: 0440
      - op: add
        path: /spec/template/spec/containers/0/volumeMounts/-
        value:
          name: radsec-cert
          mountPath: /etc/radius-radsec
          readOnly: true
      - op: add
        path: /spec/template/spec/containers/0/ports/-
        value:
          containerPort: 2083
          protocol: TCP
          name: radsec
  - target:
      kind: Service
      name: usg-radius-server
    patch: |-
      - op: replace
        path: /spec/ports
        value:
          - name: radsec
            port: 2083
            targetPort: radsec
            protocol: TCP
```

This recipe is documentation: no overlay in `deploy/` ships it, and it has not been
rendered with `kubectl kustomize` as part of this change. Keep
`externalTrafficPolicy: Local` and Cilium DSR on the Service so the server sees the
NAS address. NASes that cannot speak RadSec stay on a separate
`udp-insecure` deployment; restrict their source addresses at the router and give each a
strong, unique secret.

---

## LDAP or PostgreSQL Backend

`auth_backend` selects one credential backend; see
[Backend Integrations](../backends/BACKEND_INTEGRATIONS.md#selecting-the-backend-auth_backend).
In the `radius-config` Secret, remove the `users` list, add the backend block and pass its
password from the environment:

```json
{
  "auth_backend": "postgres",
  "postgres": {
    "connection": {
      "host": "db.example.mil",
      "database": "radius",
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

For LDAP use `"auth_backend": "ldap"`, `"bind_password": "${LDAP_BIND_PASSWORD}"` and
`"ca_path": "/etc/radius-backend-ca/ldap-ca.pem"`. Neither backend can be combined with an
`eap` block.

```bash
kubectl -n radius create secret generic radius-backend-ca \
  --from-file=pg-ca.pem      # and/or --from-file=ldap-ca.pem
kubectl -n radius create secret generic radius-backend-env \
  --from-literal=DB_PASSWORD='…'   # or LDAP_BIND_PASSWORD
```

Add the env Secret to the container in your overlay (`envFrom: [{secretRef: {name:
radius-backend-env}}]`). The server connects to the backend at startup and exits 1 if it
cannot (TLS handshake, CA, host name, password); the pod then restarts with backoff, so a
wrong setting shows as CrashLoopBackOff with `Authentication backend could not be
started: …` in the log (never the password). Readiness is not tied to the backend after
startup: a backend lost later turns every request into an Access-Reject while the pod
stays Ready.

---

## Security Hardening

### Network Security

- Restrict the VIP at the upstream router / firewall so only legitimate RADIUS clients
  (NAS devices) can reach UDP 1812/1813.
- Keep health (2812) and metrics (3812) endpoints internal (ClusterIP only) — they are not
  exposed on the VIP.
- Deploy in a management network segment; never expose RADIUS to the public internet.
- Use Kubernetes `NetworkPolicy` to limit which namespaces/pods can reach the health and
  metrics ports.

### Application Security

- Enable `strict_rfc_compliance`.
- Tune per-client and global rate limits to mitigate DoS; keep the global limit enabled
  and use narrow client entries (/32, /128) so spoofed sources cannot claim a broad
  CIDR's budget.
- Use unique, strong shared secrets per client; rotate regularly.
- Store all secrets in Kubernetes Secrets (or an external secret manager), not in images.

### Image Security

The image is built on an Iron Bank hardened Alpine base via cargo-chef and is multi-arch
(amd64/arm64). Pin image tags by digest in the overlay and scan images in your registry.

---

## Monitoring

### Health Checks

Kubernetes liveness/readiness probes use the health endpoints on TCP 2812:

```bash
curl http://<pod>:2812/health/live
curl http://<pod>:2812/health/ready
```

Because VIP advertisement is gated on pod readiness, a pod failing readiness both stops
receiving traffic and causes its node to withdraw the anycast route when it was the last
Ready pod there.

### Metrics

Prometheus metrics are exposed on TCP 3812 at `/metrics`:

```bash
curl http://<pod>:3812/metrics
```

An optional Grafana dashboard ships under `deploy/monitoring/`. Key signals to track:
authentication success/failure rate, rate-limit rejections, request latency, and per-pod
CPU/memory.

### Logs

The server emits structured logs to stdout; collect them with your cluster's log pipeline:

```bash
kubectl -n radius logs -f deploy/usg-radius-server
```

---

## Troubleshooting

### Pods not receiving traffic

- Confirm the Service has a dual-stack EXTERNAL-IP: `kubectl -n radius get svc usg-radius-server -o wide`.
- Confirm BGP is up and the VIP is advertised: `cilium bgp peers` and
  `cilium bgp routes advertised ipv4 unicast` / `ipv6 unicast`.
- Confirm at least one node has a Ready radius pod (advertisement is node-selective via
  `externalTrafficPolicy: Local`).

### Authentication failures

- Verify the client's **source IP** matches a configured client CIDR — with ETP=Local +
  DSR the server sees the real NAS IP. If you see a node/pod IP in the logs, DSR/ETP is
  misconfigured (check `cilium/values-*.yaml` and the Service annotation
  `service.cilium.io/forwarding-mode: dsr`).
- Verify the shared secret matches and the user exists in the configured backend
  (`auth_backend`). With LDAP or PostgreSQL, CHAP is always rejected (PAP only), and a
  PostgreSQL user whose stored verifier is not `$pbkdf2-sha512$i=210000,…` is rejected
  even with the right password; the log names the rule.

### Rate limiting

Dropped requests and refused connections are logged at `warn` ("Rate limit exceeded",
"Concurrent request limit exceeded", "RadSec connection limit exceeded", and so on) with
`client_ip`, `request_id`, a `reason` field and `suppressed`, the number of similar events
since the previous line (at most one line per event type per 10 s). The exact counts are in `radius_requests_dropped_total{reason}`,
`radius_radsec_connections_refused_total{reason}` and
`radius_radsec_connections_closed_total{reason}`. By reason:

- `per_source_rate`, `global_rate`, `radsec_close_*_rate`: raise
  `rate_limit_per_client_rps` / `_burst` (an aggregating peer carrying many NASes over one
  address is the usual cause after an upgrade, because RadSec peers were not rate limited
  before) or `rate_limit_global_*`, or investigate a possible DoS.
- `inflight` (UDP) or `radsec_connections` / `connection_limit` (RadSec): the source has
  `max_concurrent_connections` requests or connections open; check backend latency, or
  raise the key.
- `global_connection_limit`: `radsec_max_connections` is full; check for many silent TCP
  connections (they hold a slot until `radsec_handshake_timeout_secs`).
- `tracker_full`: `rate_limit_max_tracked_sources` source IPs are being tracked; usually a
  spoofed flood inside a broad client CIDR with `rate_limit_global_rps = 0`.
- `missing_message_authenticator` *(unreleased)*: an Access-Request had no
  Message-Authenticator and needed one, because it carried EAP-Message or the client sets
  `require_message_authenticator`. Either the NAS does not send the attribute or someone
  removes it on the way. See
  [Client Configuration](../configuration/clients.md#require_message_authenticator).
- `idle_timeout` on RadSec: the NAS sent nothing for `radsec_idle_timeout_secs`; keep it
  above the NAS's Status-Server watchdog interval.

Remember limits are enforced per pod, so effective per-client capacity scales with replica
count and the router's per-flow hashing.

### Config not found / invalid

Validate and check the mounted Secret:

```bash
usg-radius --validate /etc/radius/config.json
kubectl -n radius describe pod <pod>   # check volume mounts and env
```

---

## Support

- **Documentation**: https://github.com/192d-Cyberspace-Control-Squadron/usg-radius
- **Issues**: https://github.com/192d-Cyberspace-Control-Squadron/usg-radius/issues
- **Deployment reference**: [`deploy/README.md`](../../../deploy/README.md)
- **RFC 2865**: https://tools.ietf.org/html/rfc2865
