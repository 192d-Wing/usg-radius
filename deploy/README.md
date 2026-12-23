# USG RADIUS — Kubernetes deployment (k3s / k8s + Cilium)

This is the **only** supported deployment path. The RADIUS server runs as a
stateless Kubernetes `Deployment`; scaling and availability come from the
ReplicaSet plus an **L3 anycast VIP** advertised by **Cilium's BGP control plane**.
The VIP is **dual-stack (IPv4 + IPv6)**.

> Docker Compose, systemd, and HAProxy deployments have been removed.

## Architecture

```
   NAS / clients (IPv4 + IPv6)
            │  UDP 1812 (auth) / 1813 (acct)  ->  Anycast VIP (one v4 + one v6)
            ▼
   Upstream router  ── ECMP ──┐ (VIP learned via BGP from each Ready node)
            │                 │
   ┌────────┴───────┐  ┌──────┴────────┐   nodes running Cilium BGP
   │ node A (Cilium)│  │ node B (Cilium)│   advertise the VIP only when they
   └───────┬────────┘  └───────┬───────┘   host a Ready radius pod (ETP: Local)
           ▼                   ▼
     usg-radius-server pods (stateless Deployment, dual-stack)
```

### Why these settings matter

- **`externalTrafficPolicy: Local`** (on the LoadBalancer Service) does two things:
  preserves the NAS **source IP** (RADIUS authorizes clients by source IP/CIDR), and
  makes Cilium advertise the VIP **only from nodes with a Ready radius pod** — so a
  drained/failed node withdraws its anycast route automatically.
- **Cilium DSR mode + no SNAT** (`loadBalancer.mode=dsr`, set at Cilium install time
  in `cilium/values-*.yaml`) keeps the original source IP on the LB path. Without it,
  client authorization breaks. The Service also carries
  `service.cilium.io/forwarding-mode: dsr` to pin this per-Service.
- **BGP from every node** with ECMP at the router = true L3 anycast (not active/standby).

## Layout

```
deploy/
  base/                 # namespace, config Secret, Deployment, Services, Cilium IPPool + BGP
  overlays/k3s/         # k3s overlay + install notes
  overlays/k8s/         # full-k8s overlay
  cilium/               # Cilium Helm values (DSR, BGP, dual-stack) for k3s and k8s
  monitoring/           # optional Grafana dashboard
```

## Quick start

1. Install Cilium with the provided values (see the overlay READMEs):
   `overlays/k3s/README.md` or `overlays/k8s/README.md`.
2. Build & push the image (multi-arch):
   ```bash
   docker buildx build --platform linux/amd64,linux/arm64 \
     -t <registry>/usg-radius-server:<tag> --push .
   ```
3. Edit the overlay: image, VIP CIDRs, BGP ASNs/peers. Then edit the config in
   `base/radius-config.secret.yaml`:
   - Replace the `CHANGE_ME` shared secret (top-level `secret` and every
     `clients[].secret`). The server refuses to start, and the pod crash-loops
     with "... is still a CHANGE_ME placeholder", until you do.
   - Choose `auth_backend`: `users` (the base ships `"users": []`, so every
     request is rejected until you add users), `ldap` or `postgres` (add that
     block and remove `users`). For LDAP/PostgreSQL, create the optional
     `radius-backend-ca` Secret (mounted at `/etc/radius-backend-ca`, so
     `ca_path` is e.g. `/etc/radius-backend-ca/pg-ca.pem`) and, for PostgreSQL,
     set `connection.socket_dir` to `/run/usg-radius/pg` (created 0700 by the
     `private-dirs` initContainer, formerly `pg-socket-dir`). PostgreSQL users
     must store `$pbkdf2-sha512$...` PHC hashes (`examples/postgres-schema.sql`).
   - Accounting: the base sets `accounting_backend: "file"`, writing
     `/var/log/radius/accounting/accounting.jsonl` on the pod's `logs` emptyDir
     (0700 directory made by `private-dirs`, file mode 0600). The file is per
     pod and lost with the pod; the volume has a 2 GiB `sizeLimit` and nothing
     rotates the file in the pod, so ship it off the pod and rotate it
     externally (e.g. `logrotate` with `copytruncate`). With more than one
     replica use `accounting_backend: "postgres"` with an `accounting_database`
     block (`connection.socket_dir` `/run/usg-radius/pg`, `ca_path` under
     `/etc/radius-backend-ca`, password `${DB_ACCT_PASSWORD}`).
     These manifests create no database, role or schema, and the server runs no
     DDL: before the first start a DBA creates the owner, writer and retention
     roles and applies the SQL files of the same release (order in
     the header of `grants.sql`; the image has the files, but no `psql`, in
     `/usr/share/usg-radius/migrations/accounting/`, and the PostgreSQL guide
     shows how to copy them out). `connection.username` is the writer role, which
     can add records but not erase them (NIST SP 800-53 AU-9). The pod exits at
     startup if the schema is missing or the role can do more; do not set
     `allow_privileged_role` to get past that. Nothing is deleted until the
     owner role sets a retention period and a job in the database runs
     `radius_accounting_purge()` as the retention role;
     `accounting_retention_days` is refused. A database whose tables an earlier
     server created needs `upgrade_single_role.sql` first, with every pod
     stopped. See `docs/docs/backends/POSTGRES_INTEGRATION.md`. An
     Accounting-Response is sent only after the record is written.
   - The base runs plain UDP (`"transport": "udp-insecure"`) so it starts
     without certificates. Use RadSec (`"transport": "radsec"`, a certificate
     Secret and a 2083/TCP Service) in production, for accounting too (an
     unrecorded request closes the connection so the NAS resends it); see
     `docs/docs/deployment/DEPLOYMENT.md`.

   Check the result before applying, e.g.
   `usg-radius --validate config.json` on the extracted JSON. Use the binary of
   the release you are about to deploy: a key it does not know is an error, and
   the pod would exit at startup. A policy file whose path exists only in the
   pod gives a warning that it `was not checked`; check it where it is readable.
4. Deploy:
   ```bash
   kubectl apply -k deploy/overlays/k8s    # or deploy/overlays/k3s
   ```

## Verify

```bash
# Dual-stack VIP assigned:
kubectl -n radius get svc usg-radius-server -o wide      # v4 + v6 EXTERNAL-IP

# BGP up and VIP advertised from the pod-bearing nodes:
cilium bgp peers
cilium bgp routes advertised ipv4 unicast
cilium bgp routes advertised ipv6 unicast

# Source-IP preservation (no SNAT): from an external NAS, send Access-Request to the
# VIP; the configured client (matched by source IP) authenticates and the server log
# shows the real NAS IP — not a node/pod IP.

# Node-selective advertisement: cordon+delete the radius pod on one node; that node
# withdraws the VIP route while pod-bearing nodes keep advertising.
```

## Ports

| Port | Proto | Purpose                  | Exposed on VIP |
|------|-------|--------------------------|----------------|
| 1812 | UDP   | RADIUS authentication    | yes            |
| 1813 | UDP   | RADIUS accounting        | yes            |
| 2812 | TCP   | health (`/health/*`)     | no (ClusterIP) |
| 3812 | TCP   | metrics (`/metrics`)     | no (ClusterIP) |
