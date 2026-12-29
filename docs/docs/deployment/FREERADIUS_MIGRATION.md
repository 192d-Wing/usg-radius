# Migrating from FreeRADIUS to USG RADIUS

This guide helps you migrate from FreeRADIUS 3.x to USG RADIUS with minimal downtime.

## Table of Contents

1. [Why Migrate?](#why-migrate)
2. [Feature Comparison](#feature-comparison)
3. [Migration Strategy](#migration-strategy)
4. [Configuration Mapping](#configuration-mapping)
5. [User Database Migration](#user-database-migration)
6. [Testing & Validation](#testing--validation)
7. [Deployment Strategies](#deployment-strategies)
8. [Troubleshooting](#troubleshooting)

---

## Why Migrate?

### USG RADIUS Advantages

| Benefit | Description |
|---------|-------------|
| **Memory Safety** | Rust guarantees eliminate buffer overflows, use-after-free, and data races |
| **Performance** | 5-10x faster throughput (50k+ RPS vs FreeRADIUS ~10k RPS) |
| **Cloud-Native HA** | Stateless server scaled by Kubernetes replicas behind a Cilium BGP L3 anycast VIP — no shared-state backend to run |
| **Container-Native** | Kubernetes-ready image with health checks and Prometheus metrics |
| **Modern Config** | JSON configuration instead of custom DSL |
| **Type Safety** | Compile-time checking prevents configuration errors |
| **Observability** | Prometheus metrics and structured JSON logging built-in |

### When to Stay with FreeRADIUS

- You need **EAP-TTLS** or **PEAP** (not yet supported)
- You heavily customize with **unlang** scripts
- You use exotic VSAs not yet implemented
- You need **RadSec** (RADIUS over TLS) - coming in v0.8.0

---

## Feature Comparison

### Protocol Support

| Feature | FreeRADIUS 3.x | USG RADIUS v0.6.0 |
|---------|----------------|-------------------|
| **Authentication** |
| PAP | ✅ | ✅ |
| CHAP | ✅ | ✅ |
| MS-CHAP v2 | ✅ | ⚠️ Via EAP-MSCHAPv2 |
| EAP-MD5 | ✅ | ✅ |
| EAP-TLS | ✅ | ✅ (TLS 1.2/1.3) |
| EAP-TTLS | ✅ | ❌ (planned v0.9.0) |
| PEAP | ✅ | ❌ (use EAP-TEAP) |
| EAP-TEAP | ❌ | ✅ (RFC 9930) |
| **Accounting** |
| Start/Stop/Interim | ✅ | ✅ |
| File logging | ✅ | ✅ |
| SQL accounting | ✅ | ⚠️ (PostgreSQL only; TLS 1.3 / ML-KEM-1024, PostgreSQL ≥ 18) |
| **Backends** |
| Files | ✅ | ✅ (JSON config) |
| LDAP | ✅ | ✅ (LDAPS, failover) |
| SQL | ✅ | ⚠️ (PostgreSQL only, PAP only; TLS 1.3 / ML-KEM-1024, PostgreSQL ≥ 18) |
| PAM | ✅ | ❌ |
| **Proxy** |
| Realm routing | ✅ | ✅ |
| Load balancing | ✅ | ✅ (4 algorithms) |
| Failover | ✅ | ✅ (automatic) |
| **High Availability** |
| Multiple servers | ⚠️ Manual | ✅ Kubernetes replicas |
| Shared state | ❌ | ❌ (stateless by design) |
| Availability model | External LB | ✅ Cilium BGP L3 anycast VIP |

### Configuration Format

#### FreeRADIUS (`radiusd.conf`)

```conf
# FreeRADIUS uses custom DSL
clients.conf:
client 192.168.1.1 {
    secret = testing123
    shortname = wifi-controller
    nas_type = other
}

users:
alice Cleartext-Password := "password123"
    Reply-Message = "Welcome Alice",
    Framed-IP-Netmask = 255.255.255.0
```

#### USG RADIUS (`config.json`)

```json
{
  "clients": [
    {
      "name": "wifi-controller",
      "address": "192.168.1.1",
      "secret": "testing123",
      "enabled": true
    }
  ],
  "users": [
    { "username": "alice", "password": "password123" }
  ]
}
```

**Benefits**: JSON is validated at compile-time, easier to programmatically generate, and familiar to DevOps teams.

---

## Migration Strategy

### Recommended Approach: Kubernetes-Native Parallel Cutover

USG RADIUS does not sit behind a UDP load balancer. It is deployed on Kubernetes and
exposed on a **Cilium BGP L3 anycast VIP** (dual-stack). The cleanest cutover is to stand
up the new VIP alongside the existing FreeRADIUS server, then shift traffic by repointing
NAS devices (or by adjusting BGP advertisement), realm by realm or NAS by NAS. Because the
VIP preserves the client source IP (`externalTrafficPolicy: Local` + Cilium DSR), the new
server authorizes clients exactly as before.

```
┌─────────────────────────────────────────────────────────────┐
│ Phase 1: Stand up new VIP in parallel                       │
│                                                              │
│   FreeRADIUS (existing IP)        USG RADIUS VIP (new)       │
│   10.0.1.10:1812                  anycast v4 + v6 :1812      │
│        ▲                                ▲                     │
│        │  (NAS still points here)       │  (validation NAS)  │
└────────┼────────────────────────────────┼───────────────────┘
         │                                 │
┌────────┼─────────────────────────────────────────────────────┐
│ Phase 2: Shift NAS pointers (per NAS / per realm)            │
│                                                              │
│   Move each NAS's RADIUS server entry from the FreeRADIUS    │
│   IP to the USG RADIUS VIP. Roll back a NAS by repointing.   │
└──────────────────────────────────────────────────────────────┘

┌──────────────────────────────────────────────────────────────┐
│ Phase 3: Complete migration                                  │
│                                                              │
│   All NAS devices point at the USG RADIUS anycast VIP.       │
│   Scale throughput by adding Deployment replicas.            │
│   (FreeRADIUS decommissioned)                                │
└──────────────────────────────────────────────────────────────┘
```

### Timeline

| Week | Activity | Validation |
|------|----------|------------|
| **Week 0** | Assessment | Inventory current config, NAS list, realms, dependencies |
| **Week 1** | Test environment | Deploy USG RADIUS VIP in staging, run tests |
| **Week 2** | Parallel production | New VIP live; point a pilot NAS/realm at it, monitor metrics |
| **Week 3** | Gradual shift | Repoint remaining NAS devices / realms, validate edge cases |
| **Week 4** | Complete migration | 100% on USG RADIUS, decommission FreeRADIUS |
| **Week 5+** | Monitoring | Tune replica count and resource requests, fine-tune |

---

## Configuration Mapping

### 1. Client Configuration

**FreeRADIUS** (`clients.conf`):
```conf
client wifi_controller {
    ipaddr = 192.168.1.0/24
    secret = super-secret-key
    shortname = wifi
    nas_type = cisco
}
```

**USG RADIUS** (`config.json`):
```json
{
  "clients": [
    {
      "name": "wifi",
      "address": "192.168.1.0/24",
      "secret": "super-secret-key",
      "enabled": true
    }
  ]
}
```

### 2. User Authentication

**FreeRADIUS** (`users` file):
```conf
alice Cleartext-Password := "password123"
    Reply-Message = "Welcome",
    Framed-IP-Address = 10.0.1.100,
    Framed-IP-Netmask = 255.255.255.0,
    Service-Type = Framed-User

DEFAULT Auth-Type := Reject
    Reply-Message = "Access denied"
```

**USG RADIUS** (Simple):
```json
{
  "users": [
    { "username": "alice", "password": "password123" }
  ]
}
```

**USG RADIUS** (PostgreSQL with attributes):
```json
{
  "auth_backend": "postgres",
  "postgres": {
    "connection": {
      "host": "db.example.mil",
      "database": "radiusdb",
      "username": "radius",
      "password": "${DB_PASSWORD}",
      "ca_path": "/etc/radius/pg-ca.pem"
    },
    "query": "SELECT username, password_hash FROM users WHERE username = $1 AND enabled = true",
    "password_hash": "pbkdf2",
    "attributes_query": "SELECT attribute_type, attribute_value FROM user_attributes WHERE username = $1"
  }
}
```

`password_hash` must be `"pbkdf2"`; any other value is refused at load, and the table must hold PBKDF2-HMAC-SHA-512 verifiers (see [User Database Migration](#user-database-migration)). This backend serves PAP only: remove the `users` list and any `eap` block. Connections always use TLS 1.3 with ML-KEM-1024, so the database must be PostgreSQL 18 or later built with OpenSSL 3.5 or later, with `scram-sha-256` authentication (FreeRADIUS's `rlm_sql` `md5` pg_hba setups must move to SCRAM). There is no connection URL or `sslmode`. See [PostgreSQL Integration](../backends/POSTGRES_INTEGRATION.md).

### 3. LDAP Configuration

**FreeRADIUS** (`mods-available/ldap`):
```conf
ldap {
    server = 'ldap.example.com'
    port = 389
    identity = 'cn=admin,dc=example,dc=com'
    password = admin_pass
    base_dn = 'ou=users,dc=example,dc=com'
    filter = "(uid=%{%{Stripped-User-Name}:-%{User-Name}})"

    update {
        control:Password-With-Header    += 'userPassword'
        reply:Reply-Message := 'radiusReplyMessage'
    }
}
```

**USG RADIUS**:
```json
{
  "auth_backend": "ldap",
  "ldap": {
    "urls": [
      "ldaps://ldap1.example.com:636",
      "ldaps://ldap2.example.com:636"
    ],
    "base_dn": "ou=users,dc=example,dc=com",
    "bind_dn": "cn=admin,dc=example,dc=com",
    "bind_password": "admin_pass",
    "ca_path": "/etc/radius/ldap-ca.pem",
    "search_filter": "(uid={username})",
    "group_attribute": "memberOf",
    "group_attribute_mapping": {
      "cn=vpn_users,ou=groups,dc=example,dc=com": [
        { "attr_type": 18, "attr_value": "Welcome VPN user" },
        { "attr_type": 9, "attr_value": "255.255.255.0" }
      ]
    },
    "max_connections": 10,
    "acquire_timeout": 10
  }
}
```

**Key Improvements**:
- Native LDAPS support (no separate TLS config)
- Automatic failover between multiple URLs
- Connection pooling built-in
- Group-based attribute mapping

### 4. EAP Configuration

**FreeRADIUS** (`mods-available/eap`):
```conf
eap {
    default_eap_type = tls
    timer_expire = 60
    ignore_unknown_eap_types = no

    tls-config tls-common {
        private_key_password = whatever
        private_key_file = /etc/raddb/certs/server.pem
        certificate_file = /etc/raddb/certs/server.pem
        CA_file = /etc/raddb/certs/ca.pem
        dh_file = /etc/raddb/certs/dh
        fragment_size = 1024
        check_crl = yes
    }

    tls {
        tls = tls-common
    }
}
```

**USG RADIUS**:
```json
{
  "eap": {
    "enable_tls": true,
    "enable_teap": true,
    "session_idle_timeout_secs": 60,
    "tls": {
      "ca_path": "/etc/radius/certs/ca.pem",
      "cert_path": "/etc/radius/certs/server.pem",
      "key_path": "/etc/radius/certs/server-key.pem",
      "require_client_cert": true,
      "revocation": {
        "mode": "crl_only",
        "crl": {
          "static_files": ["/etc/radius/certs/crl.pem"],
          "fetch": false
        }
      }
    }
  }
}
```

**Key Differences**:
- TLS 1.2/1.3 only (TLS 1.0/1.1 deprecated)
- TLS 1.2 only with the Extended Master Secret extension *(v0.14.0)*.
  FreeRADIUS accepts supplicants without it; this server
  [refuses them](../protocol/EAP-TLS.md#tls-12-needs-extended-master-secret)
- No DH file needed (modern cipher suites)
- EAP-TEAP replaces EAP-TTLS/PEAP

### 5. Accounting

**FreeRADIUS** (`radiusd.conf`):
```conf
accounting {
    detail
    sql

    # Custom file logging
    unix  # /var/log/radacct/%{Client-IP-Address}/detail-%Y%m%d
}
```

**USG RADIUS** (PostgreSQL accounting store, *v0.14.0*):
```json
{
  "accounting_backend": "postgres",
  "accounting_database": {
    "connection": {
      "host": "db.example.mil",
      "database": "radiusdb",
      "username": "radius_acct",
      "password": "${ACCT_DB_PASSWORD}",
      "ca_path": "/etc/radius/pg-ca.pem"
    },
    "max_connections": 10,
    "acquire_timeout_secs": 30
  }
}
```

`PostgresAccountingHandler` uses its own schema, which you install from the shipped SQL files, not FreeRADIUS's `radacct` queries. With `accounting_backend = "postgres"` the `usg-radius` binary records every event in one transaction and answers only after the commit (RFC 2866 §2); see [PostgreSQL Integration: Accounting Store](../backends/POSTGRES_INTEGRATION.md#accounting-store). The same TLS and server requirements as for authentication apply. Unlike FreeRADIUS's `radacct`, the NAS is identified by the packet's source address, and an active session by that address and its Acct-Session-Id. The server's role can add records but not erase them.

Alternatively, file-based (one JSON Lines file, not one `detail` file per NAS):
```json
{
  "accounting_backend": "file",
  "accounting_log_path": "/var/log/radius/accounting/accounting.jsonl"
}
```

The server does not rotate the file; rotate it externally (for example `logrotate` with `copytruncate`). See [Server Configuration](../configuration/server.md#accounting_backend).

### 6. Proxy Configuration

**FreeRADIUS** (`proxy.conf`):
```conf
home_server home1 {
    type = auth
    ipaddr = 10.0.1.50
    port = 1812
    secret = proxy_secret
    response_window = 20
    zombie_period = 40
    status_check = status-server
}

home_server_pool failover_pool {
    type = fail-over
    home_server = home1
    home_server = home2
}

realm example.com {
    auth_pool = failover_pool
    nostrip
}
```

**USG RADIUS**:
```json
{
  "proxy": {
    "enabled": true,
    "pools": [
      {
        "name": "failover_pool",
        "strategy": "failover",
        "servers": [
          {
            "name": "home1",
            "address": "10.0.1.50:1812",
            "secret": "proxy_secret",
            "max_outstanding": 256
          },
          {
            "name": "home2",
            "address": "10.0.1.51:1812",
            "secret": "proxy_secret"
          }
        ]
      }
    ],
    "realms": [
      {
        "name": "example.com",
        "match": { "type": "suffix", "pattern": "example.com" },
        "pool": "failover_pool",
        "strip_realm": false
      }
    ],
    "health_check": {
      "enabled": true,
      "interval": 30,
      "failures_before_down": 3,
      "successes_before_up": 2
    }
  }
}
```

**Load balance strategies**:
- `round_robin` - Distribute evenly
- `random` - Random selection
- `failover` - Primary + backup
- `least_outstanding` - Least busy server

---

## User Database Migration

### From Files to PostgreSQL

1. **Export FreeRADIUS users** to `users.csv` (`username,password`). This handles
   simple entries only: no spaces, commas or quotes in a password.

```bash
umask 077
awk '!/^#/ && $2 == "Cleartext-Password" {gsub(/[",]/, "", $4); print $1 "," $4}' \
  /etc/raddb/users > users.csv
```

2. **Hash and import**: follow
   [Hash passwords](../backends/POSTGRES_INTEGRATION.md#2-hash-passwords) and
   [Import into PostgreSQL](../backends/POSTGRES_INTEGRATION.md#3-import-into-postgresql).
   The server accepts only PBKDF2-HMAC-SHA-512 verifiers; bcrypt and plain text
   get Access-Reject.

3. **Delete `users.csv`**: it holds cleartext passwords.

### From LDAP to LDAP (Config Migration)

No user migration needed - just update configuration as shown above.

### Maintaining Both Systems

During the transition, add each new user to both systems. For USG RADIUS, make the
verifier with the script in
[Password Hashing](../backends/POSTGRES_INTEGRATION.md#password-hashing) and
insert it into `users.password_hash`.

---

## Testing & Validation

### 1. Unit Testing with radtest

`radtest` uses PAP. FreeRADIUS serves PAP and EAP on one server; usg-radius with an `eap` block refuses PAP *(unreleased)*. If your NASes need both, run two usg-radius servers.

```bash
# Test against both servers
radtest alice password123 freeradius.example.com:1812 0 testing123
radtest alice password123 usg-radius.example.com:1812 0 testing123

# Compare responses - should be identical
```

### 2. Load Testing

```bash
# FreeRADIUS baseline
radperf -f users.txt -s freeradius.example.com:1812 -c 100 -n 10000

# USG RADIUS comparison
cargo run --release --bin radius_load_test -- \
  --server usg-radius.example.com:1812 \
  --secret testing123 \
  --clients 100 \
  --duration 60 \
  --rps 100
```

### 3. Functional Testing

Create test scenarios:

```bash
cat > test_scenarios.sh <<'EOF'
#!/bin/bash
# Test 1: Valid credentials
radtest alice password123 $SERVER 0 $SECRET
# Expected: Access-Accept

# Test 2: Invalid password
radtest alice wrongpass $SERVER 0 $SECRET
# Expected: Access-Reject

# Test 3: Unknown user
radtest nobody nopass $SERVER 0 $SECRET
# Expected: Access-Reject

# Test 4: CHAP authentication
echo "User-Name=alice,CHAP-Password=password123" | radclient $SERVER auth $SECRET
# Expected: Access-Accept

# Test 5: Accounting
echo "User-Name=alice,Acct-Status-Type=Start" | radclient $SERVER acct $SECRET
# Expected: Accounting-Response
EOF
```

### 4. Monitoring Comparison

| Metric | FreeRADIUS | USG RADIUS |
|--------|-----------|------------|
| Latency P99 | `radmin -e "stats client 192.168.1.1 auth"` | `curl localhost:3812/metrics \| grep p99` |
| Requests/sec | Parse detail files | `radius_requests_total` counter |
| Memory usage | `ps aux \| grep radiusd` | `curl localhost:2812/health` |
| Cache hit rate | N/A | `radius_cache_hit_rate` gauge |

---

## Deployment Strategies

### Strategy 1: Phased NAS Cutover (recommended)

```bash
# Week 1: Deploy USG RADIUS on Kubernetes; the anycast VIP comes up alongside FreeRADIUS.
kubectl apply -k deploy/overlays/k8s
kubectl -n radius get svc usg-radius-server -o wide   # note the v4 + v6 VIP

# Week 2: Repoint a pilot NAS / realm from the FreeRADIUS IP to the USG RADIUS VIP.
#   On the NAS: change its RADIUS server entry from 10.0.1.10 to <VIP>.
#   Roll back instantly by repointing that NAS back to FreeRADIUS.

# Week 3+: Repoint the remaining NAS devices in batches, monitoring metrics each step.
#   Scale USG RADIUS by adding replicas as load shifts:
kubectl -n radius scale deploy/usg-radius-server --replicas=4
```

Because each NAS is repointed independently, the "weight" is simply how many NAS devices
you have cut over. Source IP is preserved end to end (ETP=Local + DSR), so client matching
behaves identically to FreeRADIUS.

### Strategy 2: Shadow Mode

```bash
# Configure FreeRADIUS to log all requests, then replay against USG RADIUS for validation.

# Capture traffic
tcpdump -i eth0 -w radius_traffic.pcap udp port 1812

# Replay against the USG RADIUS VIP
tcpreplay --intf=eth1 --multiplier=1.0 radius_traffic.pcap

# Compare logs
diff freeradius.log usg-radius.log
```

### Strategy 3: BGP-Weighted Cutover

For a router-driven shift instead of per-NAS changes, advertise the USG RADIUS VIP and
influence path selection at the upstream router (e.g. local-preference / MED, or by
controlling which prefixes Cilium advertises). Start by attracting a small share of NAS
source prefixes to the VIP, then widen it until FreeRADIUS no longer receives traffic.
This keeps a single advertised RADIUS endpoint while you migrate, and rollback is a routing
change rather than a config push to every NAS.

---

## Troubleshooting

### Issue: Performance Degradation

**Symptom**: USG RADIUS slower than FreeRADIUS

**Diagnosis**:
```bash
# Check metrics
curl localhost:3812/metrics | grep duration

# Profile with load test
cargo run --bin radius_load_test -- --verbose

# Check backend connectivity
curl localhost:2812/health
```

**Solutions**:
1. Increase cache TTL
2. Tune connection pools (LDAP/PostgreSQL)
3. Add Deployment replicas to spread load (the server is stateless and scales horizontally)
4. Check network latency to backends

### Issue: Authentication Failures

**Symptom**: Users authenticated by FreeRADIUS fail with USG RADIUS

**Diagnosis**:
```bash
# Enable debug logging
export RUST_LOG=radius_server=debug

# Compare request/response
# FreeRADIUS:
radiusd -X

# USG RADIUS:
./usg-radius config.json
```

**Common Causes**:
1. **Password hashing mismatch**: FreeRADIUS uses plaintext, the PostgreSQL backend accepts only PBKDF2-HMAC-SHA-512 verifiers
   - Solution: [Hash passwords](../backends/POSTGRES_INTEGRATION.md#password-hashing) during migration
2. **Attribute differences**: Check returned attributes match
   - Solution: Set `postgres.attributes_query` or `ldap.group_attribute_mapping`; `users[].attributes` is not sent
3. **CHAP implementation**: Verify challenge generation
   - Solution: Ensure authenticator is properly randomized

### Issue: LDAP Bind Failures

**Symptom**: LDAP authentication works in FreeRADIUS but not USG RADIUS

**Diagnosis**:
```bash
# Test LDAP connectivity
ldapsearch -H ldaps://ldap.example.com:636 \
  -D "cn=admin,dc=example,dc=com" \
  -w password \
  -b "ou=users,dc=example,dc=com" \
  "(uid=alice)"
```

**Solutions**:
1. Verify TLS certificates for LDAPS
2. Check bind DN and password
3. Confirm search filter syntax (USG uses `{username}` not `%{User-Name}`)
4. Ensure connection pool not exhausted

### Issue: EAP Negotiation Failures

**Symptom**: EAP-TLS works in FreeRADIUS but fails in USG RADIUS

**Diagnosis**:
```bash
# Check certificate chain
openssl verify -CAfile ca.pem server.pem

# Test with eapol_test
wpa_supplicant -c eapol_test.conf -i eth0 -D wired
```

**Common Causes**:
1. **TLS version mismatch**: USG RADIUS requires TLS 1.3, or TLS 1.2 with
   [Extended Master Secret](../protocol/EAP-TLS.md#tls-12-needs-extended-master-secret)
   - Solution: Update the client's TLS library, or enable TLS 1.3 on the client
2. **Certificate validation**: USG RADIUS enforces strict validation
   - Solution: Ensure certificate SAN matches server hostname
3. **CRL issues**: CRL check may fail if unreachable
   - Solution: Disable CRL or ensure CRL URL accessible

---

## Rollback Plan

If issues arise, rollback quickly:

```bash
# Immediate rollback: repoint affected NAS devices back to the FreeRADIUS IP.
#   (Per-NAS cutover means rollback is just changing the NAS RADIUS server entry back.)

# BGP-driven cutover: stop advertising the USG RADIUS VIP (or lower its preference)
#   so traffic returns to FreeRADIUS.

# Roll back a bad USG RADIUS image/config without touching FreeRADIUS:
kubectl -n radius rollout undo deployment/usg-radius-server
```

**Post-Rollback**:
1. Capture logs for analysis
2. Test in staging environment
3. File GitHub issue with details
4. Re-attempt after fix

---

## Success Criteria

Before decommissioning FreeRADIUS:

- [ ] All authentication methods working (PAP, CHAP, EAP)
- [ ] Accounting data correctly logged
- [ ] Performance meets or exceeds baseline (latency, throughput)
- [ ] Zero authentication failures for known-good users
- [ ] Monitoring dashboards showing healthy metrics
- [ ] Backend integrations functional (LDAP, PostgreSQL)
- [ ] Proxy routing working as expected
- [ ] Anycast failover tested (drain a node / delete a pod; VIP stays reachable)
- [ ] Team trained on new system
- [ ] Documentation updated

---

## Getting Help

- **Pre-Migration Assessment**: Review ROADMAP.md and RFC-COMPLIANCE.md
- **Migration Support**: Open GitHub issue with "migration" label
- **Community**: Share your experience to help others

---

**Next Steps**: See [QUICKSTART.md](./QUICKSTART.md) to begin your USG RADIUS deployment.
