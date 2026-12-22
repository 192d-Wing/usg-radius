# Management API Authentication (mTLS + IAM-style ABAC)

The management API (`/api/v1/*`) exposes server state and, critically,
**`PUT /api/v1/policy`**, which rewrites the authorization policy enforced on every
Access-Accept. This page describes how to lock it down with **mutual TLS** for
transport authentication and an **AWS-IAM-style, attribute-based (ABAC) access
policy** for fine-grained authorization.

> **Opt-in.** With no `mgmt` config block the management API stays open (and logs a
> prominent startup warning). Authorization is enforced only once you configure
> `mgmt.access_policy_file`; mTLS is enforced once you configure `mgmt.tls` with
> `client_ca_path`.

## How it fits together

```
Browser ──OIDC──> oauth2-proxy ──X-Auth-Request-*──> BFF ──mTLS + headers──> mgmt API
```

* **mTLS** authenticates the *channel* — the calling service (typically the UI's
  BFF) presents a client certificate verified against a configured CA.
* The BFF forwards the **oauth2-proxy / Keycloak identity** (`X-Auth-Request-User`,
  `-Email`, `-Groups`). These headers are honored over a verified mTLS channel.
  **Without a client certificate they are ignored**, because any caller that reaches
  the listener could set them, unless you set `trust_forwarded_identity` (below).
* The mgmt API maps the request to a granular **action + resource**, builds an ABAC
  **context** from the cert and identity, and evaluates the **access policy**.

## Configuration

Add an `mgmt` block to `config.json`:

```json
{
  "mgmt": {
    "tls": {
      "cert_path": "/etc/radius/mgmt/server.pem",
      "key_path": "/etc/radius/mgmt/server-key.pem",
      "client_ca_path": "/etc/radius/mgmt/client-ca.pem"
    },
    "access_policy_file": "/etc/radius/access-policy.json"
  }
}
```

* `tls.client_ca_path` **present** ⇒ client certificates are **required** and
  verified (true mTLS). Absent ⇒ server-only TLS.
* `tls` needs a binary with the `tls` feature (the default). A binary built with
  `observability` but without `tls` **refuses to start** when `mgmt.tls` is set
  *(unreleased)*; it used to serve plain HTTP.
* `access_policy_file` set ⇒ **authorization is enforced** (default deny).
* `trust_forwarded_identity` (default `false` *(unreleased; `true` in 0.13.0 and
  earlier)*): also honor the forwarded OIDC headers **when no client certificate
  authenticated the peer**. With `client_ca_path` set, leave it out: the headers are
  honored over the verified certificate whatever this says. (A certificate that passes
  TLS verification but that the server cannot parse counts as no certificate.) Set it to `true` only if
  something in front of the listener (for example a service mesh) authenticates every
  caller, so that only the UI's BFF can reach the listener or send these headers.
  Otherwise anyone who can reach the listener can claim to be any user or group.

### Access policy without client certificates

With an access policy and no `client_ca_path`, what happens at startup depends on the
policy *(unreleased)*:

| `trust_forwarded_identity` | Policy | At startup |
|---|---|---|
| `true` | any | Warning: any caller that reaches the listener can set the headers |
| `false` or left out | has a statement that opens up without an identity (below) | **The server refuses to start** and names the statement |
| `false` or left out | has other `identity:*` conditions | Warning: the headers are ignored, so the policy sees no user, email or group |
| `false` or left out | has no `identity:*` condition | Starts, no warning |

Without an identity, a positive condition (`StringEquals`, `StringLike`) on `identity:*`
never matches and a negative one (`StringNotEquals`, `StringNotLike`) always holds:

| Statement | Effect without an identity | |
|---|---|---|
| `Deny` for a user or group | blocks nothing | refused |
| `Allow` for "everyone but this group" | applies to every caller | refused, unless it also requires an `identity:*` or `tls:*` value and so never applies |
| `Allow` for a user or group | grants nothing: `403` unless another statement allows it | warning |
| `Deny` for "everyone but this group" | blocks every caller | warning |

To fix a refused policy, set `client_ca_path`, set `trust_forwarded_identity` to `true` if
something in front of the listener authenticates every caller, or change the statement.
Each statement is judged alone, so a `Deny` is refused even if no `Allow` could grant what
it blocks. Conditions on `tls:*` keys are not checked: without `client_ca_path` a `Deny`
that names a certificate blocks nothing, and the server does not warn about it.

`SIGHUP` applies the same refusal: the server keeps the current policy and logs an error.
The warnings are logged only at startup. `usg-radius --validate` reads the access policy
file *(unreleased)* and reports the refusals, but not these warnings. It exits 1 if the
policy is invalid or refused. If it cannot read the file it only prints a warning that the
file `was not checked`.

A configured-but-unreadable/invalid access policy file is **fatal at startup** (the
server refuses to run rather than enforce a partially-parsed policy).

### Unknown keys and comments in the policy files

*(unreleased, breaking)* An unknown key makes the access policy file invalid, and likewise
the authorization policy file (`POLICY_FILE`). The error names the key by its path, for
example `statements[0].contition`. Before, a misspelled `condition` on an `Allow` was
ignored and the statement applied to every caller.

A key that starts with `_` is a comment. **Renaming `condition` to `_condition` removes the
condition: an `Allow` then grants its actions to every caller.** To switch a statement off,
delete it.

**The management API is less strict than the files.** `PUT /api/v1/policy` and
`POST /api/v1/policy/dry-run` still ignore unknown keys. A policy set sent with a
misspelled `condition` is stored without it and matches every request, so check the policy
that the `PUT` response returns. Both answer `422` if a condition has a field that belongs to
another condition type (for example `value` on `always`) *(unreleased; it was dropped)*.

### Hot-reload (SIGHUP)

The access policy can be reloaded from disk **without restarting** the server by
sending it `SIGHUP` (Unix):

```sh
kill -HUP "$(pidof usg-radius)"     # or: kubectl exec … -- kill -HUP 1
```

The file is re-read, parsed, and validated **before** swapping. If the new file is
unreadable or invalid (an unknown key included) the **currently-enforced policy is kept** and an error is
logged — a bad edit can never disable authorization or fail open. Typical flow:
update the mounted ConfigMap, then signal the pod.

## Access policy schema

An access policy is a list of statements evaluated with IAM semantics:

* a statement **applies** when one of its `action` globs matches **and** one of its
  `resource` globs matches **and** *every* `condition` entry matches;
* an explicit **`Deny`** among applicable statements **wins**;
* otherwise any applicable **`Allow`** grants access;
* otherwise the request is **denied by default**.

```json
{
  "version": "2025-06-08",
  "statements": [
    {
      "sid": "AllowOperatorsRead",
      "effect": "Allow",
      "action": ["radius:Get*", "radius:List*", "radius:SimulatePolicy"],
      "resource": ["arn:usgradius:mgmt:::*"],
      "condition": [
        { "operator": "StringEquals", "key": "identity:Group", "values": ["operators"] }
      ]
    },
    {
      "sid": "DenyPolicyEditsOutsideInternalNetwork",
      "effect": "Deny",
      "action": ["radius:PutPolicy"],
      "resource": ["arn:usgradius:mgmt:::policy"],
      "condition": [
        { "operator": "NotIpAddress", "key": "request:SourceIp", "values": ["10.0.0.0/8"] }
      ]
    }
  ]
}
```

A complete, worked example ships at
[`examples/configs/access-policy.example.json`](https://github.com/192d-Wing/usg-radius/blob/main/examples/configs/access-policy.example.json).

### Actions and resources

| HTTP | Action | Resource |
|---|---|---|
| `GET /api/v1/status` | `radius:GetStatus` | `arn:usgradius:mgmt:::status` |
| `GET /api/v1/clients` | `radius:ListClients` | `arn:usgradius:mgmt:::clients` |
| `GET /api/v1/users` | `radius:ListUsers` | `arn:usgradius:mgmt:::users` |
| `GET /api/v1/sessions` | `radius:ListSessions` | `arn:usgradius:mgmt:::sessions` |
| `GET /api/v1/dictionary` | `radius:GetDictionary` | `arn:usgradius:mgmt:::dictionary` |
| `GET /api/v1/policy` | `radius:GetPolicy` | `arn:usgradius:mgmt:::policy` |
| `PUT /api/v1/policy` | `radius:PutPolicy` | `arn:usgradius:mgmt:::policy` |
| `POST /api/v1/policy/dry-run` | `radius:SimulatePolicy` | `arn:usgradius:mgmt:::policy` |

Action and resource matching support `*` and `?` wildcards (e.g. `radius:*`,
`radius:Get*`, `arn:usgradius:mgmt:::*`).

### Condition operators

`StringEquals`, `StringNotEquals`, `StringLike`/`StringNotLike` (with `*`/`?`),
`IpAddress`/`NotIpAddress` (CIDR), and `Bool`. String comparisons are
case-insensitive. When a context key is multi-valued (e.g. group memberships), a
positive operator matches if **any** value matches; a negative operator requires
that **none** match.

### Condition keys

| Key | Source |
|---|---|
| `tls:ClientCN`, `tls:ClientOU` | client certificate subject |
| `tls:ClientSAN` (multi) | client certificate SANs |
| `tls:Fingerprint` | SHA-256 of the client certificate |
| `identity:User`, `identity:Email` | forwarded OIDC headers |
| `identity:Group` (multi) | forwarded OIDC groups |
| `request:Action`, `request:Resource`, `request:Method` | the request |
| `request:SourceIp` | the address of the TCP peer, see below |

### The caller's IP address

`request:SourceIp` and `client_ip` in the audit record are the address of the TCP
connection, on the plain HTTP and the TLS listener alike *(unreleased; 0.13.0 and
earlier do not have it over plain HTTP)*.

* **Behind a proxy, load balancer or service mesh it is the address of that hop**, not
  of the user. Requests that come through the UI have the address of the BFF, or of the
  mesh proxy in front of the listener. The server does not read `X-Forwarded-For`,
  `Forwarded` or `X-Real-IP`, because any caller can set them. If several callers share
  a hop, an IP condition cannot tell them apart.
* An IPv4 caller is `a.b.c.d`, although the listener binds `[::]` *(unreleased; 0.13.0
  and earlier use `::ffff:a.b.c.d` on the TLS listener, which no IPv4 range matches)*.
  `IpAddress` and `NotIpAddress` also accept an IPv4-mapped range such as
  `::ffff:10.0.0.0/104`. The range `::/0` holds IPv4 addresses too. The string operators
  compare the text, so a value in the mapped form (it starts with `::ffff:`, or has both
  `:` and `.`) could never match and is refused when the policy is loaded.
* An IP address is not an identity: it does not make the `X-Auth-Request-*` headers
  trusted.
* If the address were ever missing, a condition on `request:SourceIp` would count
  against the caller: an `Allow` with it does not apply and a `Deny` with it does. Both
  listeners always set it. This matters only to programs that serve the router from
  `create_mgmt_server` themselves.

## BFF: presenting a client certificate

By default the BFF talks plain HTTP to the mgmt API (no TLS backend, to keep the
musl image small) and relies on the service mesh for transport security. To have the
BFF present a client certificate itself, build it with the `mtls` feature and set:

```
RADIUS_API_CLIENT_CERT=/etc/bff/client.pem
RADIUS_API_CLIENT_KEY=/etc/bff/client-key.pem
RADIUS_API_CA=/etc/bff/mgmt-ca.pem   # optional: trust the mgmt server cert
RADIUS_API_URL=https://usg-radius-internal.radius.svc:4812   # https, not the default http
```

```sh
cargo build -p radius-ui-bff --features mtls
```

Alternatively, terminate mTLS at a service mesh (e.g. Cilium) and leave the BFF on
plain HTTP. The server then sees no client certificate, so a policy with `identity:*`
conditions needs `"trust_forwarded_identity": true`. Set it only if the mesh lets no
workload but the BFF reach the management port.

In this setup the `tls:*` keys are absent: a positive condition on them never matches and
a negative one always holds. `request:SourceIp` is the address of whatever opened the
connection to the server, the BFF pod or the mesh proxy. The statement
`DenyPolicyEditsOutsideInternalNetwork` in the example policy then checks that address,
so it does not restrict where the user is.

## Auditing

Authorization denials are logged at `WARN` and written to the JSON audit log
(`audit_log_path`) as `unauthorized_client` events, including the principal, action,
resource, and the reason (which statement denied, or implicit default-deny).

Both say where the principal came from *(unreleased)*. `identity_source` is set by
the server, never by the caller:

| Request | `principal` (log) / `username` (audit) | `identity_source` | Other field |
|---|---|---|---|
| Client certificate with a CN | the CN | `client_certificate_cn` | `forwarded_user`, if a user was forwarded |
| Client certificate without a CN | its SHA-256 fingerprint, as in `tls:Fingerprint` | `client_certificate_fingerprint` | `forwarded_user`, if a user was forwarded |
| No certificate, `trust_forwarded_identity` on, user forwarded | the forwarded user | `forwarded_header` | |
| No certificate, `trust_forwarded_identity` off | `unknown` | `none` | `unverified_user`, if the caller sent a name |
| No identity | `unknown` | `none` | |

How far to trust each name:

* Only the two `client_certificate_*` sources are cryptographically verified.
* `forwarded_user` is what the certificate holder (usually the UI's BFF) said. It is
  as reliable as that service.
* `forwarded_header` was accepted because of the configuration. Without a trusted
  proxy in front of the listener, anyone can have typed it.
* `unverified_user` was ignored by the access policy. Treat it as a lead, not as the
  person who made the request.

A field with no value is left out. A forwarded name with non-ASCII characters is
ignored by the access policy and is not recorded either. In the audit record each name is cut at 512
bytes, and a cut name ends in `...[truncated]`.

In the log line the names and `reason` are quoted and escaped, so a certificate CN
with a line break or `key=value` text cannot forge a line or a field *(unreleased)*:

```plain
WARN radius_server::mgmt: mgmt access DENIED action="radius:GetStatus" resource="arn:usgradius:mgmt:::status" principal="usg-radius-bff" identity_source="client_certificate_cn" forwarded_user="alice" reason="implicit Deny (no statement allows radius:GetStatus on arn:usgradius:mgmt:::status)"
```

The audit record of the same request (one line in the file):

```json
{
  "timestamp": 1798000000,
  "timestamp_iso": "2026-12-23T04:26:40Z",
  "event_type": "unauthorized_client",
  "username": "usg-radius-bff",
  "identity_source": "client_certificate_cn",
  "forwarded_user": "alice",
  "client_ip": "192.0.2.7",
  "details": "mgmt radius:GetStatus on arn:usgradius:mgmt:::status: implicit Deny (no statement allows radius:GetStatus on arn:usgradius:mgmt:::status)",
  "server_version": "0.13.0"
}
```

## Verify

1. With no `mgmt` block, the server logs `management API is UNAUTHENTICATED …`.
2. With `mgmt.tls.client_ca_path` set, a request **without** a client cert is refused
   at the TLS layer.
3. With a valid client cert and `X-Auth-Request-Groups: operators`,
   `GET /api/v1/policy` returns `200` but `PUT /api/v1/policy` returns `403`.
4. With `X-Auth-Request-Groups: policy-admins` from an allowed source CIDR,
   `PUT /api/v1/policy` returns `200`; from outside the CIDR it returns `403` and an
   audit entry is written.
5. Without `client_ca_path` and `trust_forwarded_identity`, a policy whose only `Allow`
   requires a group returns `403` to a request with that `X-Auth-Request-Groups` value,
   and the server logged a warning at startup.
