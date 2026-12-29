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

*(unreleased)* The listener does not resume TLS sessions, so the client certificate is
checked on every connection. Before, a client could connect with a session ticket after
its certificate had expired.

```
Browser ──OIDC──> oauth2-proxy ──X-Forwarded-* + secret──> BFF ──mTLS + X-Auth-Request-*──> mgmt API
```

* **mTLS** authenticates the *channel* — the calling service (typically the UI's
  BFF) presents a client certificate verified against a configured CA.
* The BFF takes the **oauth2-proxy / Keycloak identity** from oauth2-proxy
  ([setup](#the-signed-in-user-of-the-ui)) and sends it to the mgmt API as
  `X-Auth-Request-User`, `-Email` and `-Groups`. These headers are honored over a verified mTLS channel.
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
  *(v0.14.0)*; it used to serve plain HTTP.
* With `tls`, the listener keeps at most 128 connections open and closes one that
  does not finish the TLS handshake in 10 seconds or does not send the head of a
  request in 30 seconds *(v0.15.0)*. It speaks HTTP/1.1 only. Without `tls`
  there are no such limits.
* `access_policy_file` set ⇒ **authorization is enforced** (default deny).
* `trust_forwarded_identity` (default `false` *(v0.14.0; `true` in 0.13.0 and
  earlier)*): also honor the forwarded OIDC headers **when no client certificate
  authenticated the peer**. With `client_ca_path` set, leave it out: the headers are
  honored over the verified certificate whatever this says. (A certificate that passes
  TLS verification but that the server cannot parse counts as no certificate.) Set it to `true` only if
  something in front of the listener (for example a service mesh) authenticates every
  caller, so that only the UI's BFF can reach the listener or send these headers.
  Otherwise anyone who can reach the listener can claim to be any user or group.

**Whatever connects to the listener must not pass on `X-Auth-Request-*` headers that a
client sent.** The server cannot tell them apart, and it adds up the groups of all
`X-Auth-Request-Groups` headers, so a header that a client slipped in can add a group that
an `Allow` names. The UI's BFF never copies a header of the client *(v0.14.0)*. If you
use something else in front of the listener, check this for it.

### Access policy without client certificates

Without `client_ca_path` no request has a `tls:*` key. Without `trust_forwarded_identity`
as well, none has an `identity:*` key. What happens at startup depends on the policy
*(v0.14.0)*:

| `trust_forwarded_identity` | Policy | At startup |
|---|---|---|
| any | a statement on `tls:*` that cannot work (below) | **The server refuses to start** and names the statement |
| `false` or left out | a statement on `identity:*` that cannot work (below) | **The server refuses to start** and names the statement |
| `false` or left out | other `identity:*` conditions | Warning: the headers are ignored |
| `false` or left out | no `identity:*` condition | Starts, no warning |
| `true` | any other | Warning: any caller that reaches the listener can set the headers |

A condition on a key that is absent [counts against the caller](#a-key-that-the-request-does-not-have),
so with a key that is always absent:

| Statement | Effect | |
|---|---|---|
| `Deny` for a named user, group or certificate | would block every caller | refused |
| `Allow` for "everyone but" the named one | would grant nothing | refused, unless it also requires a value of such a key |
| `Allow` for a named user, group or certificate | grants nothing | accepted |
| `Deny` for "everyone but" the named one | blocks every caller | accepted |

The last two are accepted so that one policy file can serve listeners with and without
client certificates. For `tls:*` keys there is no warning about them.

To fix a refused policy, set `client_ca_path`, or change the statement. For `identity:*`
you can also set `trust_forwarded_identity` to `true`, if something in front of the
listener authenticates every caller. Each statement is judged alone, so a `Deny` is
refused even if no `Allow` could grant what it blocks.

`SIGHUP` applies the same refusals, and those [listed below](#statements-that-are-refused):
the server keeps the current policy and logs an error.
The warnings are logged only at startup. `usg-radius --validate` reads the access policy
file *(v0.14.0)* and reports the refusals, but not these warnings. It exits 1 if the
policy is invalid or refused. If it cannot read the file it only prints a warning that the
file `was not checked`.

A configured-but-unreadable/invalid access policy file is **fatal at startup** (the
server refuses to run rather than enforce a partially-parsed policy).

### Unknown keys and comments in the policy files

*(v0.14.0, breaking)* An unknown key makes the access policy file invalid, and likewise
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
another condition type (for example `value` on `always`) *(v0.14.0; it was dropped)*.

The other checks are the same as for the file *(v0.14.0)*: both answer `400` with the
same text to a policy that the server would refuse at startup for its content, such as an
unknown attribute in a condition or a reply value that cannot be encoded. The dry-run used
to accept these. Its answer is the decision that the server would take, and it lists
conditions that could not be decided under `undecided`. See
[When a condition cannot be decided](../configuration/server.md#when-a-condition-cannot-be-decided).

### Hot-reload (SIGHUP)

The access policy can be reloaded from disk **without restarting** the server by
sending it `SIGHUP` (Unix):

```sh
kill -HUP "$(pidof usg-radius)"     # or: kubectl exec … -- kill -HUP 1
```

The file is re-read, parsed, and validated **before** swapping. If the new file is
unreadable, invalid or refused the **currently-enforced policy is kept** and an error is
logged — a bad edit can never disable authorization or fail open. Typical flow:
update the mounted ConfigMap, then signal the pod.

## Access policy schema

An access policy is a list of statements evaluated with IAM semantics:

* a statement **applies** when one of its `action` globs matches **and** one of its
  `resource` globs matches **and** *every* `condition` entry matches;
* an explicit **`Deny`** among applicable statements **wins**;
* otherwise any applicable **`Allow`** grants access;
* otherwise the request is **denied by default**.

Unlike in AWS IAM, a condition on a key that the request does not have counts against the
caller ([below](#a-key-that-the-request-does-not-have)).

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
| `POST /api/v1/coa` | `radius:SendCoA` | `arn:usgradius:mgmt:::coa` |

Action and resource matching support `*` and `?` wildcards (e.g. `radius:*`,
`radius:Get*`, `arn:usgradius:mgmt:::*`).

### Condition operators

| Operator | Use |
|---|---|
| `StringEquals`, `StringNotEquals` | whole text; `*` and `?` are ordinary characters |
| `StringLike`, `StringNotLike` | text with `*` and `?` wildcards |
| `IpAddress`, `NotIpAddress` | address or CIDR range, only on `request:SourceIp`, `tls:ClientSAN` and `tls:ClientCN` |

String comparisons ignore case. For letters outside ASCII only `StringLike` and
`StringNotLike` do. If a key has several values (for example groups), a positive operator
matches if **any** value matches; a negative operator requires that **none** match.

`Bool` is refused *(v0.14.0)*, because no key is true or false. Use `StringEquals`.

### Condition keys

Keys are case-sensitive. Those marked "multi" can have several values.

| Key | Source | How to write the value |
|---|---|---|
| `tls:ClientCN` (multi), `tls:ClientOU` (multi) | client certificate subject | text |
| `tls:ClientSAN` (multi) | DNS names, email addresses, URIs and IP addresses in the certificate's SAN | text; for an IP address use `IpAddress` |
| `tls:Fingerprint` | SHA-256 of the client certificate | 64 hex digits without colons |
| `identity:User`, `identity:Email` | `X-Auth-Request-User`, `-Email`; through the UI, the user is the [OIDC subject](#what-the-policy-sees), not the login name | ASCII, no space at the start or end |
| `identity:Group` (multi) | every `X-Auth-Request-Groups` header, split at commas | as above, one group per value, no comma |
| `request:Action`, `request:Resource`, `request:Method` | the request | as in the [table of actions](#actions-and-resources) |
| `request:SourceIp` | the address of the TCP peer, see below | use `IpAddress` with an address or range |

To get the fingerprint of a certificate:

```sh
openssl x509 -in client.pem -noout -fingerprint -sha256 | cut -d= -f2 | tr -d :
```

* **All CNs and OUs of a certificate count** *(v0.14.0; 0.13.0 and earlier read only
  the first)*. A `Deny` on any of them applies, and an `Allow` for one also admits a
  certificate that has it as its second or third.
* **The policy does not see a UPN** (`otherName`, as on smart cards), nor a directory name
  or registered ID in the SAN. A `Deny` on a UPN blocks nothing if the certificate has
  another SAN. Use the email address, CN or fingerprint.

### A key that the request does not have

*(v0.14.0)* The server cannot tell "in no group" from "the group list was lost on the
way". A condition on a key that the request does not have therefore counts against the
caller: a `Deny` treats it as met, an `Allow` as not met. This holds for every operator.
Before, a contractor whose groups were not forwarded passed a `Deny` on `contractors`.

A key is absent if:

* the certificate has no such field, or the server cannot read one of its CNs, OUs or SANs.
  The whole key is then absent, not only that value;
* the header was not sent, is empty, is not trusted, or has a non-ASCII or control character.
  One such groups header removes all groups;
* there are several `X-Auth-Request-User` or several `-Email` headers.

This also blocks callers who did nothing wrong:

| Policy | Who is blocked as well |
|---|---|
| `Deny` for group `contractors` | people in no group; scripts with a client certificate and no forwarded user |
| `Allow` for everyone but `contractors` | the same |
| `Deny` for OU `Legacy` | certificates without an OU |

If a `Deny` applied, the `403` body, the log and the audit record name the keys that were
missing, for example `(the request has no identity:Group)`. To repair a policy that locks
people out, edit the file and send `SIGHUP`; this does not need the API.

To write policies that avoid this:

* **Name who is allowed** instead of who is not, as the example policy does. A policy with
  only such statements is not affected.
* If you need a `Deny` on a group, give every user a basic group in the identity provider,
  so that the list is never empty.
* To keep scripts out of a `Deny` on a group, add a second condition to it: `StringEquals`
  on `tls:ClientCN` with the name of the UI's certificate. It then applies only to
  requests that come through the UI.
* Allow a script by its certificate, not by "has no user".

### Statements that are refused

*(v0.14.0, breaking)* The server refuses a policy with a statement that can never do
what it says. It does so at startup, on `SIGHUP` and in `--validate`. The error names the
statement by its `sid`, or by its position, and says what to change. Before an upgrade, run
`usg-radius --validate` with the **new** binary.

| Refused | Example |
|---|---|
| unknown or misspelled key | `identity:group` |
| action or resource that the API does not have, or not in this combination | `radius:UpdatePolicy`; `radius:SendCoA` on `:::policy` |
| `request:*` conditions that rule out every action of the statement | `radius:GetStatus` with `request:Method` = `PUT` |
| operator that does not fit the key | `Bool`; `IpAddress` on `identity:Group` |
| value that the key can never have | `10.0.0.0/8` under `StringEquals`; a fingerprint with colons; the method `PATCH`; two groups in one value; an empty value |
| `*` under `StringEquals` or `StringNotEquals`, except a leading `*.` in a CN or SAN | `bff.*` |
| invalid CIDR range | `10.0.0.0/33` |
| `tls:*` or `identity:*` condition that cannot work on this listener | see [above](#access-policy-without-client-certificates) |

This includes an action that only a newer version has, so check the policy with the old
binary before you roll back.

**Not detected:**

* a misspelled group, user or certificate name;
* conditions on one key that contradict each other, for example two `IpAddress` conditions
  with separate ranges (all conditions of a statement must hold);
* patterns that no real value has, such as the address `300.*`.

Programs that embed `create_mgmt_server` must call `AccessPolicy::validate` themselves.

### The caller's IP address

`request:SourceIp` and `client_ip` in the audit record are the address of the TCP
connection, on the plain HTTP and the TLS listener alike *(v0.14.0; 0.13.0 and
earlier do not have it over plain HTTP)*.

* **Behind a proxy, load balancer or service mesh it is the address of that hop**, not
  of the user. Requests that come through the UI have the address of the BFF, or of the
  mesh proxy in front of the listener. The server does not read `X-Forwarded-For`,
  `Forwarded` or `X-Real-IP`, because any caller can set them. If several callers share
  a hop, an IP condition cannot tell them apart.
* An IPv4 caller is `a.b.c.d`, although the listener binds `[::]` *(v0.14.0; 0.13.0
  and earlier use `::ffff:a.b.c.d` on the TLS listener, which no IPv4 range matches)*.
  `IpAddress` and `NotIpAddress` also accept an IPv4-mapped range such as
  `::ffff:10.0.0.0/104`. The range `::/0` holds IPv4 addresses too. The string operators
  compare the text, so a value in the mapped form (it starts with `::ffff:`, or has both
  `:` and `.`) could never match and is refused when the policy is loaded.
* An IP address is not an identity: it does not make the `X-Auth-Request-*` headers
  trusted.
* Both listeners always set it. Only a program that serves the router from
  `create_mgmt_server` itself can lack it.

## The signed-in user of the UI

*(v0.14.0)* The UI's BFF accepts the user only from oauth2-proxy. The two share a
secret. oauth2-proxy sends the user in `X-Forwarded-User`, `-Email` and `-Groups`, and proves
it with `Authorization: Basic`, which holds the user and the secret. The BFF checks both and
passes neither the secret nor any header of the client on.

| `UI_PROXY_SECRET` of the BFF | Request | Result |
|---|---|---|
| not set, empty or only spaces | any | The BFF ignores the user and logs a warning at startup. The management API gets no identity: a policy that needs one denies the request. |
| set | valid proof, one user, one email | The identity is sent to the management API |
| set, shorter than 32 characters | any | The BFF does not start |
| set | anything else | `401` from every API route; the log gives the reason. This includes `kubectl port-forward` to the BFF. |

A user without groups has no `identity:Group` key, which
[counts against them](#a-key-that-the-request-does-not-have).

### Set up the secret

The files are in `deploy/ui`. If something other than oauth2-proxy is in front of the UI,
first change the pod label in `networkpolicy.yaml`.

1. In `deploy/ui/kustomization.yaml`, set `newTag` to release 0.14.0 or later.
   **`kubectl apply -k` always installs the image that is named there**, and older images
   ignore the secret without a warning. Use server 0.14.0 or later as well: older ones
   do not count missing groups against the caller.

2. Add the key `proxy-secret` to the Secret `radius-ui-oidc`. This command sets it without
   showing it:

   ```sh
   openssl rand -hex 32 | tr -d '\n' | kubectl -n radius create secret generic tmp \
     --from-file=proxy-secret=/dev/stdin --dry-run=client -o jsonpath='{"{"}"data":{.data}{"}"}' \
     | kubectl -n radius patch secret radius-ui-oidc --patch-file /dev/stdin
   ```

3. Apply the manifests. They give the key to both Deployments. Until both have restarted,
   the UI can answer `401`:

   ```sh
   kubectl apply -k deploy/ui
   kubectl apply -f deploy/ui/oauth2-proxy.yaml
   ```

4. Restart both, because a pod reads the secret only when it starts:

   ```sh
   kubectl -n radius rollout restart deployment/oauth2-proxy deployment/usg-radius-ui
   ```

5. Sign in and open `/api/me`. It must show your user, email and groups. If they are empty,
   the BFF has no secret or the image is too old.

6. Let the server accept the identity: use a client certificate
   ([below](#bff-presenting-a-client-certificate)), or set `trust_forwarded_identity`, but
   only if [nothing except the BFF can reach the management port](#configuration). The
   manifests do neither, so the server ignores the identity until you do.

**To change the secret**, repeat steps 2 and 4. Until both restarts are finished, pods with
different secrets can meet, and the UI then answers `401`. Nobody has to sign in again. If the
secret may have leaked, change it at once.

If only one of the two has the secret, the BFF either ignores the user or answers `401`.

### Settings that must stay

* **oauth2-proxy:** `--pass-user-headers=true`, `--pass-basic-auth=true` and
  `--skip-auth-strip-headers=true`. All three are defaults, and the manifest sets them. The
  proof does not cover the groups: with `--skip-auth-strip-headers=false`, oauth2-proxy would
  add groups that the client sent to the real ones.
* **NetworkPolicy:** `deploy/ui/networkpolicy.yaml` lets only pods with the label
  `app: oauth2-proxy` in the same namespace connect to the BFF. It needs a network plugin that
  enforces it, such as Cilium. Traffic from the pod's own node stays allowed, so health probes
  work. If you use another front end, change the label.
* The secret crosses the pod network without TLS. If others can read that traffic, encrypt it
  (for example with Cilium's transparent encryption).

Another front end works too, if it removes these headers from the client's request and sends
the `X-Forwarded-*` headers and `Authorization: Basic base64(<user>:<secret>)` itself.

### What the policy sees

* **`identity:User` is the OIDC subject (`sub`), not the login name.** In Keycloak it is
  normally a UUID, shown as the user's ID. To name a person, use this ID or
  `identity:Email`. The audit record has the same value in `forwarded_user`.
* **`identity:Group` needs a `groups` claim** in the ID token. In Keycloak, add a *Group
  Membership* mapper to the client. With *Full group path* on, the value is `/operators`,
  not `operators`.
* The server splits the list at commas, so a group name must not contain one.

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

In this setup the `tls:*` keys are absent, so an `Allow` that names a certificate grants
nothing, and a `Deny` that names one is refused. `request:SourceIp` is the address of whatever opened the
connection to the server, the BFF pod or the mesh proxy. The statement
`DenyPolicyEditsOutsideInternalNetwork` in the example policy then checks that address,
so it does not restrict where the user is.

## Auditing

Authorization denials are logged at `WARN` and written to the JSON audit log
(`audit_log_path`) as `unauthorized_client` events, including the principal, action,
resource, and the reason (which statement denied and which condition keys the request
lacked, or implicit default-deny).

Both say where the principal came from *(v0.14.0)*. `identity_source` is set by
the server, never by the caller:

| Request | `principal` (log) / `username` (audit) | `identity_source` | Other field |
|---|---|---|---|
| Client certificate with a CN | the CN; several are joined with commas | `client_certificate_cn` | `forwarded_user`, if a user was forwarded |
| Client certificate without a readable CN | its SHA-256 fingerprint, as in `tls:Fingerprint` | `client_certificate_fingerprint` | `forwarded_user`, if a user was forwarded |
| No certificate, `trust_forwarded_identity` on, user forwarded | the forwarded user | `forwarded_header` | |
| No certificate, `trust_forwarded_identity` on, several user headers | `unknown` | `none` | `unverified_user`: all names, joined with commas |
| No certificate, `trust_forwarded_identity` off | `unknown` | `none` | `unverified_user`, if the caller sent a name |
| No identity | `unknown` | `none` | |

A certificate holder that sends several user headers is recorded with `unverified_user`
(all names) instead of `forwarded_user`. A name can itself contain a comma.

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
with a line break or `key=value` text cannot forge a line or a field *(v0.14.0)*:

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
  "server_version": "0.14.0"
}
```

## CoA and Disconnect

`POST /api/v1/coa` (action `radius:SendCoA`) sends a CoA-Request or a
Disconnect-Request (RFC 5176) to a NAS over the RadSec connection that the NAS has
open to this server.

*(unreleased: the four NAS and user fields, the list of errors, the full check of the
NAS's reply and the log lines. Before, an unknown key was ignored.)*

```json
{
  "nas": "switch-7.example.com",
  "action": "coa",
  "acct_session_id": "0000A1B2",
  "user_name": "alice",
  "nas_identifier": "switch-7",
  "changes": [
    { "name": "Session-Timeout", "value": "600" }
  ]
}
```

| Key | Meaning |
|-----|---------|
| `nas` | Required. The Common Name of the client certificate of the NAS, or `peer:<ip>` if it has none |
| `action` | Required. `disconnect` or `coa` |
| `acct_session_id`, `calling_station_id`, `nas_port_id`, `user_name` | Which session. At least one is required |
| `nas_ip_address`, `nas_ipv6_address`, `nas_identifier` | Optional. How the NAS names itself; some need it. Not enough without a session key |
| `changes` | Required for `coa`, not allowed for `disconnect`. A list of `name` and `value` |

- **All identifiers must match the same session** (RFC 5176 §3). `user_name` alone can
  select every session of that user on the NAS, and `nas_port_id` alone every session
  on that port. To end one session, send `acct_session_id`.
- **`user_name` is compared by the NAS with the name that it knows**, which can be the outer
  EAP identity. Many users can share an anonymous one, such as `anonymous@example.com`,
  and then all their sessions match.
- Text values have 1 to 253 octets. An unknown key, a `null`, or a second value for a
  change that may appear only once is an error; nothing is sent.

| Status | Meaning |
|--------|---------|
| 200 | The NAS sent an ACK: `{"result": "ack", …}` |
| 409 | The NAS sent a NAK: `{"result": "nak", "error_cause": …, "error_cause_name": …, "error_causes": […]}` |
| 400 | The body is wrong. The text names the key. Nothing was sent |
| 403 | The access policy denies `radius:SendCoA` |
| 404 | This NAS has no connection **to this server process** |
| 502 | The connection closed before an answer |
| 503 | 256 requests to this NAS have no answer yet. Nothing was sent |
| 504 | No valid answer within 5 s. **The NAS may still have carried it out** |

Reasons for a 504 although the NAS works:

- Its clock differs by more than 5 minutes and its replies have an Event-Timestamp.
  They are discarded (RFC 5176 §6.3); the log has `CoA/Disconnect reply discarded`.
- It requires an Event-Timestamp in requests. The server does not send one.

**Replicas.** Each process knows only the NASes connected to it. A 404 from one replica
says nothing about the others.

### Log lines

Each request is logged at `info` with `request_id`, `nas`, `action`, the caller
(`principal`, `identity_source`, `forwarded_user`, `unverified_user`) and the session:

| Line | Meaning |
|------|---------|
| `CoA/Disconnect requested` | Written before the request is sent |
| `CoA/Disconnect answered by the NAS` | ACK or NAK, also a late one (`late=true`) |
| `CoA/Disconnect without an answer` | The API answered 404, 502, 503 or 504, or 400 because the request could not be built; `error` says why |
| `CoA/Disconnect not sent: its caller has stopped waiting` | The NAS never got it |
| `CoA/Disconnect given up: …` | No valid answer came before the Identifier was used again |

- **`request_id` belongs to one process.** It starts at 1 after every restart, and each
  replica counts for itself. Keep the pod name with the log line.
- **A `requested` line without another line for the same id means that the outcome is
  unknown**: the server stopped, or the API client closed its connection. The NAS may
  have carried out the request.
- The lines have user names, session ids and MAC addresses, which are personal data.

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
