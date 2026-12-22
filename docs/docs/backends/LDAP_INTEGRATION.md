# LDAP/Active Directory Integration Guide

This guide covers the LDAP and Active Directory authentication backend of USG RADIUS.

## Table of Contents

- [Overview](#overview)
- [Availability](#availability)
- [LDAP Configuration](#ldap-configuration)
- [Configuration Reference](#configuration-reference)
- [Transport Security](#transport-security)
- [Directory Server Requirements](#directory-server-requirements)
- [Support](#support)

---

## Overview

USG RADIUS can authenticate users against an LDAP directory with a search followed by a simple Bind as the user.

### Features

- **LDAP Authentication**: the server searches for the user, optionally after a service-account Bind, and then binds as that user with the supplied password. The User-Name is escaped before it goes into the search filter (RFC 4515).
- **Flexible Search Filters**: custom filter templates with a `{username}` placeholder. A search that matches more than one entry is rejected.
- **LDAPS and StartTLS**: `ldaps://` URLs, or `ldap://` URLs upgraded with StartTLS (RFC 4511 §4.14). TLS is TLS 1.3 with ML-KEM-1024 only, and `ca_path` is required.
- **Cleartext refusal**: an `ldap://` URL without StartTLS is refused unless you set `allow_cleartext_bind` explicitly. A server list that mixes TLS and cleartext endpoints is always refused.
- **Failover**: several server URLs are tried in order, and failing servers are tried last.
- **Concurrency limit**: `max_connections` caps concurrent directory connections. Each authentication opens fresh connections; connections are not reused.
- **Group mapping**: `group_attribute_mapping` maps directory groups (by default `memberOf` values) to RADIUS reply attributes, encoded by data type from an allow-list and checked at load. The user's attributes are cached only after a successful Bind, for at most `attribute_cache_ttl_secs`; a cache miss at Accept time is an Access-Reject.

---

## Availability

Set `"auth_backend": "ldap"` next to the `ldap` block and the `usg-radius` binary authenticates against the directory *(unreleased)*. The selection is explicit: an `ldap` block without `auth_backend = "ldap"` is refused at load, and so is a non-empty `users` list beside it. Exactly one backend authenticates; there is no fallback to `users` or any other store, so a directory error is an Access-Reject.

At startup the server builds the handler (which validates the configuration and loads the CA bundle) and then connects: TCP, TLS handshake and the service-account Bind. Any failure logs `Authentication backend could not be started: …` without the password and exits 1, so Kubernetes restarts the pod with backoff. `usg-radius --validate` runs the same configuration checks (prefixed `ldap:`) without connecting.

What the LDAP backend serves:

| Request | Result |
|---------|--------|
| PAP (User-Password) | Search, then a simple Bind as the user with the supplied password |
| CHAP | Access-Reject: a directory Bind needs the cleartext password, which CHAP does not carry (RFC 2865 §5.3) |
| Any `eap` block | **Refused at load.** With an `eap` block the server answers every Access-Request with an EAP conversation and never consults LDAP, and EAP-TLS does not query the directory, so LDAP authorization would be silently absent. Remove the `eap` block, or use `auth_backend = "users"` (EAP is refused with `postgres` too). "LDAP authorization for EAP-TLS identities" on the [ROADMAP](../development/ROADMAP.md) would lift this |
| `eap.enable_teap` | Refused at load: Basic-Password-Auth needs a stored cleartext password |

Applications that embed the `radius_server` library can still construct `LdapAuthHandler::new(config)` themselves; the constructor sends nothing to the directory, and `check_connection()` performs the startup connect.

---

## LDAP Configuration

### Basic LDAP Setup (LDAPS)

```json
{
  "auth_backend": "ldap",
  "ldap": {
    "url": "ldaps://ldap.example.com:636",
    "base_dn": "dc=example,dc=com",
    "bind_dn": "cn=radius-service,ou=service-accounts,dc=example,dc=com",
    "bind_password": "${LDAP_BIND_PASSWORD}",
    "search_filter": "(uid={username})",
    "attributes": ["dn", "cn", "uid", "memberOf"],
    "timeout": 10,
    "starttls": false,
    "allow_cleartext_bind": false,
    "ca_path": "/etc/radius/ldap-ca.pem",
    "verify_tls": true
  }
}
```

### StartTLS

Use an `ldap://` URL and set `starttls`:

```json
{
  "ldap": {
    "urls": ["ldap://ldap1.example.com:389", "ldap://ldap2.example.com:389"],
    "base_dn": "dc=example,dc=com",
    "starttls": true,
    "ca_path": "/etc/radius/ldap-ca.pem"
  }
}
```

See `examples/configs/ldap.json` and `examples/configs/active-directory.json` for complete examples.

---

## Configuration Reference

| Key | Type | Default | Notes |
|-----|------|---------|-------|
| `url` / `urls` | string / array of strings | none | `urls` takes precedence. Schemes `ldaps` and `ldap` only. IPv6 literals are not supported for TLS URLs, and a URL must not contain user information. All endpoints must use the same kind of transport: a list that mixes TLS (`ldaps://` or StartTLS) and cleartext `ldap://` endpoints is rejected. |
| `starttls` | bool | `false` | Upgrade `ldap://` with StartTLS before any Bind. Rejected with `ldaps://`. |
| `allow_cleartext_bind` | bool | `false` | Required for `ldap://` without StartTLS. Covers both the service Bind and the user Bind. Cannot be combined with TLS endpoints in the same server list. |
| `ca_path` | string (PEM bundle) | none | Required when any URL uses TLS, and must contain at least one certificate. These are the only trust anchors: no OS or public roots are used. |
| `verify_tls` | bool | `true` | Kept so existing files parse. `false` is rejected; certificate verification cannot be disabled. |
| `base_dn` | string | required | Search base. |
| `bind_dn` / `bind_password` | string | none | Service account for the search. Set both or neither, and `bind_password` must not be empty (RFC 4513 §5.1.2). With neither, the search uses an anonymous Bind. The password is redacted from debug output and zeroized on drop. |
| `search_filter` | string | `(uid={username})` | `{username}` is replaced with the escaped User-Name. |
| `attributes` | array | `["dn", "cn", "memberOf"]` | Attributes requested in the search. |
| `timeout` | integer (seconds) | `10` | Bounds the connect phase (TCP, StartTLS and the TLS handshake) and each Bind and Search. Must be ≥ 1. |
| `max_connections` | integer | `10` | Concurrent directory connections. Must be ≥ 1. |
| `acquire_timeout` | integer (seconds) | `10` | Wait for a free connection slot. Must be ≥ 1. |
| `group_attribute` | string | `memberOf` | Attribute holding group DNs. |
| `group_attribute_mapping` | object | `{}` | Group DN → list of `{"attr_type": <u8>, "attr_value": "<string>"}`. `attr_value` is text that the server encodes by the attribute's data type (for example `"3600"` for Session-Timeout); only the types in the [allow-list](POSTGRES_INTEGRATION.md#allowed-attributes-and-data-types) are accepted, and a mapping that cannot be encoded is refused at load, naming the group and type, never the value. |
| `attribute_cache_ttl_secs` | integer | `60` | How long a user's attributes stay cached after a successful Bind. Must be ≥ 1. |
| `attribute_cache_max_entries` | integer | `10000` | Cache size limit. Must be ≥ 1. |

`${VAR}` in `bind_password` is expanded from the environment when the configuration loads *(unreleased)*, with the same single-pass rules as the shared secrets: write `"bind_password": "${LDAP_BIND_PASSWORD}"` and supply the variable from a Kubernetes Secret (`envFrom` / `secretKeyRef`). An unset variable fails the load naming the variable only, and a value that expands to empty is refused (an empty password would be an unauthenticated Bind, RFC 4513 §5.1.2). A value that still starts with `CHANGE_ME` is refused as a published placeholder.

**Authorization attributes.** With `group_attribute_mapping` configured, the user's group attributes are read from the cache the user's own Bind filled. If the entry is missing at Accept time (expired or evicted), or two of the user's groups give different values for a single-valued attribute such as Session-Timeout, the server sends **Access-Reject** rather than an Accept without the group's attributes. A user in no mapped group is accepted with no group attributes.

---

## Transport Security

- **`ldaps://`**: TLS from the first octet.
- **`ldap://` + `starttls: true`**: the StartTLS extended request is the first operation on each connection. If the server refuses StartTLS, or the TLS handshake fails, the connection is closed without any Bind. There is no fallback to cleartext.
- **`ldap://` + `allow_cleartext_bind: true`**: user and service passwords cross the network **unencrypted**. Use this only for lab or loopback testing. A warning is logged when the handler is built and again for every Bind sent in cleartext (with the server URL and the bind DN, never the password). Every server URL must then be cleartext: a list that mixes `ldaps://` (or StartTLS) with cleartext `ldap://` is rejected, because failover after a TLS failure, which an on-path attacker can cause, would send the Bind in cleartext.
- **Certificate checks**: the directory certificate must chain to a CA in `ca_path`, and the URL host must match a subject alternative name (RFC 4513 §3.1.3). There is no common-name fallback. The tests cover DNS names only.
- **Revocation and resumption**: the certificate is not checked for revocation, and TLS session resumption is disabled.

---

## Directory Server Requirements

The LDAP client uses the same TLS profile as RadSec (CNSA 2.0): TLS 1.3 with `TLS_AES_256_GCM_SHA384` and ML-KEM-1024 key exchange only. There is no compatibility mode. A directory server that cannot negotiate this profile fails the handshake, and authentication is denied.

- **OpenLDAP** built against OpenSSL 3.5 or later has the primitives the profile needs. Set `olcTLSProtocolMin: 3.4` (TLS 1.3), `olcTLSECName: MLKEM1024` and `olcTLSCipherSuite: TLS_AES_256_GCM_SHA384`. Interop scenarios 25, 27a and 28a run the binary against OpenLDAP 2.6 on OpenSSL 3.5 (Alpine 3.22) over `ldaps://` with exactly these settings, and show that a directory offering only classical groups stops the server at startup; see [INTEROP_TESTING.md](../development/INTEROP_TESTING.md). StartTLS is tested against the in-process directory only.
- **Active Directory Domain Services** (SChannel) cannot currently negotiate ML-KEM-1024, so it is **not supported** over LDAPS or StartTLS. Put a conformant TLS-terminating proxy in front of the domain controllers. Only the RADIUS-server-to-proxy hop is then covered by this profile: the proxy-to-DC hop runs on SChannel's parameters (or in cleartext) and is **outside the CNSA 2.0 profile**. Run the proxy on the domain controller itself or on a protected network segment, and record that hop as a residual risk.
- **Server certificates**: issue them from a dedicated CA, and put only that CA in `ca_path`. Use RSA ≥ 3072 or ECDSA P-384 keys.

---

## Support

- **Documentation**: https://github.com/192d-Cyberspace-Control-Squadron/usg-radius
- **Issues**: https://github.com/192d-Cyberspace-Control-Squadron/usg-radius/issues
