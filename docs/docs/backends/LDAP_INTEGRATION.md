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
- **Cleartext refusal**: an `ldap://` URL without StartTLS is refused unless you set `allow_cleartext_bind` explicitly.
- **Failover**: several server URLs are tried in order, and failing servers are tried last.
- **Concurrency limit**: `max_connections` caps concurrent directory connections. Each authentication opens fresh connections; connections are not reused.
- **Group mapping**: `group_attribute_mapping` maps directory groups (by default `memberOf` values) to RADIUS reply attributes. The user's attributes are cached only after a successful Bind, for at most `attribute_cache_ttl_secs`.

---

## Availability

The `ldap` block is parsed by the configuration loader, but the `usg-radius` binary does not yet build an LDAP handler from it. LDAP authentication is available to applications that embed the `radius_server` library and construct `LdapAuthHandler::new(config)`. That constructor validates the configuration and loads the CA bundle. It returns an error for an insecure or unusable configuration and sends nothing to the directory.

---

## LDAP Configuration

### Basic LDAP Setup (LDAPS)

```json
{
  "ldap": {
    "url": "ldaps://ldap.example.com:636",
    "base_dn": "dc=example,dc=com",
    "bind_dn": "cn=radius-service,ou=service-accounts,dc=example,dc=com",
    "bind_password": "service-account-password",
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
| `url` / `urls` | string / array of strings | none | `urls` takes precedence. Schemes `ldaps` and `ldap` only. IPv6 literals are not supported for TLS URLs, and a URL must not contain user information. |
| `starttls` | bool | `false` | Upgrade `ldap://` with StartTLS before any Bind. Rejected with `ldaps://`. |
| `allow_cleartext_bind` | bool | `false` | Required for `ldap://` without StartTLS. Covers both the service Bind and the user Bind. |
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
| `group_attribute_mapping` | object | `{}` | Group DN → list of `{"attr_type": <u8>, "attr_value": "<string>"}`. |
| `attribute_cache_ttl_secs` | integer | `60` | How long a user's attributes stay cached after a successful Bind. Must be ≥ 1. |
| `attribute_cache_max_entries` | integer | `10000` | Cache size limit. Must be ≥ 1. |

`${VAR}` placeholders in `bind_password` are **not** expanded. The configuration loader expands them only in RADIUS shared secrets.

---

## Transport Security

- **`ldaps://`**: TLS from the first octet.
- **`ldap://` + `starttls: true`**: the StartTLS extended request is the first operation on each connection. If the server refuses StartTLS, or the TLS handshake fails, the connection is closed without any Bind. There is no fallback to cleartext.
- **`ldap://` + `allow_cleartext_bind: true`**: user and service passwords cross the network **unencrypted**. Use this only for lab or loopback testing. A warning is logged when the handler is built.
- **Certificate checks**: the directory certificate must chain to a CA in `ca_path`, and the URL host must match a DNS or IP subject alternative name. There is no common-name fallback.
- **Revocation and resumption**: the certificate is not checked for revocation, and TLS session resumption is disabled.

---

## Directory Server Requirements

The LDAP client uses the same TLS profile as RadSec (CNSA 2.0): TLS 1.3 with `TLS_AES_256_GCM_SHA384` and ML-KEM-1024 key exchange only. There is no compatibility mode. A directory server that cannot negotiate this profile fails the handshake, and authentication is denied.

- **OpenLDAP** built against OpenSSL 3.5 or later works. Set `olcTLSProtocolMin: 3.4` and enable the `MLKEM1024` group.
- **Active Directory Domain Services** (SChannel) cannot currently negotiate ML-KEM-1024, so it is **not supported** over LDAPS or StartTLS. Put a conformant TLS-terminating proxy in front of the domain controllers.
- **Server certificates**: issue them from a dedicated CA, and put only that CA in `ca_path`. Use RSA ≥ 3072 or ECDSA P-384 keys.

---

## Support

- **Documentation**: https://github.com/192d-Cyberspace-Control-Squadron/usg-radius
- **Issues**: https://github.com/192d-Cyberspace-Control-Squadron/usg-radius/issues
