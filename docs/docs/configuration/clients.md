# Client Configuration

RADIUS clients are devices (NAS, VPN gateways, WiFi access points) that send authentication requests to the RADIUS server.

## Client Structure

Clients are defined in the `clients` array in `config.json`:

```json
{
  "clients": [
    {
      "address": "192.168.1.1",
      "secret": "ClientSecret123!",
      "name": "Main WiFi AP"
    }
  ]
}
```

## Client Fields

### address

The IP address or network of the client.

- **Type**: String
- **Required**: Yes
- **Formats**:
  - Single IP: `"192.168.1.1"`
  - CIDR network: `"192.168.1.0/24"`
  - Hostname: Not currently supported

**Examples:**

```json
"address": "10.0.0.1"           // Single IP
"address": "192.168.1.0/24"     // /24 network
"address": "10.20.0.0/16"       // /16 network
```

The server uses the first enabled entry that matches the source address, so put
a narrow entry before a wider one that contains it. With
`transport: "udp-insecure"`, a request from an address that matches no enabled
entry is dropped.

!!! warning
    With `transport: "udp-insecure"`, an empty `clients` list accepts requests
    from every address with the default `secret`.

### secret

The shared secret for this client.

- **Type**: String
- **Required**: Yes
- **Minimum length**: 1 character
- **Recommended length**: 16+ characters

**Example:**

```json
"secret": "ThisIsASecureSecret123!"
```

!!! tip
    Use a different secret for each client or client network for better security.

### name

A descriptive name for the client.

- **Type**: String
- **Required**: No
- **Purpose**: Documentation/logging

**Example:**

```json
"name": "Building A WiFi Access Points"
```

### require_message_authenticator

*(v0.15.0)* Discards every Access-Request from this client that has no
Message-Authenticator attribute.

- **Type**: Boolean
- **Required**: No
- **Default**: not set, which means `false`
- **Only with**: `transport: "udp-insecure"`

**Example:**

```json
{
  "transport": "udp-insecure",
  "clients": [
    {
      "address": "10.0.0.1",
      "secret": "${VPN_GATEWAY_SECRET}",
      "name": "VPN Gateway",
      "require_message_authenticator": true
    }
  ]
}
```

On UDP, a man in the middle can remove the Message-Authenticator from an
Access-Request and change the rest. Without this key the server still processes
the altered request. This is the request side of the Blast-RADIUS attack
(CVE-2024-3596). With `true` the server drops the request before the duplicate
cache, the proxy and any user lookup, and sends no reply.

| Access-Request | Not set or `false` | `true` |
|----------------|--------------------|--------|
| Valid Message-Authenticator | processed | processed |
| Wrong Message-Authenticator | dropped | dropped |
| None, with EAP-Message | dropped | dropped |
| None, without EAP-Message (PAP, CHAP) | processed | dropped |

- **EAP requests always need the attribute**, whatever the setting. Set the key
  for clients that use only EAP too: a man in the middle can remove EAP-Message
  together with the Message-Authenticator, and the request then no longer counts
  as EAP. These clients already send the attribute, so they are the easiest to
  switch.
- **Status-Server and accounting do not use the key.** Status-Server always needs
  a valid Message-Authenticator (RFC 5997). Accounting-Requests have their own
  authenticator (RFC 2866 §3).
- **`transport: "radsec"` refuses the key**, with either value, because TLS
  protects each packet there. An omitted `transport` means `radsec`, so set
  `"transport": "udp-insecure"` explicitly. Remove the key when you change to
  RadSec.

#### Turning it on

1. Check that the client sends the attribute in **every** Access-Request, for
   each kind of login it does. Look at a packet capture, because the server does
   not report requests without EAP that lack it while the key is not set. A
   usg-radius proxy sends it in every Access-Request since v0.14.0.
2. Set the key to `true` and restart the server. Start with one client.
3. Watch for discards. A client that does not send the attribute gets no answer,
   so its logins time out.

| Where | What to look for |
|-------|------------------|
| Prometheus | `radius_requests_dropped_total{reason="missing_message_authenticator"}` |
| Log (`warn`) | `Discarded Access-Request without a Message-Authenticator`, with `client_ip` and `request_id` |
| Audit log | event type `missing_message_authenticator` |

All three also cover EAP requests without the attribute, from any client. The counter is exact
but does not say which client. The log and the audit log get at most one record
per 10 s for all clients together, so one client can hide another. With
`log_level: "debug"` the server logs every discarded request with its address.

#### Warnings

`--validate` (on stderr) and the start of the server (in the log at `warn`)
report two things. Neither stops the server or changes the exit status of
`--validate`, and `log_level: "error"` hides them at startup.

- `Clients not required to send a Message-Authenticator: ...` names each enabled
  client without `true`. With many clients this is one long line, with the
  advice at the end. An empty `clients` list has a warning of its own, because
  there is no entry to set the key on.
- `"require_message_authenticator": true on client ... has no effect` names an
  entry that is never used, because an earlier entry without `true` contains all
  of its addresses. Set the key on the earlier entry, or put this one before it
  with a secret of its own. The check compares with one earlier entry at a
  time: it does not report an entry that is covered only in part, or only by
  several earlier entries together.

!!! warning "Use a separate secret for each client"
    Another enabled entry with the same secret and without the key undoes the
    protection. A reply is bound to the secret, not to an address, so an attacker
    can send the altered request from an address of the other entry and use the
    reply against the protected client. The warnings name the other entry but do
    not point out the shared secret.

## Client Examples

### Single Client

```json
{
  "clients": [
    {
      "address": "192.168.1.10",
      "secret": "WiFiAPSecret!2024",
      "name": "Main Office WiFi AP"
    }
  ]
}
```

### Multiple Clients

```json
{
  "clients": [
    {
      "address": "192.168.1.10",
      "secret": "AP1Secret!2024",
      "name": "Building A - Floor 1 AP"
    },
    {
      "address": "192.168.1.11",
      "secret": "AP2Secret!2024",
      "name": "Building A - Floor 2 AP"
    },
    {
      "address": "192.168.1.12",
      "secret": "AP3Secret!2024",
      "name": "Building A - Floor 3 AP"
    }
  ]
}
```

### Network-based Clients

For multiple devices in a network:

```json
{
  "clients": [
    {
      "address": "192.168.100.0/24",
      "secret": "WiFiNetworkSecret!2024",
      "name": "All WiFi Access Points"
    },
    {
      "address": "10.20.30.0/24",
      "secret": "VPNNetworkSecret!2024",
      "name": "VPN Gateway Network"
    }
  ]
}
```

### Mixed Configuration

```json
{
  "clients": [
    {
      "address": "192.168.1.0/24",
      "secret": "InternalSecret!2024",
      "name": "Internal Network"
    },
    {
      "address": "10.0.0.1",
      "secret": "PrimaryVPNSecret!2024",
      "name": "Primary VPN Gateway"
    },
    {
      "address": "10.0.0.2",
      "secret": "BackupVPNSecret!2024",
      "name": "Backup VPN Gateway"
    }
  ]
}
```

## Client Types

### WiFi Access Points

Configure your access point with:

- **RADIUS Server IP**: Your server's IP
- **RADIUS Port**: 1812
- **Shared Secret**: Matching the config

**Cisco WLC Example:**

```plain
radius auth add 192.168.1.100 1812 ascii WiFiAPSecret!2024
```

**Ubiquiti UniFi Example:**

```plain
Settings → Profiles → RADIUS
  - IP Address: 192.168.1.100
  - Port: 1812
  - Shared Secret: WiFiAPSecret!2024
```

### VPN Gateways

#### OpenVPN

Add to server config:

```plain
plugin /usr/lib/openvpn/radiusplugin.so /etc/openvpn/radius.conf
```

Create `/etc/openvpn/radius.conf`:

```plain
NAS-IP-Address=10.0.0.1
OpenVPNConfig=/etc/openvpn/server.conf
subnet=10.8.0.0/255.255.255.0

server
{
    acctport=1813
    authport=1812
    name=192.168.1.100
    retry=1
    wait=1
    sharedsecret=VPNSecret!2024
}
```

#### strongSwan (IPsec)

Edit `/etc/strongswan.conf`:

```plain
charon {
    plugins {
        eap-radius {
            server {
                address = 192.168.1.100
                port = 1812
                secret = IPsecSecret!2024
            }
        }
    }
}
```

### Network Access Servers

#### Cisco IOS

```plain
aaa new-model
aaa authentication login default group radius local
aaa authorization exec default group radius local

radius server RADIUS1
 address ipv4 192.168.1.100 auth-port 1812
 key NASSecret!2024
```

#### MikroTik

```plain
/radius
add address=192.168.1.100 secret=MikroTikSecret!2024 service=login
/user aaa
set use-radius=yes
```

## Shared Secret Guidelines

### Generating Secrets

Use cryptographically secure random generators:

```bash
# Linux/macOS
openssl rand -base64 32

# Or
head -c 32 /dev/urandom | base64
```

**Example output:**

```plain
vK3mNx8Qq7RzPtW5YhU2jLdF9GbSaE4c
```

### Secret Requirements

- **Minimum**: 16 characters
- **Recommended**: 24-32 characters
- **Character types**: Mix of uppercase, lowercase, numbers, symbols
- **Uniqueness**: Different secret per client/network

**Good Secrets:**

```plain
✓ vK3mNx8Qq7RzPtW5YhU2jLdF9GbSaE4c
✓ MyCompany!WiFi!Secret!2024!Building!A
✓ Tr0ub4dor&3!VPN!Gateway!Production
```

**Bad Secrets:**

```plain
✗ password
✗ 123456
✗ secret
✗ testing123
```

### Secret Rotation

Rotate secrets periodically:

1. **Choose rotation period**: 90-180 days
2. **Update server config**: Add new secret
3. **Update client config**: Change to new secret
4. **Remove old secret**: After grace period

## Managing Clients

### Adding Clients

1. Edit `config.json`
2. Add client to `clients` array
3. Restart server
4. Configure client device with server IP and secret

### Removing Clients

1. Edit `config.json`
2. Remove client from `clients` array
3. Restart server

### Updating Secrets

1. Generate new secret
2. Update server config
3. Restart server
4. Update client device
5. Test authentication

## Network Design

### Centralized RADIUS

Single RADIUS server for all clients:

```plain
┌─────────────┐
│ WiFi APs    │───┐
└─────────────┘   │
                  │      ┌──────────────┐
┌─────────────┐   ├─────>│    RADIUS    │
│ VPN Gateway │───┤      │    Server    │
└─────────────┘   │      └──────────────┘
                  │
┌─────────────┐   │
│ NAS Devices │───┘
└─────────────┘
```

**Pros:**

- Simple configuration
- Single point of management
- Consistent policies

**Cons:**

- Single point of failure
- Performance bottleneck
- No geographic distribution

### Distributed RADIUS

Multiple RADIUS servers (future feature: proxy support):

```plain
┌─────────────┐     ┌──────────────┐
│ Site A      │────>│   RADIUS A   │
│ Clients     │     └──────────────┘
└─────────────┘             │
                            │
                    ┌──────────────┐
                    │    Central   │
                    │   Database   │
                    └──────────────┘
                            │
┌─────────────┐     ┌──────────────┐
│ Site B      │────>│   RADIUS B   │
│ Clients     │     └──────────────┘
└─────────────┘
```

## Testing Clients

### Test with radtest

A server with an `eap` block refuses PAP with an Access-Reject *(unreleased)*, so `radtest` works only without that block.

```bash
radtest alice password123 <server-ip> 1812 <client-secret>
```

### Test from Client Device

Most client devices have RADIUS test utilities:

**Cisco:**

```plain
test aaa group radius alice password123 new-code
```

**MikroTik:**

```plain
/radius incoming
monitor 0
```

### Debugging

Enable verbose mode:

```json
{
  "verbose": true
}
```

Server will log:

```plain
Received Access-Request from 192.168.1.10 (ID: 42)
  User-Name: alice
  NAS-IP-Address: 192.168.1.10
  NAS-Port: 0
Authentication successful for user: alice
Sent Access-Accept to 192.168.1.10 (ID: 42)
```

## Firewall Configuration

Ensure RADIUS traffic can reach the server:

### Server-side Firewall

```bash
# Allow from specific client
sudo ufw allow from 192.168.1.10 to any port 1812 proto udp

# Allow from client network
sudo ufw allow from 192.168.1.0/24 to any port 1812 proto udp

# Allow from anywhere (not recommended)
sudo ufw allow 1812/udp
```

### Client-side Firewall

Ensure client can send to server:

```bash
# Allow outbound to RADIUS server
sudo ufw allow out to 192.168.1.100 port 1812 proto udp
```

## Troubleshooting

### Client Cannot Connect

**Problem**: No response from RADIUS server

**Debug steps:**

1. **Verify network connectivity**:

   ```bash
   ping <server-ip>
   ```

2. **Verify port is open**:

   ```bash
   nc -u -v <server-ip> 1812
   ```

3. **Check firewall**:

   ```bash
   sudo ufw status
   sudo iptables -L -n
   ```

4. **Verify server is listening**:

   ```bash
   sudo netstat -ulpn | grep 1812
   ```

5. **Look for refused and discarded requests** in the server log. `Rejected malformed packet`
   and `NAS-Identifier mismatch` get an Access-Reject *(unreleased; before, no reply)*. For the reason
   `missing_message_authenticator`, see
   [require_message_authenticator](#require_message_authenticator).

### Authentication Fails

**Problem**: Server responds but rejects authentication

**Debug steps:**

1. **Verify shared secret matches**:
   - Check server config
   - Check client config
   - Secrets are case-sensitive

2. **Test with radtest** (PAP; a server with an `eap` block refuses it *(unreleased)*):

   ```bash
   radtest alice password123 <server-ip> 1812 <secret>
   ```

3. **Enable verbose logging**:

   ```json
   { "verbose": true }
   ```

### Wrong Client IP

**Problem**: Server receives requests from unexpected IP

**Solution**:

1. Check NAT configuration
2. Configure client to use correct source IP
3. Update server config with actual source IP

## Security Best Practices

1. **Unique Secrets**: Different secret per client or network
2. **Strong Secrets**: 16+ characters, random, complex
3. **Regular Rotation**: Change secrets every 90-180 days
4. **Network Isolation**: Keep RADIUS on isolated management network
5. **IP Restrictions**: Use firewall rules to limit client IPs
6. **Monitoring**: Log all authentication attempts
7. **Encryption**: Use IPsec or VPN for RADIUS traffic over untrusted networks
8. **Message-Authenticator**: On UDP, set `require_message_authenticator` for every client that sends the attribute in all its Access-Requests

## Next Steps

- [User Configuration](users.md)
- [Server Configuration](server.md)
- [Security Best Practices](../security/overview.md)
