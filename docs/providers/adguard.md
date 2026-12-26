---
title: AdGuard Home DNS Provider
description: Automate AdGuard Home DNS rewrites from Docker, Kubernetes, and Proxmox with dnsweaver — managed A, AAAA, and CNAME records via the AdGuard Home API.
---

# AdGuard Home

AdGuard Home is a network-wide ad blocker and DNS server. dnsweaver manages DNS records via AdGuard Home's DNS Rewrite API.

## Requirements

- AdGuard Home v0.107+ (DNS Rewrite API support)
- Admin credentials with API access

## Configuration

```yaml
environment:
  - DNSWEAVER_INSTANCES=adguard

  - DNSWEAVER_ADGUARD_TYPE=adguard
  - DNSWEAVER_ADGUARD_URL=http://adguard:3000
  - DNSWEAVER_ADGUARD_USERNAME=admin
  - DNSWEAVER_ADGUARD_PASSWORD_FILE=/run/secrets/adguard_password
  - DNSWEAVER_ADGUARD_ZONE=home.example.com
  - DNSWEAVER_ADGUARD_RECORD_TYPE=A
  - DNSWEAVER_ADGUARD_TARGET=192.0.2.100
  - DNSWEAVER_ADGUARD_DOMAINS=*.home.example.com
```

## Configuration Reference

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `TYPE` | Yes | - | Must be `adguard` |
| `URL` | Yes | - | AdGuard Home web interface URL |
| `USERNAME` | Yes | - | Admin username |
| `PASSWORD` | Yes | - | Admin password |
| `PASSWORD_FILE` | Alt | - | Path to password file (Docker secrets) |
| `STATE_DIR` | No | - | Dedicated persistent directory for 4.0 upgrade evidence |
| `ZONE` | No | - | DNS zone for record filtering |
| `TTL` | No | `300` | Record TTL (for provider consistency; see note below) |
| `RECORD_TYPE` | Yes | - | `A`, `AAAA`, or `CNAME` |
| `TARGET` | Yes | - | Record value (IP or hostname) |
| `DOMAINS` | Yes | - | Glob patterns to match |
| `EXCLUDE_DOMAINS` | No | - | Patterns to exclude |

## Prepare upgrade evidence for dnsweaver 4.0

Set `DNSWEAVER_<NAME>_STATE_DIR` to an absolute path on a writable, persistent
volume. Use a separate directory for each provider instance. For YAML
configuration, set `state_dir` in the provider's `config` map. For a container,
mount this directory from a named volume or a host bind mount so it survives
container replacement. Keep the same backend URL, zone and state directory
during the upgrade.

A single dnsweaver doesn't need an instance ID. If you configure the same
provider type, URL and zone twice in that process, dnsweaver won't save upgrade
evidence for either one. Independent dnsweaver processes that manage the same
backend each need their own `DNSWEAVER_INSTANCE_ID`. Read
[the warning about adding an instance ID](../upgrading/4.0.md#setting-an-instance-id-for-the-first-time)
first. Do not change the ID between saving the evidence and finishing the
upgrade.

Run a complete reconciliation with writes enabled and check for the
`upgrade evidence saved` log entry. dnsweaver captures the exact, unambiguous
rows matching the provider's desired DNS members once, including when that
inventory is empty. Keep `upgrade-evidence-v1.json` in the state directory.
Later runs reuse the saved inventory. When capture is unavailable, dnsweaver
logs the condition and continues normal DNS reconciliation.

Check the saved records before upgrading. A record you added by hand can match a
workload too. The log lists up to 50 hostnames. If `hostnames_omitted` is greater
than zero, review the remaining candidates in `upgrade-evidence-v1.json`. Leave
that file unchanged.

When you move to 4.0, plan to pause the other writers and supply the serving DNS
address so dnsweaver can check each answer. Additive mode doesn't allow the
removal of the old rows. Check the
[upgrade guide](../upgrading/4.0.md#save-upgrade-evidence) again before you
upgrade.

## Record Types

### A Records

Points hostnames to IPv4 addresses:

```yaml
- DNSWEAVER_ADGUARD_RECORD_TYPE=A
- DNSWEAVER_ADGUARD_TARGET=192.0.2.100
```

### AAAA Records

Points hostnames to IPv6 addresses:

```yaml
- DNSWEAVER_ADGUARD_RECORD_TYPE=AAAA
- DNSWEAVER_ADGUARD_TARGET=2001:db8::1
```

### CNAME Records

Points hostnames to another hostname:

```yaml
- DNSWEAVER_ADGUARD_RECORD_TYPE=CNAME
- DNSWEAVER_ADGUARD_TARGET=proxy.example.com
```

## Capabilities and Limitations

!!! info "No TXT Record Support: Ownership Is Not Kept Across Restarts"
    AdGuard Home's DNS Rewrite API does not support TXT records. This means dnsweaver
    **cannot create ownership TXT records** (`_dnsweaver.*`) for this provider, and it remembers
    the rewrites it created or adopted only while it runs.

    This provider loses ownership information on restart. If no source declares the name after
    restart, its old rewrite stays in DNS. If the workload still declares it, authoritative mode
    remembers the matching rewrite and can delete it when the workload later disappears. In
    managed mode with ownership tracking enabled, turn on adoption while the workload is still
    declared if you want dnsweaver to clean it up later.

    To clean up rewrites for workloads that are already gone, delete them in AdGuard Home
    (Filters, then DNS rewrites). For workloads that are still running, set
    `DNSWEAVER_ADOPT_EXISTING=true` and restart dnsweaver. In managed mode with ownership tracking
    enabled, adoption can claim a matching record or replace a conflicting CNAME. An old, unowned
    A address beside the declared A address stays in DNS. Remove that address by hand. See
    [Records Left Behind by a Restart](../configuration/multi-instance.md#records-left-behind-by-a-restart).

    **How each mode works:**

    - In **managed mode** (default), dnsweaver deletes the rewrites that the running process created or
      adopted when their workloads go away. With ownership tracking enabled, dnsweaver leaves
      other rewrites untouched until it adopts them.
    - In **authoritative mode**, dnsweaver deletes records of the same type at a name it manages
      regardless of ownership, so a manually-created rewrite beside a declared one is removed.
      dnsweaver reads the full rewrite list. It leaves a rewrite alone if no workload declares its
      name and dnsweaver has no record of managing it. After a restart, a rewrite for a workload
      that no longer exists stays until you remove it (see
      [Operational Modes](../configuration/modes.md#authoritative-mode)).
    - In **additive mode**, dnsweaver only creates records and never deletes. No ownership needed.

### Other Provider Differences

| Feature | AdGuard Home | Notes |
|---------|:------------:|-------|
| A records | ✅ | |
| AAAA records | ✅ | Native support (no workarounds needed) |
| CNAME records | ✅ | |
| SRV records | ❌ | Not supported by rewrite API |
| TXT records | ❌ | Not supported by rewrite API |
| Per-record TTL | ❌ | Rewrites use the global DNS cache TTL; the `TTL` config is tracked for consistency but not sent to AdGuard |
| Native update | ✅ | Records are updated in-place via `PUT /control/rewrite/update` |
| Ownership tracking | ⚡ | In memory only, lost on restart (see above) |

!!! note "Duplicate Rewrites"
    AdGuard Home allows creating multiple rewrites with the same domain and answer.
    dnsweaver's reconciler handles deduplication, but if you're also managing rewrites
    manually in the AdGuard UI, be aware of potential duplicates.

## Recommended Mode Configuration

```yaml
# Default is managed mode. Ownership is remembered in memory only.
- DNSWEAVER_ADGUARD_MODE=managed

# Write-only — no deletions, no ownership tracking needed
- DNSWEAVER_ADGUARD_MODE=additive

# Full control — only use for dnsweaver-exclusive subdomains
- DNSWEAVER_ADGUARD_MODE=authoritative
```

See [Operational Modes](../configuration/modes.md) for details on each mode.

## Docker Deployment

### Same Docker Host

```yaml
services:
  dnsweaver:
    image: maxamill/dnsweaver:v3
    environment:
      - DNSWEAVER_INSTANCES=adguard
      - DNSWEAVER_ADGUARD_TYPE=adguard
      - DNSWEAVER_ADGUARD_URL=http://adguard:3000
      - DNSWEAVER_ADGUARD_USERNAME=admin
      - DNSWEAVER_ADGUARD_PASSWORD_FILE=/run/secrets/adguard_password
      - DNSWEAVER_ADGUARD_MODE=managed
      - DNSWEAVER_ADGUARD_RECORD_TYPE=A
      - DNSWEAVER_ADGUARD_TARGET=192.0.2.100
      - DNSWEAVER_ADGUARD_DOMAINS=*.home.example.com
    secrets:
      - adguard_password
    networks:
      - adguard_network

  adguardhome:
    image: adguard/adguardhome:latest
    networks:
      - adguard_network

secrets:
  adguard_password:
    file: ./adguard_password.txt

networks:
  adguard_network:
```

### Remote AdGuard Home

```yaml
services:
  dnsweaver:
    image: maxamill/dnsweaver:v3
    environment:
      - DNSWEAVER_ADGUARD_URL=http://192.0.2.100:3000
      - DNSWEAVER_ADGUARD_USERNAME=admin
      - DNSWEAVER_ADGUARD_PASSWORD=your-password
```

## TLS Configuration

AdGuard Home is often fronted by a reverse proxy with a private CA or self-signed certificate. dnsweaver supports the unified TLS surface used by every HTTP provider:

| Env key | Purpose |
|---------|---------|
| `DNSWEAVER_ADGUARD_TLS_CA_FILE` | Trust a private CA bundle (PEM) |
| `DNSWEAVER_ADGUARD_TLS_CERT_FILE` / `_TLS_KEY_FILE` | Present a client certificate (mTLS) |
| `DNSWEAVER_ADGUARD_TLS_SERVER_NAME` | Override SNI / hostname verification |
| `DNSWEAVER_ADGUARD_TLS_SKIP_VERIFY` | Disable verification (development only) |
| `DNSWEAVER_ADGUARD_TLS_MIN_VERSION` | `1.2` (default) or `1.3` |

The legacy `DNSWEAVER_ADGUARD_INSECURE_SKIP_VERIFY` variable still works but emits a deprecation warning and will be removed in a future major release. See the [environment reference](../configuration/environment.md) for complete recipes.

!!! warning "Mounted certs must be readable by uid/gid 1000"
    The container drops privileges to the unprivileged `dnsweaver` user, so a
    client key mounted `root:root 0600` yields `permission denied`. See
    [TLS Certificate File Permissions](../configuration/environment.md#tls-certificate-file-permissions).


## Troubleshooting

### Authentication Failed

Verify your credentials work with a direct API call:

```bash
curl -u admin:password http://adguard:3000/control/status
```

### Records Not Appearing

1. Check that the domain matches your `DOMAINS` pattern
2. Verify the rewrite was created in AdGuard Home → Filters → DNS Rewrites
3. If using `ZONE` filtering, ensure the domain ends with the zone suffix

### Duplicate Records

If you see duplicate rewrites in AdGuard Home:

1. Check for manual rewrites that overlap with dnsweaver's management
2. Consider using `authoritative` mode on a dedicated subdomain
3. Review dnsweaver logs at debug level for reconciliation details

### Records Persist After Container Stops

This is expected in `additive` mode. In `managed` mode with ownership tracking enabled, dnsweaver
needs to adopt rewrites from before a restart before it can remove them.
See [Capabilities and Limitations](#capabilities-and-limitations) above for how to remove them.
