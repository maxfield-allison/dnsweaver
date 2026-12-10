---
title: Pi-hole DNS Provider
description: Automatically create and delete Pi-hole local DNS records from Docker containers and Kubernetes with dnsweaver — Pi-hole v6 API or file mode.
---

# Pi-hole

Pi-hole is a network-wide ad blocker that also serves as a local DNS server. dnsweaver supports Pi-hole through its API or by direct file manipulation.

## Requirements

- Pi-hole v6 for API mode (v5 API mode is [deprecated](#pi-hole-v5-api-mode-is-deprecated))
- Pi-hole with accessible `/etc/pihole/` for file mode

## API Mode (Recommended)

For Pi-hole with API access:

```yaml
environment:
  - DNSWEAVER_INSTANCES=pihole

  - DNSWEAVER_PIHOLE_TYPE=pihole
  - DNSWEAVER_PIHOLE_ACCESS_MODE=api
  - DNSWEAVER_PIHOLE_URL=http://pihole:80
  - DNSWEAVER_PIHOLE_PASSWORD_FILE=/run/secrets/pihole_password
  - DNSWEAVER_PIHOLE_RECORD_TYPE=A
  - DNSWEAVER_PIHOLE_TARGET=192.0.2.100
  - DNSWEAVER_PIHOLE_DOMAINS=*.home.example.com
```

## Pi-hole v5 API Mode Is Deprecated

!!! warning "Removal in dnsweaver v4.0.0"
    Pi-hole v5 is end of life. v5 API mode still works, and dnsweaver logs a warning
    at startup whenever a Pi-hole instance uses it, whether you set `API_VERSION=v5` or dnsweaver
    detects a v5 server. dnsweaver v4.0.0 removes v5 API mode, and an instance configured for it
    will fail at startup.

    To move off it, upgrade Pi-hole to v6 and leave `API_VERSION` at `auto` or set it to `v6`,
    or switch the instance to [file mode](#file-mode).

## File Mode

For direct file access (when dnsweaver can mount Pi-hole's config directory):

```yaml
environment:
  - DNSWEAVER_INSTANCES=pihole

  - DNSWEAVER_PIHOLE_TYPE=pihole
  - DNSWEAVER_PIHOLE_ACCESS_MODE=file
  - DNSWEAVER_PIHOLE_CONFIG_DIR=/etc/pihole
  - DNSWEAVER_PIHOLE_RECORD_TYPE=A
  - DNSWEAVER_PIHOLE_TARGET=192.0.2.100
  - DNSWEAVER_PIHOLE_DOMAINS=*.home.example.com
volumes:
  - /path/to/pihole/etc:/etc/pihole
```

## Configuration Reference

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `TYPE` | Yes | - | Must be `pihole` |
| `ACCESS_MODE` | No | `api` | `api` or `file` |

!!! note "Renamed from MODE"
    This field was renamed from `MODE` to `ACCESS_MODE` in v0.10 to avoid collision with
    the per-instance operational `MODE` field (managed/authoritative/additive). The old name
    still works but will emit a deprecation warning.
| `URL` | API mode | - | Pi-hole web interface URL |
| `PASSWORD` | API mode | - | Web interface password |
| `PASSWORD_FILE` | API alt | - | Path to password file |
| `API_VERSION` | No | `auto` | Pi-hole API version: `v6`, `auto`, or `v5` (deprecated) |
| `CONFIG_DIR` | File mode | `/etc/pihole` | Path to Pi-hole config directory |
| `CONFIG_FILE` | File mode | `custom.list` | Filename for managed records |
| `RELOAD_COMMAND` | File mode | `pihole restartdns reload-lists` | Command to reload after file changes |
| `ZONE` | No | - | DNS zone for record filtering |
| `TTL` | No | `300` | Record TTL in seconds |
| `RECORD_TYPE` | Yes | - | `A` or `CNAME` |
| `TARGET` | Yes | - | Record value |
| `DOMAINS` | Yes | - | Glob patterns to match |
| `EXCLUDE_DOMAINS` | No | - | Patterns to exclude |

## Ownership and Managed Mode

!!! info "No TXT Support: Ownership Is Not Kept Across Restarts"
    Pi-hole does not support TXT records, so dnsweaver cannot create ownership TXT markers
    (`_dnsweaver.*`) for this provider, in API mode or file mode. It remembers the records it
    created or adopted only while it runs.

    This provider loses ownership information on restart. If no source declares the name after
    restart, its old record stays in DNS. If the workload still declares it, authoritative mode
    remembers the matching record and can delete it when the workload later disappears. In
    managed mode with ownership tracking enabled, turn on adoption while the workload is still
    declared if you want dnsweaver to clean it up later.

    In API mode, delete the stale record on Pi-hole’s local DNS records page. In file mode, remove
    its line from the managed file and run the configured `RELOAD_COMMAND` on the Pi-hole host.
    For workloads that are still running, set
    `DNSWEAVER_ADOPT_EXISTING=true` and restart dnsweaver. In managed mode with ownership tracking
    enabled, adoption can claim a matching record or replace a conflicting CNAME. An old, unowned
    A address beside the declared A address stays in DNS. Remove that address by hand.
    See [Records Left Behind by a Restart](../configuration/multi-instance.md#records-left-behind-by-a-restart).

    See [Operational Modes](../configuration/modes.md) for details.

## Record Types

### A Records (Local DNS)

Pi-hole stores local DNS entries in `/etc/pihole/custom.list`:

```yaml
- DNSWEAVER_PIHOLE_RECORD_TYPE=A
- DNSWEAVER_PIHOLE_TARGET=192.0.2.100
```

### CNAME Records

CNAME records require Pi-hole's FTL CNAME feature:

```yaml
- DNSWEAVER_PIHOLE_RECORD_TYPE=CNAME
- DNSWEAVER_PIHOLE_TARGET=proxy.example.com
```

## Getting the API Password

The Pi-hole API uses your web interface password. To set or retrieve it:

```bash
# Set a new password
pihole -a -p newpassword

# Or use the existing password from setup
```

## Docker Deployment Considerations

When running dnsweaver alongside Pi-hole in Docker:

### Same Docker Host

```yaml
services:
  dnsweaver:
    image: maxamill/dnsweaver:v3
    environment:
      - DNSWEAVER_PIHOLE_URL=http://pihole:80
    networks:
      - pihole_network

  pihole:
    image: pihole/pihole:latest
    networks:
      - pihole_network

networks:
  pihole_network:
```

### Remote Pi-hole

```yaml
services:
  dnsweaver:
    image: maxamill/dnsweaver:v3
    environment:
      - DNSWEAVER_PIHOLE_URL=http://192.0.2.100:80
```

## File Mode Details

In file mode, dnsweaver manages these files:

- `custom.list` - A records
- `05-pihole-custom-cname.conf` - CNAME records

!!! warning
    File mode requires dnsweaver to have write access to Pi-hole's config directory. Changes may require restarting Pi-hole's FTL service.

## TLS Configuration (API Mode)

When using API mode against a Pi-hole instance served over HTTPS — typically through a reverse proxy with a private CA — dnsweaver supports the unified TLS surface:

| Env key | Purpose |
|---------|---------|
| `DNSWEAVER_PIHOLE_TLS_CA_FILE` | Trust a private CA bundle (PEM) |
| `DNSWEAVER_PIHOLE_TLS_CERT_FILE` / `_TLS_KEY_FILE` | Present a client certificate (mTLS) |
| `DNSWEAVER_PIHOLE_TLS_SERVER_NAME` | Override SNI / hostname verification |
| `DNSWEAVER_PIHOLE_TLS_SKIP_VERIFY` | Disable verification (development only) |
| `DNSWEAVER_PIHOLE_TLS_MIN_VERSION` | `1.2` (default) or `1.3` |

The legacy `DNSWEAVER_PIHOLE_INSECURE_SKIP_VERIFY` variable still works but emits a deprecation warning and will be removed in a future major release. File mode does not perform HTTP requests so these keys have no effect there.

!!! warning "Mounted certs must be readable by uid/gid 1000"
    The container drops privileges to the unprivileged `dnsweaver` user, so a
    client key mounted `root:root 0600` yields `permission denied`. See
    [TLS Certificate File Permissions](../configuration/environment.md#tls-certificate-file-permissions).


## Troubleshooting

### API Authentication Failed

Check your password:

```bash
curl -X POST "http://pihole/admin/api.php?auth=$(echo -n 'password' | sha256sum | cut -d' ' -f1)"
```

### Records Not Resolving

After file mode changes, restart FTL:

```bash
pihole restartdns
```

### Permission Denied (File Mode)

Ensure the dnsweaver container runs as a user that can write to Pi-hole's config directory.
