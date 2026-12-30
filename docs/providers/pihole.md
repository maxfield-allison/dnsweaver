---
title: Pi-hole DNS Provider
description: Automatically create and delete Pi-hole local DNS records from Docker containers and Kubernetes with dnsweaver — Pi-hole v6 API or file mode.
---

# Pi-hole

Pi-hole is a network-wide ad blocker that also serves as a local DNS server. dnsweaver supports Pi-hole through its API or by direct file manipulation.

## Requirements

- Pi-hole v6 for API mode
- A writable shared directory, an explicit dnsmasq include, and an activation command for file mode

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

## Upgrading From Pi-hole v5 API Mode

dnsweaver 4.0 removed Pi-hole v5 API mode. `API_VERSION=v5` in API mode fails configuration
validation. Auto mode stops dnsweaver if it identifies a v5 server. Upgrade Pi-hole to v6 or
switch the instance to [file mode](#file-mode).

With `API_VERSION=auto`, dnsweaver pauses reconciliation for all providers until it confirms v6
for every auto-mode Pi-hole instance. Health checks remain available and dnsweaver retries
unreachable instances. Set `API_VERSION=v6` for a server you know runs v6 to let healthy
providers reconcile during its outage.

<a id="prepare-upgrade-evidence-for-dnsweaver-40"></a>

## First Upgrade to 4.0 in API Mode

A v6 API row created by dnsweaver 3.x has no owner marker. Keep the warning release's
persistent `STATE_DIR` and `upgrade-evidence-v1.json`, and keep the same Pi-hole URL and zone.
A single dnsweaver process can leave `DNSWEAVER_INSTANCE_ID` unset. If independent processes
manage the same Pi-hole, each needs its own ID. Keep the same ID setting from saving evidence
on 3.7.1 until the upgrade finishes. See the
[4.0 upgrade guide](../upgrading/4.0.md#save-upgrade-evidence) for saving the evidence on 3.7.1 or importing reviewed rows on 4.0.
A 4.0 build must allow the warning version that wrote the evidence. Reviewed imports carry
their own producer identity.

Before allowing migration, pause every other writer to that Pi-hole, including other
dnsweaver instances and manual configuration changes. Set `UPGRADE_WRITERS_PAUSED=true`
for the Pi-hole instance and set `UPGRADE_DNS_ADDRESS` to the serving Pi-hole resolver's
explicit `host:port`. Keep the other writers paused while migration runs and keep the
state directory on persistent storage.

Migration only uses exact, still-desired rows from complete evidence and requires a
provider mode that permits deletion. For CNAMEs, dnsweaver
saves an ordered backup before it changes the complete CNAME configuration array. It uses the
backup during recovery and verifies both the configuration and the served DNS answer before
recording completion. If a CNAME migration starts and cannot be recorded as complete, dnsweaver
pauses further changes on that Pi-hole so a later write cannot invalidate its recovery. The log
reports why. A candidate that has not started
[holds its own name only](../upgrading/4.0.md#waiting-and-skipped-candidates).
Keep the ledger and backups after completion. Remove `UPGRADE_WRITERS_PAUSED` when the
exclusive window ends.

A missing ledger leaves legacy rows unowned and allows normal creation and management of
owned rows. Invalid or mismatched evidence holds changes on the affected Pi-hole until the
evidence is resolved. `ADOPT_EXISTING` does not substitute for evidence.

## File Mode

Mount a directory that dnsweaver can write and Pi-hole can read. Before using file mode,
arrange an explicit dnsmasq include for the file and a way to apply changes in Pi-hole.
See [File Mode Details](#file-mode-details).

```yaml
environment:
  - DNSWEAVER_INSTANCES=pihole

  - DNSWEAVER_PIHOLE_TYPE=pihole
  - DNSWEAVER_PIHOLE_ACCESS_MODE=file
  - DNSWEAVER_PIHOLE_CONFIG_DIR=/etc/pihole
  - DNSWEAVER_PIHOLE_RELOAD_COMMAND=/usr/local/bin/activate-pihole-dns
  - DNSWEAVER_PIHOLE_RECORD_TYPE=A
  - DNSWEAVER_PIHOLE_TARGET=192.0.2.100
  - DNSWEAVER_PIHOLE_DOMAINS=*.home.example.com
volumes:
  - /path/to/pihole/etc:/etc/pihole
```

Replace `/usr/local/bin/activate-pihole-dns` with your deployment’s activation command.

## Configuration Reference

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `TYPE` | Yes | - | Must be `pihole` |
| `ACCESS_MODE` | No | `api` | `api` or `file` |
| `URL` | API mode | - | Pi-hole web interface URL |
| `PASSWORD` | API mode | - | Web interface password |
| `PASSWORD_FILE` | API alt | - | Path to password file |
| `API_VERSION` | No | `auto` | `auto` probes for the Pi-hole v6 API. `v6` skips version detection. Ignored in file mode. |
| `CONFIG_DIR` | File mode | `/etc/pihole` | Path to Pi-hole config directory |
| `CONFIG_FILE` | File mode | `dnsweaver-<instance ID>.conf` | Filename for managed records. With no `DNSWEAVER_INSTANCE_ID` the default is `dnsweaver-default.conf`. |
| `STATE_DIR` | For API upgrade adoption | - | Persistent directory containing the warning ledger and CNAME backups. |
| `UPGRADE_WRITERS_PAUSED` | For API upgrade adoption | `false` | Set `true` only during the exclusive window with every other writer paused. |
| `UPGRADE_DNS_ADDRESS` | For API upgrade adoption | - | Explicit serving Pi-hole resolver `host:port` for direct DNS verification. |
| `RELOAD_COMMAND` | For writes in file mode | - | Repeatable command that activates the include on your Pi-hole installation. Omit it or leave it blank to hold writes. |
| `ZONE` | No | - | In file mode, read only records in this zone. API mode logs a startup warning because it does not filter records by `ZONE`. Use `DOMAINS` or `DOMAINS_REGEX` to select names and a distinct `DNSWEAVER_INSTANCE_ID` to separate writers. |
| `TTL` | No | `300` | Record TTL in seconds. API mode does not send it when it creates a record. |
| `RECORD_TYPE` | No | `A` | `A` or `CNAME`. API mode also supports `AAAA`. |
| `TARGET` | Yes, unless `TARGET_MODE` is set | - | Record value |
| `DOMAINS` | Yes, or `DOMAINS_REGEX` | - | Glob patterns to match |
| `EXCLUDE_DOMAINS` | No | - | Patterns to exclude |

Use `ACCESS_MODE` to select Pi-hole API or file access. The per-instance `MODE` controls
record management (`managed`, `authoritative` or `additive`).

## Ownership and Managed Mode

Pi-hole does not support TXT records, so dnsweaver cannot create ownership TXT markers
(`_dnsweaver.*`) for this provider. What it does instead depends on the mode.

**File mode** keeps ownership in the file. The managed file belongs to one dnsweaver instance and
its first line names that instance, so every line in it is that instance's own and dnsweaver
re-reads the file after a restart to know which records it owns. A record that leaves the declared
set disappears from the file on the next cycle, with no adoption step. dnsweaver lists nothing from,
and writes nothing to, a file whose first line names another instance, is missing or was edited, and
the log says which. It takes a lock (a `flock` on a `.lock` file beside the managed file) around
every write, so two dnsweaver processes cannot lose each other's records. See
[File mode details](#file-mode-details) for the lock's limits and the 3.x file.

**API mode** writes the owner into the row it creates. Pi-hole v6 keeps each local record as one
text value in its configuration, and accepts a trailing comment on it, so dnsweaver sends
`192.0.2.10 app.example.test # dnsweaver-owner=v1 instance=<instance ID>` as a single call. The
value is one string, so the marker and the record are written together or not at all. Pi-hole
refuses a create whose exact text is already present, which means two dnsweaver processes with the
same instance ID racing to add the same record produce one row, and the marker is part of the text, so a record you added
by hand with the same name and address is a different row that dnsweaver leaves alone.

- After a restart dnsweaver lists the rows whose marker names its own instance and treats those,
  and only those, as its records. There is no adoption step for rows dnsweaver wrote itself.
- A reply lost after Pi-hole stored the row leaves a row with the marker, so the next cycle owns it
  and a repeat of the create changes nothing.
- A delete removes the one row whose text matches. It refuses a row that carries another
  instance's marker and a row that serves several names, and it never removes an unmarked twin
  while a marked row exists.
- A row written by 3.x carries no marker. It stays in Pi-hole and is not owned unless the
  [first upgrade](#first-upgrade-to-40-in-api-mode) migrates it. `ADOPT_EXISTING` does not
  claim it.

!!! note "Pi-hole versions"
    The trailing comment was verified on Pi-hole v6.9 (FTL 6.9). If an older v6 build rejects a
    commented row, the create fails with Pi-hole's error and nothing is written.

See [Operational Modes](../configuration/modes.md) for details.

## Record Types

### A Records (Local DNS)

Use an IPv4 address as the target:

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

In API mode, Pi-hole v6 restarts its DNS service when a CNAME record changes. A query in that moment can go unanswered. A records don't cause this.

## Getting the API Password

Use the password for your Pi-hole v6 web interface. If you change it, update the file referenced
by `DNSWEAVER_PIHOLE_PASSWORD_FILE`.

## Docker Deployment Considerations

When running dnsweaver alongside Pi-hole in Docker:

### Same Docker Host

```yaml
services:
  dnsweaver:
    image: ${DNSWEAVER_IMAGE:?Set the dnsweaver 4.0 image}
    environment:
      - DNSWEAVER_PIHOLE_URL=http://pihole:80
    networks:
      - pihole_network

  pihole:
    image: ${PIHOLE_IMAGE:?Set the Pi-hole v6 image}
    networks:
      - pihole_network

networks:
  pihole_network:
```

### Remote Pi-hole

```yaml
services:
  dnsweaver:
    image: ${DNSWEAVER_IMAGE:?Set the dnsweaver 4.0 image}
    environment:
      - DNSWEAVER_PIHOLE_URL=http://192.0.2.100:80
```

## File Mode Details

In file mode dnsweaver writes one file in `CONFIG_DIR` for each instance, named
`dnsweaver-<instance ID>.conf` unless you set `CONFIG_FILE`. Its first line is
`# dnsweaver-owner=v1 instance=<instance ID>`, and the records follow in dnsmasq syntax (`address=`
and `cname=` lines). Automatic Docker ownership uses the file writer's insertion result, and the
file's own contents decide what dnsweaver may delete. Run one dnsweaver instance per file, and give
each its own `DNSWEAVER_INSTANCE_ID` when more than one writes into the same directory.

The lock is a `flock` on `<file>.lock`, so it holds for writers on the same host or bind mount. It
does not protect a directory on NFS from writers on other machines.

!!! warning "Upgrading from 3.x: the old file is left alone"
    dnsweaver 3.x wrote a shared file named `custom.list` by default, with no owner line. 4.0 does
    not write that name by default. It leaves a 3.x file where it is, does not adopt, rewrite or
    delete its records, and does not treat them as its own. Records in it for workloads that are
    gone stay until you remove them. If you set `CONFIG_FILE` to the 3.x file, 4.0 refuses to write it and says
    why; choose a new name.

Add an explicit `conf-file` include to the dnsmasq configuration that Pi-hole FTL
loads. Use the path as seen by Pi-hole, for example
`conf-file=/etc/pihole/dnsweaver-default.conf` for the default owner and directory.
The directory mount alone does not load the file. Ensure the file exists before enabling
a configuration that requires it.

Set `RELOAD_COMMAND` to a command available to the process running dnsweaver that makes
Pi-hole FTL reread the include after each change. A command available on the Pi-hole
host or in its container may be unavailable in the dnsweaver container. Confirm the
served answer after a file change before relying on the setup. File mode uses the same
[activation and retry behavior as dnsmasq](dnsmasq.md#reloading-dnsmasq).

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

Verify that you can sign in to the Pi-hole v6 web interface using the password configured for
dnsweaver. If a reverse proxy protects the interface, check that it lets dnsweaver reach the v6
API endpoints, including `/api/info/login` for version detection and `/api/auth` for session
authentication.

### Records Not Resolving

Check that FTL loads the managed file, the activation command succeeded, and a query
sent to Pi-hole returns the expected answer. Compare the served answer with the file if
they differ.

### Permission Denied (File Mode)

Ensure the dnsweaver container runs as a user that can write to Pi-hole's config directory.
