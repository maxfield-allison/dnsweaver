---
title: AdGuard Home DNS Provider
description: Automate AdGuard Home A, AAAA, and CNAME answers with a shared filter-list file and the AdGuard Home filtering API.
---

# AdGuard Home

AdGuard Home is a network-wide ad blocker and DNS server. dnsweaver publishes its DNS records to AdGuard Home as a filter list that only dnsweaver writes.

## Requirements

- AdGuard Home v0.107+ (`$dnsrewrite` rules and the filtering API)
- Admin credentials with API access
- A directory that dnsweaver can write and AdGuard Home can read; see [The filter list](#the-filter-list)

## Configuration

```yaml
environment:
  - DNSWEAVER_INSTANCES=adguard

  - DNSWEAVER_ADGUARD_TYPE=adguard
  - DNSWEAVER_ADGUARD_URL=http://adguardhome:3000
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
| `STATE_DIR` | For upgrade adoption | - | Persistent directory containing the upgrade evidence and migration backups. |
| `ZONE` | No | - | DNS zone for record filtering |
| `TTL` | No | `300` | Record TTL (for provider consistency; see note below) |
| `RECORD_TYPE` | No | `A` | `A`, `AAAA`, or `CNAME` |
| `TARGET` | Yes, unless `TARGET_MODE` is set | - | Record value (IP or hostname) |
| `DOMAINS` | Yes, or `DOMAINS_REGEX` | - | Glob patterns to match |
| `EXCLUDE_DOMAINS` | No | - | Patterns to exclude |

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

The target has to be a name that AdGuard Home's upstream DNS servers know. If AdGuard Home answers
the target itself, through a DNS rewrite, another filter rule or a hosts file, use an `A` or `AAAA`
record with the target's address instead. See [CNAME targets](#cname-targets).

## The filter list

dnsweaver writes one file, `dnsweaver-<instance ID>.txt`, and AdGuard Home reads it as a filter list.
Each record is one rule:

```text
! dnsweaver-owner=v1 instance=prod-01
|app.home.example.com^$dnsrewrite=NOERROR;A;192.0.2.100
|app.home.example.com^$dnsrewrite=NOERROR;AAAA;2001:db8::1
|alias.home.example.com^$dnsrewrite=NOERROR;CNAME;proxy.example.com
```

The first line names the dnsweaver instance that owns the file. dnsweaver treats every rule in a file
that carries its own name as its own, so after a restart it lists the file back and removes the
records of workloads that are gone. It never treats a file whose first line names another instance, or
no instance, as its own: it logs why, lists nothing from it and refuses to write to it. Put rules of
your own in a different list.

dnsweaver registers the file with AdGuard Home once, under the name `dnsweaver (<instance ID>)`, and
registers it again at its next change if you remove it. If you switch the list off in AdGuard Home, dnsweaver switches it
back on at its next change. After each change it asks AdGuard Home to refresh its filter lists, which
makes the new rules answer within a moment. If AdGuard Home cannot be reached at that point, the file
is already right and dnsweaver repeats the refresh on its next complete, writable cycle.

### The one operator step: a shared directory

AdGuard Home reads a local list only from `/opt/adguardhome/work/userfilters`, unless you add another
path to `filtering.safe_fs_patterns` in its configuration. dnsweaver must write the same directory.
Create `./userfilters` with write access for the dnsweaver container user (default UID 1000) and read access for AdGuard Home. Mount it into both containers:

```yaml
services:
  dnsweaver:
    volumes:
      - ./userfilters:/opt/adguardhome/work/userfilters

  adguardhome:
    volumes:
      - ./userfilters:/opt/adguardhome/work/userfilters
```

If the containers mount the same directory at different paths, tell dnsweaver both paths:

```yaml
environment:
  - DNSWEAVER_ADGUARD_FILTER_DIR=/shared/adguard-filters
  - DNSWEAVER_ADGUARD_FILTER_ADGUARD_DIR=/opt/adguardhome/work/userfilters
```

| Variable | Default | Description |
|----------|---------|-------------|
| `FILTER_DIR` | `/opt/adguardhome/work/userfilters` | Directory dnsweaver writes its list into. |
| `FILTER_ADGUARD_DIR` | `FILTER_DIR` | The same directory as AdGuard Home sees it. |
| `FILTER_FILE` | `dnsweaver-<instance ID>.txt` | File name of the list. `dnsweaver-default.txt` when no ID is set. |

In a dnsweaver YAML file, set `filter_dir`, `filter_adguard_dir` and `filter_file` under the
provider's `config`.

If several dnsweaver processes write to the same
directory, give each a stable ID and its own file.
dnsweaver locks the file for each write. The lock needs a local filesystem on Linux or
macOS. A Windows build refuses to write the list.

<a id="prepare-upgrade-evidence-for-dnsweaver-40"></a>

### Existing DNS rewrites

Regular reconciliation leaves existing rewrites in AdGuard Home. An upgrade can adopt a single
enabled rewrite only when its saved raw row matches the current desired record and no other rewrite
applies to that name. Pause all other AdGuard rewrite and filter writers for the entire conversion.
AdGuard deletes by domain and answer, and another legacy rewrite at the same name can hide a rule
in the owned filter list.

If you are still running 3.7.1, [save and review the upgrade evidence](../upgrading/4.0.md#save-upgrade-evidence) before you replace the image. Keep the warning release's persistent `STATE_DIR` mounted. A single dnsweaver process can leave
`DNSWEAVER_INSTANCE_ID` unset. If independent processes manage the same AdGuard Home backend,
each needs its own ID. Keep the same ID setting from saving evidence on 3.7.1 until the upgrade
finishes. Set `UPGRADE_DNS_ADDRESS` to the
serving AdGuard resolver's host and port, such as `dns.example.test:53`, and set
`UPGRADE_WRITERS_PAUSED=true` only while the other rewrite and filter writers are paused.
These are settings for this provider instance. Remove the pause setting when the upgrade finishes
and you resume other writers.

The conversion saves the full original rewrite list and publishes the owned rule with a temporary
AAAA record under `.invalid`. A direct DNS query must see that fresh value before dnsweaver
retires the old rewrite. It then checks the migrated answer and removes the temporary record.
Keep the backup and the owned filter file until the upgrade completes. If DNS still serves the
temporary answer after cleanup, migration waits so a later attempt can verify that it disappeared.
Disabled rows, duplicates, shared names, applicable wildcards and changed inventories need review.
If a conversion stops after publication, keep the filter file and backup so the next attempt can
verify what happened before making another change.

!!! info "No TXT Record Support"
    AdGuard Home cannot store TXT records, so dnsweaver keeps no `_dnsweaver.*` ownership markers for
    this provider. The owner line in the list file takes their place.

**How each mode works:**

- In **managed mode** (default), dnsweaver deletes the records in its list when their workloads go away,
  including after a restart. It leaves other rules and every rewrite untouched.
- In **authoritative mode**, dnsweaver removes records in its own list that no workload declares. It
  never removes a rewrite or a rule in another list.
- In **additive mode**, dnsweaver creates records and never deletes one when its workload goes away. It
  still changes the target of a CNAME it owns.

## Capabilities and Limitations

### Other Provider Differences

| Feature | AdGuard Home | Notes |
|---------|:------------:|-------|
| A records | ✅ | |
| AAAA records | ✅ | Native support (no workarounds needed) |
| CNAME records | ✅ | |
| SRV records | ❌ | Not supported by `$dnsrewrite` rules |
| TXT records | ❌ | A filter list cannot hold them |
| Per-record TTL | ❌ | AdGuard Home answers with its own TTL; the `TTL` config is tracked for consistency but not sent to AdGuard |
| Native update | ✅ | A CNAME target change replaces the rule in one write, so the name keeps answering. |
| Ownership tracking | ✅ | The owner line of the list file; survives restarts (see above) |

!!! note "Several answers for one name"
    Rules for one name add up: two A records for `app.home.example.com` answer with both
    addresses. A rule answers its exact name only, not the names below it.

### CNAME targets

AdGuard Home looks up the target of a CNAME rule on its upstream servers only. A DNS rewrite can
follow a target that is itself a rewrite, but a filter rule cannot: the alias answers `NXDOMAIN`, or
the address the upstream servers give.

Before it writes a CNAME, dnsweaver asks AdGuard Home how it answers the target. If AdGuard Home
answers it locally, or gives no clear answer, dnsweaver leaves the existing record as it is and logs an error that names the target.
Set `RECORD_TYPE=A` (or `AAAA`) and set `TARGET` to the address.

## Recommended Mode Configuration

```yaml
# Default is managed mode. dnsweaver deletes the records in its own list when workloads go away.
- DNSWEAVER_ADGUARD_MODE=managed

# Write-only — no deletions
- DNSWEAVER_ADGUARD_MODE=additive

# Full control of dnsweaver's own list
- DNSWEAVER_ADGUARD_MODE=authoritative
```

See [Operational Modes](../configuration/modes.md) for details on each mode.

## Docker Deployment

### Same Docker Host

This fragment assumes an existing configured AdGuard Home instance. Keep its persistent
configuration and work mounts. Adapt the URL to its listening port. Prepare `./userfilters`
on the host before starting either service. Grant the dnsweaver container user (UID 1000 by
default) permission to create, lock and replace files there, and let AdGuard Home read them.
Use the [socket proxy](../sources/docker.md#socket-proxy-recommended-for-security) or configure
another discovery source. The example assumes an existing proxy on `adguard_network`.

```yaml
services:
  dnsweaver:
    image: ${DNSWEAVER_IMAGE:?Set the dnsweaver 4.0 image}
    volumes:
      - ./userfilters:/opt/adguardhome/work/userfilters
    environment:
      - DNSWEAVER_DOCKER_HOST=tcp://socket-proxy:2375
      - DNSWEAVER_INSTANCES=adguard
      - DNSWEAVER_ADGUARD_TYPE=adguard
      - DNSWEAVER_ADGUARD_URL=http://adguardhome:3000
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
    image: ${ADGUARD_HOME_IMAGE:?Set the AdGuard Home image}
    volumes:
      - ./userfilters:/opt/adguardhome/work/userfilters
    networks:
      - adguard_network

secrets:
  adguard_password:
    file: ./adguard_password.txt

networks:
  adguard_network:
    external: true
```

### Remote AdGuard Home

dnsweaver writes the list as a file, so it must share a directory with AdGuard Home. When AdGuard Home
runs on another host, run dnsweaver on the AdGuard Home host so both processes can use a
shared local filesystem. Point `URL` at the reachable AdGuard Home address.

## TLS Configuration

AdGuard Home is often fronted by a reverse proxy with a private CA or self-signed certificate. dnsweaver supports the unified TLS surface used by every HTTP provider except Route 53:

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
curl -u admin:password http://adguardhome:3000/control/status
```

### Records Not Appearing

1. Check that the domain matches your `DOMAINS` pattern
2. Verify the list `dnsweaver (<instance ID>)` is registered and has rules in AdGuard Home → Filters → DNS blocklists
3. If the list is missing or shows no rules, check that the directory is shared (see [The filter list](#the-filter-list)). AdGuard Home refuses a path that does not match `filtering.safe_fs_patterns`, and dnsweaver logs the reason.
4. If the log says the list is not owned by this instance, another instance or a person wrote the file's first line; give this instance its own `config.filter_file`
5. If using `ZONE` filtering, ensure the domain ends with the zone suffix

### Duplicate Records

If you see duplicate rewrites in AdGuard Home:

1. Check for manual or legacy rewrites that overlap with dnsweaver's records.
2. Review the [upgrade conditions](#existing-dns-rewrites) before moving a legacy rewrite into the owned list. Shared names require review because an overlapping rewrite can hide the filter rule.
3. Review the dnsweaver logs for the reason conversion held. Change an overlapping rewrite in AdGuard Home only after checking which DNS answers need to remain.

### Records Persist After Container Stops

This is expected in `additive` mode. In `managed` mode dnsweaver removes the records in its list
when their workloads go away, including after a restart. Rewrites outside the owned list remain in
AdGuard Home until an eligible upgrade adopts them or you remove them. Check the rewrite's purpose
and serving behavior before removing a record that might be in use.
