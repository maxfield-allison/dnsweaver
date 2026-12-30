---
title: UniFi Network DNS Provider
description: Automate UniFi Network DNS records from Docker, Kubernetes, and Proxmox with dnsweaver, the UniFi Integration API and persistent ownership state.
---

# UniFi Network

[UniFi Network](https://www.ui.com/) is Ubiquiti's network controller. dnsweaver manages **DNS policy** records on the console via the official [UniFi Network Integration API](https://developer.ui.com/). In the Network app, these appear under **Settings → Policy Engine → Policy Table** as policies of type DNS.

## Requirements

!!! warning "The latest 4.0 changes have not run on a real console"
    An earlier 4.0 build passed its trial on a real UniFi OS Server with Network 10.6.109. The changes since then, including SRV and TXT records, have run against a simulated API only. Try 4.0 on a test site first.

- A **UniFi OS console** (Dream Machine, Cloud Gateway, Cloud Key) or **UniFi OS Server** (Ubiquiti's self-hosted UniFi OS for Linux)
- UniFi Network **10.6 or later**, the oldest release this provider has been verified against. Against an older or unrecognized version, the instance does not start: dnsweaver logs the reason and retries.
- A **UniFi gateway** (for example a Dream Machine, Cloud Gateway or UniFi Gateway) that serves DNS to your clients
- An Integration API key, created under **Settings → Control Plane → Integrations → Create API Key**
- Network reachability from dnsweaver to the console's HTTPS port

!!! warning "Records are only answered through a UniFi gateway"
    The console stores DNS policies whether or not the site has a gateway, and dnsweaver can create, update and delete them either way. Clients only receive answers for these records when they resolve through a UniFi gateway on that site. A UniFi OS Server or Cloud Key without a UniFi gateway accepts the records, but nothing serves them.

!!! warning "Standalone Network Application is not supported"
    The legacy standalone Network Application (the Linux, Windows, macOS and Docker builds, such as the `linuxserver/unifi-network-application` image) does not expose the Integration API or API keys, so it has no Integrations page and cannot be used with this provider. Ubiquiti's replacement for it is UniFi OS Server, which does support both.

!!! note "Official API only"
    dnsweaver uses the versioned, documented Integration API (`/proxy/network/integration/v1`), not the undocumented `static-dns` endpoints older tooling relied on. The legacy endpoints need cookie login and CSRF handling and have no native update; the Integration API needs only an API key.

## Configuration

```yaml
environment:
  - DNSWEAVER_INSTANCES=unifi
  - DNSWEAVER_INSTANCE_ID=unifi-writer
  - DNSWEAVER_UNIFI_STATE_DIR=/var/lib/dnsweaver

  - DNSWEAVER_UNIFI_TYPE=unifi
  - DNSWEAVER_UNIFI_URL=https://192.168.1.1
  - DNSWEAVER_UNIFI_API_KEY_FILE=/run/secrets/unifi_api_key
  - DNSWEAVER_UNIFI_SITE=default
  - DNSWEAVER_UNIFI_ZONE=home.example.com
  - DNSWEAVER_UNIFI_TLS_SKIP_VERIFY=true   # or TLS_CA_FILE, see TLS below
  - DNSWEAVER_UNIFI_RECORD_TYPE=A
  - DNSWEAVER_UNIFI_TARGET=192.168.1.100
  - DNSWEAVER_UNIFI_DOMAINS=*.home.example.com
```

Mount persistent storage at `/var/lib/dnsweaver` and make it writable by dnsweaver.

## Configuration Reference

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `TYPE` | Yes | - | Must be `unifi` |
| `URL` | Yes | - | Console base URL (`https://192.168.1.1`), with no path, query or fragment |
| `API_KEY` | Yes | - | Integration API key (sent as the `X-API-KEY` header) |
| `API_KEY_FILE` | Alt | - | Path to API key file (Docker secrets) |
| `SITE` | No | `default` | Site `internalReference` (as shown in the console URL) or site UUID; letters, digits, `-` and `_` only |
| `ZONE` | No | - | DNS zone for record filtering |
| `TTL` | No | `300` | TTL for A, AAAA, and CNAME records (TXT and SRV have no TTL on UniFi) |
| `STATE_DIR` | For new workload records | - | A directory dnsweaver can write to that survives a restart. dnsweaver keeps the IDs of the policies it creates there. See [Proving which policies dnsweaver created](#proving-which-policies-dnsweaver-created). |
| `RECORD_TYPE` | No | `A` | `A`, `AAAA`, or `CNAME` |
| `TARGET` | Yes, unless `TARGET_MODE` is set | - | Record value (IP or hostname) |
| `DOMAINS` | Yes, or `DOMAINS_REGEX` | - | Glob patterns to match |
| `EXCLUDE_DOMAINS` | No | - | Patterns to exclude |

## Record Types

### A Records

Points hostnames to IPv4 addresses:

```yaml
- DNSWEAVER_UNIFI_RECORD_TYPE=A
- DNSWEAVER_UNIFI_TARGET=192.168.1.100
```

### AAAA Records

Points hostnames to IPv6 addresses:

```yaml
- DNSWEAVER_UNIFI_RECORD_TYPE=AAAA
- DNSWEAVER_UNIFI_TARGET=2001:db8::1
```

### CNAME Records

Points hostnames to another hostname:

```yaml
- DNSWEAVER_UNIFI_RECORD_TYPE=CNAME
- DNSWEAVER_UNIFI_TARGET=proxy.home.example.com
```

### SRV and TXT Records

Use [native labels](../sources/native-labels.md) to declare SRV and workload TXT policies.
With a persistent state directory, dnsweaver saves the ID of each policy it creates
and uses it to track the policy across restarts.

## Capabilities and Limitations

UniFi's Integration API supports TXT records, so dnsweaver uses its standard `_dnsweaver.*` ownership records here. The ID file records which workload policies dnsweaver created. Managed cleanup uses that evidence to identify them.

| Feature | UniFi Network | Notes |
|---------|:-------------:|-------|
| A records | ✅ | |
| AAAA records | ✅ | |
| CNAME records | ✅ | |
| SRV records | ✅ | Service discovery |
| TXT records | ✅ | Workload records and ownership tracking |
| Per-record TTL | ⚡ | A, AAAA, and CNAME only; TXT and SRV have no TTL on UniFi and report the instance `TTL` |
| Native update | ✅ | The API supports `PUT`. A CNAME target change deletes the old policy, then creates the new one. |
| Ownership tracking | ✅ | Standard `_dnsweaver.*` TXT records |

## Proving which policies dnsweaver created

A DNS policy has no comment or description field, so the console cannot hold a marker beside the
record. dnsweaver instead keeps the ID the console returns when it creates a policy, in a small
file under `STATE_DIR` named `dnsweaver-unifi-<instance ID>-<site digest>.ids.json`. A policy is
dnsweaver's only while that file names its ID and the policy still reads as the record dnsweaver
wrote. After a restart dnsweaver lists those policies as its own without an adoption step, so they
qualify for cleanup when their workloads go away.

- **Set `STATE_DIR` to a persistent directory** (a volume in Docker, a PersistentVolumeClaim in
  Kubernetes). Keep the existing instance ID and state directory across restarts and upgrades.
  Use distinct, stable IDs for independent writers. Without
  `STATE_DIR`, dnsweaver adds no new workload records and logs
  each one as held. This hold is new in 4.0: 3.x created them. Records that 3.x created are still
  managed through their TXT ownership records.
- **Keep the ID that created the state file.** An unset `DNSWEAVER_INSTANCE_ID` uses a file with
  `default` in its name. A different ID selects a different file, so dnsweaver cannot use the
  original file to prove ownership of those policies. Keep the original ID and file to retain that
  proof. If you already changed the ID, see the
  [state-file rollback steps](../upgrading/4.0.md#keep-the-unifi-and-ovhcloud-state-file-with-its-instance-id).
- **A delete reads the policy first.** The console offers no delete that checks the policy's
  content, so dnsweaver reads the site's policies right before the delete and removes by ID only
  while the policy is still the record it was asked to remove. A policy someone repoints in that
  moment is left alone; a policy someone repoints in the single request between the read and the
  delete is the one case this cannot close.
- **A lost reply can leave an unowned policy.** If a create reaches the console but its reply does
  not reach dnsweaver, or dnsweaver stops before it writes the ID, the console holds a policy
  dnsweaver cannot show it wrote. If the provider finds a duplicate during a create, it can log
  `leaving it unowned`. With ownership tracking on, in managed or additive mode, the
  [`dnsweaver_records_unowned` gauge](../observability.md#reconciliation) counts the policy while a
  workload still wants it. Check the policy in the console. If dnsweaver should manage it, remove it
  by hand so dnsweaver can recreate it.
- **Known issue: the console's duplicate check is not atomic.** The console refuses a create for a
  record that already exists. Two writers that create the same record at the same moment can both
  succeed, which leaves duplicate policies. This was observed on Network 10.6.109 with 2 and 8
  concurrent writers. Instances that manage different hostnames never create the same record, so
  they are not affected. Each instance owns only the policies it created. If dnsweaver lists two
  policies for the same record, cleanup can leave both in place even if it saved one of their IDs.
- **If the ID file cannot be read** (a file from another instance, a damaged file or an unusable
  directory), dnsweaver creates nothing and reports that ownership is unknown, so no removals run
  until it is fixed. Move a damaged file aside after reviewing it.
- The ID file tracks A, AAAA, CNAME, SRV and workload TXT policies. Ownership metadata stays in DNS.

!!! info "What dnsweaver will and won't touch"
    - Only policies the console marks as **user-defined** are managed. Entries the console derives from clients, devices, or other settings, and any policy with no reported origin, are never listed, updated or deleted, even in authoritative mode.
    - **Disabled** policies are treated as absent: they are never listed, updated, or deleted. If you disable a dnsweaver-managed record in the console, dnsweaver sees it as missing and tries to create it again, which the console may reject as a duplicate. Delete the record, or remove the workload label, instead of disabling it.
    - `MX` and `FORWARD_DOMAIN` policies are ignored.
    - Domain names are limited to 127 characters by the API.

!!! note "TXT values and commas"
    The Integration API requires TXT text containing commas to be enclosed in double quotes. Every dnsweaver ownership value contains commas, so dnsweaver quotes on write and unquotes on read. You will see the quotes if you inspect the record in the console; that is expected. One value cannot be represented losslessly: TXT text that both contains a comma and is itself wrapped in double quotes. dnsweaver rejects that value with a clear error rather than storing it ambiguously.

!!! note "Incomplete listings"
    Missing page fields, inconsistent offsets or counts, and missing or repeated policy IDs fail the listing. dnsweaver returns an error instead of using a partial record set. Reconciliation can resume when the controller returns a valid listing. These checks do not make offset pagination an atomic snapshot during concurrent changes.

## Recommended Mode Configuration

```yaml
# Default — managed mode with TXT ownership tracking
- DNSWEAVER_UNIFI_MODE=managed

# Write-only — no deletions
- DNSWEAVER_UNIFI_MODE=additive

# Authoritative — at names dnsweaver manages, also deletes undeclared records of the managed type,
# except TXT values it does not own
- DNSWEAVER_UNIFI_MODE=authoritative
```

See [Operational Modes](../configuration/modes.md) for details on each mode.

## Multiple Sites

Each provider instance targets one site. dnsweaver resolves `SITE` to the site's UUID when the instance starts, so two instances that name the same site differently (for example `default` and that site's UUID) are recognized as the same backend. To manage records on several sites of the same console, define one instance per site:

```yaml
- DNSWEAVER_INSTANCES=unifi-main,unifi-branch
- DNSWEAVER_INSTANCE_ID=unifi-writer

- DNSWEAVER_UNIFI_MAIN_TYPE=unifi
- DNSWEAVER_UNIFI_MAIN_STATE_DIR=/var/lib/dnsweaver
- DNSWEAVER_UNIFI_MAIN_URL=https://192.168.1.1
- DNSWEAVER_UNIFI_MAIN_API_KEY_FILE=/run/secrets/unifi_api_key
- DNSWEAVER_UNIFI_MAIN_SITE=default
- DNSWEAVER_UNIFI_MAIN_DOMAINS=*.home.example.com
- DNSWEAVER_UNIFI_MAIN_TARGET=192.168.1.100

- DNSWEAVER_UNIFI_BRANCH_TYPE=unifi
- DNSWEAVER_UNIFI_BRANCH_STATE_DIR=/var/lib/dnsweaver
- DNSWEAVER_UNIFI_BRANCH_URL=https://192.168.1.1
- DNSWEAVER_UNIFI_BRANCH_API_KEY_FILE=/run/secrets/unifi_api_key
- DNSWEAVER_UNIFI_BRANCH_SITE=branch
- DNSWEAVER_UNIFI_BRANCH_DOMAINS=*.branch.example.com
- DNSWEAVER_UNIFI_BRANCH_TARGET=10.20.0.100
```

## Docker Deployment

Create `./dnsweaver-state` on the host before starting the container. Grant the container user
(UID 1000 by default) read, write and directory traversal access so it can lock and replace the
ledger. Preserve this directory across container replacements. Mount your console CA bundle and
use a URL whose host matches the certificate.

```yaml
services:
  dnsweaver:
    image: ${DNSWEAVER_IMAGE:?Set the dnsweaver 4.0 image}
    environment:
      - DNSWEAVER_INSTANCES=unifi
      - DNSWEAVER_INSTANCE_ID=unifi-writer
      - DNSWEAVER_UNIFI_STATE_DIR=/var/lib/dnsweaver
      - DNSWEAVER_UNIFI_TYPE=unifi
      - DNSWEAVER_UNIFI_URL=https://192.168.1.1
      - DNSWEAVER_UNIFI_API_KEY_FILE=/run/secrets/unifi_api_key
      - DNSWEAVER_UNIFI_TLS_CA_FILE=/etc/dnsweaver/unifi-ca.pem
      - DNSWEAVER_UNIFI_MODE=managed
      - DNSWEAVER_UNIFI_RECORD_TYPE=A
      - DNSWEAVER_UNIFI_TARGET=192.168.1.100
      - DNSWEAVER_UNIFI_DOMAINS=*.home.example.com
    secrets:
      - unifi_api_key
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
      - ./dnsweaver-state:/var/lib/dnsweaver
      - ./unifi-ca.pem:/etc/dnsweaver/unifi-ca.pem:ro

secrets:
  unifi_api_key:
    file: ./unifi_api_key.txt
```

## TLS Configuration

UniFi consoles present a self-signed certificate by default. dnsweaver supports the unified TLS surface used by every HTTP provider except Route 53:

| Env key | Purpose |
|---------|---------|
| `DNSWEAVER_UNIFI_TLS_CA_FILE` | Trust the console's certificate or a private CA bundle (PEM) |
| `DNSWEAVER_UNIFI_TLS_CERT_FILE` / `_TLS_KEY_FILE` | Present a client certificate (mTLS) |
| `DNSWEAVER_UNIFI_TLS_SERVER_NAME` | Override SNI / hostname verification |
| `DNSWEAVER_UNIFI_TLS_SKIP_VERIFY` | Disable verification (logs a warning at startup) |
| `DNSWEAVER_UNIFI_TLS_MIN_VERSION` | `1.2` (default) or `1.3` |

Prefer `TLS_CA_FILE` where you can: export the console certificate once and mount it. `TLS_SKIP_VERIFY=true` is acceptable on a trusted management network. See the [environment reference](../configuration/environment.md) for complete recipes.

!!! warning "Mounted certs must be readable by uid/gid 1000"
    The container drops privileges to the unprivileged `dnsweaver` user, so a
    client key mounted `root:root 0600` yields `permission denied`. See
    [TLS Certificate File Permissions](../configuration/environment.md#tls-certificate-file-permissions).

## API Endpoints Used

For reference, dnsweaver uses these Integration API endpoints (relative to `/proxy/network/integration/v1`):

- `GET /info` — connectivity and authentication check
- `GET /sites` — resolve `SITE` to the site UUID
- `GET /sites/{siteId}/dns/policies` — list records (paged, 200 per page)
- `POST /sites/{siteId}/dns/policies` — create
- `PUT /sites/{siteId}/dns/policies/{id}` — update
- `DELETE /sites/{siteId}/dns/policies/{id}` — delete

## Troubleshooting

### Authentication Failed

Verify the key works with a direct API call:

```bash
curl -k -H "X-API-KEY: your-key" https://192.168.1.1/proxy/network/integration/v1/info
```

A `401` means the key is wrong or was revoked. Keys are created under Settings → Control Plane → Integrations.

### `site "..." not found (available: default, ...)`

`SITE` does not match any site the key can see. Use the `internalReference` shown in the error (it is also the segment right after `/network/` in the console URL), or the site UUID.

### `404` on Every Request

The Integration API is not available at that URL. The most common cause is pointing at a standalone Network Application, which does not have the API (see the warning under Requirements). Check that `URL` is the console itself, not a reverse proxy that strips paths.

### `UniFi Network "..." is not supported; version 10.6 or later is required`

The console reports a Network version older than 10.6, or one dnsweaver cannot parse. Update UniFi Network on the console.

### Provider Stays Pending at Startup

dnsweaver looks up `SITE` when the instance starts. If the console cannot be reached, or `SITE` does not exist, the instance is reported as pending and retried with backoff (up to every 5 minutes) until the lookup succeeds. The error in the log says which of the two it is.

### `incomplete listing`

The console returned a list of DNS policies that dnsweaver could not prove complete (for example, a page ended early, or the total changed while paging because someone edited records at the same moment). dnsweaver makes no changes for that instance on that pass and tries again on the next one. A persistent error points at the console or a proxy in front of it.

### Records Exist but Names Do Not Resolve

Check that your clients use a UniFi gateway on the same site as their DNS server (see the warning under Requirements). The console stores records on sites without a gateway, but nothing answers queries for them.

### Records Not Appearing

1. Check that the domain matches your `DOMAINS` pattern
2. Verify the record exists in the console under Settings → Policy Engine → Policy Table (filter by type DNS)
3. If using `ZONE` filtering, ensure the domain ends with the zone suffix
4. Check the record is enabled; disabled records are treated as absent

### SRV Record Rejected

UniFi requires SRV names in the form `_service._proto.domain` (for example `_minecraft._tcp.home.example.com`). Names without both underscore-prefixed labels are rejected before any API call.
