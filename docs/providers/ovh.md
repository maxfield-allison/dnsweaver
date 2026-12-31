# OVHcloud

[OVHcloud](https://www.ovhcloud.com/) provides public DNS for domains registered or hosted with OVH. dnsweaver manages records through the OVH API for automated record management.

## Requirements

- An OVHcloud account with at least one DNS zone
- An OVH API application key, application secret, and consumer key with DNS edit permissions

## Basic Configuration

```yaml
environment:
  - DNSWEAVER_INSTANCES=ovh
  - DNSWEAVER_INSTANCE_ID=ovh-writer
  - DNSWEAVER_OVH_STATE_DIR=/var/lib/dnsweaver

  - DNSWEAVER_OVH_TYPE=ovh
  - DNSWEAVER_OVH_APPLICATION_KEY_FILE=/run/secrets/ovh_application_key
  - DNSWEAVER_OVH_APPLICATION_SECRET_FILE=/run/secrets/ovh_application_secret
  - DNSWEAVER_OVH_CONSUMER_KEY_FILE=/run/secrets/ovh_consumer_key
  - DNSWEAVER_OVH_ENDPOINT=ovh-eu
  - DNSWEAVER_OVH_ZONE=example.com
  - DNSWEAVER_OVH_RECORD_TYPE=A
  - DNSWEAVER_OVH_TARGET=203.0.113.100
  - DNSWEAVER_OVH_DOMAINS=*.example.com
```

Mount persistent storage at `/var/lib/dnsweaver` and make it writable by dnsweaver.

## Configuration Reference

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `TYPE` | Yes | - | Must be `ovh` |
| `APPLICATION_KEY` | Yes | - | OVH application key |
| `APPLICATION_KEY_FILE` | Alt | - | Path to file containing the application key |
| `APPLICATION_SECRET` | Yes | - | OVH application secret |
| `APPLICATION_SECRET_FILE` | Alt | - | Path to file containing the application secret |
| `CONSUMER_KEY` | Yes | - | OVH consumer key |
| `CONSUMER_KEY_FILE` | Alt | - | Path to file containing the consumer key |
| `ENDPOINT` | No | `ovh-eu` | API region (see below) |
| `ZONE` | Yes | - | DNS zone name (e.g. `example.com`) |
| `RECORD_TYPE` | No | `A` | `A`, `AAAA`, or `CNAME` |
| `TARGET` | Yes, unless `TARGET_MODE` is set | - | Record value |
| `DOMAINS` | Yes, or `DOMAINS_REGEX` | - | Glob patterns to match |
| `EXCLUDE_DOMAINS` | No | - | Patterns to exclude |
| `TTL` | No | `300` | TTL in seconds. The effective instance TTL must be at least `60`, including when the instance inherits the global default. |
| `STATE_DIR` | For new workload records | - | A directory dnsweaver can write to that survives a restart. dnsweaver keeps the IDs of the records it creates and a marker for any pending zone refresh there. See [Proving which records dnsweaver created](#proving-which-records-dnsweaver-created). |

All three credentials support the `_FILE` suffix for Docker/Kubernetes secrets.

Leave the instance TTL unset to inherit the global default. In YAML, an instance `ttl` of `0` also inherits the default.

### API Regions

OVH operates several API endpoints. Set `ENDPOINT` to the region that matches your account:

| `ENDPOINT` | API base URL |
|------------|--------------|
| `ovh-eu` (default) | `https://eu.api.ovh.com/1.0` |
| `ovh-ca` | `https://ca.api.ovh.com/1.0` |
| `ovh-us` | `https://api.us.ovhcloud.com/1.0` |
| `kimsufi-eu` | `https://eu.api.kimsufi.com/1.0` |
| `kimsufi-ca` | `https://ca.api.kimsufi.com/1.0` |
| `soyoustart-eu` | `https://eu.api.soyoustart.com/1.0` |
| `soyoustart-ca` | `https://ca.api.soyoustart.com/1.0` |

## Creating API Credentials

Create an OVH token with these **five** access rules (replace `example.com` with your zone).
dnsweaver calls only the paths under your zone; the first rule lets you list zones when you troubleshoot.

```
GET    /domain/zone/
GET    /domain/zone/example.com/*
PUT    /domain/zone/example.com/*
POST   /domain/zone/example.com/*
DELETE /domain/zone/example.com/*
```

!!! danger "Every rule path must start with a leading `/`"
    This is the single most common cause of a `403 This call has not been
    granted` at startup. OVH matches the **request** path with a leading slash
    (`/domain/zone/example.com/soa`), so a rule stored **without** the leading
    slash (`domain/zone/example.com/*`) matches nothing.

    The web token page (<https://api.ovh.com/createToken/>) has been observed to
    **silently strip the leading slash from wildcard rules**, leaving you with an
    unusable `domain/zone/example.com/*` even though you typed it correctly.
    **Create the token via the API instead** (below) — it stores the
    `accessRules` paths verbatim. After creating any token, verify the stored
    rules with `GET /auth/currentCredential` and confirm each `path` begins with
    `/`.

### Recommended: create the token via the API

This stores the rules exactly as written and avoids the web UI's slash-stripping.
Send your **Application Key** in the header (no consumer key or signature needed
for this call):

```bash
curl -X POST https://eu.api.ovh.com/1.0/auth/credential \
  -H "X-Ovh-Application: $OVH_APPLICATION_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "accessRules": [
      {"method": "GET",    "path": "/domain/zone/"},
      {"method": "GET",    "path": "/domain/zone/example.com/*"},
      {"method": "PUT",    "path": "/domain/zone/example.com/*"},
      {"method": "POST",   "path": "/domain/zone/example.com/*"},
      {"method": "DELETE", "path": "/domain/zone/example.com/*"}
    ],
    "redirection": "https://eu.api.ovh.com/"
  }'
```

The response contains a `consumerKey` and a `validationUrl`. Open the
`validationUrl`, sign in, set **Validity** to *Unlimited*, and validate. Use the
returned `consumerKey` together with the same Application Key and Application
Secret. Store each value as a secret and reference it via the `_FILE` variables.

!!! tip "Manage every zone with one token"
    To let a single token manage any zone in the account, use
    `GET/PUT/POST/DELETE /domain/zone/*` (with the leading slash) instead of the
    per-zone paths above.

The API calls dnsweaver makes under `/domain/zone/<zone>/` are listed below. It also sends an
unsigned `GET /auth/time` to read OVH's clock.

| Method | Path | Purpose |
|--------|------|---------|
| `GET` | `/soa` | Connectivity / credential check at startup |
| `GET` | `/record` and `/record/{id}` | List and read records |
| `POST` | `/record` | Create a record |
| `PUT` | `/record/{id}` | Update a record |
| `DELETE` | `/record/{id}` | Delete a record |
| `POST` | `/refresh` | Apply changes to the zone |

## How It Works

OVH stores records relative to the zone (subdomains), so dnsweaver converts hostnames automatically:

- `app.example.com` (zone `example.com`) → subdomain `app`
- `example.com` → the zone apex (empty subdomain)

After every create, update, or delete, dnsweaver issues a **zone refresh** so changes propagate to OVH's DNS servers without manual intervention.

## Record Types

### A / AAAA Records

```yaml
- DNSWEAVER_OVH_RECORD_TYPE=A
- DNSWEAVER_OVH_TARGET=203.0.113.100
```

### CNAME Records

```yaml
- DNSWEAVER_OVH_RECORD_TYPE=CNAME
- DNSWEAVER_OVH_TARGET=proxy.example.com
```

### SRV and TXT Records

Use [native labels](../sources/native-labels.md) to declare SRV and workload TXT records.
The zone suffix in a hostname can use any capitalization.
With a persistent state directory, dnsweaver saves the ID of each record it creates.
OVH may surround returned TXT text with double quotes, so dnsweaver rejects a
workload value with its own surrounding double quotes when it cannot distinguish
the quotes from those OVH adds.

## Proving which records dnsweaver created

!!! warning "Not tested against a live OVH zone"
    This support is built from OVH's API documentation and has not been tested against a live OVH
    zone. If you have an OVH zone and can try it, please report what you see. Results from real
    zones are welcome.

An OVH record has no comment or description field, so the zone cannot hold a marker beside the
record. dnsweaver instead keeps the ID OVH returns when it creates a record, in a small file under
`STATE_DIR` named `dnsweaver-ovh-<instance ID>-<zone digest>.ids.json`. A record is dnsweaver's
only while that file names its ID and the record still reads as the one dnsweaver wrote. After a
restart dnsweaver lists those records as its own without an adoption step, so they qualify for
cleanup when their workloads go away.

- **Set `STATE_DIR` to a persistent directory** (a volume in Docker, a PersistentVolumeClaim in
  Kubernetes). Keep the existing instance ID and state directory across restarts and upgrades.
  Use distinct, stable IDs for independent writers. Without `STATE_DIR`,
  dnsweaver proves nothing about OVH records, so it adds no new workload records and logs
  each one as held. This hold is new in 4.0: 3.x created them. Records that 3.x created keep their
  TXT ownership records, and a delete still finds such a record by its name, type and value.
- **Keep the ID that created the state file.** An unset `DNSWEAVER_INSTANCE_ID` uses a file with
  `default` in its name. A different ID selects a different file, so dnsweaver cannot use the
  original file to prove ownership of those records. Keep the original ID and file to retain that
  proof. If you already changed the ID, see the
  [state-file rollback steps](../upgrading/4.0.md#keep-the-unifi-and-ovhcloud-state-file-with-its-instance-id).
- **A delete uses a saved ID.** With `STATE_DIR` set, dnsweaver deletes workload records by ID.
  If it lists two records with the same name, type and value, cleanup can leave both in place
  even if dnsweaver saved one of their IDs.
- **Records from 3.x are picked up when they need to go.** A 3.x record has a TXT ownership record
  and no saved ID. Before dnsweaver removes one, it saves the record's ID in the file, then removes
  the TXT record, then the record itself. If it cannot save the ID, or the zone holds two identical
  records it cannot tell apart, it removes nothing and reports the failure. If the last step fails,
  the saved ID still proves the record is dnsweaver's after a restart. The same applies to any other
  record your settings let dnsweaver delete, such as an undeclared record in authoritative mode.
- **A delete reads the record first.** OVH has no delete that checks the record's content, so
  dnsweaver reads the record by ID right before the delete and removes it only while it is still
  the record it was asked to remove. A record someone repoints in that moment is left alone and
  reported as a conflict; a record someone repoints in the single request between the read and the
  delete is the one case this cannot close. A record that is already gone is dropped from the file
  and is not an error.
- **A lost reply can leave an unowned record.** If a create reaches OVH but its reply does not reach
  dnsweaver, or dnsweaver stops before it writes the ID, the zone holds a record dnsweaver cannot
  show it wrote. If OVHcloud's provider checks for a duplicate during a create, it can log
  `leaving it unowned`. With ownership tracking on, in
  managed or additive mode, the
  [`dnsweaver_records_unowned` gauge](../observability.md#reconciliation) counts the record while a
  workload still wants it. Check the record in OVHcloud. If dnsweaver should manage it, remove it by
  hand so dnsweaver can recreate it.
- **A zone refresh that fails after any record change** is reported as an error. OVH publishes
  staged changes only after a refresh. dnsweaver retries the refresh in each full reconciliation
  that can write, even when there are no new changes. It retries when it can read OVH and writes
  to OVH are allowed, including when discovery is incomplete or a hostname has conflicting
  settings. Without `STATE_DIR`, a restart loses the pending refresh marker.
- **If the ID file cannot be read** (a file from another instance, a damaged file or an unusable
  directory), dnsweaver creates nothing and reports that ownership is unknown, so no removals run
  until it is fixed. Move a damaged file aside after reviewing it.
- **A CNAME target is compared as a name.** OVH may return a CNAME target with or without a
  trailing dot, in another case, or relative to the zone (`app` for `app.example.com`). dnsweaver
  treats those as the same name, so the record stays owned. A different name, such as another
  label or the same label in another domain, is a change and the record is no longer owned.
- The ID file tracks A, AAAA, CNAME, SRV and workload TXT records. Ownership metadata stays in DNS.

## TLS Configuration

OVH's public API uses publicly-trusted certificates, so the defaults work out of the box. The shared TLS surface is still available for environments that proxy outbound traffic through an inspecting middlebox with its own CA:

| Env key | Purpose |
|---------|---------|
| `DNSWEAVER_OVH_TLS_CA_FILE` | Trust an additional CA bundle (PEM) |
| `DNSWEAVER_OVH_TLS_CERT_FILE` / `_TLS_KEY_FILE` | Present a client certificate (mTLS) |
| `DNSWEAVER_OVH_TLS_SERVER_NAME` | Override SNI / hostname verification |
| `DNSWEAVER_OVH_TLS_SKIP_VERIFY` | Disable verification (development only — **never** in production) |
| `DNSWEAVER_OVH_TLS_MIN_VERSION` | `1.2` (default) or `1.3` |

## Troubleshooting

### Authentication / Signature Errors

OVH signs requests with the server clock. If you see `INVALID_SIGNATURE` or timestamp errors, ensure the host running dnsweaver has reasonably accurate time (dnsweaver syncs to OVH's server time automatically, but a wildly skewed clock can still cause issues).

### Call Not Granted

A `This call has not been granted` error means the consumer key's access rules don't authorize the call. By far the most common cause is a **rule path stored without its leading `/`**: OVH matches the request path as `/domain/zone/<zone>/soa`, so a rule saved as `domain/zone/<zone>/*` (no leading slash) matches nothing. The web token page can strip the slash from wildcard rules even when you type it correctly.

To confirm, inspect the key's actual rules:

```bash
# (signed request) GET /auth/currentCredential
```

Each `path` in the returned `rules` must begin with `/`. If any wildcard rule shows up as `domain/zone/...` without the leading slash, recreate the token via the API as described in [Creating API Credentials](#creating-api-credentials), which preserves the paths verbatim.

This error is specifically about access rules — it is **not** a region or signature problem (those surface as `INVALID_SIGNATURE` or `This application key is invalid`). If `GET /domain/zone` (the zone list) succeeds but `GET /domain/zone/<zone>/soa` returns this error, the leading-slash issue is the likely culprit.

### Wrong Region

If credentials created in one region fail, confirm `ENDPOINT` matches the region where the token was created (EU credentials do not work against the CA endpoint and vice versa).
