---
title: Cloudflare DNS Provider
description: Automate Cloudflare DNS records from Docker, Kubernetes, and Proxmox with optional proxying and per-record ownership.
---

# Cloudflare

Cloudflare provides public DNS with optional proxy/CDN capabilities. dnsweaver uses Cloudflare's API to create, update and remove DNS records for your workloads.

!!! warning "Matching names become public"
    dnsweaver publishes a record for every workload hostname that matches this instance's
    `DOMAINS`. Review the patterns, including nested names, before you start it.

## Requirements

- Cloudflare account with at least one domain
- API token with DNS edit permissions

## Basic Configuration

```yaml
environment:
  - DNSWEAVER_INSTANCES=cloudflare

  - DNSWEAVER_CLOUDFLARE_TYPE=cloudflare
  - DNSWEAVER_CLOUDFLARE_TOKEN_FILE=/run/secrets/cloudflare_token
  - DNSWEAVER_CLOUDFLARE_ZONE=example.com
  - DNSWEAVER_CLOUDFLARE_RECORD_TYPE=CNAME
  - DNSWEAVER_CLOUDFLARE_TARGET=tunnel.example.com
  - DNSWEAVER_CLOUDFLARE_DOMAINS=*.example.com
```

## Configuration Reference

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `TYPE` | Yes | - | Must be `cloudflare` |
| `TOKEN` | Yes | - | API token |
| `TOKEN_FILE` | Alt | - | Path to file containing API token |
| `ZONE_ID` | No* | - | Cloudflare Zone ID (alternative to `ZONE`) |
| `ZONE` | No* | - | DNS zone name for zone lookup |
| `RECORD_TYPE` | No | `A` | `A`, `AAAA`, or `CNAME` |
| `TARGET` | Yes, unless `TARGET_MODE` is set | - | Record value |
| `DOMAINS` | Yes, or `DOMAINS_REGEX` | - | Glob patterns to match |
| `EXCLUDE_DOMAINS` | No | - | Patterns to exclude |
| `TTL` | No | `300` | TTL in seconds for new records and for records dnsweaver changes. A new value alone does not rewrite existing records. Use `1` (automatic) or at least `60` |
| `PROXIED` | No | `true` | Enable Cloudflare proxy |
| `OWNERSHIP_MARKER` | No | `txt` | `txt` keeps ownership in TXT records. `comment` keeps it in [record comments](#keeping-ownership-in-record-comments) and uses no extra records |

\* Either `ZONE_ID` or `ZONE` must be set. If both are provided, `ZONE_ID` takes precedence.

The same TTL limit applies when the instance inherits the global default and when `PROXIED` is enabled.

With `ZONE`, dnsweaver looks up the zone's ID when the instance starts, so an instance with `ZONE` and one with that zone's `ZONE_ID` are recognized as the same backend. If the lookup fails, dnsweaver logs the reason and tries again.

## Creating an API Token

1. Log into Cloudflare dashboard
2. Navigate to **My Profile** → **API Tokens**
3. Click **Create Token**
4. Use the **Edit zone DNS** template, or create custom:
   - **Permissions**: Zone → DNS → Edit
   - **Zone Resources**: Include → Specific zone → your-domain.com
5. Click **Continue to summary** → **Create Token**
6. Copy the token (shown only once)

!!! tip
    Use scoped API tokens instead of Global API Key for better security.

## Record Types

### A Records

Point to an IPv4 address (typically for origin servers):

```yaml
- DNSWEAVER_CLOUDFLARE_RECORD_TYPE=A
- DNSWEAVER_CLOUDFLARE_TARGET=203.0.113.100
```

### CNAME Records

Point to another hostname (common for Cloudflare Tunnels):

```yaml
- DNSWEAVER_CLOUDFLARE_RECORD_TYPE=CNAME
- DNSWEAVER_CLOUDFLARE_TARGET=abc123.cfargotunnel.com
```

### Other API record types

The Cloudflare provider also understands SRV, MX, NS, and TXT records. These types are
outside the instance `RECORD_TYPE` setting. [Native labels](../sources/native-labels.md)
can declare the additional types. dnsweaver also uses TXT records for ownership metadata.

### Proxied Records

Enable Cloudflare's CDN/proxy for the record:

```yaml
- DNSWEAVER_CLOUDFLARE_PROXIED=true
```

When proxied:
- Traffic routes through Cloudflare's network
- Origin IP is hidden
- Additional features available (caching, WAF, etc.)

### Per-Host Proxy Override (Labels)

`PROXIED` sets the default for eligible A, AAAA, and CNAME records managed by this instance. To make
individual hostnames DNS-only (grey-cloud) while the rest stay proxied, use the
[native `proxied` label](../sources/native-labels.md#cloudflare-proxy-override-per-host)
on the workload:

```yaml
labels:
  # This host bypasses the Cloudflare proxy even though PROXIED=true
  - "dnsweaver.hostname=ssh.example.com"
  - "dnsweaver.proxied=false"
```

This needs the native label source, which is not on by default: set
`DNSWEAVER_SOURCES=traefik,dnsweaver`.

For several records on one service, use the named-record form
(`dnsweaver.records.<name>.proxied`). Records that omit `proxied` fall back to
the instance's `PROXIED` default.

Cloudflare cannot proxy a private, loopback, link-local or CGNAT address. For an A or AAAA
record with such a target, dnsweaver leaves the proxy off and logs a warning.

When reconciliation can update an existing record in place, it applies the
requested proxy state. This applies to
records dnsweaver manages (its own records, or matching records allowed by the
effective [adoption policy](../configuration/environment.md#existing-record-adoption)).
Records it does not manage are left as found.

After an update, dnsweaver reads the record returned by Cloudflare. If Cloudflare returns a different type, name, content, TTL, or proxy state, the accepted values are logged with a warning instead of reporting only the values that were requested.

### Proxy eligibility and certificate coverage are separate

A record's orange-cloud proxy setting does not prove that Cloudflare has an edge certificate for that hostname. In a normal full-zone setup, Universal SSL covers the zone apex and first-level subdomains by default; a deeper name such as `app.dev.example.com` may still be proxied but lack a matching Universal certificate. Total TLS, an advanced certificate, or a suitable custom certificate can cover deeper names. CNAME setup zones have different Universal SSL behavior.

dnsweaver controls only the DNS record's `proxied` field. It does not inspect or provision Cloudflare certificate entitlements. Verify certificate coverage in Cloudflare before enabling the proxy for a hostname. See Cloudflare's current [Universal SSL limitations](https://developers.cloudflare.com/ssl/edge-certificates/universal-ssl/limitations/).

## Split-Horizon with Cloudflare

This example publishes the same names in Technitium for internal DNS and in Cloudflare
for public DNS. Configure the Technitium [DNS UPDATE prerequisites](technitium.md) first.
Every matching name gets a public CNAME, so narrow `DNSWEAVER_EXTERNAL_DOMAINS` if some
of them should stay internal.

```yaml
environment:
  - DNSWEAVER_INSTANCES=internal,external

  # Internal: Direct to reverse proxy
  - DNSWEAVER_INTERNAL_TYPE=technitium
  - DNSWEAVER_INTERNAL_URL=http://dns-server:5380
  - DNSWEAVER_INTERNAL_TOKEN_FILE=/run/secrets/technitium_token
  - DNSWEAVER_INTERNAL_ZONE=example.com
  - DNSWEAVER_INTERNAL_RECORD_TYPE=A
  - DNSWEAVER_INTERNAL_TARGET=192.0.2.100
  - DNSWEAVER_INTERNAL_DOMAINS=*.example.com

  # External: Through Cloudflare Tunnel
  - DNSWEAVER_EXTERNAL_TYPE=cloudflare
  - DNSWEAVER_EXTERNAL_TOKEN_FILE=/run/secrets/cloudflare_token
  - DNSWEAVER_EXTERNAL_ZONE=example.com
  - DNSWEAVER_EXTERNAL_RECORD_TYPE=CNAME
  - DNSWEAVER_EXTERNAL_TARGET=abc123.cfargotunnel.com
  - DNSWEAVER_EXTERNAL_DOMAINS=*.example.com
  - DNSWEAVER_EXTERNAL_PROXIED=true
```

## How dnsweaver tracks the records it creates

Cloudflare refuses to create a record that already exists, and dnsweaver leaves it alone. With
ownership tracking on and `OWNERSHIP_MARKER=txt` (the default), a confirmed create gets an
ownership TXT record. For `comment` mode, see [Keeping ownership in record comments](#keeping-ownership-in-record-comments).

Set [`DNSWEAVER_INSTANCE_ID`](../configuration/environment.md), with a different value for each
dnsweaver that writes to the same zone. With ownership tracking on and the default legacy storage,
dnsweaver then creates a new record and its ownership TXT record in one Cloudflare batch, and
Cloudflare makes both changes or neither. If an ownership TXT record for that answer is already
there, it writes the answer separately. dnsweaver also uses one batch to remove a record or change
its CNAME target when one ownership TXT value in the expected format names the exact record and
instance. A target change also needs no claim on the new answer. When dnsweaver can make the
changes only in separate steps, an interrupted change may need [ownership repair](../configuration/ownership.md).

Each record dnsweaver creates also gets the comment `dnsweaver-created=v1 instance=<instance ID>`,
which you can see in the Cloudflare dashboard. If the reply to a create is lost, dnsweaver looks
for the record with its own comment to find out whether the create went through. Without an
instance ID the comment says `default`.

The ownership TXT record decides what dnsweaver may change later. You can edit or clear the
comment, and records created by 3.x need none. Updates leave the comment as it is.

Without an instance ID, or with
[compact ownership storage](../configuration/ownership.md), dnsweaver writes the record first and
its TXT record second. If it stops between the two, or cannot read the zone after a lost reply,
the record can stay in Cloudflare without an owner. If ownership remains unconfirmed, review the
record and your [adoption policy](../configuration/environment.md#existing-record-adoption).

### Keeping ownership in record comments

An ownership TXT record beside every DNS record doubles what dnsweaver uses of the zone's record
quota. Cloudflare allows 200 records in a Free zone created on or after 1 September 2024. To write
no ownership TXT records in this zone, set:

```yaml
- DNSWEAVER_INSTANCE_ID=home
- DNSWEAVER_CLOUDFLARE_OWNERSHIP_MARKER=comment
```

dnsweaver then marks each record it owns with the comment `dnsweaver-owner=v1 instance=home`, and
that comment decides what it may change or remove. An instance ID and ownership tracking are
required.

- **Clearing the comment releases the record.** dnsweaver leaves it in place and no longer
  updates or removes it. A restart is not needed, and dnsweaver does not write the comment back.
  If the running process previously listed the marked record, the first listing that detects the
  missing mark logs `record released`. If an update finds the change first,
  that update reports a conflict instead. With `ADOPT_EXISTING` on, dnsweaver can adopt
  the record again after a restart, or if you cleared the comment before dnsweaver first listed the
  record.
- **You can add your own note.** Keep dnsweaver's text whole and put a space on each side of it.
  Free zones allow 100 characters in a comment, and paid plans allow 500.
- **Adoption respects the comment.** With `ADOPT_EXISTING` on, dnsweaver adds its mark after any
  note already there. It refuses a record whose comment names another instance.

Use the same setting for every dnsweaver that manages the same names. A comment has room for one
owner, and an instance set to `txt` does not look for another instance's mark before it adopts a
record. dnsweaver 3.x does not read comments at all.

**Changing the setting** moves ownership at the first full reconciliation after a restart. For each
record, Cloudflare changes the comment and the TXT record together or not at all, so the record
always has an owner. The log line `moved ownership proof` gives the number moved and the number
remaining. A record keeps its TXT record if its comment has no room for the mark, if the comment
names another owner, or if another instance also claims the record. If the comment has no room,
dnsweaver logs an error in each reconciliation and does not change or remove that record until you
shorten your note.

- Run with `DNSWEAVER_DRY_RUN=true` first. The log says how many records would move.
- Going back to `txt` needs one free record in the zone for every record dnsweaver owns, and
  `DNSWEAVER_OWNERSHIP_STORAGE=legacy` (the default).
- **Before returning to 3.x, set `txt` and let the move finish.** 3.x treats a record owned by its
  comment as one you added yourself.
- [Compact ownership storage](../configuration/ownership.md) cannot be read in this mode. If any
  dnsweaver stores compact claims in the zone, change it to `legacy` first. Until then dnsweaver
  makes no changes in the zone. It checks every listing, so claims that appear later also stop
  changes, and a move back to `txt` waits in the same way.
- Docker `auto` mode does not move ownership. Choose an explicit Docker mode for the change.

Compact storage is the other way to save records. It packs many claims into a few TXT records and
lets several instances share a record. It also works on other providers that store TXT records and can
list their zone. Route 53 requires `legacy`.

## TLS Configuration

Cloudflare's public API uses publicly-trusted certificates so the defaults work out of the box. The TLS surface is still available for environments that proxy outbound traffic through an inspecting middlebox with its own CA:

| Env key | Purpose |
|---------|---------|
| `DNSWEAVER_CLOUDFLARE_TLS_CA_FILE` | Trust an additional CA bundle (PEM) — e.g. a corporate TLS-inspecting proxy |
| `DNSWEAVER_CLOUDFLARE_TLS_CERT_FILE` / `_TLS_KEY_FILE` | Present a client certificate (mTLS) |
| `DNSWEAVER_CLOUDFLARE_TLS_SERVER_NAME` | Override SNI / hostname verification |
| `DNSWEAVER_CLOUDFLARE_TLS_SKIP_VERIFY` | Disable verification (development only — **never** in production) |
| `DNSWEAVER_CLOUDFLARE_TLS_MIN_VERSION` | `1.2` (default) or `1.3` |

The legacy `DNSWEAVER_CLOUDFLARE_INSECURE_SKIP_VERIFY` variable still works but emits a deprecation warning and will be removed in a future major release.

!!! warning "Mounted certs must be readable by uid/gid 1000"
    The container drops privileges to the unprivileged `dnsweaver` user, so a
    client key mounted `root:root 0600` yields `permission denied`. See
    [TLS Certificate File Permissions](../configuration/environment.md#tls-certificate-file-permissions).


## Troubleshooting

### Authentication Error

Verify your token:

```bash
curl -X GET "https://api.cloudflare.com/client/v4/user/tokens/verify" \
  -H "Authorization: Bearer YOUR_TOKEN"
```

### Zone Not Found

Ensure your token has access to the zone:

```bash
curl -X GET "https://api.cloudflare.com/client/v4/zones?name=example.com" \
  -H "Authorization: Bearer YOUR_TOKEN"
```

### Rate Limiting

Cloudflare's API has rate limits. If you're hitting them:

- Increase `RECONCILE_INTERVAL` to reduce API calls
- Consider using a dedicated API token per zone
