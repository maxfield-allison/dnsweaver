---
title: Technitium DNS Provider
description: Automatically manage Technitium DNS records from Docker, Kubernetes, and Proxmox with API reads and signed DNS UPDATE writes.
---

# Technitium DNS

Technitium is a self-hosted DNS server with a REST API. The adapter confirms new A, AAAA, CNAME, SRV and workload TXT records through signed DNS UPDATE.

dnsweaver reads the zone through the server's HTTP API and writes every change as a signed DNS
UPDATE to the same server.

!!! note "What changed in 4.0"
    3.x wrote records through the HTTP API. 4.0 writes them as TSIG-signed DNS UPDATE messages
    over TCP, so the server can refuse an insert that another dnsweaver instance won first, and
    dnsweaver can no longer switch on a record you disabled (see
    [Records you disabled](#records-you-disabled)). The HTTP API stays for listing records and for
    setting up the signing key and the zone's update policy. Ownership records and companion HTTPS
    records that 3.x wrote stay valid; nothing needs migrating. See
    [Upgrading to 4.0](../upgrading/4.0.md#technitium-writes-as-dns-update).

## Requirements

- Technitium DNS Server 15.6 (the version this release is tested against). Older servers that
  support DNS UPDATE security policies and the `tsigKeys` setting may work; they are not tested.
- An API token that may read and change server settings and zone options. dnsweaver uses it to set
  up the signing key (see [Auto-provisioning](#auto-provisioning)). With auto-provisioning off the
  token only needs to read them.
- TCP port 53 on the server, reachable from dnsweaver.
- A Primary zone. The zone must already exist; dnsweaver never creates one.

## How it works

| Job | Goes through |
|-----|--------------|
| List records and ownership markers | HTTP API |
| Find records you disabled | HTTP API |
| Create the signing key and allow it on the zone (when auto-provisioning is on) | HTTP API |
| Create, change and delete records, ownership markers and companion HTTPS records | Signed DNS UPDATE over TCP |

The DNS UPDATE goes to the same server as the API and to the server that holds the zone as
Primary. See [Clustered Technitium](#clustered-technitium).

## Writing to Technitium with RFC 2136

If you use the [RFC 2136 provider](rfc2136.md) to reach Technitium, the server can apply two simultaneous updates that carry the same prerequisite. When dnsweaver [creates an answer and its ownership record together](rfc2136.md#answer-and-ownership-claim-in-one-update), it checks afterward for another writer's claim:

- Send updates to the zone's primary server. The read that follows goes to that same server.
- A multi-primary or clustered Technitium setup, where an update and the read after it can land on different nodes, is not supported for this guarantee. Point `SERVER` at the one node that holds the zone as primary, not at a cluster address.
- Technitium limits each TCP client to 600 queries a minute by default. A busy dnsweaver instance uses several queries per create, so add the dnsweaver host to the server's query rate limit bypass list if you write many records at once.

## Basic Configuration

```yaml
environment:
  - DNSWEAVER_INSTANCES=technitium

  - DNSWEAVER_TECHNITIUM_TYPE=technitium
  - DNSWEAVER_TECHNITIUM_URL=http://dns-server:5380
  - DNSWEAVER_TECHNITIUM_TOKEN_FILE=/run/secrets/technitium_token
  - DNSWEAVER_TECHNITIUM_ZONE=home.example.com
  - DNSWEAVER_TECHNITIUM_RECORD_TYPE=A
  - DNSWEAVER_TECHNITIUM_TARGET=192.0.2.100
  - DNSWEAVER_TECHNITIUM_DOMAINS=*.home.example.com
```

## Configuration Reference

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `TYPE` | Yes | - | Must be `technitium` |
| `URL` | Yes | - | Technitium server URL |
| `TOKEN` | Yes | - | API token |
| `TOKEN_FILE` | Alt | - | Path to file containing API token |
| `ZONE` | Yes | - | DNS zone to manage |
| `RECORD_TYPE` | No | `A` | `A`, `AAAA`, or `CNAME` |
| `TARGET` | Yes, unless `TARGET_MODE` is set | - | Record value |
| `DOMAINS` | Yes, or `DOMAINS_REGEX` | - | Glob patterns to match |
| `EXCLUDE_DOMAINS` | No | - | Patterns to exclude |
| `TTL` | No | `300` | Record TTL in seconds |
| `TLS_CA_FILE` | No | — | PEM CA bundle appended to system roots (private CAs) |
| `TLS_CERT_FILE` | No | — | PEM client cert for mutual TLS (pair with `TLS_KEY_FILE`) |
| `TLS_KEY_FILE` | No | — | PEM client key for mutual TLS |
| `TLS_SERVER_NAME` | No | — | SNI / verification hostname override |
| `TLS_MIN_VERSION` | No | `1.2` | Minimum TLS protocol version (`1.2` or `1.3`) |
| `TLS_SKIP_VERIFY` | No | `false` | Skip TLS certificate verification. Prefer `TLS_CA_FILE`. |
| `INSECURE_SKIP_VERIFY` | No | `false` | **Deprecated** alias of `TLS_SKIP_VERIFY` (will be removed in a future major release) |
| `AUTO_HTTPS_RECORDS` | No | `true` | Auto-create companion HTTPS records (see below) |
| `AUTO_HTTPS_ALPN` | No | `h2` | ALPN protocol for companion HTTPS records |
| `DNSUPDATE_SERVER` | No | host of `URL`, port `53` | `host` or `host:port` that takes DNS UPDATE over TCP. In a cluster it must be the Primary. |
| `DNSUPDATE_AUTOPROVISION` | No | `true` | `false` stops dnsweaver from creating the signing key and setting the zone's update policy. See [Auto-provisioning](#auto-provisioning). |
| `DNSUPDATE_TSIG_KEY_NAME` | No | `dnsweaver-<instance name>` | Name of the signing key. |
| `DNSUPDATE_TSIG_SECRET` | No | read from Technitium | Base64 secret of that key. Supports the `_FILE` suffix. Needs the key name. Required when auto-provisioning is off. |
| `DNSUPDATE_TSIG_ALGORITHM` | No | `hmac-sha256` | Algorithm of a key that dnsweaver creates. |

## Getting an API Token

1. Log into Technitium web interface
2. Navigate to **Administration** → **API Token**
3. Create a new token with appropriate permissions
4. Copy the token value

!!! warning
    Store the API token securely using Docker secrets. See [Docker Secrets](../configuration/secrets.md).

## Record Types

### A Records

Point hostnames to an IPv4 address:

```yaml
- DNSWEAVER_TECHNITIUM_RECORD_TYPE=A
- DNSWEAVER_TECHNITIUM_TARGET=192.0.2.100
```

### AAAA Records

Point hostnames to an IPv6 address:

```yaml
- DNSWEAVER_TECHNITIUM_RECORD_TYPE=AAAA
- DNSWEAVER_TECHNITIUM_TARGET=2001:db8::1
```

### CNAME Records

Point hostnames to another hostname:

```yaml
- DNSWEAVER_TECHNITIUM_RECORD_TYPE=CNAME
- DNSWEAVER_TECHNITIUM_TARGET=proxy.example.com
```

### SRV and TXT Records

[Native labels](../sources/native-labels.md) can declare SRV and workload TXT records.
In managed mode, dnsweaver claims newly inserted members, preserves other values at
the same name and removes its own members when their workload disappears. Long TXT
values use several character strings within one record. Ownership TXT records and
provider-generated HTTPS companions follow their own write paths.

## Multiple Zones Example

Manage multiple zones with separate instances:

```yaml
environment:
  - DNSWEAVER_INSTANCES=internal,dmz

  # Internal zone
  - DNSWEAVER_INTERNAL_TYPE=technitium
  - DNSWEAVER_INTERNAL_URL=http://dns-server:5380
  - DNSWEAVER_INTERNAL_TOKEN_FILE=/run/secrets/technitium_token
  - DNSWEAVER_INTERNAL_ZONE=internal.example.com
  - DNSWEAVER_INTERNAL_RECORD_TYPE=A
  - DNSWEAVER_INTERNAL_TARGET=192.0.2.100
  - DNSWEAVER_INTERNAL_DOMAINS=*.internal.example.com

  # DMZ zone
  - DNSWEAVER_DMZ_TYPE=technitium
  - DNSWEAVER_DMZ_URL=http://dns-server:5380
  - DNSWEAVER_DMZ_TOKEN_FILE=/run/secrets/technitium_token
  - DNSWEAVER_DMZ_ZONE=dmz.example.com
  - DNSWEAVER_DMZ_RECORD_TYPE=A
  - DNSWEAVER_DMZ_TARGET=198.51.100.100
  - DNSWEAVER_DMZ_DOMAINS=*.dmz.example.com
```

## Troubleshooting

### Connection Refused

Ensure Technitium's API is accessible from the dnsweaver container:

```bash
docker exec dnsweaver wget -qO- http://dns-server:5380/api/user/session/get
```

### Invalid Token

Verify your token is correct:

```bash
curl "http://dns-server:5380/api/zones/list?token=YOUR_TOKEN"
```

### TLS Certificate Errors

For servers using a private CA (e.g. an internal step-ca or Smallstep PKI),
provide the CA bundle so the certificate chain validates normally:

```yaml
- DNSWEAVER_TECHNITIUM_TLS_CA_FILE=/run/secrets/internal_ca.pem
```

For mutual-TLS (server requires a client cert):

```yaml
- DNSWEAVER_TECHNITIUM_TLS_CA_FILE=/run/secrets/internal_ca.pem
- DNSWEAVER_TECHNITIUM_TLS_CERT_FILE=/run/secrets/dnsweaver.crt
- DNSWEAVER_TECHNITIUM_TLS_KEY_FILE=/run/secrets/dnsweaver.key
```

!!! warning "Mounted certs must be readable by uid/gid 1000"
    The container drops privileges to the unprivileged `dnsweaver` user. A key
    mounted `root:root 0600` produces `permission denied`. Mounting via
    `/run/secrets/` (as above) avoids this; for bind-mounts, see
    [TLS Certificate File Permissions](../configuration/environment.md#tls-certificate-file-permissions).

If the server's certificate CN/SAN differs from the URL host (e.g. you connect
by IP but the cert is issued for a hostname), set an SNI override:

```yaml
- DNSWEAVER_TECHNITIUM_TLS_SERVER_NAME=dns.internal.example.com
```

As a last resort for self-signed certs that cannot be supplied as a CA bundle,
you can disable verification entirely — this removes MITM protection and is
**not recommended for production**:

```yaml
- DNSWEAVER_TECHNITIUM_TLS_SKIP_VERIFY=true
```

The legacy `DNSWEAVER_TECHNITIUM_INSECURE_SKIP_VERIFY` variable still works
but emits a deprecation warning and will be removed in a future major release.

## Auto-provisioning

By default dnsweaver prepares the server for signed updates on its own, using the API token you
gave it. When it starts it:

1. reads the server's TSIG keys and looks for one named `dnsweaver-<instance name>` (or your
   `..._DNSUPDATE_TSIG_KEY_NAME`). If it is missing, dnsweaver adds it with a random secret.
2. adds policy rows for that key to the zone's dynamic updates: A, AAAA, CNAME, SRV, TXT and HTTPS
   below the zone (`*.<zone>`), and A, AAAA and HTTPS at the zone name itself. It does not
   allow TXT, CNAME or SRV at the zone name, so your SPF and verification records stay yours.

dnsweaver does not store the key's secret. After a restart it reads the key from Technitium by
name, so a restart finds the same key and creates no second one. The secret is never logged.

**It never widens what you have set.** Technitium takes a key list and a policy list as a whole,
so dnsweaver always sends back every key and every policy row it read, and reads the keys again to
check that none was lost. The other keys and rows stay as they were. Beyond that:

| What dnsweaver finds on the zone | What it does |
|----------------------------------|--------------|
| Dynamic updates allowed, other keys' rows | Adds its own rows beside them. |
| Dynamic updates allowed, no rows at all | Leaves the zone alone and logs a warning. A new row would stop unsigned updates that something may rely on. The signed check still runs. |
| Dynamic updates set to Deny, no rows | Switches the zone to Allow and adds its rows. |
| Dynamic updates set to Deny, rows for other keys | Reports a conflict and writes nothing. Switching to Allow would turn those rows on too. |
| A row for dnsweaver's key that allows less than it writes | Reports a conflict and writes nothing. It does not rewrite your row. |
| Dynamic updates limited to a network list | Leaves the setting alone. If dnsweaver's address is not on the list, the check says so. |

To set all of this up yourself, set `DNSWEAVER_{NAME}_DNSUPDATE_AUTOPROVISION=false` and provide
`DNSWEAVER_{NAME}_DNSUPDATE_TSIG_KEY_NAME` and `DNSWEAVER_{NAME}_DNSUPDATE_TSIG_SECRET`. Then, in
the Technitium console:

1. Open **Administration**, **Settings**, **TSIG** and add the key with the same name, secret and
   algorithm.
2. Open the zone, **Options**, **Dynamic Updates**. Set the mode to **Allow**.
3. Under **Security Policies**, add the key for `*.<zone>` with the types `A, AAAA, CNAME, SRV, TXT,
   HTTPS`, and for `<zone>` with the types `A, AAAA, HTTPS`.

With auto-provisioning off, dnsweaver makes no change to keys or zone options. It only reads them
to tell you what is missing.

## The startup check

With `DNSWEAVER_DRY_RUN=true`, dnsweaver checks API access and reads the zone. It skips key
provisioning, zone policy changes and the TXT test. A successful preview leaves write access unverified.

On normal startup, each Technitium instance checks the signed-update path before managing records. It
adds and then removes a TXT record named `_dnsweaver-startup-check.<zone>`. Until that passes,
the instance holds workload changes and never falls back to the HTTP API. The instance retries in
the background. Check the logs for details. `/ready` shows only overall status.

Workloads cannot use this name, in upper or lower case.

Each failure names what is missing and how to fix it:

| What dnsweaver reports | Cause | Fix |
|------------------------|-------|-----|
| `the configured Technitium server ... is a cluster Secondary` | `URL` points at a cluster Secondary. dnsweaver reads this from the HTTP API, so the message does not cover a Secondary named only in `DNSUPDATE_SERVER`. | Point `URL` and `DNSUPDATE_SERVER` at the Primary. The message names it. |
| `zone ... does not exist` | The zone is not on this server. | Create the zone in Technitium. |
| `zone ... is a Secondary zone` | Only a Primary zone takes dynamic updates. | Use the server that holds the zone as Primary. |
| `auto-provisioning failed while ...` | The API token may not change settings or zone options. | Give the token that right, or turn auto-provisioning off and follow the console steps above. |
| `auto-provisioning is off ... and no TSIG secret is configured` | You turned it off and gave no key. | Set the key name and secret, or remove the opt-out. |
| `the zone's update setup is incomplete: ...` | The key or its policy rows are missing, or the zone is set to Deny. | Follow the console steps the message prints. |
| `the zone's dynamic updates are Deny, and the zone has update policy rows for other keys` | A conflict dnsweaver will not resolve for you. | Check those rows, set the zone to Allow yourself, or turn auto-provisioning off. |
| `rejected the signature ... the secret does not match` | The configured secret is not the key's secret. | Match it to the key in Settings, TSIG, or remove it so dnsweaver reads the key from Technitium. |
| `refused the update: ... network ACL` | The zone's update mode admits only some networks and this host is not one. | Add dnsweaver's address to the zone's update network ACL, or use the mode Allow. |
| `did not answer over TCP` | Port 53/TCP is closed, the address is wrong, or the TCP query rate limit blocked the client. | Open the port, set `DNSWEAVER_{NAME}_DNSUPDATE_SERVER`, or add dnsweaver's address to the server's query rate limit bypass list. |

Once you fix the cause, the next retry passes and writing starts. dnsweaver itself needs no
restart unless you changed its own settings.

## Clustered Technitium

In a Technitium cluster the Primary node owns the zone. A Secondary receives a copy, so an update
sent to it, or a read after the update, can come from a copy that does not yet hold the change.
dnsweaver's ownership check depends on reading its own claim back, so both the update and the read
must go to the Primary.

At startup dnsweaver reads the cluster's node list from the server settings. When the server it
talks to is a Secondary, the check fails and the message names the Primary and its addresses.
Point `URL` and `DNSWEAVER_{NAME}_DNSUPDATE_SERVER` at it. A server that is not clustered, or a
cluster Primary, passes. dnsweaver reads the cluster role during the startup check and does not
check again once it passes. After a failover, point both settings at the new Primary and restart
dnsweaver.

## Records you disabled

Technitium lets you disable a record in place. dnsweaver respects that. When any record in the
name and type it is about to write is disabled, it holds the write and logs why, for example:

```text
app.example.com A holds a record that is disabled in Technitium; dnsweaver leaves it disabled
and writes nothing to this name and type until the disabled record is deleted or enabled
```

A DNS UPDATE cannot see a disabled record: adding an identical record turns the disabled one back
on, and deleting one removes it. dnsweaver does not enable the record, does not add a copy beside
it, and does not claim the name. Delete the disabled record, or enable it yourself, and dnsweaver
manages the name again on the next cycle.

## Several writers at one name

Run one dnsweaver instance for each Technitium zone where you can. When dnsweaver adds an address
and its ownership record together, it reads back the claim to check for another writer.
Technitium 15.6.0 does not queue updates to one name, though, and under heavy contention it
sometimes drops a delete that it acknowledged. That can leave a writer's ownership record in place
without its address. If the paired add finds that exact ownership value still in DNS, dnsweaver
can restore the address with an update that requires the ownership value to stay in place.

In a test with 16 writers adding to one name at once, repeated over 320 rounds, no ownership record
stayed without its address. Two rounds still ended short. In one, the server dropped a delete and
left an address without its ownership record. dnsweaver treats such an address as someone else's
and leaves it alone, so it stays until you delete it. In the other, the writers kept backing off
for each other until the test stopped.
Eight writers did the same in fewer rounds, and two writers never did.

## One TTL for a set of records

Technitium keeps one TTL for all records of the same name and type. When dnsweaver adds a member to
a set that already exists, it keeps the TTL the set has. When it changes the TTL of a record on
purpose (the instance `TTL` setting changed, for example), the whole set takes the new TTL,
including members that other tools wrote.

## Companion HTTPS Records

By default, dnsweaver automatically creates companion HTTPS (SVCB Type 65) records whenever it creates an A or AAAA record in Technitium. This prevents **ECH (Encrypted Client Hello) fallback errors** that commonly affect split-horizon DNS environments.

Instances configured with `RECORD_TYPE=CNAME` get no companion record: a CNAME is exclusive and cannot share a name with any other record type, so Technitium rejects the companion outright. Those hostnames inherit the HTTPS record of the name their CNAME points at.

### Why This Exists

Modern browsers (Firefox 128+, Chrome 131+) use ECH to encrypt the SNI during TLS handshakes. When a public domain has HTTPS records (provided by CDNs like Cloudflare), but your internal DNS zone doesn't, browsers may fail to connect or experience delays trying to use ECH parameters that don't apply internally.

The companion HTTPS record tells browsers "this host speaks HTTP/2 over TLS" without ECH, preventing the fallback error.

### What Gets Created

For each A/AAAA record, dnsweaver creates:

```
app.example.com  300  IN  HTTPS  1 . alpn="h2"
```

- **Priority 1** (ServiceMode) — overrides any inherited ECH parameters
- **Target `.`** (self) — the record's own hostname, per RFC 9460
- **ALPN `h2`** — HTTP/2 over TLS (configurable)

### Behavior

- **Enabled by default** — no configuration needed
- **Written with the address** — a new address and its companion go out in the same signed update, so a name never shows an address without its companion because one message was lost. With ownership tracking on, `legacy` ownership storage and a `DNSWEAVER_INSTANCE_ID`, the ownership claim travels in that update too, unless a claim for the address already exists.
- **Reconciled with the parent** — ALPN and TTL changes apply even when the address is unchanged. Missing companions are recreated.
- **Matching format** — a single enabled HTTPS record with priority 1, target `.` and only a nonempty ALPN parameter is treated as a companion when dnsweaver manages the parent address. This includes manually created records with that same format. Different priorities, targets, extra parameters, disabled records and multiple HTTPS records are left alone.
- **Ownership policy applies** — an existing parent must be owned or eligible for adoption before its companion can change. Dry-run makes no writes.
- **Lifecycle-managed.** A companion stays while any A or AAAA record remains. With ownership tracking enabled, `legacy` storage, a `DNSWEAVER_INSTANCE_ID` and one ownership TXT value in the expected format for the exact address, dnsweaver can remove the final address, its claim and a companion that still matches the generated format in one update. When the address is removed separately, dnsweaver tries to remove the companion afterward. If the log reports a companion removal failure, check the remaining HTTPS record.
- **Idempotent** — unchanged companions produce no writes. Disabling automatic companions leaves existing HTTPS records in place.

### Configuration

```yaml
# Disable companion HTTPS records (not recommended for split-horizon setups)
- DNSWEAVER_TECHNITIUM_AUTO_HTTPS_RECORDS=false

# Change the ALPN protocol (default: h2)
- DNSWEAVER_TECHNITIUM_AUTO_HTTPS_ALPN=h2,h3
```

!!! tip
    If you use Cloudflare for external DNS and Technitium for internal DNS (a common split-horizon setup), companion HTTPS records are essential. Cloudflare provides HTTPS records automatically on their side — Technitium needs them too.

!!! note
    This feature only applies to the Technitium provider. Other providers either handle HTTPS records automatically (Cloudflare) or don't support them (Pi-hole, dnsmasq).
