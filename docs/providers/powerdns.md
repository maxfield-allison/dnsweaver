# PowerDNS

Manage DNS records in a [PowerDNS Authoritative Server](https://doc.powerdns.com/authoritative/)
zone. dnsweaver reads the zone through the server's HTTP API and writes every change as a signed
DNS UPDATE to the same server.

!!! note "What changed in 4.0"
    3.x wrote records through the HTTP API. 4.0 writes them as TSIG-signed DNS UPDATE messages
    over TCP, so the server can refuse an insert that another dnsweaver instance won first, and
    dnsweaver can no longer switch on a record you disabled (see
    [Records you disabled](#records-you-disabled)). The HTTP API stays for listing records and for
    setting up the signing key. Ownership records that 3.x wrote stay valid; nothing needs
    migrating. See [Upgrading to 4.0](../upgrading/4.0.md#powerdns-writes-as-dns-update).

## How it works

| Job | Goes through |
|-----|--------------|
| List records and ownership markers | HTTP API |
| Find records you disabled | HTTP API |
| Create the signing key and allow it on the zone (when auto-provisioning is on) | HTTP API |
| Create, change and delete records and ownership markers | Signed DNS UPDATE over TCP |

The DNS UPDATE goes to the server that holds the zone as primary. A secondary, or a load balancer
in front of several primaries, is not supported: the guarantee that only one instance owns a
record depends on one server deciding.

## Record Types

| Type | Understood by the provider |
|------|-----------|
| A | Yes |
| AAAA | Yes |
| CNAME | Yes |
| SRV | Yes |
| TXT | Yes (workload records and ownership tracking) |

dnsweaver confirms the first insertion of each workload record with a signed DNS
UPDATE. Managed SRV and TXT members can share an RRset with records you added by hand.
dnsweaver writes no TXT value with a backslash to PowerDNS. Declare the text as clients should
see it, without escapes: `v=DKIM1; k=rsa` and not `v=DKIM1\; k=rsa`. While a workload declares a
value with a backslash, dnsweaver changes no TXT record at that name and logs the reason.

3.x could store such a value through PowerDNS 5.1 without its backslash. While the ownership record
of such a value exists, dnsweaver also changes no TXT record at that name and does not replace it
with a CNAME. See [TXT values with a backslash](../upgrading/4.0.md#txt-values-with-a-backslash).

Long TXT values use several character strings within one record. Ownership TXT records
follow their own write path.

## Configuration

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `DNSWEAVER_{NAME}_TYPE` | Yes | — | Must be `powerdns`. |
| `DNSWEAVER_{NAME}_URL` | Yes | — | Server base URL, e.g. `http://ns1.example.com:8081`. `/api/v1` is appended automatically. |
| `DNSWEAVER_{NAME}_API_KEY` | Yes | — | API key sent as the `X-API-Key` header. Supports the `_FILE` suffix. |
| `DNSWEAVER_{NAME}_ZONE` | Yes | — | Managed zone name, e.g. `example.com`. The zone **must already exist** in PowerDNS. |
| `DNSWEAVER_{NAME}_SERVER_ID` | No | `localhost` | PowerDNS server id segment in the API path. |
| `DNSWEAVER_{NAME}_RECORD_TYPE` | No | `A` | `A`, `AAAA`, or `CNAME`. |
| `DNSWEAVER_{NAME}_TTL` | No | `300` | Default TTL for created records. |
| `DNSWEAVER_{NAME}_DNSUPDATE_SERVER` | No | host of `URL`, port `53` | `host` or `host:port` that takes DNS UPDATE over TCP. |
| `DNSWEAVER_{NAME}_DNSUPDATE_AUTOPROVISION` | No | `true` | `false` stops dnsweaver from creating the signing key and setting zone metadata. See [Auto-provisioning](#auto-provisioning). |
| `DNSWEAVER_{NAME}_DNSUPDATE_TSIG_KEY_NAME` | No | `dnsweaver-<instance name>` | Name of the signing key. |
| `DNSWEAVER_{NAME}_DNSUPDATE_TSIG_SECRET` | No | read from PowerDNS | Base64 secret of that key. Supports the `_FILE` suffix. Needs the key name. |
| `DNSWEAVER_{NAME}_DNSUPDATE_TSIG_ALGORITHM` | No | `hmac-sha256` | Algorithm of a key that dnsweaver creates. |

TLS hardening for the HTTP API (custom CA, client certificates, skipping verification) uses the
shared `DNSWEAVER_{NAME}_TLS_*` variables; see
[Environment Variables](../configuration/environment.md). They do not apply to the DNS UPDATE
connection, which is plain TCP signed with TSIG.

## Example

```yaml
services:
  dnsweaver:
    image: maxamill/dnsweaver:v4  # exists once 4.0.0 is out; pull an exact -rc tag to test earlier
    environment:
      DNSWEAVER_INSTANCES: pdns
      DNSWEAVER_PDNS_TYPE: powerdns
      DNSWEAVER_PDNS_URL: http://ns1.example.com:8081
      DNSWEAVER_PDNS_API_KEY_FILE: /run/secrets/pdns_api_key
      DNSWEAVER_PDNS_ZONE: example.com
      DNSWEAVER_PDNS_DOMAINS: "*.example.com"
      DNSWEAVER_PDNS_RECORD_TYPE: A
      DNSWEAVER_PDNS_TARGET: 192.0.2.100
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
    secrets:
      - pdns_api_key

secrets:
  pdns_api_key:
    file: ./secrets/pdns_api_key
```

## Set up PowerDNS

Set these in `pdns.conf`:

```ini
# The HTTP API dnsweaver reads through.
api=yes
api-key=changeme-to-a-strong-key
webserver=yes
webserver-address=0.0.0.0
webserver-port=8081
webserver-allow-from=0.0.0.0/0   # restrict to dnsweaver's source network

# The one step dnsweaver cannot do for you.
dnsupdate=yes
```

**`dnsupdate=yes` is the one manual step.** PowerDNS does not let the HTTP API change it, so
dnsweaver cannot switch it on. Set it, restart PowerDNS, and make sure TCP port 53 on the server
is reachable from dnsweaver. If it is off, dnsweaver says so at startup and writes nothing (see
[The startup check](#the-startup-check)).

## Auto-provisioning

By default dnsweaver prepares the zone for signed updates on its own, using the API key you
gave it. When it starts it:

1. looks for a TSIG key named `dnsweaver-<instance name>` (or your
   `..._DNSUPDATE_TSIG_KEY_NAME`) and creates it when it is missing;
2. adds that key to the zone's `TSIG-ALLOW-DNSUPDATE` list, keeping any key already there;
3. when the zone has no `ALLOW-DNSUPDATE-FROM` list and the server-wide `allow-dnsupdate-from`
   holds only loopback addresses (the PowerDNS default), sets the zone's list to any address. The
   key is then what limits who may update. A list you wrote is never changed.

PowerDNS accepts the source of an update when either the zone's list or the server-wide
`allow-dnsupdate-from` matches it. A custom loopback-only list works the same way as the default. If
the server-wide list includes another network, is empty or can't be read through the API, dnsweaver
leaves an empty zone list alone and logs why.
The [startup check](#the-startup-check) then shows whether dnsweaver may update. If it is refused,
add the address or network dnsweaver sends from to the zone's list, with every other source that
may update the zone:

```bash
pdnsutil set-meta example.com ALLOW-DNSUPDATE-FROM 192.0.2.10/32
```

dnsweaver does not store the key's secret. After a restart it asks PowerDNS for the key by name,
so a restart finds the same key and creates no second one. The secret is never logged.

To set all of this up yourself, set `DNSWEAVER_{NAME}_DNSUPDATE_AUTOPROVISION=false` and provide
`DNSWEAVER_{NAME}_DNSUPDATE_TSIG_KEY_NAME` and `DNSWEAVER_{NAME}_DNSUPDATE_TSIG_SECRET`. Then
create the key and the zone metadata with `pdnsutil`:

```bash
pdnsutil generate-tsig-key dnsweaver hmac-sha256
pdnsutil set-meta example.com TSIG-ALLOW-DNSUPDATE dnsweaver
pdnsutil set-meta example.com ALLOW-DNSUPDATE-FROM 192.0.2.10/32    # the address dnsweaver sends from
```

You can skip the last command when the server-wide `allow-dnsupdate-from` already admits
dnsweaver.

With auto-provisioning off, dnsweaver makes no change to keys or zone metadata. It only reads
them to tell you what is missing. A zone without a source list is not an error on its own: the
signed test write shows whether PowerDNS admits dnsweaver.

## The startup check

With `DNSWEAVER_DRY_RUN=true`, dnsweaver checks API access and reads the zone. It skips key
provisioning, zone policy changes and the TXT test. A successful preview leaves write access unverified.

On normal startup, each PowerDNS instance checks the signed-update path before managing records. It
adds and then removes a TXT record named `_dnsweaver-startup-check.<zone>`. Until that passes,
the instance holds workload changes and never falls back to the HTTP API. The instance retries in
the background. Check the logs for details. `/ready` shows only overall status.

Workloads cannot use this name, in upper or lower case.

Each failure names what is missing and how to fix it:

| What dnsweaver reports | Cause | Fix |
|------------------------|-------|-----|
| `PowerDNS has dnsupdate=no`, or `answered NOTIMP` | DNS UPDATE is switched off on the server. | Set `dnsupdate=yes` in `pdns.conf` and restart PowerDNS. |
| `auto-provisioning failed while ...` | The API key may not manage TSIG keys or zone metadata. | Give the API key that right, or turn auto-provisioning off and create them with `pdnsutil`. |
| `auto-provisioning is off ... and no TSIG secret is configured` | You turned it off and gave no key. | Set the key name and secret, or remove the opt-out. |
| `the zone's update metadata is missing: ...` | The zone does not list the key. Or PowerDNS refused the update, the zone has no source list and the server-wide list allows loopback only. | Run the `pdnsutil` commands the message prints. |
| `refused the update signed with key ... admits this host's address` | PowerDNS returned a verified refusal. Neither the zone's `ALLOW-DNSUPDATE-FROM` list nor the server-wide `allow-dnsupdate-from` may admit this host. | Check both lists, add dnsweaver's address to one of them, and confirm that the update server is the primary. |
| `could not verify the signed exchange with key ...` | dnsweaver could not authenticate the reply. Check for a wrong secret, an unknown key, or an update server that does not serve the zone as primary. | Check the key name and secret against `pdnsutil list-tsig-keys`. With auto-provisioning on, you can leave the secret unset and keep the key name so dnsweaver reads that key's secret from PowerDNS. Check that `DNSWEAVER_{NAME}_DNSUPDATE_SERVER` points to the primary. |
| `answered NOTAUTH ...` | The server does not accept the key or signature, or the update server is not the primary that serves the zone. | Check the key name and secret against `pdnsutil list-tsig-keys`. With auto-provisioning on, you can leave the secret unset and keep the key name so dnsweaver reads that key's secret from PowerDNS. Check that `DNSWEAVER_{NAME}_DNSUPDATE_SERVER` points to the primary. |
| `did not answer over TCP` | Port 53/TCP is closed, or the address is wrong. | Open the port or set `DNSWEAVER_{NAME}_DNSUPDATE_SERVER`. |

Once you fix the cause, the next retry passes and writing starts. dnsweaver itself needs no
restart unless you changed its own settings.

## Records you disabled

PowerDNS lets you disable a record in place. dnsweaver respects that. When any record in the
name and type it is about to write is disabled, it holds the write and logs why, for example:

```text
app.example.com A holds a record that is disabled in PowerDNS; dnsweaver leaves it disabled
and writes nothing to this name and type until the disabled record is deleted or enabled
```

It does not enable the record, does not add an enabled copy beside it, and does not claim the
name. The hold covers every write to that name and type, because a PowerDNS DNS UPDATE that
deletes one record of a set also removes the set's disabled records. Delete the disabled record,
or enable it yourself, and dnsweaver manages the name again on the next cycle.

dnsweaver reads the full zone before each write. PowerDNS 4.9.20 omits
disabled records from queries filtered by name, even if the same set also
has an active record. A paired legacy write checks the answer and
its ownership marker together. Compact storage checks each write separately.
The startup check also stops before provisioning if a disabled TXT record
shares the reserved name `_dnsweaver-startup-check` in the zone.
Large zones transfer more data on each change. The full response must fit
within the 10 MiB client limit. An incomplete response stops the write.

Pause dnsweaver while you disable records. Changing a record between the
HTTP check and the DNS update can still race with a write. Older 3.x
releases can switch a disabled record back on when writing the same value.

## Behavior Notes

- **Zone must pre-exist.** dnsweaver never creates or deletes zones. If the zone is missing,
  the instance does not start: the log tells you to create the zone, and dnsweaver retries.
- **Round-robin records are preserved.** An insert adds one record to the set, with the set's
  existing TTL, and a delete removes one record.
- **Ownership tracking.** Ownership TXT records (`_dnsweaver.<host>`) are supported. Records
  written by 3.x through the HTTP API are read and honoured as before, and 4.0 brings them to
  the newer per-record form the first time it touches the name.
  If another writer removes an ownership TXT record stored as several strings just after dnsweaver
  reads it, dnsweaver can report success without restoring that record.
- **Several dnsweaver instances.** The default key name comes from the provider name. Different
  names can produce the same key name. Set distinct `DNSUPDATE_TSIG_KEY_NAME` values if each writer
  needs its own key.
