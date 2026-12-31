# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

<!-- towncrier release notes start -->

## [4.0.0-rc.2] - 2026-12-31

### Highlights

3.x couldn't always tell a record it created from one you added yourself. In 4.0, most providers let dnsweaver check ownership before it changes or removes a record. In managed mode with ownership tracking on and adoption off, dnsweaver leaves unowned address records alone. Several providers need setup before they can add new records. `dnsweaver explain` shows which providers match a name and why. Docker `auto` now also finds standalone containers when all providers are ready at startup and can confirm new records. Before trying 4.0, run `dnsweaver config check` on 3.7.1 and read the provider warnings in its startup log. If you use Pi-hole v6 API mode or AdGuard Home, save your upgrade evidence first. [Upgrade guide](docs/upgrading/4.0.md#check-your-configuration)

Changed since 4.0.0-rc.1: PowerDNS setup now leaves an empty zone source list alone unless the server-wide `allow-dnsupdate-from` allows loopback addresses only. If you ran rc.1 with your own `allow-dnsupdate-from` in `pdns.conf`, stop rc.1 and run `pdnsutil get-meta example.com ALLOW-DNSUPDATE-FROM` for each zone. If it lists `0.0.0.0/0` and `::/0` and you didn't set that, replace the list with the addresses or networks that may update the zone. If the server-wide list already admits dnsweaver and isn't limited to loopback, you can clear the zone's list with `pdnsutil set-meta example.com ALLOW-DNSUPDATE-FROM`. PowerDNS and Technitium now reject a `DNSUPDATE_TSIG_SECRET` that isn't valid base64 before sending it to the server.

### Migration notes

**Breaking:** A provider that pairs `DOMAINS` with `EXCLUDE_DOMAINS_REGEX`, or `DOMAINS_REGEX` with `EXCLUDE_DOMAINS`, now stops startup, `--validate` and `dnsweaver explain`. 3.x ignored that exclusion and could publish the names it listed. Rewrite the exclusion in the same style as the include before you upgrade. [Upgrade guide](docs/upgrading/4.0.md#exclusions-that-3x-ignored)

**Breaking:** AdGuard Home now uses `dnsweaver-<instance ID>.txt`. Mount `/opt/adguardhome/work/userfilters` writable by dnsweaver and readable by AdGuard Home, or set `FILTER_DIR` and `FILTER_ADGUARD_DIR` for your mounts. Give writers sharing a directory distinct instance IDs and keep manual rules outside the managed file. Existing rewrites keep answering until migrated or removed. If a CNAME target resolves only through AdGuard Home's rewrites, keep the 3.7.1 configuration while saving upgrade evidence, then set `RECORD_TYPE=A` and `TARGET` to the address in 4.0. [Upgrade guide](docs/upgrading/4.0.md#adguard-home-publishes-a-filter-list)

**Breaking:** Configure a TSIG key and TCP or verified TLS for new RFC 2136 records. Without TSIG over TCP or verified TLS, dnsweaver skips new records and keeps old ones when a workload disappears. The old address can still answer. After restoring signing, check for stale addresses that lost a shared ownership marker and for warnings about the deletion limit. Ownership storage can switch a signed UDP client to TCP. Configured UDP keeps Docker `auto` on 3.x discovery. Make TCP reachable and allow DNS UPDATE checks that change no records, even with ownership tracking off or during dry runs. Allow signed lookups and replies, and give the key access to the ownership TXT and catalog names your storage mode needs. Remove `USE_TCP` and `USE_TLS` when setting `TRANSPORT`. Remove `TLS_SKIP_VERIFY=true`, its old alias `INSECURE_SKIP_VERIFY=true`, and any `TLS_CERT_FILE` or `TLS_KEY_FILE` settings. TLS trust and version settings require `TRANSPORT=tls` or the older `USE_TLS=true` setting. Use port 853 for TLS or another TLS port your server listens on. Port 53 is for ordinary DNS. Upgrade every dnsweaver writer on the zone so older writers cannot overwrite the catalog. [Upgrade guide](docs/upgrading/4.0.md#rfc-2136-record-creation)

**Breaking:** Docker `auto` now sees standalone containers alongside Swarm services on managers, and standalone containers on workers and hosts outside Swarm. If any provider is unavailable or cannot confirm new records at startup, `auto` uses 3.x discovery until restart. An active Swarm worker cannot start in that mode. Restore the provider and restart, or use a manager. Check ownership and DNS answers before switching hosts or restarting after a provider recovers. Mixed discovery can retain records from 3.x discovery after services disappear. [Upgrade guide](docs/upgrading/4.0.md#when-auto-uses-the-3x-discovery-inventory)

**Breaking:** Invalid boolean values now stop startup. All true/false environment settings accept `true`, `false`, `1`, `0`, `yes`, `no`, `on` and `off`, ignoring case and spaces around the value. In YAML boolean fields, use `true` or `false`. Replace YAML adoption values `y` and `n` with `true` and `false`. `DNSWEAVER_VALIDATE_ONLY=on` now validates and exits. `yes` and `on` now enable Technitium companion HTTPS records and RFC 2136 TCP. For dnsmasq SSH, set `SSH_STRICT_HOST_KEY_CHECKING=true` to keep requiring known hosts. `no`, `off` and `0` now allow connections without a known-hosts file. [Upgrade guide](docs/upgrading/4.0.md#settings-whose-meaning-changes)

**Breaking:** PowerDNS now writes DNS records through TSIG-signed DNS UPDATE. Set `dnsupdate=yes` in `pdns.conf`, restart PowerDNS and open TCP port 53 to the zone's primary. Set `DNSWEAVER_{NAME}_DNSUPDATE_SERVER` if its DNS address differs from the API host. Keep API rights to create and authorize a TSIG key, or set `DNSUPDATE_AUTOPROVISION=false` and supply `DNSUPDATE_TSIG_KEY_NAME` and `DNSUPDATE_TSIG_SECRET`. If you use auto-provisioning, the zone's `ALLOW-DNSUPDATE-FROM` list is empty and the server-wide `allow-dnsupdate-from` holds only loopback addresses (the default), dnsweaver allows updates on that zone from any address with an authorized signing key. To restrict the source addresses, set the zone's list to the network dnsweaver sends from before starting 4.0. If you changed the server-wide setting, make sure it or the zone's list admits dnsweaver. A failed startup check holds workload writes. A disabled record blocks writes for the same name and type. Pause dnsweaver before changing its disabled state. Existing ownership records remain valid. [Upgrade guide](docs/upgrading/4.0.md#powerdns-writes-as-dns-update)

**Breaking:** Stop the 3.x writer and back up `dnsweaver.conf` or `custom.list`. 4.0 uses `dnsweaver-<instance ID>.conf` in `CONFIG_DIR`. If `CONFIG_FILE` names the old file, change it. Preserve manual records, remove stale entries and check all included files for duplicate aliases before starting the resolver. Give writers sharing a directory distinct instance IDs. For Pi-hole, add a `conf-file` entry to the dnsmasq configuration FTL reads, for example `conf-file=/etc/pihole/dnsweaver-default.conf`. Use the path Pi-hole sees. Make sure the file exists before enabling the include. For SSH, install util-linux or BusyBox `flock` and check SFTP support for `posix-rename@openssh.com`. Set a repeatable `RELOAD_COMMAND` and verify DNS answers. SIGHUP alone leaves dnsmasq configuration unchanged. [Upgrade guide](docs/upgrading/4.0.md#dnsmasq-and-pi-hole-file-mode-write-a-file-of-their-own)

**Breaking:** Technitium now writes DNS records through TSIG-signed DNS UPDATE. Open TCP port 53 and point `URL` and `DNSUPDATE_SERVER` at the Primary. Allow the API token to change settings and zone options, or set `DNSUPDATE_AUTOPROVISION=false` and supply `DNSUPDATE_TSIG_KEY_NAME` and `DNSUPDATE_TSIG_SECRET`. Add dnsweaver to the query rate limit bypass list if it writes many records. If updates are set to Deny and no other key has a policy row, dnsweaver can switch them to Allow and add its own policy. A failed startup check holds workload writes. Disabled records stay disabled. A TTL change affects all records of the same name and type. Existing ownership TXT and companion HTTPS records remain valid. [Upgrade guide](docs/upgrading/4.0.md#technitium-writes-as-dns-update)

**Breaking:** Upgrade your webhook receiver before starting 4.0. With protocol 1, dnsweaver won't add new workload records or remove old ones when a workload disappears. DNS can still point to an old address. A TXT marker that names only the hostname can't prove who added an A, AAAA, CNAME or SRV record. With ownership tracking on, dnsweaver keeps records without individual proof and warns about them, even when you enable adoption or use authoritative mode. Check these records against your workload inventory when upgrading from 3.x or turning tracking back on. Remove a retained record by hand only after confirming it's stale and no other writer needs it. Keep accepting requests from 3.x while you upgrade. Run `dnsweaver webhook conformance` against a test receiver because it writes test records. Restart dnsweaver after upgrading the receiver. A failed startup check holds workload changes while dnsweaver retries. [Upgrade guide](docs/upgrading/4.0.md#webhook-receivers-can-prove-which-records-dnsweaver-inserted)

**Breaking:** With Traefik file discovery on, a malformed glob in `DNSWEAVER_SOURCE_TRAEFIK_FILE_PATTERN` or `file_discovery.pattern` now stops startup and `--validate`. 3.x skipped it without a message and could miss routers. [Upgrade guide](docs/upgrading/4.0.md#malformed-traefik-file-patterns)

**Breaking:** `dnsweaver --validate` and `DNSWEAVER_VALIDATE_ONLY=true` now reject unknown provider types, missing required settings and unsupported RFC 2136 TSIG algorithms. Fix or remove invalid providers before upgrading a service that validates before startup. Without validation, failed providers can be retried while others run, but Pi-hole auto detection can delay all providers and a failed provider at startup can prevent a Docker `auto` Swarm worker from starting. Remove duplicate TSIG key names, secrets or algorithms whose YAML keys differ only in case. [Upgrade guide](docs/upgrading/4.0.md#typos-become-startup-errors)

A dry run with PowerDNS, Technitium or a protocol 2 webhook skips the startup write checks. Its preview can omit new records, changes of record type and CNAME target changes. Docker `auto` also uses 3.x discovery in that dry run. A Swarm manager sees services only, and a worker cannot start. Check standalone containers, their labels and the existing DNS answers before enabling writes.

After a restart, dnsweaver recognizes the A, AAAA and CNAME rows it marked in Pi-hole v6. Normal cleanup leaves unmarked rows alone.

Keep each provider's absolute, persistent `STATE_DIR` and 3.7.1 evidence, or follow the guide to review and import old Pi-hole v6 API rows and AdGuard Home rewrites if you skipped 3.7.1. Verify every candidate. If the list includes a record you want to keep managing yourself, leave `UPGRADE_WRITERS_PAUSED` unset and keep the evidence file unchanged and in place. Enabling migration lets dnsweaver take over every eligible record on the list. Keep the same URL, zone and instance ID setting. If you accept the list, pause other writers, set `UPGRADE_WRITERS_PAUSED=true` and set `UPGRADE_DNS_ADDRESS` to the serving resolver's `host:port`. Match explicit Pi-hole CNAME TTLs. Run a complete reconciliation with writes and removals enabled. Pi-hole CNAME replacement can briefly interrupt DNS. Check `dnsweaver upgrade status` and logs before resuming writers. Keep evidence and backups, then unset `UPGRADE_WRITERS_PAUSED`. [Upgrade guide](docs/upgrading/4.0.md#save-upgrade-evidence)

OPNsense and pfSense now mark host overrides with `dnsweaver:v2|<instance ID>|<provider name>` and recognize them after a restart. Both still accept the exact 3.x description `dnsweaver:<provider name>`. If two processes on one firewall share that provider name, stop both, give them different instance IDs and mark every old row for its owner before starting 4.0. Otherwise either process can remove the other's rows. OPNsense deletes by UUID and updates eligible old descriptions. pfSense rewrites rows by host, domain and owner. Check annotated markers and provider names before upgrading. [Upgrade guide](docs/upgrading/4.0.md#firewall-pi-hole-api-unifi-and-ovhcloud-rows-are-marked-with-the-instance)

On RFC 2136 and PowerDNS, dnsweaver no longer writes a TXT value with a backslash, which 3.x could store without it. Declare the text as clients should see it, such as `v=DKIM1; k=rsa` and not `v=DKIM1\; k=rsa`, and do so before you upgrade. While the ownership record of such a value from 3.x exists, dnsweaver changes no TXT record at that name. [Upgrade guide](docs/upgrading/4.0.md#txt-values-with-a-backslash)

Set `DNSWEAVER_{NAME}_STATE_DIR` to an absolute directory on persistent storage before upgrading OVHcloud. Without it, dnsweaver holds new workload records. It saves new record IDs and checks the ID and record before deletion. Existing 3.x ownership TXT records still work. Identical records can prevent cleanup, and a lost creation reply can leave a record unowned. Use valid UTF-8 for TXT values and remove surrounding double quotes. This support has not been tested against a live OVHcloud zone.

Set `DNSWEAVER_{NAME}_STATE_DIR` to an absolute directory on persistent storage before upgrading UniFi. Without it, dnsweaver holds new workload records. It saves the policy IDs it creates and checks the name, type and value before deletion. Existing 3.x ownership TXT records still work. Identical policies can prevent cleanup, and a lost creation reply can leave a policy unowned. TXT values must be valid UTF-8. An earlier 4.0 build passed its trial on a real UniFi OS Server with Network 10.6.109. The changes since then, including SRV and TXT records, have run against a simulated API only. Try 4.0 on a test site first.

`ADOPT_EXISTING` no longer lets dnsweaver replace a record that the provider identifies as someone else's. This affects AdGuard Home, dnsmasq, OPNsense, OVHcloud, pfSense, Pi-hole, UniFi, Cloudflare in comment mode and protocol 2 webhooks. Before removing a conflicting record yourself, verify its owner and check that the provider can create the replacement. Check the DNS answer after the next writable reconciliation.

### Added

- Amazon Route 53 can manage simple A, AAAA and CNAME records in one hosted zone. Set `ZONE`, `ZONE_ID` and a stable `DNSWEAVER_INSTANCE_ID`. Use managed mode with ownership tracking enabled, legacy TXT storage and adoption disabled. Keep every writer on the zone on legacy storage. This provider has been tested against a simulated API only. Try it in a disposable zone first.
- Cloudflare can use the comment `dnsweaver-owner=v1 instance=<instance ID>` as proof of ownership in place of ownership TXT records. Set `DNSWEAVER_{NAME}_OWNERSHIP_MARKER=comment` and an instance ID, and keep ownership tracking on. This saves records in zones with a low limit, such as the 200 on newer Free zones. The default stays `txt`. dnsweaver moves ownership when you change the setting and the existing record can be migrated. Change it back to `txt` and check that the move finished before returning to 3.x. See [keeping ownership in record comments](docs/providers/cloudflare.md#keeping-ownership-in-record-comments).
- Preview which old Docker ownership records match the current workload and DNS answer without changing DNS. You can then bind one verified record at a time. Binding requires one configured RFC 2136 provider, a static target, ownership tracking with legacy storage, writes enabled and TSIG over TCP or certificate-verified TLS. dnsweaver checks the records before the change and reads them back afterward. [Upgrade guide](docs/upgrading/4.0.md#bind-one-inspected-legacy-marker)
- Run `dnsweaver explain app.example.com` to see which provider instances match a hostname and why. Use `--json` for structured output. The command works offline.
- Run `dnsweaver upgrade producers` to see which warning versions your build accepts for automatic migration, without loading configuration or contacting a DNS provider.
- Set `DNSWEAVER_{NAME}_REQUIRE_SELECTION=true` to require workloads to name a provider before publishing there. Enabling it keeps existing answers for matching unlabelled workloads. Select another instance to move a record.
- The RFC 2136 provider can send queries and signed updates over DNS over TLS. See the [RFC 2136 migration steps](docs/upgrading/4.0.md#rfc-2136-record-creation) before enabling TLS.
- Webhook protocol 2 lets a receiver tell dnsweaver which records it created and still owns after a restart. The receiver advertises support through `GET /capabilities`, passes a startup write check and lists owned records through `GET /owned`. Each write carries an `Idempotency-Key`. On creation, return `201` for a new record, `200` for a successful earlier attempt with the same key and `409` for an existing record. dnsweaver also treats `204` as an existing record. Check the record yourself if every retry fails. A queued Sophos WAF change cannot confirm a DNS write. See the [webhook guide](docs/providers/webhook.md#protocol-2-proving-which-records-dnsweaver-inserted).
- When setting an instance ID for the first time, enable `DNSWEAVER_CLAIM_UNTAGGED_RECORDS` to keep ownership of eligible DNS answers with matching TXT ownership records. Turn the setting off once the takeover log reports completion. Markers for workloads that are already gone stay in place and appear in the takeover log. In Docker `auto` mode, unverified Docker ownership markers written by 3.x stay too; the [upgrade guide](docs/upgrading/4.0.md#setting-an-instance-id-for-the-first-time) explains why.
- `dnsweaver_records_unowned` counts, for each provider, the records your workloads want that already exist but that dnsweaver can't show it owns. It needs ownership tracking, in managed or additive mode.

### Changed

- **Breaking:** Cloudflare and OVHcloud now check the effective instance `TTL`, including inherited values. Replace Cloudflare values of `2` to `59` seconds that older builds accepted by mistake with `1` (automatic) or at least `60` seconds. Use at least `60` seconds for OVHcloud instances.
- Cloudflare now distinguishes a new record from an existing one and can recognize a successful creation after a lost reply. In the default TXT ownership mode, dnsweaver can add or remove an answer with its ownership record in one batch. It can also change a CNAME target and move its ownership record together when the old claim is exact and the new target has no claim. These batches require ownership tracking, legacy storage and `DNSWEAVER_INSTANCE_ID`. An interrupted change that needs separate writes can require [ownership repair](docs/providers/cloudflare.md#how-dnsweaver-tracks-the-records-it-creates).
- RFC 2136, PowerDNS and Technitium can add an answer and its ownership TXT record in one TSIG-signed update over TCP when ownership tracking, legacy storage and `DNSWEAVER_INSTANCE_ID` are enabled. RFC 2136 can send it over verified TLS instead. dnsweaver can also remove an answer and its exact ownership record together. It checks the result when a reply is lost and leaves the answer in place if it finds a competing claim during removal. Send updates and verification requests to the same primary server.
- dnsmasq and Pi-hole file mode remember which records they manage after a restart. dnsweaver can replace an owned alias target and remove records whose workloads have gone. It locks the file and checks its contents before replacing it. If the SSH connection fails, the next attempt reads the file again under a new lock. After a failed reload, dnsweaver holds further writes and retries activation on a complete writable reconciliation, even when the file needs no changes.

### Removed

- **Breaking:** Pi-hole API mode requires v6. Upgrade Pi-hole or switch to file mode. `API_VERSION=v5` fails configuration validation in API mode. With `API_VERSION=auto`, all providers wait for Pi-hole version detection before their startup checks run. A confirmed v5 server stops startup. Set `API_VERSION=v6` to skip detection if you have verified the server version.

### Fixed

- A PowerDNS error no longer repeats the API key when the server or a proxy sends it back.
- A damaged ownership TXT record now stops dnsweaver from removing records at that name. Before, one that named the same `DNSWEAVER_INSTANCE_ID` could be ignored, and one that was cut off could count as an old record for the whole name.
- A failed Pi-hole sign-in no longer logs the password when the server's answer repeats it.
- A malformed provider or Caddy URL is no longer repeated in the error message, because it can hold a password.
- A webhook instance now logs a warning when `RETRIES`, `RETRY_DELAY` or `TIMEOUT` cannot be read, for example a delay without a unit. It used the default without saying so.
- After a Docker reconnect, a failed workload listing gets up to three retries even when polling is off. DNSweaver waits for the initial dynamic targets before the first scan.
- An incomplete Proxmox or Incus guest inventory preserves existing DNS records and pauses DNS creates, updates, and cleanup for every source in the same dnsweaver instance for that reconciliation cycle. Proxmox skips runtime status checks for guests with a known node outside the configured node filter. The error identifies the Proxmox node and guest ID or the Incus project, instance, and cluster member when available. Proxmox also preserves records when guest configuration is missing or a running container's live interface lookup fails. If the server returns HTTP 501, dnsweaver uses the configured addresses alone.
  An IPv6-only Proxmox source uses an LXC container's configured static IPv6 address without reading its live interfaces.
- An old ownership record that covers a whole name now stays until every wanted record at that name has its own. Before, a failed change to one record could leave another record there without an owner, and dnsweaver no longer updated or removed it.
- An ordinary wildcard TXT record such as `*.example.com TXT "v=spf1 -all"` no longer prevents every change on an RFC 2136 instance. A wildcard that looks like an old ownership record for a TXT value containing a backslash can still prevent TXT and CNAME changes at the affected name.
- Before changing ownership storage outside Docker auto mode, dnsweaver checks that the ownership TXT records exist at their exact names. If it cannot verify them, it pauses writes on that provider.
- Before claiming a newly created record, including in Docker auto mode, dnsweaver now requires the provider to confirm that it inserted the record. This protects manual records that were missing from the provider's list. dnsweaver holds creates and replacements that the provider cannot confirm. If a create returns without that proof, dnsweaver reports it. Check the record and its ownership TXT record before you retry or adopt it.
- Before removing an answer to change its type or replace a CNAME, dnsweaver checks whether it can create the replacement. AdGuard Home also checks the new target first. If the replacement fails, dnsweaver tries to restore the previous answer and its ownership, reports any result it cannot confirm and leaves an answer added by another writer alone.
- Cloudflare instances using `ZONE` and `ZONE_ID` for the same zone now recognize each other's records. Configure both instances to use the same ownership mode and the same `REQUIRE_SELECTION` setting. dnsweaver retries a failed zone lookup and no longer selects the parent zone when that lookup fails.
- Companion HTTPS records on Technitium 15.6 are recognized again. That version lists the self target `.` of an HTTPS record as an empty value, so dnsweaver took its own companions for custom records and never repaired or removed them. Both forms now count.
- DNSweaver reports an inventory error when OVH, Technitium, or AdGuard Home returns an incomplete record. It also rejects OVH record details that disagree with the requested ID or the filters used to list the record. OVH subdomain lookups still select the exact DNS owner when the API filter returns other matching names.
- Each failed record write is logged with its provider, record and reason. A held change, and an existing record dnsweaver does not own, are logged when they first appear. Earlier versions counted these in the reconciliation summary without saying which record or why. Held-write warnings name the provider, hostname, record type and reason. When address discovery holds the whole name, the type is shown as `all`. Repeats appear at debug level. Diagnostics for older TXT claims with a backslash name the owner and ownership record, and their error text leaves out the TXT value.
- Fixed a race that could leave a DNS record behind when two dnsweaver instances released their claims at the same time.
- Honor `dnsweaver.dev/provider` when both Kubernetes sources discover the same simple hostname on one resource. Source order no longer changes where that duplicate routes. Before upgrading, inventory existing answers and ownership markers and review a dry run. Orphan cleanup can retire a previously owned record and marker on the other provider once DNSweaver verifies the intended destination.
- OPNsense and pfSense now reject incomplete or contradictory host override inventories before reconciling records. Confirmed empty inventories still work.
- OVH listings no longer fail when someone removes a record while dnsweaver reads the zone.
- On UniFi, pfSense and OPNsense, dnsweaver no longer treats a record as deleted when the provider answers a listing with "not found". The delete now fails and is tried again. On pfSense and OPNsense, a delete is also reported as failed when the resolver reload after it is answered with "not found", or when pfSense cannot write back the addresses that stay.
- Pi-hole and OVHcloud now report invalid inventory arrays as errors. Pi-hole rejects null entries in host and CNAME lists, and OVHcloud rejects a null list or null record ID. Empty arrays still report no records.
- Pi-hole now logs a startup warning when `ZONE` is set in API mode. Use `DOMAINS` or `DOMAINS_REGEX` to select names.
- Pi-hole v6 now keeps ownership when the API does not confirm deletion of a host record, so the next reconciliation checks the record again.
- PowerDNS record listing now reports malformed active records as an error. Before changing a record set, dnsweaver also checks that it can read the existing records in that set.
- RFC 2136 now writes workload TXT values longer than 255 bytes and recognizes values containing quotes or non-ASCII characters. dnsweaver can remove a TXT value even when the server splits it into strings differently.
- RFC 2136 providers can read legacy catalogs with consecutive chunks and treat hostnames found in multiple verified chunks as one member each. When dnsweaver removes such a hostname, it clears the copies in one conditional update and keeps the remaining chunks reachable. It refuses this removal if the update and its prerequisites cannot fit in one DNS message or a gap may hide later chunks.
- RFC 2136: two dnsweaver instances that share a zone no longer drop each other's entries from the shared hostname catalog when they add or remove hostnames at the same time. Every instance on the zone needs this version; an older one can still overwrite the catalog.
- Report an unknown outcome when a DNS UPDATE receives a truncated reply and avoid resending it over TCP. Report unusable replies to ordinary and conditional DNS changes, including ownership catalog updates, as unknown. Clarify how PowerDNS reports refusals and replies that cannot be verified.
- Require authenticated replies to RFC 2136 updates sent with a TSIG key, including catalog changes and ownership checks. When a sent change has no authenticated acknowledgement, DNSweaver treats its outcome as unknown and does not resend the update.
- Return an error and discard collected records when a DNS zone transfer is refused, interrupted, or incomplete. Canceling the transfer closes its connection.
- Technitium and AdGuard Home now report incomplete record lists as errors. An empty array still means there are no matching records. Technitium also refuses to change a record when it cannot read the existing records for that name.
- The Helm chart writes `config.kubernetes.namespaces` as the YAML list dnsweaver expects. Before, any namespace filter set there stopped startup. A list and a comma-separated string both work.
- The Helm chart's `existingSecret` value now loads the named Secret into the container environment. Earlier charts ignored it. Name each key after its setting, such as `DNSWEAVER_INTERNAL_TOKEN`. If you set `existingSecret` before, check that the Secret exists and which keys it holds before upgrading.
- The UniFi provider now reads a DNS policy again before updating it. If the name, type or value changed after dnsweaver listed it, dnsweaver reports a conflict and leaves the policy alone. A TTL-only edit does not trigger this check.
- The webhook provider now rejects null inventories and incomplete records. Failed inventory reads return an error without supplying partial data for reconciliation.
- When a dnsmasq `RELOAD_COMMAND` fails over SSH, the log now gives its real exit code. It always said 1 before.
- When an OPNsense resolver reload fails because the firewall is unavailable or does not answer, dnsweaver reports the failure and retries on later reconciliations. When pfSense refuses a reload with HTTP 503, dnsweaver reports the write with an error and retries the reload on each complete reconciliation that permits writes.
- When an instance cannot start, dnsweaver holds removals and replacements on [instances that can share its records](docs/configuration/multi-instance.md#require-a-workload-to-select-the-public-provider). Other instances can still reconcile, with [Pi-hole automatic API version detection](docs/upgrading/4.0.md#pi-hole-v5-api-mode-is-removed) as the startup exception. When a workload moves to a provider that hasn't started, dnsweaver keeps the old record until the new provider has it. If the workload also changes the record's type or value, dnsweaver can replace the old record while other workloads still use that name.
- When two instances of one backend are routed records of the same name and type, `ADOPT_EXISTING` is now read from the instance that each record is routed to. Before, the first instance decided for both.
- Within one dnsweaver process, instances of the same provider type that reach the same server in the same way now protect each other's records across overlapping `ZONE` filters, including equivalent names such as `example.com` and `example.com.`. If the instances request different CNAME targets, or a CNAME and an address at the same name, dnsweaver reports the conflict and keeps the existing records.
- dnsmasq now distinguishes a new entry from an existing directive and compares the complete line. An address ending in .100 no longer prevents adding .10.
- dnsmasq over SSH now asks the server for a key type that is in your `known_hosts` file. A file with only the Ed25519 key, as the setup guide creates it, used to fail with a key mismatch when the server also had an ECDSA or RSA key.
- dnsweaver now ignores upper and lower case when it compares a hostname with a provider's zone. A workload can no longer use a hostname that dnsweaver or a provider keeps for its own records.
- dnsweaver now reads every alias in a Pi-hole v6 CNAME row, along with its target and TTL. Cleanup leaves multi-alias rows alone and reports failed deletions.
- dnsweaver now retries failed OVH zone refreshes during any writable full reconciliation where it can read OVH and writes to OVH are allowed. Retries continue during incomplete discovery or conflicting hostname settings, even when there are no new DNS changes. Configure `STATE_DIR` to keep pending refreshes across restarts.

### Security

- The webhook provider now removes its configured credentials and control characters from a receiver's error text before the text reaches the log, and cuts long text short. Before, a receiver or proxy that echoed the authentication header back could put the credential in the log. A password in the webhook URL also no longer appears in the debug log or in the duplicate-provider warning.


## [4.0.0-rc.1] - 2026-12-31

### Highlights

3.x couldn't always tell a record it created from one you added yourself. In 4.0, most providers let dnsweaver check ownership before it changes or removes a record. In managed mode with ownership tracking on and adoption off, dnsweaver leaves unowned address records alone. Several providers need setup before they can add new records. `dnsweaver explain` shows which providers match a name and why. Docker `auto` now also finds standalone containers when all providers are ready at startup and can confirm new records. Before trying 4.0, run `dnsweaver config check` on 3.7.1 and read the provider warnings in its startup log. If you use Pi-hole v6 API mode or AdGuard Home, save your upgrade evidence first. [Upgrade guide](docs/upgrading/4.0.md#check-your-configuration)

### Migration notes

**Breaking:** A provider that pairs `DOMAINS` with `EXCLUDE_DOMAINS_REGEX`, or `DOMAINS_REGEX` with `EXCLUDE_DOMAINS`, now stops startup, `--validate` and `dnsweaver explain`. 3.x ignored that exclusion and could publish the names it listed. Rewrite the exclusion in the same style as the include before you upgrade. [Upgrade guide](docs/upgrading/4.0.md#exclusions-that-3x-ignored)

**Breaking:** AdGuard Home now uses `dnsweaver-<instance ID>.txt`. Mount `/opt/adguardhome/work/userfilters` writable by dnsweaver and readable by AdGuard Home, or set `FILTER_DIR` and `FILTER_ADGUARD_DIR` for your mounts. Give writers sharing a directory distinct instance IDs and keep manual rules outside the managed file. Existing rewrites keep answering until migrated or removed. If a CNAME target resolves only through AdGuard Home's rewrites, keep the 3.7.1 configuration while saving upgrade evidence, then set `RECORD_TYPE=A` and `TARGET` to the address in 4.0. [Upgrade guide](docs/upgrading/4.0.md#adguard-home-publishes-a-filter-list)

**Breaking:** Configure a TSIG key and TCP or verified TLS for new RFC 2136 records. Without TSIG over TCP or verified TLS, dnsweaver skips new records and keeps old ones when a workload disappears. The old address can still answer. After restoring signing, check for stale addresses that lost a shared ownership marker and for warnings about the deletion limit. Ownership storage can switch a signed UDP client to TCP. Configured UDP keeps Docker `auto` on 3.x discovery. Make TCP reachable and allow DNS UPDATE checks that change no records, even with ownership tracking off or during dry runs. Allow signed lookups and replies, and give the key access to the ownership TXT and catalog names your storage mode needs. Remove `USE_TCP` and `USE_TLS` when setting `TRANSPORT`. Remove `TLS_SKIP_VERIFY=true`, its old alias `INSECURE_SKIP_VERIFY=true`, and any `TLS_CERT_FILE` or `TLS_KEY_FILE` settings. TLS trust and version settings require `TRANSPORT=tls` or the older `USE_TLS=true` setting. Use port 853 for TLS or another TLS port your server listens on. Port 53 is for ordinary DNS. Upgrade every dnsweaver writer on the zone so older writers cannot overwrite the catalog. [Upgrade guide](docs/upgrading/4.0.md#rfc-2136-record-creation)

**Breaking:** Docker `auto` now sees standalone containers alongside Swarm services on managers, and standalone containers on workers and hosts outside Swarm. If any provider is unavailable or cannot confirm new records at startup, `auto` uses 3.x discovery until restart. An active Swarm worker cannot start in that mode. Restore the provider and restart, or use a manager. Check ownership and DNS answers before switching hosts or restarting after a provider recovers. Mixed discovery can retain records from 3.x discovery after services disappear. [Upgrade guide](docs/upgrading/4.0.md#when-auto-uses-the-3x-discovery-inventory)

**Breaking:** Invalid boolean values now stop startup. All true/false environment settings accept `true`, `false`, `1`, `0`, `yes`, `no`, `on` and `off`, ignoring case and spaces around the value. In YAML boolean fields, use `true` or `false`. Replace YAML adoption values `y` and `n` with `true` and `false`. `DNSWEAVER_VALIDATE_ONLY=on` now validates and exits. `yes` and `on` now enable Technitium companion HTTPS records and RFC 2136 TCP. For dnsmasq SSH, set `SSH_STRICT_HOST_KEY_CHECKING=true` to keep requiring known hosts. `no`, `off` and `0` now allow connections without a known-hosts file. [Upgrade guide](docs/upgrading/4.0.md#settings-whose-meaning-changes)

**Breaking:** PowerDNS now writes DNS records through TSIG-signed DNS UPDATE. Set `dnsupdate=yes` in `pdns.conf`, restart PowerDNS and open TCP port 53 to the zone's primary. Set `DNSWEAVER_{NAME}_DNSUPDATE_SERVER` if its DNS address differs from the API host. Keep API rights to create and authorize a TSIG key, or set `DNSUPDATE_AUTOPROVISION=false` and supply `DNSUPDATE_TSIG_KEY_NAME` and `DNSUPDATE_TSIG_SECRET`. If you use auto-provisioning and the zone's `ALLOW-DNSUPDATE-FROM` list is empty, dnsweaver allows updates from any address with an authorized signing key. To restrict the source addresses, set the list to the network dnsweaver sends from before starting 4.0. A failed startup check holds workload writes. A disabled record blocks writes for the same name and type. Pause dnsweaver before changing its disabled state. Existing ownership records remain valid. [Upgrade guide](docs/upgrading/4.0.md#powerdns-writes-as-dns-update)

**Breaking:** Stop the 3.x writer and back up `dnsweaver.conf` or `custom.list`. 4.0 uses `dnsweaver-<instance ID>.conf` in `CONFIG_DIR`. If `CONFIG_FILE` names the old file, change it. Preserve manual records, remove stale entries and check all included files for duplicate aliases before starting the resolver. Give writers sharing a directory distinct instance IDs. For Pi-hole, add a `conf-file` entry to the dnsmasq configuration FTL reads, for example `conf-file=/etc/pihole/dnsweaver-default.conf`. Use the path Pi-hole sees. Make sure the file exists before enabling the include. For SSH, install util-linux or BusyBox `flock` and check SFTP support for `posix-rename@openssh.com`. Set a repeatable `RELOAD_COMMAND` and verify DNS answers. SIGHUP alone leaves dnsmasq configuration unchanged. [Upgrade guide](docs/upgrading/4.0.md#dnsmasq-and-pi-hole-file-mode-write-a-file-of-their-own)

**Breaking:** Technitium now writes DNS records through TSIG-signed DNS UPDATE. Open TCP port 53 and point `URL` and `DNSUPDATE_SERVER` at the Primary. Allow the API token to change settings and zone options, or set `DNSUPDATE_AUTOPROVISION=false` and supply `DNSUPDATE_TSIG_KEY_NAME` and `DNSUPDATE_TSIG_SECRET`. Add dnsweaver to the query rate limit bypass list if it writes many records. If updates are set to Deny and no other key has a policy row, dnsweaver can switch them to Allow and add its own policy. A failed startup check holds workload writes. Disabled records stay disabled. A TTL change affects all records of the same name and type. Existing ownership TXT and companion HTTPS records remain valid. [Upgrade guide](docs/upgrading/4.0.md#technitium-writes-as-dns-update)

**Breaking:** Upgrade your webhook receiver before starting 4.0. With protocol 1, dnsweaver won't add new workload records or remove old ones when a workload disappears. DNS can still point to an old address. A TXT marker that names only the hostname can't prove who added an A, AAAA, CNAME or SRV record. With ownership tracking on, dnsweaver keeps records without individual proof and warns about them, even when you enable adoption or use authoritative mode. Check these records against your workload inventory when upgrading from 3.x or turning tracking back on. Remove a retained record by hand only after confirming it's stale and no other writer needs it. Keep accepting requests from 3.x while you upgrade. Run `dnsweaver webhook conformance` against a test receiver because it writes test records. Restart dnsweaver after upgrading the receiver. A failed startup check holds workload changes while dnsweaver retries. [Upgrade guide](docs/upgrading/4.0.md#webhook-receivers-can-prove-which-records-dnsweaver-inserted)

**Breaking:** With Traefik file discovery on, a malformed glob in `DNSWEAVER_SOURCE_TRAEFIK_FILE_PATTERN` or `file_discovery.pattern` now stops startup and `--validate`. 3.x skipped it without a message and could miss routers. [Upgrade guide](docs/upgrading/4.0.md#malformed-traefik-file-patterns)

**Breaking:** `dnsweaver --validate` and `DNSWEAVER_VALIDATE_ONLY=true` now reject unknown provider types, missing required settings and unsupported RFC 2136 TSIG algorithms. Fix or remove invalid providers before upgrading a service that validates before startup. Without validation, failed providers can be retried while others run, but Pi-hole auto detection can delay all providers and a failed provider at startup can prevent a Docker `auto` Swarm worker from starting. Remove duplicate TSIG key names, secrets or algorithms whose YAML keys differ only in case. [Upgrade guide](docs/upgrading/4.0.md#typos-become-startup-errors)

A dry run with PowerDNS, Technitium or a protocol 2 webhook skips the startup write checks. Its preview can omit new records, changes of record type and CNAME target changes. Docker `auto` also uses 3.x discovery in that dry run. A Swarm manager sees services only, and a worker cannot start. Check standalone containers, their labels and the existing DNS answers before enabling writes.

After a restart, dnsweaver recognizes the A, AAAA and CNAME rows it marked in Pi-hole v6. Normal cleanup leaves unmarked rows alone.

Keep each provider's absolute, persistent `STATE_DIR` and 3.7.1 evidence, or follow the guide to review and import old Pi-hole v6 API rows and AdGuard Home rewrites if you skipped 3.7.1. Verify every candidate. If the list includes a record you want to keep managing yourself, leave `UPGRADE_WRITERS_PAUSED` unset and keep the evidence file unchanged and in place. Enabling migration lets dnsweaver take over every eligible record on the list. Keep the same URL, zone and instance ID setting. If you accept the list, pause other writers, set `UPGRADE_WRITERS_PAUSED=true` and set `UPGRADE_DNS_ADDRESS` to the serving resolver's `host:port`. Match explicit Pi-hole CNAME TTLs. Run a complete reconciliation with writes and removals enabled. Pi-hole CNAME replacement can briefly interrupt DNS. Check `dnsweaver upgrade status` and logs before resuming writers. Keep evidence and backups, then unset `UPGRADE_WRITERS_PAUSED`. [Upgrade guide](docs/upgrading/4.0.md#save-upgrade-evidence)

OPNsense and pfSense now mark host overrides with `dnsweaver:v2|<instance ID>|<provider name>` and recognize them after a restart. Both still accept the exact 3.x description `dnsweaver:<provider name>`. If two processes on one firewall share that provider name, stop both, give them different instance IDs and mark every old row for its owner before starting 4.0. Otherwise either process can remove the other's rows. OPNsense deletes by UUID and updates eligible old descriptions. pfSense rewrites rows by host, domain and owner. Check annotated markers and provider names before upgrading. [Upgrade guide](docs/upgrading/4.0.md#firewall-pi-hole-api-unifi-and-ovhcloud-rows-are-marked-with-the-instance)

On RFC 2136 and PowerDNS, dnsweaver no longer writes a TXT value with a backslash, which 3.x could store without it. Declare the text as clients should see it, such as `v=DKIM1; k=rsa` and not `v=DKIM1\; k=rsa`, and do so before you upgrade. While the ownership record of such a value from 3.x exists, dnsweaver changes no TXT record at that name. [Upgrade guide](docs/upgrading/4.0.md#txt-values-with-a-backslash)

Set `DNSWEAVER_{NAME}_STATE_DIR` to an absolute directory on persistent storage before upgrading OVHcloud. Without it, dnsweaver holds new workload records. It saves new record IDs and checks the ID and record before deletion. Existing 3.x ownership TXT records still work. Identical records can prevent cleanup, and a lost creation reply can leave a record unowned. Use valid UTF-8 for TXT values and remove surrounding double quotes. This support has not been tested against a live OVHcloud zone.

Set `DNSWEAVER_{NAME}_STATE_DIR` to an absolute directory on persistent storage before upgrading UniFi. Without it, dnsweaver holds new workload records. It saves the policy IDs it creates and checks the name, type and value before deletion. Existing 3.x ownership TXT records still work. Identical policies can prevent cleanup, and a lost creation reply can leave a policy unowned. TXT values must be valid UTF-8. An earlier 4.0 build passed its trial on a real UniFi OS Server with Network 10.6.109. The changes since then, including SRV and TXT records, have run against a simulated API only. Try 4.0 on a test site first.

`ADOPT_EXISTING` no longer lets dnsweaver replace a record that the provider identifies as someone else's. This affects AdGuard Home, dnsmasq, OPNsense, OVHcloud, pfSense, Pi-hole, UniFi, Cloudflare in comment mode and protocol 2 webhooks. Before removing a conflicting record yourself, verify its owner and check that the provider can create the replacement. Check the DNS answer after the next writable reconciliation.

### Added

- Amazon Route 53 can manage simple A, AAAA and CNAME records in one hosted zone. Set `ZONE`, `ZONE_ID` and a stable `DNSWEAVER_INSTANCE_ID`. Use managed mode with ownership tracking enabled, legacy TXT storage and adoption disabled. Keep every writer on the zone on legacy storage. This provider has been tested against a simulated API only. Try it in a disposable zone first.
- Cloudflare can use the comment `dnsweaver-owner=v1 instance=<instance ID>` as proof of ownership in place of ownership TXT records. Set `DNSWEAVER_{NAME}_OWNERSHIP_MARKER=comment` and an instance ID, and keep ownership tracking on. This saves records in zones with a low limit, such as the 200 on newer Free zones. The default stays `txt`. dnsweaver moves ownership when you change the setting and the existing record can be migrated. Change it back to `txt` and check that the move finished before returning to 3.x. See [keeping ownership in record comments](docs/providers/cloudflare.md#keeping-ownership-in-record-comments).
- Preview which old Docker ownership records match the current workload and DNS answer without changing DNS. You can then bind one verified record at a time. Binding requires one configured RFC 2136 provider, a static target, ownership tracking with legacy storage, writes enabled and TSIG over TCP or certificate-verified TLS. dnsweaver checks the records before the change and reads them back afterward. [Upgrade guide](docs/upgrading/4.0.md#bind-one-inspected-legacy-marker)
- Run `dnsweaver explain app.example.com` to see which provider instances match a hostname and why. Use `--json` for structured output. The command works offline.
- Run `dnsweaver upgrade producers` to see which warning versions your build accepts for automatic migration, without loading configuration or contacting a DNS provider.
- Set `DNSWEAVER_{NAME}_REQUIRE_SELECTION=true` to require workloads to name a provider before publishing there. Enabling it keeps existing answers for matching unlabelled workloads. Select another instance to move a record.
- The RFC 2136 provider can send queries and signed updates over DNS over TLS. See the [RFC 2136 migration steps](docs/upgrading/4.0.md#rfc-2136-record-creation) before enabling TLS.
- Webhook protocol 2 lets a receiver tell dnsweaver which records it created and still owns after a restart. The receiver advertises support through `GET /capabilities`, passes a startup write check and lists owned records through `GET /owned`. Each write carries an `Idempotency-Key`. On creation, return `201` for a new record, `200` for a successful earlier attempt with the same key and `409` for an existing record. dnsweaver also treats `204` as an existing record. Check the record yourself if every retry fails. A queued Sophos WAF change cannot confirm a DNS write. See the [webhook guide](docs/providers/webhook.md#protocol-2-proving-which-records-dnsweaver-inserted).
- When setting an instance ID for the first time, enable `DNSWEAVER_CLAIM_UNTAGGED_RECORDS` to keep ownership of eligible DNS answers with matching TXT ownership records. Turn the setting off once the takeover log reports completion. Markers for workloads that are already gone stay in place and appear in the takeover log. In Docker `auto` mode, unverified Docker ownership markers written by 3.x stay too; the [upgrade guide](docs/upgrading/4.0.md#setting-an-instance-id-for-the-first-time) explains why.
- `dnsweaver_records_unowned` counts, for each provider, the records your workloads want that already exist but that dnsweaver can't show it owns. It needs ownership tracking, in managed or additive mode.

### Changed

- **Breaking:** Cloudflare and OVHcloud now check the effective instance `TTL`, including inherited values. Replace Cloudflare values of `2` to `59` seconds that older builds accepted by mistake with `1` (automatic) or at least `60` seconds. Use at least `60` seconds for OVHcloud instances.
- Cloudflare now distinguishes a new record from an existing one and can recognize a successful creation after a lost reply. In the default TXT ownership mode, dnsweaver can add or remove an answer with its ownership record in one batch. It can also change a CNAME target and move its ownership record together when the old claim is exact and the new target has no claim. These batches require ownership tracking, legacy storage and `DNSWEAVER_INSTANCE_ID`. An interrupted change that needs separate writes can require [ownership repair](docs/providers/cloudflare.md#how-dnsweaver-tracks-the-records-it-creates).
- RFC 2136, PowerDNS and Technitium can add an answer and its ownership TXT record in one TSIG-signed update over TCP when ownership tracking, legacy storage and `DNSWEAVER_INSTANCE_ID` are enabled. RFC 2136 can send it over verified TLS instead. dnsweaver can also remove an answer and its exact ownership record together. It checks the result when a reply is lost and leaves the answer in place if it finds a competing claim during removal. Send updates and verification requests to the same primary server.
- dnsmasq and Pi-hole file mode remember which records they manage after a restart. dnsweaver can replace an owned alias target and remove records whose workloads have gone. It locks the file and checks its contents before replacing it. If the SSH connection fails, the next attempt reads the file again under a new lock. After a failed reload, dnsweaver holds further writes and retries activation on a complete writable reconciliation, even when the file needs no changes.

### Removed

- **Breaking:** Pi-hole API mode requires v6. Upgrade Pi-hole or switch to file mode. `API_VERSION=v5` fails configuration validation in API mode. With `API_VERSION=auto`, all providers wait for Pi-hole version detection before their startup checks run. A confirmed v5 server stops startup. Set `API_VERSION=v6` to skip detection if you have verified the server version.

### Fixed

- A damaged ownership TXT record now stops dnsweaver from removing records at that name. Before, one that named the same `DNSWEAVER_INSTANCE_ID` could be ignored, and one that was cut off could count as an old record for the whole name.
- A malformed provider or Caddy URL is no longer repeated in the error message, because it can hold a password.
- A webhook instance now logs a warning when `RETRIES`, `RETRY_DELAY` or `TIMEOUT` cannot be read, for example a delay without a unit. It used the default without saying so.
- After a Docker reconnect, a failed workload listing gets up to three retries even when polling is off. DNSweaver waits for the initial dynamic targets before the first scan.
- An incomplete Proxmox or Incus guest inventory preserves existing DNS records and pauses DNS creates, updates, and cleanup for every source in the same dnsweaver instance for that reconciliation cycle. Proxmox skips runtime status checks for guests with a known node outside the configured node filter. The error identifies the Proxmox node and guest ID or the Incus project, instance, and cluster member when available. Proxmox also preserves records when guest configuration is missing or a running container's live interface lookup fails. If the server returns HTTP 501, dnsweaver uses the configured addresses alone.
  An IPv6-only Proxmox source uses an LXC container's configured static IPv6 address without reading its live interfaces.
- An old ownership record that covers a whole name now stays until every wanted record at that name has its own. Before, a failed change to one record could leave another record there without an owner, and dnsweaver no longer updated or removed it.
- An ordinary wildcard TXT record such as `*.example.com TXT "v=spf1 -all"` no longer prevents every change on an RFC 2136 instance. A wildcard that looks like an old ownership record for a TXT value containing a backslash can still prevent TXT and CNAME changes at the affected name.
- Before changing ownership storage outside Docker auto mode, dnsweaver checks that the ownership TXT records exist at their exact names. If it cannot verify them, it pauses writes on that provider.
- Before claiming a newly created record, including in Docker auto mode, dnsweaver now requires the provider to confirm that it inserted the record. This protects manual records that were missing from the provider's list. dnsweaver holds creates and replacements that the provider cannot confirm. If a create returns without that proof, dnsweaver reports it. Check the record and its ownership TXT record before you retry or adopt it.
- Before removing an answer to change its type or replace a CNAME, dnsweaver checks whether it can create the replacement. AdGuard Home also checks the new target first. If the replacement fails, dnsweaver tries to restore the previous answer and its ownership, reports any result it cannot confirm and leaves an answer added by another writer alone.
- Cloudflare instances using `ZONE` and `ZONE_ID` for the same zone now recognize each other's records. Configure both instances to use the same ownership mode and the same `REQUIRE_SELECTION` setting. dnsweaver retries a failed zone lookup and no longer selects the parent zone when that lookup fails.
- Companion HTTPS records on Technitium 15.6 are recognized again. That version lists the self target `.` of an HTTPS record as an empty value, so dnsweaver took its own companions for custom records and never repaired or removed them. Both forms now count.
- DNSweaver reports an inventory error when OVH, Technitium, or AdGuard Home returns an incomplete record. It also rejects OVH record details that disagree with the requested ID or the filters used to list the record. OVH subdomain lookups still select the exact DNS owner when the API filter returns other matching names.
- Each failed record write is logged with its provider, record and reason. A held change, and an existing record dnsweaver does not own, are logged when they first appear. Earlier versions counted these in the reconciliation summary without saying which record or why. Held-write warnings name the provider, hostname, record type and reason. When address discovery holds the whole name, the type is shown as `all`. Repeats appear at debug level. Diagnostics for older TXT claims with a backslash name the owner and ownership record, and their error text leaves out the TXT value.
- Fixed a race that could leave a DNS record behind when two dnsweaver instances released their claims at the same time.
- Honor `dnsweaver.dev/provider` when both Kubernetes sources discover the same simple hostname on one resource. Source order no longer changes where that duplicate routes. Before upgrading, inventory existing answers and ownership markers and review a dry run. Orphan cleanup can retire a previously owned record and marker on the other provider once DNSweaver verifies the intended destination.
- OPNsense and pfSense now reject incomplete or contradictory host override inventories before reconciling records. Confirmed empty inventories still work.
- OVH listings no longer fail when someone removes a record while dnsweaver reads the zone.
- On UniFi, pfSense and OPNsense, dnsweaver no longer treats a record as deleted when the provider answers a listing with "not found". The delete now fails and is tried again. On pfSense and OPNsense, a delete is also reported as failed when the resolver reload after it is answered with "not found", or when pfSense cannot write back the addresses that stay.
- Pi-hole and OVHcloud now report invalid inventory arrays as errors. Pi-hole rejects null entries in host and CNAME lists, and OVHcloud rejects a null list or null record ID. Empty arrays still report no records.
- Pi-hole now logs a startup warning when `ZONE` is set in API mode. Use `DOMAINS` or `DOMAINS_REGEX` to select names.
- Pi-hole v6 now keeps ownership when the API does not confirm deletion of a host record, so the next reconciliation checks the record again.
- PowerDNS record listing now reports malformed active records as an error. Before changing a record set, dnsweaver also checks that it can read the existing records in that set.
- RFC 2136 now writes workload TXT values longer than 255 bytes and recognizes values containing quotes or non-ASCII characters. dnsweaver can remove a TXT value even when the server splits it into strings differently.
- RFC 2136 providers can read legacy catalogs with consecutive chunks and treat hostnames found in multiple verified chunks as one member each. When dnsweaver removes such a hostname, it clears the copies in one conditional update and keeps the remaining chunks reachable. It refuses this removal if the update and its prerequisites cannot fit in one DNS message or a gap may hide later chunks.
- RFC 2136: two dnsweaver instances that share a zone no longer drop each other's entries from the shared hostname catalog when they add or remove hostnames at the same time. Every instance on the zone needs this version; an older one can still overwrite the catalog.
- Report an unknown outcome when a DNS UPDATE receives a truncated reply and avoid resending it over TCP. Report unusable replies to ordinary and conditional DNS changes, including ownership catalog updates, as unknown. Clarify how PowerDNS reports refusals and replies that cannot be verified.
- Require authenticated replies to RFC 2136 updates sent with a TSIG key, including catalog changes and ownership checks. When a sent change has no authenticated acknowledgement, DNSweaver treats its outcome as unknown and does not resend the update.
- Return an error and discard collected records when a DNS zone transfer is refused, interrupted, or incomplete. Canceling the transfer closes its connection.
- Technitium and AdGuard Home now report incomplete record lists as errors. An empty array still means there are no matching records. Technitium also refuses to change a record when it cannot read the existing records for that name.
- The Helm chart writes `config.kubernetes.namespaces` as the YAML list dnsweaver expects. Before, any namespace filter set there stopped startup. A list and a comma-separated string both work.
- The Helm chart's `existingSecret` value now loads the named Secret into the container environment. Earlier charts ignored it. Name each key after its setting, such as `DNSWEAVER_INTERNAL_TOKEN`. If you set `existingSecret` before, check that the Secret exists and which keys it holds before upgrading.
- The UniFi provider now reads a DNS policy again before updating it. If the name, type or value changed after dnsweaver listed it, dnsweaver reports a conflict and leaves the policy alone. A TTL-only edit does not trigger this check.
- The webhook provider now rejects null inventories and incomplete records. Failed inventory reads return an error without supplying partial data for reconciliation.
- When a dnsmasq `RELOAD_COMMAND` fails over SSH, the log now gives its real exit code. It always said 1 before.
- When an OPNsense resolver reload fails because the firewall is unavailable or does not answer, dnsweaver reports the failure and retries on later reconciliations. When pfSense refuses a reload with HTTP 503, dnsweaver reports the write with an error and retries the reload on each complete reconciliation that permits writes.
- When an instance cannot start, dnsweaver holds removals and replacements on [instances that can share its records](docs/configuration/multi-instance.md#require-a-workload-to-select-the-public-provider). Other instances can still reconcile, with [Pi-hole automatic API version detection](docs/upgrading/4.0.md#pi-hole-v5-api-mode-is-removed) as the startup exception. When a workload moves to a provider that hasn't started, dnsweaver keeps the old record until the new provider has it. If the workload also changes the record's type or value, dnsweaver can replace the old record while other workloads still use that name.
- When two instances of one backend are routed records of the same name and type, `ADOPT_EXISTING` is now read from the instance that each record is routed to. Before, the first instance decided for both.
- Within one dnsweaver process, instances of the same provider type that reach the same server in the same way now protect each other's records across overlapping `ZONE` filters, including equivalent names such as `example.com` and `example.com.`. If the instances request different CNAME targets, or a CNAME and an address at the same name, dnsweaver reports the conflict and keeps the existing records.
- dnsmasq now distinguishes a new entry from an existing directive and compares the complete line. An address ending in .100 no longer prevents adding .10.
- dnsmasq over SSH now asks the server for a key type that is in your `known_hosts` file. A file with only the Ed25519 key, as the setup guide creates it, used to fail with a key mismatch when the server also had an ECDSA or RSA key.
- dnsweaver now ignores upper and lower case when it compares a hostname with a provider's zone. A workload can no longer use a hostname that dnsweaver or a provider keeps for its own records.
- dnsweaver now reads every alias in a Pi-hole v6 CNAME row, along with its target and TTL. Cleanup leaves multi-alias rows alone and reports failed deletions.
- dnsweaver now retries failed OVH zone refreshes during any writable full reconciliation where it can read OVH and writes to OVH are allowed. Retries continue during incomplete discovery or conflicting hostname settings, even when there are no new DNS changes. Configure `STATE_DIR` to keep pending refreshes across restarts.

### Security

- The webhook provider now removes its configured credentials and control characters from a receiver's error text before the text reaches the log, and cuts long text short. Before, a receiver or proxy that echoed the authentication header back could put the credential in the log. A password in the webhook URL also no longer appears in the debug log or in the duplicate-provider warning.


## [3.7.1] - 2026-12-27

### Highlights

Run `dnsweaver config check` before upgrading to 4.0. It flags true/false settings that will change meaning or prevent startup. Then check the startup log. 3.7.1 warns about each DNS provider that needs setup before 4.0, and about Pi-hole v5 API mode.

The v3.7.0 build stopped before it produced release images. If you're upgrading from 3.6.1, this release also adds Caddy Unix socket support, separate readiness timeouts and optional discovery of stopped Proxmox guests. When a running VM's guest agent is missing or stopped, dnsweaver uses static cloud-init addresses if they cover every requested IP family. If the fallback cannot supply those addresses, dnsweaver keeps the VM's existing records. See the [full changelog](https://github.com/maxfield-allison/dnsweaver/blob/v3.7.1/CHANGELOG.md) for details.

### Migration notes

If you use `latest`, pin `v3` to stay on 3.x or choose a published 3.x version. Save your current configuration and image digest before upgrading. Follow the [4.0 upgrade guide](https://maxfield-allison.github.io/dnsweaver/upgrading/4.0/) to check your files, review any manual choices and test the result. Pi-hole v5 API users should upgrade to v6 or switch to file mode before 4.0.

4.0 also changes how most self-hosted providers write records, and some need preparation. For example, PowerDNS needs `dnsupdate=yes` and Technitium needs TCP port 53 open to dnsweaver. `config check` does not look for these. The startup log names each provider that needs setup and what to do; the upgrade guide has the details.

Check pfSense and OPNsense host overrides if their descriptions have annotations after `dnsweaver:{provider-name}` or the configured provider name contains whitespace or `|`. DNSweaver leaves those overrides in place. Verify each row's owner before editing it. If the configured provider name has no whitespace or `|`, remove the annotation to restore the exact marker. If the name itself contains either character, choose a valid new provider name, update the configuration and only verified rows to match, and check routing and scopes before restarting. Give independent writers on the same firewall distinct provider names and non-overlapping scopes. `DNSWEAVER_INSTANCE_ID` alone does not isolate these adapters.

If you use Pi-hole v6 API mode or AdGuard Home, save upgrade evidence before you move to 4.0. Set each of those providers' `STATE_DIR` (an absolute path on a persistent volume), then run one complete reconciliation on 3.7.1 with writes enabled and check for the `upgrade evidence saved` log line. Keep the state directory. dnsweaver saves the evidence once, so check that the names in that line are the ones you expect. A record you added by hand can match a workload too. Review the saved list and make sure you're willing to let dnsweaver manage every record on it. See the [Pi-hole](https://maxfield-allison.github.io/dnsweaver/providers/pihole/) and [AdGuard Home](https://maxfield-allison.github.io/dnsweaver/providers/adguard/) pages. A single dnsweaver doesn't need an instance ID. If you configure the same provider type, URL and zone twice in that process, dnsweaver won't save upgrade evidence for either one. Independent dnsweaver processes that manage the same backend each need their own `DNSWEAVER_INSTANCE_ID`. Do not change the ID between saving the evidence and finishing the upgrade.

Setting an instance ID for the first time makes dnsweaver stop treating TXT ownership markers written without one as its own. Wanted records keep answering, but dnsweaver cannot remove or replace the old ones later. Do not add one unless you need it. See [setting an instance ID for the first time](https://maxfield-allison.github.io/dnsweaver/upgrading/4.0/#setting-an-instance-id-for-the-first-time).

### Added

- Log one warning at each start for every configured provider that needs setup before 4.0, with the step to take and a link to the upgrade guide. `--validate` lists the same providers. DNS behavior does not change.
- Save one-time upgrade evidence from exact Pi-hole v6 and AdGuard Home rows that match desired DNS records, for use when you upgrade to 4.0. It needs a persistent provider `STATE_DIR`. Without `DNSWEAVER_INSTANCE_ID`, the evidence is saved under the name `default`. The `upgrade evidence saved` log line gives the candidate count and lists up to 50 of the saved hostnames; `hostnames_omitted` counts the rest.

### Fixed

- RFC 2136: a wildcard TXT record could answer an ownership lookup for a name nobody had marked, so dnsweaver could treat a record you added by hand as its own and then change or delete it. When a wildcard TXT covers an ownership name, or a wildcard or ownership lookup fails, dnsweaver now stops reading that provider's records and leaves them unchanged. The check adds lookups: in testing, a refresh sent just over 50% more DNS queries than before. See [wildcard TXT and ownership](https://maxfield-allison.github.io/dnsweaver/providers/rfc2136/#wildcard-txt-and-ownership).
- PowerDNS: a disabled record now protects every record with the same name and type from dnsweaver writes, including TXT ownership record sets.
- PowerDNS: dnsweaver now rejects a partial or incomplete zone response instead of acting on it. That covers a status other than 200, a `Content-Range` header, a different or missing zone name, a duplicate record set, and a record set or record that lacks a required field.
- OVH updates and deletes now check the record name as well as the target. A change at the zone apex leaves other names with the same value alone.
- Startup warnings and `config check` show `[invalid]` for unrecognized boolean values. They still show the setting name and how to correct it.
- Keep DNS records for running Proxmox VMs when the guest agent is unavailable and static configuration cannot supply every requested address family. dnsweaver holds that VM's names until it can read the addresses again. Other workloads can still publish, and the affected VM no longer pauses orphan cleanup for unrelated names.
- Preserve compact ownership recovery and cleanup when PowerDNS returns a TXT record as multiple quoted strings.
- Preserve pfSense and OPNsense host overrides whose description does not match the provider's exact owner marker, including overrides marked with a different provider name and annotated legacy overrides.
- When 3.7.1 finds a 4.0 Docker scope in an ownership marker, leave the DNS records and ownership claims at that name in place. On a Swarm manager, the 3.x service inventory cannot tell whether a standalone Compose workload is gone.

### Security

- DNSweaver now builds with Go 1.26.12 and golang.org/x/net v0.64.0, which include fixes for HTTP/2.
- The container image now includes Alpine's BusyBox 1.37.0-r34 update, which fixes CVE-2026-38754.


## [3.7.0] - 2026-12-10

> This source tag did not produce release images. Use the 3.7.1 instructions above when choosing an image or chart.

### Highlights

3.7.0 keeps the 3.x behavior for true/false settings. When configuration loads, it warns about values that 4.0.0 will read differently or reject. Run `dnsweaver config check` before upgrading. For `.env` and Compose files, `--write` can replace affected values and save a backup. See the [4.0 upgrade guide](https://maxfield-allison.github.io/dnsweaver/upgrading/4.0/).

The Proxmox source can now publish stopped guests from their static configuration. When Proxmox reports that a running VM's guest agent is missing or stopped, dnsweaver can use static cloud-init addresses that cover every requested IP family. The Caddy source accepts a Unix-socket admin endpoint. Readiness checks give each component its own timeout, so one slow provider doesn't fail the others anymore. The examples now use `v3`, which follows stable 3.x releases.

### Migration notes

You don't need to change anything to run 3.7.0. When Proxmox reports that a running VM's guest agent is missing or stopped, dnsweaver can now publish its static cloud-init `ipconfigN` addresses if they cover every IP family you publish.

Before 4.0.0:

- If you run the `latest` image tag, switch to `v3` or an exact version such as `v3.7.0`. `latest` moves to 4.0.0 when it ships, and `v3` stays on 3.x.
- Run `dnsweaver config check` on 3.7.0. For each finding, set the value to `true` or `false` according to what you want the setting to do.
- If you use Pi-hole v5 API mode, upgrade Pi-hole to v6 and set `API_VERSION=auto` or `v6`, or switch the instance to file mode.

Pull the exact `v4.0.0-rc.N` tag to test a 4.0.0 candidate. The highest published version can move `rc` in a registry if the tag is absent or the version behind it is older. `latest` and `v3` stay on stable releases.

### Added

- Added `DNSWEAVER_HEALTH_INTERVAL` and `DNSWEAVER_HEALTH_TIMEOUT` (YAML `server.interval` and `server.timeout`) to set how often readiness checks run and how long each component check may take. Defaults stay at 30s and 5s. The `health check failed` log now records how long the check ran.
- Run `dnsweaver config check` to find true/false settings that 4.0 will read differently or refuse. It checks the process environment and any `.env` or Compose files you name. With `--write`, it backs up each file it changes and rewrites values whose 3.x behavior it can preserve. On Unix, each backup has owner-only permissions. The checker leaves a finding for you when it needs a decision, for example when `DNSWEAVER_DRY_RUN=ture` leaves a YAML setting in effect or Compose may convert a non-string value before passing it to the container. Exit status is `0` when no findings or reviews remain, `1` when a finding or review still needs attention, and `2` for an argument or file error.
- Set `DNSWEAVER_PROXMOX_STATE_FILTER=all` to include stopped guests in discovery. dnsweaver skips templates and stopped guests without a usable static address. For a stopped guest, dnsweaver reads `ip=` or `ip6=` from LXC `netN` or QEMU cloud-init `ipconfigN`. In `guest-ip` mode, two guests with the same hostname and different addresses publish both addresses. Rename the stopped copy or exclude it with the tag filter to publish only the running guest's address. The default is `running`.
- The [upgrade guide for 4.0](https://maxfield-allison.github.io/dnsweaver/upgrading/4.0/) lists the true/false settings whose meaning changes in 4.0, the typos that become startup errors and the removal of Pi-hole v5 API mode. The guide shows how to check a running container or pod, rewrite named `.env` and Compose files, test a release candidate and pin an image.
- The `caddy-api` source accepts a Unix-socket admin endpoint in `DNSWEAVER_CADDY_API_URL`, for example `unix:///run/caddy/admin.sock`, so Caddy's admin API can stay off a TCP port.

### Changed

- A running Proxmox VM whose QEMU guest agent is not running or not configured now keeps its DNS record when its cloud-init `ipconfigN` holds a static address for every family `DNSWEAVER_PROXMOX_IP_VERSION` asks for: IPv4 for `ipv4`, IPv6 for `ipv6` and both for `dual`. dnsweaver reads that address from the VM configuration, the same way it does for a stopped guest, and uses it until the agent answers again. In 3.6.1, dnsweaver skipped the VM when its guest agent was unavailable. Orphan cleanup could then remove its DNS record. A static address that covers only some of the wanted families is not used, so a `dual` VM with only an IPv4 `ipconfigN` behaves as before. Any other guest agent failure, such as a permission error or a timeout, still fails the whole listing so the reconciler keeps its previous records. The token needs `VM.Audit` to read the VM configuration, which the documented role already grants.
- The documentation, the README, the Docker Hub description, the Docker Compose and Swarm examples and the Kustomize base now use the `v3` image tag instead of `latest`. `v3` follows the newest 3.x release and stays on 3.x after 4.0.0 ships, while `latest` moves to 4.0.0. For production, pin an exact version tag such as `v3.7.0` or its digest; the Helm chart already runs the image tagged with its `appVersion`.

### Deprecated

- Four true/false settings will mean something different in v4.0.0, and v4.0.0 will refuse true/false values it does not recognize. When configuration loads successfully, 3.7.0 warns about values that 4.0 will read differently or reject. Errors that prevent configuration loading fail both startup and `--validate`. An invalid effective value for `TLS_SKIP_VERIFY` produces a validation warning and prevents that provider from starting. `TLS_SKIP_VERIFY` takes precedence when present in the merged provider configuration. An empty environment variable leaves the YAML setting in effect. If neither supplies the canonical setting, dnsweaver uses `INSECURE_SKIP_VERIFY`. `dnsweaver config check` can report either case. Behavior is unchanged until v4.0.0. Today `AUTO_HTTPS_RECORDS=yes` or `on` (Technitium) and `USE_TCP=yes` or `on` (RFC 2136) read as false, `SSH_STRICT_HOST_KEY_CHECKING=no`, `off` or `0` (dnsmasq) keep requiring a known-hosts file, and `DNSWEAVER_VALIDATE_ONLY=on` does not validate. v4.0.0 reads each of them as the word says. A mistyped value such as `DNSWEAVER_DRY_RUN=ture` is ignored today and will stop startup in v4.0.0. Run `dnsweaver config check` to find these values in your configuration before you upgrade.
- Pi-hole v5 API mode is deprecated and will be removed in v4.0.0. Pi-hole v5 is end of life. dnsweaver now logs a warning at startup when a Pi-hole instance uses v5 API mode, whether you set `API_VERSION=v5` or dnsweaver detects a v5 server. Behavior is unchanged until v4.0.0. To move off it, upgrade Pi-hole to v6 and keep `API_VERSION` at `auto` or set it to `v6`, or switch the instance to file mode.

### Fixed

- Readiness checks now give each component its own timeout instead of one shared 5s budget, so with several providers configured one slow provider no longer makes the providers checked after it fail with `context deadline exceeded`.
- Release builds can publish the Helm chart to `oci://ghcr.io/maxfield-allison/charts/dnsweaver` and upload repository metadata for Artifact Hub.
- The Operational Modes page, the AdGuard Home page and the website no longer say authoritative mode deletes every record it does not recognize. dnsweaver reconciles names that a source declares or that it has a record of managing. At a managed name, authoritative mode can remove an undeclared non-TXT record of the managed type, including one you added by hand. On providers with shared ownership, dnsweaver keeps the answer while another instance still has a claim on it. Deleting a TXT value requires proof that dnsweaver owns that value. A record at any other name is left alone. The AdGuard Home, Pi-hole and dnsmasq pages no longer describe a target-based ownership inference that dnsweaver does not perform. These providers lose ownership information on restart. If no source declares the name after restart, its old record stays in DNS. If the workload still declares it, authoritative mode remembers the matching record and can delete it when the workload later disappears. In managed mode with ownership tracking enabled, turn on adoption while the workload is still declared if you want dnsweaver to clean it up later. On providers without ownership TXT records, 3.7.0 also remembers records it creates during incomplete discovery, so it can clean them up after discovery completes.
- The startup warning for providers without ownership TXT records (AdGuard Home, Pi-hole, dnsmasq) no longer says managed mode infers ownership from the configured target, which dnsweaver does not do. It now says that records left behind across a restart are not cleaned up, and links to the "Records Left Behind by a Restart" section of the multi-instance guide, which explains how to remove them.
- `make build` and the other Makefile build targets now stamp the binary with the requested `VERSION` and a build date. Earlier Makefile builds set the wrong variable, so `--version` reported `dnsweaver dev (built unknown)`. Release images were not affected because the Dockerfile already used the right names.


## [3.6.1] - 2026-12-05

### Fixed

- Update the Proxmox VE Debian LXC guide to run commands as root and refresh APT package indexes before installing dependencies.

### Security

- The Proxmox source now verifies API certificates by default. Earlier releases skipped verification when no Proxmox TLS settings were set. Discovery will fail if dnsweaver cannot verify the API certificate. If the service does not already trust your private CA, set `DNSWEAVER_PROXMOX_TLS_CA_FILE` to its PEM bundle before upgrading. To deliberately disable verification, set `DNSWEAVER_PROXMOX_TLS_SKIP_VERIFY=true`.


## [3.6.0] - 2026-12-04

### Added

- New `caddy-api` source discovers hostnames from a running Caddy server via its admin API (`DNSWEAVER_CADDY_API_URL`), covering Caddyfile and JSON configurations. Thanks to [@mattaltus](https://github.com/mattaltus) for contributing the source. ([#283](https://github.com/maxfield-allison/dnsweaver/pull/283))
- Publish standalone Linux amd64 and arm64 archives from the same tested binaries as the container images. The release checksums cover both archives. Add a systemd deployment guide for Proxmox VE LXC.

### Fixed

- The Swarm and Docker Compose deployment guides now enable `INFO=1` on the Docker socket proxy. In the default `auto` mode, dnsweaver reads `/info` at startup, so a proxy configured from the old examples returned 403 and dnsweaver exited after its connect timeout. If you copied those examples, add `INFO=1` to the proxy environment.


## [3.5.1] - 2026-12-02

### Changed

- Docker Engine 19.03 (API 1.40) or newer is now required. dnsweaver now uses `github.com/moby/moby/client` and `github.com/moby/moby/api` in place of `github.com/docker/docker`, which removes the five accepted Docker govulncheck exceptions.
- Refresh the locked Alpine package inventories for current repository updates, including OpenSSL 3.5.10. Release builds still verify the complete installed package sets.

### Fixed

- Apply TTL changes to existing Technitium A, AAAA and CNAME records. Changing a provider instance's TTL (`DNSWEAVER_{NAME}_TTL` / `providers[].ttl`) only affected newly created records, because the reconciler's update check delegates to the provider comparer, which only looked at companion HTTPS state. The Technitium comparer now reports TTL drift, and the existing native update rewrites the record in place. Thanks to [@PabloCamp0s](https://github.com/PabloCamp0s) for reporting and fixing the bug. ([#279](https://github.com/maxfield-allison/dnsweaver/issues/279), [#280](https://github.com/maxfield-allison/dnsweaver/pull/280))
- Extract hostnames from Traefik rules that contain whitespace inside `Host()`, such as ``Host( `app.example.com` )``, which Traefik accepts and commonly produces from `defaultRule` templates. `HostRegexp` and `HostSNI` matchers are still ignored. Thanks to [@PabloCamp0s](https://github.com/PabloCamp0s) for the fix. ([#281](https://github.com/maxfield-allison/dnsweaver/pull/281))
- Honour `DNSWEAVER_SOURCE_<NAME>_POLL_INTERVAL` / `file_discovery.poll_interval`. The file watcher was always created with its 60s default, so configured intervals were parsed but had no effect; it now polls at the shortest interval among sources with file discovery enabled. Thanks to [@PabloCamp0s](https://github.com/PabloCamp0s) for the fix. ([#282](https://github.com/maxfield-allison/dnsweaver/pull/282))

## [3.5.0] - 2026-12-02

No release artifacts were published for this tag. Its changes are included in 3.5.1.

## [3.4.0] - 2026-11-17

### Added

- Stable container releases now provide `vX` and `vX.Y` aliases, such as `v3` and `v3.4`, alongside immutable `vX.Y.Z` tags. Major, minor and `latest` aliases select the newest published stable version in their stream, so backport releases do not downgrade users tracking a newer stream. Prereleases leave these aliases unchanged.

### Fixed

- Apply environment overrides consistently when using a YAML configuration file, including Proxmox, Incus, logging, timeouts, provider routing and source discovery settings. Providers inherit the effective default TTL, and invalid provider overrides fail validation. Pass documented dnsmasq SSH/file settings and Pi-hole API version settings through the provider factory. Thanks to [@kifediniru393](https://github.com/kifediniru393) for the report. ([#274](https://github.com/maxfield-allison/dnsweaver/issues/274))
- Recognize Proxmox's disabled guest-agent response so VMs without an agent no longer prevent discovery of other guests. Guest-agent errors now report the correct node and VM ID. Thanks to [@kifediniru393](https://github.com/kifediniru393) for the report. ([#273](https://github.com/maxfield-allison/dnsweaver/issues/273))
- Reject incomplete OPNsense search responses and unsuccessful pfSense response envelopes instead of treating them as empty DNS inventories.

### Security

- Upgrade the OpenTelemetry dependency cohort to 1.47.0 and use the official crypto commit that separates the obsolete OpenPGP module. This removes the crypto finding without changing SSH behavior. The five existing Docker exception scopes were revalidated; their original acceptance and hard expiry remain unchanged, with the next review on 2026-12-01.


## [3.3.2] - 2026-11-12

### Fixed

- Caddy snippet and named-route labels no longer produce invalid hostname warnings. Site hostnames declared alongside them are still discovered. Thanks to [@TheSander562](https://github.com/TheSander562) for the report. ([#264](https://github.com/maxfield-allison/dnsweaver/issues/264))
- Technitium companion HTTPS records now follow ALPN and TTL configuration changes even when the parent address is unchanged, and missing companions are repaired. A single enabled priority-1 HTTPS record with target `.` and only a nonempty ALPN parameter is managed with its owned parent, including an existing manual record with that shape. Customized or ambiguous HTTPS records are preserved. Cleanup uses the companion's observed ALPN rather than the current setting. Thanks to [@TheSander562](https://github.com/TheSander562) for the report. ([#265](https://github.com/maxfield-allison/dnsweaver/issues/265))

### Security

- Builds now use Go 1.26.11, which fixes the net/http race reported as GO-2026-6859 (CVE-2026-97054).


## [3.3.1] - 2026-11-06

### Added

- Declare MX and NS records with native labels. `priority` sets the MX preference, a name can carry several MX records, including one exchanger at several preferences, and the Cloudflare provider supports both types. Existing MX and NS records are only taken over through explicit adoption or an exact member ownership marker. Thanks to [@eldios](https://github.com/eldios) for requesting and contributing support for these record types. ([#248](https://github.com/maxfield-allison/dnsweaver/issues/248))

### Fixed

- Stop rewriting Cloudflare data TXT records on every cycle. Decode DNS decimal escapes and preserve empty, quoted and Unicode payloads. Keep exact-member ownership through legacy/compact migration, reversal and restart, including markers written by earlier releases. Other providers keep storing and matching declared TXT values verbatim. Thanks to [@eldios](https://github.com/eldios) for reporting the bug and contributing the TXT decoding fix. ([#250](https://github.com/maxfield-allison/dnsweaver/issues/250))
- Accept Cloudflare account API tokens in the provider connectivity check, which now reads the configured zone instead of calling the user token verify endpoint. Tokens need no permission beyond DNS Read or DNS Write on the zone. Thanks to [@eldios](https://github.com/eldios) for reporting and fixing the bug. ([#252](https://github.com/maxfield-allison/dnsweaver/issues/252))
- Accept underscored labels such as `_dmarc` and `_domainkey` in record hostnames without SRV hints. Thanks to [@eldios](https://github.com/eldios) for reporting and fixing the bug. ([#254](https://github.com/maxfield-allison/dnsweaver/issues/254))
- Keep DNS records for Docker containers through pauses and restart loops, and honor removal-only cleanup for every container state. Reconcile on additional lifecycle events. Preserve existing records when Proxmox guest lookup, Kubernetes discovery/cache initialization, or Traefik file discovery is incomplete instead of treating unavailable data as removal. Thanks to [@julian-piehl](https://github.com/julian-piehl) for the crash-loop report. ([#256](https://github.com/maxfield-allison/dnsweaver/issues/256))
- Honour `DOCKER_HOST` (including `tcp://` and TLS via `DOCKER_CERT_PATH` / `DOCKER_TLS_VERIFY`): `DNSWEAVER_DOCKER_HOST` wins, then an explicit YAML `docker.host`, then `DOCKER_HOST`, then the default socket. An explicit YAML default socket is preserved. Previously the default socket was always passed explicitly and overrode `DOCKER_HOST`. In `standalone` mode dnsweaver now pings the daemon at startup instead of calling `/info`, so a locked-down docker-socket-proxy (`INFO=0`) works. Thanks to [@davidcoulson](https://github.com/davidcoulson) for the Docker connection fixes. ([#258](https://github.com/maxfield-allison/dnsweaver/pull/258))

### Changed

- Refresh the locked Alpine package inventories for current repository updates, including timezone data 2026f. Release builds still verify the complete installed package sets.

## [3.3.0] - 2026-11-06

No release artifacts were published for this tag. Its changes are included in 3.3.1.

## [3.2.3] - 2026-10-28

### Changed

- Add website and documentation analytics with approved campaign labels, bounded link and search events, and published privacy details.

### Fixed

- When sources ask for a CNAME and another record type for the same name on the same provider, dnsweaver now skips that name and reports `CNAME cannot share a name with other desired record types`. Earlier releases could delete the existing address record and its ownership marker before creating the CNAME. Resolve the conflicting declarations and the name reconciles again on a later cycle.

### Security

- Update `github.com/pkg/sftp` to 1.13.12. The SFTP client now rejects malformed server replies, and the release fixes GHSA-xgcg-wgmj-5rw3, GHSA-47hq-m6q9-3rm6 and GHSA-h959-g3h6-w76c. dnsweaver uses only the SFTP client and never calls `Client.RemoveAll`, so earlier releases were not affected by those advisories.
- Update `golang.org/x/net` to 0.62.0 for GO-2026-6866 (CVE-2026-97045). dnsweaver does not build the affected `golang.org/x/net/html` package. The update restores the vulnerability gate without adding an exception.


## [3.2.2] - 2026-10-26

### Fixed

- Stop listing a CNAME repeatedly when an RFC2136 server returns it in answers to multiple record-type queries. Managed orphan cleanup can remove the record again, and CNAME target records are not duplicated into the managed listing. Thanks to [@francoganga](https://github.com/francoganga) for reporting and fixing the bug. ([#228](https://github.com/maxfield-allison/dnsweaver/issues/228))
- Honor Docker's `user: UID:GID` setting and preserve supplementary groups supplied through `group_add`. Default startup still drops to 1000:1000 and configures Docker socket access automatically. With an explicit non-root user, supply the socket's group through `group_add` and ensure mounted files have the required permissions. Thanks to [@jeabapLANG](https://github.com/jeabapLANG) for requesting configurable user and group IDs. ([#230](https://github.com/maxfield-allison/dnsweaver/issues/230))

### Security

- Build with Go 1.26.10 to reject compromised intermediate certificates covered by GO-2026-6809 (CVE-2026-111943). Refresh the pinned container inputs and package inventories used for release qualification.


## [3.2.1] - 2026-10-15

### Changed

- Document the compact ownership production canary, verified reversal in a 200-record Cloudflare zone, and remaining provider qualification limits. ([#223](https://github.com/maxfield-allison/dnsweaver/issues/223))
- Update the Prometheus Go client to 1.25.0 and `golang.org/x/crypto` to 0.58.0.

### Fixed

- The Pi-hole v5 API client now authenticates to password-protected servers and reads existing A and AAAA records. Earlier releases sent a hash that Pi-hole v5 does not accept, and read custom DNS entries in the wrong field order. If you use Pi-hole v5 in API mode, check after upgrading that dnsweaver lists the records you expect.

### Security

- The Pi-hole v5 client now redacts the configured password and its hash from returned error text. Applications that unwrap and log the original error must apply their own redaction. In v0.4.1 through v3.2.0, failed requests and some error responses carried the request URL, and with it the `auth` parameter, into returned errors and logs. Pi-hole v5 did not accept the exposed hash for API calls, but anyone who could read it could test password guesses offline. A recovered password gives full access to the Pi-hole admin interface and API. Weak or reused passwords are most at risk. The Pi-hole v6 API client and Pi-hole file mode are not affected by this issue. If affected logs may have been read by someone else, upgrade or stop every affected instance. Then change the Pi-hole web interface password and update it in dnsweaver before restarting affected instances. Change the password anywhere else it was reused. Earlier log entries remain sensitive after upgrading; review access to application logs, exported logs and backups, and handle retained entries as sensitive data. If an immediate upgrade is unavailable, restrict access to error output and log stores. This does not prevent further exposure while an affected instance keeps making requests.


## [3.2.0] - 2026-10-14

### Changed

- Compact ownership is available through `DNSWEAVER_OWNERSHIP_STORAGE=compact` for TXT-capable providers with zone discovery. It stores claims in compressed pages and per-owner manifests, with no volume or database requirement. Legacy TXT storage remains the default for this release. Upgrade every shared-zone writer before opting in. Selecting `legacy` on the new binary verifies restored per-member markers and any required discovery catalog before removing compact claims. Distinct active owners retain each other's compatible claims; incomplete or conflicting state prevents destructive reconciliation. The running process retries failed claim publication after a confirmed answer write, using disposable proof of that write. Cloudflare uses a qualified smaller TXT value bound. Same-owner replicas and simultaneous writes to provider APIs that replace whole RRsets still require provider-specific coordination. See the ownership storage guide for migration headroom and recovery limits.


## [3.1.1] - 2026-10-12

### Security

- The dnsmasq provider now validates record hostnames and type-specific targets immediately before formatting its managed configuration. Invalid A, AAAA and CNAME values are rejected without changing the file, preventing workload-controlled record hints from adding dnsmasq directives. Upgrade every dnsmasq-backed instance, inspect its managed file for unexpected directives and reload dnsmasq after removing them. Updating prevents new injection; it does not remove directives already written. Until then, restrict who can set labels or annotations on watched workloads.


## [3.1.0] - 2026-10-12

### Added

- **UniFi Network provider.** A new `unifi` provider type manages DNS records on UniFi OS consoles (Dream Machine, Cloud Gateway, Cloud Key) and UniFi OS Server through the official Integration API, using only an API key. Supports A, AAAA, CNAME, TXT and SRV records with standard TXT ownership tracking and native in-place updates. Only user-defined DNS policies are managed, so console-derived entries are never touched. Requires UniFi Network 10.6 or later, and clients receive answers only through a UniFi gateway; the legacy standalone Network Application does not expose the Integration API and is not supported. See [docs/providers/unifi.md](docs/providers/unifi.md). Thanks to [@dennispg](https://github.com/dennispg) for requesting and contributing the provider. ([#200](https://github.com/maxfield-allison/dnsweaver/issues/200))

### Fixed

- Caddy hostname extraction now ignores indexed directive labels such as `caddy_0.reverse_proxy` and `caddy_0.tls`. Only site labels declare hostnames, so upstream addresses and directive arguments no longer become DNS records. Thanks to [@craig-b](https://github.com/craig-b) for the report. ([#211](https://github.com/maxfield-allison/dnsweaver/issues/211))
- Release SBOMs omit staging repository tags, and qualification checks the original image config by digest for known staging metadata. Runtime packages refresh for every release build. Public evidence retains image digests, package versions and license information.

### Security

- Includes the security fixes from 3.0.1: Technitium API token redaction, mirror credential hardening, Go 1.26.9 and `golang.org/x/net` 0.60.0. Upgrade every affected instance before rotating tokens exposed in retained logs. Earlier log entries remain sensitive after upgrading.


## [3.0.2] - 2026-10-11

### Fixed

- Release SBOMs omit staging repository tags and reject leftover staging metadata before qualification. Image digests, package versions and license information remain in the public evidence.

### Security

- Includes the security fixes from 3.0.1: Technitium API token redaction, mirror credential hardening, Go 1.26.9 and `golang.org/x/net` 0.60.0. Upgrade every affected instance before rotating tokens exposed in retained logs. Earlier log entries remain sensitive after upgrading.


## [3.0.1] - 2026-10-11

### Security

- Technitium request errors now redact the configured API token before logging or returning an error, including transport failures and error responses that echo it. Query authentication remains compatible with older supported servers. After upgrading every affected instance, rotate any token captured in retained logs and review access to those logs. Upgrading does not remove credentials from earlier log entries.
- The GitHub-to-GitLab mirror passes credentials through temporary HTTP authentication headers, refuses branch divergence and keeps existing tags immutable. Credentials are no longer stored in Git remotes or passed on command lines. Mirror secrets belong in the `gitlab-mirror` environment, limited to `main` and `v*` tags, with the repository-level token copy removed.
- Update the supported Go 1.26 toolchain to 1.26.9 and `golang.org/x/net` to 0.60.0 for the October security fixes. CI and container builds use the patched toolchain.


## [3.0.0] - 2026-09-17

This major release changes the management listener to loopback by default. Before upgrading, review remote health probes and Prometheus scrapers. Prefer the bundled local probes. If remote access is required, set `DNSWEAVER_HEALTH_ADDRESS=0.0.0.0` and `DNSWEAVER_HEALTH_ALLOW_NETWORK=true`, then restrict access with a NetworkPolicy, firewall or equivalent control. The opt-in does not provide authentication.

### Added

- **Workloads can select provider instances across all hostname sources.** `dnsweaver.instances` and the Kubernetes annotation `dnsweaver.dev/instances` narrow routing within the operator's configured scope. Named-record provider overrides take precedence. Route changes retire exact owned members live and after restart on TXT-capable providers; malformed selections, incomplete discovery and failed destinations preserve previous routes. Thanks to [@jhorn70](https://github.com/jhorn70) for the request. ([GitHub #183](https://github.com/maxfield-allison/dnsweaver/issues/183))

- **Provider-scoped record sets preserve every distinct A and AAAA member.** Claims are deduplicated only after provider routing and target resolution, so repeated claims for one target create one record while distinct Proxmox, Incus, or named-record targets remain separate members. Ownership markers, replacement, orphan cleanup, provider-route changes, restart recovery, and the deletion circuit breaker now operate on exact members without removing unrelated siblings. Built-in providers either delete an exact member or retain their documented safe limitation. ([GitHub #177](https://github.com/maxfield-allison/dnsweaver/issues/177))
- **Existing-record adoption can now be scoped to a provider, workload, or named record.** `DNSWEAVER_{NAME}_ADOPT_EXISTING` overrides the global policy for one provider. `dnsweaver.adopt` and `dnsweaver.dev/adopt` apply to every hostname found on a workload, including hostnames discovered through Traefik, while `dnsweaver.records.<name>.adopt` can narrow one named record. Workloads may always disable adoption. Enabling it from a workload requires `DNSWEAVER_{NAME}_ADOPT_EXISTING_ALLOW_OVERRIDES=true` on each provider that permits the takeover, so one label cannot grant itself access to every DNS backend. ([GitHub #178](https://github.com/maxfield-allison/dnsweaver/issues/178))

### Changed

- **Breaking: management endpoints now bind to loopback by default.** Remote health probes and Prometheus scrapers need an explicit listener address and network opt-in, with separate access restrictions. Bundled container and Kubernetes probes use local checks. See the [migration guide](https://github.com/maxfield-allison/dnsweaver/blob/v3.0.0/docs/observability.md#migrating-from-earlier-releases) before upgrading.

### Fixed

- **Technitium instances on different servers remain distinct backends.** The normal provider factory discarded the configured API URL from its backend identity, so instances serving the same zone on separate servers could be grouped together and leave the previous route stale when selection changed.
- **Kubernetes namespace filters now scope informer API requests.** Configured namespaces previously filtered the local cache only, so dnsweaver still required cluster-wide list/watch permissions. Each configured namespace now gets its own informer and can be authorized with namespace-scoped RBAC.
- **Managed mode now leaves unowned same-type records untouched when adoption is disabled.** A pre-existing A, AAAA, CNAME, or SRV record with a different target could previously be updated even though `ADOPT_EXISTING=false`. Adoption policy now guards ownership creation, provider-state updates, target changes, type-conflict replacement, and create-race conflicts through one decision path.
- **TXT reconciliation now converges without deleting unrelated values.** Ownership applies to exact TXT members, including quoted provider forms, so a second identical reconciliation is a no-op and authoritative mode does not widen a managed TXT change to other values at the same owner name.
- **Failed cross-type replacement attempts to restore the previous answer and ownership.** Replacing A/AAAA/CNAME records now compensates after a failed create instead of leaving the old answer deleted. The compensation is best effort and is reported if restoration itself fails.
- **Cloudflare update logs reflect the state accepted by the API.** The update response is parsed and compared with the request; normalized type, name, content, TTL, or proxy state is reported rather than silently logging only the requested values.

### Security

- Provider hints can narrow routing only to a provider that also matches the configured domain and workload-metadata scope; workload input cannot use an explicit provider name to widen operator policy.
- Provider HTTP clients reject redirects that change scheme, host, or effective port before copying custom credential headers. Same-origin redirects remain supported.
- Explicit TLS and secret-file configuration now fails closed. Invalid trust, client-certificate, minimum-version, or unreadable `*_FILE` settings stop provider construction or requests instead of falling back to a different credential or trust policy.
- dnsmasq managed files are replaced atomically and symlink targets are rejected for both local and SFTP writes. Remote atomic updates require the OpenSSH POSIX rename extension and fail closed when it is unavailable.
- Six dependency findings have narrowly scoped, time-bounded exceptions for the exact Docker client and `x/crypto` module/package reachability observed by the pinned scanner. They are due for review on 2026-10-16 and expire on 2026-12-16. Changed scope or a due review fails the gate; an available supported fix requires immediate maintainer review. GO-2026-5158 was fixed by the OpenTelemetry update and is not excepted.
- Readiness checks run on a bounded background interval and expose only an aggregate cached state, avoiding request-triggered provider calls and raw upstream error disclosure. A non-loopback listener requires a separate NetworkPolicy, firewall, or equivalent access restriction; the network opt-in does not provide authentication.

### Dependencies

- The supported Go 1.26 line is patched to Go 1.26.8, OpenTelemetry core is updated to 1.44.0, and `golang.org/x/crypto` is updated to 0.57.0 with its compatible transitive modules.

### CI

- Container publication now promotes the same amd64 and arm64 digests that passed runtime checks and vulnerability scanning. SBOMs, checksums and declared unsigned provenance accompany the release. Publication is manual, verifies the public tag, resumes matching drafts and refuses conflicting version tags; failed `latest` updates attempt rollback. See the [release procedure](https://github.com/maxfield-allison/dnsweaver/blob/v3.0.0/docs/contributing/releases.md).
- GitLab Go jobs use project-scoped dependency and compiler caches with bounded parallelism. Blocking lint retains package-loading timings and resource evidence without increasing its five-minute timeout.

- Vulnerability checks now run pinned `govulncheck` structured output through one fail-closed policy gate. Missing tools, timeouts, malformed or truncated output, scanner failure, unknown findings, and undecided exceptions all fail while retaining raw and normalized evidence.
- GitLab merge-request admission now covers Go, module, gate, workflow, Dockerfile, and entrypoint changes. Lint is blocking, tool and image versions are pinned, raw Go coverage is no longer mislabeled as Cobertura, and obsolete success-masking Swarm deployment jobs are removed.
- CodeQL is updated from 4.37.9 to 4.38.0.

## [2.8.2] - 2026-09-03

`v2.8.1` was tagged, but its image pipeline stopped before the public release
or multi-architecture images were published. `v2.8.2` contains the same
application fixes and dependency updates, plus the release-pipeline correction
below.

### CI

- **Release image jobs now complete on GitLab runners.** The internal image
  path follows `CI_REGISTRY_IMAGE`, and the built-image healthcheck test copies
  its fixture through the Docker API so host-socket runners do not need to
  resolve the job container's filesystem.
  ([GitHub #190](https://github.com/maxfield-allison/dnsweaver/pull/190))

## [2.8.1] - 2026-09-02

### Fixed

- **Container image defaults no longer override YAML logging and dry-run
  settings.** The official image no longer sets
  `DNSWEAVER_DRY_RUN=false`, `DNSWEAVER_LOG_LEVEL=info`, or
  `DNSWEAVER_LOG_FORMAT=json`. Those image defaults were treated as explicit
  environment overrides, making `reconciler.dry_run`, `logging.level`, and
  `logging.format` in configuration files unreachable. The compiled defaults
  remain `false`, `info`, and `json`, while values set by the operator still
  take precedence.
  Thanks to [@revgr](https://github.com/revgr) for the dry-run configuration
  fix.
  ([GitHub #184](https://github.com/maxfield-allison/dnsweaver/pull/184))
- **Container health checks now follow the configured server port.** The
  official image no longer forces `DNSWEAVER_HEALTH_PORT=8080`, so
  `server.port` in YAML works inside the container. Its built-in healthcheck
  resolves the same YAML and environment precedence as the server, including
  configs passed with `--config`, and probes the effective port without adding
  `wget` or `curl` to the runtime image.
  ([GitHub #187](https://github.com/maxfield-allison/dnsweaver/issues/187),
  [#188](https://github.com/maxfield-allison/dnsweaver/pull/188))

### Security

- **`golang.org/x/crypto` bumped from 0.55.0 to 0.56.0** for
  GO-2026-6354 and GO-2026-6355, which `govulncheck` found reachable through
  dnsweaver's SSH call paths.
  ([GitHub #186](https://github.com/maxfield-allison/dnsweaver/pull/186))

### Dependencies

- **DNS and Kubernetes modules updated.** `github.com/miekg/dns` moved from
  1.1.72 to 1.1.73, while `k8s.io/api`, `k8s.io/apimachinery`, and
  `k8s.io/client-go` moved from 0.36.3 to 0.37.0 along with their
  transitive dependency graph.
  ([GitHub #181](https://github.com/maxfield-allison/dnsweaver/pull/181))

### CI

- **CodeQL action bumped from 4.37.6 to 4.37.9.**
  ([GitHub #169](https://github.com/maxfield-allison/dnsweaver/pull/169),
  [#182](https://github.com/maxfield-allison/dnsweaver/pull/182))
- **Built-image healthcheck coverage now runs in both CI systems.** The GitHub
  Build job and GitLab amd64 image build start real images with YAML and
  environment-selected non-default ports, then verify that the container
  becomes healthy on the expected port.
  ([GitHub #188](https://github.com/maxfield-allison/dnsweaver/pull/188))

## [2.8.0] - 2026-08-23

### Fixed
- **Changing the Cloudflare proxied state did not reach existing records.** A
  `dnsweaver.proxied` label (or `dnsweaver.dev/proxied` annotation) was honored
  on creation and on a target change only; once a record existed with the
  right target it was skipped, so flipping the label on a proxied record left
  it proxied and no update was logged. The same was true of changing an
  instance's `PROXIED` default. The reconciler now asks the provider whether it
  would write different state for a record that already matches on hostname,
  type and target, and updates it in place when so. For Cloudflare that is the
  proxied flag, resolved exactly as a write resolves it (per-record override,
  then instance default, then the non-routable-target demotion), so a changed
  default is picked up as well as a changed label, and a record whose state
  already matches is never rewritten. Cloudflare's TTL 1 ("automatic") on
  proxied records is deliberately not compared, so steady state stays a no-op.
  Only records dnsweaver manages are updated this way (its own records, or any
  matching record with `ADOPT_EXISTING=true`); unmanaged records are left as
  found. A target change now also carries the per-record metadata, so updating
  a record that had `proxied=false` no longer re-proxies it. Providers other
  than Cloudflare are unaffected.
  Thanks to [@xd003](https://github.com/xd003) for the report.
  ([GitHub #170](https://github.com/maxfield-allison/dnsweaver/issues/170))
- **DHCP-configured LXC containers were skipped entirely.** IP resolution read
  the container's `net0` config and gave up when it found `ip=dhcp`, because a
  DHCP container's address exists only inside the running container. dnsweaver
  now falls back to `/nodes/{node}/lxc/{vmid}/interfaces`, which reports the
  live address from the container's network namespace, so DHCP containers get
  DNS records like every other workload. The endpoint requires only `VM.Audit`
  — already part of the documented role — and is queried only when the config
  comes up short, so statically addressed containers make the same number of
  API calls as before. On PVE releases that predate the endpoint the lookup
  fails softly and config-derived resolution is unchanged.
- **Only the first LXC network interface was considered.** A container with
  `net1`, `net2`, and so on had those interfaces ignored, so a container whose
  address lived on anything but `net0` resolved to nothing. Every `netN` entry
  is now read, in numeric order, and `DNSWEAVER_PROXMOX_INTERFACE_TAG_PREFIX`
  and `DNSWEAVER_PROXMOX_ALLOWED_INTERFACES` apply to containers the same way
  they already applied to VMs.
- **A pre-existing record of a conflicting type blocked the configured record
  forever.** When a hostname already held a CNAME at the time dnsweaver started
  managing it (created by hand, or left over from an earlier configuration) and
  the instance was configured for an A record, or the reverse, the conflict was
  reported as `skipping due to record type conflict` on every interval and
  nothing ever changed: the CNAME stayed and the A record was never created.
  Orphan cleanup could not help because the hostname was still desired, and
  `DNSWEAVER_ADOPT_EXISTING` was never consulted. The conflicting record is now
  deleted and replaced when the instance is allowed to delete it: authoritative
  mode, `DNSWEAVER_ADOPT_EXISTING=true`, or an ownership record showing the
  stale record is dnsweaver's own. Additive mode never deletes, so it still
  skips. When the record cannot be replaced the warning is logged once rather
  than every interval, and names the setting that would let dnsweaver resolve
  it. Dry-run reports what would be replaced; a failed delete marks the action
  failed and nothing is created on top of the leftover record.
  Thanks to [@xd003](https://github.com/xd003) for the report.
  ([GitHub #171](https://github.com/maxfield-allison/dnsweaver/issues/171))

### Added
- **Dual-stack support for the Proxmox source.** `DNSWEAVER_PROXMOX_IP_VERSION`
  selects which address families to resolve: `ipv4` (default, A records),
  `ipv6` (AAAA records), or `dual` (both, for guests that have both). Providers
  have supported AAAA for some time; the Proxmox source was discarding IPv6
  addresses before they ever reached one. Address family is now determined by
  parsing each address rather than by trusting the API's family label, because
  the QEMU guest agent reports `ipv4`/`ipv6` while the LXC interfaces endpoint
  passes through the kernel's `inet`/`inet6`. IPv6 unique local addresses
  (`fc00::/7`) are treated as valid targets for the same reason RFC 1918 space
  is: they are what homelab guests use. Link-local, documentation, and
  discard-prefix addresses are filtered.
- **PVE resource pools are exposed as workload labels.** Each pooled guest gets
  a `proxmox.pool/<pool>=true` label and a `pool` metadata key, so records can
  be routed by pool — the closest thing PVE has to a tenant boundary. Requires
  no new privilege; `Pool.Audit` was already required.

### Security
- **Go toolchain bumped to 1.26.6** (from 1.26.5) for five standard-library
  advisories that `govulncheck` had started flagging on every pull request:
  [GO-2026-6218](https://pkg.go.dev/vuln/GO-2026-6218) (`net/url`),
  [GO-2026-6090](https://pkg.go.dev/vuln/GO-2026-6090) (`crypto/tls`),
  [GO-2026-6089](https://pkg.go.dev/vuln/GO-2026-6089) (`net/http`),
  [GO-2026-5972](https://pkg.go.dev/vuln/GO-2026-5972) (`encoding/asn1`) and
  [GO-2026-5026](https://pkg.go.dev/vuln/GO-2026-5026) (`golang.org/x/net/idna`
  via `net/http`). The `golang:1.26.6-alpine` pins in `.gitlab-ci.yml` and the
  `Dockerfile` move with it, since neither reads `go.mod`.
- **`golang.org/x/mod` bumped to 0.40.0** for CVE-2026-56864 and CVE-2026-56865
  (a malicious GOSUMDB or GOPROXY could serve forged module data), which Trivy
  flagged on the release pipeline. The same tidy moved `x/net`, `x/text`,
  `x/tools` and `x/crypto` to their current releases.

## [2.7.3] - 2026-08-12

### Fixed
- **Coexisting record types were rejected as conflicts, stalling reconciliation.**
  Any existing record whose type differed from the desired one was treated as a
  conflict, so dnsweaver logged `skipping due to record type conflict` and made
  no changes. DNS only forbids one combination — a CNAME cannot share a name
  with any other record (RFC 1034 §3.6.2, RFC 2181 §10.1) — and that is now the
  only case that skips. A + AAAA dual-stack instances, SRV records, and HTTPS
  records may coexist as they do in real zones. This most often hit single
  Technitium instances on default settings: the companion HTTPS record dnsweaver
  creates itself was seen as a conflict on the next pass, so target changes
  stopped being applied after the first successful create, and deleting one
  record never restored it.
  Thanks to [@Entr04y](https://github.com/Entr04y) for the report.
  ([GitHub #165](https://github.com/maxfield-allison/dnsweaver/issues/165))
- **Technitium no longer attempts a companion HTTPS record for CNAME instances.**
  A CNAME is exclusive, so Technitium rejected the companion and dnsweaver
  logged a warning on every reconcile. Companions are now created for A and AAAA
  records only; hostnames fronted by a CNAME inherit the HTTPS record of the
  name they point at. Companions written by earlier releases are still deleted
  when their CNAME is removed.
  Thanks to [@Entr04y](https://github.com/Entr04y) for reporting the CNAME and
  HTTPS conflict.
  ([GitHub #165](https://github.com/maxfield-allison/dnsweaver/issues/165))
- **Self-referential CNAMEs are skipped instead of retried.** When the configured
  target is itself a discovered hostname — a reverse proxy with a router rule of
  its own — dnsweaver tried to create a CNAME pointing at its own name once per
  interval. It is now skipped with a single warning naming the hostname.
  Thanks to [@Entr04y](https://github.com/Entr04y) for reporting the
  self-referential CNAME.
  ([GitHub #165](https://github.com/maxfield-allison/dnsweaver/issues/165))

## [2.7.2] - 2026-08-07

### Changed
- **Cloudflare auto-disables proxying for non-routable targets.** An A/AAAA
  record whose target is a private or otherwise non-routable IP (RFC1918,
  loopback, link-local, IPv4 CGNAT `100.64.0.0/10`, IPv6 ULA `fc00::/7`, the
  unspecified address) can never be proxied by Cloudflare — it rejects such
  records with error `9003`. dnsweaver now detects this and creates the record
  unproxied instead of failing, logging a warning that names the target. An
  explicit per-record `proxied=true` on such a target is still demoted (it could
  only ever error), with a louder warning noting the override. CNAME targets are
  left untouched, since their routability can't be determined without a runtime
  lookup. This makes the `proxied` label unnecessary for internal records.
  Thanks to [@xd003](https://github.com/xd003) for requesting automatic proxy
  handling for non-routable targets.
  ([GitHub #161](https://github.com/maxfield-allison/dnsweaver/issues/161))

### Fixed
- **Source collision could drop a per-record `proxied` override.** When one
  workload exposed the same hostname via both a Traefik router rule and a native
  `dnsweaver.records.<name>.*` label, deduplication kept whichever source was
  listed first in `DNSWEAVER_SOURCES` rather than the more specific declaration.
  Because the Traefik source carries no per-record hints, a native
  `proxied=false` override (and its target) was silently discarded whenever
  Traefik was registered first, causing the provider default to apply — e.g. a
  Cloudflare `9003` error for a proxied record pointing at a private IP.
  Hostname collisions on a single workload are now resolved by explicit hint
  precedence: a candidate carrying record hints wins over one without,
  regardless of source ordering, and instance-selection metadata from the losing
  candidate is preserved. Same-workload multi-source declarations are no longer
  counted or warned as cross-workload duplicates.
  Thanks to [@xd003](https://github.com/xd003) for the report.
  ([GitHub #159](https://github.com/maxfield-allison/dnsweaver/issues/159))

## [2.7.1] - 2026-07-28

### Fixed
- **Dynamic target modes were rejected at startup.** A provider instance
  configured with `DNSWEAVER_{NAME}_TARGET_MODE` (`public` or `interface:<name>`)
  but no static `DNSWEAVER_{NAME}_TARGET` failed provider initialization with
  `target: required but not set`. Config loading accepted the mode, but the
  target mode was dropped before provider validation, which still required a
  literal target, so the feature's primary use case (resolve the target
  dynamically, no static IP) never started. The target mode now flows through to
  provider validation, which treats `TARGET` as an optional fallback whenever a
  mode is set. A static fallback, when provided, is still checked against the
  record type.
  Thanks to [@xd003](https://github.com/xd003) for requesting dynamic targets
  without a static IP.
  ([GitHub #130](https://github.com/maxfield-allison/dnsweaver/issues/130))

## [2.7.0] - 2026-07-28

### Added
- **Proxmox interface selection improvements.** `DNSWEAVER_PROXMOX_ALLOWED_INTERFACES`
  now matches interface-name prefixes (so `eth` matches `eth0`), per-VM interface
  tags from `DNSWEAVER_PROXMOX_INTERFACE_TAG_PREFIX` override the allow-list,
  and if no allowed or tagged interface resolves, dnsweaver falls back to the
  first non-loopback IPv4 address rather than skipping the VM.
  Thanks to [@agreenbhm](https://github.com/agreenbhm) for the interface
  selection improvements.
  ([#149](https://github.com/maxfield-allison/dnsweaver/pull/149))
- **Misspelled environment-prefix detection.** On startup dnsweaver scans the
  environment for variables whose prefix closely resembles `DNSWEAVER_` but is
  misspelled (for example `DNSWEVAER_CLOUDFLARE_TARGET_MODE`, with the `V` and
  `A` transposed) and logs a warning naming the corrected variable. Such
  variables were previously ignored silently and typically surfaced later as a
  confusing "required but not set" error for the value the user believed they
  had set. Only close misspellings of the prefix are flagged, so unrelated
  environment variables and correctly prefixed keys are never reported.
  ([GitHub #154](https://github.com/maxfield-allison/dnsweaver/issues/154))

### Fixed
- **Log injection via URLs in debug logs.** `sanitizeURL`, used when the HTTP
  transport logs request and response URLs at debug level, redacted sensitive
  query parameters but passed the rest of the URL through unchanged. A URL
  carrying CR/LF or other control characters could forge or split a log entry.
  The sanitizer now strips ASCII control characters from its output, resolving
  the CodeQL `go/log-injection` alerts.
  ([GitHub #155](https://github.com/maxfield-allison/dnsweaver/pull/155))

### Changed
- **Dependencies.** Bumped `prometheus/client_golang` to 1.24.1, `k8s.io/api`
  and `k8s.io/client-go` to 0.36.3, and the `actions/setup-go` and
  `actions/setup-python` CI actions to v7.
  ([GitHub #153](https://github.com/maxfield-allison/dnsweaver/pull/153),
  [#150](https://github.com/maxfield-allison/dnsweaver/pull/150),
  [#151](https://github.com/maxfield-allison/dnsweaver/pull/151))

## [2.6.0] - 2026-07-15

### Added
- **Incus server certificate pinning** (`DNSWEAVER_INCUS_TLS_PIN_SHA256`). Pin
  the Incus server's leaf certificate to a SHA-256 fingerprint to verify a
  self-signed server without a CA file and without disabling verification. This
  fixes remote HTTPS connections against Incus's default certificate, which
  carries only loopback SANs (`127.0.0.1`, `::1`) and so fails hostname
  verification against a LAN address. Trust-token enrollment now sets this pin
  automatically from the fingerprint embedded in the token (persisted as
  `server.fingerprint` in the cert store) so token onboarding over a remote
  address works out of the box. The pin is also usable standalone with a
  pre-provisioned certificate for a fully stateless setup. Thanks to
  [@jochumdev](https://github.com/jochumdev) for the report and repro.
  ([GitHub #148](https://github.com/maxfield-allison/dnsweaver/pull/148))
- **Incus trust-token authentication.** dnsweaver can enroll its own client
  certificate against the Incus API using a one-time trust token instead of a
  pre-provisioned certificate. Set `DNSWEAVER_INCUS_TRUST_TOKEN` and a writable
  `DNSWEAVER_INCUS_CERT_STORE`: on first start dnsweaver generates an ECDSA
  keypair + self-signed client certificate, registers it via `POST
  /1.0/certificates`, and persists it (mode `0600`) for reuse. Because trust
  tokens are single-use, subsequent starts reuse the persisted certificate and
  ignore the token (idempotent). When `DNSWEAVER_INCUS_PROJECTS` is set the
  certificate is registered restricted to those projects. Falls back to the
  existing `DNSWEAVER_INCUS_TLS_CERT_FILE` / `_KEY_FILE` when no token is set.
  Thanks to [@jochumdev](https://github.com/jochumdev) for the request and the
  reference flow. ([GitHub #134](https://github.com/maxfield-allison/dnsweaver/issues/134))
- **Automatic target IP detection** for provider instances. Set
  `DNSWEAVER_{NAME}_TARGET_MODE` to resolve a record's target at runtime instead
  of hardcoding it: `public` discovers the host's public IP via HTTP echo
  endpoints (with fallback and a configurable endpoint list), and
  `interface:<name>` reads the primary IP of a named network interface. The
  resolver is family-aware (A→IPv4, AAAA→IPv6; CNAME is rejected), keeps the last
  known-good value on failure (no DNS churn), and re-resolves every
  `DNSWEAVER_{NAME}_TARGET_REFRESH_INTERVAL` (default 5m), triggering a reconcile
  when the value changes. `DNSWEAVER_{NAME}_TARGET` becomes an optional fallback
  when a mode is set. Both modes work in-container with no extra mounts.
  Thanks to [@xd003](https://github.com/xd003) for the request.
  ([GitHub #130](https://github.com/maxfield-allison/dnsweaver/issues/130))
- **incus-compose label support** for the Incus source. [incus-compose](https://github.com/lxc/incus-compose)
  stores Compose `labels:` entries as `user.label.<key>` instance config keys.
  The Incus adapter now surfaces each such key under its stripped `<key>` form
  (in addition to the verbatim key), so the existing `traefik`, `caddy`,
  `nginx-proxy`, and `dnsweaver` sources consume incus-compose labels with no
  extra configuration. The Incus source's own hostname override also honors the
  de-prefixed `dnsweaver.hostname` label. The raw `user.label.*` key is always
  retained, and a stripped alias never overwrites an existing label.
  Thanks to [@jochumdev](https://github.com/jochumdev) for the request.
  ([GitHub #131](https://github.com/maxfield-allison/dnsweaver/issues/131))
- **Event-driven Incus source** for near-instant DNS updates. A new watcher
  subscribes to the Incus event stream (`/1.0/events`, lifecycle events) and
  triggers reconciliation the moment an instance changes, instead of waiting for
  the next poll tick. It mirrors the Docker watcher: debounced triggering (bursts
  such as `incus-compose up` collapse into a single reconcile), automatic
  reconnect with backoff, and graceful shutdown. The instance lister remains the
  source of truth and the periodic poll stays as a safety net. Uses the minimal
  `github.com/coder/websocket` dependency rather than the full Incus SDK.
  Thanks to [@jochumdev](https://github.com/jochumdev) for the request and
  guidance. ([GitHub #132](https://github.com/maxfield-allison/dnsweaver/issues/132))
- **Multi-project support for the Incus source.** A single dnsweaver instance can
  now watch many Incus projects, so one deployment can serve an entire cluster
  instead of running one dnsweaver per project. Set
  `DNSWEAVER_INCUS_ALL_PROJECTS=true` to watch every project (including ones
  created later) via the API's all-projects mode, or
  `DNSWEAVER_INCUS_PROJECTS=a,b,c` for an explicit list (projects that do not
  exist yet are still watched and picked up when they appear). The existing
  `DNSWEAVER_INCUS_PROJECT` single-project behavior is unchanged. All-projects
  mode requires server-wide credentials. Both the lister and the event watcher
  honor the selected scope. Thanks to
  [@jochumdev](https://github.com/jochumdev) for the request.
  ([GitHub #137](https://github.com/maxfield-allison/dnsweaver/issues/137))
- **Proxmox hostname override tags.** The Proxmox source now supports an
  optional `DNSWEAVER_PROXMOX_HOSTNAME_TAG_PREFIX` value to derive hostnames from
  tags using `<prefix>+<hostname>` syntax. Explicit FQDN overrides are accepted
  directly, and plain hostnames are combined with `DNSWEAVER_PROXMOX_DOMAIN_SUFFIX` when present.
  Thanks to [@agreenbhm](https://github.com/agreenbhm) for the hostname
  override tags.
  ([GitHub #144](https://github.com/maxfield-allison/dnsweaver/pull/144))

## [2.5.0] - 2026-07-09

### Added
- **pfSense provider** (`DNSWEAVER_{NAME}_TYPE=pfsense`) managing host overrides on
  pfSense's DNS Resolver (Unbound, default) or DNS Forwarder (Dnsmasq), selected with
  `ENGINE`. pfSense ships no REST API in its base system and Netgate offers no official
  one, so the provider targets the community
  [pfSense-pkg-RESTAPI](https://pfrest.org) v2 package (the de facto standard, CE and
  Plus). Ownership is tracked via a `dnsweaver:{instance}` marker in the host override
  description (host overrides carry no TXT), so operator-managed rows are never touched.
  A/AAAA in v1; dual-stack names merge into a single Unbound override (the DNS
  Forwarder's one-IP-per-override limit is surfaced as a clear error). REST-only
  transport keeps `config.xml`, HA (CARP/XMLRPC) sync, and backups consistent.
  Thanks to [@zeroware](https://github.com/zeroware) for requesting
  Unbound support.
  ([GitHub #114](https://github.com/maxfield-allison/dnsweaver/issues/114))

## [2.4.0] - 2026-07-08

Minor release focused on Docker connectivity robustness: an opt-in for reading
root-owned sockets (Synology), a bounded startup connection retry for label-driven
socket proxies, and a Go toolchain security bump.

### Added
- **`DNSWEAVER_DOCKER_GID` escape hatch** for reading a Docker socket whose group
  can't be auto-detected. The container entrypoint auto-detects a bind-mounted
  socket's GID and adds the unprivileged `dnsweaver` user to it, but deliberately
  skips GID 0 (root-owned sockets) rather than silently granting root-group
  access. Platforms that force a root-owned socket and won't let you change it
  (e.g. Synology Container Manager) can now set `DNSWEAVER_DOCKER_GID=0` to opt
  in explicitly — the process still drops to `uid 1000` via `su-exec`, only a
  supplementary group is added, so the application never runs as root. A loud
  startup warning is emitted for the GID-0 case.
  Thanks to [@boomam](https://github.com/boomam) for the Docker socket
  permission report.
  ([GitHub #79](https://github.com/maxfield-allison/dnsweaver/issues/79))
- **Bounded Docker startup connection retry** (`DNSWEAVER_DOCKER_CONNECT_TIMEOUT`,
  default `30s`). dnsweaver now retries the initial Docker connection with capped
  backoff before failing hard, instead of exiting on the first error. This fixes
  a startup race with label-driven socket proxies (e.g. `wollomatic/socket-proxy`)
  that only authorize dnsweaver's container a few seconds after it starts — the
  first `Info`/`ping` call would hit `403`/`405` and the process would exit. It
  logs `waiting for docker endpoint to become available` at INFO until connected.
  Set `DNSWEAVER_DOCKER_CONNECT_TIMEOUT=0` for strict fail-fast. Deterministic
  misconfiguration (Swarm forced but node is not a manager) still fails
  immediately.
  Thanks to [@Entr04y](https://github.com/Entr04y) for the report.
  ([GitHub #125](https://github.com/maxfield-allison/dnsweaver/issues/125))

### Changed
- Deprecation notices for the legacy TLS aliases (`INSECURE_SKIP_VERIFY`,
  `DNSWEAVER_PROXMOX_VERIFY_TLS`) no longer claim removal "in v2.0" — the
  project is already past v2.0 and the aliases still ship. The operator-facing
  log warnings now say "a future major release."

### Security
- Bumped the Go toolchain to **1.26.5** to pick up the `crypto/tls` fix for
  [GO-2026-5856](https://pkg.go.dev/vuln/GO-2026-5856) (Encrypted Client Hello
  privacy leak). `go.mod`, the Dockerfile `GO_VERSION`, and the GitLab CI base
  image are bumped in lock-step.

### Documentation
- Made the **Docker socket proxy** the recommended standalone deployment path,
  with a full runnable example
  ([`docs/examples/docker-compose.socket-proxy.example.yml`](docs/examples/docker-compose.socket-proxy.example.yml))
  and a Synology-specific section covering the root-owned socket case. Documented
  socket permissions, the non-root privilege drop, and `DNSWEAVER_DOCKER_GID`.
  Thanks to [@boomam](https://github.com/boomam) for the Docker socket
  permission report.
  ([GitHub #79](https://github.com/maxfield-allison/dnsweaver/issues/79))
- Documented the Cloudflare per-host **`proxied` override** in the native Label
  Reference (`dnsweaver.proxied` and `dnsweaver.records.<name>.proxied`, plus
  `dnsweaver.records.<name>.meta.<key>`), with a worked example on the native
  labels and Cloudflare provider pages. Previously the override was usable but
  undocumented. ([discussion #113](https://github.com/maxfield-allison/dnsweaver/discussions/113))
- Added the `incus` source to the `DNSWEAVER_SOURCES` enumeration and refreshed
  stale "will be removed in v2.0" deprecation notes across the provider,
  environment, FAQ, and Proxmox source pages.

## [2.3.0] - 2026-07-04

Minor release adding the OPNsense DNS provider and a standalone platform mode for
running dnsweaver without Docker or Kubernetes.

### Added
- **Standalone platform mode** (`DNSWEAVER_PLATFORM=none`, alias `standalone`).
  dnsweaver can now run as a bare binary on a host, VM, or LXC with no Docker or
  Kubernetes runtime — previously it always created a Docker (or Kubernetes)
  client at startup and exited fatally with `Cannot connect to the Docker
  daemon` even when only non-container sources were configured. With `none`, no
  container-runtime client is created; configure at least one non-container
  source instead — a Proxmox VE source (`DNSWEAVER_PROXMOX_URL`), an Incus
  source (`DNSWEAVER_INCUS_URL`/`DNSWEAVER_INCUS_SOCKET_PATH`), or a
  file-discovery source (e.g. `DNSWEAVER_SOURCE_TRAEFIK_FILE_PATHS`). Startup
  fails with an actionable error if `none` is set without any such source.
  Thanks to [@Tanis74](https://github.com/Tanis74) for the request.
  ([GitHub #116](https://github.com/maxfield-allison/dnsweaver/issues/116))
- **OPNsense provider** with pluggable engine backend for **Unbound** and
  **Dnsmasq** (OPNsense 24.7+), driven by the OPNsense REST API
  ([GitHub #114](https://github.com/maxfield-allison/dnsweaver/issues/114),
  GitLab #188). One provider covers both DNS engines OPNsense ships with;
  pick with `DNSWEAVER_{NAME}_ENGINE=unbound|dnsmasq` (default `unbound`).
  Ownership is tracked via a `dnsweaver:{instance}` prefix on the host
  override's description field, since neither engine's host overrides support
  TXT records — dnsweaver only lists and mutates rows it owns, so
  operator-managed host overrides in the OPNsense GUI are always safe.
  Post-write reload behavior is controlled by
  `DNSWEAVER_{NAME}_RECONFIGURE_MODE` (`per_write` default, or `never`).
  Supports A/AAAA in v1; see
  [docs/providers/opnsense.md](docs/providers/opnsense.md).
  Thanks to [@zeroware](https://github.com/zeroware) for requesting
  Unbound support.

## [2.2.1] - 2026-07-03

Patch release rolling up TLS diagnostics, RFC 2136 TTL hardening, a Go toolchain
+ dependency bump for CVE coverage, docs/SEO polish, and the sync-workflow tag
idempotency fix. No new features and no breaking changes.

### Changed
- **TLS file permission errors now name the runtime uid/gid.** The container
  drops privileges to the unprivileged `dnsweaver` user (uid/gid `1000`) via
  `su-exec`, so a CA bundle, client certificate, or private key mounted
  `root:root 0600` fails with `permission denied` even when the container is
  started as root. The error message now reports the uid/gid the process
  actually runs as and points at the fix, so operators no longer burn time
  thinking "but I AM root."
  Thanks to [@jeabapLANG](https://github.com/jeabapLANG) for the report.
  ([#90](https://github.com/maxfield-allison/dnsweaver/issues/90),
  [#98](https://github.com/maxfield-allison/dnsweaver/pull/98))
- **Go toolchain pinned to 1.26.4** (from 1.25.11). `k8s.io/{apimachinery,
  client-go}` 0.36 requires Go 1.26; pinning the patch release pulls in the
  standard-library fixes for 13 CVEs present in 1.26.0 (`crypto/x509`,
  `crypto/tls`, `net/http`, `net/url`, `os`, `mime`, `net/textproto`), keeping
  `govulncheck` green.
  ([#109](https://github.com/maxfield-allison/dnsweaver/pull/109))

### Fixed
- **RFC 2136 record TTL conversion is now clamped on both bounds.**
  `record.TTL` is a platform `int` that can exceed `uint32` or be negative;
  the existing conversion clamped the upper bound only, so a negative TTL
  would wrap to a large `uint32`. TTLs are now clamped through an explicit
  `clampTTL` helper (`v<0 → 0`, `v>MaxUint32 → MaxUint32`) that CodeQL
  recognizes as a bounds check, closing the
  `go/incorrect-integer-conversion` alert without relying on Go's `min`/`max`
  builtins.
  ([#108](https://github.com/maxfield-allison/dnsweaver/pull/108),
  [#110](https://github.com/maxfield-allison/dnsweaver/pull/110))
- **GitHub→GitLab tag sync no longer creates spurious "tag differs" pipelines.**
  The sync workflow now compares peeled commit SHAs when checking whether an
  existing tag matches, so annotated tags (which point at a tag object, not a
  commit) are treated as equivalent to their commit-pointing counterparts.
  ([#97](https://github.com/maxfield-allison/dnsweaver/pull/97))

### Dependencies
- Bumped the `go-dependencies` group:
  `golang.org/x/crypto` 0.52.0 → 0.53.0, `k8s.io/apimachinery` and
  `k8s.io/client-go` 0.35.2 → 0.36.2.
  ([#109](https://github.com/maxfield-allison/dnsweaver/pull/109))
- Bumped GitHub Actions to current majors:
  `actions/setup-go` 5→6 ([#101](https://github.com/maxfield-allison/dnsweaver/pull/101)),
  `actions/configure-pages` 4→6 ([#102](https://github.com/maxfield-allison/dnsweaver/pull/102)),
  `github/codeql-action` 3→4 ([#103](https://github.com/maxfield-allison/dnsweaver/pull/103)),
  `actions/setup-python` 5→6 ([#104](https://github.com/maxfield-allison/dnsweaver/pull/104)),
  `actions/checkout` 4→7 ([#105](https://github.com/maxfield-allison/dnsweaver/pull/105)),
  `actions/upload-pages-artifact` 3→5 ([#111](https://github.com/maxfield-allison/dnsweaver/pull/111)),
  `actions/deploy-pages` 4→5 ([#112](https://github.com/maxfield-allison/dnsweaver/pull/112)).

### Documentation
- Added a **TLS Certificate File Permissions** section to the environment
  reference (chown / group-readable / Docker secrets recipes), linked from the
  README TLS section and every provider's mTLS example (Technitium, AdGuard,
  Cloudflare, Pi-hole, Webhook) plus the Proxmox source.
  Thanks to [@jeabapLANG](https://github.com/jeabapLANG) for the report.
  ([#90](https://github.com/maxfield-allison/dnsweaver/issues/90))
- **Discoverability & SEO pass:** added a "Why dnsweaver?" positioning section
  and a Star History chart to the README, published a Docker Hub overview
  (`docker/DOCKERHUB.md`) with a CI job that pushes it to Docker Hub's
  `full_description` on release, and added SEO meta descriptions to provider,
  source, deployment, and getting-started pages (coverage went from 10/46 to
  every high-intent page).
  ([#107](https://github.com/maxfield-allison/dnsweaver/pull/107))

### Repository
- Community-health scaffolding: `CODE_OF_CONDUCT.md`, issue and PR templates,
  Dependabot config for Go / GitHub Actions / Docker, CodeQL analysis workflow,
  and a CI status badge in the README.
  ([#100](https://github.com/maxfield-allison/dnsweaver/pull/100))

### CI
- **GitLab CI runner image and Dockerfile builder image bumped to
  `golang:1.26.4-alpine`** to match the `go.mod` toolchain pin from #109. The
  initial `v2.2.1` tag pipeline failed with
  `go.mod requires go >= 1.26.4 (running go 1.25.11)`; this bumps both build
  surfaces in lock-step.

## [2.2.0] - 2026-06-22

### Added
- **Incus platform source** (`DNSWEAVER_SOURCES=incus`). Discovers running Incus
  system containers and virtual machines and creates DNS `A` records mapping
  each instance to its resolved IP address. Connects either to a local Unix
  socket (`DNSWEAVER_INCUS_SOCKET_PATH`) or a remote HTTPS endpoint
  (`DNSWEAVER_INCUS_URL`) secured with a client certificate — the two are
  mutually exclusive. Per-source configuration:
  - `DNSWEAVER_INCUS_PROJECT` — restrict discovery to a single Incus project.
  - `DNSWEAVER_INCUS_STATE_FILTER` — instance status filter (default `running`).
  - `DNSWEAVER_INCUS_DOMAIN_SUFFIX` — domain appended to instance names
    (e.g. `webserver` → `webserver.home.example.com`).
  - `DNSWEAVER_INCUS_TARGET_MODE` — `guest-ip` (default, A record per instance
    IP) or `instance` (defer record type/target to the matching provider, for
    CNAME-to-reverse-proxy setups).
  - `DNSWEAVER_INCUS_TLS_*` — unified TLS surface (custom CA, mTLS client cert,
    SNI override, configurable minimum version) for remote HTTPS access.

  Hostname precedence: a `user.dnsweaver.hostname` instance config key (verbatim
  override) > an instance name that is already an FQDN > `<name>.<domain>`.
  Instances with no resolvable IP are skipped as a liveness gate. The source is
  auto-registered when an Incus endpoint is configured.
  Thanks to [@silopolis](https://github.com/silopolis) for the request.
  ([#95](https://github.com/maxfield-allison/dnsweaver/issues/95))

### Fixed
- **Documentation:** the landing-page "Supported Providers" table and the
  testing record-type support matrix were missing the OVHcloud and PowerDNS
  providers added in 2.1.0 (the matrix also omitted AdGuard Home). Both now
  list all nine providers, matching the provider reference and `mkdocs` nav.

## [2.1.0] - 2026-06-21

### Added
- **OVHcloud DNS provider** (`TYPE=ovh`). Manages `A`, `AAAA`, `CNAME`, `SRV`,
  and `TXT` records in OVH DNS zones via the OVH API. Authenticates with an
  application key, application secret, and consumer key (all support the `_FILE`
  suffix for Docker/Kubernetes secrets) and signs requests against OVH server
  time. Per-instance configuration:
  - `DNSWEAVER_{NAME}_APPLICATION_KEY` / `_APPLICATION_SECRET` / `_CONSUMER_KEY`
    — OVH API credentials (required).
  - `DNSWEAVER_{NAME}_ENDPOINT` — API region (`ovh-eu` default, plus `ovh-ca`,
    `ovh-us`, `kimsufi-*`, `soyoustart-*`).
  - `DNSWEAVER_{NAME}_ZONE` — DNS zone name (required).
  - `DNSWEAVER_{NAME}_TTL` — record TTL (default `3600`, minimum `60`, or `0`
    for the zone default).
  Hostnames are converted to zone-relative subdomains automatically and the zone
  is refreshed after every change so updates propagate without manual steps. The
  provider supports native in-place updates and shares the unified TLS
  configuration surface (`DNSWEAVER_{NAME}_TLS_*`).
  Thanks to [@webalexeu](https://github.com/webalexeu) for the provider.
  ([#93](https://github.com/maxfield-allison/dnsweaver/pull/93))
- **PowerDNS provider via the native Authoritative HTTP API** (`TYPE=powerdns`).
  Manages A/AAAA/CNAME/SRV/TXT records in a pre-existing zone using the PowerDNS
  `/api/v1` REST API with `X-API-Key` authentication, including native in-place
  updates and TXT ownership tracking. This complements the existing
  [RFC 2136](https://maxfield-allison.github.io/dnsweaver/providers/rfc2136/)
  path (which drives PowerDNS over DNS UPDATE/TSIG). New per-instance variable
  `DNSWEAVER_{NAME}_SERVER_ID` (default `localhost`).
  Thanks to [@seitzbg](https://github.com/seitzbg) for the provider.
  ([#94](https://github.com/maxfield-allison/dnsweaver/pull/94))

## [2.0.0] - 2026-06-21

This release contains no runtime behavior changes. It is a breaking release
solely because the Go module path changed, which requires a major version bump
under Semantic Versioning. It also re-architects the project's collaboration and
release workflow.

### Changed
- **BREAKING: module path is now `github.com/maxfield-allison/dnsweaver`**
  (previously a private GitLab path). Public consumers can now `go get` the
  module by its declared path, and `pkg.go.dev` can resolve it. Anyone importing
  the previous path must update their imports. No runtime behavior changed.

### Infrastructure
- **GitHub is now the source of truth and collaboration surface.** Issues, pull
  requests, code review, and releases live on GitHub; the project follows GitHub
  Flow with `main` as the always-releasable trunk. External contributions are
  now possible — the previous GitLab→GitHub force-push mirror that clobbered
  merges has been removed.
- **Free PR validation on GitHub Actions** (`lint`, `test -race`, `build`,
  `govulncheck`) runs on every pull request.
- **GitLab remains the release engine**, building multi-arch images
  (GHCR + Docker Hub) and publishing GitHub Releases on version tags. `main` and
  tags are synced one-way GitHub→GitLab.
- Removed the dead `advanced-git-sync` integration.
## [1.6.0] - 2026-06-10

### Added
- **SSH remote management for the dnsmasq provider is now functional**
  ([GitHub #91](https://github.com/maxfield-allison/dnsweaver/issues/91),
  GitLab #186). SSH mode was documented and config-validated since v0.7.0 but
  the transport was never wired into the provider, so every reload ran inside
  the dnsweaver container instead of on the remote host (producing errors such
  as `exec: "supervisorctl": executable file not found in $PATH`). The provider
  now uses the shared `pkg/sshutil` package: SFTP writes the managed config file
  on the remote host and SSH exec runs `RELOAD_COMMAND` there. No shared volumes
  or local mounts are required.
  Thanks to [@FaBMak](https://github.com/FaBMak) for the report.
- **SSH host key verification via `known_hosts`** (GitLab #153). Two new
  per-instance variables for the dnsmasq provider:
  - `DNSWEAVER_{NAME}_SSH_KNOWN_HOSTS_FILE` — path to an OpenSSH `known_hosts`
    file used to verify the remote host key. Supports the `_FILE` suffix for
    Docker secrets.
  - `DNSWEAVER_{NAME}_SSH_STRICT_HOST_KEY_CHECKING` — `true` (default) or
    `false`. When enabled, a `known_hosts` file is required and a changed or
    unknown host key fails the connection fast with a clear error.
  Host-key verification lives in `pkg/sshutil`, so it is reusable by any future
  SSH-based provider.
- `Closer` interface in `pkg/provider`. Providers that hold long-lived
  connections (such as the dnsmasq SSH transport) are now closed cleanly when
  the registry shuts down.

### Changed
- **SSH host key verification is enabled by default** for the dnsmasq provider
  (`SSH_STRICT_HOST_KEY_CHECKING=true`). Because SSH mode never actually
  connected before this release, there is no practical behavior change for
  existing deployments. Operators who want the previous unverified behavior can
  set `SSH_STRICT_HOST_KEY_CHECKING=false` (insecure; a warning is logged on
  every connection).
- SSH-configured dnsmasq instances now **fail fast at startup** if the remote
  host is unreachable or the host key cannot be verified, instead of silently
  falling back to local execution.

### Fixed
- dnsmasq reload commands configured for SSH mode now execute on the remote host
  via SSH exec rather than inside the dnsweaver container.
  Thanks to [@FaBMak](https://github.com/FaBMak) for the report.
  ([GitHub #91](https://github.com/maxfield-allison/dnsweaver/issues/91)).

### Security
- **Go toolchain updated from 1.25.10 to 1.25.11**, resolving three standard
  library advisories surfaced by `govulncheck`: `GO-2026-5037` (`crypto/x509`),
  `GO-2026-5038` (`mime`), and `GO-2026-5039` (`net/textproto`).
- **`go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp` updated
  from v1.39.0 to v1.43.0** (transitive via the Docker SDK), resolving
  `CVE-2026-39882`.

## [1.5.0] - 2026-05-28

### Added
- **Unified TLS configuration across every HTTP provider and the Proxmox
  source** ([GitHub #89](https://github.com/maxfield-allison/dnsweaver/issues/89),
  GitLab #183). A single `httputil.TLSConfig` now drives TLS for `technitium`,
  `adguard`, `cloudflare`, `pihole`, `webhook`, and the Proxmox VE client.
  New per-instance environment variables (also accepted as
  `DNSWEAVER_PROXMOX_TLS_*`):
  - `DNSWEAVER_{NAME}_TLS_CA_FILE` — PEM CA bundle **appended** to the system
    trust pool (private/internal CAs no longer require disabling verification).
  - `DNSWEAVER_{NAME}_TLS_CERT_FILE` / `_TLS_KEY_FILE` — client certificate
    for **mutual TLS** authentication (resolves the original ask in #89).
  - `DNSWEAVER_{NAME}_TLS_SERVER_NAME` — SNI / verification hostname override
    for IP-addressed connections or split-horizon names.
  - `DNSWEAVER_{NAME}_TLS_MIN_VERSION` — `1.2` (default) or `1.3`.
  - `DNSWEAVER_{NAME}_TLS_SKIP_VERIFY` — canonical name for the legacy
    `INSECURE_SKIP_VERIFY` flag.

  Thanks to [@jeabapLANG](https://github.com/jeabapLANG) for requesting
  mutual TLS support.
- TLS minimum version pinned explicitly to **TLS 1.2** by default. See
  `SECURITY.md`.

### Changed
- **Proxmox HTTP client now uses a transport cloned from
  `http.DefaultTransport`** instead of a bare `&http.Transport{}`. This enables
  HTTP/2 negotiation, proxy environment variables, dial/idle timeouts, and
  shared connection pooling for PVE API traffic — previously all of these were
  silently disabled.
- The shared `httputil` client preserves the same cloned-transport behavior
  whenever a custom TLS configuration is supplied (including skip-verify),
  fixing a long-standing transport-loss bug.
- `technitium.Client.WithInsecureSkipVerify(bool)` now **composes** with any
  pre-existing HTTP client options instead of replacing the entire
  `httpClient`, preventing accidental loss of user-supplied timeouts or
  transports.

### Deprecated
- `DNSWEAVER_{NAME}_INSECURE_SKIP_VERIFY` — use `DNSWEAVER_{NAME}_TLS_SKIP_VERIFY`.
  The legacy variable is auto-migrated at load time with a `WARN` log; it will
  be removed in v2.0.
- `DNSWEAVER_PROXMOX_VERIFY_TLS` (note the inverted polarity) — use
  `DNSWEAVER_PROXMOX_TLS_SKIP_VERIFY`. Auto-migrated at load time with a
  `WARN` log; will be removed in v2.0.

### Fixed
- `httputil.NewClient` no longer discards `http.DefaultTransport` when
  configured with `TLSSkipVerify=true`. HTTP/2 and the shared connection pool
  are now preserved in every TLS configuration. Regression test added.
- Registry HTTP-level `TLSSkipVerify` is now actually consumed by provider
  factories (previously it was set but the per-provider TLS path always took
  precedence, making the registry-level toggle dead code).

### Security
- Bump `golang.org/x/crypto` to `v0.52.0` and `golang.org/x/net` to `v0.55.0`
  to patch govulncheck advisories GO-2026-5013, GO-2026-5017, GO-2026-5018,
  GO-2026-5019, GO-2026-5020 (x/crypto) and GO-2026-5026 (x/net). Closes #184.

## [1.4.6] - 2026-05-12

### Fixed
- **Regression from #86: legitimate fan-out to distinct backends was being
  collapsed.** The first-match-wins fix in
  [#86](https://github.com/maxfield-allison/dnsweaver/issues/86) treated *every*
  pair of overlapping instances as a conflict, including the supported case of
  intentionally writing the same hostname to two different DNS backends (e.g.
  internal Technitium + external Cloudflare for a split-horizon setup). Only
  the first instance in declaration order would write; the rest were silently
  dropped. Precedence is now scoped to a *backend identity* tuple
  `(provider type, endpoint, zone) × record type`. Distinct backends each get
  their write; only instances pointing at the same physical zone collapse to
  the first declared. A startup-time `WARN` enumerates colliding instances so
  misconfigurations remain visible. Backward-compatible: out-of-tree providers
  that don't implement the new optional `provider.Identifiable` interface fall
  back to type-only identity, preserving #86's behavior for them. Closes
  upstream [#88](https://github.com/maxfield-allison/dnsweaver/issues/88).
  Thanks to [@Dampfwalze](https://github.com/Dampfwalze) for the regression
  report and clear reproducer.

## [1.4.5] - 2026-05-10

### Security
- **Bumped Go toolchain to 1.25.10** (CI image, Dockerfile, `go` directive) to
  pick up stdlib fixes for [GO-2026-4971](https://pkg.go.dev/vuln/GO-2026-4971)
  and the `net/http` portion of
  [GO-2026-4918](https://pkg.go.dev/vuln/GO-2026-4918).
- **Bumped `golang.org/x/net` to v0.53.0** for the module portion of
  [GO-2026-4918](https://pkg.go.dev/vuln/GO-2026-4918).
- **Bumped `go.opentelemetry.io/otel` to v1.41.0** to address
  [CVE-2026-29181](https://avd.aquasec.com/nvd/cve-2026-29181) (HIGH):
  multi-value `baggage` header extraction caused excessive allocations,
  enabling a remote DoS amplification. Pulled in transitively via the Docker
  client SDK; no dnsweaver code changes required.

### Fixed
- **Multiple instances fighting over the same record (race condition).** When
  more than one provider instance matched the same hostname — typically because
  `DNSWEAVER_{NAME}_ENTRYPOINTS` filters did not disambiguate them (a hostname
  missing the filtered metadata key is treated as a wildcard) — every matching
  instance wrote the record on every reconciliation. Each provider's cached
  view of the zone was stale relative to the others' writes, so the apparent
  owner alternated each cycle and the record's target flapped between targets.
  `ensureRecord` now respects first-match-wins per the documented contract:
  only the first instance in `DNSWEAVER_INSTANCES` declaration order writes,
  and a `WARN` is logged when overlap is detected so users can narrow scopes
  with `DNSWEAVER_{NAME}_ENTRYPOINTS` (or other metadata filters). Closes
  upstream [#86](https://github.com/maxfield-allison/dnsweaver/issues/86).
  Thanks to [@Dampfwalze](https://github.com/Dampfwalze) for the reproducer
  and detailed log analysis.
- **Reconciler: stopped re-issuing ownership TXT creates every cycle.** Once a
  hostname's `_dnsweaver.<host>` TXT record existed, dnsweaver still POSTed a
  duplicate-create on every reconciliation. dnsweaver swallowed the resulting
  conflict, but upstream DNS servers logged each one as an error — Technitium
  in particular wrote a full `DnsWebServiceException: Cannot add record: record
  already exists` stack trace per managed hostname per cycle. `ensureOwnership
  Record` now consults the per-cycle record cache and short-circuits when it
  already shows our ownership TXT, eliminating the redundant API call across
  all providers. Closes upstream
  [#87](https://github.com/maxfield-allison/dnsweaver/issues/87). Thanks to
  [@Dampfwalze](https://github.com/Dampfwalze) for the report and Technitium
  log evidence.

## [1.4.4] - 2026-05-02

### Fixed
- **AdGuard Home: `USERNAME` env var was silently dropped during config load.**
  `USERNAME` was missing from `providerConfigFields`, so
  `DNSWEAVER_<INSTANCE>_USERNAME` never reached the provider's `LoadConfigFromMap`.
  The AdGuard provider then failed validation with `USERNAME is required` even
  when the variable was clearly set, making the provider impossible to configure
  via environment variables. Added `USERNAME` (and clarified `PASSWORD` shared
  use) to the field list, plus regression tests for both direct and `_FILE`
  secret loading. Closes upstream
  [#85](https://github.com/maxfield-allison/dnsweaver/issues/85). Thanks to
  [@XayneCast](https://github.com/XayneCast) for the report.

## [1.4.3] - 2026-04-30

### Fixed
- **Technitium: CNAME updates were silently a no-op.** `UpdateCNAMERecord` sent
  the new target as `newCname`, which is not a valid Technitium API parameter.
  The request matched the existing record by `cname=<old>` and applied no
  change, while the dnsweaver log claimed success. The fix sends `cname=<new>`
  (CNAME records are unique per name, so the API identifies the record by
  `domain`+`type` alone). Regression test added that asserts `newCname` is
  never sent. Closes upstream
  [#84](https://github.com/maxfield-allison/dnsweaver/issues/84). Thanks to
  [@Dampfwalze](https://github.com/Dampfwalze) for the detailed bug report
  including the Technitium server log proving the no-op.

## [1.4.2] - 2026-04-29

### Added
- **Traefik: `DNSWEAVER_SOURCE_TRAEFIK_DEFAULT_ENTRYPOINTS`** — source-level
  setting that mirrors Traefik's
  [`entryPoints.<name>.asDefault = true`](https://doc.traefik.io/traefik/reference/install-configuration/entrypoints/#opt-asdefault)
  configuration. When set, Traefik routers without an explicit `entryPoints`
  declaration (label or static config) fan out one extraction per default
  entrypoint instead of being treated as wildcard. Required for users with
  `asDefault` flagged in Traefik so unlabeled routers don't silently
  over-publish records to all dnsweaver instances. Unset preserves prior
  wildcard behavior.
  Thanks to [@Dampfwalze](https://github.com/Dampfwalze) for first requesting
  per-entrypoint routing. Closes #180.
  Refs upstream
  https://github.com/maxfield-allison/dnsweaver/issues/82.

## [1.4.1] - 2026-04-27

### Fixed
- **Technitium: `AUTO_HTTPS_RECORDS` and `AUTO_HTTPS_ALPN` env vars are now
  respected.** Previously these settings were silently ignored because they
  were never wired through `internal/config`'s provider-config field list, so
  the Technitium provider always saw the default (`AUTO_HTTPS_RECORDS=true`)
  regardless of what the user set. Setting
  `DNSWEAVER_{INSTANCE}_AUTO_HTTPS_RECORDS=false` now correctly disables
  companion HTTPS record creation.
  Thanks to [@DJKatastrof](https://github.com/DJKatastrof) for the report.
  Fixes
  [#83](https://github.com/maxfield-allison/dnsweaver/issues/83).

## [1.4.0] - 2026-04-27

### Added
- **Proxmox: opt-in `DNSWEAVER_PROXMOX_TARGET_MODE`**. Adds a new env var
  controlling how the Proxmox source resolves DNS targets. Default `guest-ip`
  preserves today's behavior (A record per VM IP). New `instance` mode emits
  the hostname only and defers `RECORD_TYPE` and `TARGET` to the matching
  provider instance — enabling, for example, CNAMEs from every Proxmox
  workload to a reverse proxy.
  Thanks to [@DJKatastrof](https://github.com/DJKatastrof) for the report. Closes #81.
  ([#81](https://github.com/maxfield-allison/dnsweaver/issues/81))
- **Traefik per-entrypoint routing**: Routers bound to multiple Traefik
  entrypoints now produce one extraction per `(host, entrypoint)` pair,
  and provider instances can opt in to entrypoint-scoped matching via
  `DNSWEAVER_{NAME}_ENTRYPOINTS`. Hostnames carry generic
  `Metadata` (currently `traefik.entrypoint`); instances filter on it
  with AND-of-OR semantics, treating missing keys as wildcards so
  pre-1.4 configs are unchanged. Enables split LAN/VPN DNS targets from
  a single Traefik router.
  Thanks to [@Dampfwalze](https://github.com/Dampfwalze) for the request. Closes #178.
  Refs upstream
  https://github.com/maxfield-allison/dnsweaver/issues/82.

### Fixed
- **Proxmox: instance `TARGET` was silently ignored**. Previously the source
  unconditionally set `RecordHints.Target` to the VM's IP, overriding any
  configured `DNSWEAVER_{INSTANCE}_TARGET` and forcing `RECORD_TYPE=A`. Users
  who wanted to point Proxmox-discovered hostnames at a reverse proxy could
  not do so. Now opt-in via `DNSWEAVER_PROXMOX_TARGET_MODE=instance` (see
  Added). Default behavior is unchanged.
  Thanks to [@DJKatastrof](https://github.com/DJKatastrof) for the report. Closes #81.
  ([#81](https://github.com/maxfield-allison/dnsweaver/issues/81))

## [1.3.0] - 2026-04-23

### Added
- **Caddy source**: Extract hostnames from Docker containers that use
  [caddy-docker-proxy](https://github.com/lucaslorentz/caddy-docker-proxy)
  style labels (`caddy=app.example.com` or indexed `caddy_0`, `caddy_1`).
  Enable with `DNSWEAVER_SOURCES=caddy` (combinable with other sources).
  Caddyfile discovery is not included — only Docker labels are parsed.
  Closes #175.
- **nginx-proxy source**: Extract hostnames from Docker containers that
  declare a `VIRTUAL_HOST` in the jwilder/nginx-proxy convention.
  Recognizes both the literal `VIRTUAL_HOST` label and the canonical
  `com.nginx-proxy.virtual_host` label; comma-separated hostnames are
  supported. Env-var extraction (upstream jwilder reads from container
  environment) is not yet supported and is tracked separately.
  Enable with `DNSWEAVER_SOURCES=nginx-proxy`.
  Closes #174.

### Fixed
- **Proxmox: filter non-routable IPs from guest-agent and LXC responses**.
  The guest-agent and LXC `net0` parsers were returning loopback, link-local,
  and other non-routable addresses alongside real LAN IPs, producing
  unusable A records. All RFC 5735 / RFC 4291 non-routable ranges are now
  filtered out at the source (loopback, link-local, multicast, broadcast,
  unspecified, documentation, benchmarking, IPv6 ULA non-fc00::/7 edges,
  etc.).
  Thanks to [@jaykumar2001](https://github.com/jaykumar2001) for the report.
  ([#80](https://github.com/maxfield-allison/dnsweaver/issues/80))
- **Proxmox: allow CGNAT range (100.64.0.0/10) for Tailscale IPs**.
  The non-routable filter was too aggressive: it dropped 100.64.0.0/10
  addresses, which Tailscale uses for its mesh (`100.x.y.z`). CGNAT is
  now treated as routable so Proxmox VMs/LXCs on a Tailscale network
  resolve correctly.

### Changed
- **Documentation accuracy pass**: Removed stale references to AdGuard
  as a primary provider example, deleted unused Proxmox role-creation
  copy that referenced internal hostnames, corrected provider capability
  tables to reflect actual code (Pi-hole and dnsmasq are A/CNAME only;
  Cloudflare adds SRV), simplified the architecture mermaid, and removed
  inaccurate claims of Caddy/nginx-proxy support that have now been
  properly implemented in this release.

## [1.2.0] - 2026-04-22

### Added
- **Proxmox VE source**: Auto-create A records for VMs and LXC containers on a
  Proxmox cluster. VMs resolve via the QEMU guest agent
  (`/agent/network-get-interfaces`); LXC containers resolve via the `net0`
  config field. Supports node, tag, and state filtering, and exposes PVE tags
  as workload labels (`proxmox.tag/*`). Configure via `DNSWEAVER_PROXMOX_*`
  environment variables. See `docs/sources/proxmox.md` for the required PVE
  role privileges (`VM.Audit`, `VM.Monitor`, `Pool.Audit`).
  Closes maxfield-allison/dnsweaver#78. Thanks @jaykumar2001 for the request.

### Fixed
- **Technitium `svcParams` unmarshal failure on newer versions**: The
  `zones/records/get` endpoint in newer Technitium DNS Server releases
  returns `svcParams` as a JSON object (`{"alpn":"h2"}`) instead of the
  documented pipe-delimited string (`"alpn|h2"`). This caused
  `failed to recover ownership state` warnings and prevented the reconciler
  from recognising its own existing HTTPS records, triggering spurious
  recreate cycles. Added a `svcParamsValue` named type with a custom
  `UnmarshalJSON` that accepts both representations and normalises to the
  pipe-delimited form internally.

## [1.1.4] - 2026-04-21

### Fixed
- **Docker socket permission denied on first run**: The image runs as a non-root
  user (UID/GID 1000), but the host's `docker` group GID is almost never 1000
  (typically 999 on Debian/Ubuntu, varies on other distros), so mounting
  `/var/run/docker.sock` failed with `permission denied` out of the box.
  Added a small entrypoint script (`docker/entrypoint.sh`) that detects the
  socket's GID at runtime, adds the `dnsweaver` user to a group with that GID,
  then drops privileges via `su-exec` before exec'ing the binary. The standard
  compose example now works without `group_add`. K8s-only deployments and
  socket-proxy setups skip the logic entirely (no socket mounted = no-op).
  Thanks to [@boomam](https://github.com/boomam) for the report.
  Closes maxfield-allison/dnsweaver#79.
  ([#79](https://github.com/maxfield-allison/dnsweaver/issues/79))

### Changed
- **Runtime image now includes `su-exec`** (~20KB) for the entrypoint privilege
  drop. Container briefly starts as root to perform GID detection, then exec's
  the binary as the unprivileged `dnsweaver` user.

## [1.1.3] - 2026-04-10

### Security
- **CACHE_BUST build arg for Docker layer cache invalidation**: `--pull` alone was
  insufficient — if the Alpine base image tag hasn't been rebuilt, Docker layer
  caching preserves stale `apk upgrade` output. Added `ARG CACHE_BUST` in the
  runtime stage and `--build-arg CACHE_BUST=$CI_PIPELINE_ID` to all CI Docker
  build commands, ensuring every pipeline runs a fresh `apk upgrade`
- **Reconciler race condition**: Added `reconcileMu` mutex to serialize
  `Reconcile()` calls, preventing concurrent map access
- **Case-sensitive hostname comparison**: Fixed orphan cleanup to use
  `source.NormalizeHostname()` for consistent case-insensitive hostname matching
- **SSH config `getEnvOrFile` alignment**: When `_FILE` key is set but file is
  unreadable, now returns empty string (hard-fail) matching config behavior
- **Dry-run orphan accuracy**: Always build record cache (was nil in dry-run mode);
  refactored deletion functions to check dry-run per-record
- **RecoverOwnership error handling**: Now returns error listing failed providers
  instead of silently continuing
- **Bounded HTTP response reading**: Replaced all `io.ReadAll` calls in Pi-hole
  client with `httputil.ReadBody` (10 MB limit) to prevent memory exhaustion
- **Integer overflow guards**: Added `gosec G115` clamps — TTL to `uint32` in
  RFC 2136, SRV/HTTPS fields to `uint16` in Technitium

### Fixed
- **Hostname provider map initialization**: Initialize `hostnameProviders` map in
  `New()` instead of lazy nil check

## [1.1.2] - 2026-04-10

### Security
- **Docker build: pull fresh base images**: Added `--pull` to all `docker build`
  commands in CI/CD pipeline to prevent Docker layer caching from reusing Alpine
  images with stale OpenSSL packages (CVE-2026-28390)

## [1.1.1] - 2026-04-10

### Fixed
- **MkDocs build warning**: Fixed broken relative link to CHANGELOG in
  `testing/RELEASE-CHECKLIST.md` that caused GitHub Actions doc build to fail

### Changed
- **Multi-instance docs**: Added section explaining how `DNSWEAVER_INSTANCE_ID`
  interacts with providers that use target-based ownership inference (AdGuard Home,
  Pi-hole file mode, dnsmasq)

## [1.1.0] - 2026-04-10

### Added
- **AdGuard Home provider**: New DNS provider supporting AdGuard Home's DNS Rewrite
  API. Supports A, AAAA, and CNAME records with full CRUD lifecycle, native
  in-place updates via `PUT /control/rewrite/update`, and Basic Auth. Requires
  AdGuard Home v0.107+.
  Thanks to [@jhorn70](https://github.com/jhorn70) for the request.
  ([#77](https://github.com/maxfield-allison/dnsweaver/issues/77))
- **Target-based ownership inference**: Managed-mode orphan cleanup now works for
  providers that cannot store TXT ownership records (AdGuard Home, Pi-hole file mode,
  dnsmasq). When a record's type and target match the provider instance's configured
  values, dnsweaver infers ownership and cleans up the record. Records with different
  targets are preserved, protecting manually-created entries

### Changed
- **Startup warning for non-TXT providers**: Updated log message from
  "ownership tracking unavailable" to "managed mode will use target-based
  ownership inference" — managed mode is now fully functional for these providers

## [1.0.5] - 2026-04-08

### Fixed
- **Companion HTTPS records via `NewWithHTTPClient()`**: `autoHTTPSRecords` and
  `autoHTTPSALPN` config fields were not propagated when constructing Technitium
  providers with a custom HTTP client, causing companion HTTPS record creation to
  silently fail in that code path

### Security
- **Go 1.25.0 → 1.25.9**: Fixes three crypto stdlib CVEs:
  - GO-2026-4947 — crypto/x509 chain building DoS
  - GO-2026-4946 — crypto/x509 policy validation DoS
  - GO-2026-4870 — crypto/tls KeyUpdate DoS
- **CI govulncheck allowlist**: Improved documentation for docker/docker SDK
  vulns (GO-2026-4887, GO-2026-4883) — daemon-side AuthZ issues, not
  exploitable via client SDK imports; no upstream fix available

## [1.0.4] - 2026-04-02

### Security
- **Alpine 3.23 base image**: Runtime base image upgraded from Alpine 3.21 to 3.23
  for reduced CVE surface and latest security patches
- **CI security hardening**: `security:trivy` (filesystem scan) and
  `security:govulncheck` now block pipeline on CRITICAL/HIGH findings instead
  of running in warn-only mode. `govulncheck` uses a wrapper that allows
  known-unfixed upstream vulnerabilities (docker/docker SDK) while blocking
  on any new findings
- **SECURITY.md**: Added responsible vulnerability disclosure policy with
  supported versions, reporting process, and security practices

### Changed
- Alpine base image upgraded from 3.21 to 3.23
- `.trivyignore` entries now include explicit review dates

## [1.0.3] - 2026-03-31

### Security
- **Alpine 3.20 → 3.21**: Resolves 14 CVEs in base image packages (10 openssl
  including CVE-2025-15467 RCE, 3 busybox, 1 zlib)
- **Remove wget from runtime image**: Eliminates 2 HIGH CVEs
  (CVE-2025-69194 path traversal, CVE-2024-10524 SSRF) and reduces attack
  surface. Healthcheck now uses busybox `nc` instead of wget.
- **Container image scanning**: Added Trivy container image scan to CI/CD
  pipeline — CRITICAL/HIGH CVEs now block releases automatically

### Changed
- CI validation job images updated from Alpine 3.20 to 3.21

## [1.0.2] - 2026-03-31

### Added
- **Companion HTTPS Records (Technitium)**: Auto-creates HTTPS (SVCB Type 65)
  companion records alongside A/AAAA/CNAME records to prevent ECH fallback
  errors in split-horizon DNS environments (#158)
  - Enabled by default (`AUTO_HTTPS_RECORDS=true`); set `false` to disable
  - Configurable ALPN protocol via `AUTO_HTTPS_ALPN` (default: `h2`)
  - Skips creation if HTTPS record already exists (safe for manual records)
  - Lifecycle-managed: companion record deleted when parent record is removed
- **HTTPS Record Type**: Added `RecordTypeHTTPS` with `HTTPSData` struct to
  provider type system
- **ECH Troubleshooting**: FAQ entry for Firefox/Chrome ECH connection failures

### Documentation
- **Companion HTTPS Guide**: Full section in Technitium provider docs with
  Why/What/Behavior/Configuration subsections
- **Split-Horizon Tip**: Added companion HTTPS recommendation to split-horizon
  deployment guide
- **Config Example**: Added `auto_https_records` and `auto_https_alpn` to
  example configuration file

## [1.0.1] - 2026-03-30

### Documentation
- **Platform Parity**: Comprehensive docs refresh positioning Docker and
  Kubernetes as co-equal first-class platforms across all pages
- **Landing Page Rewrite**: Tabbed quick start (Docker Compose, Helm, Kustomize),
  updated flowchart with Kubernetes sources, comparison table vs external-dns
- **Getting Started Overhaul**: Dual Docker/K8s paths with tabbed prerequisites,
  installation, configuration, secrets, and verification steps
- **Secrets Management**: Renamed from "Docker Secrets"; added Kubernetes Secrets
  section (secretKeyRef, volume mounts, external secret operators)
- **Observability**: Added Kubernetes monitoring section (ServiceMonitor, pod
  probes, Helm chart integration)
- **FAQ Expansion**: Added Kubernetes-specific entries (RBAC, namespace filtering,
  dual-platform configuration, troubleshooting)
- **Development Guide**: Added Kubernetes dev workflow (kind cluster, local testing)
- **RFC 5737 IPs**: Standardized all example IPs from private ranges to
  documentation-reserved ranges (192.0.2.x, 198.51.100.x) across 30+ files
- **SEO Improvements**: Updated site metadata, page titles, and descriptions for
  better discoverability of Kubernetes-related searches

## [1.0.0] - 2026-03-25

### Added
- **Config Validation CLI**: `--validate` flag for pre-flight config checks with
  structured error reporting (#71)
- **Graceful Shutdown**: In-flight reconciliation tracking with clean provider
  teardown (#69)
- **Structured Logging**: `slog`-based logging with JSON/text format and file
  rotation support (#67)
- **`dnsweaver.hostnames` Label**: Comma-separated hostname declarations for
  Docker containers (#96)
- **Dual-Stack DNS Guide**: Deployment documentation for IPv4/IPv6 environments
- **Source/Watcher Metrics**: Prometheus instrumentation for source discovery and
  watcher activity (#97)

### Changed
- **Pi-hole Config**: `MODE` renamed to `ACCESS_MODE`; `DNSWEAVER_SOURCE` (singular)
  deprecated in favor of `DNSWEAVER_SOURCES` (plural) (#93)
- **`instance_id` Restructured**: Moved to top-level config field (#93)

### Fixed
- **Orphan Cleanup**: Hostname-provider mapping tracked correctly during provider
  switches (#51)
- **Startup Race**: Events during initial reconciliation no longer lost (#55)
- **Health Recovery**: Health checker registered for recovered providers (#127)
- **Pi-hole Default**: `ACCESS_MODE` defaults to `api` when not specified (#98)

### Security
- **Pre-v1.0 Security Audit**: Comprehensive hardening including HTTP response
  body limits, shell metacharacter validation, SSH credential handling, and input
  sanitization (#36)
- **Code Review**: Dead code removal, error handling improvements, naming
  consistency (#94)

### Testing
- **Shared Test Harness**: Mock infrastructure and helper utilities for provider
  testing (#111)
- **Reconciler Edge Cases**: Failure, behavior, and observability tests (#77)
- **RFC 2136 Integration Tests**: Full CRUD lifecycle testing (#130)
- **Standardized Test Templates**: Reusable integration testing frameworks (#136)
- **Integration Tested**: Verified against Technitium DNS and Cloudflare in
  multi-provider E2E scenarios

### Documentation
- **Architecture Overview**: System design and component interaction docs (#35)
- **Multi-Instance Guide**: Running multiple dnsweaver instances (#35)
- **SSH Remote Management**: dnsmasq provider SSH docs and secrets guide (#99)
- **Test Case Matrix**: Release checklist and test coverage mapping (#109)
- **Provider Documentation**: Accuracy corrections across all providers

## [0.9.3] - 2026-03-11

### Fixed
- **Source Registry**: `dnsweaver.enabled=false` (Docker) and `dnsweaver.dev/enabled=false`
  (K8s) now opt out of ALL sources at the registry level, not just the dnsweaver native
  source. Previously the traefik source still extracted hostnames from disabled workloads.
  Thanks to [@elocontol](https://github.com/elocontol) for the report.
  Fixes [#75](https://github.com/maxfield-allison/dnsweaver/issues/75),
  [#152](https://github.com/maxfield-allison/dnsweaver/-/issues/152).
- **Helm Chart**: Bumped appVersion to 0.9.3

## [0.9.2] - 2026-03-11

### Fixed
- **Critical Correctness** (#148):
  - `parseIntEnv` replaced with `strconv.Atoi` to prevent silent integer overflow on 32-bit platforms
  - `formatSRVKey` uses `fmt.Sprintf` instead of `string(rune(int))` which produced Unicode characters instead of numeric keys
  - Thread-safe DNS record `Catalog` — all public methods now protected by `sync.Mutex`
  - Enum validation for `log_level`, `log_format`, and `docker_mode` config fields
  - `RemoveHostname` normalizes hostname before operations (RFC 1035)
  - A record validation rejects IPv6 addresses (must use AAAA)
  - `GetExistingRecords` uses case-insensitive comparison per RFC 1035
- **Concurrency & Safety** (#149):
  - `_FILE` secret read failure is now a hard error — no longer silently falls through to direct env var
  - Signal handler registered early (before initialization) so SIGINT/SIGTERM during startup triggers graceful shutdown
  - Reconciliation concurrency guard — `TryLock` prevents overlapping reconciliation from timer + events
  - `SetEnabled`/`SetDryRun` use `atomic.Bool` for thread-safe access from concurrent goroutines
  - Mass deletion circuit breaker — orphan cleanup aborts if >50% of known hostnames would be deleted
  - Kubernetes `AddEventHandler` errors now propagated (previously logged and silently dropped)
  - `sync.WaitGroup` ensures periodic reconciliation goroutine completes during shutdown
- **Provider & Security Hardening** (#150):
  - dnsmasq `GetServer()` uses `net.SplitHostPort` — correct IPv6 address parsing
  - Domain matcher strips trailing dots before comparison for consistent matching
  - Pi-hole v6 URL path values escaped with `url.PathEscape` to prevent injection
  - dnsmasq reload command validated against shell metacharacters
  - SSH `RunWithSudo` pipes password via stdin instead of `echo` (no `/proc` exposure)
  - HTTP response bodies capped at 10 MB via `httputil.ReadBody` across all providers
- **Documentation Alignment** (#151):
  - Added dnsmasq provider example to `config.example.yml`
  - Documented `_FILE` suffix support for `TSIG_SECRET` and `SSH_PASSWORD`
  - Fixed `DNSWEAVER_SOURCE` (singular) → `DNSWEAVER_SOURCES` (plural) in K8s deployment docs
  - Documented Kubernetes source auto-registration behavior
  - `record-type` annotation and K8s source doc consistently list A, AAAA, CNAME, SRV, TXT
- **Helm Chart**: Bumped appVersion to 0.9.2

## [0.9.1] - 2026-03-09

### Fixed
- **Documentation**: Comprehensive documentation review and corrections
  - Fixed incorrect env var `TLS_SKIP_VERIFY` → `INSECURE_SKIP_VERIFY` in FAQ
  - Added `rfc2136` to provider TYPE list in environment variable reference
  - Added missing per-instance env vars to reference: `MODE`, `EXCLUDE_DOMAINS_REGEX`,
    `INSECURE_SKIP_VERIFY`
  - Added `Operational Modes` page (`modes.md`) to mkdocs navigation
  - Updated Go version from 1.24+ to 1.25+ in contributing guide
  - Updated project structure in contributing guide (added `sources/`, `internal/kubernetes/`,
    `pkg/workload/`, `pkg/sshutil/`, `providers/rfc2136/`; removed obsolete `internal/sources/`)
  - Added 11 missing CHANGELOG version comparison links (v0.3.1–v0.7.0)
  - Used standard documentation IPs in Kubernetes source docs and code examples
  - Fixed placeholder GitLab social link in mkdocs.yml
  - Added `instance_id` field and RFC 2136 provider example to config.example.yml
- **Helm Chart**: Bumped chart version to 0.2.0 and appVersion to 0.9.1

## [0.9.0] - 2026-03-08

### Added
- **Kubernetes Platform Support**: Full Kubernetes-native DNS management
  - K8s watcher with informer-based event watching (#138) — real-time detection
    of Ingress, IngressRoute (Traefik CRD), HTTPRoute (Gateway API), and Service resources
  - K8s source with annotation-driven configuration (#139) — hostnames, provider hints,
    TTL, proxied, and metadata via `dnsweaver.dev/*` annotations
  - Deployment manifests: Helm chart, Kustomize base, and raw RBAC manifests (#140)
  - Comprehensive Kubernetes deployment and source documentation
  - Platform selector (`DNSWEAVER_PLATFORM`) — run in `docker`, `kubernetes`, or `both` mode
- **Per-Record Metadata System** (#141): Extensible key-value metadata on DNS records
  - `Metadata map[string]string` field on `Record` and `RecordHints` (Phase 2)
  - Cloudflare per-record proxied control via `Record.Metadata["proxied"]` (Phase 3)
  - Source-level proxied field and `meta.*` label parsing in dnsweaver source (Phase 4)
  - Metadata persistence in ownership TXT records (Phase 5)
  - Metadata recovery from ownership TXT on startup for reconciliation (Phase 6)
- **Workload Abstraction** (#137): Platform-agnostic workload interface replacing
  Docker-specific container/service types — enables multi-platform source support

### Changed
- **Cloudflare proxied default**: Changed from `false` to `true` to match Cloudflare's
  own default behavior — new records are proxied unless explicitly disabled

### Fixed
- **CI/CD**: Bumped Go version in CI pipeline and Dockerfile to 1.25 to match `go.mod`

## [0.8.1] - 2026-02-27

### Fixed
- **Cloudflare Provider**: Fix JSON parsing failure on API responses — Cloudflare
  changed `messages` field from `[]string` to `[]object` (matching `errors` shape),
  causing `json: cannot unmarshal object into Go struct field` on every API call

## [0.8.0] - 2026-02-27

### Added
- **RFC 2136 Dynamic DNS Provider** (#132): Industry-standard DNS update protocol support
  - Works with BIND, Windows DNS, PowerDNS, Knot DNS, Technitium, and any RFC 2136-compliant server
  - TSIG authentication with HMAC-SHA256/SHA512 support
  - Catalog-based hostname enumeration via `_dnsweaver-catalog-N.<zone>` TXT records
  - Per-record ownership verification via `_dnsweaver.<hostname>` TXT records
  - Supports A, AAAA, CNAME, and SRV record types
  - No AXFR required — catalog provides efficient O(n) enumeration
- **Multi-Instance Coordination** (#84): Instance-scoped ownership for shared DNS zones
  - New `DNSWEAVER_INSTANCE_ID` config (env var + YAML) identifies each instance
  - Ownership TXT records now carry instance ID: `heritage=dnsweaver,instance=<id>`
  - Each instance only manages its own records — no cross-instance interference
  - Orphan cleanup is instance-scoped: removing a service only cleans that instance's records
  - Fully backward compatible: empty instance ID preserves legacy single-instance behavior
  - Enables multiple dnsweaver deployments (e.g., per-node Docker, Pi clusters) sharing a zone

## [0.7.0] - 2026-01-19

### Added
- **Pi-hole v6 API Support** (#74): Full support for Pi-hole v6 REST API
  - Automatic version detection probes Pi-hole to determine API version
  - Session-based authentication with SID tokens for v6
  - Supports `dns.hosts` and `dns.cnameRecords` config endpoints
  - New `API_VERSION` config option to override auto-detection (`v5`/`v6`/`auto`)
  - Maintains full backward compatibility with Pi-hole v5 legacy API
- **Graceful Provider Initialization** (#125): Resilient startup when providers are unavailable
  - Providers that fail to connect at startup are retried in the background
  - dnsweaver starts in "degraded" mode and becomes healthy once providers recover
  - Configurable retry interval and max attempts
  - Ping verification ensures provider connectivity before marking ready
- **Shared SSH/SFTP Client Package** (#120): New `pkg/sshutil` for remote provider operations
  - SSH client with connection pooling and keepalive
  - SFTP-based FileSystem interface for remote file operations
  - SSH exec-based CommandRunner for remote commands
  - Configuration loading with Docker secrets support (`_FILE` pattern)
  - Foundation for remote dnsmasq, BIND, and hosts-file providers

### Fixed
- **Pi-hole v6 version detection** (#126): Use correct `/api/info/login` endpoint
  - Pi-hole v6 does not have `/api/info` endpoint (returns 404)
  - Changed to probe `/api/info/login` which is unauthenticated and confirms v6
- **Pi-hole v6 List() returns 0 records** (#103): Correct API response parsing
  - Pi-hole v6 `/api/config/dns` returns hosts nested under `config.dns`, not `config`
  - Fixed parsing to handle `{ "config": { "dns": { "hosts": [...] } } }` structure
  - Resolves "Item already present" errors when records already existed

## [0.6.0] - 2026-01-15

### Added
- **MkDocs Documentation Site** (#65): Comprehensive documentation with Material theme
  - Full API reference, configuration guides, and provider documentation
  - Searchable, mobile-friendly documentation hosted via GitHub Pages
  - Includes examples, quickstart guides, and architecture overview

### Changed
- **HTTP Client Consolidation** (#92): Refactored HTTP client logic into shared `pkg/httputil` package
  - All providers now use consistent HTTP client configuration
  - Centralized TLS settings, timeouts, and error handling
  - Added comprehensive test coverage for HTTP client behavior
  - Providers use new factory pattern for cleaner initialization

## [0.5.3] - 2026-01-15

### Fixed
- **INSECURE_SKIP_VERIFY env var not working** (#95, GitHub #74): Fixed environment variable not being loaded
  - `DNSWEAVER_{INSTANCE}_INSECURE_SKIP_VERIFY=true` was silently ignored due to missing field in config loader
  - Environment variable now correctly propagates to the HTTP client TLS configuration
  - Thanks to @jaykumar2001 for reporting this issue

## [0.5.2] - 2026-01-14

### Added
- **INSECURE_SKIP_VERIFY for Technitium** (#86): Skip TLS certificate verification for self-signed certs
  - Configure via `DNSWEAVER_{INSTANCE}_INSECURE_SKIP_VERIFY=true`
  - Enables connections to HTTPS endpoints using IP addresses or self-signed certificates
  - Logs security warning when enabled
  - HTTP client consolidation planned in #92

### Fixed
- **dnsweaver.enabled=false label ignored** (#89): Services with `dnsweaver.enabled=false` now correctly skip record creation
  - Global `dnsweaver.enabled=false` prevents all record creation for the workload
  - Per-record `dnsweaver.records.<name>.enabled=false` disables specific named records
- **dnsweaver.ttl label ignored for simple hostname** (#90): TTL override now works in simple hostname mode
  - `dnsweaver.ttl=60` now correctly sets TTL when using `dnsweaver.hostname`
  - Previously only worked with named records (`dnsweaver.records.<name>.ttl`)

## [0.5.1] - 2026-01-13

### Added
- **Environment Variable Override for YAML Configs** (#67): Inject secrets into YAML-based provider configs
  - Provider-specific env vars override YAML config values: `DNSWEAVER_{PROVIDER}_{FIELD}`
  - Secret fields support `_FILE` suffix for Docker/Kubernetes secrets: `DNSWEAVER_{PROVIDER}_TOKEN_FILE`
  - Secret fields: TOKEN, API_KEY, AUTH_TOKEN, PASSWORD
  - Non-secret fields: URL, ZONE, ZONE_ID, API_EMAIL, TARGET, TTL, MODE
  - Allows YAML configs to be version-controlled safely without secrets
  - See `docs/examples/` for configuration and deployment examples
- **Reorganized Example Documentation**: Moved examples to `docs/examples/` folder
  - `config.example.yml` - Complete YAML configuration reference
  - `docker-compose.dev.example.yml` - Local development setup
  - `docker-stack.example.yml` - Production Swarm deployment
  - `docker-stack-testing.example.yml` - Testing stack with Docker secrets
  - `docker-entrypoint.sh` - Entrypoint wrapper for config templating

### Changed
- Refactored `loadInstanceConfig` to use shared `providerConfigFields` for consistency

## [0.5.0] - 2026-01-13

### Added
- **YAML Configuration File Support** (#66): Full YAML config file support
  - Load configuration from YAML file via `DNSWEAVER_CONFIG` env var or `--config` flag
  - Environment variable interpolation with `${VAR}` and `${VAR:-default}` syntax
  - Configuration priority: env vars > config file > defaults
  - Example config file at `docs/config.example.yml`
  - Supports all existing configuration options in structured YAML format
- **Version Flag**: Added `--version` flag to display version and build date
- **Provider Capabilities Interface** (#79): Providers report their capabilities
  - `SupportsOwnershipTXT` — whether provider can create TXT records for ownership
  - `SupportsNativeUpdate` — whether provider implements `Updater` interface
  - `SupportedRecordTypes` — list of record types the provider handles (A, AAAA, CNAME, SRV)
- **Updater Interface** (#70): Optional provider interface for native record updates
  - Providers implementing `Updater` can update records in-place without delete+create
  - Reconciler automatically falls back to delete+create for providers without native update
  - Technitium provider implements native update support
- **Per-Instance Operational Modes** (#80): Control how dnsweaver manages records per provider
  - `managed` (default) — only touch records dnsweaver created (with ownership TXT)
  - `authoritative` — full control over configured scope; deletes unmatched in-scope records
  - `additive` — write-only mode; never deletes any records
  - Configure via `DNSWEAVER_{INSTANCE}_MODE` environment variable
- **Comprehensive Test Coverage** (#68): Core reconciler coverage increased from 26% to 83%+
  - Added tests for reconciler, watcher, provider registry, and error handling
  - Edge case coverage for debouncing, lifecycle, and event filtering

### Changed
- **Reconciler Refactored** (#78): Split monolithic reconciler into focused modules
  - `reconciler.go` — main loop and orchestration (~300 lines)
  - `actions.go` — create/update/delete operations
  - `comparison.go` — record diffing with `CompareRecordSets()` helper
  - `orphan.go` — orphan detection and cleanup
  - `ownership.go` — TXT record ownership tracking
  - `cache.go` — provider state caching
  - Each module under 400 lines for maintainability

## [0.4.2] - 2026-01-12

### Fixed
- **Lint Compliance**: Resolved all golangci-lint issues for stricter configuration
  - Fixed gofmt formatting across 45 files
  - Fixed exhaustive switch statements (RecordType, Validator interface)
  - Fixed errorlint issues (use `errors.Is` instead of direct comparison)
  - Fixed variable shadowing in dnsmasq/Pi-hole providers
  - Fixed typos (cancelled → canceled)
  - Added status constants for health checks and provider metrics

### Changed
- **Linter Configuration**: Refined `.golangci.yml` for long-term maintainability
  - Disabled `prealloc` (micro-optimization not worth verbosity)
  - Disabled `revive:unexported-return` (intentional API pattern)
  - Added structured exclusions for tests, providers, and config
  - Enabled only diagnostic and performance gocritic tags
- **Contributing Guide**: Fixed internal GitLab URL to public GitHub URL

## [0.4.1] - 2026-01-11

### Added
- **CLEANUP_ON_STOP Option**: New `DNSWEAVER_CLEANUP_ON_STOP` configuration option (default: `true`)
  - When `true` (default): DNS records are deleted when containers stop or are removed
  - When `false`: DNS records are only deleted when containers are removed, not when stopped
  - Useful for containers that frequently stop/start and don't need DNS cleanup on stop
- **Native dnsweaver Labels** (#27): Use dnsweaver without Traefik dependency
  - New label format: `dnsweaver.hostname`, `dnsweaver.type`, `dnsweaver.target`
  - Works alongside existing Traefik label parsing
  - Enables DNS management for services that don't use Traefik
- **Pi-hole Provider** (#15): Native Pi-hole DNS integration with two operation modes
  - **API mode**: Uses Pi-hole's Admin API (recommended for Pi-hole v5)
    - Manages Local DNS Records (A/AAAA) and Local CNAME Records
    - Authentication via admin password (supports `_FILE` suffix for secrets)
  - **File mode**: Direct file manipulation for containerized Pi-hole setups
    - Uses dnsmasq config format internally
    - Configurable config directory, filename, and reload command
  - Supports A, AAAA, and CNAME record types
  - Zone filtering for multi-zone environments
  - **Note**: Pi-hole v6+ uses a different API; see #74 for v6 support
- **dnsmasq Provider** (#28): File-based DNS provider for dnsmasq DNS server
  - Manages records by writing to dnsmasq configuration files
  - Supports `address=` directive for A/AAAA records
  - Supports `cname=` directive for CNAME records
  - Automatic dnsmasq reload after changes (configurable)
  - Serves as foundation for Pi-hole integration
  - Configurable config directory, filename, and reload command
  - **Note**: Orphan cleanup limited due to lack of TXT ownership support; see #73
- **SRV Record Support** (#62): Service discovery DNS records
  - Added `SRV` record type for service discovery (Minecraft, SIP, LDAP, XMPP)
  - SRV records include priority, weight, port, and target fields
  - SRV naming convention: `_service._proto.name` (e.g., `_minecraft._tcp.example.com`)
  - Full support across all providers: Technitium, Cloudflare, Webhook
  - Updated README with SRV record type in reference table
- **AAAA Record Support** (#63): IPv6 DNS record support
  - Added `AAAA` record type for IPv6 addresses alongside existing `A` (IPv4) and `CNAME` types
  - Strict validation: A records require IPv4, AAAA records require IPv6, CNAME requires hostname
  - Full support across all providers: Technitium, Cloudflare, Webhook
  - Updated README with IPv6 configuration examples

### Fixed
- **Cache includes all record types** (#63, #62): Record cache now properly includes AAAA and SRV records
  - Previously, `getExistingRecords()` only cached A and CNAME records
  - SRV and AAAA records were being missed during orphan cleanup
- **Orphan cleanup uses correct record type** (#63, #62): Delete operations now use the actual record type
  - Previously, orphan cleanup always used `A` record type for deletion regardless of actual type
  - Now correctly deletes AAAA records as AAAA and SRV records as SRV
- **SRV record data updates**: Fixed multiple issues with SRV record lifecycle
  - Proper detection of SRV record data changes (priority, weight, port, target)
  - Correct API parameter names for Technitium SRV records
  - SRV data properly passed through reconciler to providers
  - RFC 2782 validation for SRV record hostnames

## [0.3.3] - 2026-01-09

### Added
- **Periodic Reconciliation Timer**: Implemented the missing periodic reconciliation loop
  - Uses `DNSWEAVER_RECONCILE_INTERVAL` setting (default: 60 seconds)
  - Acts as a safety net for any missed Docker events
  - Ensures containers with slow restarts don't get their DNS records deleted prematurely
  - The config value existed since v0.1.0 but the timer was never wired up (oversight in initial implementation)

### Changed
- **Package Structure Refactor** (#61): Moved source implementations to root-level `sources/` directory
  - `pkg/source/traefik/` → `sources/traefik/` for consistency with `providers/` structure
  - Import path changed: `github.com/maxfield-allison/dnsweaver/sources/traefik`
  - Internal interfaces remain in `pkg/source/` (no breaking changes for external consumers)

### Fixed
- **CI: Trivy security scan fails** (#59): Fixed container entrypoint issue
  - The `aquasec/trivy:latest` image has trivy as entrypoint, causing "unknown command sh" error
  - Added explicit entrypoint override in GitLab CI configuration
- **CI: Lint job errors** (#60): Fixed all golangci-lint errors
  - Fixed unchecked error returns in test files (errcheck)
  - Fixed deprecated Docker types: `types.ServiceListOptions` → `swarm.ServiceListOptions` (staticcheck SA1019)
  - Removed unused `printUsage` function and mock types
  - Fixed unnecessary nil check before len() (gosimple S1009)

## [0.3.2] - 2026-01-09

### Fixed
- **DNSWEAVER_ADOPT_EXISTING not working** (#58): Environment variable was parsed but not passed to reconciler
  - The value was correctly loaded from environment but was missing from reconciler config initialization
  - Now `DNSWEAVER_ADOPT_EXISTING=true` works as documented
  - Added `adopt_existing` to startup log for easier debugging
  - Thanks to u/pheitman on Reddit for reporting this bug

## [0.3.1] - 2026-01-09

### Added
- **Hostname Validation** (#49): RFC 1123 hostname validation before DNS operations
  - Validates label length (max 63 chars) and total hostname length (max 253 chars)
  - Checks for valid characters (alphanumeric and hyphens)
  - Rejects empty labels, leading/trailing hyphens, special characters
  - Supports wildcards (`*.example.com`) in first label only
  - Invalid hostnames are logged with warnings and skipped (won't fail reconciliation)
  - New `HostnamesInvalid` counter in reconciliation results
- **Adopt Existing Setting** (#58): Control whether dnsweaver adopts existing DNS records
  - New `DNSWEAVER_ADOPT_EXISTING` environment variable (default: `false`)
  - When false, existing records without ownership TXT are left unmanaged
  - When true, dnsweaver creates ownership TXT to adopt matching records
  - Prevents surprising behavior where dnsweaver silently takes over manually-created records
  - Thanks to u/pheitman on Reddit for testing and feedback on this feature
- **Duplicate Hostname Detection** (#54): Warn when same hostname appears in multiple workloads
  - Logs warning with both workload names when duplicate hostname detected
  - First workload wins (deterministic, alphabetical by service discovery order)
  - New `HostnamesDuplicate` counter in reconciliation results

### Documentation
- **Domain Pattern Overlap** (#52): Documented multi-provider matching behavior
  - Clarified that hostnames are sent to ALL matching providers (split-horizon DNS design)
  - Added examples for non-overlapping patterns using `EXCLUDE_DOMAINS`
  - Documented that instance order doesn't affect provider selection
- **TTL Handling** (#46): Documented TTL configuration and provider-specific behavior
  - Added TTL handling section explaining caching behavior
  - Documented Cloudflare quirks: proxied records use "Automatic" TTL (ignores configured value)
  - Clarified that TTL changes require record deletion/recreation

## [0.3.0] - 2026-01-08

### Added
- **IP Change Detection** (#43, #44): Reconciler now detects when a DNS record exists with a different target
  - Updates records in-place instead of failing with conflict errors
  - Logs `updated record` with old and new target values
  - Handles A→CNAME and CNAME→A type conflicts by deleting and recreating
- **Provider Record Caching**: Cache DNS records per reconciliation cycle
  - Reduces API calls by querying each provider once per cycle
  - Significant performance improvement for large deployments
  - Cache automatically invalidated between reconciliation runs
- **Environment Variable Rename**: `DNSWEAVER_PROVIDERS` → `DNSWEAVER_INSTANCES`
  - Clarifies that instance names are arbitrary identifiers, not provider types
  - Old variable still works with deprecation warning
  - README and examples updated to use new naming

### Fixed
- **Technitium**: Detect "Identical record" response as conflict error (#56)

## [0.2.1] - 2026-01-07

### Fixed
- **CI/CD**: GitHub mirror now preserves commit history instead of force-pushing
  - Clones existing GitHub repo before applying changes
  - Only force-pushes tags (for re-releases), not the main branch
  - New releases now appear as proper commits on top of history

## [0.2.0] - 2026-01-07

### Added
- **Cloudflare DNS Provider**: Public DNS management via Cloudflare API (#24)
  - API token authentication (scoped tokens supported)
  - Zone ID or zone name lookup
  - A and CNAME record support
  - Proxied/unproxied records with `PROXIED` setting
  - Rate limiting awareness
- **Webhook Provider**: Generic webhook for custom DNS integrations (#26)
  - Configurable endpoints for create/delete operations
  - Authentication via custom headers
  - Retry logic with configurable backoff
  - Enables integration with any DNS provider via HTTP API
- **TXT Record Ownership Tracking** (#37): Prevents orphan cleanup from deleting manually-created DNS records
  - Creates `_dnsweaver.{hostname}` TXT records with `heritage=dnsweaver` value
  - Only deletes records during orphan cleanup if ownership TXT record exists
  - Configurable via `DNSWEAVER_OWNERSHIP_TRACKING` (default: true)
  - All providers now support TXT records for ownership markers
- **Ownership State Recovery** (#40): Recover ownership state from DNS on startup
  - Scans all providers for `_dnsweaver.*` TXT records at startup
  - Repopulates known hostnames so orphan cleanup works after restarts
  - No manual intervention needed—dnsweaver remembers what it manages
- **Orphan Cleanup Configuration**: New `DNSWEAVER_CLEANUP_ORPHANS` setting (default: true)
- **Domain Exclusion**: `DNSWEAVER_<PROVIDER>_EXCLUDE_DOMAINS` for excluding domains from a provider

### Fixed
- **Cloudflare**: Return ErrConflict for duplicate records (error codes 81053, 81058)
- **Cloudflare**: Don't proxy TXT records (fixes error 9004)
- **Technitium**: Add required `domain` parameter when listing zone records
- **Reconciler**: Silence warnings when ownership TXT record already exists (expected case)

## [0.1.1] - 2026-01-07

### Added
- **TOML File Support**: Parse Traefik TOML configuration files in addition to YAML (#25)
  - Automatically detects file format by extension (`.toml`, `.yml`, `.yaml`)
  - Default file pattern now includes `*.toml` alongside YAML patterns
  - Mixed YAML/TOML directories fully supported

## [0.1.0] - 2026-01-07

### Added
- **Technitium DNS Provider**: Full implementation with create, update, delete operations
- **Traefik Source**: Extract hostnames from `traefik.http.routers.*.rule` Docker labels
- **Static File Discovery**: Parse Traefik dynamic configuration YAML files for Host rules
- **Multi-Provider Routing**: Route different domains to different DNS providers with glob/regex patterns
- **Split-Horizon DNS**: Support for internal and external records from the same container labels
- **Docker Swarm Support**: Full support for Docker Swarm services alongside standalone containers
- **Socket Proxy Support**: Connect via TCP to Docker socket proxy for improved security
- **Reconciliation Engine**: Periodic full sync ensures DNS records match running containers
- **Event-Driven Updates**: Real-time DNS updates on container start/stop events
- **Health Endpoints**: `/health`, `/ready`, and `/metrics` for monitoring and orchestration
- **Prometheus Metrics**: `dnsweaver_*` metrics for observability
- **Docker Secrets Support**: `_FILE` suffix for all sensitive environment variables
- **Multi-arch Images**: linux/amd64 and linux/arm64 Docker images

### Infrastructure
- Go module: `github.com/maxfield-allison/dnsweaver`
- Minimum Go version: 1.23
- GitLab CI/CD pipeline with GitHub release automation
- Docker Hub and GitHub Container Registry publishing

[Unreleased]: https://github.com/maxfield-allison/dnsweaver/compare/v3.1.0...HEAD
[3.1.0]: https://github.com/maxfield-allison/dnsweaver/compare/v3.0.2...v3.1.0
[3.0.2]: https://github.com/maxfield-allison/dnsweaver/compare/v3.0.1...v3.0.2
[3.0.1]: https://github.com/maxfield-allison/dnsweaver/compare/v3.0.0...v3.0.1
[3.0.0]: https://github.com/maxfield-allison/dnsweaver/compare/v2.8.2...v3.0.0
[2.8.2]: https://github.com/maxfield-allison/dnsweaver/compare/v2.8.1...v2.8.2
[2.8.1]: https://github.com/maxfield-allison/dnsweaver/compare/v2.8.0...v2.8.1
[2.8.0]: https://github.com/maxfield-allison/dnsweaver/compare/v2.7.3...v2.8.0
[2.7.3]: https://github.com/maxfield-allison/dnsweaver/compare/v2.7.2...v2.7.3
[2.7.2]: https://github.com/maxfield-allison/dnsweaver/compare/v2.7.1...v2.7.2
[2.7.1]: https://github.com/maxfield-allison/dnsweaver/compare/v2.7.0...v2.7.1
[2.7.0]: https://github.com/maxfield-allison/dnsweaver/compare/v2.6.0...v2.7.0
[2.6.0]: https://github.com/maxfield-allison/dnsweaver/compare/v2.5.0...v2.6.0
[1.1.4]: https://github.com/maxfield-allison/dnsweaver/compare/v1.1.3...v1.1.4
[1.1.3]: https://github.com/maxfield-allison/dnsweaver/compare/v1.1.2...v1.1.3
[1.1.2]: https://github.com/maxfield-allison/dnsweaver/compare/v1.1.1...v1.1.2
[1.1.1]: https://github.com/maxfield-allison/dnsweaver/compare/v1.1.0...v1.1.1
[1.1.0]: https://github.com/maxfield-allison/dnsweaver/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/maxfield-allison/dnsweaver/compare/v0.9.3...v1.0.0
[0.9.3]: https://github.com/maxfield-allison/dnsweaver/compare/v0.9.2...v0.9.3
[0.9.2]: https://github.com/maxfield-allison/dnsweaver/compare/v0.9.1...v0.9.2
[0.9.1]: https://github.com/maxfield-allison/dnsweaver/compare/v0.9.0...v0.9.1
[0.9.0]: https://github.com/maxfield-allison/dnsweaver/compare/v0.8.1...v0.9.0
[0.8.1]: https://github.com/maxfield-allison/dnsweaver/compare/v0.8.0...v0.8.1
[0.8.0]: https://github.com/maxfield-allison/dnsweaver/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/maxfield-allison/dnsweaver/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/maxfield-allison/dnsweaver/compare/v0.5.3...v0.6.0
[0.5.3]: https://github.com/maxfield-allison/dnsweaver/compare/v0.5.2...v0.5.3
[0.5.2]: https://github.com/maxfield-allison/dnsweaver/compare/v0.5.1...v0.5.2
[0.5.1]: https://github.com/maxfield-allison/dnsweaver/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/maxfield-allison/dnsweaver/compare/v0.4.2...v0.5.0
[0.4.2]: https://github.com/maxfield-allison/dnsweaver/compare/v0.4.1...v0.4.2
[0.4.1]: https://github.com/maxfield-allison/dnsweaver/compare/v0.3.3...v0.4.1
[0.3.3]: https://github.com/maxfield-allison/dnsweaver/compare/v0.3.2...v0.3.3
[0.3.2]: https://github.com/maxfield-allison/dnsweaver/compare/v0.3.1...v0.3.2
[0.3.1]: https://github.com/maxfield-allison/dnsweaver/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/maxfield-allison/dnsweaver/compare/v0.2.1...v0.3.0
[0.2.1]: https://github.com/maxfield-allison/dnsweaver/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/maxfield-allison/dnsweaver/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/maxfield-allison/dnsweaver/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/maxfield-allison/dnsweaver/releases/tag/v0.1.0
