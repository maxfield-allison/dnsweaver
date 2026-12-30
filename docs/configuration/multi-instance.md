# Multi-Instance Configuration

dnsweaver supports managing DNS records across multiple providers simultaneously. Each **instance** binds a single DNS provider to a specific set of domains and record types.

## How Instances Work

```
DNSWEAVER_INSTANCES=internal-dns,cloudflare,webhook
```

This creates three independent provider instances. Each instance has its own:

- Provider type and credentials
- Domain matching patterns
- Record type and target
- Ownership tracking scope

A service can route to multiple eligible providers. Check [new-record support](../providers/index.md#provider-comparison) before relying on writes. A workload can select a smaller set of those providers with `dnsweaver.instances`.

## Instance Naming

Instance names become part of environment variable prefixes. The name is uppercased and hyphens become underscores:

| Instance Name | Env Var Prefix | Example Variable |
|---------------|---------------|-------------------|
| `internal-dns` | `DNSWEAVER_INTERNAL_DNS_` | `DNSWEAVER_INTERNAL_DNS_TYPE` |
| `cloudflare` | `DNSWEAVER_CLOUDFLARE_` | `DNSWEAVER_CLOUDFLARE_TOKEN` |
| `home_pihole` | `DNSWEAVER_HOME_PIHOLE_` | `DNSWEAVER_HOME_PIHOLE_URL` |

!!! tip
    Use descriptive names that identify the provider's purpose, not just its type. `internal-dns` is better than `technitium1`.

## Workload Provider Selection

The Docker label `dnsweaver.instances` selects which configured provider instances receive every hostname discovered on that workload, including hostnames from Traefik. Names are case-sensitive and must match the configured instance names.

```yaml
labels:
  - "traefik.http.routers.app.rule=Host(`app.example.com`)"
  - "dnsweaver.instances=internal,external"
```

For Kubernetes, use the annotation:

```yaml
metadata:
  annotations:
    dnsweaver.dev/hostname: app.example.com
    dnsweaver.dev/instances: internal,external
```

The selection is intersected with the operator's domain patterns, exclusions and workload filters. It cannot grant a workload access to a provider outside that scope. `dnsweaver.records.<name>.provider` overrides the workload selection for that named record, while still obeying the provider's scope.

By default, a workload without a selector uses all matching providers. Spaces around names are ignored and duplicate names are collapsed. An empty selector, an empty list entry, an unknown provider, or contradictory label and annotation sets is invalid. Invalid selections do not fall back to all providers. They suppress removals for that reconciliation cycle; correcting or removing the selector lets reconciliation resume. A valid selection with no in-scope destination also suppresses removals, unless a selected instance is still starting.

Changing `internal,external` to `internal` retires only the exact owned records on the external route. On providers with ownership TXT support, this also works after a restart. Unrelated records remain untouched. If discovery is incomplete or a provider cannot list its records, removals wait. If the destination is still starting or rejects a write, dnsweaver keeps the old route when no other workload still needs that name there. At a name other workloads still use on the old route, only a record with the same type and value is kept until the new instance has it. If the type or value needs to change, declare the new record on the destination separately and verify it before withdrawing the old declaration. A name can have only one CNAME and nothing beside it, so a workload that needs such a change on the old route gets it at once, unless the old answer moves unchanged to an instance that has not started. If the DNS write succeeds but its ownership marker fails, the new route needs ownership repair or explicit adoption before it counts as ready to replace the old one.

Provider selection with these labels needs dnsweaver 3.0.0 or later.

### Require a workload to select the public provider

`REQUIRE_SELECTION` and `dnsweaver explain` are new in 4.0. If you use the same domain internally and externally, set `DNSWEAVER_EXTERNAL_REQUIRE_SELECTION=true` on dnsweaver. Replace `EXTERNAL` with your instance name. In YAML, put `require_selection: true` beside the provider's `name` and `type`. Leave the internal provider at the default of `false`.

For a name that matches both providers, the selector determines where dnsweaver can create a record.

| Label or annotation value | Eligible providers |
| --- | --- |
| Omitted | Internal |
| `internal` | Internal |
| `external` | External |
| `internal,external` | Both |

A source that supplies no selector follows the first row. A named record with its own provider uses that instance instead. Anyone who can change the label can request the external instance. Use separate permissions to control who can change workloads.

The environment setting overrides the YAML value. If you set `DNSWEAVER_INSTANCES`, the environment replaces the YAML provider list. Set the selection requirement in the environment too. Instances pointing at the same backend must agree on this setting.

Within one dnsweaver process, instances of the same provider type coordinate writes when they reach the same records the same way, including across overlapping zone filters. Use the same address in `URL` or `SERVER` for those instances. Separate processes and instances of different provider types do not coordinate, even on the same server. Give each process its own `DNSWEAVER_INSTANCE_ID`, and give instances of different types names that do not overlap.

A name can have only one CNAME, and nothing else beside it. If instances that share records as described above want different CNAME targets for a name, or one wants a CNAME and another an address, dnsweaver writes neither. It keeps the existing records at that name and reports the conflict in its log until the settings agree.

While an instance has not started, for example because its server is unreachable, dnsweaver holds removals and replacements on other instances that share its records. Only a started instance shows which records it wants. If dnsweaver cannot tell which server the missing instance uses, this applies to every instance of its type. dnsweaver names the missing instance in its log and continues once it has started. Other instances can still reconcile. [Pi-hole automatic API version detection](../upgrading/4.0.md#pi-hole-v5-api-mode-is-removed) is the exception: it can delay all providers at startup.

If a workload selects an instance that has not started, its other selected instances can still publish. [Docker compatibility discovery](../upgrading/4.0.md#when-auto-uses-the-3x-discovery-inventory) can hold existing routes with an unavailable destination. The route change rules above still apply.

### Preview a route offline

Run these commands in a clean shell with dnsweaver on your path. The example needs no server or credentials.

```bash
(
  export DNSWEAVER_INSTANCES=internal,external
  export DNSWEAVER_INTERNAL_DOMAINS='*.example.test'
  export DNSWEAVER_EXTERNAL_DOMAINS='*.example.test'
  export DNSWEAVER_EXTERNAL_REQUIRE_SELECTION=true
  dnsweaver explain app.example.test
  dnsweaver explain --json --label internal,external app.example.test
)
```

The first command lists `internal` as eligible and says `external` requires selection. The second shows both as eligible. For your own configuration, run `dnsweaver explain --config dnsweaver.yaml app.example.com` with the same environment you use for the service. An existing `DNSWEAVER_CONFIG` takes precedence over `--config`.

Use `--label` for the Docker list, `--annotation` for the Kubernetes list and `--provider` for a named record override. Supply one Traefik entrypoint with `--entrypoint websecure`. For a router with no entrypoints declared, use `--traefik-defaults` to apply the configured defaults. When a router has multiple defaults, dnsweaver keeps the first entrypoint for the same hostname. With neither flag, missing entrypoint metadata matches every entrypoint filter. The output calls out matches that depend on this assumption.

For SRV records, use `dnsweaver explain --srv _sip._tcp.example.com`.

Exit status is 0 if any instance is eligible, 1 if none are eligible and 2 for invalid input or configuration. JSON version 1 lists providers in configuration order with a name, eligibility, reason and missing entrypoint flag. Errors go to stderr.

`explain` checks the routing fields for one name. Use `--validate` for startup configuration and `config check` for boolean migration. Only a dry run can compare the discovered workloads with the provider's DNS records. Offline output can't tell you which providers share a backend, whether they respond, who owns an answer or what would change.

### Enable selection on an existing installation

1. Save your current configuration and inventory the external records. Add `internal,external` to workloads that should keep both records.
2. Enable the setting in a copy of your configuration. Check each name with `explain`, then run with `DNSWEAVER_DRY_RUN=true` and check the proposed changes before enabling writes.
3. For a workload that should move to internal DNS, select `internal`. Check the internal answer and confirm that cleanup removed the owned external member. Other records at the same name should remain.

**Removing a selector can leave an existing public answer in place.** With selection required, dnsweaver retains that answer while the unlabelled workload still matches the provider. This also applies when you first enable the setting. If a second workload selects that same name, dnsweaver leaves existing data and ownership markers in place until you resolve the selection on both workloads. Removing the workload itself still follows normal cleanup rules.

To roll back, restore the saved configuration and selectors. Preview it again. Disabling the requirement allows matching unlabelled workloads to publish externally again.

## Common Patterns

### Split-Horizon DNS

Serve different records for internal and external networks:

```yaml
environment:
  - DNSWEAVER_INSTANCES=internal,external

  # Internal: Technitium for *.home.example.com → LAN IP
  - DNSWEAVER_INTERNAL_TYPE=technitium
  - DNSWEAVER_INTERNAL_URL=http://dns.lan:5380
  - DNSWEAVER_INTERNAL_TOKEN_FILE=/run/secrets/technitium_token
  - DNSWEAVER_INTERNAL_ZONE=home.example.com
  - DNSWEAVER_INTERNAL_RECORD_TYPE=A
  - DNSWEAVER_INTERNAL_TARGET=192.0.2.100
  - DNSWEAVER_INTERNAL_DOMAINS=*.home.example.com

  # External: Cloudflare for *.example.com → CNAME to proxy
  - DNSWEAVER_EXTERNAL_TYPE=cloudflare
  - DNSWEAVER_EXTERNAL_TOKEN_FILE=/run/secrets/cloudflare_token
  - DNSWEAVER_EXTERNAL_ZONE=example.com
  - DNSWEAVER_EXTERNAL_RECORD_TYPE=CNAME
  - DNSWEAVER_EXTERNAL_TARGET=proxy.example.com
  - DNSWEAVER_EXTERNAL_DOMAINS=*.example.com
  - DNSWEAVER_EXTERNAL_EXCLUDE_DOMAINS=home.example.com,*.home.example.com
```

A service with hostname `app.home.example.com` creates:
- A record in Technitium → `192.0.2.100`
- No record in Cloudflare (excluded by `EXCLUDE_DOMAINS`)

For `app.example.com`, the routing result is:
- No record in Technitium (doesn't match `*.home.example.com`)
- Cloudflare matches → creates a CNAME to `proxy.example.com`

### Same Provider, Different Zones

Use two instances of the same provider type for different zones:

```yaml
environment:
  - DNSWEAVER_INSTANCES=zone-a,zone-b

  - DNSWEAVER_ZONE_A_TYPE=technitium
  - DNSWEAVER_ZONE_A_URL=http://dns:5380
  - DNSWEAVER_ZONE_A_TOKEN_FILE=/run/secrets/tech_token
  - DNSWEAVER_ZONE_A_ZONE=alpha.example.com
  - DNSWEAVER_ZONE_A_RECORD_TYPE=A
  - DNSWEAVER_ZONE_A_TARGET=198.51.100.100
  - DNSWEAVER_ZONE_A_DOMAINS=*.alpha.example.com

  - DNSWEAVER_ZONE_B_TYPE=technitium
  - DNSWEAVER_ZONE_B_URL=http://dns:5380
  - DNSWEAVER_ZONE_B_TOKEN_FILE=/run/secrets/tech_token
  - DNSWEAVER_ZONE_B_ZONE=beta.example.com
  - DNSWEAVER_ZONE_B_RECORD_TYPE=A
  - DNSWEAVER_ZONE_B_TARGET=10.0.2.100
  - DNSWEAVER_ZONE_B_DOMAINS=*.beta.example.com
```

### Webhook Notifications

Add a webhook instance alongside real providers. The endpoint must implement the [webhook provider protocol](../providers/webhook.md): dnsweaver also checks `/ping` and reads `/list`, so a plain notification URL does not work.

```yaml
environment:
  - DNSWEAVER_INSTANCES=dns,notify

  - DNSWEAVER_DNS_TYPE=technitium
  - DNSWEAVER_DNS_DOMAINS=*.example.com
  # ... provider config ...

  - DNSWEAVER_NOTIFY_TYPE=webhook
  - DNSWEAVER_NOTIFY_URL=https://hooks.example.com/dns-changes
  - DNSWEAVER_NOTIFY_DOMAINS=*.example.com
  - DNSWEAVER_NOTIFY_RECORD_TYPE=A
  - DNSWEAVER_NOTIFY_TARGET=0.0.0.0
```

## Multi-Instance Coordination

When running **multiple copies of dnsweaver** (not multiple instances within one copy), use distinct `DNSWEAVER_INSTANCE_ID` values and non-conflicting record scopes. This separates ownership namespaces. It does not provide a distributed lock, leader election or active-active coordination. If a copy has run without an ID, read [the steps for keeping TXT ownership](../upgrading/4.0.md#setting-an-instance-id-for-the-first-time) before adding one.

```yaml
# dnsweaver copy 1 (manages internal DNS)
environment:
  - DNSWEAVER_INSTANCE_ID=internal-mgr
  - DNSWEAVER_INSTANCES=technitium
  # ...

# dnsweaver copy 2 (manages external DNS)
environment:
  - DNSWEAVER_INSTANCE_ID=external-mgr
  - DNSWEAVER_INSTANCES=cloudflare
  # ...
```

With `legacy` storage on a TXT-capable provider, a marker for the A record `192.0.2.100` includes the instance ID and the encoded target:

```
_dnsweaver.app.example.com  TXT  "heritage=dnsweaver,instance=internal-mgr,record-target=MTkyLjAuMi4xMDA,record-type=A,record-version=2"
```

This prevents one copy's orphan cleanup from deleting records managed by the other copy.

!!! warning
    Without `DNSWEAVER_INSTANCE_ID`, all copies share the same ownership namespace. Running multiple copies without distinct instance IDs may cause records to be incorrectly deleted as orphans.

### Providers Without TXT Support

dnsmasq, Pi-hole file mode and AdGuard Home have no ownership TXT records. Each instance writes to its own file or filter list, named after `DNSWEAVER_INSTANCE_ID` and carrying it in its first line, and reads it back after a restart. Give every independent process a distinct instance ID so each gets its own file.

Pi-hole API mode, OPNsense and pfSense write the instance ID into each row they create, and list the rows that carry it after a restart, so a restart keeps ownership and two processes with distinct instance IDs do not own each other's new rows. OPNsense and pfSense rows from 3.x carry only the provider name. Until the new marker is on them, every process that uses the same provider name treats them as its own. See [the firewall steps for a first explicit ID or shared provider name](../upgrading/4.0.md#firewall-pi-hole-api-unifi-and-ovhcloud-rows-are-marked-with-the-instance). In managed mode with ownership tracking enabled, matching the configured target alone does not grant authority over a pre-existing record.

UniFi and OVHcloud do store ownership TXT records. Their API gives a new record no marker, so 4.0 also keeps the IDs of the records it creates in a file under `STATE_DIR`, named after the instance ID and the site or zone. Without `STATE_DIR` dnsweaver adds no new workload records there and still manages the ones that have an ownership TXT record. Avoid overlapping scopes between independent dnsweaver processes, and review [Operational Modes](modes.md) before enabling adoption.

#### Records Left Behind by a Restart

dnsmasq, Pi-hole file mode and AdGuard Home write only to a file or filter list that carries this instance's ID, and read it back after a restart. Pi-hole API mode, OPNsense and pfSense mark each row they write, so all of them keep ownership across restarts. Records from 3.x can lack ownership information. If no source declares such a name after a restart, its old record stays in DNS.

AdGuard Home rewrites keep answering after the workload disappears. Neither adoption nor authoritative mode removes them. The one exception is the [4.0 upgrade migration](../providers/adguard.md#existing-dns-rewrites), which can move an eligible rewrite into the list. Review existing rewrites in AdGuard Home and remove obsolete entries there. dnsweaver manages only the rules in its own filter list.

To clean up records left behind by a restart, use one of these options.

- **By hand.** Delete the entry in the provider: the AdGuard Home DNS rewrite, the Pi-hole local DNS record, the UniFi DNS policy, or the line in the 3.x shared dnsmasq file. For dnsmasq, apply the change and query the server to verify the answer. A reload alone may leave the old answer in place.
- **With adoption, where supported and while the workload is still running.** Restart dnsweaver with `DNSWEAVER_ADOPT_EXISTING=true`, or `DNSWEAVER_{NAME}_ADOPT_EXISTING=true` for one provider instance. Adoption applies only to names a source declares in that process. dnsweaver can remove a record it adopts when the workload goes away later. It cannot remove the record of a workload that is already gone, because no source declares that name. Adoption alone cannot authorize a no-TXT provider to retarget an unowned CNAME. For example, dnsmasq must find the existing alias in its own file before changing its target. An old, unowned A address beside the declared A address stays in DNS. Remove that address by hand. The evidence lives in memory, so the next restart without adoption leaves those records unowned again.

## Domain Overlap

When multiple instances match the same hostname, all matching instances accept unlabelled workloads by default. This is by design — it enables split-horizon, multi-provider redundancy, and webhook notification patterns.

To prevent overlap, use `EXCLUDE_DOMAINS`:

```yaml
# Instance A: *.example.com EXCEPT *.internal.example.com
- DNSWEAVER_A_DOMAINS=*.example.com
- DNSWEAVER_A_EXCLUDE_DOMAINS=*.internal.example.com

# Instance B: *.internal.example.com only
- DNSWEAVER_B_DOMAINS=*.internal.example.com
```

## Debugging Multi-Instance

Enable debug logging to see per-instance reconciliation:

```yaml
- DNSWEAVER_LOG_LEVEL=debug
- DNSWEAVER_DRY_RUN=true
```

Dry-run mode shows what each instance **would** do without making changes. Look for log entries with the `provider` field to identify which instance is acting.

## See Also

- [Environment Variables Reference](environment.md) — Complete variable reference
- [Domain Matching](domains.md) — Glob and regex patterns
- [Operational Modes](modes.md) — managed, authoritative, additive
- [Docker Secrets](secrets.md) — Secure credential management
