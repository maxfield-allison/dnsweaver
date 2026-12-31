# OPNsense

[OPNsense](https://opnsense.org/) is an open-source firewall and routing platform. dnsweaver manages **host override** records on OPNsense's DNS resolvers via its REST API.

OPNsense ships with two DNS resolvers: **Unbound** (default) and **Dnsmasq** (24.7+). A single dnsweaver `opnsense` provider covers both — pick the resolver with the `ENGINE` setting.

## Requirements

- OPNsense with the target resolver enabled (Services → Unbound DNS, or Services → Dnsmasq DNS)
- An API key + secret for a user with permission to manage the target resolver (System → Access → Users → *user* → **API keys**)
- Network reachability from dnsweaver to the OPNsense web/GUI port

## Why REST, not SSH?

OPNsense manages state through `config.xml` and its own internal state machine. Writing to the underlying resolver's config files over SSH would work briefly, then break the moment HA sync, a firmware upgrade, or a backup/restore rewrites `config.xml`. The REST API is the only supported way to make changes.

If you have a standalone Linux dnsmasq host (not fronted by OPNsense), use the [dnsmasq](dnsmasq.md) provider instead.

## Configuration

```yaml
environment:
  - DNSWEAVER_INSTANCES=opns

  - DNSWEAVER_OPNS_TYPE=opnsense
  - DNSWEAVER_OPNS_URL=https://opnsense.internal
  - DNSWEAVER_OPNS_API_KEY_FILE=/run/secrets/opnsense_key
  - DNSWEAVER_OPNS_API_SECRET_FILE=/run/secrets/opnsense_secret
  - DNSWEAVER_OPNS_ENGINE=unbound        # or dnsmasq
  - DNSWEAVER_OPNS_ZONE=home.example.com
  - DNSWEAVER_OPNS_RECORD_TYPE=A
  - DNSWEAVER_OPNS_TARGET=192.0.2.10
  - DNSWEAVER_OPNS_DOMAINS=*.home.example.com
```

## Configuration Reference

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `TYPE` | Yes | – | Must be `opnsense` |
| `URL` | Yes | – | OPNsense base URL (`https://opnsense.internal`) |
| `API_KEY` | Yes | – | OPNsense API key (per-user) |
| `API_SECRET` | Yes | – | OPNsense API secret (paired with `API_KEY`) |
| `API_KEY_FILE` / `API_SECRET_FILE` | Alt | – | File-based alternatives for Docker/K8s secrets |
| `ENGINE` | No | `unbound` | Target resolver: `unbound` or `dnsmasq` |
| `ZONE` | No | – | DNS zone for record filtering |
| `TTL` | No | `300` | Informational only — host overrides have no per-record TTL |
| `RECONFIGURE_MODE` | No | `per_write` | `per_write` (reload after every change) or `never` |
| `TLS_CA_FILE` | No | – | Path to a PEM CA bundle (for private CA on OPNsense) |
| `TLS_SKIP_VERIFY` | No | `false` | Bypass certificate verification (**insecure**) |
| `RECORD_TYPE` | No | `A` | `A` or `AAAA` |
| `TARGET` | Yes, unless `TARGET_MODE` is set | – | IP address |
| `DOMAINS` | Yes, or `DOMAINS_REGEX` | – | Glob patterns to match |
| `EXCLUDE_DOMAINS` | No | – | Patterns to exclude |

## Record Types

Both engines support **A** and **AAAA** host overrides. CNAME and other record types are not supported.

## Ownership Marking

Neither Unbound nor Dnsmasq host overrides expose TXT records, so dnsweaver cannot write its usual `_dnsweaver.*` ownership record.

Instead, dnsweaver writes a marker in the OPNsense **description** field in the same API call that adds the row, so a row never exists without it:

```
dnsweaver:v2|{DNSWEAVER_INSTANCE_ID}|{provider-name}
```

With no `DNSWEAVER_INSTANCE_ID` set, the instance part is `default`. dnsweaver keeps the UUID OPNsense returns for the new row and reads the marker back after a restart, so it removes the records it added when their workloads go away, with no adoption step. After a lost reply the row is still there with its marker, so the next cycle owns it.

Before deleting by UUID, dnsweaver checks that the current inventory still shows a matching UUID, owner marker, name and address. The API delete takes the UUID and cannot check for edits made after that read. Manual rows and rows with annotated descriptions are excluded from ownership, including a manual override with the same name and address.

**Single writer.** A row with the exact 3.x description `dnsweaver:{provider-name}` remains managed. After a successful add or delete, dnsweaver tries to rewrite the remaining exact legacy descriptions in `ZONE` (or across the firewall when no zone is set). It logs a failed rewrite and continues to recognize the old description. The API rewrites the description by UUID using the earlier inventory. An annotation added after that inventory read can be overwritten. Pause writers before editing managed descriptions.

**Writers sharing a provider name.** Distinct, stable `DNSWEAVER_INSTANCE_ID` values separate rows carrying the 4.x marker. Every writer sharing the name can still manage and delete rows with the exact 3.x description. Before upgrading writers that share a name or adding a writer, pause all same-name writers
and follow the [firewall upgrade steps](../upgrading/4.0.md#firewall-pi-hole-api-unifi-and-ovhcloud-rows-are-marked-with-the-instance).

**First explicit ID.** Even a lone writer must pause and follow those steps to verify and relabel
its exact `dnsweaver:v2|default|<provider name>` descriptions before restarting. Leave ambiguous
and annotated rows untouched.

Creating managed overrides requires a provider name without whitespace or pipe characters. If you intend to manage an annotated row, verify its owner before editing the description.

If the configured provider name itself contains whitespace or `|`, restoring its old description will not resume management. Choose a valid new name, update the configuration and only verified rows to match, and check routing and scopes before restarting.

## Reconfigure Semantics

OPNsense requires an explicit "reconfigure" call to reload the resolver after a change. That call fully restarts the daemon, so it's not free.

| Mode | Behavior | When to use |
|------|----------|-------------|
| `per_write` (default) | Reconfigure after every Create/Delete | Small deployments; correctness over throughput |
| `never` | Never auto-reconfigure | Large deployments; you reload externally (cron, orchestration) |

If the firewall is unavailable or does not answer the reload, the change is already saved in its configuration. dnsweaver reports an error, tries the reload again on each complete, writable reconciliation until it works, and counts every reconciliation that cannot reload as failed. Until then it changes no other names on that instance; the remaining rows of the name it was working on can still be saved. A dnsweaver restart forgets the pending reload. The reload after the next change applies everything saved so far. If you need the saved changes before then, reconfigure the resolver in OPNsense and check the DNS answers.

Batched/debounced reconfigure is a planned follow-up.

## TLS

OPNsense typically presents a self-signed certificate. Prefer one of these approaches (in order of preference):

1. **Trust the OPNsense CA properly** — export it from OPNsense (System → Trust → Authorities) and point `TLS_CA_FILE` at it.
2. **Bypass verification** — set `TLS_SKIP_VERIFY=true`. dnsweaver will log a WARN at startup. Only acceptable on trusted management networks.

## API Endpoints Used

For reference (all POST):

**Unbound:**
- `/api/unbound/settings/searchHostOverride` — list rows
- `/api/unbound/settings/addHostOverride` — create
- `/api/unbound/settings/delHostOverride/{uuid}` — delete
- `/api/unbound/settings/setHostOverride/{uuid}` — rewrite a 3.x marker
- `/api/unbound/service/reconfigure` — reload resolver

**Dnsmasq (OPNsense 24.7+):**
- `/api/dnsmasq/settings/searchHost`
- `/api/dnsmasq/settings/addHost`
- `/api/dnsmasq/settings/delHost/{uuid}`
- `/api/dnsmasq/settings/setHost/{uuid}` (rewrite a 3.x marker)
- `/api/dnsmasq/service/reconfigure`

## Troubleshooting

**`unauthorized`**
: The API key/secret pair is wrong, or the user lacks permission for the target module. Verify in System → Access → Users → *user* → API keys.

**`opnsense reachable but {engine} search response is unparseable (is the {engine} module enabled?)`**
: The API responded but the payload doesn't match the expected shape. Most often this means the target resolver (Unbound or Dnsmasq) is disabled on OPNsense.

**Records appear in dnsweaver logs but not in DNS answers**
: OPNsense didn't reload. Check the reconfigure endpoint in dnsweaver logs, or if you're in `RECONFIGURE_MODE=never`, trigger the reload out of band.

**`opnsense provider requires an IP target`**
: The A/AAAA record's `TARGET` is not a parseable IP. Host overrides on both engines resolve names to IPs, so the target must be `10.1.2.3` or `2001:db8::1`, not another hostname.
