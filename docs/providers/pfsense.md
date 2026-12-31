# pfSense

[pfSense](https://www.pfsense.org/) is an open-source firewall and routing platform. dnsweaver manages **host override** records on pfSense's DNS resolvers via a REST API.

pfSense exposes two DNS resolvers: the **DNS Resolver** (Unbound, default) and the **DNS Forwarder** (Dnsmasq). A single dnsweaver `pfsense` provider covers both — pick the resolver with the `ENGINE` setting.

## Requirements

pfSense does **not** ship a REST API in its base system, and Netgate offers no official one. You must install the community [pfSense-pkg-RESTAPI](https://pfrest.org) package (REST API v2) on the firewall first — it is the de facto standard and works on both pfSense CE and pfSense Plus:

- Install it from **System → Package Manager**, then create a key under **System → REST API → Keys**.
- Enable the target resolver (**Services → DNS Resolver**, or **Services → DNS Forwarder**).
- The API key needs permission to manage the target resolver.
- dnsweaver needs network reachability to the pfSense web/GUI port.

## Why REST, not SSH?

pfSense manages state through `config.xml` and its own internal state machine, including HA sync over CARP/XMLRPC. Writing to the underlying resolver's config files over SSH would work briefly, then break the moment HA sync, an upgrade, or a backup/restore rewrites `config.xml`. The REST API is the only supported way to make changes.

If you have a standalone Linux dnsmasq host (not fronted by pfSense), use the [dnsmasq](dnsmasq.md) provider instead.

## Configuration

```yaml
environment:
  - DNSWEAVER_INSTANCES=pf

  - DNSWEAVER_PF_TYPE=pfsense
  - DNSWEAVER_PF_URL=https://pfsense.internal
  - DNSWEAVER_PF_API_KEY_FILE=/run/secrets/pfsense_key
  - DNSWEAVER_PF_ENGINE=unbound            # or dnsmasq
  - DNSWEAVER_PF_ZONE=home.example.com
  - DNSWEAVER_PF_RECORD_TYPE=A
  - DNSWEAVER_PF_TARGET=192.0.2.10
  - DNSWEAVER_PF_DOMAINS=*.home.example.com
```

## Configuration Reference

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `TYPE` | Yes | – | Must be `pfsense` |
| `URL` | Yes | – | pfSense base URL (`https://pfsense.internal`) |
| `API_KEY` | Yes | – | REST API key (sent as the `X-API-Key` header) |
| `API_KEY_FILE` | Alt | – | File-based alternative for Docker/K8s secrets |
| `ENGINE` | No | `unbound` | Target resolver: `unbound` (DNS Resolver) or `dnsmasq` (DNS Forwarder) |
| `ZONE` | No | – | DNS zone for record filtering |
| `TTL` | No | `300` | Informational only — host overrides have no per-record TTL |
| `RECONFIGURE_MODE` | No | `per_write` | `per_write` (apply after every change) or `never` |
| `TLS_CA_FILE` | No | – | Path to a PEM CA bundle (for a private CA on pfSense) |
| `TLS_SKIP_VERIFY` | No | `false` | Bypass certificate verification (**insecure**) |
| `RECORD_TYPE` | No | `A` | `A` or `AAAA` |
| `TARGET` | Yes, unless `TARGET_MODE` is set | – | IP address |
| `DOMAINS` | Yes, or `DOMAINS_REGEX` | – | Glob patterns to match |
| `EXCLUDE_DOMAINS` | No | – | Patterns to exclude |

## Record Types

Both engines support **A** and **AAAA** host overrides. CNAME and other record types are not supported.

## Resolver Differences

The two pfSense resolvers store host overrides differently, and it matters for dual-stack names:

| | DNS Resolver (`unbound`) | DNS Forwarder (`dnsmasq`) |
|---|---|---|
| IPs per host override | Multiple | Exactly one |
| Dual-stack (A + AAAA) for one name | Supported — both IPs live on one override | **Not supported** — each `(host, domain)` must be unique with a single IP |

If you point the `dnsmasq` engine at a name that already has an IP and try to add a second (e.g. an AAAA alongside an existing A), dnsweaver returns a clear error and recommends the `unbound` engine for dual-stack.

## Ownership Marking

pfSense host overrides expose no TXT records, so dnsweaver cannot write its usual `_dnsweaver.*` ownership record.

Instead, every record dnsweaver creates carries a marker in the pfSense **description** field, written in the same API call that creates the row:

```
dnsweaver:v2|{DNSWEAVER_INSTANCE_ID}|{provider-name}
```

With no `DNSWEAVER_INSTANCE_ID` set, the instance part is `default`.

**Single writer.** A row with the exact 3.x description `dnsweaver:{provider-name}` remains managed. If dnsweaver replaces the row to add or remove an address on Unbound, it writes the replacement with the new marker. Reading an override or adding another hostname does not rewrite its description.

**Writers sharing a provider name.** Distinct, stable `DNSWEAVER_INSTANCE_ID` values separate rows carrying the 4.x marker. Every writer sharing the name can still manage and delete rows with the exact 3.x description. Before upgrading writers that share a name or adding a writer, pause all same-name writers
and follow the [firewall upgrade steps](../upgrading/4.0.md#firewall-pi-hole-api-unifi-and-ovhcloud-rows-are-marked-with-the-instance).

**First explicit ID.** Even a lone writer must pause and follow those steps to verify and relabel
its exact `dnsweaver:v2|default|<provider name>` descriptions before restarting. Leave ambiguous
and annotated rows untouched.

Use a provider name without whitespace or pipes. dnsweaver refuses to create a managed override with an ambiguous name.

Earlier builds accepted annotations after the provider name, such as ` | note`.
dnsweaver leaves annotated rows in place because the same description could be
another provider's full marker. If an override conflicts with a desired record,
verify its owner in pfSense before changing its description. With a valid
provider name, remove the annotation from a verified row to restore the exact
marker. If the name itself contains whitespace or `|`, choose a valid new name
and update the configuration and verified rows together before restarting.

### How a delete finds its row

dnsweaver 4 treats the marker as proof of ownership, as it does for [OPNsense](opnsense.md#ownership-marking). After a restart it lists the rows that carry its exact marker, and it removes one when its workload goes away, with no adoption step. It never treats a row without an accepted exact marker as its own, and never removes one. That covers hand-made rows, another instance's rows and rows whose marker someone edited.

pfSense names a row by its position in a list sorted by host name, and that position can change when earlier rows are added or removed. dnsweaver sends the host name, domain and exact description to the REST API package's filtered delete. It reads the rows again before issuing that delete and stops if the row no longer matches. The delete filter checks the three supplied fields and does not check for address changes made after the last read. If the filtered delete finds no row, dnsweaver treats the record as already gone.

No write sends a position. Taking one address off a row that holds several, or adding an address to one (a dual-stack name on the Unbound resolver), replaces the row: dnsweaver reads the rows, stops if the row no longer matches by name, marker and addresses, deletes the row by host, domain and marker, creates it again with the new addresses, and reloads once. The resolver picks up changes only on reload, so DNS clients never see the moment between the delete and the create. If the create fails after the delete, the row is gone, the error says so, and dnsweaver writes it again on its next cycle.

Trials with dnsweaver on pfSense CE 2.7.2 and REST API package v2.4.3 exercised both the Unbound resolver and the Dnsmasq forwarder. A separate suite focused on filtered deletes covered Unbound only.

## Reconfigure Semantics

pfSense requires an explicit "apply" call to reload the resolver after a change.

| Mode | Behavior | When to use |
|------|----------|-------------|
| `per_write` (default) | Apply after every Create/Delete | Small deployments; correctness over throughput |
| `never` | Never auto-apply | Large deployments; you apply externally (cron, orchestration) |

## Known Issues

- **Concurrent writers can lose creates the API acknowledged.** The REST API package rewrites the firewall's configuration without a lock. In trials on pfSense CE 2.7.2 with package v2.4.3, all eight creates for distinct hostnames were acknowledged. Earlier runs kept three to six of those rows. A later row test kept two, and an apply burst kept one. Serialize writes to each firewall, even across instances that manage different hostnames. dnsweaver can try to recreate missing rows during reconciliation.
- **The apply queue has a limit.** The package queues resolver reloads and refuses more than 10 with a 503 and "retry after 300 seconds". A burst of writes in `per_write` mode can reach it. The change is already saved, so dnsweaver reports it as made, with an error, and tries the reload again on each complete, writable reconciliation until the firewall accepts it. Every reconciliation that cannot reload counts as failed. A dnsweaver restart forgets the pending reload. The reload after the next change applies everything saved so far. If you need the saved changes before then, apply them in pfSense and check the DNS answers. Set `RECONFIGURE_MODE=never` if you apply the resolver yourself.

## TLS

pfSense typically presents a self-signed certificate. Prefer one of these approaches (in order of preference):

1. **Trust the pfSense CA properly** — export it from pfSense (System → Cert. Manager → CAs) and point `TLS_CA_FILE` at it.
2. **Bypass verification** — set `TLS_SKIP_VERIFY=true`. dnsweaver will log a WARN at startup. Only acceptable on trusted management networks.

## API Endpoints Used

For reference, dnsweaver uses these pfSense-pkg-RESTAPI v2 endpoints:

**DNS Resolver (Unbound):**
- `GET /api/v2/services/dns_resolver/host_overrides` — list rows
- `POST /api/v2/services/dns_resolver/host_override` — create (also used to write a row again with a changed address list)
- `DELETE /api/v2/services/dns_resolver/host_overrides?host={host}&domain={domain}&descr={marker}` — delete the row that matches all three
- `POST /api/v2/services/dns_resolver/apply` — apply changes

**DNS Forwarder (Dnsmasq):**
- `GET /api/v2/services/dns_forwarder/host_overrides`
- `POST /api/v2/services/dns_forwarder/host_override`
- `DELETE /api/v2/services/dns_forwarder/host_overrides?host={host}&domain={domain}&descr={marker}`
- `POST /api/v2/services/dns_forwarder/apply`

## Troubleshooting

**`unauthorized`**
: The API key is wrong, disabled, or lacks permission for the target resolver. Verify under System → REST API → Keys.

**`pfsense reachable but the {engine} host-override endpoint was not found (is the REST API package installed and the {engine} resolver enabled?)`**
: pfSense answered but the resolver's endpoints are missing. Most often this means the REST API package isn't installed, or the target resolver (DNS Resolver / DNS Forwarder) is disabled.

**`the dnsmasq engine (DNS Forwarder) stores one IP per host override … Use the unbound engine for dual-stack`**
: You tried to give one name both an A and an AAAA record on the DNS Forwarder, which pfSense doesn't allow. Switch that instance to `ENGINE=unbound`.

**`refusing to modify pfSense host override … its description is not the exact ownership marker for DNSweaver instance`**
: A host override for that `(host, domain)` exists, but its description does not prove this provider owns it. It may belong to an operator, another provider name, or an older annotated marker. Verify the row's owner in pfSense before changing anything. If the configured provider name has no whitespace or `|`, remove an annotation from a verified row to restore the exact marker. If the name itself contains either character, choose a valid new provider name, update the configuration and only verified rows to match, and check routing and scopes before restarting. Leave other rows in place and choose a different hostname.

**`pfsense provider requires an IP target`**
: The A/AAAA record's `TARGET` is not a parseable IP. Host overrides on both engines resolve names to IPs, so the target must be `10.1.2.3` or `2001:db8::1`, not another hostname.
