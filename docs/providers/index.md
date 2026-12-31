---
title: DNS Providers
description: Configure dnsweaver to manage records across multiple DNS providers
icon: material/dns
---

# DNS Providers

dnsweaver supports multiple DNS providers, each with different capabilities and configuration options.

## Supported Providers

<div class="grid cards" markdown>

-   :simple-cloudflare:{ .lg .middle } **Cloudflare**

    ---

    Public DNS with CDN and proxy capabilities. REST API.

    [:octicons-arrow-right-24: Configuration](cloudflare.md)

-   :material-cloud:{ .lg .middle } **OVHcloud**

    ---

    Public DNS for OVH-hosted domains. REST API.

    [:octicons-arrow-right-24: Configuration](ovh.md)

-   :material-cloud-outline:{ .lg .middle } **Amazon Route 53**

    ---

    Public DNS in one hosted zone, new in 4.0. AWS API.

    [:octicons-arrow-right-24: Configuration](route53.md)

-   :material-dns:{ .lg .middle } **Technitium**

    ---

    Self-hosted DNS server. Reads through its REST API and writes as signed DNS UPDATE.

    [:octicons-arrow-right-24: Configuration](technitium.md)

-   :material-raspberry-pi:{ .lg .middle } **Pi-hole**

    ---

    Integrate with existing Pi-hole setups. API or file mode.

    [:octicons-arrow-right-24: Configuration](pihole.md)

-   :material-file-cog:{ .lg .middle } **dnsmasq**

    ---

    Simple file-based DNS configuration.

    [:octicons-arrow-right-24: Configuration](dnsmasq.md)

-   :material-webhook:{ .lg .middle } **Webhook**

    ---

    Custom integrations via HTTP callbacks.

    [:octicons-arrow-right-24: Configuration](webhook.md)

-   :material-update:{ .lg .middle } **RFC 2136**

    ---

    For new records, use shared-secret HMAC TSIG over TCP or verified TLS. Secure-only Active Directory DNS zones require GSS-TSIG, which dnsweaver does not implement.

    [:octicons-arrow-right-24: Configuration](rfc2136.md)

-   :material-server-network:{ .lg .middle } **PowerDNS**

    ---

    PowerDNS Authoritative Server. Reads through its HTTP API and writes as signed DNS UPDATE.

    [:octicons-arrow-right-24: Configuration](powerdns.md)

-   :material-shield-home:{ .lg .middle } **AdGuard Home**

    ---

    Network-wide ad blocker with a shared filter-list file and REST API activation.

    [:octicons-arrow-right-24: Configuration](adguard.md)

-   :material-firewall:{ .lg .middle } **OPNsense**

    ---

    Manage Unbound or Dnsmasq host overrides on OPNsense. REST API.

    [:octicons-arrow-right-24: Configuration](opnsense.md)

-   :material-firewall:{ .lg .middle } **pfSense**

    ---

    Manage Unbound or Dnsmasq host overrides on pfSense. REST API.

    [:octicons-arrow-right-24: Configuration](pfsense.md)

-   :material-access-point-network:{ .lg .middle } **UniFi Network**

    ---

    DNS policies on UniFi OS consoles and UniFi OS Server via the official Integration API. REST API.

    [:octicons-arrow-right-24: Configuration](unifi.md)

</div>

## Provider Comparison

The table lists new workload records that reconciliation can create with the provider's
write prerequisites in place. Additional types may be readable through a provider's
API or used for ownership metadata.

| Provider | Interface | New workload records in 4.0 | Write prerequisites |
| :------- | :-------- | :-------------------------- | :------------------ |
| [Technitium](technitium.md) | REST API + DNS UPDATE | A, AAAA, CNAME, SRV, TXT | Signed DNS UPDATE |
| [Cloudflare](cloudflare.md) | REST API | A, AAAA, CNAME, MX, NS, SRV, TXT | API token with DNS edit permission |
| [OVHcloud](ovh.md) | REST API | A, AAAA, CNAME, SRV, TXT | Persistent ID file |
| [Amazon Route 53](route53.md) | AWS API | A, AAAA, CNAME | Managed mode, TXT ownership in legacy storage, `DNSWEAVER_INSTANCE_ID`, adoption off |
| [RFC 2136](rfc2136.md) | DNS UPDATE | A, AAAA, CNAME, SRV, TXT | Shared-secret TSIG over TCP or verified TLS |
| [PowerDNS](powerdns.md) | REST API + DNS UPDATE | A, AAAA, CNAME, SRV, TXT | Signed DNS UPDATE |
| [Pi-hole](pihole.md) | REST API or file | A, CNAME; AAAA in API mode | Pi-hole v6 API or an included, activated file |
| [AdGuard Home](adguard.md) | REST API + filter file | A, AAAA, CNAME | A shared filter-list directory |
| [OPNsense](opnsense.md) | REST API | A, AAAA | Unbound or Dnsmasq host overrides |
| [pfSense](pfsense.md) | REST API | A, AAAA | Unbound or Dnsmasq host overrides |
| [UniFi Network](unifi.md) | REST API | A, AAAA, CNAME, SRV, TXT | Persistent ID file, Network 10.6+, and a UniFi gateway serving the policies |
| [dnsmasq](dnsmasq.md) | File | A, CNAME | An included, activated file |
| [Webhook](webhook.md) | HTTP callback | A, AAAA, CNAME, SRV, TXT | A protocol 2 receiver that passes its probe |

[Amazon Route 53](route53.md) is new in 4.0 and has not been tried against a live AWS account.

## Multi-Provider Architecture

dnsweaver is designed to manage **multiple providers simultaneously**. This enables:

- **Split-horizon DNS**: Same hostname resolves differently internally vs externally
- **Redundancy**: Records in multiple DNS providers for failover
- **Migration**: Gradual transition between DNS providers

See the [split-horizon guide](../deployment/split-horizon.md) for routing patterns and the
[Cloudflare example](cloudflare.md#split-horizon-with-cloudflare) for a setup that publishes
the same names internally and publicly.

## Provider Selection

When a hostname is extracted from a container, dnsweaver checks it against each provider's domain patterns:

```
Container: app.home.example.com

Provider A (domains: *.home.example.com) → ✅ Match → Check eligibility
Provider B (domains: *.example.com)      → ✅ Match → Check eligibility
Provider C (domains: *.other.com)        → ❌ No match → Skip
```

Use `EXCLUDE_DOMAINS` to prevent overlapping matches when needed. Selection, entrypoints and the provider’s write prerequisites still apply.

## Common Settings

All providers share these configuration options:

| Variable | Required | Description |
|----------|----------|-------------|
| `TYPE` | Yes | Provider type |
| `RECORD_TYPE` | No | `A` (default), `AAAA`, or `CNAME`. Supported choices depend on the provider. |
| `TARGET` | Yes, unless `TARGET_MODE` is set | Record value (IP or hostname) |
| `DOMAINS` | Yes, or `DOMAINS_REGEX` | Glob patterns to match |
| `EXCLUDE_DOMAINS` | No | Patterns to exclude |
| `TTL` | No | Record TTL in seconds |

## Ownership Tracking

On providers that use per-member TXT ownership, an A record and its ownership marker can look like this:

```
app.example.com         A      192.0.2.100
_dnsweaver.app.example.com  TXT    "heritage=dnsweaver,instance=example,record-target=MTkyLjAuMi4xMDA,record-type=A,record-version=2"
```

Other providers store ownership in rows, files, or a zone's shared ownership record. See [Ownership Storage](../configuration/ownership.md) for the storage and reconciliation rules. To disable TXT ownership tracking:

```bash
DNSWEAVER_OWNERSHIP_TRACKING=false
```

To adopt existing records (and take ownership):

```bash
DNSWEAVER_ADOPT_EXISTING=true
```

The global policy can be narrowed per provider or workload. Workload requests
to enable adoption require an explicit per-provider gate. See
[Existing-record adoption](../configuration/environment.md#existing-record-adoption).
