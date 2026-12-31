# Domain Matching

dnsweaver supports flexible domain matching with glob patterns, regex, and exclusions.

Each provider instance is evaluated **independently**: a hostname is first tested
against the instance's `DOMAINS` patterns, then filtered by its
`EXCLUDE_DOMAINS`. Because instances are independent, the same hostname can land
in several providers at once — this is what makes split-horizon DNS work.

```mermaid
flowchart TD
    H["Hostname from source<br/>e.g. app.example.com"] --> L{"Matches instance's<br/>DOMAINS pattern?"}
    L -->|no| SKIP["Skip for this instance"]
    L -->|yes| X{"Matches instance's<br/>EXCLUDE_DOMAINS?"}
    X -->|yes| SKIP
    X -->|no| CREATE["Create / update record<br/>in this provider"]
    CREATE --> MULTI["Repeat for every instance<br/>(split-horizon)"]
```

## Glob Patterns

A glob `*` spans dots. Use a regex if you need exactly one label before the domain.

```bash
# Match all subdomains of home.example.com
DNSWEAVER_INTERNAL_DNS_DOMAINS=*.home.example.com

# Match multiple patterns
DNSWEAVER_INTERNAL_DNS_DOMAINS=*.home.example.com,*.internal.example.com

# Exclude specific subdomains
DNSWEAVER_INTERNAL_DNS_EXCLUDE_DOMAINS=admin.home.example.com,secret.home.example.com
```

### Glob Pattern Examples

| Pattern | Matches | Doesn't Match |
|---------|---------|---------------|
| `*.example.com` | `app.example.com`, `app.sub.example.com` | `example.com` |
| `*-prod.example.com` | `app-prod.example.com` | `prod.example.com` |
| `app-?.example.com` | `app-1.example.com` | `app-12.example.com` |

A `*` must be at the start of a label, and `*.*` is not allowed. Patterns such as `app-*.example.com` fail validation.

## Regex Patterns

For complex matching requirements, use regex:

```bash
# Match a single label and exclude admin
DNSWEAVER_INTERNAL_DNS_DOMAINS_REGEX='^[a-z0-9-]+\.home\.example\.com$'
DNSWEAVER_INTERNAL_DNS_EXCLUDE_DOMAINS_REGEX='^admin\.home\.example\.com$'

# Alternative include for multiple TLDs
DNSWEAVER_INTERNAL_DNS_DOMAINS_REGEX='^.*\.(example\.com|example\.org)$'
```

!!! warning
    Use one include setting per instance. Setting both `DOMAINS` and `DOMAINS_REGEX` fails validation. Pair `DOMAINS` with `EXCLUDE_DOMAINS` and `DOMAINS_REGEX` with `EXCLUDE_DOMAINS_REGEX`. Startup, `--validate`, and `dnsweaver explain` reject an exclusion in the other syntax. If you override the include style in the environment, also override the inherited exclusion to use that style.

## Multi-Provider Matching

A hostname can go to several eligible providers. Selection and entrypoint filters still apply. To require an explicit choice for public DNS, set `DNSWEAVER_PUBLIC_DNS_REQUIRE_SELECTION=true` and include `public-dns` in the workload's `dnsweaver.instances` label. See [provider selection](multi-instance.md).

### Split-Horizon Example

```bash
DNSWEAVER_INSTANCES=internal-dns,public-dns

# Internal DNS: *.example.com → 192.0.2.100
DNSWEAVER_INTERNAL_DNS_DOMAINS=*.example.com
DNSWEAVER_INTERNAL_DNS_TARGET=192.0.2.100

# Public DNS: *.example.com → public.example.com (public CNAME)
DNSWEAVER_PUBLIC_DNS_DOMAINS=*.example.com
DNSWEAVER_PUBLIC_DNS_RECORD_TYPE=CNAME
DNSWEAVER_PUBLIC_DNS_TARGET=public.example.com
```

With both providers configured and eligible, an unlabelled `app.example.com` gets these records by default:

- Internal DNS: `app.example.com → A → 192.0.2.100`
- Public DNS: `app.example.com → CNAME → public.example.com`

### Non-Overlapping Patterns

To route different subdomains to different providers:

```bash
# Internal only: *.internal.example.com
DNSWEAVER_INTERNAL_DNS_DOMAINS=*.internal.example.com

# Public only: *.example.com but NOT internal subdomains
DNSWEAVER_PUBLIC_DNS_DOMAINS=*.example.com
DNSWEAVER_PUBLIC_DNS_EXCLUDE_DOMAINS=internal.example.com,*.internal.example.com
```

## Instance Order

The order of instances in `DNSWEAVER_INSTANCES` does **not** affect which providers receive records — each eligible provider receives the declaration. However, instance order matters for:

1. **Logging**: Actions are logged in instance order
2. **Startup validation**: Providers are initialized in order

There is one exception. Two instances that point at the same provider endpoint, zone and record type are one backend: dnsweaver writes its records through the instance listed first, and warns about this at startup.

## Domain Migration

Check the old and new names before changing patterns. An unmatched name creates no new record. Losing eligibility can remove a previously owned record during cleanup. Keep the old route eligible until you verify its replacement.

**Example: Migrating from `.lan` to `.local`**

```bash
# Provider configured for new domain only
DNSWEAVER_DNS_DOMAINS=*.home.local

# Container labels:
# - app.home.local     → ✅ Record created (matches)
# - app.home.lan       → ⏭️ Skipped (no match)
# - legacy.oldzone.lan → ⏭️ Skipped (no match)
```

This allows you to:

1. Deploy dnsweaver with new domain patterns
2. Migrate containers one at a time by updating their labels
3. Old-domain containers continue working with manually-managed DNS

!!! tip
    Run `dnsweaver explain app.home.local` to check provider eligibility without writing DNS.
