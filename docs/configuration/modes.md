---
title: Operational Modes
description: Understanding dnsweaver's managed, authoritative, and additive modes
icon: material/shield-sync
---

# Operational Modes

Each provider instance can operate in one of three modes, controlling how aggressively dnsweaver manages DNS records. Set via `DNSWEAVER_{NAME}_MODE` or the `mode` field in YAML configuration.

## Mode Comparison

| Mode | Creates Records | Deletes Own Records | Can Delete an Unowned Record at a Managed Name |
|------|:---------------:|:-------------------:|:----------------------------------------------|
| `managed` (default) | ✅ | ✅ | Yes, if ownership tracking is disabled, adoption permits replacement of a conflicting record, or [Technitium cleans up an HTTPS companion](#technitium-https-companions) |
| `authoritative` | ✅ | ✅ | Yes, for non-TXT records of the managed type, a conflicting type, or [Technitium HTTPS companions](#technitium-https-companions) |
| `additive` | ✅ | ❌ | No |

dnsweaver reconciles names that a source declares or that it has a record of managing, in DNS or in memory. Records at other names are left in place. The difference between modes is what happens at a managed name, as described under [Authoritative Mode](#authoritative-mode).

## Managed Mode (Default)

**Behavior:** With ownership tracking enabled and adoption disabled, dnsweaver creates and manages records it owns.

```yaml
- name: internal
  type: technitium
  mode: managed  # default, can be omitted
```

**When to use:**

- Most deployments — safe default
- Shared zones with manually-created records
- Testing and development environments

**How ownership works:**

When `ownership_tracking: true` (default), dnsweaver creates a TXT record alongside each DNS record to track ownership:

```
app.home.example.com       A      192.0.2.100
_dnsweaver.app.home.example.com  TXT    "dnsweaver-id=abc123"
```

With ownership tracking enabled and adoption disabled, dnsweaver checks ownership before deleting records when containers stop. [Technitium HTTPS companions](#technitium-https-companions) follow the record they accompany.

!!! note "Providers Without TXT Support"
    Some providers (AdGuard Home, Pi-hole, dnsmasq) cannot store TXT records, so dnsweaver
    cannot write ownership markers there. On these providers managed mode relies on what the
    running process created or adopted, and that memory is lost on restart. A record written
    before a restart counts as unowned, and dnsweaver leaves it in place even when its type and
    target match the instance's configured values and even after its workload goes away.
    Matching the configured target alone does not grant authority over an existing record. See
    [Records Left Behind by a Restart](multi-instance.md#records-left-behind-by-a-restart) for
    how to clean such records up, and each provider's documentation for details.

## Authoritative Mode

!!! warning "Use with Caution"
    At a managed name, authoritative mode can delete a record you added by hand if it has the managed type or conflicts with the declared record. Only use it for zones where dnsweaver owns every name it declares.

**Behavior:** dnsweaver reconciles records at the names it manages. During reconciliation, dnsweaver lists the records its provider exposes.

```yaml
- name: internal
  type: technitium
  mode: authoritative
  domains:
    - "*.apps.internal.example.com"  # Only use on dedicated subdomains
```

**What it removes.** A *managed name* is a hostname matched to a current declaration or one the provider instance still tracks from an earlier reconciliation. Domain patterns select new declarations. When cleanup is enabled, dnsweaver can still remove records of a previously managed type outside the current patterns if the provider instance remembers the name or finds its existing ownership marker in the zone.

In this mode, for each record type at a managed name:

- At a managed name, authoritative mode can remove an undeclared non-TXT record of the managed type, including one you added by hand. On providers with shared ownership, dnsweaver keeps the answer while another instance still has a claim on it.
- When the last source declaration disappears, the same rule applies. Deleting a TXT value still requires proof that dnsweaver owns that value.
- A pre-existing record whose type cannot coexist with the configured one (for example a CNAME where an A record is configured, or the reverse) is deleted and replaced by the configured record. With ownership tracking enabled, managed mode replaces a conflicting A, AAAA or CNAME record only if dnsweaver owns that record or adoption is enabled for the declaration. With ownership tracking disabled, managed mode can replace a hand-made record even when adoption is off. Additive mode never replaces it.
- Authoritative mode takes over a matching non-TXT record without adoption. An existing TXT value needs ownership evidence or permitted adoption before dnsweaver can manage it.

**What it leaves alone:**

- A record at a name that no source declares and that dnsweaver has no record of managing, such as a hand-made record elsewhere in the zone.
- A record of a different type that can coexist with the declared record, such as an MX record beside an A record. [Technitium HTTPS companions](#technitium-https-companions) are an exception.
- TXT values dnsweaver cannot prove it owns.
- Record types the provider does not support.

**Restart on providers without TXT support.** AdGuard Home, Pi-hole and dnsmasq cannot store ownership markers. After a restart, authoritative mode has no record of what the previous process wrote. A record written before the restart at a name that no source declares any more therefore stays until you remove it, as in managed mode (see [Records Left Behind by a Restart](multi-instance.md#records-left-behind-by-a-restart)). Names that sources still declare are fully reconciled, including undeclared records beside them.

**When to use:**

- Dedicated zones exclusively for container DNS
- Automated environments where manual records shouldn't exist at the names dnsweaver declares
- GitOps workflows where DNS at declared names should match container state exactly

**Safeguards:**

- Removals wait while source or provider discovery is incomplete, and the mass-removal circuit breaker applies as in managed mode
- `DNSWEAVER_CLEANUP_ORPHANS=false` leaves undeclared records in place. Updates still run. On providers without in-place updates, changing a CNAME target deletes the old record before creating its replacement.
- TXT ownership records are still created for audit trail
- Dry-run mode (`DNSWEAVER_DRY_RUN=true`) logs what would be deleted

### Technitium HTTPS companions

With `AUTO_HTTPS_RECORDS` enabled (the default), removing the last address record (A or AAAA) at a name can also remove a matching HTTPS record, even if you added it by hand. CNAME cleanup also checks for this format because older releases created companions for CNAME records. Set `DNSWEAVER_{NAME}_AUTO_HTTPS_RECORDS=false` to keep independently managed HTTPS records. See [Companion HTTPS Records](../providers/technitium.md#companion-https-records) for the matching rules.

## Additive Mode

**Behavior:** dnsweaver only creates records, never deletes them — even for stopped containers.

```yaml
- name: public-dns
  type: cloudflare
  mode: additive
```

**When to use:**

- Migration scenarios — gradually adding records
- Read-mostly providers where deletion is handled separately
- Hybrid setups where another system manages cleanup

**Important:** In additive mode:

- Stopped containers keep their DNS records
- Manual cleanup is required
- `DNSWEAVER_CLEANUP_ORPHANS` setting is ignored for this provider

## Per-Provider Configuration

Each provider instance has its own mode setting. You can mix modes across providers:

```yaml
providers:
  # Internal DNS: fully managed
  - name: internal
    type: technitium
    mode: managed
    domains: ["*.home.example.com"]

  # Public DNS: additive only (manual cleanup)
  - name: public
    type: cloudflare
    mode: additive
    domains: ["*.example.com"]
    # "*.example.com" also matches names below home.example.com
    exclude_domains:
      - "home.example.com"
      - "*.home.example.com"
      - "containers.internal.example.com"
      - "*.containers.internal.example.com"

  # Dedicated container zone: authoritative
  - name: containers
    type: technitium
    mode: authoritative
    domains: ["*.containers.internal.example.com"]
```

Or via environment variables:

```bash
DNSWEAVER_INSTANCES=internal,public,containers
DNSWEAVER_INTERNAL_MODE=managed
DNSWEAVER_PUBLIC_MODE=additive
DNSWEAVER_PUBLIC_EXCLUDE_DOMAINS=home.example.com,*.home.example.com,containers.internal.example.com,*.containers.internal.example.com
DNSWEAVER_CONTAINERS_MODE=authoritative
```

## Related Settings

These global settings interact with operational modes:

| Setting | Effect |
|---------|--------|
| `DNSWEAVER_CLEANUP_ORPHANS` | `false` leaves undeclared records in place. Updates still run. On providers without in-place updates, changing a CNAME target deletes the old record before creating its replacement. |
| `DNSWEAVER_CLEANUP_ON_STOP` | Docker only: if `false`, retain records for every existing container until removal. With the default `true`, paused and restarting containers still count as running. Proxmox and Incus use their own state filters. |
| `DNSWEAVER_OWNERSHIP_TRACKING` | If `false`, dnsweaver can't distinguish its own records from others |
| `DNSWEAVER_ADOPT_EXISTING` | Sets the default for adopting existing records in managed mode. With ownership tracking on and adoption off, dnsweaver skips unowned address records and conflicting CNAMEs. [Technitium HTTPS companions](#technitium-https-companions) follow the managed record they accompany. |
| `DNSWEAVER_{NAME}_ADOPT_EXISTING` | Overrides the global adoption policy for one provider instance. |
| `DNSWEAVER_{NAME}_ADOPT_EXISTING_ALLOW_OVERRIDES` | Lets workload labels enable adoption for one provider instance. Defaults to `false`. Workload labels may always disable adoption. |

### Adoption precedence and workload trust

The effective adoption policy is global, then provider instance, then workload,
then named record. `dnsweaver.adopt` applies to hostnames found by any source on
the workload. `dnsweaver.records.<name>.adopt` is more specific and wins for
that named record.

Workload configuration is not trusted to claim existing DNS records by
default. An `adopt=true` label or annotation is ignored unless the matching
provider sets `ADOPT_EXISTING_ALLOW_OVERRIDES=true`. An `adopt=false` value is
always honored because it only narrows dnsweaver's authority.

## Choosing the Right Mode

```mermaid
graph TD
    A[Do other systems create records in this zone?] -->|Yes| B[Do you need automatic cleanup?]
    A -->|No| C[authoritative]
    B -->|Yes| D[managed]
    B -->|No| E[additive]
```

**Default recommendation:** Start with `managed` mode. Only use `authoritative` for names you completely control, and `additive` for special integration scenarios.
