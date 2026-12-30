# Test Cases

Comprehensive test case documentation for dnsweaver integration testing. This document defines the test matrix for every provider, source, and end-to-end scenario that must pass before release.

Choose the template for the code you are testing. See [providers](templates/provider-template.md), [sources](templates/source-template.md), [configuration](templates/config-template.md), [core components](templates/core-template.md) or [observability](templates/observability-template.md).

## Overview

| Category | Test Cases | Description |
|----------|-----------|-------------|
| [Provider Tests](#provider-tests) | 13 provider factories | CRUD operations, orphan cleanup |
| [Source Tests](#source-tests) | 8 sources | Service discovery, watch/poll |
| [Scenario Tests](#scenario-tests) | 9 scenarios | End-to-end behavior, recovery |
| [Reconciler Tests](#reconciler-tests) | Edge cases | Multi-provider, conflict resolution |

---

## Provider Tests

Apply the cases that match each provider’s advertised record types and mutation path.

### Record Type Support Matrix

The matrix lists provider-advertised record types and the ownership mechanism.
Route 53 uses TXT for ownership metadata in addition to its advertised workload record types.

| Provider factory | Record types | Ownership |
|------------------|--------------|-----------|
| Technitium (`technitium`) | A, AAAA, CNAME, SRV, TXT, HTTPS | TXT |
| Cloudflare (`cloudflare`) | A, AAAA, CNAME, SRV, TXT, MX, NS | TXT, or record comments when selected |
| OVHcloud (`ovh`) | A, AAAA, CNAME, SRV, TXT | TXT and a record ID file |
| RFC 2136 (`rfc2136`) | A, AAAA, CNAME, SRV, TXT | TXT |
| PowerDNS (`powerdns`) | A, AAAA, CNAME, SRV, TXT | TXT |
| Pi-hole (`pihole`), v6 API | A, AAAA, CNAME | Ownership comments on API rows |
| Pi-hole (`pihole`), file mode | A, CNAME | Instance-specific dnsmasq file |
| AdGuard Home (`adguard`) | A, AAAA, CNAME | Instance-specific filter-list file |
| OPNsense (`opnsense`) | A, AAAA | Row description marker |
| pfSense (`pfsense`) | A, AAAA | Row description marker |
| UniFi Network (`unifi`) | A, AAAA, CNAME, SRV, TXT | TXT and a policy ID file |
| dnsmasq (`dnsmasq`) | A, CNAME | Instance-specific config file |
| Route 53 (`route53`) | A, AAAA, CNAME | TXT |
| Webhook (`webhook`) | A, AAAA, CNAME, SRV, TXT | TXT through the webhook backend; `GET /owned` with protocol 2 |

### Per-Provider Test Cases

Check each configured record type against the [provider comparison](../providers/index.md#provider-comparison). For a type without insertion proof, expect a skipped create, no new record and no ownership claim. Test subsequent operations on eligible records.

#### TC-P-001: Create Record

| Step | Action | Expected Result |
|------|--------|-----------------|
| 1 | Discover a new service with matching domain | Record appears in desired state |
| 2 | Reconcile a type with insertion proof | Provider confirms the new member and dnsweaver records ownership |
| 3 | Verify DNS resolution | Record resolves to expected target |

#### TC-P-002: Update Record (Target Change)

| Step | Action | Expected Result |
|------|--------|-----------------|
| 1 | Change service target (e.g., new IP address) | Desired state updates |
| 2 | Reconciler detects drift | Record updated in provider |
| 3 | Verify DNS resolution | Record resolves to new target |

#### TC-P-003: Delete Record

| Step | Action | Expected Result |
|------|--------|-----------------|
| 1 | Remove the source service | Service disappears from desired state |
| 2 | Reconciler sees complete discovery and an eligible owned orphan | Record deleted if cleanup is enabled and the deletion circuit breaker permits it |
| 3 | Verify DNS resolution | Record no longer resolves |

#### TC-P-004: Orphan Cleanup

| Step | Action | Expected Result |
|------|--------|-----------------|
| 1 | Start dnsweaver with pre-existing managed records | Provider has stale records |
| 2 | Reconciler runs with complete discovery and a small owned withdrawal | Eligible orphaned records cleaned up |
| 3 | Only valid records remain | No stale entries in provider |

#### TC-P-005: Ownership Verification

| Step | Action | Expected Result |
|------|--------|-----------------|
| 1 | Manually create a record outside dnsweaver | Record exists without ownership marker |
| 2 | Reconcile with adoption disabled | Manual record is preserved |
| 3 | Discover a different, unoccupied hostname | New record has the backend’s ownership evidence |

#### TC-P-006: Idempotent Apply

| Step | Action | Expected Result |
|------|--------|-----------------|
| 1 | Reconciler creates a record | Record exists in provider |
| 2 | Run reconciler again with same state | No errors, no duplicate records |
| 3 | Provider state unchanged | API calls are minimal (no-op) |

### Provider-Specific Tests

#### Technitium (TC-TECH-xxx)

| ID | Test Case | Notes |
|----|-----------|-------|
| TC-TECH-001 | Missing zone | The error names the zone; dnsweaver does not create it |
| TC-TECH-002 | SRV record with port and weight | Full SRV fields |
| TC-TECH-003 | Multiple instances, one zone each | Zone isolation |
| TC-TECH-004 | Token-based authentication | `_FILE` suffix support |
| TC-TECH-005 | API error handling (429, 500) | Report the failure and converge on a later cycle |

#### Cloudflare (TC-CF-xxx)

| ID | Test Case | Notes |
|----|-----------|-------|
| TC-CF-001 | Proxied vs DNS-only records | Proxy flag handling |
| TC-CF-002 | Zone ID auto-discovery | From zone name |
| TC-CF-003 | Rate limit handling | Cloudflare API limits |
| TC-CF-004 | API token authentication | Bearer token |
| TC-CF-005 | TTL management | Custom vs auto TTL |

#### RFC 2136 (TC-RFC-xxx)

| ID | Test Case | Notes |
|----|-----------|-------|
| TC-RFC-001 | TSIG authentication (HMAC-SHA256) | Key-based auth |
| TC-RFC-002 | TSIG authentication (HMAC-SHA512) | Key-based auth |
| TC-RFC-003 | Unauthenticated updates | No TSIG key |
| TC-RFC-004 | Multiple record updates in single message | Batch efficiency |
| TC-RFC-005 | SOA serial increment verification | After update |

#### Route 53

Check atomic answer and legacy TXT claim creation and deletion in a disposable
hosted zone. Use managed mode, a stable owner ID and adoption disabled. Verify
preservation of sibling values.

#### pfSense

Check A and AAAA host override rows, exact description markers, restart recovery
and preservation of operator-managed rows.

#### Pi-hole (TC-PH6-xxx)

| ID | Test Case | Notes |
|----|-----------|-------|
| TC-PH6-001 | v6 configuration endpoint | `/api/config/dns` |
| TC-PH6-002 | Session-based authentication | Login/session flow |
| TC-PH6-003 | Removed v5 API mode | Offline validation rejects explicit v5. Auto mode rejects a confirmed v5 server before reconciliation, including on retry. |
| TC-PH6-004 | Temporary v6 outage | Keep the provider pending. Reconcile once every auto-mode Pi-hole's API version is confirmed. |
| TC-PH6-005 | File mode | Persist and recover A/CNAME ownership from the instance-specific dnsmasq file. |
| TC-PH6-006 | API row provenance | Read back owned, single-name rows by comment after restart. Preserve operator-managed and multi-name rows. |

#### dnsmasq (TC-DM-xxx)

| ID | Test Case | Notes |
|----|-----------|-------|
| TC-DM-001 | Config file creation | New file in config dir |
| TC-DM-002 | Config file update (add record) | Append to existing |
| TC-DM-003 | Config file update (remove record) | Remove line from file |
| TC-DM-004 | Activation command succeeds | Query dnsmasq: a zero exit status alone does not prove the new answer is served |
| TC-DM-005 | Activation command that does not re-read config files | SIGHUP and `systemctl reload` exit 0 and leave the old answer; check the documentation's warning |
| TC-DM-006 | SSH remote management | SFTP write + SSH reload |
| TC-DM-007 | File permission handling | Write access validation |

#### Webhook (TC-WH-xxx)

| ID | Test Case | Notes |
|----|-----------|-------|
| TC-WH-001 | `POST /create` on record creation | Custom URL + payload |
| TC-WH-002 | `PUT /update` on record update | Updated payload |
| TC-WH-003 | `DELETE /delete` on record removal | Delete notification |
| TC-WH-004 | Authentication header | `AUTH_HEADER` and `AUTH_TOKEN` |
| TC-WH-005 | Webhook failure retry | Transient error handling |
| TC-WH-006 | Payload format | Check the JSON payload against the protocol |

---

## Source Tests

Each source must pass discovery and mode-specific tests.

### Per-Source Test Cases

#### TC-S-001: Service Discovery

| Step | Action | Expected Result |
|------|--------|-----------------|
| 1 | Deploy a service with DNS labels/annotations | Source discovers the service |
| 2 | Verify hostname extraction | Correct FQDN(s) parsed |
| 3 | Verify target extraction, where the source supplies one | Correct IP/hostname parsed |
| 4 | Verify record type assignment | Matches configured type |

#### TC-S-002: Service Removal

| Step | Action | Expected Result |
|------|--------|-----------------|
| 1 | Remove a previously discovered service | Source detects removal |
| 2 | Service removed from desired state | Reconciler notified |

#### TC-S-003: Service Update (Hostname Change)

| Step | Action | Expected Result |
|------|--------|-----------------|
| 1 | Change a service's DNS label/annotation | Source detects change |
| 2 | Old hostname removed, new hostname added | Desired state updated |

#### TC-S-004: Service Update (Target Change)

| Step | Action | Expected Result |
|------|--------|-----------------|
| 1 | Service target changes (new IP, new backend) | Source detects change |
| 2 | Existing record updated with new target | Desired state updated |

#### TC-S-005: Multi-Hostname Service

| Step | Action | Expected Result |
|------|--------|-----------------|
| 1 | Service has multiple hostnames (comma-separated) | All hostnames discovered |
| 2 | Each hostname creates a separate record | Correct count in desired state |

#### TC-S-006: Domain Filtering

| Step | Action | Expected Result |
|------|--------|-----------------|
| 1 | Service hostname matches `DOMAINS` glob | Service is included |
| 2 | Service hostname matches `EXCLUDE_DOMAINS` glob | Service is excluded |
| 3 | Service hostname matches neither | Service is excluded |

### Source-Specific Tests

#### Traefik (TC-TRK-xxx)

| ID | Test Case | Mode | Notes |
|----|-----------|------|-------|
| TC-TRK-001 | Label-based discovery | Docker labels | `traefik.http.routers.*.rule` |
| TC-TRK-002 | File provider discovery | File config | Dynamic routes from YAML/TOML |
| TC-TRK-003 | Docker label changes | Docker events | Re-evaluate the updated router |
| TC-TRK-004 | Poll mode (interval) | Poll | Timer-based refresh |
| TC-TRK-005 | Router rule parsing (Host) | Both | `Host(\`example.com\`)` |
| TC-TRK-006 | `HostSNI` rules | Both | No hostname is extracted |
| TC-TRK-007 | Router rule parsing (multiple hosts) | Both | `Host(\`a.com\`) \|\| Host(\`b.com\`)` |
| TC-TRK-008 | EntryPoint filtering | Both | Only specific entrypoints |

#### Kubernetes (TC-K8S-xxx)

| ID | Test Case | Mode | Notes |
|----|-----------|------|-------|
| TC-K8S-001 | Ingress discovery | Watch | Standard Ingress resources |
| TC-K8S-002 | Service annotation discovery | Watch | `dnsweaver.dev/hostname` |
| TC-K8S-003 | Namespace filtering | Both | Only listed namespaces |
| TC-K8S-004 | Watch mode reconnection | Watch | After API server restart |
| TC-K8S-005 | Poll mode fallback | Poll | Timer-based refresh |

#### dnsweaver Native (TC-DWN-xxx)

| ID | Test Case | Mode | Notes |
|----|-----------|------|-------|
| TC-DWN-001 | Label-based discovery | Docker | `dnsweaver.hostname` label |
| TC-DWN-002 | Multi-hostname labels | Docker | Comma-separated hostnames |
| TC-DWN-004 | Watch mode (Docker events) | Watch | Real-time container events |
| TC-DWN-005 | Poll mode (Docker API) | Poll | Timer-based container list |
| TC-DWN-006 | Container start/stop lifecycle | Watch | Full lifecycle tracking |

---

#### Additional source coverage

| Source | Inputs and behaviors to check |
|--------|-------------------------------|
| Caddy (`caddy`) | Extract hosts from Caddy Docker labels. |
| Caddy Admin API (`caddy-api`) | Discover routes from the Admin API using a mocked HTTP endpoint. |
| nginx-proxy (`nginx-proxy`) | Extract `VIRTUAL_HOST` or `com.nginx-proxy.virtual_host` from workload labels. |
| Proxmox (`proxmox`) | Extract guest names and hostname tags and check `guest-ip` and `instance` target modes. |
| Incus (`incus`) | Extract instance metadata and check `guest-ip` and `instance` target modes. |

## Scenario Tests

End-to-end scenarios testing system behavior across sources and providers.

#### TC-E2E-001: Service Lifecycle (Start → Stop)

| Step | Action | Expected Result |
|------|--------|-----------------|
| 1 | Start a service with DNS labels | Record created in provider |
| 2 | Verify DNS resolution | Name resolves correctly |
| 3 | Stop the service with orphan cleanup enabled | Eligible owned record removed from provider |
| 4 | Verify DNS resolution | Name no longer resolves |

#### TC-E2E-002: Service Hostname Change

| Step | Action | Expected Result |
|------|--------|-----------------|
| 1 | Service running with hostname `old.example.com` | Record exists |
| 2 | Update service with hostname `new.example.com` | Old record removed, new record created |
| 3 | Verify both DNS states | Old gone, new resolves |

#### TC-E2E-003: Service Target Change

| Step | Action | Expected Result |
|------|--------|-----------------|
| 1 | Service running with target `192.0.2.1` | A record points to 192.0.2.1 |
| 2 | Service target changes to `192.0.2.2` | Record updated to 192.0.2.2 |
| 3 | Verify DNS resolution | Resolves to new target |

#### TC-E2E-004: Multi-Service Conflict Resolution

| Step | Action | Expected Result |
|------|--------|-----------------|
| 1 | Two services declare distinct addresses at the same hostname | Both claims reach reconciliation |
| 2 | Reconcile distinct A or AAAA values | Compatible claims coexist on a backend that supports them |
| 3 | Remove one contributing service | Its eligible member is withdrawn and the sibling is preserved |

#### TC-E2E-005: Multi-Hostname Service

| Step | Action | Expected Result |
|------|--------|-----------------|
| 1 | Service declares 3 hostnames | 3 DNS records created |
| 2 | All records point to same target | Correct target for all |
| 3 | Remove service while at least 3 other baseline members remain desired | All 3 eligible records cleaned up |

#### TC-E2E-006: Provider Outage Recovery

| Step | Action | Expected Result |
|------|--------|-----------------|
| 1 | Provider becomes unreachable | Reconciler logs error |
| 2 | Source changes accumulate | Desired state updated |
| 3 | Provider recovers | All pending changes applied |
| 4 | Verify final state | Provider matches desired state |

#### TC-E2E-007: dnsweaver Restart Recovery

| Step | Action | Expected Result |
|------|--------|-----------------|
| 1 | dnsweaver managing records, then restart | Process stops cleanly |
| 2 | dnsweaver starts with same config | Sources re-discovered |
| 3 | Reconciler runs full sync | Provider state matches desired |
| 4 | No duplicate or orphaned records | Clean state |

#### TC-E2E-008: Rolling Update (Zero-Downtime)

| Step | Action | Expected Result |
|------|--------|-----------------|
| 1 | Service running with DNS record | Record exists |
| 2 | Deploy new version of service (rolling) | Old and new containers overlap |
| 3 | Rollout completes | Record is unchanged; its target does not depend on the container |
| 4 | Verify no DNS gaps | Resolution always succeeds |

#### TC-E2E-009: Multi-Provider Same Hostname

| Step | Action | Expected Result |
|------|--------|-----------------|
| 1 | Two providers configured for same domain | Both active |
| 2 | Service discovered with matching hostname | Both providers create records |
| 3 | Service removed while enough baseline members remain desired | Both providers clean up eligible members |

---

## Reconciler Tests

Tests for the reconciler's edge case handling and correctness.

#### TC-R-001: Empty Desired State

| Step | Action | Expected Result |
|------|--------|-----------------|
| 1 | No services discovered | Desired state is empty |
| 2 | Reconcile after a complete discovery result | One eligible owned member can be deleted. A drop of more than one member and more than half of the baseline trips the deletion circuit breaker. |
| 3 | Unowned records untouched | No accidental deletions |

#### TC-R-002: Empty Provider State

| Step | Action | Expected Result |
|------|--------|-----------------|
| 1 | Fresh provider with no records | Provider state is empty |
| 2 | Reconciler runs with desired state | All records created |

#### TC-R-003: Concurrent Reconciliation

| Step | Action | Expected Result |
|------|--------|-----------------|
| 1 | Multiple reconcile triggers arrive simultaneously | Only one runs at a time |
| 2 | Subsequent triggers queued or deduplicated | No race conditions |
| 3 | Final state is consistent | Matches latest desired state |

#### TC-R-004: Provider Rate Limiting

| Step | Action | Expected Result |
|------|--------|-----------------|
| 1 | Large batch of record changes | Many API calls needed |
| 2 | Provider returns rate limit error | Report failures and verify any provider-specific retry behavior |
| 3 | Provider accepts requests again | A later successful cycle converges |

#### TC-R-005: Partial Failure Recovery

| Step | Action | Expected Result |
|------|--------|-----------------|
| 1 | Batch of 10 record creates | Reconciler processes batch |
| 2 | Record 5 fails, others succeed | Failure logged, 9 records created |
| 3 | Next reconcile cycle | Failed record retried and created |

---

#### TC-R-006: Member Deletion Circuit Breaker

- Start with four distinct previous or persisted owned members and remove three
  from complete discovery. Assert that the cycle skips member removals.
- Repeat with two removals out of four. The 50% boundary permits otherwise
  eligible cleanup. A single eligible removal also stays below the breaker.
- Repeat the large drop after restart with persisted ownership. Verify the
  behavior without relying on the previous process's memory.

## Running Tests

### Unit Tests

```bash
go test ./... -count=1
```

### Integration Tests

Use a dedicated test backend and configure the fixtures for the packages being
tested. Record fixture-dependent skips when reporting coverage.

```bash
# Tagged tests with names matching TestIntegration
make test-integration

# RFC 2136 client tests only
go test -tags=integration -run '^TestIntegration' ./pkg/dnsupdate -v

# Discover tagged tests, including names outside the Makefile filter
go test -tags=integration -list . ./...
```

`TestIntegration` covers RFC 2136 client and provider paths, AdGuard Home,
OPNsense, pfSense, Pi-hole, PowerDNS and UniFi Network. The RFC 2136 client
fixture requires `DNSUPDATE_TEST_SERVER` and `DNSUPDATE_TEST_ZONE`, with optional
TSIG and TCP settings documented in `pkg/dnsupdate/integration_test.go`.

Tagged Technitium and PowerDNS `TestLive_*` suites and the tagged reconciler
live suites use their own test names and fixture variables. Select them
explicitly by package and name. Source parser and discovery unit tests run
through the ordinary Go test command.
