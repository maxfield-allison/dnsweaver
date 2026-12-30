# Provider Testing Template

Standardized test checklist for DNS provider implementations. Every provider must pass these baseline tests before shipping.

> **Philosophy:** *"Does what it says on the tin."* — If a provider claims to support Create, it must handle create in all documented scenarios.

## Test Categories

### 1. Connectivity

| # | Test | Description | Priority |
|---|------|-------------|----------|
| P1 | Ping success | `Ping()` returns nil against a reachable server | Required |
| P2 | Ping unreachable | `Ping()` returns error for non-routable address | Required |
| P3 | Ping canceled context | `Ping()` returns error when context is already canceled | Required |
| P4 | Ping timeout | `Ping()` returns error when server doesn't respond in time | Required |
| P5 | Auth failure | `Ping()` returns error with bad credentials/API key | Recommended |

### 2. Record CRUD

Exercise the record types and mutation paths the backend supports. For providers
with atomic ownership, use the ownership-aware operations.

| # | Test | Description | Priority |
|---|------|-------------|----------|
| C1 | Create A record | Round-trip: create, query, verify rdata | Required |
| C2 | Create AAAA record | Round-trip with IPv6 address | Required |
| C3 | Create CNAME record | Round-trip with target FQDN | Required |
| C4 | Create TXT record | Round-trip with arbitrary text | Required |
| C5 | Create MX, NS or HTTPS record | Verify type-specific data when advertised | Recommended |
| C6 | Create SRV record | Round-trip with priority, weight, port | Recommended |
| C7 | Delete specific record | Create, delete, verify gone | Required |
| C8 | Delete one member | Preserve sibling values and their TTL | Required where supported |
| C9 | Update target | Create, update rdata, verify old gone + new present | Required |
| C10 | Update TTL | Create, update TTL only, verify | Recommended |
| C11 | List records | Verify List() returns seeded records | Required |
| C12 | List empty zone | List() on empty zone returns zero records and no error | Required |

### 3. Error Handling

| # | Test | Description | Priority |
|---|------|-------------|----------|
| E1 | Out-of-zone create | Create record outside provider's zone → error | Required |
| E2 | Out-of-zone delete | Delete record outside provider's zone → error | Required |
| E3 | Network error | Correct error type when server is unreachable | Required |
| E4 | Auth error | Correct error type for bad credentials | Recommended |
| E5 | Context cancellation | Operations respect context cancellation mid-flight | Required |
| E6 | Invalid record data | Reject malformed IPs, empty names, etc. | Required |

### 4. Ownership

Use the backend’s ownership mechanism. For row or file ownership, test recovery
after restart and preservation of records belonging to another writer. These
TXT cases apply to providers that use TXT ownership.

| # | Test | Description | Priority |
|---|------|-------------|----------|
| O1 | Create ownership TXT | Reconciliation creates ownership TXT in the configured storage layout | Required |
| O2 | Query ownership | The ownership inventory can read back the claim | Required |
| O3 | Delete ownership | Ownership record is removed on cleanup | Required |
| O4 | Ownership format | Stored claim identifies the correct owner and record member | Required |

### 5. Edge Cases

| # | Test | Description | Priority |
|---|------|-------------|----------|
| X1 | Multiple records same name | Two A records for one hostname | Recommended |
| X2 | Long TXT value | Near 255-char string limit | Recommended |
| X3 | Full lifecycle | Create → query → update → query → delete → query | Required |
| X4 | Idempotent create | Creating same record twice doesn't error or duplicate | Recommended |
| X5 | Delete non-existent | Deleting a record that doesn't exist → graceful handling | Recommended |

## Using the Conformance Suite

This runnable harness example uses the in-memory mock. In a backend test, supply
a factory with signature `func(*testing.T, string) provider.Provider`. The
basic suite passes an empty URL. The CRUD suite passes the URL you supply and
expects a backend that can create, list and delete records.

```go
package provider_test

import (
    "testing"

    "github.com/maxfield-allison/dnsweaver/internal/testutil"
    "github.com/maxfield-allison/dnsweaver/pkg/provider"
)

func TestMockProviderConformanceExample(t *testing.T) {
    factory := func(_ *testing.T, _ string) provider.Provider {
        return testutil.NewMockProvider("example")
    }
    testutil.RunProviderConformance(t, "mock", factory)
    testutil.RunProviderCRUDConformance(t, "mock", factory, "")
}
```

## Integration Fixtures

Use a `//go:build integration` test file for tests that require a real
backend. Name the test `TestIntegration_...` to include it in
`make test-integration`. Document the required fixture variables in the test
file and skip with a clear message when the fixture is absent. Use a dedicated
test zone, set bounded contexts and register cleanup for created records.
See the [integration coverage](../TEST-CASES.md#integration-tests) for existing
fixtures.
