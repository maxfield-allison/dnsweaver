# Core Component Testing Template

Standardized test checklist for reconciler and core engine components. These tests validate the central orchestration logic that ties providers and sources together.

> **Philosophy:** The reconciler is the brain of dnsweaver. It must handle every combination of provider state, source output, and failure mode gracefully.

## Test Categories

### 1. Reconciliation

| # | Test | Description | Priority |
|---|------|-------------|----------|
| R1 | Basic reconcile | Source hostnames → DNS records created | Required |
| R2 | No-op reconcile | All records already correct → no mutations | Required |
| R3 | Target change | Source target changes → record updated | Required |
| R4 | Hostname removed | Source no longer reports hostname → orphan cleanup | Required |
| R5 | New hostname added | Source adds new hostname → record created | Required |
| R6 | Multi-provider | Hostnames routed to correct providers by domain match | Required |
| R7 | Disabled reconciler | `SetEnabled(false)` → reconcile returns immediately | Required |

### 2. Provider Matching

| # | Test | Description | Priority |
|---|------|-------------|----------|
| M1 | Exact domain match | `app.example.com` matches an `app.example.com` domain pattern | Required |
| M2 | Wildcard match | `*.example.com` provider matches subdomains | Required |
| M3 | Overlapping domains | Configured matching providers receive the record according to routing policy | Required |
| M4 | No matching provider | Hostname with no provider match → skipped with a debug log | Required |
| M5 | Multiple providers same domain | Both providers receive the record | Recommended |

### 3. Orphan Cleanup

| # | Test | Description | Priority |
|---|------|-------------|----------|
| O1 | Managed mode | Orphan with ownership → deleted | Required |
| O2 | Authoritative mode | Exercise authoritative replacement with a current claim. Preserve unrelated records at withdrawn names. | Required |
| O3 | Additive mode | Orphans never deleted | Required |
| O4 | Circuit breaker | More than one removed member and over 50% of the previous or persisted baseline → skip member removals | Required |
| O5 | No false positives | Active hostnames are never orphaned | Required |

### 4. State Recovery

| # | Test | Description | Priority |
|---|------|-------------|----------|
| S1 | Cold start | First reconcile with no previous state → creates all | Required |
| S2 | Provider restart | Provider returns to healthy → records reconciled | Required |
| S3 | Ownership recovery | `RecoverOwnership(ctx)` rebuilds known hostnames from ownership evidence | Recommended |
| S4 | Concurrent reconcile | Parallel `Reconcile()` calls are safe (race-free) | Required |
| S5 | SetEnabled during reconcile | Toggling enabled mid-reconcile is safe | Required |

### 5. Failure Handling

| # | Test | Description | Priority |
|---|------|-------------|----------|
| F1 | Provider List fails | That provider is skipped for the cycle with a warning; others continue | Required |
| F2 | Provider Create fails | Create error → reported in result, others continue | Required |
| F3 | Provider Delete fails | Delete error → reported in result, others continue | Required |
| F4 | All providers fail | All listers fail → error returned | Required |
| F5 | Partial failure | One provider fails, others succeed → partial success | Required |
| F6 | Context cancellation | Canceled context → clean return with error | Required |
| F7 | Error messages | Errors include provider name, hostname, operation | Required |

## Implementation Pattern

Save this test in a new `_test.go` file in `internal/reconciler`. It uses the package's
`liveSetHarness` from `record_sets_test.go` with one Docker workload. This fixture
can confirm insertion. The general-purpose `testutil.MockProvider` cannot, so
a first create with that mock would be skipped. Check the answer and its claim.

```go
package reconciler

import (
    "testing"

    "github.com/maxfield-allison/dnsweaver/pkg/workload"
)

func TestReconcile_BasicCreateFlow(t *testing.T) {
    const host, address = "web.example.com", "192.0.2.1"
    src := newTestMockSource("native", *hintedA(host, address))
    workloads := []workload.Workload{
        {ID: "web", Name: "web", Platform: workload.PlatformDocker},
    }
    r, store, _ := liveSetHarness(t, setTestCapabilities(true, false), src, workloads)
    result, err := r.Reconcile(t.Context())
    if err != nil {
        t.Fatal(err)
    }
    created := result.Created()
    if result.HasErrors() || len(created) != 1 || created[0].Hostname != host || created[0].Target != address {
        t.Fatalf("expected one address creation, got %+v", result.Actions)
    }
    if len(store.GetCreatedOwnershipRecords()) != 1 {
        t.Fatal("expected an ownership marker for the new address")
    }
}
```

## Result Inspection

After checking the error from `Reconcile(ctx)`, inspect `result.Actions` for
the complete action list. Use `Created()`, `Updated()`, `Deleted()`,
`Skipped()` and `Failed()` for filtered lists. Check `HasErrors()` for
individual failures recorded in the result.

## Edge Case Priorities

Pay special attention to:

1. **Hostname normalization** — trailing dots, case folding
2. **RFC limits** — label length (63), total hostname (253)
3. **SRV records** — zero priority/weight are valid
4. **Duplicate handling** — duplicate hostnames across workloads, duplicate records from providers
