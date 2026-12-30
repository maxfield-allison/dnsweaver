# Observability Testing Template

Standardized test checklist for health endpoints, Prometheus metrics, and structured logging. Every deployable component must pass these baseline observability tests.

> **Philosophy:** If it runs, it should emit metrics. If it's important, it should have alerts. Tests must verify this is actually happening.

## Test Categories

### 1. Health Endpoints

| # | Test | Description | Priority |
|---|------|-------------|----------|
| H1 | Liveness probe | `/health` returns 200 when process is running | Required |
| H2 | Readiness probe | `/ready` returns 200 with `ready` after successful checks, or `degraded` when only some providers are pending | Required |
| H3 | Readiness failure | `/ready` returns 503 when a required check fails or the server is shutting down | Required |
| H4 | Startup probe | `/health` returns 200 once the health server is serving | Required |
| H5 | Response format | Health endpoints return JSON with aggregate status and keep component details in local logs | Recommended |

### 2. Prometheus Metrics

| # | Test | Description | Priority |
|---|------|-------------|----------|
| M1 | Reconcile counter | `dnsweaver_reconciliations_total` tracks recorded cycles by `status` | Required |
| M2 | Error counter | `dnsweaver_reconciliations_total{status="error"}` increments on failure | Required |
| M3 | Duration histogram | `dnsweaver_reconciliation_duration_seconds` observed each cycle | Required |
| M4 | Records created | `dnsweaver_records_created_total` tracks creates by provider | Required |
| M5 | Records deleted | `dnsweaver_records_deleted_total` tracks deletes by provider | Required |
| M6 | Records skipped | `dnsweaver_records_skipped_total` tracks no-ops | Recommended |
| M7 | Active hostnames | `dnsweaver_hostnames_discovered` gauge reflects the last cycle | Recommended |
| M8 | Provider health | `dnsweaver_provider_healthy` gauge per provider | Recommended |
| M9 | Metrics endpoint | `/metrics` returns valid Prometheus text format | Required |
| M10 | Label cardinality | Metric labels are bounded (no unbounded hostname labels) | Required |

### 3. Structured Logging

| # | Test | Description | Priority |
|---|------|-------------|----------|
| G1 | JSON format | Log output is valid JSON (in production mode) | Required |
| G2 | Log levels | Debug, Info, Warn, Error levels used appropriately | Required |
| G3 | Context fields | Logs include provider, hostname, action where relevant | Required |
| G4 | No secrets | API keys, passwords, tokens never appear in logs | Required |
| G5 | Error context | Error logs include enough context to diagnose issues | Required |

### 4. Dry-Run Observability

| # | Test | Description | Priority |
|---|------|-------------|----------|
| R1 | Action fields populated | Dry-run results include Provider, Hostname, RecordType and Target for planned creates | Required |
| R2 | No mutations | Dry-run does not create/delete/update any real records | Required |
| R3 | Orphan reporting | Dry-run reports planned orphan cleanups | Required |
| R4 | Target change | Dry-run detects and reports target IP changes | Required |
| R5 | Runtime toggle | `SetDryRun(true/false)` takes effect on next reconcile | Required |

## Implementation Pattern

### Metric Testing

This fragment assumes `t` and a reconciler `r` configured for a successful cycle
with discovery and a mock provider. Import
`github.com/maxfield-allison/dnsweaver/internal/metrics` and
`github.com/prometheus/client_golang/prometheus/testutil` (here named
`promtest`). The collectors are process-wide, so run the test serially and
compare the same series before and after the cycle.

```go
counter := metrics.ReconciliationsTotal.WithLabelValues("success")
before := promtest.ToFloat64(counter)
if _, err := r.Reconcile(t.Context()); err != nil {
    t.Fatal(err)
}
if delta := promtest.ToFloat64(counter) - before; delta != 1 {
    t.Errorf("success counter increased by %v, want 1", delta)
}
```

For a histogram, compare its sample count before and after an observation.

### Health Endpoint Testing

Save this test in `internal/health`. It exercises the server's HTTP mux in
memory.

```go
package health

import (
    "net/http"
    "net/http/httptest"
    "testing"
)

func TestHealthEndpointExample(t *testing.T) {
    srv := New(0)
    req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/health", nil)
    resp := httptest.NewRecorder()

    srv.mux.ServeHTTP(resp, req)

    if resp.Code != http.StatusOK {
        t.Errorf("GET /health = %d, want %d", resp.Code, http.StatusOK)
    }
}
```

Use `RegisterChecker` and `refreshReadiness(t.Context())` to exercise cached
readiness states in a same-package unit test.

### Dry-Run Result Inspection

In the [core example](core-template.md#implementation-pattern), replace the code from `result, err :=` through the final assertion with this fragment. Keep the fresh `store` from `liveSetHarness` so the backend can confirm first insertion.

```go
r.SetDryRun(true)
result, err := r.Reconcile(t.Context())
if err != nil || !result.DryRun {
    t.Fatalf("expected dry run, got %+v, error %v", result, err)
}
if result.CreatedCount() != 1 {
    t.Fatalf("got %d planned creates, want one", result.CreatedCount())
}
action := result.Created()[0]
if !action.DryRun || action.Provider == "" || action.Hostname == "" ||
    action.RecordType == "" || action.Target == "" {
    t.Errorf("incomplete planned create: %+v", action)
}
if len(store.GetCreated()) != 0 {
    t.Fatal("the dry run wrote records")
}
```

## Metric Naming Conventions

All dnsweaver metrics follow Prometheus naming conventions:

| Pattern | Example | Type |
|---------|---------|------|
| `dnsweaver_<noun>_total` | `dnsweaver_reconciliations_total` | Counter |
| `dnsweaver_<noun>_<unit>` | `dnsweaver_reconciliation_duration_seconds` | Histogram |
| `dnsweaver_<noun>` | `dnsweaver_hostnames_discovered` | Gauge |

Labels should be bounded:
- `provider` — instance name (bounded by config)
- `operation` — bounded operation names on failure counters
- `status` — success, error (bounded enum)
- **Never** use hostnames as label values (unbounded cardinality)
