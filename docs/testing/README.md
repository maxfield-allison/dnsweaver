# Testing Guide

dnsweaver maintains a comprehensive test suite organized by component type. This guide covers test conventions, the shared test harness, and standardized templates for writing new tests.

## Quick Reference

```bash
# Run all unit tests
make test

# Run with coverage
make test-cover

# Run short tests only
make test-short

# Run integration tests (requires env vars)
make test-integration
```

## Test Organization

| Directory | Scope | Build Tag |
|-----------|-------|-----------|
| `internal/*/` | Unit tests (internal packages) | — |
| `pkg/*/` | Unit tests (public API) | — |
| `providers/*/` | Provider unit tests (HTTP mocks) | — |
| `sources/*/` | Source unit tests | — |
| `pkg/dnsupdate/`, selected `providers/*/` and `internal/reconciler/` | Integration fixtures | `integration` |

## Shared Test Harness

The `internal/testutil` package provides reusable test infrastructure:

The following snippets are fragments for use inside a test. Import `context`,
`github.com/maxfield-allison/dnsweaver/internal/testutil` and
`github.com/maxfield-allison/dnsweaver/pkg/provider` as needed.

### Record Builders

```go
rec := testutil.ARecord("app.example.com", "192.0.2.1")
txt := testutil.TXTRecord("app.example.com", "heritage=dnsweaver")
own := testutil.OwnershipRecord("app.example.com", "example-owner")
srv := testutil.SRVRecord("_http._tcp.app.example.com", "app.example.com", 80, 10, 0)
```

### Mock Provider

```go
mock := testutil.NewMockProvider("test-provider")
mock.AddRecord(
    testutil.ARecord("app.example.com", "192.0.2.1"),
)
mock.SetCreateFunc(func(ctx context.Context, rec provider.Record) error {
    return nil // custom behavior
})
```

### Assertions

Here `err` and `records` come from the operation under test. Use the error
assertion that matches its expected outcome.

```go
testutil.RequireNoError(t, err)
testutil.RequireError(t, err)
testutil.RequireErrorContains(t, err, "connection refused")
testutil.AssertEqual(t, "provider name", mock.Name(), "test-provider")
testutil.AssertLen(t, "records", records, 3)
testutil.AssertRecordExists(t, records, "app.example.com", provider.RecordTypeA)
```

### Conformance Suite

```go
// factory is a testutil.ProviderFactory.
testutil.RunProviderConformance(t, "provider-name", factory)

// serverURL points to a stateful test backend.
testutil.RunProviderCRUDConformance(t, "provider-name", factory, serverURL)
```

### Mock Server (HTTP)

```go
server := testutil.NewMockServer(t)
server.Handle("/api/zones/list", testutil.JSONResponse(200, map[string]any{"status": "ok"}))
// Use server.URL as the provider API endpoint
```

## Writing Tests

### Conventions

1. **Table-driven tests** for input/output variations
2. **Subtests** (`t.Run`) for logical grouping
3. **`t.Helper()`** in all helper functions
4. **`t.Cleanup()`** over `defer` for resource cleanup
5. **`t.Parallel()`** where safe (no shared mutable state)
6. **No sleep-based waits** — use channels, contexts, or polling

### File Naming

| Pattern | Purpose |
|---------|---------|
| `*_test.go` | Standard unit tests |
| `*_integration_test.go` | Integration tests (with build tag) |
| `edge_*_test.go` | Edge case tests |
| `testutil_test.go` | Package-private test helpers |

### Build Tags

Integration tests that require external infrastructure use build tags:

```go
//go:build integration

package mypackage_test
```

The build tag makes the integration tests available. `make test-integration` also
filters for names matching `TestIntegration`. Select other tagged suites by name
with their own fixture configuration. See [integration coverage](TEST-CASES.md#integration-tests).

## Templates

Standardized checklists for each component type. Use these when adding a new provider, source, or core component:

- [Provider Testing Template](templates/provider-template.md)
- [Source Testing Template](templates/source-template.md)
- [Core Component Testing Template](templates/core-template.md)
- [Configuration Testing Template](templates/config-template.md)
- [Observability Testing Template](templates/observability-template.md)
