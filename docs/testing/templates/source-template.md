# Source Testing Template

Standardized test checklist for workload discovery sources. Every source must pass these baseline tests before shipping.

> **Philosophy:** Sources translate infrastructure state into DNS intent. Tests must verify that translation is accurate, complete, and resilient to real-world variability.

## Test Categories

### 1. Extraction and Discovery

| # | Test | Description | Priority |
|---|------|-------------|----------|
| D1 | List workloads | `Extract(ctx, workload)` returns claims from a workload | Required |
| D2 | Empty result | `Extract` returns zero claims and no error when nothing matches | Required |
| D3 | Filter by label | Only matching labels produce claims | Required |
| D4 | Multiple workloads | Multiple matching workloads produce the expected claims | Required |
| D5 | Workload metadata | Returned claims include hostname, source and applicable record hints | Required |

### 2. Label Parsing

| # | Test | Description | Priority |
|---|------|-------------|----------|
| L1 | Traefik `Host()` rule | Parse `Host(\`app.example.com\`)` correctly | Required |
| L2 | Multiple hosts | Parse `Host(\`a.com\`) \|\| Host(\`b.com\`)` → two hostnames | Required |
| L3 | Native labels | Parse `dnsweaver.hostname=app.example.com` | Required |
| L4 | Record type hints | Parse `dnsweaver.records.app.type=CNAME` or `dnsweaver.records.app.type=A` | Required |
| L5 | Target override | Parse `dnsweaver.records.app.target=192.0.2.1` override | Recommended |
| L6 | SRV hints | Parse SRV-specific labels (port, weight, priority) | Recommended |
| L7 | Missing labels | Container without DNS labels → excluded from results | Required |
| L8 | Malformed labels | Invalid label syntax → skip with warning, don't error | Required |

### 3. Container/Service Lifecycle

Exercise these cases in the platform workload lister or watcher.

| # | Test | Description | Priority |
|---|------|-------------|----------|
| S1 | Running container | Running container is discovered | Required |
| S2 | Stopped container | Stopped/exited container is excluded when `CLEANUP_ON_STOP` is true | Required |
| S3 | Paused container | Paused container handling (include or exclude per config) | Recommended |
| S4 | Replicated service | All replicas contribute same hostname | Recommended |
| S5 | Service with no tasks | Service with 0 running tasks still contributes its labels | Recommended |

### 4. Watch Mode

Exercise event delivery in the platform watcher. Test `Discover(ctx)` directly for sources with independent discovery.

| # | Test | Description | Priority |
|---|------|-------------|----------|
| W1 | Event detection | Platform watcher detects container start/stop events | Required |
| W2 | Event channel | Events are delivered to the watcher channel | Required |
| W3 | Context cancellation | Watch stops cleanly on context cancel | Required |
| W4 | Reconnection | Watch recovers after API disconnect | Recommended |

### 5. Error Handling

| # | Test | Description | Priority |
|---|------|-------------|----------|
| E1 | API unreachable | The workload lister or API-backed `Discover(ctx)` reports the failure | Required |
| E2 | Auth failure | Clear error for bad credentials | Required |
| E3 | Partial failure | Some containers fail to inspect → others still returned | Recommended |
| E4 | Context timeout | Operations respect context timeout | Required |

## Implementation Pattern

Save this test in `sources/dnsweaver`. Add cases for the label formats the source
implements. For API-backed discovery, use a separate test that calls
`Discover(ctx)` against a mock endpoint.

```go
package dnsweaver_test

import (
    "testing"

    "github.com/maxfield-allison/dnsweaver/internal/testutil"
    native "github.com/maxfield-allison/dnsweaver/sources/dnsweaver"
)

func TestNativeHostnameExtractionExample(t *testing.T) {
    src := native.New()
    workloads := []struct {
        name   string
        labels map[string]string
        want   string
    }{
        {"native label", map[string]string{"dnsweaver.hostname": "app.example.com"}, "app.example.com"},
        {"unrelated label", map[string]string{"unrelated": "value"}, ""},
    }

    for _, tc := range workloads {
        t.Run(tc.name, func(t *testing.T) {
            claims, err := src.Extract(t.Context(), testutil.DockerWorkload("app", tc.labels))
            testutil.RequireNoError(t, err)
            if tc.want == "" {
                testutil.AssertLen(t, "claims", claims, 0)
                return
            }
            if len(claims) != 1 {
                t.Fatalf("got %d claims, want one", len(claims))
            }
            testutil.AssertEqual(t, "hostname", claims[0].Name, tc.want)
        })
    }
}
```
