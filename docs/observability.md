# Observability

dnsweaver provides built-in observability features for monitoring, alerting, and debugging.

## Management Listener

dnsweaver serves health, readiness, and metrics on `127.0.0.1:8080` by default. The port is configurable with `DNSWEAVER_HEALTH_PORT`; the listener address is configurable with `DNSWEAVER_HEALTH_ADDRESS` or `server.address` in YAML.

| Endpoint | Description |
|----------|-------------|
| `/health` | Process liveness status |
| `/ready` | Cached aggregate readiness status |
| `/metrics` | Prometheus metrics |

The readiness response is redacted and does not identify providers or include upstream error text. Requests return the last asynchronously refreshed result; they do not trigger provider calls. The bundled container, Helm, and Kustomize probes use `--healthcheck` and `--readycheck` inside the container, so they work with the loopback-only default.

### Health Check

```bash
curl http://localhost:8080/health
```

Response:
```json
{
  "status": "healthy"
}
```

### Readiness Check

```bash
curl http://localhost:8080/ready
```

Returns `200 OK` when ready to process events, `503` otherwise.

Readiness is refreshed in the background every `DNSWEAVER_HEALTH_INTERVAL` (default `30s`), and each provider check gets its own `DNSWEAVER_HEALTH_TIMEOUT` (default `5s`). A failed check logs `health check failed` with the `elapsed` time and the `timeout`; raise the timeout when `elapsed` sits near it on a slow provider.

### Network access

Remote scraping or an HTTP probe from outside the container requires an explicit non-loopback listener. For example:

```yaml
server:
  port: 8080
  address: 0.0.0.0
  allow_network: true
```

The equivalent environment settings are `DNSWEAVER_HEALTH_ADDRESS=0.0.0.0` and `DNSWEAVER_HEALTH_ALLOW_NETWORK=true`. The opt-in is **not authentication**. Limit access to the intended monitoring or probe clients with a Kubernetes NetworkPolicy, host firewall, security group, or an equivalently restrictive control. dnsweaver rejects a non-loopback address unless the opt-in is true.

### Migrating from earlier releases

Earlier releases listened on every interface. After upgrading, local container health checks continue to work, but published health ports, ServiceMonitor scrapes, load-balancer probes, and host-side `curl` commands no longer reach the listener by default. Prefer the bundled local exec probes. If remote metrics or health access is required, configure the explicit network listener and its network restriction together before upgrading.

## Prometheus Metrics

dnsweaver exposes Prometheus-compatible metrics at `/metrics`:

```bash
curl http://localhost:8080/metrics
```

### Build Info

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `dnsweaver_build_info` | Gauge | `version`, `go_version` | Build information |

### Reconciliation

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `dnsweaver_reconciliations_total` | Counter | `status` | Reconciliation cycles (success/error) |
| `dnsweaver_reconciliation_duration_seconds` | Histogram | — | Duration of reconciliation cycles |
| `dnsweaver_workloads_scanned` | Gauge | — | Workloads scanned in last reconciliation |
| `dnsweaver_hostnames_discovered` | Gauge | — | Hostnames discovered in last reconciliation |

### Record Operations

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `dnsweaver_records_created_total` | Counter | `provider` | Records created since startup |
| `dnsweaver_records_deleted_total` | Counter | `provider` | Records deleted since startup |
| `dnsweaver_records_skipped_total` | Counter | `reason` | Records skipped (already exist, filtered, etc.) |
| `dnsweaver_records_failed_total` | Counter | `provider`, `operation` | Failed record operations (create/delete/update) |

### Provider

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `dnsweaver_provider_api_requests_total` | Counter | `provider`, `operation`, `status` | API requests to providers |
| `dnsweaver_provider_api_duration_seconds` | Histogram | `provider`, `operation` | Provider API request duration |
| `dnsweaver_provider_healthy` | Gauge | `provider` | Provider health status (1=healthy, 0=unhealthy) |
| `dnsweaver_provider_available` | Gauge | `provider`, `type` | Provider availability (1=available, 0=unavailable) |
| `dnsweaver_provider_init_retries_total` | Counter | `provider`, `status` | Provider initialization retry attempts |
| `dnsweaver_providers_ready` | Gauge | — | Number of providers ready |
| `dnsweaver_providers_pending` | Gauge | — | Number of providers pending initialization |

### Source Discovery

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `dnsweaver_hostnames_extracted_total` | Counter | `source`, `method` | Hostnames extracted (source: traefik/dnsweaver/kubernetes, method: labels/files) |
| `dnsweaver_file_watcher_polls_total` | Counter | — | File discovery poll cycles |
| `dnsweaver_file_watcher_changes_detected_total` | Counter | — | File discovery changes detected |

### Docker

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `dnsweaver_docker_events_processed_total` | Counter | `event_type` | Docker events processed (e.g., container_start, service_create) |
| `dnsweaver_docker_watcher_reconnects_total` | Counter | — | Docker event stream reconnections |

### Example Queries

```promql
# Provider health
dnsweaver_provider_healthy

# Providers still initializing
dnsweaver_providers_pending > 0

# Record creation rate per provider
rate(dnsweaver_records_created_total[5m])

# Failed record operations
rate(dnsweaver_records_failed_total[5m])

# Provider API error rate
rate(dnsweaver_provider_api_requests_total{status="error"}[5m])

# Provider API latency (p95)
histogram_quantile(0.95, rate(dnsweaver_provider_api_duration_seconds_bucket[5m]))

# Reconciliation success rate
rate(dnsweaver_reconciliations_total{status="success"}[5m])
  / rate(dnsweaver_reconciliations_total[5m])

# Hostname extraction rate by source
rate(dnsweaver_hostnames_extracted_total[5m])

# Docker event rate by type
rate(dnsweaver_docker_events_processed_total[5m])
```

## Grafana Dashboard

Import the community dashboard or create your own with these panels:

### Key Panels

1. **Provider Health** - `dnsweaver_provider_healthy`
2. **Providers Ready / Pending** - `dnsweaver_providers_ready` / `dnsweaver_providers_pending`
3. **Record Changes** - `rate(dnsweaver_records_created_total[5m])` + `rate(dnsweaver_records_deleted_total[5m])`
4. **Record Failures** - `rate(dnsweaver_records_failed_total[5m])`
5. **API Request Rate** - `rate(dnsweaver_provider_api_requests_total[5m])`
6. **API Latency** - `histogram_quantile(0.95, rate(dnsweaver_provider_api_duration_seconds_bucket[5m]))`
7. **Docker Events** - `rate(dnsweaver_docker_events_processed_total[5m])`
8. **Workloads & Hostnames** - `dnsweaver_workloads_scanned` + `dnsweaver_hostnames_discovered`

### Example Dashboard JSON

```json
{
  "panels": [
    {
      "title": "Provider Health",
      "type": "stat",
      "targets": [
        {
          "expr": "dnsweaver_provider_healthy"
        }
      ]
    }
  ]
}
```

## Logging

dnsweaver outputs structured logs to stdout.

### Log Levels

Configure via `DNSWEAVER_LOG_LEVEL`:

| Level | Description |
|-------|-------------|
| `debug` | Detailed information for debugging |
| `info` | Normal operational messages (default) |
| `warn` | Warning conditions |
| `error` | Error conditions |

### Log Format

Configure via `DNSWEAVER_LOG_FORMAT`:

| Format | Description |
|--------|-------------|
| `json` | JSON-structured logs (default) |
| `text` | Human-readable text format |

### JSON Log Example

```json
{
  "time": "2024-01-15T10:30:00Z",
  "level": "info",
  "msg": "record created",
  "provider": "internal",
  "hostname": "app.example.com",
  "record_type": "A",
  "target": "192.0.2.100"
}
```

### Filtering Logs

```bash
# View only errors
docker logs dnsweaver 2>&1 | jq 'select(.level == "error")'

# View record changes
docker logs dnsweaver 2>&1 | jq 'select(.msg | contains("record"))'

# View specific provider
docker logs dnsweaver 2>&1 | jq 'select(.provider == "internal")'
```

## Alerting

### Prometheus Alerting Rules

```yaml
groups:
  - name: dnsweaver
    rules:
      - alert: DNSWeaverDown
        expr: up{job="dnsweaver"} == 0
        for: 5m
        labels:
          severity: critical
        annotations:
          summary: "dnsweaver is down"

      - alert: DNSWeaverProviderUnhealthy
        expr: dnsweaver_provider_healthy == 0
        for: 5m
        labels:
          severity: warning
        annotations:
          summary: "dnsweaver provider unhealthy"

      - alert: DNSWeaverAPIErrors
        expr: rate(dnsweaver_provider_api_requests_total{status="error"}[5m]) > 0.1
        for: 10m
        labels:
          severity: warning
        annotations:
          summary: "dnsweaver provider API errors detected"

      - alert: DNSWeaverNoReconciliation
        expr: increase(dnsweaver_reconciliations_total[10m]) == 0
        for: 15m
        labels:
          severity: warning
        annotations:
          summary: "dnsweaver reconciliation not running"
```

## Docker Health Check

Add to your Docker Compose or Swarm deployment:

```yaml
healthcheck:
  test: ["CMD", "/usr/local/bin/dnsweaver", "--healthcheck"]
  interval: 30s
  timeout: 10s
  retries: 3
  start_period: 10s
```

## Kubernetes Monitoring

### ServiceMonitor (Prometheus Operator)

If you use the Prometheus Operator, first enable a network listener and restrict it to the monitoring clients. For example, Helm-managed configuration uses:

```yaml
config:
  server:
    address: 0.0.0.0
    allowNetwork: true
serviceMonitor:
  enabled: true
```

The chart rejects `serviceMonitor.enabled=true` with its default loopback configuration. When `existingConfigMap` is used, the chart cannot validate its contents; that ConfigMap must set `server.address` and `server.allow_network` explicitly. A ServiceMonitor can then scrape dnsweaver metrics:

```yaml
apiVersion: monitoring.coreos.com/v1
kind: ServiceMonitor
metadata:
  name: dnsweaver
  namespace: dnsweaver
  labels:
    release: prometheus  # Match your Prometheus Operator selector
spec:
  selector:
    matchLabels:
      app.kubernetes.io/name: dnsweaver
  endpoints:
    - port: http
      path: /metrics
      interval: 30s
```

The Helm chart can create this automatically with `serviceMonitor.enabled=true`. Also apply a policy that admits only the monitoring namespace (adjust labels and namespace for your deployment):

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: dnsweaver-management
  namespace: dnsweaver
spec:
  podSelector:
    matchLabels:
      app.kubernetes.io/name: dnsweaver
  policyTypes: [Ingress]
  ingress:
    - from:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: monitoring
      ports:
        - protocol: TCP
          port: 8080
```

### Pod Probes

The Helm chart configures these by default:

```yaml
livenessProbe:
  exec:
    command: ["/usr/local/bin/dnsweaver", "--healthcheck"]
  initialDelaySeconds: 10
  periodSeconds: 30
readinessProbe:
  exec:
    command: ["/usr/local/bin/dnsweaver", "--readycheck"]
  initialDelaySeconds: 5
  periodSeconds: 10
```

## Debug Mode

For troubleshooting, enable debug logging:

```yaml
environment:
  - DNSWEAVER_LOG_LEVEL=debug
  - DNSWEAVER_LOG_FORMAT=text  # Easier to read
```

Debug mode logs:
- Every Docker event received
- Hostname extraction from labels
- Provider matching decisions
- API requests/responses
- Reconciliation details
