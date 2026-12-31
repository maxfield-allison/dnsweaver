# Architecture

High-level overview of dnsweaver's architecture, data flow, and package structure. This document helps contributors understand how the codebase is organized and how the components interact.

## System Overview

dnsweaver discovers DNS names from workloads and configuration, then reconciles records in configured DNS providers. This checkout registers eight source implementations: `traefik`, `dnsweaver`, `caddy`, `caddy-api`, `nginx-proxy`, `kubernetes`, `proxmox` and `incus`. Traefik file discovery is part of the `traefik` source.

The thirteen provider factories are `adguard`, `cloudflare`, `dnsmasq`, `opnsense`, `ovh`, `pfsense`, `pihole`, `powerdns`, `rfc2136`, `route53`, `technitium`, `unifi` and `webhook`. [Route 53](../providers/route53.md) is new in 4.0 and has not been tried against a live AWS account.

```mermaid
graph LR
    P[Platform adapters] --> W[Workload extraction]
    F[Files and API discovery] --> R[Reconciler]
    W --> R
    R --> D[Diff desired and observed DNS records]
    D --> A[Apply changes through configured providers]
```

## Data Flow

### 1. Discovery

Sources discover hostnames from workloads (Docker containers, Kubernetes resources) and static configuration files.

```
Platform Event (container start, Ingress create)
    → Platform Adapter (Docker client, K8s informer)
    → Workload (normalized representation)
    → Source.Extract() (parse labels/annotations)
    → []source.Hostname (hostnames + metadata)
```

### 2. Reconciliation

The reconciler compares discovered hostnames (desired state) with existing DNS records (actual state) and determines what changes are needed.

```
Desired State (from Sources)  +  Actual State (from Provider.List())
    → Diff: records to create, update, delete
    → Ownership check: only modify records we own
    → Apply changes via Provider interface
    → Update metrics and log results
```

### 3. Record Lifecycle

This example uses per-member TXT ownership in managed mode.

```
Service deployed with DNS label
    → Source discovers hostname "app.example.com"
    → Reconciler creates A record pointing to the provider TARGET
    → Reconciler creates TXT ownership record (_dnsweaver.app.example.com)

Service removed
    → Source reports hostname gone from desired state
    → Reconciler finds orphaned record with matching ownership TXT
    → Reconciler deletes A record and ownership TXT
```

## Package Structure

```
dnsweaver/
├── cmd/dnsweaver/       # Application entry point and CLI
├── internal/            # Private application packages
│   ├── config/          # Configuration loading, validation, instance management
│   ├── configcheck/     # `dnsweaver config check`
│   ├── docker/          # Docker platform adapter (API client, event watcher)
│   ├── health/          # HTTP health check endpoints (/health, /ready)
│   ├── incus/           # Incus platform adapter (API client, event watcher)
│   ├── kubernetes/      # Kubernetes platform adapter (informers, RBAC)
│   ├── matcher/         # Domain glob matching (DOMAINS, EXCLUDE_DOMAINS)
│   ├── metrics/         # Prometheus metrics (counters, gauges, histograms)
│   ├── proxmox/         # Proxmox VE platform adapter
│   ├── reconciler/      # Core reconciliation engine (diff, apply, ownership)
│   ├── settings/        # Boolean setting catalog
│   ├── target/          # Dynamic target resolution
│   ├── testutil/        # Shared test utilities (mock providers, helpers)
│   └── watcher/         # Platform watcher orchestrator (events → reconciler)
├── pkg/                 # Shared packages
│   ├── dnsupdate/       # RFC 2136 DNS update client (TSIG, zones)
│   ├── envbool/         # Boolean value parsing
│   ├── httputil/        # HTTP client utilities (TLS, timeouts)
│   ├── idledger/        # Ledger of backend row IDs
│   ├── ownedfile/       # Ownership of managed files
│   ├── provider/        # Provider interface and types (Record, RecordType)
│   ├── rowmarker/       # Ownership markers on backend rows
│   ├── source/          # Source interface and registry (Extract, Discover)
│   ├── sshutil/         # SSH/SFTP client utilities (connection, commands)
│   ├── upgradeevidence/ # Evidence for one-time upgrade adoption
│   └── workload/        # Platform-agnostic workload types (Workload, Platform)
├── providers/           # Provider implementations (one per DNS service)
│   ├── adguard/         # AdGuard Home provider
│   ├── cloudflare/      # Cloudflare API provider
│   ├── dnsmasq/         # dnsmasq file-based provider (local + SSH)
│   ├── opnsense/        # OPNsense provider
│   ├── ovh/             # OVHcloud provider
│   ├── pfsense/         # pfSense provider
│   ├── pihole/          # Pi-hole v6 API and file-mode provider
│   ├── powerdns/        # PowerDNS provider
│   ├── rfc2136/         # RFC 2136 dynamic DNS update provider
│   ├── route53/         # Amazon Route 53 provider
│   ├── technitium/      # Technitium DNS API provider
│   ├── unifi/           # UniFi Network provider
│   └── webhook/         # Generic webhook provider (HTTP callbacks)
├── sources/             # Source implementations (one per discovery method)
│   ├── caddy/           # caddy-docker-proxy label source
│   ├── caddyapi/        # Caddy admin API source
│   ├── dnsweaver/       # Native label and annotation source (dnsweaver.hostname)
│   ├── incus/           # Incus instance source
│   ├── kubernetes/      # Kubernetes resource hostname source
│   ├── nginxproxy/      # nginx-proxy VIRTUAL_HOST source
│   ├── proxmox/         # Proxmox VE guest source
│   └── traefik/         # Traefik router rule parser (labels + files)
├── deploy/              # Deployment manifests (Helm, Kustomize, raw K8s)
├── docs/                # Documentation (MkDocs)
└── testdata/            # Test fixture files
```

### Key Boundaries

| Layer | Packages | Responsibility |
|-------|----------|----------------|
| **Entry** | `cmd/dnsweaver` | CLI flags, signal handling, wire up components |
| **Platform** | `internal/docker`, `internal/kubernetes`, `internal/proxmox`, `internal/incus` | Translate platform API events into `Workload` types |
| **Source** | `pkg/source`, `sources/*` | Extract hostnames from workloads and config files |
| **Core** | `internal/reconciler`, `internal/watcher`, `internal/matcher` | Orchestrate discovery → diff → apply loop |
| **Provider** | `pkg/provider`, `providers/*` | Create, update, delete DNS records in external systems |
| **Support** | `pkg/httputil`, `pkg/sshutil`, `pkg/dnsupdate` | Shared utilities for HTTP, SSH, and DNS operations |
| **Config** | `internal/config` | Load environment variables, validate, build instance configs |

## Core Interfaces

### Provider Interface

Every DNS provider implements this interface (defined in `pkg/provider`):

```go
type Provider interface {
	Name() string
	Type() string
	Ping(ctx context.Context) error
	Capabilities() Capabilities
	List(ctx context.Context) ([]Record, error)
	Create(ctx context.Context, record Record) error
	Delete(ctx context.Context, record Record) error
}
```

`Capabilities` supplies `SupportsOwnershipTXT`, `SupportsNativeUpdate` and `SupportedRecordTypes`. The optional `Updater` interface supplies `Update(ctx, existing, desired)`. Register implementations through `provider.Factory`, which takes a single `provider.FactoryConfig` and returns `(provider.Provider, error)`.

### Source Interface

Every hostname source implements this interface (defined in `pkg/source`):

```go
type Source interface {
	Name() string
	Extract(ctx context.Context, w workload.Workload) ([]Hostname, error)
	Discover(ctx context.Context) ([]Hostname, error)
	SupportsDiscovery() bool
	SupportedPlatforms() []workload.Platform
}
```

- `Extract()` parses hostnames from a single workload's labels/annotations
- `Discover()` scans static configuration files for hostnames

### Workload Type

The `pkg/workload.Workload` struct is the universal representation of any platform resource:

```go
type Workload struct {
    ID                   string
    Name                 string
    Namespace            string
    Labels               map[string]string
    Annotations          map[string]string
    Platform             Platform
    Kind                 Kind
    Hostnames            []string
    Metadata             map[string]string
    AddressesUnavailable bool
}
```

Platform adapters (Docker client, K8s informer) convert native resources into this type before passing them to sources.

## Configuration Model

dnsweaver uses a multi-instance configuration model. Each instance binds one provider to specific domain patterns and record types.

```
DNSWEAVER_INSTANCES=internal-dns,cloudflare

# Instance: internal-dns
DNSWEAVER_INTERNAL_DNS_TYPE=technitium
DNSWEAVER_INTERNAL_DNS_DOMAINS=*.home.example.com
DNSWEAVER_INTERNAL_DNS_RECORD_TYPE=A

# Instance: cloudflare
DNSWEAVER_CLOUDFLARE_TYPE=cloudflare
DNSWEAVER_CLOUDFLARE_DOMAINS=*.example.com
DNSWEAVER_CLOUDFLARE_EXCLUDE_DOMAINS=home.example.com,*.home.example.com
DNSWEAVER_CLOUDFLARE_RECORD_TYPE=CNAME
```

### Loading Flow

```
YAML and environment variables
    → internal/config.LoadAtPath()
    → Parse DNSWEAVER_INSTANCES
    → For each instance:
        → Load instance-specific vars (TYPE, DOMAINS, TARGET, etc.)
        → Apply _FILE suffix resolution (Docker secrets)
        → Validate required fields
        → Create provider through the registered provider.Factory
    → Create reconciler with all provider instances
    → Create watcher with platform adapters
    → Start event loop
```

## Reconciliation Algorithm

The reconciler follows a three-phase approach:

### Phase 1: Collect State

1. List workloads from every platform. If a listing fails, stop before any change
2. Extract claims from workloads and from file or API discovery
3. List records once per provider. A provider whose listing fails is left alone for the cycle

### Phase 2: Compute Diff

Each claim is routed to every eligible provider. For each desired record:

- **No existing record** → Create (+ ownership TXT)
- **Existing record with different target** → Update
- **Existing record with matching target** → No-op, unless a setting the provider manages differs, such as Cloudflare's proxy status

For each existing record no longer desired, in managed mode with orphan cleanup on:

- **Ownership evidence matches our instance** → Delete
- **No ownership evidence** → Skip (not our record)

### Phase 3: Apply Changes

1. Reconcile each desired record set: create, update and remove stale members
2. Clean up orphans, if enabled
3. Update Prometheus metrics
4. Log summary of changes

### Ownership Tracking

Managed providers use ownership state to identify records eligible for cleanup. The representation depends on the provider and ownership storage mode. See the [ownership format](ownership-format.md) for the per-member and compact TXT layouts and provider-specific behavior.

## Concurrency Model

- **Watcher**: Single goroutine per platform, receives events and triggers reconciliation
- **Reconciler**: Serialized — only one reconciliation runs at a time (mutex-protected)
- **Providers**: Concurrent reads allowed, writes serialized per instance
- **Sources**: Stateless, safe for concurrent use

## Health and Observability

- **Health endpoints**: `/health` reports liveness and `/ready` reports aggregate readiness via `internal/health`. Readiness returns HTTP 200 for ready or degraded and HTTP 503 for not ready or shutting down.
- **Metrics**: `/metrics` serves Prometheus metrics, including `dnsweaver_reconciliations_total`, `dnsweaver_reconciliation_duration_seconds`, `dnsweaver_records_created_total`, `dnsweaver_records_deleted_total`, `dnsweaver_records_failed_total` and `dnsweaver_provider_api_requests_total`.
- **Logging**: Structured JSON logging via `log/slog` — all operations include provider name, hostname, record type context
