# Development Setup

This guide covers setting up your local development environment for contributing to dnsweaver.

## Prerequisites

- **Go 1.26.12** — [Download](https://go.dev/dl/)
- **Docker** — For testing and running dependencies
- **golangci-lint** — [Installation](https://golangci-lint.run/usage/install/)
- **Make** — For running build targets

## Project Structure

```
dnsweaver/
├── cmd/
│   └── dnsweaver/          # Main application entry point
├── internal/
│   ├── config/             # Configuration loading
│   ├── configcheck/        # `dnsweaver config check`
│   ├── docker/             # Docker client and event handling
│   ├── health/             # Health endpoints
│   ├── incus/              # Incus client and event watcher
│   ├── kubernetes/         # Kubernetes watcher and resource converters
│   ├── matcher/            # Domain matching
│   ├── metrics/            # Prometheus metrics
│   ├── proxmox/            # Proxmox VE client and workload lister
│   ├── reconciler/         # Core reconciliation logic
│   ├── settings/           # Boolean setting catalog
│   ├── target/             # Dynamic target resolution
│   ├── testutil/           # Shared test helpers
│   └── watcher/            # Event watcher
├── pkg/
│   ├── dnsupdate/          # RFC 2136 dynamic DNS update utilities
│   ├── envbool/            # Boolean value parsing
│   ├── httputil/           # HTTP client utilities
│   ├── idledger/           # Ledger of backend row IDs
│   ├── ownedfile/          # Ownership of managed files
│   ├── provider/           # Provider interface definitions
│   ├── rowmarker/          # Ownership markers on backend rows
│   ├── source/             # Source interface definitions
│   ├── sshutil/            # SSH/SFTP client package
│   ├── upgradeevidence/    # Evidence for one-time upgrade adoption
│   └── workload/           # Platform-agnostic workload abstraction
├── providers/              # DNS provider implementations
│   ├── adguard/
│   ├── cloudflare/
│   ├── dnsmasq/
│   ├── opnsense/
│   ├── ovh/
│   ├── pfsense/
│   ├── pihole/
│   ├── powerdns/
│   ├── rfc2136/
│   ├── route53/
│   ├── technitium/
│   ├── unifi/
│   └── webhook/
├── sources/                # Hostname extraction sources
│   ├── caddy/              # caddy-docker-proxy labels
│   ├── caddyapi/           # Caddy admin API
│   ├── dnsweaver/          # Native dnsweaver label source
│   ├── incus/              # Incus instances
│   ├── kubernetes/         # Kubernetes resource hostnames
│   ├── nginxproxy/         # nginx-proxy convention
│   ├── proxmox/            # Proxmox VE guests
│   └── traefik/            # Traefik label/file source
├── deploy/                 # Deployment manifests (Helm, Kustomize, raw)
└── docs/                   # Documentation (MkDocs)
```

## Building

```bash
# Build the binary
make build

# Build for specific platform
make build-linux

# Build Docker image
make docker-build
```

## Running Tests

```bash
# Run all tests
make test

# Run tests with coverage
make test-cover

# Run linter
make lint

# Run specific package tests
go test ./providers/technitium/...

# Run with verbose output
go test -v ./...
```

## Running Locally

### Option 1: Environment Variables (Docker source)

From the repository root, start the [reference webhook receiver](../providers/webhook.md) in one terminal. It serves the webhook protocol, including protocol 2 capability discovery, and keeps records in memory for local testing.

```bash
go run ./examples/webhook/cmd/receiver -listen 127.0.0.1:8888
```

Run dnsweaver in a second terminal with access to Docker:

```bash
export DNSWEAVER_PLATFORM=docker
export DNSWEAVER_INSTANCES=test
export DNSWEAVER_TEST_TYPE=webhook
export DNSWEAVER_TEST_URL=http://127.0.0.1:8888
export DNSWEAVER_TEST_RECORD_TYPE=A
export DNSWEAVER_TEST_TARGET=192.0.2.1
export DNSWEAVER_TEST_DOMAINS='*.test.local'

go run ./cmd/dnsweaver
```

### Option 2: Kubernetes Source (local cluster)

Keep the reference webhook receiver running on port 8888 and use the same provider settings in the second terminal. Select a kubeconfig whose current context is your local cluster:

```bash
export DNSWEAVER_PLATFORM=kubernetes
export DNSWEAVER_K8S_KUBECONFIG="$HOME/.kube/config"

go run ./cmd/dnsweaver
```

Create an Ingress in the local cluster to trigger discovery.

### Option 3: Docker Compose

For Compose or kind, build a local image of the reference receiver from the repository root:

```bash
docker build -t dnsweaver-dev-receiver:dev -f - . <<'EOF'
FROM golang:1.26.12 AS build
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go build -o /receiver ./examples/webhook/cmd/receiver

FROM scratch
COPY --from=build /receiver /receiver
USER 65532:65532
ENTRYPOINT ["/receiver", "-listen", "0.0.0.0:8080"]
EOF
```

Create `docker-compose.dev.yml` in the repository root. dnsweaver reaches the receiver at its Compose service name and container port 8080.

```yaml
services:
  dnsweaver:
    build: .
    depends_on:
      - webhook-receiver
    environment:
      DNSWEAVER_LOG_LEVEL: debug
      DNSWEAVER_LOG_FORMAT: text
      DNSWEAVER_INSTANCES: test
      DNSWEAVER_TEST_TYPE: webhook
      DNSWEAVER_TEST_URL: http://webhook-receiver:8080
      DNSWEAVER_TEST_RECORD_TYPE: A
      DNSWEAVER_TEST_TARGET: 192.0.2.1
      DNSWEAVER_TEST_DOMAINS: "*.test.local"
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro

  webhook-receiver:
    image: dnsweaver-dev-receiver:dev

  test-container:
    image: nginx
    labels:
      traefik.http.routers.test.rule: "Host(`test.test.local`)"
```

```bash
docker compose -f docker-compose.dev.yml up --build
```

### Kubernetes Development with kind

Build the receiver image from Option 3, then load both development images into a disposable kind cluster:

```bash
kind create cluster --name dnsweaver-dev
make docker-build
kind load docker-image ghcr.io/maxfield-allison/dnsweaver:dev dnsweaver-dev-receiver:dev --name dnsweaver-dev

kubectl --context kind-dnsweaver-dev create namespace dnsweaver
kubectl --context kind-dnsweaver-dev -n dnsweaver run webhook-receiver \
  --image=dnsweaver-dev-receiver:dev --image-pull-policy=Never --port=8080
kubectl --context kind-dnsweaver-dev -n dnsweaver expose pod webhook-receiver --port=8080
```

From the repository root, create a local overlay that selects the loaded image for the `dnsweaver` Deployment and gives it a provider:

```bash
overlay=$(mktemp -d deploy/kustomize/dnsweaver-dev.XXXXXX)
cat > "$overlay/kustomization.yaml" <<'EOF'
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
resources:
  - ../base
patches:
  - target:
      kind: Deployment
      name: dnsweaver
    patch: |-
      apiVersion: apps/v1
      kind: Deployment
      metadata:
        name: dnsweaver
      spec:
        template:
          spec:
            containers:
              - name: dnsweaver
                image: ghcr.io/maxfield-allison/dnsweaver:dev
                imagePullPolicy: Never
                env:
                  - name: DNSWEAVER_INSTANCES
                    value: test
                  - name: DNSWEAVER_TEST_TYPE
                    value: webhook
                  - name: DNSWEAVER_TEST_URL
                    value: http://webhook-receiver:8080
                  - name: DNSWEAVER_TEST_RECORD_TYPE
                    value: A
                  - name: DNSWEAVER_TEST_TARGET
                    value: "192.0.2.1"
                  - name: DNSWEAVER_TEST_DOMAINS
                    value: "*.test.local"
EOF

kubectl --context kind-dnsweaver-dev apply -k "$overlay"
kubectl --context kind-dnsweaver-dev -n dnsweaver rollout status deployment/dnsweaver
```

Create a test Ingress to trigger DNS discovery:

```bash
kubectl --context kind-dnsweaver-dev -n dnsweaver apply -f - <<'EOF'
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: test-dns
spec:
  rules:
    - host: test.test.local
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: nginx
                port:
                  number: 80
EOF

kubectl --context kind-dnsweaver-dev -n dnsweaver logs deployment/dnsweaver
```

The Ingress supplies a hostname for discovery. The test record points to the configured documentation address `192.0.2.1`.

## Code Style

### Go Conventions

- Follow standard Go conventions and idioms
- Use `gofmt` for formatting (automatic with most editors)
- Run `golangci-lint` before committing
- Keep functions focused and testable

### Naming

- Use clear, descriptive names
- Prefer `CreateRecord` over `Create` when context isn't obvious
- Interface implementations should be obvious from type names

### Error Handling

```go
// ✅ Good: Wrap errors with context
if err := client.CreateRecord(ctx, record); err != nil {
    return fmt.Errorf("creating record %s: %w", record.Hostname, err)
}

// ❌ Avoid: Bare error returns
if err := client.CreateRecord(ctx, record); err != nil {
    return err
}
```

### Logging

Use structured logging with `slog`:

```go
p.logger.Info("created record",
    slog.String("provider", p.name),
    slog.String("hostname", record.Hostname),
    slog.String("type", string(record.Type)),
)

p.logger.Error("failed to create record",
    slog.String("hostname", record.Hostname),
    slog.Any("error", err),
)
```

## Testing Patterns

### Table-Driven Tests

```go
func TestConfig_Validate(t *testing.T) {
    tests := []struct {
        name    string
        config  Config
        wantErr bool
    }{
        {
            name:    "valid config",
            config:  Config{URL: "http://localhost", Token: "test"},
            wantErr: false,
        },
        {
            name:    "missing URL",
            config:  Config{Token: "test"},
            wantErr: true,
        },
    }

    for _, tt := range tests {
        t.Run(tt.name, func(t *testing.T) {
            err := tt.config.Validate()
            if (err != nil) != tt.wantErr {
                t.Errorf("Validate() error = %v, wantErr %v", err, tt.wantErr)
            }
        })
    }
}
```

### Mock HTTP Servers

Use `httptest.NewServer` to test requests without a running DNS service. For an example that checks the request and inventory contracts, see `providers/webhook/guide_example_test.go`.

## Adding a Boolean Setting

Every true/false `DNSWEAVER_*` setting is described once, in `internal/settings/catalog.go`: its
variable name, default, one-line description and how dnsweaver 3.x reads it. To add one:

1. Add a `define(Spec{...})` entry to the catalog.
2. Read a global setting through `setBool` in `applyGlobalEnv`, which checks the value for a
   migration warning before parsing it. For a per-provider setting, make sure the loader puts
   the value in `ProviderConfig` and read it through `spec.ReadStrict`. `spec.Read` gives the 3.x
   reading and belongs to the migration checker.
   `TestNoBooleanParsingOutsideTheCatalog` catches common hand-written parsers.
3. Regenerate the reference table with
   `go test ./internal/settings -run TestDocsTableIsCurrent -update`. Without that step the
   same test fails because `docs/configuration/boolean-settings.md` is out of date.

`dnsweaver config check` looks up global and per-provider settings in the catalog.

## Debugging

### Enable Debug Logging

```bash
DNSWEAVER_LOG_LEVEL=debug DNSWEAVER_LOG_FORMAT=text go run ./cmd/dnsweaver
```

### Use Delve

```bash
# Install delve
go install github.com/go-delve/delve/cmd/dlv@latest

# Debug
dlv debug ./cmd/dnsweaver -- [args]
```

## Makefile Targets

| Target | Description |
|--------|-------------|
| `make build` | Build binary |
| `make test` | Run tests |
| `make lint` | Run linter |
| `make docker-build` | Build Docker image |
| `make clean` | Clean build artifacts |

## IDE Setup

### VS Code

Recommended extensions:
- Go (official)
- Docker
- YAML

Recommended settings (`.vscode/settings.json`):
```json
{
    "go.lintTool": "golangci-lint",
    "go.lintFlags": ["--fast"],
    "editor.formatOnSave": true,
    "[go]": {
        "editor.defaultFormatter": "golang.go"
    }
}
```

### GoLand

- Enable "Format on Save"
- Configure golangci-lint as external tool
- Set up Docker integration for testing
