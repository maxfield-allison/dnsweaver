# Adding a New Source

A source extracts hostnames and optional DNS record hints from workloads, files or another discovery input.

## Built-in Sources

| Source | Input |
|--------|-------|
| `traefik` | Router rules in workload labels and configured dynamic files |
| `dnsweaver` | Native dnsweaver labels and annotations |
| `caddy` | caddy-docker-proxy workload labels |
| `caddy-api` | Caddy admin API |
| `nginx-proxy` | Workload labels following the nginx-proxy hostname convention |
| `kubernetes` | Hostnames from Kubernetes resource specs and annotations |
| `proxmox` | Proxmox guest names, tags and addresses |
| `incus` | Incus instance names, addresses and configuration |

## Source Structure

Place the implementation and tests in `sources/<name>/`. The contract is `pkg/source.Source`, and platform adapters produce the input defined in `pkg/workload`.

```go
type Source interface {
	Name() string
	Extract(ctx context.Context, w workload.Workload) ([]Hostname, error)
	Discover(ctx context.Context) ([]Hostname, error)
	SupportsDiscovery() bool
	SupportedPlatforms() []workload.Platform
}
```

The source registry calls `Extract` for workloads on supported platforms. It calls `Discover` for sources that enable standalone discovery. Traefik enables file discovery when file paths are configured. The platform and file watchers schedule reconciliation outside the source.

## Implement a Source

This Docker-only example extracts one hostname from the `example.hostname` label. It returns an empty result when the label is absent and a validation error when the label supplies a malformed hostname.

```go
package mysource

import (
	"context"

	"github.com/maxfield-allison/dnsweaver/pkg/source"
	"github.com/maxfield-allison/dnsweaver/pkg/workload"
)

type Source struct{}

func New() *Source { return &Source{} }

func (*Source) Name() string { return "mysource" }

func (s *Source) Extract(_ context.Context, w workload.Workload) ([]source.Hostname, error) {
	label := w.Labels["example.hostname"]
	if label == "" {
		return nil, nil
	}
	hostname := source.NormalizeHostname(label)
	if err := source.ValidateHostname(hostname); err != nil {
		return nil, err
	}
	return []source.Hostname{{Name: hostname, Source: s.Name()}}, nil
}

func (*Source) Discover(context.Context) ([]source.Hostname, error) {
	return nil, nil
}

func (*Source) SupportsDiscovery() bool { return false }

func (*Source) SupportedPlatforms() []workload.Platform {
	return []workload.Platform{workload.PlatformDocker}
}

var _ source.Source = (*Source)(nil)
```

An empty platform list permits all platforms. Use an explicit list when the source only understands some workload formats. Keep implementations safe for concurrent calls. Use `source.Hostname.RecordHints` for per-hostname overrides where the input format supports them.

For file discovery, follow `sources/traefik/` and its configured paths and glob handling. For API discovery, see `sources/caddyapi/`. Return an error on an incomplete scan so reconciliation can preserve existing records when discovery fails.

## Register and Configure

Import the new package in `cmd/dnsweaver/setup.go` and add a case to the switch in `registerSources`:

```go
case "mysource":
	if err := registry.Register(mysource.New()); err != nil {
		return fmt.Errorf("registering mysource source: %w", err)
	}
```

Include `mysource` in `DNSWEAVER_SOURCES` or add `name: mysource` to the YAML `sources` list. Kubernetes, Proxmox and Incus also register their corresponding sources when their platforms are enabled. If the new source needs settings, follow `internal/config/sources.go` and `internal/config/file.go` for loading them and pass the result to the constructor from `registerSources`.

## Testing

Test extraction against representative workloads, including absent and malformed labels and any record hints. For standalone discovery, test valid, missing and invalid input, and verify that a failed read reports incomplete discovery through the registry.

```go
func TestExtract(t *testing.T) {
	src := New()
	w := workload.Workload{
		Platform: workload.PlatformDocker,
		Labels:   map[string]string{"example.hostname": "app.example.com"},
	}
	got, err := src.Extract(t.Context(), w)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Name != "app.example.com" || got[0].Source != src.Name() {
		t.Fatalf("Extract() = %+v", got)
	}
}
```

## Documentation

Add a page under `docs/sources/` with configuration and example inputs. Update the source index, `docs/configuration/environment.md` for new variables, `mkdocs.yml` navigation and a changelog fragment under `changes/`.
