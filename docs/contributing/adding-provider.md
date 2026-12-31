# Adding a New Provider

This guide describes how to implement a new DNS provider for dnsweaver.

## Provider Structure

Each provider lives in `providers/{provider-name}/` with the following files:

```
providers/
└── {provider-name}/
    ├── client.go          # HTTP/API client implementation
    ├── client_test.go     # Client tests with mock HTTP server
    ├── config.go          # Configuration struct and loading
    ├── config_test.go     # Config validation tests
    ├── provider.go        # Provider interface implementation
    └── provider_test.go   # Provider tests
```

## Implementation Checklist

### 1. Config (`config.go`)

Parse and validate provider-specific settings from the map in `provider.FactoryConfig.ProviderConfig`. The application loads YAML and environment variables and resolves supported `_FILE` settings before invoking the factory. It reads `DNSWEAVER_{NAME}_*` variables only for the names in `providerConfigFields` in `internal/config/instance.go`, so add each new setting there. See `providers/webhook/config.go` for a map loader and `providers/webhook/factory.go` for how it is called.

Decode defaults and validate required settings such as the zone, API URL and credentials as appropriate for the provider. Keep credentials out of errors and logs.

### 2. Client (`client.go`)

Keep provider-specific API requests and responses in the client. Pass the caller's context through each request. For HTTP providers, construct or accept a client built with `pkg/httputil.NewClient` so the shared TLS, timeout, user-agent and logging configuration reaches the transport. See `providers/webhook/factory.go` and `providers/webhook/client.go` for a working example.

### 3. Provider (`provider.go`)

This sketch assumes your package defines `Config`, `LoadConfigFromMap(name, values)`, and a `NewClient(url, token, httpClient)` constructor whose client implements `Ping(ctx)`. Replace the record operation stubs before registration. In particular, a failed or partial inventory must return an error.

Registration and CRUD methods alone leave first creates on hold. For each supported type, implement `provider.InsertionCapability` (`CreateWithOutcome`, `CanConfirmInsertionFor` and `InsertionProvenanceFor`) or the corresponding atomic ownership path. Only confirm an insert when the backend proves this request created the member. A pre-existing member or a missing acknowledgement cannot establish ownership. Cover both cases in tests.

Advertise only the record types you implement. Set `SupportsOwnershipTXT` when the provider can persist and read back ownership TXT records, and `SupportsNativeUpdate` when it implements `provider.Updater`. Providers with guarded writes should also use the applicable ownership interfaces and process settings from `FactoryConfig`, including `InstanceID`, `OwnershipStorage` and `DryRun`. If your factory contacts the backend, return before that call when `Offline` is set: `dnsweaver --validate` uses it to check settings without a connection. See the [ownership format](ownership-format.md) and [qualification guide](ownership-qualification.md).

```go
package myprovider

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"

	"github.com/maxfield-allison/dnsweaver/pkg/httputil"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

type Provider struct {
	name   string
	zone   string
	ttl    int
	client *Client
	logger *slog.Logger
}

type ProviderOption func(*Provider)

func WithProviderLogger(logger *slog.Logger) ProviderOption {
	return func(p *Provider) {
		if logger != nil {
			p.logger = logger
		}
	}
}

func New(name string, config *Config, httpClient *http.Client, opts ...ProviderOption) (*Provider, error) {
	if config == nil {
		return nil, fmt.Errorf("config is required")
	}
	if err := config.Validate(); err != nil {
		return nil, err
	}

	p := &Provider{
		name:   name,
		zone:   config.Zone,
		ttl:    config.TTL,
		logger: slog.Default(),
	}
	for _, opt := range opts {
		opt(p)
	}

	p.client = NewClient(config.URL, config.Token, httpClient)
	return p, nil
}

func (p *Provider) Name() string { return p.name }
func (p *Provider) Type() string { return "myprovider" }

func (p *Provider) Capabilities() provider.Capabilities {
	return provider.Capabilities{
		SupportedRecordTypes: []provider.RecordType{provider.RecordTypeA},
	}
}

func (p *Provider) Ping(ctx context.Context) error {
	return p.client.Ping(ctx)
}

func (p *Provider) List(ctx context.Context) ([]provider.Record, error) {
	return nil, errors.New("record listing is not implemented")
}

func (p *Provider) Create(ctx context.Context, record provider.Record) error {
	return errors.New("record creation is not implemented")
}

func (p *Provider) Delete(ctx context.Context, record provider.Record) error {
	return errors.New("record deletion is not implemented")
}

// Factory returns a provider.Factory for use with the registry.
func Factory() provider.Factory {
	return func(cfg provider.FactoryConfig) (provider.Provider, error) {
		settings, err := LoadConfigFromMap(cfg.Name, cfg.ProviderConfig)
		if err != nil {
			return nil, err
		}
		client := httputil.NewClient(&httputil.ClientConfig{
			Timeout:   cfg.HTTP.Timeout,
			TLS:       cfg.HTTP.TLS,
			UserAgent: cfg.HTTP.UserAgent,
			Logger:    cfg.HTTP.Logger,
		})
		return New(cfg.Name, settings, client, WithProviderLogger(cfg.HTTP.Logger))
	}
}

// Compile-time interface check
var _ provider.Provider = (*Provider)(nil)
```

### 4. Register the Factory

In `cmd/dnsweaver/setup.go`:

```go
import (
	// ...
	"github.com/maxfield-allison/dnsweaver/providers/myprovider"
)

func registerProviderFactories(registry *provider.Registry) {
	// Existing registrations...

	// Register new provider
	registry.RegisterFactory("myprovider", myprovider.Factory())
}
```

## Testing Patterns

### Mock HTTP Server

Use `httptest.NewServer` to test the actual API client against controlled responses. Cover HTTP methods, request data, failed or incomplete inventory, and retries where applicable. The checked-in `providers/webhook/guide_example_test.go` exercises a factory and HTTP receiver through create, inventory, update and delete.

### Factory Test

```go
func TestFactory(t *testing.T) {
	factory := Factory()

	p, err := factory(provider.FactoryConfig{
		Name: "test",
		ProviderConfig: map[string]string{
			"URL":   "http://localhost",
			"TOKEN": "test-token",
			"ZONE":  "example.com",
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if p.Name() != "test" {
		t.Errorf("expected name test, got %s", p.Name())
	}
	if p.Type() != "myprovider" {
		t.Errorf("expected type myprovider, got %s", p.Type())
	}
}
```

## Public vs Private DNS Providers

### Public DNS Providers (Cloudflare, OVH, Route 53)

Characteristics:
- External API access (internet required)
- API rate limiting considerations
- Zone/domain lookup by name or ID
- May have CDN/proxy features
- Authentication via API tokens or cloud credentials

Common configuration:
```bash
DNSWEAVER_{NAME}_TOKEN=...       # API token
DNSWEAVER_{NAME}_ZONE_ID=...     # Or ZONE for name lookup
DNSWEAVER_{NAME}_TTL=300
```

[Amazon Route 53](../providers/route53.md) takes a hosted-zone ID and AWS SDK credentials instead of an API token.

### Private DNS Providers (Technitium, Pi-hole, dnsmasq, OPNsense, pfSense, UniFi)

Characteristics:
- Local network access
- Often self-hosted
- Zone management for internal domains
- May require file writes or control sockets

Common configuration:
```bash
DNSWEAVER_{NAME}_URL=http://dns.local:5380
DNSWEAVER_{NAME}_TOKEN=...
DNSWEAVER_{NAME}_ZONE=home.example.com
```

## Documentation

1. Add provider configuration and examples under `docs/providers/`.
2. Update the provider index, relevant configuration reference and `mkdocs.yml` navigation.
3. Add a changelog fragment under `changes/` as described in the [release guide](releases.md).

## Record Types

Your provider should support these record types as applicable:

| Record Type | Purpose | Target Validation |
|------------|---------|-------------------|
| `A` | IPv4 address record | Valid IPv4 address (e.g., `192.0.2.100`) |
| `AAAA` | IPv6 address record | Valid IPv6 address (e.g., `2001:db8::1` or `fd00::1`) |
| `CNAME` | Canonical name (alias) | Valid hostname (e.g., `target.example.com`) |
| `TXT` | Text record (used for ownership) | String value |
| `SRV` | Service record | Priority (0-65535), weight (0-65535), port (1-65535), target hostname |

### SRV Record Format

SRV records are used for service discovery. The hostname follows the pattern `_service._proto.name`:

- `_minecraft._tcp.example.com` → Minecraft server discovery
- `_sip._tcp.example.com` → SIP server discovery
- `_ldap._tcp.example.com` → LDAP server discovery

SRV records have additional fields beyond standard records:

```go
type SRVData struct {
    Priority uint16 // Lower values = higher priority (0-65535)
    Weight   uint16 // Load balancing among same-priority servers (0-65535)
    Port     uint16 // TCP/UDP port number (1-65535)
}

type Record struct {
    Hostname   string
    Type       RecordType
    Target     string   // Target hostname for SRV records
    TTL        int
    SRV        *SRVData // Only set when Type is SRV
}
```

### Implementation Notes

1. **A and AAAA records** use the same pattern — only the target format differs:
   - `A` → IPv4: `record.Target` must be a valid IPv4 address
   - `AAAA` → IPv6: `record.Target` must be a valid IPv6 address (including shorthand)

2. **IPv6 considerations:**
   - Accept both full (`2001:0db8:0000:0000:0000:0000:0000:0001`) and shorthand (`2001:db8::1`) notation
   - Use `net.ParseIP()` for validation — it handles both
   - Common private IPv6: `fd00::/8` (unique local addresses)

3. **SRV record handling:**
   - Check `record.SRV` is not nil before accessing priority/weight/port
   - Return an error if SRV data is missing for SRV record operations
   - SRV records cannot be proxied (for providers like Cloudflare)

4. **API-specific handling:**
   - Some APIs (like Technitium) return `ipAddress` for both A and AAAA
   - Others (like Cloudflare) use `content` for the value regardless of type
   - SRV records often require structured data (Cloudflare)
   - Check your DNS provider's API documentation

### Example Implementation

This dispatch example replaces the `Create` stub after the corresponding client methods are implemented. Update `Capabilities` to match the record types supported by the finished provider.

```go
func (p *Provider) Create(ctx context.Context, record provider.Record) error {
    switch record.Type {
    case provider.RecordTypeA, provider.RecordTypeAAAA:
        return p.client.AddAddressRecord(ctx, record.Hostname, record.Type, record.Target, p.ttl)
    case provider.RecordTypeCNAME:
        return p.client.AddCNAME(ctx, record.Hostname, record.Target, p.ttl)
    case provider.RecordTypeTXT:
        return p.client.AddTXT(ctx, record.Hostname, record.Target, p.ttl)
    case provider.RecordTypeSRV:
        if record.SRV == nil {
            return fmt.Errorf("SRV data is required for SRV records")
        }
        return p.client.AddSRV(ctx, record.Hostname,
            int(record.SRV.Priority), int(record.SRV.Weight), int(record.SRV.Port),
            record.Target, p.ttl)
    default:
        return fmt.Errorf("unsupported record type: %s", record.Type)
    }
}
```

## Checklist Summary

- [ ] `config.go` with `Validate` and `LoadConfigFromMap`
- [ ] `client.go` with Ping(), and record CRUD methods
- [ ] `provider.go` implementing `provider.Provider` interface
- [ ] First insertion and ownership proof for each supported write path, including refusal when evidence is missing
- [ ] `Factory()` function for registry
- [ ] Tests for config, client, and provider
- [ ] Factory registered in `cmd/dnsweaver/setup.go`
- [ ] Provider documentation and navigation updated
- [ ] Changelog fragment added
