package cloudflare

import (
	"fmt"
	"time"

	"github.com/maxfield-allison/dnsweaver/pkg/httputil"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// zoneResolveTimeout bounds the zone lookup Factory performs, matching the
// provider manager's connectivity check.
const zoneResolveTimeout = 10 * time.Second

// Factory returns a provider.Factory for creating Cloudflare provider instances.
// This is the recommended way to register the Cloudflare provider with the registry.
func Factory() provider.Factory {
	return factoryWith()
}

func factoryWith(opts ...ProviderOption) provider.Factory {
	return func(cfg provider.FactoryConfig) (provider.Provider, error) {
		if err := validateTTL(cfg.RecordTTL); err != nil {
			return nil, fmt.Errorf("instance %w", err)
		}

		// Parse provider-specific configuration from the map
		providerCfg, err := LoadConfigFromMap(cfg.Name, cfg.ProviderConfig)
		if err != nil {
			return nil, err
		}
		providerCfg.InstanceID = cfg.InstanceID

		// TLS settings are framework-wide via cfg.HTTP.TLS; httputil emits
		// its own WARN when verification is skipped.
		httpClient := httputil.NewClient(&httputil.ClientConfig{
			Timeout:   cfg.HTTP.Timeout,
			TLS:       cfg.HTTP.TLS,
			UserAgent: cfg.HTTP.UserAgent,
			Logger:    cfg.HTTP.Logger,
		})

		// Create the provider with the pre-configured HTTP client
		p, err := New(cfg.Name, providerCfg, append([]ProviderOption{
			WithProviderHTTPClient(httpClient),
			WithProviderLogger(cfg.HTTP.Logger),
		}, opts...)...)
		if err != nil {
			return nil, err
		}
		if cfg.Offline {
			return p, nil
		}

		// The registry records Identity as soon as the factory returns, so ZONE
		// must be resolved now for it and that zone's ZONE_ID to group as one
		// backend. A failed lookup fails the factory, and the provider manager
		// retries it with backoff.
		ctx, cancel := cfg.WithTimeout(zoneResolveTimeout)
		defer cancel()
		if _, err := p.ZoneID(ctx); err != nil {
			return nil, err
		}
		return p, nil
	}
}
