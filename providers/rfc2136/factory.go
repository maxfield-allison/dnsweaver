package rfc2136

import (
	"errors"
	"log/slog"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// Factory returns a provider.Factory for creating RFC 2136 provider instances.
// This is the recommended way to register the RFC 2136 provider with the registry.
func Factory() provider.Factory {
	return func(cfg provider.FactoryConfig) (provider.Provider, error) {
		// Parse provider-specific configuration from the map
		providerCfg, err := LoadConfigFromMap(cfg.Name, cfg.ProviderConfig)
		if err != nil {
			return nil, err
		}

		// Registry callers supply the same policy in both places. Direct
		// factory callers may supply only the shared TLS settings.
		if cfg.HTTP.TLSSkipVerify {
			return nil, errors.New("RFC 2136 requires certificate verification")
		}
		if shared := cfg.HTTP.TLS; shared != nil && !shared.IsZero() {
			if !providerCfg.TLS.IsZero() && providerCfg.TLS != *shared {
				return nil, errors.New("conflicting RFC 2136 TLS settings")
			}
			providerCfg.TLS = *shared
		}

		// Use logger from HTTP config (even though we don't use HTTP, it's our config source)
		logger := cfg.HTTP.Logger
		if logger == nil {
			logger = slog.Default()
		}

		p, err := New(cfg.Name, providerCfg, WithProviderLogger(logger))
		if err != nil {
			return nil, err
		}

		logger.Info("RFC 2136 provider created",
			slog.String("name", cfg.Name),
			slog.String("server", providerCfg.Server),
			slog.String("zone", providerCfg.Zone),
			slog.Bool("tsig", providerCfg.TSIGKeyName != ""),
			slog.String("transport", p.client.Transport()),
			slog.Bool("catalog_enabled", true),
		)

		return p, nil
	}
}
