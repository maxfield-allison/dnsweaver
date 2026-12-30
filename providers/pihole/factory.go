package pihole

import (
	"errors"
	"fmt"
	"log/slog"

	"github.com/maxfield-allison/dnsweaver/pkg/httputil"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// RequiresVersionConfirmation reports whether the instance must identify its
// server before other providers can reconcile.
func RequiresVersionConfirmation(cfg provider.ProviderInstanceConfig) bool {
	if cfg.TypeName != "pihole" || accessModeFromMap(cfg.ProviderConfig) != ModeAPI {
		return false
	}
	version := normalizedAPIVersion(getMapValue(cfg.ProviderConfig, "api_version"))
	return version == "" || version == "auto"
}

// WarnAboutAPIZone reports an ineffective filter in an API-mode instance's
// configuration. Call it at startup so connection retries do not repeat it.
func WarnAboutAPIZone(cfg provider.ProviderInstanceConfig, logger *slog.Logger) {
	if cfg.TypeName == "pihole" && accessModeFromMap(cfg.ProviderConfig) == ModeAPI && getMapValue(cfg.ProviderConfig, "zone") != "" {
		logger.Warn("ZONE does not filter Pi-hole records in API mode. Use DOMAINS or DOMAINS_REGEX to select names", "provider", cfg.Name)
	}
}

// Factory returns a provider.Factory for creating Pi-hole provider instances.
// This is the recommended way to register the Pi-hole provider with the registry.
func Factory() provider.Factory {
	return func(cfg provider.FactoryConfig) (provider.Provider, error) {
		// Parse provider-specific configuration from the map
		providerCfg, err := LoadConfigFromMap(cfg.Name, cfg.ProviderConfig)
		if err != nil {
			return nil, classifyAPIVersionError(err)
		}

		// File mode writes a file that belongs to the dnsweaver instance, so the
		// instance ID reaches the provider from the factory.
		providerCfg.InstanceID = cfg.InstanceID

		// Build provider options
		opts := []ProviderOption{
			WithProviderLogger(cfg.HTTP.Logger),
			WithProbeContext(cfg.Context),
		}

		// Only create HTTP client for API mode. File mode never touches the
		// network, so no TLS configuration applies.
		if providerCfg.Mode == ModeAPI {
			httpClient := httputil.NewClient(&httputil.ClientConfig{
				Timeout:   cfg.HTTP.Timeout,
				TLS:       cfg.HTTP.TLS,
				UserAgent: cfg.HTTP.UserAgent,
				Logger:    cfg.HTTP.Logger,
			})
			opts = append(opts, WithProviderHTTPClient(httpClient))
		}

		if cfg.Offline {
			opts = append(opts, WithOfflineCheck())
		}

		// Create the provider
		inst, err := New(cfg.Name, providerCfg, opts...)
		if err != nil {
			return nil, classifyAPIVersionError(err)
		}
		return inst, nil
	}
}

func classifyAPIVersionError(err error) error {
	if errors.Is(err, ErrV5APIRemoved) {
		return fmt.Errorf("%w: %w", provider.ErrUnsupportedAPIVersion, err)
	}
	return err
}
