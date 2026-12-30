package webhook

import (
	"log/slog"

	"github.com/maxfield-allison/dnsweaver/pkg/httputil"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// Factory returns a provider.Factory for creating Webhook provider instances.
// This is the recommended way to register the Webhook provider with the registry.
func Factory() provider.Factory {
	return func(cfg provider.FactoryConfig) (provider.Provider, error) {
		// Parse provider-specific configuration from the map
		providerCfg, err := LoadConfigFromMap(cfg.Name, cfg.ProviderConfig)
		if err != nil {
			return nil, err
		}

		providerCfg.InstanceID = cfg.InstanceID
		if names := unreadableSettings(cfg.ProviderConfig); len(names) != 0 && cfg.HTTP.Logger != nil {
			cfg.HTTP.Logger.Warn("setting cannot be read, using its default",
				slog.String("provider", cfg.Name), slog.Any("settings", names),
				slog.String("expected", "a whole number for RETRIES, a duration such as 30s for TIMEOUT and RETRY_DELAY"))
		}

		// TLS settings (custom CA, mTLS, SNI, skip-verify) are framework-wide
		// via cfg.HTTP.TLS. Webhook keeps its own timeout knob in providerCfg;
		// the framework HTTP timeout is the fallback.
		httpClient := httputil.NewClient(&httputil.ClientConfig{
			Timeout:   cfg.HTTP.Timeout,
			TLS:       cfg.HTTP.TLS,
			UserAgent: cfg.HTTP.UserAgent,
			Logger:    cfg.HTTP.Logger,
		})

		p, err := New(cfg.Name, providerCfg,
			WithProviderHTTPClient(httpClient),
			WithProviderLogger(cfg.HTTP.Logger),
		)
		if err != nil {
			return nil, err
		}
		p.dryRun = cfg.DryRun
		return p, nil
	}
}
