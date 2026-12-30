package dnsmasq

import (
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// Factory returns a provider.Factory for creating dnsmasq provider instances.
// This is the recommended way to register the dnsmasq provider with the registry.
//
// Note: dnsmasq is a file-based provider and does not use HTTP clients,
// so the HTTP configuration from FactoryConfig is not used.
func Factory() provider.Factory {
	return func(cfg provider.FactoryConfig) (provider.Provider, error) {
		// The managed file belongs to the dnsweaver instance, so the instance ID
		// reaches the provider from the factory and not from the environment.
		config, err := LoadConfigFromMap(cfg.Name, cfg.ProviderConfig)
		if err != nil {
			return nil, err
		}
		config.InstanceID = cfg.InstanceID
		if cfg.Offline {
			return New(cfg.Name, config, WithOfflineCheck())
		}
		return New(cfg.Name, config)
	}
}
