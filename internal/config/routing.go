package config

import (
	"errors"
	"strings"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// RoutingConfig contains only data needed to explain routing eligibility.
type RoutingConfig struct {
	Rules              []provider.RoutingRule
	Traefik            bool
	DefaultEntryPoints []string
}

func fileRoutingConfig(fp FileProviderConfig) *ProviderInstanceConfig {
	return &ProviderInstanceConfig{Name: fp.Name, Domains: fp.Domains, DomainsRegex: fp.DomainsRegex,
		ExcludeDomains: fp.ExcludeDomains, ExcludeDomainsRegex: fp.ExcludeDomainsRegex}
}

func applyFileSelection(cfg *ProviderInstanceConfig, fp FileProviderConfig) *ConfigError {
	for key := range fp.Config {
		if strings.EqualFold(key, "require_selection") {
			return configErrHelp("providers["+cfg.Name+"].config.require_selection", "misplaced provider option", "Move require_selection beside the provider name and type")
		}
	}
	return applyRequireSelection(cfg, fp.RequireSelection)
}

// LoadRouting projects only routing fields. Do not initialize global services,
// load secret files, resolve targets or include raw config errors in output.
func LoadRouting(path string) (RoutingConfig, error) {
	if env := GetConfigFilePath(); env != "" {
		path = env
	}
	file := &FileConfig{}
	if path != "" {
		var err error
		file, err = LoadFile(path)
		if err != nil {
			return RoutingConfig{}, errors.New("unable to read routing configuration")
		}
	}
	providers := file.Providers
	if names := parseInstances(); len(names) > 0 {
		providers = make([]FileProviderConfig, len(names))
		for i, name := range names {
			providers[i].Name = name
		}
	}
	if len(providers) == 0 {
		return RoutingConfig{}, errors.New("no routing instances configured")
	}
	var routing RoutingConfig
	seen := make(map[string]bool)
	for _, fp := range providers {
		cfg := fileRoutingConfig(fp)
		if cfg.Name == "" || seen[cfg.Name] || strings.ContainsAny(cfg.Name, "\r\n\t\x1b") || len(applyRoutingEnv(cfg)) > 0 || applyFileSelection(cfg, fp) != nil {
			return RoutingConfig{}, errors.New("invalid provider routing settings")
		}
		if err := validateDomainPatternStyle(cfg); err != nil {
			return RoutingConfig{}, err
		}
		if len(validateDomainPatterns(cfg)) > 0 {
			return RoutingConfig{}, errors.New("invalid provider routing settings")
		}
		seen[cfg.Name] = true
		rule, err := cfg.ToProviderConfig().RoutingRule()
		if err != nil {
			return RoutingConfig{}, errors.New("invalid routing patterns")
		}
		routing.Rules = append(routing.Rules, rule)
	}
	sources := effectiveSources(convertFileSources(file.Sources))
	if src := sources.GetSourceInstance("traefik"); src != nil {
		routing.Traefik = true
		routing.DefaultEntryPoints = src.DefaultEntryPoints
	}
	return routing, nil
}
