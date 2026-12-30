package config

import (
	"errors"
	"fmt"
	"net"
	"regexp"
	"strings"

	"github.com/maxfield-allison/dnsweaver/internal/settings"
	"github.com/maxfield-allison/dnsweaver/internal/target"
	"github.com/maxfield-allison/dnsweaver/pkg/dnsupdate"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/providers/adguard"
	"github.com/maxfield-allison/dnsweaver/providers/pihole"
	"github.com/maxfield-allison/dnsweaver/sources/traefik"
)

// validateConfig performs cross-field validation on the complete configuration.
// Provider parsers may reject the same booleans already reported by
// applyProviderBooleans, which names their effective environment or YAML field.
func validateConfig(cfg *Config, loadErrors ...*ConfigError) []*ConfigError {
	var errs []*ConfigError

	// Validate enum fields that can come from file or env vars
	switch cfg.Global.LogLevel {
	case "debug", "info", "warn", "error":
		// Valid
	default:
		errs = append(errs, configErrFull(
			"log_level",
			fmt.Sprintf("invalid value %q", cfg.Global.LogLevel),
			"Must be one of: debug, info, warn, error",
			"DNSWEAVER_LOG_LEVEL=info",
		))
	}

	switch cfg.Global.LogFormat {
	case "json", "text":
		// Valid
	default:
		errs = append(errs, configErrFull(
			"log_format",
			fmt.Sprintf("invalid value %q", cfg.Global.LogFormat),
			"Must be one of: json, text",
			"DNSWEAVER_LOG_FORMAT=json",
		))
	}

	switch cfg.Global.DockerMode {
	case "auto", "swarm", "standalone":
		// Valid
	case "":
		// Will use default
	default:
		errs = append(errs, configErrFull(
			"docker_mode",
			fmt.Sprintf("invalid value %q", cfg.Global.DockerMode),
			"Must be one of: auto, swarm, standalone",
			"DNSWEAVER_DOCKER_MODE=auto",
		))
	}

	// Validate platform value
	switch cfg.Global.Platform {
	case "docker", "kubernetes", "both", "none":
		// Valid
	case "":
		// Will use default
	default:
		errs = append(errs, configErrFull(
			"platform",
			fmt.Sprintf("invalid value %q", cfg.Global.Platform),
			"Must be one of: docker, kubernetes, both, none",
			"DNSWEAVER_PLATFORM=docker",
		))
	}

	// Validate provider names are unique
	seen := make(map[string]bool)
	for _, inst := range cfg.ProviderInstances {
		if seen[inst.Name] {
			errs = append(errs, configErrHelp(
				"providers",
				fmt.Sprintf("duplicate provider instance name: %q", inst.Name),
				"Each provider instance must have a unique name",
			))
		}
		seen[inst.Name] = true
	}

	// Validate target matches record type for each provider
	for _, inst := range cfg.ProviderInstances {
		errs = append(errs, validateTargetRecordType(inst)...)
		if inst.TypeName == "rfc2136" {
			transport, err := dnsupdate.TransportFromMap(inst.ProviderConfig)
			if err == nil {
				err = transport.Validate(inst.ProviderConfig["SERVER"], false)
			}
			if err != nil && !reportedProviderBoolean(err, inst.Name, loadErrors, settings.UseTLS, settings.TLSSkipVerify, settings.InsecureSkipVerify) {
				errs = append(errs, configErr(fmt.Sprintf("providers[%s].config", inst.Name), err.Error()))
			}
		}
		if inst.TypeName == "cloudflare" {
			errs = append(errs, validateCloudflare(inst, cfg.Global)...)
		}
		if inst.TypeName == "route53" {
			errs = append(errs, validateRoute53(inst, cfg.Global)...)
		}
		if err := validatePiHoleAPIVersion(inst); err != nil {
			errs = append(errs, err)
		}
		if inst.TypeName == "pihole" {
			if err := pihole.ValidateUpgradeSettings(inst.ProviderConfig); err != nil && !reportedProviderBoolean(err, inst.Name, loadErrors, settings.UpgradeWritersPaused) {
				errs = append(errs, configErr(fmt.Sprintf("providers[%s].config", inst.Name), err.Error()))
			}
		}
		if inst.TypeName == "adguard" {
			if err := adguard.ValidateUpgradeSettings(inst.ProviderConfig); err != nil && !reportedProviderBoolean(err, inst.Name, loadErrors, settings.UpgradeWritersPaused) {
				errs = append(errs, configErr(fmt.Sprintf("providers[%s].config", inst.Name), err.Error()))
			}
		}
	}

	// Validate domain patterns for each provider
	for _, inst := range cfg.ProviderInstances {
		if err := validateDomainPatternStyle(inst); err != nil {
			errs = append(errs, configErr("domain patterns", err.Error()))
		}
		errs = append(errs, validateDomainPatterns(inst)...)
	}

	if src := cfg.GetSourceInstance("traefik"); src != nil && src.FileDiscovery.IsEnabled() {
		if err := traefik.ValidateFilePattern(src.FileDiscovery.FilePattern); err != nil {
			errs = append(errs, configErrHelp(sourceEnvPrefix(src.Name)+"FILE_PATTERN", err.Error(),
				"Set a comma-separated list of valid globs in file_discovery.pattern or the environment."))
		}
	}

	return errs
}

// reportedProviderBoolean checks for a previously reported parse error from one
// of the settings read by the provider validator for this instance.
func reportedProviderBoolean(err error, instance string, loadErrors []*ConfigError, specs ...*settings.Spec) bool {
	if !errors.Is(err, settings.ErrInvalidBoolean) {
		return false
	}
	for _, spec := range specs {
		field := providerBooleanField{instance: instance, spec: spec}
		for _, diagnostic := range loadErrors {
			if diagnostic.providerBoolean == field {
				return true
			}
		}
	}
	return false
}

// Validate the effective Pi-hole API selection before startup can initialize
// any providers. Auto mode can only identify an actual server at runtime.
func validatePiHoleAPIVersion(inst *ProviderInstanceConfig) *ConfigError {
	if inst.TypeName != "pihole" {
		return nil
	}
	mode := inst.ProviderConfig["ACCESS_MODE"]
	if mode == "" {
		mode = inst.ProviderConfig["MODE"]
	}
	if err := pihole.ValidateAPIVersion(pihole.Mode(mode), inst.ProviderConfig["API_VERSION"]); err != nil {
		field := envPrefix(inst.Name) + "API_VERSION"
		if getEnv(field) == "" {
			field = fmt.Sprintf("providers[%s].config.api_version", inst.Name)
		}
		return configErr(field, err.Error())
	}
	return nil
}

// validateTargetRecordType ensures the target is appropriate for the record type.
func validateTargetRecordType(inst *ProviderInstanceConfig) []*ConfigError {
	var errs []*ConfigError
	prefix := envPrefix(inst.Name)
	field := prefix + "TARGET"

	// When a dynamic target mode is configured, the literal TARGET is only an
	// optional fallback and is validated against the record type when present;
	// the resolved value's family is enforced at runtime. Dynamic modes resolve
	// IP addresses, so they are incompatible with CNAME records.
	if inst.TargetMode != "" {
		if _, err := target.Parse(inst.TargetMode, target.FamilyIPv4); err != nil {
			errs = append(errs, configErrFull(
				prefix+"TARGET_MODE",
				err.Error(),
				"Use 'public' or 'interface:<name>' (e.g. interface:eth0)",
				prefix+"TARGET_MODE=public",
			))
		}
		if inst.RecordType == provider.RecordTypeCNAME {
			errs = append(errs, configErrFull(
				prefix+"TARGET_MODE",
				fmt.Sprintf("TARGET_MODE %q cannot be used with CNAME records", inst.TargetMode),
				"Dynamic target modes resolve IP addresses; use an A or AAAA record type",
				prefix+"RECORD_TYPE=A",
			))
		}
		if inst.Target == "" {
			// No fallback to validate; runtime resolution enforces the family.
			return errs
		}
	}

	switch inst.RecordType {
	case provider.RecordTypeA:
		ip := net.ParseIP(inst.Target)
		if ip == nil {
			errs = append(errs, configErrFull(
				field,
				fmt.Sprintf("A records must point to an IP address, got %q", inst.Target),
				"Set TARGET to a valid IPv4 address for A records",
				prefix+"TARGET=10.0.0.1",
			))
		} else if ip.To4() == nil {
			errs = append(errs, configErrFull(
				field,
				fmt.Sprintf("A records must point to an IPv4 address, got IPv6 %q", inst.Target),
				"Use AAAA record type for IPv6 addresses",
				prefix+"RECORD_TYPE=AAAA",
			))
		}
	case provider.RecordTypeAAAA:
		ip := net.ParseIP(inst.Target)
		if ip == nil || ip.To4() != nil {
			errs = append(errs, configErrFull(
				field,
				fmt.Sprintf("AAAA records must point to an IPv6 address, got %q", inst.Target),
				"Set TARGET to a valid IPv6 address for AAAA records",
				prefix+"TARGET=2001:db8::1",
			))
		}
	case provider.RecordTypeCNAME:
		if net.ParseIP(inst.Target) != nil {
			errs = append(errs, configErrFull(
				field,
				fmt.Sprintf("CNAME records cannot point to IP addresses, got %q", inst.Target),
				"Use a hostname for CNAME targets, or change to an A/AAAA record type",
				prefix+"TARGET=host.example.com",
			))
		}
	case provider.RecordTypeTXT, provider.RecordTypeSRV, provider.RecordTypeMX, provider.RecordTypeNS:
		// Flexible targets, no validation needed
	case provider.RecordTypeHTTPS:
		// HTTPS records are managed automatically as companion records; no target validation needed
	}

	return errs
}

// DomainPatternStyleError identifies incompatible include and exclude settings.
// It contains setting names and a quoted provider name, never pattern values.
type DomainPatternStyleError struct {
	provider, include, exclude string
}

func (e *DomainPatternStyleError) Error() string {
	return fmt.Sprintf("provider %q: %s and %s must use the same pattern style", e.provider, e.include, e.exclude)
}

func validateDomainPatternStyle(inst *ProviderInstanceConfig) *DomainPatternStyleError {
	if len(inst.Domains) > 0 && len(inst.ExcludeDomainsRegex) > 0 {
		return &DomainPatternStyleError{provider: inst.Name, include: "DOMAINS", exclude: "EXCLUDE_DOMAINS_REGEX"}
	}
	if len(inst.DomainsRegex) > 0 && len(inst.ExcludeDomains) > 0 {
		return &DomainPatternStyleError{provider: inst.Name, include: "DOMAINS_REGEX", exclude: "EXCLUDE_DOMAINS"}
	}
	return nil
}

// validateDomainPatterns validates glob and regex domain patterns for a provider.
func validateDomainPatterns(inst *ProviderInstanceConfig) []*ConfigError {
	var errs []*ConfigError
	prefix := envPrefix(inst.Name)

	// Validate glob domain patterns
	for _, pattern := range inst.Domains {
		if err := validateGlobPattern(pattern); err != nil {
			errs = append(errs, configErrFull(
				prefix+"DOMAINS",
				fmt.Sprintf("invalid domain pattern %q: %s", pattern, err),
				"Domain patterns use glob syntax: * matches any characters within a label",
				prefix+"DOMAINS=*.example.com,internal.example.com",
			))
		}
	}

	// Validate glob exclude patterns
	for _, pattern := range inst.ExcludeDomains {
		if err := validateGlobPattern(pattern); err != nil {
			errs = append(errs, configErrFull(
				prefix+"EXCLUDE_DOMAINS",
				fmt.Sprintf("invalid exclude pattern %q: %s", pattern, err),
				"Exclude patterns use the same glob syntax as DOMAINS",
				prefix+"EXCLUDE_DOMAINS=test.*.example.com",
			))
		}
	}

	// Validate regex domain patterns compile correctly
	for _, pattern := range inst.DomainsRegex {
		if _, err := regexp.Compile(pattern); err != nil {
			errs = append(errs, configErrFull(
				prefix+"DOMAINS_REGEX",
				fmt.Sprintf("invalid regex pattern %q: %s", pattern, err),
				"Regex patterns must be valid Go regular expressions",
				prefix+`DOMAINS_REGEX=^.*\.example\.com$`,
			))
		}
	}

	// Validate regex exclude patterns compile correctly
	for _, pattern := range inst.ExcludeDomainsRegex {
		if _, err := regexp.Compile(pattern); err != nil {
			errs = append(errs, configErrFull(
				prefix+"EXCLUDE_DOMAINS_REGEX",
				fmt.Sprintf("invalid exclude regex %q: %s", pattern, err),
				"Regex patterns must be valid Go regular expressions",
				prefix+`EXCLUDE_DOMAINS_REGEX=^test\..*$`,
			))
		}
	}

	return errs
}

// validateGlobPattern checks that a glob domain pattern is syntactically valid.
func validateGlobPattern(pattern string) error {
	if pattern == "" {
		return fmt.Errorf("empty pattern")
	}

	// Check for double wildcards (e.g., *.*.example.com)
	if strings.Contains(pattern, "*.*") {
		return fmt.Errorf("double wildcard (*.*..) is not supported; use a single * per label")
	}

	// Check for wildcard not at start of a label
	for _, label := range strings.Split(pattern, ".") {
		if strings.Contains(label, "*") && label != "*" && !strings.HasPrefix(label, "*") {
			return fmt.Errorf("wildcard must be at the start of a label, got %q", label)
		}
	}

	return nil
}
