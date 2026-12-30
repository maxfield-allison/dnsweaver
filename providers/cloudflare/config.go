package cloudflare

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/maxfield-allison/dnsweaver/internal/settings"
)

// DefaultTTL is the default TTL for Cloudflare DNS records.
// Cloudflare's minimum TTL is 60 seconds (1 = "automatic" which is 300).
const DefaultTTL = 300

// Config holds Cloudflare-specific configuration.
type Config struct {
	Token   string // API token (Bearer authentication)
	ZoneID  string // Zone ID (optional if Zone is set)
	Zone    string // Zone name for lookup (used if ZoneID is empty)
	TTL     int    // Record TTL (defaults to DefaultTTL)
	Proxied bool   // Whether to proxy records through Cloudflare (default: true)

	// InstanceID is the dnsweaver instance ID, written into the comment of
	// records this instance creates.
	InstanceID string

	// OwnershipMarker is where ownership is kept: txt (the default when empty)
	// or comment.
	OwnershipMarker string
}

// Validate checks that all required configuration is present.
func (c *Config) Validate() error {
	var errs []string

	if c.Token == "" {
		errs = append(errs, "TOKEN is required")
	}
	// Either ZoneID or Zone must be set
	if c.ZoneID == "" && c.Zone == "" {
		errs = append(errs, "ZONE_ID or ZONE is required")
	}
	if err := validateTTL(c.TTL); err != nil {
		errs = append(errs, err.Error())
	}

	if _, err := ParseOwnershipMarker(c.OwnershipMarker); err != nil {
		errs = append(errs, err.Error())
	}

	if len(errs) > 0 {
		return fmt.Errorf("cloudflare config validation failed: %s", strings.Join(errs, "; "))
	}

	return nil
}

func validateTTL(ttl int) error {
	if ttl < 0 {
		return errors.New("TTL must be non-negative")
	}
	if ttl > 1 && ttl < 60 {
		return errors.New("TTL must be at least 60 seconds (or 1 for automatic)")
	}
	return nil
}

// LoadConfig loads Cloudflare configuration from environment variables.
// Environment variable pattern: DNSWEAVER_{INSTANCE_NAME}_{SETTING}
//
// Instance names are normalized: lowercase with hyphens becomes uppercase with underscores.
// Example: "public-dns" looks for DNSWEAVER_PUBLIC_DNS_*
//
// Supported settings:
//   - TOKEN: API token (required, supports _FILE suffix for Docker secrets)
//   - ZONE_ID: Zone ID (optional if ZONE is set)
//   - ZONE: Zone name for lookup (optional if ZONE_ID is set)
//   - TTL: Record TTL (optional, defaults to 300)
//   - PROXIED: Enable Cloudflare proxy (optional, defaults to true)
//   - OWNERSHIP_MARKER: Where ownership is kept, txt or comment (optional, defaults to txt)
func LoadConfig(instanceName string) (*Config, error) {
	prefix := envPrefix(instanceName)

	config := &Config{
		Token:   getEnvOrFile(prefix+"TOKEN", prefix+"TOKEN_FILE"),
		ZoneID:  getEnv(prefix + "ZONE_ID"),
		Zone:    getEnv(prefix + "ZONE"),
		TTL:     DefaultTTL,
		Proxied: true,

		OwnershipMarker: getEnv(prefix + "OWNERSHIP_MARKER"),
	}

	// Parse optional TTL
	if ttlStr := getEnv(prefix + "TTL"); ttlStr != "" {
		ttl, err := strconv.Atoi(ttlStr)
		if err != nil {
			return nil, fmt.Errorf("invalid TTL value %q: %w", ttlStr, err)
		}
		config.TTL = ttl
	}

	// Parse optional PROXIED flag
	proxiedVar := settings.Proxied.EnvName(prefix)
	proxied, err := settings.Proxied.ReadStrict(proxiedVar, getEnv(proxiedVar), config.Proxied)
	if err != nil {
		return nil, fmt.Errorf("configuration for %s: %w", instanceName, err)
	}
	config.Proxied = proxied

	if err := config.Validate(); err != nil {
		return nil, fmt.Errorf("configuration for %s: %w", instanceName, err)
	}

	return config, nil
}

// envPrefix converts an instance name to an environment variable prefix.
// Example: "public-dns" → "DNSWEAVER_PUBLIC_DNS_"
func envPrefix(instanceName string) string {
	normalized := strings.ToUpper(instanceName)
	normalized = strings.ReplaceAll(normalized, "-", "_")
	return "DNSWEAVER_" + normalized + "_"
}

// getEnv retrieves an environment variable value.
func getEnv(key string) string {
	return os.Getenv(key)
}

// getEnvOrFile retrieves a value from either a direct environment variable
// or a file path specified by the file key (Docker secrets pattern).
//
// If both are set, the file takes precedence.
// The file contents are trimmed of leading/trailing whitespace.
func getEnvOrFile(directKey, fileKey string) string {
	// Check for file-based secret first (Docker secrets pattern)
	if filePath := os.Getenv(fileKey); filePath != "" {
		content, err := os.ReadFile(filePath)
		if err == nil {
			return strings.TrimSpace(string(content))
		}
		// If file read fails, fall through to direct value
	}

	return os.Getenv(directKey)
}

// LoadConfigFromMap creates a Config from a configuration map.
// This is used by the Factory to parse provider-specific configuration.
//
// Supported keys:
//   - TOKEN: API token (required)
//   - ZONE_ID: Zone ID (optional if ZONE is set)
//   - ZONE: Zone name for lookup (optional if ZONE_ID is set)
//   - TTL: Record TTL (optional, defaults to 300)
//   - PROXIED: Enable Cloudflare proxy (optional, defaults to true)
//   - OWNERSHIP_MARKER: Where ownership is kept, txt or comment (optional, defaults to txt)
func LoadConfigFromMap(instanceName string, config map[string]string) (*Config, error) {
	cfg := &Config{
		Token:   config["TOKEN"],
		ZoneID:  config["ZONE_ID"],
		Zone:    config["ZONE"],
		TTL:     DefaultTTL,
		Proxied: true,

		OwnershipMarker: config["OWNERSHIP_MARKER"],
	}

	// Parse optional TTL
	if ttlStr := config["TTL"]; ttlStr != "" {
		ttl, err := strconv.Atoi(ttlStr)
		if err != nil {
			return nil, fmt.Errorf("invalid TTL value %q: %w", ttlStr, err)
		}
		cfg.TTL = ttl
	}

	// Parse optional PROXIED flag
	proxied, err := settings.Proxied.ReadStrict(settings.Proxied.Name, config[settings.Proxied.Name], cfg.Proxied)
	if err != nil {
		return nil, fmt.Errorf("configuration for %s: %w", instanceName, err)
	}
	cfg.Proxied = proxied

	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("configuration for %s: %w", instanceName, err)
	}

	return cfg, nil
}
