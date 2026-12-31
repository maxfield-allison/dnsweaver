// Package pihole implements the DNSWeaver provider interface for Pi-hole DNS.
package pihole

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/maxfield-allison/dnsweaver/pkg/httputil"
	"github.com/maxfield-allison/dnsweaver/providers/dnsmasq"
)

// Mode defines how the provider interacts with Pi-hole.
type Mode string

const (
	// ModeAPI uses Pi-hole's v6 REST API.
	ModeAPI Mode = "api"

	// ModeFile uses dnsmasq-style config files (for containerized Pi-hole).
	ModeFile Mode = "file"
)

// DefaultTTL is the default TTL for Pi-hole DNS records.
// Note: Pi-hole doesn't use TTL for local records, but we track it for consistency.
const DefaultTTL = 300

// ErrV5APIRemoved is returned when the configuration or version probe identifies v5 API mode.
var ErrV5APIRemoved = errors.New("dnsweaver 4.0 removed Pi-hole v5 API mode. Upgrade Pi-hole to v6 or use file mode")

// DefaultConfigDir is the default directory for Pi-hole custom DNS files.
const DefaultConfigDir = "/etc/pihole"

// LegacyConfigFile is the file name dnsweaver 3.x used in file mode by default.
// It is no longer the default: file mode writes a file of its own, named by
// dnsmasq.OwnedFileName, and leaves a file by this name alone.
const LegacyConfigFile = "custom.list"

// Config holds Pi-hole-specific configuration.
type Config struct {
	// Mode determines how to interact with Pi-hole: "api" or "file"
	Mode Mode

	// API mode settings
	URL      string // Pi-hole admin URL (e.g., "http://pihole.local")
	Password string // Admin password for authentication

	// APIVersion selects "v6" or "auto" (the default). Auto probes for the v6 API.
	APIVersion string

	// Upgrade settings apply only to v6 API ownership migration.
	UpgradeStateDir      string
	UpgradeDNSAddress    string
	UpgradeWritersPaused bool

	// File mode settings (reuses dnsmasq-style config)
	ConfigDir     string // Directory for config files (e.g., /etc/pihole)
	ConfigFile    string // Filename for managed records; empty means the file this instance owns
	ReloadCommand string // Operator-confirmed command to activate the managed file

	// Common settings
	Zone string // DNS zone for record filtering (optional)
	TTL  int    // Record TTL (for consistency with other providers)

	// InstanceID is the dnsweaver instance that owns the managed file in file
	// mode. The provider factory sets it; it is not read from the environment.
	InstanceID string
}

// Validate checks that all required configuration is present.
func (c *Config) Validate() error {
	var errs []string

	// Default empty mode to API (the most common configuration)
	if c.Mode == "" {
		c.Mode = ModeAPI
	}
	if err := ValidateAPIVersion(c.Mode, c.APIVersion); err != nil {
		return fmt.Errorf("pihole config validation failed: %w", err)
	}

	switch c.Mode {
	case ModeAPI:
		if c.URL == "" {
			errs = append(errs, "URL is required for API mode")
		} else {
			// Validate URL format and scheme
			parsed, err := url.Parse(c.URL)
			if err != nil {
				errs = append(errs, httputil.MalformedURL)
			} else if parsed.Scheme != "http" && parsed.Scheme != "https" {
				errs = append(errs, "URL must start with http:// or https://")
			} else if parsed.User != nil {
				errs = append(errs, "URL must not contain embedded credentials")
			}
		}
		if c.Password == "" {
			errs = append(errs, "PASSWORD is required for API mode")
		}
	case ModeFile:
		if c.ConfigDir == "" {
			errs = append(errs, "CONFIG_DIR is required for file mode")
		}
	default:
		errs = append(errs, fmt.Sprintf("invalid MODE %q: must be 'api' or 'file'", c.Mode))
	}

	if c.Mode == ModeAPI {
		if err := c.validateUpgradeConfig(); err != nil {
			errs = append(errs, err.Error())
		}
	}
	if c.TTL < 0 {
		errs = append(errs, "TTL must be non-negative")
	}

	if len(errs) > 0 {
		return fmt.Errorf("pihole config validation failed: %s", strings.Join(errs, "; "))
	}

	return nil
}

// ValidateAPIVersion checks the configured API version without contacting Pi-hole.
// File mode does not use API_VERSION.
func ValidateAPIVersion(mode Mode, version string) error {
	if mode != "" && !strings.EqualFold(string(mode), string(ModeAPI)) {
		return nil
	}
	switch normalizedAPIVersion(version) {
	case "", "auto", "v6":
		return nil
	case "v5":
		return ErrV5APIRemoved
	default:
		return errors.New("invalid API_VERSION. Use v6 or auto")
	}
}

func normalizedAPIVersion(version string) string {
	return strings.ToLower(strings.TrimSpace(version))
}

// ManagedFile returns the file name file mode writes: CONFIG_FILE when it is
// set, otherwise the file owned by this instance.
func (c *Config) ManagedFile() string {
	if c.ConfigFile != "" {
		return c.ConfigFile
	}
	return dnsmasq.OwnedFileName(c.InstanceID)
}

// ConfigFilePath returns the full path to the managed DNS file.
func (c *Config) ConfigFilePath() string {
	return c.ConfigDir + "/" + c.ManagedFile()
}

// LoadConfig loads Pi-hole configuration from environment variables.
// Environment variable pattern: DNSWEAVER_{INSTANCE_NAME}_{SETTING}
//
// Instance names are normalized: lowercase with hyphens becomes uppercase with underscores.
// Example: "pihole-dns" looks for DNSWEAVER_PIHOLE_DNS_*
//
// Supported settings:
//   - MODE: Operation mode - "api" (default) or "file"
//
// API mode settings:
//   - URL: Pi-hole admin URL (e.g., "http://pihole.local")
//   - PASSWORD: Admin password (supports _FILE suffix for Docker secrets)
//
// File mode settings:
//   - CONFIG_DIR: Directory for config files (default: /etc/pihole)
//   - CONFIG_FILE: Filename for managed records (default: dnsweaver-<instance ID>.conf, or
//     dnsweaver-default.conf when no instance ID is set)
//   - RELOAD_COMMAND: Repeatable activation command (required for writes in file mode)
//
// Common settings:
//   - ZONE: DNS zone for record filtering (optional)
//   - TTL: Record TTL (optional, default: 300)
func LoadConfig(instanceName string) (*Config, error) {
	prefix := envPrefix(instanceName)

	// ACCESS_MODE is the preferred key (v0.10.0+), fall back to deprecated MODE
	modeStr := getEnv(prefix + "ACCESS_MODE")
	if modeStr == "" {
		modeStr = getEnvWithDefault(prefix+"MODE", string(ModeAPI))
	}
	mode := Mode(strings.ToLower(modeStr))

	config := &Config{
		Mode:          mode,
		URL:           getEnv(prefix + "URL"),
		Password:      getEnvOrFile(prefix+"PASSWORD", prefix+"PASSWORD_FILE"),
		APIVersion:    getEnvWithDefault(prefix+"API_VERSION", "auto"),
		ConfigDir:     getEnvWithDefault(prefix+"CONFIG_DIR", DefaultConfigDir),
		ConfigFile:    getEnv(prefix + "CONFIG_FILE"),
		ReloadCommand: strings.TrimSpace(getEnv(prefix + "RELOAD_COMMAND")),
		Zone:          getEnv(prefix + "ZONE"),
		TTL:           DefaultTTL,
	}

	if err := config.setUpgradeConfig(getEnv(prefix+"STATE_DIR"), getEnv(prefix+"UPGRADE_DNS_ADDRESS"), getEnv(prefix+"UPGRADE_WRITERS_PAUSED")); err != nil {
		return nil, err
	}

	// Parse optional TTL
	if ttlStr := getEnv(prefix + "TTL"); ttlStr != "" {
		ttl, err := strconv.Atoi(ttlStr)
		if err != nil {
			return nil, fmt.Errorf("invalid TTL value %q: %w", ttlStr, err)
		}
		config.TTL = ttl
	}

	if err := config.Validate(); err != nil {
		return nil, fmt.Errorf("configuration for %s: %w", instanceName, err)
	}

	return config, nil
}

// LoadConfigFromMap creates a Config from a map of key-value pairs.
// This is used by the provider registry to create instances from
// configuration that was already parsed from environment variables.
//
// Expected keys (case-insensitive):
//   - mode: "api" or "file"
//   - url: Pi-hole admin URL (API mode)
//   - password: Admin password (API mode)
//   - config_dir: Config directory (file mode)
//   - config_file: Config filename (file mode)
//   - reload_command: Reload command (file mode)
//   - zone: DNS zone
//   - ttl: Record TTL
func LoadConfigFromMap(name string, m map[string]string) (*Config, error) {
	config := &Config{
		Mode:          accessModeFromMap(m),
		URL:           getMapValue(m, "url"),
		Password:      getMapValue(m, "password"),
		APIVersion:    getMapValueWithDefault(m, "api_version", "auto"),
		ConfigDir:     getMapValueWithDefault(m, "config_dir", DefaultConfigDir),
		ConfigFile:    getMapValue(m, "config_file"),
		ReloadCommand: strings.TrimSpace(getMapValue(m, "reload_command")),
		Zone:          getMapValue(m, "zone"),
		TTL:           DefaultTTL,
	}

	if err := config.setUpgradeConfig(getMapValue(m, "state_dir"), getMapValue(m, "upgrade_dns_address"), getMapValue(m, "upgrade_writers_paused")); err != nil {
		return nil, err
	}

	// Parse optional TTL
	if ttlStr := getMapValue(m, "ttl"); ttlStr != "" {
		ttl, err := strconv.Atoi(ttlStr)
		if err != nil {
			return nil, fmt.Errorf("invalid TTL value %q: %w", ttlStr, err)
		}
		config.TTL = ttl
	}

	if err := config.Validate(); err != nil {
		return nil, fmt.Errorf("configuration for %s: %w", name, err)
	}

	return config, nil
}

func accessModeFromMap(m map[string]string) Mode {
	mode := getMapValue(m, "access_mode")
	if mode == "" {
		mode = getMapValueWithDefault(m, "mode", string(ModeAPI))
	}
	return Mode(strings.ToLower(mode))
}

// Helper functions for loading configuration

// envPrefix returns the environment variable prefix for a provider instance.
func envPrefix(instanceName string) string {
	// Normalize: replace hyphens with underscores, uppercase
	normalized := strings.ToUpper(strings.ReplaceAll(instanceName, "-", "_"))
	return "DNSWEAVER_" + normalized + "_"
}

// getEnv returns an environment variable value or empty string.
func getEnv(key string) string {
	return os.Getenv(key)
}

// getEnvWithDefault returns an environment variable value or a default.
func getEnvWithDefault(key, defaultValue string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return defaultValue
}

// getEnvOrFile tries to read from env var, then from a file specified by fileKey.
// This supports Docker secrets pattern: VAR vs VAR_FILE.
func getEnvOrFile(envKey, fileKey string) string {
	if v := os.Getenv(envKey); v != "" {
		return v
	}
	if filePath := os.Getenv(fileKey); filePath != "" {
		data, err := os.ReadFile(filePath)
		if err == nil {
			return strings.TrimSpace(string(data))
		}
	}
	return ""
}

// getMapValue returns a value from a map, trying both lowercase and uppercase keys.
func getMapValue(m map[string]string, key string) string {
	if v, ok := m[key]; ok {
		return v
	}
	if v, ok := m[strings.ToUpper(key)]; ok {
		return v
	}
	return ""
}

// getMapValueWithDefault returns a value from a map or a default value.
func getMapValueWithDefault(m map[string]string, key, defaultValue string) string {
	if v := getMapValue(m, key); v != "" {
		return v
	}
	return defaultValue
}
