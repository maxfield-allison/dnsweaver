// Package adguard implements the DNSWeaver provider interface for AdGuard Home DNS.
package adguard

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/maxfield-allison/dnsweaver/pkg/httputil"
	"github.com/maxfield-allison/dnsweaver/pkg/ownedfile"
)

// DefaultTTL is the default TTL for AdGuard Home DNS records.
// Note: AdGuard Home rewrites don't have per-record TTL, but we track it for consistency.
const DefaultTTL = 300

// Config holds AdGuard Home-specific configuration.
type Config struct {
	// URL is the AdGuard Home web interface URL (e.g., "http://adguard.local:3000").
	URL string

	// Username for basic auth (AdGuard Home admin username).
	Username string

	// Password for basic auth (AdGuard Home admin password).
	Password string

	// Zone is the DNS zone for record filtering (optional).
	// When set, only records matching this zone suffix are returned by List.
	Zone string

	// TTL is the record TTL (for consistency with other providers).
	TTL int

	// InstanceID is the dnsweaver instance that owns the published filter list.
	// It is written into the list's first line. Empty means the default instance.
	InstanceID string

	// FilterDir is the directory dnsweaver writes its filter list into, as
	// dnsweaver sees it. AdGuard Home must be able to read the same directory.
	FilterDir string

	// FilterFile is the file name of the list, without a directory.
	// Default: dnsweaver-<instance ID>.txt.
	FilterFile string

	// AdGuardDir is the same directory as AdGuard Home sees it, when the two
	// containers mount it at different paths. Default: FilterDir.
	AdGuardDir string

	// Upgrade settings are used only for evidence-backed rewrite conversion.
	UpgradeStateDir      string
	UpgradeDNSAddress    string
	UpgradeWritersPaused bool
}

// DefaultFilterDir is where AdGuard Home keeps user filter lists. It is the
// only place AdGuard Home accepts a local list from unless its
// filtering.safe_fs_patterns setting says otherwise.
const DefaultFilterDir = "/opt/adguardhome/work/userfilters"

// FilterFileName returns the file name of the filter list an instance owns.
func FilterFileName(instanceID string) string {
	return "dnsweaver-" + ownedfile.Owner(instanceID) + ".txt"
}

// ListFile returns the file name of the filter list.
func (c *Config) ListFile() string {
	if c.FilterFile != "" {
		return c.FilterFile
	}
	return FilterFileName(c.InstanceID)
}

// ListDir returns the directory dnsweaver writes the list into.
func (c *Config) ListDir() string {
	if c.FilterDir != "" {
		return c.FilterDir
	}
	return DefaultFilterDir
}

// ListPath returns the full path dnsweaver writes the list to.
func (c *Config) ListPath() string {
	return filepath.Join(c.ListDir(), c.ListFile())
}

// RegisteredPath returns the path AdGuard Home is told to read the list from.
func (c *Config) RegisteredPath() string {
	dir := c.AdGuardDir
	if dir == "" {
		dir = c.ListDir()
	}
	return filepath.Join(dir, c.ListFile())
}

// Validate checks that all required configuration is present.
func (c *Config) Validate() error {
	var errs []string

	if c.URL == "" {
		errs = append(errs, "URL is required")
	} else {
		parsed, err := url.Parse(c.URL)
		if err != nil {
			errs = append(errs, httputil.MalformedURL)
		} else if parsed.Scheme != "http" && parsed.Scheme != "https" {
			errs = append(errs, "URL must start with http:// or https://")
		} else if parsed.User != nil {
			errs = append(errs, "URL must not contain embedded credentials")
		}
	}

	if c.Username == "" {
		errs = append(errs, "USERNAME is required")
	}

	if c.Password == "" {
		errs = append(errs, "PASSWORD is required")
	}

	if c.TTL < 0 {
		errs = append(errs, "TTL must be non-negative")
	}
	if err := c.validateUpgradeConfig(); err != nil {
		errs = append(errs, err.Error())
	}

	if c.FilterFile != "" && (c.FilterFile != filepath.Base(c.FilterFile) || c.FilterFile == "." || c.FilterFile == "..") {
		errs = append(errs, "FILTER_FILE must be a file name without a directory")
	}
	for name, dir := range map[string]string{"FILTER_DIR": c.FilterDir, "FILTER_ADGUARD_DIR": c.AdGuardDir} {
		if dir != "" && !filepath.IsAbs(dir) {
			errs = append(errs, name+" must be an absolute path")
		}
	}

	if len(errs) > 0 {
		return fmt.Errorf("adguard config validation failed: %s", strings.Join(errs, "; "))
	}

	return nil
}

// LoadConfig loads AdGuard Home configuration from environment variables.
// Environment variable pattern: DNSWEAVER_{INSTANCE_NAME}_{SETTING}
//
// Instance names are normalized: lowercase with hyphens becomes uppercase with underscores.
// Example: "adguard-dns" looks for DNSWEAVER_ADGUARD_DNS_*
//
// Supported settings:
//   - URL: AdGuard Home web URL (e.g., "http://adguard.local:3000")
//   - USERNAME: Admin username
//   - PASSWORD: Admin password (supports _FILE suffix for Docker secrets)
//   - ZONE: DNS zone for record filtering (optional)
//   - TTL: Record TTL (optional, default: 300)
//   - FILTER_DIR: directory dnsweaver writes its filter list into
//     (optional, default: /opt/adguardhome/work/userfilters)
//   - FILTER_FILE: file name of the list (optional, default: dnsweaver-<instance ID>.txt)
//   - FILTER_ADGUARD_DIR: the same directory as AdGuard Home sees it (optional, default: FILTER_DIR)
//   - STATE_DIR, UPGRADE_DNS_ADDRESS, UPGRADE_WRITERS_PAUSED: legacy rewrite migration settings
func LoadConfig(instanceName string) (*Config, error) {
	prefix := envPrefix(instanceName)

	config := &Config{
		URL:      getEnv(prefix + "URL"),
		Username: getEnv(prefix + "USERNAME"),
		Password: getEnvOrFile(prefix+"PASSWORD", prefix+"PASSWORD_FILE"),
		Zone:     getEnv(prefix + "ZONE"),
		TTL:      DefaultTTL,

		FilterDir:  getEnv(prefix + "FILTER_DIR"),
		FilterFile: getEnv(prefix + "FILTER_FILE"),
		AdGuardDir: getEnv(prefix + "FILTER_ADGUARD_DIR"),
	}
	if err := config.setUpgradeConfig(getEnv(prefix+"STATE_DIR"), getEnv(prefix+"UPGRADE_DNS_ADDRESS"), getEnv(prefix+"UPGRADE_WRITERS_PAUSED")); err != nil {
		return nil, err
	}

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
//   - url: AdGuard Home web URL
//   - username: Admin username
//   - password: Admin password
//   - zone: DNS zone
//   - ttl: Record TTL
//   - filter_dir, filter_file, filter_adguard_dir: where the filter list lives
//   - state_dir, upgrade_dns_address, upgrade_writers_paused: legacy rewrite migration settings
func LoadConfigFromMap(name string, m map[string]string) (*Config, error) {
	config := &Config{
		URL:      getMapValue(m, "url"),
		Username: getMapValue(m, "username"),
		Password: getMapValue(m, "password"),
		Zone:     getMapValue(m, "zone"),
		TTL:      DefaultTTL,

		FilterDir:  getMapValue(m, "filter_dir"),
		FilterFile: getMapValue(m, "filter_file"),
		AdGuardDir: getMapValue(m, "filter_adguard_dir"),
	}
	if err := config.setUpgradeConfig(getMapValue(m, "state_dir"), getMapValue(m, "upgrade_dns_address"), getMapValue(m, "upgrade_writers_paused")); err != nil {
		return nil, err
	}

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

// envPrefix returns the environment variable prefix for a provider instance.
func envPrefix(instanceName string) string {
	normalized := strings.ToUpper(strings.ReplaceAll(instanceName, "-", "_"))
	return "DNSWEAVER_" + normalized + "_"
}

func getEnv(key string) string {
	return os.Getenv(key)
}

func getEnvOrFile(envKey, fileKey string) string {
	if v := os.Getenv(envKey); v != "" {
		return v
	}
	if filePath := os.Getenv(fileKey); filePath != "" {
		data, err := os.ReadFile(filePath)
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(data))
	}
	return ""
}

// getMapValue returns a value from a map, case-insensitively.
func getMapValue(m map[string]string, key string) string {
	if v, ok := m[key]; ok {
		return v
	}
	if v, ok := m[strings.ToUpper(key)]; ok {
		return v
	}
	if v, ok := m[strings.ToLower(key)]; ok {
		return v
	}
	return ""
}
