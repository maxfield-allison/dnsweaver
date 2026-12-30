package unifi

import (
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/maxfield-allison/dnsweaver/pkg/httputil"
)

// DefaultTTL is the default TTL for UniFi A, AAAA and CNAME records.
// TXT and SRV policies have no TTL on the console; the value is informational for them.
const DefaultTTL = 300

// DefaultSite is the internalReference of the site every UniFi console ships with.
const DefaultSite = "default"

// Config holds UniFi-specific configuration.
type Config struct {
	// URL is the console base URL (e.g. "https://192.168.1.1").
	URL string

	// APIKey is the Integration API key. It is sent as the X-API-KEY header.
	APIKey string

	// Site is the site internalReference (e.g. "default") or UUID.
	Site string

	// Zone is the DNS zone for record filtering (optional).
	// When set, only records matching this zone suffix are returned by List.
	Zone string

	// TTL is the record TTL for A, AAAA and CNAME records.
	TTL int

	// StateDir is a directory dnsweaver may write to and that survives a
	// restart. The console stores no marker on a DNS policy, so dnsweaver
	// keeps the IDs of the policies it created in a small file here. Empty
	// means the IDs are not kept and dnsweaver proves no ownership.
	StateDir string

	// InstanceID is the dnsweaver instance that owns the policies this
	// provider creates; it names the ID file.
	InstanceID string
}

// Validate checks that all required configuration is present.
func (c *Config) Validate() error {
	var errs []string

	if c.URL == "" {
		errs = append(errs, "URL is required")
	} else {
		parsed, err := url.Parse(c.URL)
		switch {
		case err != nil:
			errs = append(errs, httputil.MalformedURL)
		case parsed.Scheme != "http" && parsed.Scheme != "https":
			errs = append(errs, "URL must start with http:// or https://")
		case parsed.Host == "":
			errs = append(errs, "URL must include a host")
		case parsed.User != nil:
			errs = append(errs, "URL must not contain embedded credentials")
		case strings.ContainsAny(c.URL, "?#"):
			// The API path is appended to URL, so a query or fragment
			// would swallow or redirect every request.
			errs = append(errs, "URL must not contain a query or fragment")
		case parsed.Path != "" && parsed.Path != "/":
			errs = append(errs, "URL must be the console root (e.g. https://192.168.1.1) without a path")
		}
	}

	if c.APIKey == "" {
		errs = append(errs, "API_KEY is required")
	}

	if c.Site == "" {
		errs = append(errs, "SITE must not be empty")
	} else if !validID(c.Site) {
		errs = append(errs, "SITE must be a site internalReference or UUID (letters, digits, '-' and '_')")
	}

	if c.TTL < 0 {
		errs = append(errs, "TTL must be non-negative")
	}

	if len(errs) > 0 {
		return fmt.Errorf("unifi config validation failed: %s", strings.Join(errs, "; "))
	}

	return nil
}

// LoadConfig loads UniFi configuration from environment variables.
// Environment variable pattern: DNSWEAVER_{INSTANCE_NAME}_{SETTING}
//
// Instance names are normalized: lowercase with hyphens becomes uppercase with underscores.
// Example: "unifi-dns" looks for DNSWEAVER_UNIFI_DNS_*
//
// Supported settings:
//   - URL: Console base URL (required)
//   - API_KEY: Integration API key (required, supports _FILE suffix for Docker secrets)
//   - SITE: Site internalReference or UUID (optional, default "default")
//   - ZONE: DNS zone for record filtering (optional)
//   - TTL: Record TTL (optional, default 300)
//   - STATE_DIR: Directory for the file of created policy IDs (optional)
func LoadConfig(instanceName string) (*Config, error) {
	prefix := envPrefix(instanceName)

	config := &Config{
		URL:    getEnv(prefix + "URL"),
		APIKey: getEnvOrFile(prefix+"API_KEY", prefix+"API_KEY_FILE"),
		Site:   siteOrDefault(getEnv(prefix + "SITE")),
		Zone:   getEnv(prefix + "ZONE"),
		TTL:    DefaultTTL,

		StateDir: strings.TrimSpace(getEnv(prefix + "STATE_DIR")),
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
// Required keys: URL, API_KEY
// Optional keys: SITE, ZONE, TTL, STATE_DIR
func LoadConfigFromMap(name string, m map[string]string) (*Config, error) {
	config := &Config{
		URL:    getMapValue(m, "URL"),
		APIKey: getMapValue(m, "API_KEY"),
		Site:   siteOrDefault(getMapValue(m, "SITE")),
		Zone:   getMapValue(m, "ZONE"),
		TTL:    DefaultTTL,

		StateDir: strings.TrimSpace(getMapValue(m, "STATE_DIR")),
	}

	if ttlStr := getMapValue(m, "TTL"); ttlStr != "" {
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

// validID reports whether s is safe to use as one segment of an API path:
// 1 to 64 letters, digits, hyphens or underscores. Site internalReferences,
// site UUIDs and policy UUIDs all fit; separators, dot segments, escapes and
// query characters do not.
func validID(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
		default:
			return false
		}
	}
	return true
}

// siteOrDefault returns the trimmed site name, falling back to DefaultSite.
func siteOrDefault(s string) string {
	if s = strings.TrimSpace(s); s != "" {
		return s
	}
	return DefaultSite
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
