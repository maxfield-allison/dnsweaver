package technitium

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/maxfield-allison/dnsweaver/internal/settings"
	"github.com/maxfield-allison/dnsweaver/pkg/dnsupdate"
	"github.com/maxfield-allison/dnsweaver/pkg/httputil"
)

// DefaultTTL is the default TTL for Technitium DNS records.
const DefaultTTL = 300

// DefaultHTTPSALPN is the default ALPN value for auto-created HTTPS companion records.
const DefaultHTTPSALPN = "h2"

// DefaultDNSPort is the DNS port used for signed updates when the DNS update
// server is not set or names no port.
const DefaultDNSPort = "53"

// DefaultTSIGAlgorithm is the algorithm of a TSIG key that dnsweaver creates.
const DefaultTSIGAlgorithm = "hmac-sha256"

// Config holds Technitium-specific configuration.
type Config struct {
	URL   string // Technitium API URL (e.g., http://dns:5380)
	Token string // API token
	Zone  string // DNS zone to manage
	TTL   int    // Record TTL (defaults to DefaultTTL)

	// AutoHTTPSRecords enables automatic companion HTTPS (SVCB Type 65) record creation.
	// When true (the default for Technitium), creating an A or CNAME record also creates a
	// companion HTTPS record (e.g., "HTTPS 1 . alpn=h2") to prevent ECH fallback errors
	// in split-horizon DNS environments. Deleting the parent record also removes the companion.
	// Set AUTO_HTTPS_RECORDS=false to disable.
	// See RFC 9460 and issue #158 for details.
	AutoHTTPSRecords bool

	// AutoHTTPSALPN is the ALPN protocol value for auto-created HTTPS companion records.
	// Defaults to "h2". Common values: "h2" (HTTP/2), "h3" (HTTP/3), "h2,h3" (both).
	AutoHTTPSALPN string

	// DNSUpdateServer is the host:port that receives DNS UPDATE over TCP. Empty
	// means the host of URL on DefaultDNSPort. In a Technitium cluster it must be
	// the Primary node.
	DNSUpdateServer string
	// TSIGKeyName names the key that signs updates. Empty means a name derived
	// from the instance name.
	TSIGKeyName string
	// TSIGSecret is the base64 secret of that key. Empty with auto-provisioning
	// on means dnsweaver reads the key from Technitium, creating it when it is
	// missing; empty with auto-provisioning off is a startup error.
	TSIGSecret string
	// TSIGAlgorithm is the algorithm of a key dnsweaver creates. Empty means
	// DefaultTSIGAlgorithm.
	TSIGAlgorithm string
	// DisableAutoProvision stops dnsweaver from creating the TSIG key and setting
	// the zone's dynamic-update policy through the HTTP API. The zero value
	// leaves auto-provisioning on.
	DisableAutoProvision bool
}

// Validate checks that all required configuration is present.
func (c *Config) Validate() error {
	var errs []string

	if c.URL == "" {
		errs = append(errs, "URL is required")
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
	if c.Token == "" {
		errs = append(errs, "TOKEN is required")
	}
	if c.Zone == "" {
		errs = append(errs, "ZONE is required")
	}
	if c.TTL < 0 {
		errs = append(errs, "TTL must be non-negative")
	}
	if c.DNSUpdateServer != "" {
		if _, _, err := net.SplitHostPort(withDefaultPort(c.DNSUpdateServer)); err != nil {
			errs = append(errs, fmt.Sprintf("DNSUPDATE_SERVER %q is not a host or host:port", c.DNSUpdateServer))
		}
	}
	if c.TSIGSecret != "" && c.TSIGKeyName == "" {
		errs = append(errs, "DNSUPDATE_TSIG_KEY_NAME is required when DNSUPDATE_TSIG_SECRET is set")
	}
	// The secret reaches the server before anything signs with it, and a server
	// may repeat a rejected value, so a mistyped one stops here.
	if dnsupdate.ValidateTSIGSecret(c.TSIGSecret) != nil {
		errs = append(errs, "DNSUPDATE_TSIG_SECRET is not valid base64")
	}

	if len(errs) > 0 {
		return fmt.Errorf("technitium config validation failed: %s", strings.Join(errs, "; "))
	}

	return nil
}

// LoadConfig loads Technitium configuration from environment variables.
// Environment variable pattern: DNSWEAVER_{INSTANCE_NAME}_{SETTING}
//
// Instance names are normalized: lowercase with hyphens becomes uppercase with underscores.
// Example: "internal-dns" looks for DNSWEAVER_INTERNAL_DNS_*
//
// Supported settings:
//   - URL: Technitium API URL (required)
//   - TOKEN: API token (required, supports _FILE suffix for Docker secrets)
//   - ZONE: DNS zone to manage (required)
//   - TTL: Record TTL (optional, defaults to 300)
//   - AUTO_HTTPS_RECORDS: Enable companion HTTPS record creation (optional, defaults to true)
//   - AUTO_HTTPS_ALPN: ALPN value for HTTPS records (optional, defaults to "h2")
//   - DNSUPDATE_SERVER, DNSUPDATE_TSIG_KEY_NAME, DNSUPDATE_TSIG_SECRET (supports _FILE),
//     DNSUPDATE_TSIG_ALGORITHM, DNSUPDATE_AUTOPROVISION: the signed DNS UPDATE path
func LoadConfig(instanceName string) (*Config, error) {
	prefix := envPrefix(instanceName)

	config := &Config{
		URL:              getEnv(prefix + "URL"),
		Token:            getEnvOrFile(prefix+"TOKEN", prefix+"TOKEN_FILE"),
		Zone:             getEnv(prefix + "ZONE"),
		TTL:              DefaultTTL,
		AutoHTTPSRecords: true, // Enabled by default for Technitium
	}

	// Parse optional TTL
	if ttlStr := getEnv(prefix + "TTL"); ttlStr != "" {
		ttl, err := strconv.Atoi(ttlStr)
		if err != nil {
			return nil, fmt.Errorf("invalid TTL value %q: %w", ttlStr, err)
		}
		config.TTL = ttl
	}

	// Parse optional AutoHTTPSRecords (companion HTTPS record creation)
	// Default is true for Technitium; only override if explicitly set
	autoHTTPSVar := settings.AutoHTTPSRecords.EnvName(prefix)
	autoHTTPS, err := settings.AutoHTTPSRecords.ReadStrict(autoHTTPSVar, getEnv(autoHTTPSVar), config.AutoHTTPSRecords)
	if err != nil {
		return nil, fmt.Errorf("configuration for %s: %w", instanceName, err)
	}
	config.AutoHTTPSRecords = autoHTTPS

	// Parse optional AutoHTTPSALPN (default: "h2")
	config.AutoHTTPSALPN = DefaultHTTPSALPN
	if alpn := getEnv(prefix + "AUTO_HTTPS_ALPN"); alpn != "" {
		config.AutoHTTPSALPN = alpn
	}

	config.DNSUpdateServer = getEnv(prefix + "DNSUPDATE_SERVER")
	config.TSIGKeyName = getEnv(prefix + "DNSUPDATE_TSIG_KEY_NAME")
	config.TSIGSecret = getEnvOrFile(prefix+"DNSUPDATE_TSIG_SECRET", prefix+"DNSUPDATE_TSIG_SECRET_FILE")
	config.TSIGAlgorithm = getEnv(prefix + "DNSUPDATE_TSIG_ALGORITHM")
	autoProvision, err := settings.DNSUpdateAutoProvision.ReadStrict(
		settings.DNSUpdateAutoProvision.EnvName(prefix),
		getEnv(settings.DNSUpdateAutoProvision.EnvName(prefix)), settings.DNSUpdateAutoProvision.Default)
	if err != nil {
		return nil, fmt.Errorf("configuration for %s: %w", instanceName, err)
	}
	config.DisableAutoProvision = !autoProvision

	if err := config.Validate(); err != nil {
		return nil, fmt.Errorf("configuration for %s: %w", instanceName, err)
	}

	return config, nil
}

// envPrefix converts an instance name to an environment variable prefix.
// Example: "internal-dns" → "DNSWEAVER_INTERNAL_DNS_"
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

// ConfigError represents a configuration validation error.
type ConfigError struct {
	Field   string
	Message string
}

func (e *ConfigError) Error() string {
	return fmt.Sprintf("%s: %s", e.Field, e.Message)
}

// IsConfigError returns true if the error is a configuration error.
func IsConfigError(err error) bool {
	var configErr *ConfigError
	return errors.As(err, &configErr)
}

// LoadConfigFromMap creates a Config from a map of key-value pairs.
// This is used by the provider registry to create instances from
// configuration that was already parsed from environment variables.
//
// Required keys: URL, TOKEN, ZONE
// Optional keys: TTL (defaults to 300)
func LoadConfigFromMap(instanceName string, configMap map[string]string) (*Config, error) {
	config := &Config{
		URL:              configMap["URL"],
		Token:            configMap["TOKEN"],
		Zone:             configMap["ZONE"],
		TTL:              DefaultTTL,
		AutoHTTPSRecords: true, // Enabled by default for Technitium
	}

	// Parse optional TTL
	if ttlStr, ok := configMap["TTL"]; ok && ttlStr != "" {
		ttl, err := strconv.Atoi(ttlStr)
		if err != nil {
			return nil, fmt.Errorf("invalid TTL value %q: %w", ttlStr, err)
		}
		config.TTL = ttl
	}

	// Parse optional AutoHTTPSRecords
	// Default is true for Technitium; only override if explicitly set
	autoHTTPS, err := settings.AutoHTTPSRecords.ReadStrict(settings.AutoHTTPSRecords.Name, configMap[settings.AutoHTTPSRecords.Name], config.AutoHTTPSRecords)
	if err != nil {
		return nil, fmt.Errorf("configuration for %s: %w", instanceName, err)
	}
	config.AutoHTTPSRecords = autoHTTPS

	// Parse optional AutoHTTPSALPN (default: "h2")
	config.AutoHTTPSALPN = DefaultHTTPSALPN
	if alpn, ok := configMap["AUTO_HTTPS_ALPN"]; ok && alpn != "" {
		config.AutoHTTPSALPN = alpn
	}

	config.DNSUpdateServer = configMap["DNSUPDATE_SERVER"]
	config.TSIGKeyName = configMap["DNSUPDATE_TSIG_KEY_NAME"]
	config.TSIGSecret = configMap["DNSUPDATE_TSIG_SECRET"]
	config.TSIGAlgorithm = configMap["DNSUPDATE_TSIG_ALGORITHM"]
	autoProvision, err := settings.DNSUpdateAutoProvision.ReadStrict(
		settings.DNSUpdateAutoProvision.EnvName(envPrefix(instanceName)),
		configMap["DNSUPDATE_AUTOPROVISION"], settings.DNSUpdateAutoProvision.Default)
	if err != nil {
		return nil, fmt.Errorf("configuration for %s: %w", instanceName, err)
	}
	config.DisableAutoProvision = !autoProvision

	if err := config.Validate(); err != nil {
		return nil, fmt.Errorf("configuration for %s: %w", instanceName, err)
	}

	return config, nil
}

// dnsUpdateAddress returns the host:port that receives signed updates: the
// configured server, or the host of the API URL on the DNS port.
func (c *Config) dnsUpdateAddress() (string, error) {
	if c.DNSUpdateServer != "" {
		return withDefaultPort(c.DNSUpdateServer), nil
	}
	parsed, err := url.Parse(c.URL)
	if err != nil || parsed.Hostname() == "" {
		return "", errors.New("cannot derive the DNS update server from URL; set DNSUPDATE_SERVER")
	}
	return net.JoinHostPort(parsed.Hostname(), DefaultDNSPort), nil
}

// withDefaultPort adds DefaultDNSPort to a host that names none.
func withDefaultPort(server string) string {
	if _, _, err := net.SplitHostPort(server); err == nil {
		return server
	}
	return net.JoinHostPort(strings.Trim(server, "[]"), DefaultDNSPort)
}

// tsigKeyName returns the key name as Technitium lists it: lower case, without
// a trailing dot. Without a configured name it derives one from the instance
// name. Different instance names can normalize to the same key name.
func (c *Config) tsigKeyName(instanceName string) string {
	name := strings.ToLower(strings.TrimSpace(c.TSIGKeyName))
	if name == "" {
		name = "dnsweaver-" + sanitizeLabel(instanceName)
	}
	return strings.TrimRight(name, ".")
}

// sanitizeLabel reduces an instance name to characters valid in a DNS label.
func sanitizeLabel(name string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(name) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	label := strings.Trim(b.String(), "-")
	if label == "" {
		label = "instance"
	}
	const maxLabel = 63 - len("dnsweaver-")
	return label[:min(len(label), maxLabel)]
}
