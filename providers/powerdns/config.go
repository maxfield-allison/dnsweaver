// Package powerdns implements the dnsweaver provider interface for the
// PowerDNS Authoritative Server HTTP API (/api/v1, X-API-Key auth).
package powerdns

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
)

// DefaultTTL is the fallback TTL for created records when neither the record
// nor the instance specifies one.
const DefaultTTL = 300

// DefaultServerID is the PowerDNS server id segment used when SERVER_ID is
// unset. "localhost" is correct for typical single-server installs.
const DefaultServerID = "localhost"

// DefaultDNSPort is the DNS port used for signed updates when the DNS update
// server is not set or names no port.
const DefaultDNSPort = "53"

// DefaultTSIGAlgorithm is the algorithm of a TSIG key that dnsweaver creates.
const DefaultTSIGAlgorithm = "hmac-sha256"

// Config holds PowerDNS-specific configuration.
//
// The HTTP API settings (URL, APIKey, Zone, ServerID) read the zone and, when
// auto-provisioning is on, set up the update key. Every record write goes out as
// a TSIG-signed DNS UPDATE to the DNS update server, which must be the primary
// that serves the zone.
type Config struct {
	URL      string // Base URL, e.g. http://ns1.example.com:8081 (no /api/v1)
	APIKey   string // X-API-Key value
	Zone     string // Zone name, e.g. example.com
	ServerID string // PowerDNS server id (defaults to DefaultServerID)
	TTL      int    // Fallback TTL for created records

	// DNSUpdateServer is the host:port that receives DNS UPDATE over TCP.
	// Empty means the host of URL on DefaultDNSPort.
	DNSUpdateServer string
	// TSIGKeyName names the key that signs updates. Empty means a name derived
	// from the instance name.
	TSIGKeyName string
	// TSIGSecret is the base64 secret of that key. Empty with auto-provisioning
	// on means dnsweaver reads the key from PowerDNS, creating it when it is
	// missing; empty with auto-provisioning off is a startup error.
	TSIGSecret string
	// TSIGAlgorithm is the algorithm of a key dnsweaver creates. Empty means
	// DefaultTSIGAlgorithm.
	TSIGAlgorithm string
	// DisableAutoProvision stops dnsweaver from creating the TSIG key and
	// setting the zone's update metadata through the HTTP API. The zero value
	// leaves auto-provisioning on.
	DisableAutoProvision bool
}

// Validate checks that all required configuration is present.
func (c *Config) Validate() error {
	var errs []string
	if c.URL == "" {
		errs = append(errs, "URL is required")
	}
	if c.APIKey == "" {
		errs = append(errs, "API_KEY is required")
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
		return fmt.Errorf("powerdns config validation failed: %s", strings.Join(errs, "; "))
	}
	return nil
}

// LoadConfigFromMap creates a Config from a configuration map supplied by the
// provider registry. Supported keys: URL, API_KEY, ZONE (required);
// SERVER_ID, TTL (optional). The _FILE secret resolution for API_KEY happens
// upstream in internal/config before the map reaches here.
func LoadConfigFromMap(instanceName string, config map[string]string) (*Config, error) {
	cfg := &Config{
		URL:      strings.TrimRight(config["URL"], "/"),
		APIKey:   config["API_KEY"],
		Zone:     config["ZONE"],
		ServerID: config["SERVER_ID"],
		TTL:      DefaultTTL,
	}
	if cfg.ServerID == "" {
		cfg.ServerID = DefaultServerID
	}
	if ttlStr := config["TTL"]; ttlStr != "" {
		ttl, err := strconv.Atoi(ttlStr)
		if err != nil {
			return nil, fmt.Errorf("invalid TTL value %q: %w", ttlStr, err)
		}
		cfg.TTL = ttl
	}
	cfg.DNSUpdateServer = config["DNSUPDATE_SERVER"]
	cfg.TSIGKeyName = config["DNSUPDATE_TSIG_KEY_NAME"]
	cfg.TSIGSecret = config["DNSUPDATE_TSIG_SECRET"]
	cfg.TSIGAlgorithm = config["DNSUPDATE_TSIG_ALGORITHM"]
	auto, err := settings.DNSUpdateAutoProvision.ReadStrict(
		settings.DNSUpdateAutoProvision.EnvName(envPrefix(instanceName)),
		config["DNSUPDATE_AUTOPROVISION"], settings.DNSUpdateAutoProvision.Default)
	if err != nil {
		return nil, fmt.Errorf("configuration for %s: %w", instanceName, err)
	}
	cfg.DisableAutoProvision = !auto
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("configuration for %s: %w", instanceName, err)
	}
	return cfg, nil
}

// LoadConfig loads PowerDNS configuration from environment variables.
// Pattern: DNSWEAVER_{INSTANCE_NAME}_{SETTING}. API_KEY supports the _FILE
// suffix (Docker/Kubernetes secrets).
func LoadConfig(instanceName string) (*Config, error) {
	prefix := envPrefix(instanceName)
	cfg := &Config{
		URL:      strings.TrimRight(getEnv(prefix+"URL"), "/"),
		APIKey:   getEnvOrFile(prefix+"API_KEY", prefix+"API_KEY_FILE"),
		Zone:     getEnv(prefix + "ZONE"),
		ServerID: getEnv(prefix + "SERVER_ID"),
		TTL:      DefaultTTL,
	}
	if cfg.ServerID == "" {
		cfg.ServerID = DefaultServerID
	}
	if ttlStr := getEnv(prefix + "TTL"); ttlStr != "" {
		ttl, err := strconv.Atoi(ttlStr)
		if err != nil {
			return nil, fmt.Errorf("invalid TTL value %q: %w", ttlStr, err)
		}
		cfg.TTL = ttl
	}
	cfg.DNSUpdateServer = getEnv(prefix + "DNSUPDATE_SERVER")
	cfg.TSIGKeyName = getEnv(prefix + "DNSUPDATE_TSIG_KEY_NAME")
	cfg.TSIGSecret = getEnvOrFile(prefix+"DNSUPDATE_TSIG_SECRET", prefix+"DNSUPDATE_TSIG_SECRET_FILE")
	cfg.TSIGAlgorithm = getEnv(prefix + "DNSUPDATE_TSIG_ALGORITHM")
	auto, err := settings.DNSUpdateAutoProvision.ReadStrict(
		settings.DNSUpdateAutoProvision.EnvName(prefix),
		getEnv(settings.DNSUpdateAutoProvision.EnvName(prefix)), settings.DNSUpdateAutoProvision.Default)
	if err != nil {
		return nil, fmt.Errorf("configuration for %s: %w", instanceName, err)
	}
	cfg.DisableAutoProvision = !auto
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("configuration for %s: %w", instanceName, err)
	}
	return cfg, nil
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

// tsigKeyName returns the configured key name as PowerDNS spells it in zone
// metadata and on the wire: lower case with one trailing dot. Without a
// configured name it derives one from the instance name. Different instance
// names can normalize to the same key name.
func (c *Config) tsigKeyName(instanceName string) string {
	name := strings.ToLower(strings.TrimSpace(c.TSIGKeyName))
	if name == "" {
		name = "dnsweaver-" + sanitizeLabel(instanceName)
	}
	return strings.TrimRight(name, ".") + "."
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

// envPrefix converts an instance name to its env var prefix.
// Example: "my-pdns" -> "DNSWEAVER_MY_PDNS_".
func envPrefix(instanceName string) string {
	normalized := strings.ToUpper(instanceName)
	normalized = strings.ReplaceAll(normalized, "-", "_")
	return "DNSWEAVER_" + normalized + "_"
}

func getEnv(key string) string { return os.Getenv(key) }

// getEnvOrFile reads directKey, or the contents of the file named by fileKey
// (Docker secrets pattern). The file takes precedence; its contents are
// whitespace-trimmed.
func getEnvOrFile(directKey, fileKey string) string {
	if filePath := os.Getenv(fileKey); filePath != "" {
		if content, err := os.ReadFile(filePath); err == nil {
			return strings.TrimSpace(string(content))
		}
	}
	return os.Getenv(directKey)
}
