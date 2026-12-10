package config

import (
	"fmt"
	"log/slog"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/maxfield-allison/dnsweaver/internal/settings"
)

// Global configuration defaults.
const (
	DefaultLogLevel             = "info"
	DefaultLogFormat            = "json"
	DefaultLogMaxSize           = 100  // megabytes
	DefaultLogMaxBackups        = 5    // number of old log files to keep
	DefaultLogMaxAge            = 30   // days to retain old logs
	DefaultLogCompress          = true // compress rotated log files
	DefaultDryRun               = false
	DefaultCleanupOrphans       = true
	DefaultCleanupOnStop        = true
	DefaultOwnershipTracking    = true
	DefaultOwnershipStorage     = "legacy"
	DefaultAdoptExisting        = false
	DefaultTTL                  = 300
	DefaultReconcileInterval    = 60 * time.Second
	DefaultShutdownTimeout      = 30 * time.Second
	DefaultHealthPort           = 8080
	DefaultHealthAddress        = "127.0.0.1"
	DefaultHealthAllowNetwork   = false
	DefaultHealthTimeout        = 5 * time.Second
	DefaultHealthInterval       = 30 * time.Second
	DefaultDockerHost           = "unix:///var/run/docker.sock"
	DefaultDockerMode           = "auto"
	DefaultDockerConnectTimeout = 30 * time.Second
	DefaultSource               = "traefik"
	DefaultInstanceID           = ""
	DefaultPlatform             = "docker"
)

// InstanceID validation constraints.
const (
	MaxInstanceIDLength = 63 // DNS label safe
)

// GlobalConfig holds application-wide settings.
// These are parsed from DNSWEAVER_* environment variables.
type GlobalConfig struct {
	// Logging configuration
	LogLevel      string // debug, info, warn, error
	LogFormat     string // json, text
	LogFile       string // Path to log file; empty means stdout only
	LogMaxSize    int    // Max size in MB before rotation
	LogMaxBackups int    // Number of old log files to keep
	LogMaxAge     int    // Days to retain old log files
	LogCompress   bool   // Compress rotated log files with gzip

	// Behavior
	DryRun             bool          // If true, don't make actual DNS changes
	CleanupOrphans     bool          // If true, delete DNS records for removed workloads
	CleanupOnStop      bool          // If true, delete DNS records when containers stop; if false, only when removed
	OwnershipTracking  bool          // If true, use TXT records to track record ownership
	OwnershipStorage   string        // compact DNS pages or legacy per-member TXT
	AdoptExisting      bool          // If true, adopt existing DNS records by creating ownership TXT records
	DefaultTTL         int           // Default TTL for records if not specified per-provider
	ReconcileInterval  time.Duration // How often to reconcile DNS records
	ShutdownTimeout    time.Duration // Max time to wait for in-flight operations during shutdown
	HealthPort         int           // Port for health/metrics endpoints
	HealthAddress      string        // IP address for the management listener
	HealthAllowNetwork bool          // Explicit opt-in for non-loopback management binding
	HealthTimeout      time.Duration // Per-component timeout for each readiness check
	HealthInterval     time.Duration // How often readiness checks run in the background

	// healthTimingFileInvalid records that server.timeout or server.interval
	// in the YAML file was unusable and fell back to its default.
	healthTimingFileInvalid bool

	// Platform selection
	Platform string // docker, kubernetes, both

	// Docker connection
	DockerHost           string        // Docker socket path or TCP URL
	DockerMode           string        // auto, swarm, standalone
	DockerConnectTimeout time.Duration // Max time to keep retrying the initial Docker connect before failing hard; 0 = fail immediately

	// Kubernetes settings
	K8sKubeconfig        string // Path to kubeconfig file; empty = in-cluster
	K8sNamespaces        string // Comma-separated namespace list; empty = all
	K8sWatchIngress      bool   // Watch networking.k8s.io/v1 Ingress resources
	K8sWatchIngressRoute bool   // Watch traefik.io/v1alpha1 IngressRoute CRDs
	K8sWatchHTTPRoute    bool   // Watch gateway.networking.k8s.io/v1 HTTPRoute CRDs
	K8sWatchServices     bool   // Watch v1 Service resources (opt-in, can be noisy)
	K8sLabelSelector     string // Label selector for filtering resources
	K8sAnnotationFilter  string // Annotation key=value filter

	// Source
	Source string // traefik, labels, or custom source name

	// Proxmox VE settings
	ProxmoxURL                string   // PVE API base URL (e.g., https://pve-00:8006)
	ProxmoxTokenID            string   // PVE API token ID (e.g., user@pam!dnsweaver)
	ProxmoxTokenSecret        string   // PVE API token secret (UUID); supports _FILE suffix
	ProxmoxNodeFilter         string   // Optional: limit to a specific node (empty = all nodes)
	ProxmoxTagFilter          string   // Optional: prefix match on PVE tags to filter workloads
	ProxmoxStateFilter        string   // Filter by PVE resource status (default: "running")
	ProxmoxDomainSuffix       string   // Domain suffix to append to VM names (e.g., "home.example.com")
	ProxmoxHostnameTagPrefix  string   // Optional: tag prefix for hostname override tags (e.g. "dnsweaver")
	ProxmoxInterfaceTagPrefix string   // Optional: tag prefix for interface selection tags (e.g. "dnsweaver")
	ProxmoxAllowedInterfaces  []string // Optional allow-list of guest interface names for IP resolution
	ProxmoxTargetMode         string   // Target resolution mode: "guest-ip" (default) or "instance"
	ProxmoxIPVersion          string   // Address families to resolve: "ipv4" (default), "ipv6", or "dual"

	// Unified PVE TLS configuration (v1.5+). Populated from DNSWEAVER_PROXMOX_TLS_*
	// env vars and consumed by internal/proxmox via httputil.TLSConfig.
	ProxmoxTLSCAFile     string
	ProxmoxTLSCertFile   string
	ProxmoxTLSKeyFile    string
	ProxmoxTLSServerName string
	ProxmoxTLSSkipVerify bool
	ProxmoxTLSMinVersion string

	// Caddy admin API source settings
	CaddyAPIURL string // Caddy admin API base URL or unix:// socket for the caddy-api source (e.g., http://localhost:2019)

	// Incus settings
	IncusURL          string   // Remote Incus API base URL (e.g., https://incus.example.com:8443)
	IncusSocketPath   string   // Local Incus Unix socket path (e.g., /var/lib/incus/unix.socket)
	IncusProject      string   // Incus project to query (default: "default")
	IncusProjects     []string // Explicit list of Incus projects to watch (DNSWEAVER_INCUS_PROJECTS)
	IncusAllProjects  bool     // Watch all projects via all-projects=true (DNSWEAVER_INCUS_ALL_PROJECTS)
	IncusStateFilter  string   // Filter by instance status (default: "running")
	IncusDomainSuffix string   // Domain suffix to append to instance names (e.g., "home.example.com")
	IncusTargetMode   string   // Target resolution mode: "guest-ip" (default) or "instance"

	// Unified Incus TLS configuration for remote HTTPS endpoints. Populated from
	// DNSWEAVER_INCUS_TLS_* env vars and consumed by internal/incus via httputil.TLSConfig.
	// Incus remote authentication uses a TLS client certificate/key pair.
	IncusTLSCAFile     string
	IncusTLSCertFile   string
	IncusTLSKeyFile    string
	IncusTLSServerName string
	IncusTLSSkipVerify bool
	IncusTLSPinSHA256  string
	IncusTLSMinVersion string

	// Incus trust-token enrollment (#134). When IncusTrustToken is set and no
	// persisted certificate exists in IncusCertStore, dnsweaver generates a
	// client keypair, registers it with the token, and persists it to the
	// cert store for reuse.
	IncusTrustToken string
	IncusCertStore  string

	// Multi-instance coordination
	InstanceID string // Unique identifier for this dnsweaver instance (for shared zone management)

	// SettingFindings lists the boolean values from the environment that
	// dnsweaver 4.0 will read differently or refuse. Startup logs one warning
	// for each.
	SettingFindings []settings.Finding
}

// normalizePlatform lowercases the platform value and maps recognized aliases
// to their canonical form. "standalone" is an alias for "none" — both mean
// "create no container-runtime client" so dnsweaver can run as a bare binary
// on a host, VM, or LXC using only non-container sources (Proxmox, file
// discovery). Unknown values are returned lowercased for the caller to reject.
func normalizePlatform(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "standalone":
		return "none"
	default:
		return strings.ToLower(strings.TrimSpace(v))
	}
}

// loadGlobalConfig loads global configuration from environment variables.
// Returns a list of validation errors (may be empty).
func loadGlobalConfig() (*GlobalConfig, []*ConfigError) {
	return mergeGlobalConfig(nil)
}

// applyGlobalEnv is the single environment parser for both env-only and YAML
// configurations. Unset variables retain the supplied file values or defaults.
func applyGlobalEnv(cfg *GlobalConfig) []*ConfigError {
	var errs []*ConfigError

	// readBool resolves a boolean setting from its variable. An unset or empty
	// variable returns current. Values that dnsweaver 4.0 will read differently
	// are collected as findings; values the setting rejects are config errors.
	var findings []settings.Finding
	readBool := func(spec *settings.Spec, raw string, current bool) bool {
		if f := spec.Audit(spec.Name, raw, current); f != nil {
			findings = append(findings, *f)
		}
		value, err := boolSetting(spec, spec.Name, raw, current)
		if err != nil {
			errs = append(errs, err)
		}
		return value
	}
	setBool := func(dst *bool, spec *settings.Spec) {
		*dst = readBool(spec, getEnv(spec.Name), *dst)
	}
	for key, dst := range map[string]*string{
		"DNSWEAVER_LOG_LEVEL":   &cfg.LogLevel,
		"DNSWEAVER_LOG_FORMAT":  &cfg.LogFormat,
		"DNSWEAVER_LOG_FILE":    &cfg.LogFile,
		"DNSWEAVER_DOCKER_HOST": &cfg.DockerHost,
		"DNSWEAVER_DOCKER_MODE": &cfg.DockerMode,
		"DNSWEAVER_PLATFORM":    &cfg.Platform,
	} {
		if value := getEnv(key); value != "" {
			*dst = value
		}
	}

	// Apply defaults for empty values
	if cfg.LogLevel == "" {
		cfg.LogLevel = DefaultLogLevel
	}
	if cfg.LogFormat == "" {
		cfg.LogFormat = DefaultLogFormat
	}
	if cfg.DockerHost == "" {
		cfg.DockerHost = defaultDockerHost()
	}
	if cfg.DockerMode == "" {
		cfg.DockerMode = DefaultDockerMode
	}
	if cfg.Source == "" {
		cfg.Source = DefaultSource // Deprecated field; prefer DNSWEAVER_SOURCES
	}

	// Platform defaults and validation
	if cfg.Platform == "" {
		cfg.Platform = DefaultPlatform
	}
	cfg.Platform = normalizePlatform(cfg.Platform)
	switch cfg.Platform {
	case "docker", "kubernetes", "both", "none":
		// Valid
	default:
		errs = append(errs, configErrFull("DNSWEAVER_PLATFORM", fmt.Sprintf("invalid value %q", cfg.Platform), "Must be one of: docker, kubernetes, both, none", "DNSWEAVER_PLATFORM=docker"))
	}

	// Validate log level
	cfg.LogLevel = strings.ToLower(cfg.LogLevel)
	switch cfg.LogLevel {
	case "debug", "info", "warn", "error":
		// Valid
	default:
		errs = append(errs, configErrFull("DNSWEAVER_LOG_LEVEL", fmt.Sprintf("invalid value %q", cfg.LogLevel), "Must be one of: debug, info, warn, error", "DNSWEAVER_LOG_LEVEL=info"))
	}

	// Validate log format
	cfg.LogFormat = strings.ToLower(cfg.LogFormat)
	switch cfg.LogFormat {
	case "json", "text":
		// Valid
	default:
		errs = append(errs, configErrFull("DNSWEAVER_LOG_FORMAT", fmt.Sprintf("invalid value %q", cfg.LogFormat), "Must be one of: json, text", "DNSWEAVER_LOG_FORMAT=json"))
	}

	// Parse log rotation settings (only relevant when LogFile is set)
	if maxSizeStr := getEnv("DNSWEAVER_LOG_MAX_SIZE"); maxSizeStr != "" {
		maxSize, err := strconv.Atoi(maxSizeStr)
		if err != nil {
			errs = append(errs, configErrFull("DNSWEAVER_LOG_MAX_SIZE", fmt.Sprintf("invalid integer %q", maxSizeStr), "Must be a positive integer representing megabytes", "DNSWEAVER_LOG_MAX_SIZE=100"))
		} else if maxSize < 1 {
			errs = append(errs, configErrFull("DNSWEAVER_LOG_MAX_SIZE", "must be at least 1 (MB)", "Minimum log file size is 1 MB", "DNSWEAVER_LOG_MAX_SIZE=100"))
		} else {
			cfg.LogMaxSize = maxSize
		}
	}

	if maxBackupsStr := getEnv("DNSWEAVER_LOG_MAX_BACKUPS"); maxBackupsStr != "" {
		maxBackups, err := strconv.Atoi(maxBackupsStr)
		if err != nil {
			errs = append(errs, configErrFull("DNSWEAVER_LOG_MAX_BACKUPS", fmt.Sprintf("invalid integer %q", maxBackupsStr), "Must be a non-negative integer", "DNSWEAVER_LOG_MAX_BACKUPS=5"))
		} else if maxBackups < 0 {
			errs = append(errs, configErrFull("DNSWEAVER_LOG_MAX_BACKUPS", "must be non-negative", "Use 0 to keep all old log files", "DNSWEAVER_LOG_MAX_BACKUPS=5"))
		} else {
			cfg.LogMaxBackups = maxBackups
		}
	}

	if maxAgeStr := getEnv("DNSWEAVER_LOG_MAX_AGE"); maxAgeStr != "" {
		maxAge, err := strconv.Atoi(maxAgeStr)
		if err != nil {
			errs = append(errs, configErrFull("DNSWEAVER_LOG_MAX_AGE", fmt.Sprintf("invalid integer %q", maxAgeStr), "Must be a non-negative integer (days)", "DNSWEAVER_LOG_MAX_AGE=30"))
		} else if maxAge < 0 {
			errs = append(errs, configErrFull("DNSWEAVER_LOG_MAX_AGE", "must be non-negative", "Use 0 to keep old log files indefinitely", "DNSWEAVER_LOG_MAX_AGE=30"))
		} else {
			cfg.LogMaxAge = maxAge
		}
	}

	setBool(&cfg.LogCompress, settings.LogCompress)

	// Validate Docker mode
	cfg.DockerMode = strings.ToLower(cfg.DockerMode)
	switch cfg.DockerMode {
	case "auto", "swarm", "standalone":
		// Valid
	default:
		errs = append(errs, configErrFull("DNSWEAVER_DOCKER_MODE", fmt.Sprintf("invalid value %q", cfg.DockerMode), "Must be one of: auto, swarm, standalone", "DNSWEAVER_DOCKER_MODE=auto"))
	}

	// Parse DRY_RUN
	setBool(&cfg.DryRun, settings.DryRun)

	// Parse CLEANUP_ORPHANS
	setBool(&cfg.CleanupOrphans, settings.CleanupOrphans)

	// Parse CLEANUP_ON_STOP
	setBool(&cfg.CleanupOnStop, settings.CleanupOnStop)

	// Parse OWNERSHIP_TRACKING
	setBool(&cfg.OwnershipTracking, settings.OwnershipTracking)

	if value := getEnv("DNSWEAVER_OWNERSHIP_STORAGE"); value != "" {
		cfg.OwnershipStorage = value
	}
	if cfg.OwnershipStorage == "" {
		cfg.OwnershipStorage = DefaultOwnershipStorage
	}
	if cfg.OwnershipStorage != "compact" && cfg.OwnershipStorage != "legacy" {
		errs = append(errs, configErr("DNSWEAVER_OWNERSHIP_STORAGE", "must be compact or legacy"))
	}

	// Parse ADOPT_EXISTING
	setBool(&cfg.AdoptExisting, settings.AdoptExisting)

	// Parse DEFAULT_TTL
	if ttlStr := getEnv("DNSWEAVER_DEFAULT_TTL"); ttlStr != "" {
		ttl, err := strconv.Atoi(ttlStr)
		if err != nil {
			errs = append(errs, configErrFull("DNSWEAVER_DEFAULT_TTL", fmt.Sprintf("invalid integer %q", ttlStr), "Must be a positive integer (seconds)", "DNSWEAVER_DEFAULT_TTL=300"))
		} else if ttl < 1 {
			errs = append(errs, configErrFull("DNSWEAVER_DEFAULT_TTL", "must be at least 1", "TTL is in seconds; typical values are 60-3600", "DNSWEAVER_DEFAULT_TTL=300"))
		} else {
			cfg.DefaultTTL = ttl
		}
	}

	// Parse RECONCILE_INTERVAL (supports Go duration format: 60s, 5m, etc.)
	if intervalStr := getEnv("DNSWEAVER_RECONCILE_INTERVAL"); intervalStr != "" {
		interval, err := time.ParseDuration(intervalStr)
		if err != nil {
			errs = append(errs, configErrFull("DNSWEAVER_RECONCILE_INTERVAL", fmt.Sprintf("invalid duration %q", intervalStr), "Use Go duration format: 60s, 5m, 1h", "DNSWEAVER_RECONCILE_INTERVAL=60s"))
		} else if interval < time.Second {
			errs = append(errs, configErrFull("DNSWEAVER_RECONCILE_INTERVAL", "must be at least 1s", "Shorter intervals cause excessive API calls", "DNSWEAVER_RECONCILE_INTERVAL=60s"))
		} else {
			cfg.ReconcileInterval = interval
		}
	}

	// Parse SHUTDOWN_TIMEOUT (supports Go duration format: 30s, 1m, etc.)
	if timeoutStr := getEnv("DNSWEAVER_SHUTDOWN_TIMEOUT"); timeoutStr != "" {
		timeout, err := time.ParseDuration(timeoutStr)
		if err != nil {
			errs = append(errs, configErrFull("DNSWEAVER_SHUTDOWN_TIMEOUT", fmt.Sprintf("invalid duration %q", timeoutStr), "Use Go duration format: 30s, 1m, 2m", "DNSWEAVER_SHUTDOWN_TIMEOUT=30s"))
		} else if timeout < time.Second {
			errs = append(errs, configErrFull("DNSWEAVER_SHUTDOWN_TIMEOUT", "must be at least 1s", "Allow enough time for in-flight DNS updates to complete", "DNSWEAVER_SHUTDOWN_TIMEOUT=30s"))
		} else {
			cfg.ShutdownTimeout = timeout
		}
	}

	// Parse DOCKER_CONNECT_TIMEOUT (supports Go duration format: 30s, 1m, etc.)
	// This bounds how long dnsweaver retries the initial Docker connection before
	// failing hard. A value of 0 disables retrying (fail immediately on the first
	// error) for operators who want strict fail-fast behavior. It exists so a
	// label-driven socket proxy (which only authorizes dnsweaver a few seconds
	// after its container starts) doesn't lose a startup race (#125).
	if timeoutStr := getEnv("DNSWEAVER_DOCKER_CONNECT_TIMEOUT"); timeoutStr != "" {
		timeout, err := time.ParseDuration(timeoutStr)
		if err != nil {
			errs = append(errs, configErrFull("DNSWEAVER_DOCKER_CONNECT_TIMEOUT", fmt.Sprintf("invalid duration %q", timeoutStr), "Use Go duration format: 30s, 1m; 0 to fail immediately", "DNSWEAVER_DOCKER_CONNECT_TIMEOUT=30s"))
		} else if timeout < 0 {
			errs = append(errs, configErrFull("DNSWEAVER_DOCKER_CONNECT_TIMEOUT", "must not be negative", "Use 0 to fail immediately, or a positive duration to retry", "DNSWEAVER_DOCKER_CONNECT_TIMEOUT=30s"))
		} else {
			cfg.DockerConnectTimeout = timeout
		}
	}

	// Parse HEALTH_PORT
	var healthPortErr *ConfigError
	var healthTimingErrs []*ConfigError
	cfg.HealthPort, healthPortErr = healthPortFromEnvironment(cfg.HealthPort)
	if healthPortErr != nil {
		errs = append(errs, healthPortErr)
	}
	healthAddress, healthAllowNetwork, healthListenerErrs := healthListenerFromEnvironment(cfg.HealthAddress, cfg.HealthAllowNetwork)
	cfg.HealthAddress = healthAddress
	cfg.HealthAllowNetwork = healthAllowNetwork
	errs = append(errs, healthListenerErrs...)
	// A bad YAML value already has its own error. Compare the pair only when
	// the environment supplies both values or the file value was usable.
	comparePair := !cfg.healthTimingFileInvalid ||
		(getEnv("DNSWEAVER_HEALTH_TIMEOUT") != "" && getEnv("DNSWEAVER_HEALTH_INTERVAL") != "")
	cfg.HealthTimeout, cfg.HealthInterval, healthTimingErrs = healthTimingFromEnvironmentChecked(cfg.HealthTimeout, cfg.HealthInterval, comparePair)
	errs = append(errs, healthTimingErrs...)

	// Parse INSTANCE_ID
	if instanceID := getEnv("DNSWEAVER_INSTANCE_ID"); instanceID != "" {
		if err := validateInstanceID(instanceID); err != nil {
			errs = append(errs, configErrFull("DNSWEAVER_INSTANCE_ID", err.Error(), "Must be 1-63 alphanumeric characters with hyphens, underscores, or dots", "DNSWEAVER_INSTANCE_ID=prod-01"))
		} else {
			cfg.InstanceID = instanceID
		}
	}

	// Parse Kubernetes settings (only relevant when platform includes kubernetes)
	if value := getEnv("DNSWEAVER_K8S_KUBECONFIG"); value != "" {
		cfg.K8sKubeconfig = value
	}
	if value := getEnv("DNSWEAVER_K8S_NAMESPACES"); value != "" {
		cfg.K8sNamespaces = value
	}
	if value := getEnv("DNSWEAVER_K8S_LABEL_SELECTOR"); value != "" {
		cfg.K8sLabelSelector = value
	}
	if value := getEnv("DNSWEAVER_K8S_ANNOTATION_FILTER"); value != "" {
		cfg.K8sAnnotationFilter = value
	}

	// K8s boolean settings with defaults matching kubernetes.DefaultConfig()
	setBool(&cfg.K8sWatchIngress, settings.K8sWatchIngress)
	setBool(&cfg.K8sWatchIngressRoute, settings.K8sWatchIngressRoute)
	setBool(&cfg.K8sWatchHTTPRoute, settings.K8sWatchHTTPRoute)
	setBool(&cfg.K8sWatchServices, settings.K8sWatchServices)

	// Proxmox VE settings
	cfg.ProxmoxURL = getEnv("DNSWEAVER_PROXMOX_URL")
	cfg.ProxmoxTokenID = getEnv("DNSWEAVER_PROXMOX_TOKEN_ID")
	var proxmoxSecretErr error
	cfg.ProxmoxTokenSecret, _, proxmoxSecretErr = readEnvOrFile("DNSWEAVER_PROXMOX_TOKEN_SECRET", "DNSWEAVER_PROXMOX_TOKEN_SECRET_FILE")
	if proxmoxSecretErr != nil {
		errs = append(errs, configErrHelp("DNSWEAVER_PROXMOX_TOKEN_SECRET_FILE", proxmoxSecretErr.Error(), "Ensure the configured secret file exists and is readable by the dnsweaver process"))
	}
	cfg.ProxmoxNodeFilter = getEnv("DNSWEAVER_PROXMOX_NODE_FILTER")
	cfg.ProxmoxTagFilter = getEnv("DNSWEAVER_PROXMOX_TAG_FILTER")
	cfg.ProxmoxStateFilter = getEnv("DNSWEAVER_PROXMOX_STATE_FILTER")
	cfg.ProxmoxDomainSuffix = getEnv("DNSWEAVER_PROXMOX_DOMAIN_SUFFIX")
	cfg.ProxmoxHostnameTagPrefix = getEnv("DNSWEAVER_PROXMOX_HOSTNAME_TAG_PREFIX")
	cfg.ProxmoxInterfaceTagPrefix = getEnv("DNSWEAVER_PROXMOX_INTERFACE_TAG_PREFIX")
	cfg.ProxmoxAllowedInterfaces = splitPatterns(getEnv("DNSWEAVER_PROXMOX_ALLOWED_INTERFACES"))
	cfg.ProxmoxTargetMode = getEnv("DNSWEAVER_PROXMOX_TARGET_MODE")
	if cfg.ProxmoxTargetMode != "" {
		switch strings.ToLower(strings.TrimSpace(cfg.ProxmoxTargetMode)) {
		case "guest-ip", "instance":
			// valid
		default:
			errs = append(errs, configErrFull(
				"DNSWEAVER_PROXMOX_TARGET_MODE",
				fmt.Sprintf("invalid value %q", cfg.ProxmoxTargetMode),
				"Must be one of: guest-ip (default, A record per guest IP), instance (defer to instance TARGET/RECORD_TYPE)",
				"DNSWEAVER_PROXMOX_TARGET_MODE=instance",
			))
		}
	}
	cfg.ProxmoxIPVersion = getEnv("DNSWEAVER_PROXMOX_IP_VERSION")
	if cfg.ProxmoxIPVersion != "" {
		switch strings.ToLower(strings.TrimSpace(cfg.ProxmoxIPVersion)) {
		case "ipv4", "4", "v4", "ipv6", "6", "v6", "dual", "both", "dualstack", "dual-stack":
			// valid
		default:
			errs = append(errs, configErrFull(
				"DNSWEAVER_PROXMOX_IP_VERSION",
				fmt.Sprintf("invalid value %q", cfg.ProxmoxIPVersion),
				"Must be one of: ipv4 (default, A records), ipv6 (AAAA records), dual (both)",
				"DNSWEAVER_PROXMOX_IP_VERSION=dual",
			))
		}
	}

	// Unified PVE TLS env vars (v1.5+). The legacy DNSWEAVER_PROXMOX_VERIFY_TLS
	// is honored as a back-compat alias (inverted polarity) with a deprecation
	// warning. When both are set, the new TLS_SKIP_VERIFY wins and a conflict
	// warning is emitted. Legacy alias is scheduled for removal in a future
	// major release.
	cfg.ProxmoxTLSCAFile = getEnv("DNSWEAVER_PROXMOX_TLS_CA_FILE")
	cfg.ProxmoxTLSCertFile = getEnv("DNSWEAVER_PROXMOX_TLS_CERT_FILE")
	cfg.ProxmoxTLSKeyFile = getEnv("DNSWEAVER_PROXMOX_TLS_KEY_FILE")
	cfg.ProxmoxTLSServerName = getEnv("DNSWEAVER_PROXMOX_TLS_SERVER_NAME")
	cfg.ProxmoxTLSMinVersion = getEnv("DNSWEAVER_PROXMOX_TLS_MIN_VERSION")

	skipNew, hasNew := os.LookupEnv(settings.ProxmoxTLSSkipVerify.Name)
	verifyLegacy, hasLegacy := os.LookupEnv(settings.ProxmoxVerifyTLS.Name)
	switch {
	case hasNew && hasLegacy:
		slog.Warn("both DNSWEAVER_PROXMOX_VERIFY_TLS (deprecated) and DNSWEAVER_PROXMOX_TLS_SKIP_VERIFY are set; the new TLS_SKIP_VERIFY value wins. Remove VERIFY_TLS — it will be removed in a future major release.")
		cfg.ProxmoxTLSSkipVerify = readBool(settings.ProxmoxTLSSkipVerify, skipNew, false)
	case hasNew:
		cfg.ProxmoxTLSSkipVerify = readBool(settings.ProxmoxTLSSkipVerify, skipNew, false)
	case hasLegacy:
		slog.Warn("DNSWEAVER_PROXMOX_VERIFY_TLS is deprecated; use DNSWEAVER_PROXMOX_TLS_SKIP_VERIFY instead (legacy alias will be removed in a future major release)")
		// Only an explicit false value disables verification.
		cfg.ProxmoxTLSSkipVerify = !readBool(settings.ProxmoxVerifyTLS, verifyLegacy, true)
	}

	// Caddy admin API source settings
	cfg.CaddyAPIURL = getEnv("DNSWEAVER_CADDY_API_URL")

	// Incus settings
	cfg.IncusURL = getEnv("DNSWEAVER_INCUS_URL")
	cfg.IncusSocketPath = getEnv("DNSWEAVER_INCUS_SOCKET_PATH")
	cfg.IncusProject = getEnv("DNSWEAVER_INCUS_PROJECT")
	cfg.IncusProjects = splitCommaList(getEnv("DNSWEAVER_INCUS_PROJECTS"))
	cfg.IncusAllProjects = readBool(settings.IncusAllProjects, getEnv(settings.IncusAllProjects.Name), false)
	cfg.IncusStateFilter = getEnv("DNSWEAVER_INCUS_STATE_FILTER")
	cfg.IncusDomainSuffix = getEnv("DNSWEAVER_INCUS_DOMAIN_SUFFIX")
	cfg.IncusTargetMode = getEnv("DNSWEAVER_INCUS_TARGET_MODE")
	if cfg.IncusTargetMode != "" {
		switch strings.ToLower(strings.TrimSpace(cfg.IncusTargetMode)) {
		case "guest-ip", "instance":
			// valid
		default:
			errs = append(errs, configErrFull(
				"DNSWEAVER_INCUS_TARGET_MODE",
				fmt.Sprintf("invalid value %q", cfg.IncusTargetMode),
				"Must be one of: guest-ip (default, A record per guest IP), instance (defer to instance TARGET/RECORD_TYPE)",
				"DNSWEAVER_INCUS_TARGET_MODE=instance",
			))
		}
	}
	if cfg.IncusURL != "" && cfg.IncusSocketPath != "" {
		errs = append(errs, configErrFull(
			"DNSWEAVER_INCUS_URL",
			"both DNSWEAVER_INCUS_URL and DNSWEAVER_INCUS_SOCKET_PATH are set",
			"Set exactly one: URL for a remote HTTPS endpoint, or SOCKET_PATH for the local Unix socket.",
			"DNSWEAVER_INCUS_SOCKET_PATH=/var/lib/incus/unix.socket",
		))
	}

	// Unified Incus TLS env vars for remote HTTPS endpoints. Remote Incus
	// authentication uses a TLS client certificate/key pair (CERT_FILE/KEY_FILE).
	cfg.IncusTLSCAFile = getEnv("DNSWEAVER_INCUS_TLS_CA_FILE")
	cfg.IncusTLSCertFile = getEnv("DNSWEAVER_INCUS_TLS_CERT_FILE")
	cfg.IncusTLSKeyFile = getEnv("DNSWEAVER_INCUS_TLS_KEY_FILE")
	cfg.IncusTLSServerName = getEnv("DNSWEAVER_INCUS_TLS_SERVER_NAME")
	cfg.IncusTLSMinVersion = getEnv("DNSWEAVER_INCUS_TLS_MIN_VERSION")
	cfg.IncusTLSPinSHA256 = getEnv("DNSWEAVER_INCUS_TLS_PIN_SHA256")
	setBool(&cfg.IncusTLSSkipVerify, settings.IncusTLSSkipVerify)

	// Incus trust-token enrollment (#134).
	cfg.IncusTrustToken = getEnv("DNSWEAVER_INCUS_TRUST_TOKEN")
	cfg.IncusCertStore = getEnv("DNSWEAVER_INCUS_CERT_STORE")

	cfg.SettingFindings = findings
	return errs
}

func healthListenerFromEnvironment(fallbackAddress string, fallbackAllowNetwork bool) (string, bool, []*ConfigError) {
	address := fallbackAddress
	allowNetwork := fallbackAllowNetwork
	var errs []*ConfigError

	if configured := strings.TrimSpace(getEnv("DNSWEAVER_HEALTH_ADDRESS")); configured != "" {
		address = configured
	}
	if configured := getEnv(settings.HealthAllowNetwork.Name); configured != "" {
		parsed, err := settings.HealthAllowNetwork.Read(settings.HealthAllowNetwork.Name, configured, allowNetwork)
		if err != nil {
			errs = append(errs, configErrFull(
				"DNSWEAVER_HEALTH_ALLOW_NETWORK",
				fmt.Sprintf("invalid boolean %q", configured),
				"Use true only when a non-loopback listener is required and network access is separately restricted",
				"DNSWEAVER_HEALTH_ALLOW_NETWORK=false",
			))
		} else {
			allowNetwork = parsed
		}
	}

	if err := validateHealthListener(address, allowNetwork); err != nil {
		errs = append(errs, err)
	}
	return address, allowNetwork, errs
}

func validateHealthListener(address string, allowNetwork bool) *ConfigError {
	ip := net.ParseIP(strings.TrimSpace(address))
	if ip == nil {
		return configErrFull(
			"DNSWEAVER_HEALTH_ADDRESS",
			fmt.Sprintf("must be an IP address without a port, got %q", address),
			"Use 127.0.0.1 or ::1 for local-only access; non-loopback addresses also require DNSWEAVER_HEALTH_ALLOW_NETWORK=true",
			"DNSWEAVER_HEALTH_ADDRESS=127.0.0.1",
		)
	}
	if ip.IsMulticast() {
		return configErrFull(
			"DNSWEAVER_HEALTH_ADDRESS",
			fmt.Sprintf("multicast address %q cannot be used for the management listener", address),
			"Use a loopback, unicast, or wildcard address",
			"DNSWEAVER_HEALTH_ADDRESS=127.0.0.1",
		)
	}
	if !ip.IsLoopback() && !allowNetwork {
		return configErrFull(
			"DNSWEAVER_HEALTH_ALLOW_NETWORK",
			fmt.Sprintf("must be true before binding the management listener to non-loopback address %q", address),
			"Non-loopback management access is not authenticated; restrict it with firewall or network policy controls",
			"DNSWEAVER_HEALTH_ADDRESS=0.0.0.0 DNSWEAVER_HEALTH_ALLOW_NETWORK=true",
		)
	}
	return nil
}

// instanceIDPattern matches valid instance IDs: alphanumeric, hyphens, underscores, dots.
var instanceIDPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]*$`)

// validateInstanceID checks that an instance ID is valid.
// Valid IDs are 1-63 characters, alphanumeric with hyphens, underscores, and dots.
// Must start with an alphanumeric character.
func validateInstanceID(id string) error {
	if id == "" {
		return nil // Empty means single-instance mode (legacy)
	}
	if len(id) > MaxInstanceIDLength {
		return fmt.Errorf("must be at most %d characters, got %d", MaxInstanceIDLength, len(id))
	}
	if !instanceIDPattern.MatchString(id) {
		return fmt.Errorf("invalid format %q (must be alphanumeric, hyphens, underscores, dots; must start with alphanumeric)", id)
	}
	return nil
}

// defaultDockerHost is the standard DOCKER_HOST (e.g. tcp://host:2375) when set,
// else the local socket. It is only a fallback: DNSWEAVER_DOCKER_HOST and an
// explicit YAML docker.host both override it. TLS comes from DOCKER_CERT_PATH
// and DOCKER_TLS_VERIFY via the Docker SDK.
func defaultDockerHost() string {
	if v := getEnv("DOCKER_HOST"); v != "" {
		return v
	}
	return DefaultDockerHost
}
