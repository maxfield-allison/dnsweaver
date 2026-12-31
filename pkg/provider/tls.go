package provider

import (
	"fmt"

	"github.com/maxfield-allison/dnsweaver/internal/settings"
	"github.com/maxfield-allison/dnsweaver/pkg/httputil"
)

// TLS-related keys lifted out of ProviderInstanceConfig.ProviderConfig and
// passed through HTTPConfig.TLS. Centralizing the key names here keeps the
// loader (internal/config) and the registry in sync. The loader writes these
// keys when DNSWEAVER_{NAME}_TLS_* env vars are set; the legacy
// INSECURE_SKIP_VERIFY key is also honored as a back-compat alias for
// TLS_SKIP_VERIFY.
const (
	tlsKeyCAFile     = "TLS_CA_FILE"
	tlsKeyCertFile   = "TLS_CERT_FILE"
	tlsKeyKeyFile    = "TLS_KEY_FILE"
	tlsKeyServerName = "TLS_SERVER_NAME"
	tlsKeySkipVerify = "TLS_SKIP_VERIFY"
	tlsKeyMinVersion = "TLS_MIN_VERSION"

	// TLSLegacyKeySkipVerify is the deprecated alias retained for one release.
	// The loader rewrites it into TLS_SKIP_VERIFY before the map ever reaches
	// the registry, so this constant is exported informationally for callers
	// that need to detect or migrate legacy configs.
	TLSLegacyKeySkipVerify = "INSECURE_SKIP_VERIFY"
)

// extractTLSConfig pulls TLS_* entries out of the per-instance provider
// config map and returns a *httputil.TLSConfig. Returns nil when no TLS
// settings are configured (so the resulting client uses stdlib defaults).
//
// Parsing errors are returned so explicit TLS policy cannot be silently
// weakened. File and keypair validation is performed by Registry before the
// provider factory runs.
func extractTLSConfig(cfgMap map[string]string, instance string) (*httputil.TLSConfig, error) {
	if len(cfgMap) == 0 {
		return nil, nil
	}

	tls := httputil.TLSConfig{
		CAFile:     cfgMap[tlsKeyCAFile],
		CertFile:   cfgMap[tlsKeyCertFile],
		KeyFile:    cfgMap[tlsKeyKeyFile],
		ServerName: cfgMap[tlsKeyServerName],
	}

	spec := settings.TLSSkipVerify
	raw, canonical := cfgMap[tlsKeySkipVerify]
	if !canonical {
		spec = settings.InsecureSkipVerify
		raw = cfgMap[TLSLegacyKeySkipVerify]
	}
	skipVerify, err := spec.ReadStrict(spec.Name, raw, spec.Default)
	if err != nil {
		return nil, fmt.Errorf("TLS configuration for instance %q: %w", instance, err)
	}
	tls.InsecureSkip = skipVerify

	if v, ok := cfgMap[tlsKeyMinVersion]; ok && v != "" {
		parsed, err := httputil.ParseTLSMinVersion(v)
		if err != nil {
			return nil, fmt.Errorf("TLS_MIN_VERSION for instance %q: %w", instance, err)
		}
		tls.MinVersion = parsed
	}

	if tls.IsZero() {
		return nil, nil
	}
	return &tls, nil
}
