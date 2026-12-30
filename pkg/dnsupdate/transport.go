package dnsupdate

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"

	"github.com/maxfield-allison/dnsweaver/internal/settings"
	"github.com/maxfield-allison/dnsweaver/pkg/httputil"
)

const (
	transportTLS   = "tls"
	networkTLS     = "tcp-tls"
	defaultTLSPort = 853
)

// TransportConfig selects one transport for reads and writes. An empty
// Transport preserves the existing UseTCP option and UDP default.
type TransportConfig struct {
	Transport string
	TLS       httputil.TLSConfig
}

// TransportFromEnv reads the transport policy for an instance prefix.
func TransportFromEnv(prefix string) (TransportConfig, error) {
	return readTransport(func(key string) (string, bool) { return os.LookupEnv(prefix + key) })
}

// TransportFromMap reads the transport policy after file and environment merging.
func TransportFromMap(values map[string]string) (TransportConfig, error) {
	return readTransport(func(key string) (string, bool) { v, ok := values[key]; return v, ok })
}

// Checking both raw keys here distinguishes an explicit false from an unset flag.
func readTransport(lookup func(string) (string, bool)) (TransportConfig, error) {
	get := func(key string) string { v, _ := lookup(key); return v }
	for _, key := range []string{"TRANSPORT", "USE_TLS"} {
		if v, set := lookup(key); set && v == "" {
			return TransportConfig{}, fmt.Errorf("%s is empty, remove the setting or specify a value", key)
		}
	}
	cfg := TransportConfig{Transport: strings.ToLower(get("TRANSPORT"))}
	// The community build exposes USE_TLS. Ignoring it on upgrade
	// would send previously encrypted DNS data over a plaintext connection.
	if raw := get("USE_TLS"); raw != "" {
		enabled, err := settings.UseTLS.ReadStrict("USE_TLS", raw, false)
		if err != nil {
			return cfg, err
		}
		if cfg.Transport != "" {
			return cfg, errors.New("set either TRANSPORT or USE_TLS, never both")
		}
		if enabled {
			cfg.Transport = transportTLS
		}
	}
	if cfg.Transport != "" && get("USE_TCP") != "" {
		return cfg, errors.New("remove USE_TCP when setting TRANSPORT or enabling USE_TLS")
	}
	spec := settings.TLSSkipVerify
	if _, present := lookup(spec.Name); !present {
		spec = settings.InsecureSkipVerify
	}
	skip, err := spec.ReadStrict(spec.Name, get(spec.Name), false)
	if err != nil {
		return cfg, err
	}
	if skip {
		return cfg, fmt.Errorf("%s is unsupported for RFC 2136, use TLS_CA_FILE with TRANSPORT=tls", spec.Name)
	}
	if get("TLS_KEY_FILE") != "" || get("TLS_CERT_FILE") != "" {
		return cfg, errors.New("RFC 2136 does not support TLS_KEY_FILE or TLS_CERT_FILE")
	}
	if raw := get("TLS_MIN_VERSION"); raw != "" {
		version, err := httputil.ParseTLSMinVersion(raw)
		if err != nil || version == 0 {
			return cfg, errors.New("TLS_MIN_VERSION must be 1.2 or 1.3")
		}
		cfg.TLS.MinVersion = version
	}
	cfg.TLS.CAFile = get("TLS_CA_FILE")
	cfg.TLS.ServerName = get("TLS_SERVER_NAME")
	return cfg, nil
}

// Validate checks the effective endpoint and trust settings without dialing.
func (t TransportConfig) Validate(server string, useTCP bool) error {
	if t.Transport != "" && useTCP {
		return errors.New("set either TRANSPORT or USE_TCP, never both")
	}
	switch t.Transport {
	case "", transportTCP, transportUDP:
		if !t.TLS.IsZero() {
			return errors.New("RFC 2136 TLS settings require TRANSPORT=tls")
		}
		if t.Transport == "" && server == "" {
			return nil
		}
	case transportTLS:
	default:
		return errors.New("TRANSPORT must be udp, tcp or tls")
	}
	_, port, err := endpoint(server)
	if err != nil {
		return err
	}
	// RFC 7858 section 3.1 reserves 853 for TLS and excludes 53 for TLS.
	if t.Transport == transportTLS && port == DefaultPort {
		return errors.New("TRANSPORT=tls cannot use SERVER port 53, omit the port to use 853")
	}
	if t.Transport != transportTLS && port == defaultTLSPort {
		return errors.New("SERVER port 853 requires TRANSPORT=tls")
	}
	if t.Transport == transportTLS {
		_, err = t.tlsConfig(server)
	}
	return err
}

func (t TransportConfig) tlsConfig(server string) (*tls.Config, error) {
	policy := t.TLS
	if policy.InsecureSkip || policy.PinnedSHA256 != "" || policy.CertFile != "" || policy.KeyFile != "" {
		return nil, errors.New("RFC 2136 requires certificate verification and supports only TLS_CA_FILE, TLS_SERVER_NAME and TLS_MIN_VERSION")
	}
	if policy.MinVersion != 0 && policy.MinVersion != tls.VersionTLS12 && policy.MinVersion != tls.VersionTLS13 {
		return nil, errors.New("TLS_MIN_VERSION must be 1.2 or 1.3")
	}
	if policy.ServerName == "" {
		host, _, err := endpoint(server)
		if err != nil {
			return nil, err
		}
		policy.ServerName, _, _ = strings.Cut(host, "%")
	}
	if !validPeer(policy.ServerName) {
		return nil, errors.New("TLS_SERVER_NAME must be a hostname or IP address without a port")
	}
	policy.ServerName = strings.TrimSuffix(policy.ServerName, ".")
	cfg, err := policy.Build()
	if err != nil {
		return nil, errors.New("TLS_CA_FILE must point to a readable PEM certificate bundle")
	}
	return cfg, nil
}

// Accept a bare IP (including IPv6), a bracketed IPv6 address, or a
// hostname. An explicit port must be numeric and nonzero.
func endpoint(server string) (string, int, error) {
	const message = "SERVER must be a hostname or IP address with an optional port from 1 to 65535"
	var number int
	host, port, err := net.SplitHostPort(server)
	if err == nil {
		p, parseErr := strconv.ParseUint(port, 10, 16)
		if parseErr != nil || p == 0 || strings.HasPrefix(server, "[") && !strings.Contains(host, ":") {
			return "", 0, errors.New(message)
		}
		number = int(p)
	} else {
		host = server
		if strings.HasPrefix(server, "[") && strings.HasSuffix(server, "]") && strings.Contains(server, ":") {
			host = server[1 : len(server)-1]
		}
	}
	// IPv6 link-local addresses may need an interface for dialing. The
	// interface is local routing information, outside the certificate name.
	if ip, err := netip.ParseAddr(host); err == nil && ip.Is6() {
		return host, number, nil
	}
	if !validPeer(host) {
		return "", 0, errors.New(message)
	}
	return host, number, nil
}

func validPeer(host string) bool {
	if net.ParseIP(host) != nil {
		return true
	}
	host = strings.TrimSuffix(host, ".")
	if len(host) > 253 {
		return false
	}
	for label := range strings.SplitSeq(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, ch := range label {
			if ch == '-' || ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' {
				continue
			}
			return false
		}
	}
	return true
}
