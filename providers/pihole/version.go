// Package pihole implements the DNSWeaver provider interface for Pi-hole DNS.
package pihole

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/maxfield-allison/dnsweaver/pkg/httputil"
)

const versionProbeTimeout = 10 * time.Second

// ErrAPIVersionUndetermined indicates the probes could not confirm v6 or identify v5.
var ErrAPIVersionUndetermined = errors.New("unable to determine Pi-hole API version")

// APIVersion represents the detected Pi-hole API version.
type APIVersion int

const (
	// APIVersionUnknown indicates version detection failed or not yet performed.
	APIVersionUnknown APIVersion = iota
	// APIVersionV5 identifies a legacy server for the removal diagnostic.
	APIVersionV5
	// APIVersionV6 indicates Pi-hole v6.x with new REST API.
	APIVersionV6
)

// String returns a human-readable version string.
func (v APIVersion) String() string {
	switch v {
	case APIVersionV5:
		return "v5"
	case APIVersionV6:
		return "v6"
	default:
		return "unknown"
	}
}

// VersionDetector probes a Pi-hole instance to determine its API version.
type VersionDetector struct {
	baseURL    string
	httpClient *http.Client
	logger     *slog.Logger
}

// NewVersionDetector creates a new version detector.
func NewVersionDetector(baseURL string, httpClient *http.Client, logger *slog.Logger) *VersionDetector {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: versionProbeTimeout}
	}
	if logger == nil {
		logger = slog.Default()
	}

	return &VersionDetector{
		baseURL:    baseURL,
		httpClient: httpClient,
		logger:     logger,
	}
}

// Detect confirms v6 or returns the reason it could not. A missing v6 endpoint
// permits a read-only legacy version check to distinguish a v5 server from an
// indeterminate one. A v5 result always carries ErrV5APIRemoved.
func (d *VersionDetector) Detect(ctx context.Context) (APIVersion, string, error) {
	present, err := d.tryV6(ctx)
	if err != nil {
		return APIVersionUnknown, "", fmt.Errorf("probing Pi-hole v6 API: %w", err)
	}
	if present {
		d.logger.Info("detected Pi-hole v6 API")
		return APIVersionV6, "v6", nil
	}

	version, err := d.identifyV5(ctx)
	if err != nil {
		return APIVersionUnknown, "", fmt.Errorf("%w: v6 endpoint returned HTTP 404 and the legacy version probe failed: %w", ErrAPIVersionUndetermined, err)
	}
	return APIVersionV5, version, ErrV5APIRemoved
}

// tryV6 probes for Pi-hole v6 API.
// The v6 API exposes /api/info/login without authentication, which returns
// basic status info. Only a 404 allows a legacy version check.
func (d *VersionDetector) tryV6(ctx context.Context) (bool, error) {
	req, err := d.versionRequest(ctx, "api/info/login", "")
	if err != nil {
		return false, err
	}

	resp, err := d.httpClient.Do(req)
	if err != nil {
		return false, fmt.Errorf("executing version request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return false, nil
	}
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
	}

	body, err := httputil.ReadBody(resp, 4096)
	if err != nil {
		return false, fmt.Errorf("reading version response: %w", err)
	}

	var result struct {
		DNS       *bool `json:"dns"`
		HTTPSPort *int  `json:"https_port"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		return false, fmt.Errorf("%w: invalid v6 login response", ErrAPIVersionUndetermined)
	}
	if result.DNS == nil || result.HTTPSPort == nil {
		return false, fmt.Errorf("%w: missing fields in v6 login response", ErrAPIVersionUndetermined)
	}
	return true, nil
}

// identifyV5 makes a version-only request without cookies or redirects. Only a
// well-formed legacy API response is evidence that the server is v5.
func (d *VersionDetector) identifyV5(ctx context.Context) (string, error) {
	req, err := d.versionRequest(ctx, "admin/api.php", "version")
	if err != nil {
		return "", err
	}

	client := *d.httpClient
	client.Jar = nil
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("executing version request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
	}

	body, err := httputil.ReadBody(resp, 4096)
	if err != nil {
		return "", fmt.Errorf("reading version response: %w", err)
	}

	var result struct {
		Version int `json:"version"`
	}
	if err := json.Unmarshal(body, &result); err != nil || result.Version <= 0 {
		return "", errors.New("no legacy API version in response")
	}
	return strconv.Itoa(result.Version), nil
}

func (d *VersionDetector) versionRequest(ctx context.Context, path, query string) (*http.Request, error) {
	base, err := url.Parse(d.baseURL)
	if err != nil || base.User != nil {
		return nil, errors.New("invalid Pi-hole base URL for version probe")
	}
	endpoint := base.JoinPath(path)
	endpoint.RawQuery = query
	endpoint.Fragment = ""
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("creating version request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	return req, nil
}
