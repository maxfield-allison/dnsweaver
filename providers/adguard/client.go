package adguard

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"

	"github.com/maxfield-allison/dnsweaver/pkg/httputil"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// rewriteEntry represents an AdGuard Home DNS rewrite rule.
type rewriteEntry struct {
	Domain  string `json:"domain"`
	Answer  string `json:"answer"`
	Enabled *bool  `json:"enabled,omitempty"`
}

func (e *rewriteEntry) UnmarshalJSON(data []byte) error {
	var row struct {
		Domain  string  `json:"domain"`
		Answer  *string `json:"answer"`
		Enabled *bool   `json:"enabled"`
	}
	if err := json.Unmarshal(data, &row); err != nil {
		return err
	}
	// An explicit empty answer is a legacy blocking rewrite; enabled can
	// be absent on versions that predate the field.
	if strings.TrimSpace(row.Domain) == "" || row.Answer == nil {
		return fmt.Errorf("incomplete AdGuard rewrite: domain and answer are required")
	}
	*e = rewriteEntry{Domain: row.Domain, Answer: *row.Answer, Enabled: row.Enabled}
	return nil
}

// serverStatus represents the /control/status response.
type serverStatus struct {
	Version           string `json:"version"`
	Running           bool   `json:"running"`
	ProtectionEnabled bool   `json:"protection_enabled"`
}

// Client is an AdGuard Home API client.
type Client struct {
	baseURL    string
	username   string
	password   string
	httpClient *http.Client
	logger     *slog.Logger
}

// ClientOption is a functional option for configuring the Client.
type ClientOption func(*Client)

// WithHTTPClient sets a custom HTTP client.
func WithHTTPClient(httpClient *http.Client) ClientOption {
	return func(c *Client) {
		c.httpClient = httpClient
	}
}

// WithLogger sets a custom logger.
func WithLogger(logger *slog.Logger) ClientOption {
	return func(c *Client) {
		if logger != nil {
			c.logger = logger
		}
	}
}

// NewClient creates a new AdGuard Home API client.
func NewClient(baseURL, username, password string, opts ...ClientOption) *Client {
	c := &Client{
		baseURL:    baseURL,
		username:   username,
		password:   password,
		httpClient: httputil.DefaultClient(),
		logger:     slog.Default(),
	}

	for _, opt := range opts {
		opt(c)
	}

	return c
}

// doRequest performs an HTTP request to the AdGuard Home API.
func (c *Client) doRequest(ctx context.Context, method, path string, body io.Reader) ([]byte, int, error) {
	data, status, _, err := c.request(ctx, method, path, body)
	return data, status, err
}

func (c *Client) request(ctx context.Context, method, path string, body io.Reader) ([]byte, int, http.Header, error) {
	reqURL := fmt.Sprintf("%s/control%s", c.baseURL, path)

	c.logger.Debug("making AdGuard API request",
		slog.String("method", method),
		slog.String("path", path),
	)

	if method != http.MethodGet {
		ctx = provider.TraceWrite(ctx)
	}
	req, err := http.NewRequestWithContext(ctx, method, reqURL, body)
	if err != nil {
		return nil, 0, nil, fmt.Errorf("creating request: %w", err)
	}

	req.SetBasicAuth(c.username, c.password)
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, 0, nil, provider.Unanswered(ctx, fmt.Errorf("executing request: %w", err))
	}
	defer resp.Body.Close()

	respBody, err := httputil.ReadBody(resp, 0)
	if err != nil {
		return nil, resp.StatusCode, resp.Header, provider.Unanswered(ctx, fmt.Errorf("reading response body: %w", err))
	}

	return respBody, resp.StatusCode, resp.Header, nil
}

// Ping checks connectivity to AdGuard Home by calling GET /control/status.
func (c *Client) Ping(ctx context.Context) error {
	body, statusCode, err := c.doRequest(ctx, http.MethodGet, "/status", nil)
	if err != nil {
		return fmt.Errorf("ping failed: %w", err)
	}

	if statusCode == http.StatusUnauthorized || statusCode == http.StatusForbidden {
		return provider.ErrUnauthorized
	}

	if statusCode != http.StatusOK {
		return fmt.Errorf("unexpected status %d: %s", statusCode, string(body))
	}

	var status serverStatus
	if err := json.Unmarshal(body, &status); err != nil {
		return fmt.Errorf("parsing status response: %w", err)
	}

	if !status.Running {
		return provider.ErrProviderUnavailable
	}

	c.logger.Debug("AdGuard Home ping successful",
		slog.String("version", status.Version),
		slog.Bool("running", status.Running),
	)

	return nil
}

// List returns all DNS rewrite rules from AdGuard Home.
func (c *Client) List(ctx context.Context) ([]rewriteEntry, error) {
	body, statusCode, err := c.doRequest(ctx, http.MethodGet, "/rewrite/list", nil)
	if err != nil {
		return nil, fmt.Errorf("listing rewrites: %w", err)
	}

	if statusCode == http.StatusUnauthorized || statusCode == http.StatusForbidden {
		return nil, provider.ErrUnauthorized
	}

	if statusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected status %d: %s", statusCode, string(body))
	}

	var entries []rewriteEntry
	if err := json.Unmarshal(body, &entries); err != nil {
		return nil, fmt.Errorf("parsing rewrite list: %w", err)
	}
	if entries == nil {
		return nil, fmt.Errorf("parsing rewrite list: expected an array")
	}

	return entries, nil
}

// filterEntry is one filter list as AdGuard Home reports it.
type filterEntry struct {
	URL        string `json:"url"`
	Name       string `json:"name"`
	Enabled    bool   `json:"enabled"`
	RulesCount uint64 `json:"rules_count"`
}

// filteringStatus is the part of /control/filtering/status dnsweaver reads.
type filteringStatus struct {
	Filters []filterEntry `json:"filters"`
}

// post sends a JSON body to a control endpoint and maps the status codes every
// call treats alike. The calls that use it need no response body.
func (c *Client) post(ctx context.Context, path string, payload any) error {
	data, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshaling request: %w", err)
	}
	body, statusCode, err := c.doRequest(ctx, http.MethodPost, path, bytes.NewReader(data))
	if err != nil {
		return err
	}
	if statusCode == http.StatusUnauthorized || statusCode == http.StatusForbidden {
		return provider.ErrUnauthorized
	}
	if statusCode != http.StatusOK {
		return fmt.Errorf("unexpected status %d: %s", statusCode, string(body))
	}
	return nil
}

// Filters returns the blocklist-style filter lists AdGuard Home has registered.
func (c *Client) Filters(ctx context.Context) ([]filterEntry, error) {
	body, statusCode, err := c.doRequest(ctx, http.MethodGet, "/filtering/status", nil)
	if err != nil {
		return nil, fmt.Errorf("reading filter lists: %w", err)
	}
	if statusCode == http.StatusUnauthorized || statusCode == http.StatusForbidden {
		return nil, provider.ErrUnauthorized
	}
	if statusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected status %d: %s", statusCode, string(body))
	}
	var status filteringStatus
	if err := json.Unmarshal(body, &status); err != nil {
		return nil, fmt.Errorf("parsing filter list status: %w", err)
	}
	return status.Filters, nil
}

// AddFilter registers a filter list that AdGuard Home reads from a local path.
func (c *Client) AddFilter(ctx context.Context, name, path string) error {
	if err := c.post(ctx, "/filtering/add_url", map[string]any{"name": name, "url": path, "whitelist": false}); err != nil {
		return fmt.Errorf("registering filter list: %w", err)
	}
	return nil
}

// EnableFilter turns a registered filter list on.
func (c *Client) EnableFilter(ctx context.Context, name, path string) error {
	payload := map[string]any{
		"url":       path,
		"whitelist": false,
		"data":      map[string]any{"name": name, "url": path, "enabled": true},
	}
	if err := c.post(ctx, "/filtering/set_url", payload); err != nil {
		return fmt.Errorf("enabling filter list: %w", err)
	}
	return nil
}

// AnswersLocally reports whether AdGuard Home answers a name itself, from a
// DNS rewrite, a $dnsrewrite rule or a hosts file, instead of asking an
// upstream server.
func (c *Client) AnswersLocally(ctx context.Context, name string) (bool, error) {
	path := "/filtering/check_host?name=" + url.QueryEscape(strings.TrimSuffix(name, "."))
	body, statusCode, headers, err := c.request(ctx, http.MethodGet, path, nil)
	if err != nil {
		return false, fmt.Errorf("checking how AdGuard Home answers %s: %w", name, err)
	}
	if statusCode == http.StatusUnauthorized || statusCode == http.StatusForbidden {
		return false, provider.ErrUnauthorized
	}
	if statusCode != http.StatusOK {
		return false, fmt.Errorf("checking how AdGuard Home answers %s: unexpected status %d", name, statusCode)
	}
	if len(headers.Values("Content-Range")) > 0 {
		return false, fmt.Errorf("checking how AdGuard Home answers %s: the reply is only part of an answer", name)
	}
	var result struct {
		Reason string `json:"reason"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		return false, fmt.Errorf("parsing the AdGuard Home host check: %w", err)
	}
	switch result.Reason {
	case "Rewrite", "RewriteEtcHosts", "RewriteRule":
		return true, nil
	case "NotFilteredNotFound", "NotFilteredWhiteList", "FilteredBlackList", "FilteredSafeBrowsing",
		"FilteredParental", "FilteredInvalid", "FilteredSafeSearch", "FilteredBlockedService":
		return false, nil
	default:
		// NotFilteredError lands here too: the check itself failed.
		return false, fmt.Errorf("checking how AdGuard Home answers %s: unknown result %q", name, result.Reason)
	}
}

// RefreshFilters asks AdGuard Home to read its filter lists again, which is
// how a change to the published file reaches the DNS server.
func (c *Client) RefreshFilters(ctx context.Context) error {
	if err := c.post(ctx, "/filtering/refresh", map[string]any{"whitelist": false}); err != nil {
		return fmt.Errorf("refreshing filter lists: %w", err)
	}
	return nil
}
