// Package technitium implements the DNSWeaver provider interface for Technitium DNS Server.
package technitium

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/maxfield-allison/dnsweaver/pkg/httputil"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// apiRecord represents a DNS record from the Technitium API.
type apiRecord struct {
	Name     string   `json:"name"`
	Type     string   `json:"type"`
	TTL      int      `json:"ttl"`
	RData    apiRData `json:"rData"`
	Disabled bool     `json:"disabled"`
}

func (r *apiRecord) UnmarshalJSON(data []byte) error {
	type fields apiRecord
	var record fields
	row := struct {
		*fields
		Name     *string `json:"name"`
		Disabled *bool   `json:"disabled"`
	}{fields: &record}
	if err := json.Unmarshal(data, &row); err != nil {
		return err
	}
	// Technitium can encode the root name as an empty string. A missing
	// disabled flag gives no basis for treating an authoritative row as enabled.
	if row.Name == nil || strings.TrimSpace(record.Type) == "" || row.Disabled == nil {
		return fmt.Errorf("incomplete Technitium record: name, type and disabled are required")
	}
	record.Name, record.Disabled = *row.Name, *row.Disabled
	*r = apiRecord(record)
	return nil
}

// svcParamsValue handles Technitium's dual representation of svcParams.
// Older API versions return a pipe-delimited string ("alpn|h2"),
// while newer versions return a JSON object ({"alpn": "h2"}).
type svcParamsValue string

// UnmarshalJSON implements json.Unmarshaler to accept both string and object forms.
func (v *svcParamsValue) UnmarshalJSON(data []byte) error {
	// Try string form first (write-path format: "alpn|h2")
	var s string
	if err := json.Unmarshal(data, &s); err == nil {
		*v = svcParamsValue(s)
		return nil
	}
	// Try object form (read-path format: {"alpn": "h2"} or {"alpn": ["h2","h3"]})
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(data, &obj); err != nil {
		return fmt.Errorf("svcParams: cannot parse as string or object: %s", data)
	}
	keys := make([]string, 0, len(obj))
	for k := range obj {
		keys = append(keys, k)
	}
	sort.Strings(keys) // deterministic ordering
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		var valStr string
		if err := json.Unmarshal(obj[k], &valStr); err == nil {
			parts = append(parts, k+"|"+valStr)
			continue
		}
		var valArr []string
		if err := json.Unmarshal(obj[k], &valArr); err == nil {
			parts = append(parts, k+"|"+strings.Join(valArr, ","))
			continue
		}
		// Preserve unfamiliar representations so a custom parameter cannot
		// disappear and make a manual record look like a generated companion.
		parts = append(parts, k+"|"+string(obj[k]))
	}
	*v = svcParamsValue(strings.Join(parts, " "))
	return nil
}

// apiRData contains the record-specific data from Technitium.
type apiRData struct {
	IPAddress string `json:"ipAddress,omitempty"` // For A/AAAA records
	CName     string `json:"cname,omitempty"`     // For CNAME records
	Text      string `json:"text,omitempty"`      // For TXT records
	// SRV record fields
	Priority  int    `json:"priority,omitempty"` // For SRV records
	Weight    int    `json:"weight,omitempty"`   // For SRV records
	Port      int    `json:"port,omitempty"`     // For SRV records
	SrvTarget string `json:"target,omitempty"`   // For SRV records
	// HTTPS/SVCB record fields
	SvcPriority   int            `json:"svcPriority,omitempty"`   // For HTTPS/SVCB records
	SvcTargetName string         `json:"svcTargetName,omitempty"` // For HTTPS/SVCB records ("." = self)
	SvcParams     svcParamsValue `json:"svcParams,omitempty"`     // For HTTPS/SVCB records (e.g., "alpn|h2")
}

// Note: older Technitium versions might represent svcParams differently; keep parsing flexible.

// apiResponse is the standard Technitium API response wrapper.
type apiResponse struct {
	Status       string          `json:"status"`
	ErrorMessage string          `json:"errorMessage,omitempty"`
	Response     json.RawMessage `json:"response,omitempty"`
}

// zoneRecordsResponse is the response from the zones/records/get endpoint.
type zoneRecordsResponse struct {
	Zone    zoneInfo    `json:"zone"`
	Name    string      `json:"name"`
	Records []apiRecord `json:"records"`
}

func decodeRecords(response json.RawMessage) ([]apiRecord, error) {
	var result zoneRecordsResponse
	if err := json.Unmarshal(response, &result); err != nil {
		return nil, err
	}
	if result.Records == nil {
		return nil, fmt.Errorf("expected a records array")
	}
	return result.Records, nil
}

// zoneInfo contains zone metadata from the API response.
type zoneInfo struct {
	Name     string `json:"name"`
	Type     string `json:"type"`
	Disabled bool   `json:"disabled"`
}

// Client is a Technitium DNS Server API client.
type Client struct {
	baseURL    string
	token      string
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

// WithInsecureSkipVerify configures the client to skip TLS certificate verification.
// WARNING: This should only be used for testing or when connecting to servers with
// self-signed certificates. It is insecure and should not be used in production.
//
// Deprecated: TLS settings are now configured framework-wide via the unified
// httputil.TLSConfig wired through FactoryConfig.HTTP.TLS. This option remains
// for backward compatibility with callers that construct Client directly; when
// used, it replaces only the transport's TLS config rather than the entire
// http.Client, so it composes with prior WithHTTPClient(…) calls.
func WithInsecureSkipVerify(skip bool) ClientOption {
	return func(c *Client) {
		if !skip {
			return
		}
		// Build a fresh client that inherits stdlib transport defaults
		// (HTTP/2, proxy env, connection pool) and only flips the
		// skip-verify bit. This intentionally REPLACES c.httpClient
		// rather than mutating its transport in place because the
		// previously-set client may share its transport with other
		// callers — mutating it would leak the change globally.
		c.httpClient = httputil.NewClient(&httputil.ClientConfig{
			TLS: &httputil.TLSConfig{InsecureSkip: true},
		})
	}
}

// NewClient creates a new Technitium API client.
func NewClient(baseURL, token string, opts ...ClientOption) *Client {
	c := &Client{
		baseURL:    baseURL,
		token:      token,
		httpClient: httputil.DefaultClient(),
		logger:     slog.Default(),
	}

	for _, opt := range opts {
		opt(c)
	}

	return c
}

// doRequest performs a read request to the Technitium API.
func (c *Client) doRequest(ctx context.Context, endpoint string, params url.Values) (*apiResponse, error) {
	return c.do(ctx, http.MethodGet, endpoint, params)
}

// doForm performs a request that changes server settings. The parameters go in
// a form body, so a TSIG secret never appears in a URL, a proxy log or an error.
func (c *Client) doForm(ctx context.Context, endpoint string, params url.Values) (*apiResponse, error) {
	return c.do(ctx, http.MethodPost, endpoint, params)
}

func (c *Client) do(ctx context.Context, method, endpoint string, params url.Values) (result *apiResponse, err error) {
	// Older supported servers require query-string authentication. Keep that
	// contract, but protect every returned error before callers can log it.
	defer func() { err = httputil.RedactRequestError(err, c.token) }()

	// Add token to params
	if params == nil {
		params = url.Values{}
	}
	params.Set("token", c.token)

	reqURL := c.baseURL + endpoint
	var reqBody io.Reader
	if method == http.MethodPost {
		reqBody = strings.NewReader(params.Encode())
	} else {
		reqURL += "?" + params.Encode()
	}

	c.logger.Debug("making API request",
		slog.String("endpoint", endpoint),
		slog.String("url", c.baseURL+endpoint),
	)

	req, err := http.NewRequestWithContext(ctx, method, reqURL, reqBody)
	if err != nil {
		return nil, fmt.Errorf("creating request: %w", err)
	}
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("executing request: %w", err)
	}
	defer resp.Body.Close()

	body, err := httputil.ReadBody(resp, 0)
	if err != nil {
		return nil, fmt.Errorf("reading response body: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected status code %d: %s", resp.StatusCode, string(body))
	}

	var apiResp apiResponse
	if err := json.Unmarshal(body, &apiResp); err != nil {
		return nil, fmt.Errorf("parsing response JSON: %w", err)
	}

	if apiResp.Status == "error" {
		// Detect "record already exists" errors and return ErrConflict.
		// Technitium returns different messages:
		// - "Record already exists" (general)
		// - "Identical record already exists" (error code 81058)
		errLower := strings.ToLower(apiResp.ErrorMessage)
		if strings.Contains(errLower, "record already exists") ||
			strings.Contains(errLower, "identical record") {
			return nil, fmt.Errorf("API error: %s: %w", apiResp.ErrorMessage, provider.ErrConflict)
		}
		// Detect CNAME type conflicts.
		// Technitium returns: "a CNAME record cannot exists with other record types"
		if strings.Contains(errLower, "cname record cannot") {
			return nil, fmt.Errorf("API error: %s: %w", apiResp.ErrorMessage, provider.ErrTypeConflict)
		}
		return nil, fmt.Errorf("API error: %s", apiResp.ErrorMessage)
	}

	if apiResp.Status != "ok" {
		return nil, fmt.Errorf("provider response did not confirm success")
	}
	return &apiResp, nil
}

// Ping checks connectivity to the Technitium server.
// Uses the /api/user/session/get endpoint which is lightweight.
func (c *Client) Ping(ctx context.Context) error {
	_, err := c.doRequest(ctx, "/api/user/session/get", nil)
	if err != nil {
		return fmt.Errorf("ping failed: %w", err)
	}
	return nil
}

// GetRecords retrieves all records for a given hostname in the specified zone.
func (c *Client) GetRecords(ctx context.Context, zone, hostname string) ([]apiRecord, error) {
	params := url.Values{}
	params.Set("zone", zone)
	params.Set("domain", hostname)

	apiResp, err := c.doRequest(ctx, "/api/zones/records/get", params)
	if err != nil {
		return nil, fmt.Errorf("getting records for %s: %w", hostname, err)
	}

	records, err := decodeRecords(apiResp.Response)
	if err != nil {
		return nil, fmt.Errorf("parsing records response: %w", err)
	}

	c.logger.Debug("retrieved records",
		slog.String("hostname", hostname),
		slog.String("zone", zone),
		slog.Int("count", len(records)),
	)

	return records, nil
}

// ListZoneRecords retrieves all records in a zone.
// This is used for listing all managed records.
func (c *Client) ListZoneRecords(ctx context.Context, zone string) ([]apiRecord, error) {
	params := url.Values{}
	params.Set("zone", zone)
	// The domain parameter is required by the API even with listZone=true
	// Setting it to the zone apex returns all records in the zone
	params.Set("domain", zone)
	params.Set("listZone", "true")

	apiResp, err := c.doRequest(ctx, "/api/zones/records/get", params)
	if err != nil {
		return nil, fmt.Errorf("listing zone %s: %w", zone, err)
	}

	records, err := decodeRecords(apiResp.Response)
	if err != nil {
		return nil, fmt.Errorf("parsing zone records response: %w", err)
	}

	c.logger.Debug("listed zone records",
		slog.String("zone", zone),
		slog.Int("count", len(records)),
	)

	return records, nil
}
