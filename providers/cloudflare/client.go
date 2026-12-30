// Package cloudflare implements the DNSWeaver provider interface for Cloudflare DNS.
package cloudflare

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"github.com/maxfield-allison/dnsweaver/pkg/httputil"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

const (
	// DefaultAPIEndpoint is the base URL for Cloudflare API v4.
	DefaultAPIEndpoint = "https://api.cloudflare.com/client/v4"
)

// apiError represents an error from the Cloudflare API.
type apiError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// apiMessage represents a message from the Cloudflare API.
// Cloudflare returns messages as objects with code/message fields (same shape as errors).
type apiMessage struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// apiResponse is the standard Cloudflare API response wrapper.
type apiResponse struct {
	Success    bool            `json:"success"`
	Errors     []apiError      `json:"errors"`
	Messages   []apiMessage    `json:"messages"`
	Result     json.RawMessage `json:"result"`
	ResultInfo *struct {
		Page       int  `json:"page"`
		TotalPages int  `json:"total_pages"`
		TotalCount *int `json:"total_count"`
	} `json:"result_info"`
}

// zoneResult represents a zone from the Cloudflare API.
type zoneResult struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Status string `json:"status"`
}

// zonesResponse wraps the zones list response.
type zonesResponse struct {
	Result []zoneResult `json:"result"`
}

// dnsRecord represents a DNS record from the Cloudflare API.
type dnsRecord struct {
	ID       string         `json:"id"`
	Type     string         `json:"type"`
	Name     string         `json:"name"`
	Content  string         `json:"content"`
	TTL      int            `json:"ttl"`
	Proxied  bool           `json:"proxied"`
	ZoneID   string         `json:"zone_id"`
	Comment  string         `json:"comment"`
	Data     *srvRecordData `json:"data,omitempty"`     // For SRV records
	Priority *uint16        `json:"priority,omitempty"` // For MX records
}

// srvRecordData contains the structured data for SRV records in Cloudflare.
type srvRecordData struct {
	Priority uint16 `json:"priority"`
	Weight   uint16 `json:"weight"`
	Port     uint16 `json:"port"`
	Target   string `json:"target"`
	Service  string `json:"service,omitempty"` // e.g., "_minecraft"
	Proto    string `json:"proto,omitempty"`   // e.g., "_tcp"
	Name     string `json:"name,omitempty"`    // e.g., "example.com"
}

// createRecordRequest is the request body for creating a DNS record.
type createRecordRequest struct {
	Type     string         `json:"type"`
	Name     string         `json:"name"`
	Content  string         `json:"content,omitempty"`
	TTL      int            `json:"ttl"`
	Proxied  bool           `json:"proxied"`
	Comment  string         `json:"comment,omitempty"`  // Left out of updates, which keep the stored comment
	Data     *srvRecordData `json:"data,omitempty"`     // For SRV records
	Priority *uint16        `json:"priority,omitempty"` // For MX records
}

// Client is a Cloudflare DNS API client.
type Client struct {
	apiEndpoint string
	token       string
	httpClient  *http.Client
	logger      *slog.Logger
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

// WithAPIEndpoint sets a custom API endpoint (useful for testing).
func WithAPIEndpoint(endpoint string) ClientOption {
	return func(c *Client) {
		c.apiEndpoint = endpoint
	}
}

// NewClient creates a new Cloudflare API client.
func NewClient(token string, opts ...ClientOption) *Client {
	c := &Client{
		apiEndpoint: DefaultAPIEndpoint,
		token:       token,
		httpClient:  httputil.DefaultClient(),
		logger:      slog.Default(),
	}

	for _, opt := range opts {
		opt(c)
	}

	return c
}

// doRequest performs an HTTP request to the Cloudflare API.
func (c *Client) doRequest(ctx context.Context, method, path string, body io.Reader) (*apiResponse, error) {
	reqURL := fmt.Sprintf("%s%s", c.apiEndpoint, path)

	c.logger.Debug("making API request",
		slog.String("method", method),
		slog.String("path", path),
	)

	if method != http.MethodGet {
		ctx = provider.TraceWrite(ctx)
	}
	req, err := http.NewRequestWithContext(ctx, method, reqURL, body)
	if err != nil {
		return nil, fmt.Errorf("creating request: %w", err)
	}

	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, provider.Unanswered(ctx, fmt.Errorf("executing request: %w", err))
	}
	defer resp.Body.Close()

	respBody, err := httputil.ReadBody(resp, 0)
	if err != nil {
		return nil, provider.Unanswered(ctx, fmt.Errorf("reading response body: %w", err))
	}

	// Handle non-2xx status codes
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		// Try to parse as API response for error details
		var apiResp apiResponse
		if err := json.Unmarshal(respBody, &apiResp); err == nil && len(apiResp.Errors) > 0 {
			errCode := apiResp.Errors[0].Code
			errMsg := apiResp.Errors[0].Message
			// Error code 81053 = "record with that host already exists"
			// Error code 81058 = "An identical record already exists"
			if errCode == 81053 || errCode == 81058 {
				return nil, provider.ErrConflict
			}
			// Error code 81044 = "Record does not exist"
			if errCode == 81044 {
				return nil, provider.ErrNotFound
			}
			// Error code 81057 = "CNAME and the record type cannot be used together"
			// Also check message for CNAME conflicts (defensive)
			if errCode == 81057 || strings.Contains(strings.ToLower(errMsg), "cname") && strings.Contains(strings.ToLower(errMsg), "cannot") {
				return nil, provider.ErrTypeConflict
			}
			return nil, fmt.Errorf("API error: %s (code: %d)", errMsg, errCode)
		}
		return nil, fmt.Errorf("unexpected status code %d: %s", resp.StatusCode, string(respBody))
	}

	var apiResp apiResponse
	if err := json.Unmarshal(respBody, &apiResp); err != nil {
		return nil, fmt.Errorf("parsing response JSON: %w", err)
	}

	if !apiResp.Success {
		if len(apiResp.Errors) > 0 {
			return nil, fmt.Errorf("API error: %s (code: %d)", apiResp.Errors[0].Message, apiResp.Errors[0].Code)
		}
		return nil, fmt.Errorf("API request failed with unknown error")
	}

	return &apiResp, nil
}

// Ping checks connectivity by reading the managed zone's details. That
// endpoint accepts user and account API tokens holding only DNS Read or DNS
// Write on the zone, the same permissions the record operations need.
func (c *Client) Ping(ctx context.Context, zoneID string) error {
	_, err := c.doRequest(ctx, http.MethodGet, "/zones/"+url.PathEscape(zoneID), nil)
	if err != nil {
		return fmt.Errorf("ping failed: %w", err)
	}
	return nil
}

// GetZoneID returns the zone ID for a given domain name.
// It looks up the zone by name using the Cloudflare API.
func (c *Client) GetZoneID(ctx context.Context, domain string) (string, error) {
	// Find the root zone for this domain by progressively stripping subdomains
	parts := strings.Split(domain, ".")
	for i := 0; i < len(parts)-1; i++ {
		zoneName := strings.Join(parts[i:], ".")
		params := url.Values{}
		params.Set("name", zoneName)
		params.Set("status", "active")

		resp, err := c.doRequest(ctx, http.MethodGet, "/zones?"+params.Encode(), nil)
		if err != nil {
			// Only an answer without this zone leads to its parent, which can be
			// another zone of the same account.
			return "", fmt.Errorf("looking up zone %s: %w", zoneName, err)
		}

		var zones zonesResponse
		if err := json.Unmarshal(resp.Result, &zones.Result); err != nil {
			return "", fmt.Errorf("reading the answer for zone %s: %w", zoneName, err)
		}
		if zones.Result == nil {
			return "", fmt.Errorf("the answer for zone %s has no list of zones", zoneName)
		}

		if len(zones.Result) > 0 {
			if zones.Result[0].ID == "" {
				return "", fmt.Errorf("the answer for zone %s has no zone ID", zoneName)
			}
			c.logger.Debug("found zone",
				slog.String("domain", domain),
				slog.String("zone", zoneName),
				slog.String("zone_id", zones.Result[0].ID),
			)
			return zones.Result[0].ID, nil
		}
	}

	return "", fmt.Errorf("no zone found for domain %s", domain)
}

// GetZoneName resolves the DNS name for a configured zone ID.
func (c *Client) GetZoneName(ctx context.Context, zoneID string) (string, error) {
	resp, err := c.doRequest(ctx, http.MethodGet, "/zones/"+url.PathEscape(zoneID), nil)
	if err != nil {
		return "", fmt.Errorf("getting zone: %w", err)
	}
	var zone zoneResult
	if err := json.Unmarshal(resp.Result, &zone); err != nil || zone.Name == "" {
		return "", fmt.Errorf("zone response has no valid name")
	}
	return zone.Name, nil
}

// ListRecords returns all pages of DNS records of the specified type, or of
// every type when recordType is empty.
func (c *Client) ListRecords(ctx context.Context, zoneID string, recordType string) ([]dnsRecord, error) {
	params := url.Values{}
	if recordType != "" {
		params.Set("type", recordType)
	}
	return c.listPages(ctx, zoneID, params)
}

// errListingMoved means that the zone changed while its pages were read.
var errListingMoved = errors.New("DNS records changed during the listing")

// listingAttempts bounds how often a listing starts over because the zone
// changed. A zone that never holds still leaves the work to the next cycle.
const listingAttempts = 3

// listPages reads every page of the records params selects. A page set that is
// incomplete or does not add up is an error, never a shorter listing.
func (c *Client) listPages(ctx context.Context, zoneID string, params url.Values) ([]dnsRecord, error) {
	for attempt := 1; ; attempt++ {
		records, err := c.readPages(ctx, zoneID, params)
		if !errors.Is(err, errListingMoved) || attempt == listingAttempts {
			return records, err
		}
	}
}

func (c *Client) readPages(ctx context.Context, zoneID string, params url.Values) ([]dnsRecord, error) {
	// A record can move from one page to another between two requests and be
	// missed. One page is one reading of the zone, so ask for a size that holds
	// most zones and still fits the response limit when every record is a long
	// TXT value.
	params.Set("per_page", "1000")
	var records []dnsRecord
	seen := make(map[string]bool)
	totalPages, totalCount := 0, -1
	for page := 1; page <= 10000; page++ {
		params.Set("page", strconv.Itoa(page))
		path := fmt.Sprintf("/zones/%s/dns_records?%s", zoneID, params.Encode())
		resp, err := c.doRequest(ctx, http.MethodGet, path, nil)
		if err != nil {
			return nil, fmt.Errorf("listing records page %d: %w", page, err)
		}
		var batch []dnsRecord
		if err := json.Unmarshal(resp.Result, &batch); err != nil {
			return nil, fmt.Errorf("parsing records response: %w", err)
		}
		if batch == nil {
			return nil, fmt.Errorf("DNS record listing is missing its result array")
		}
		for _, record := range batch {
			if record.ID == "" {
				continue
			}
			if seen[record.ID] {
				return nil, fmt.Errorf("%w: a record is on two pages", errListingMoved)
			}
			seen[record.ID] = true
		}
		records = append(records, batch...)
		if resp.ResultInfo != nil {
			if count := resp.ResultInfo.TotalCount; count != nil {
				if page > 1 && *count != totalCount {
					return nil, fmt.Errorf("%w: the count went from %d to %d", errListingMoved, totalCount, *count)
				}
				totalCount = *count
			}
			if page == 1 && resp.ResultInfo.TotalPages == 0 && len(batch) == 0 && totalCount <= 0 {
				return records, nil
			}
			if resp.ResultInfo.Page != page || resp.ResultInfo.TotalPages < page || page > 1 && resp.ResultInfo.TotalPages != totalPages {
				return nil, fmt.Errorf("inconsistent DNS record pagination")
			}
			totalPages = resp.ResultInfo.TotalPages
			if page == totalPages {
				if totalCount >= 0 && totalCount != len(records) {
					return nil, fmt.Errorf("%w: read %d of %d records", errListingMoved, len(records), totalCount)
				}
				return records, nil
			}
		} else if totalPages > 0 {
			return nil, fmt.Errorf("inconsistent DNS record pagination")
		} else if len(batch) < 100 {
			return records, nil
		}
	}
	return nil, fmt.Errorf("DNS record pagination exceeded 10000 pages")
}

// CreateRecord creates a new DNS record in the specified zone and returns its
// ID, which is empty when the reply does not name one.
func (c *Client) CreateRecord(ctx context.Context, zoneID string, recordType, name, content string, ttl int, proxied bool) (string, error) {
	reqBody := createRecordRequest{
		Type:    recordType,
		Name:    name,
		Content: content,
		TTL:     ttl,
		Proxied: proxied,
	}

	bodyBytes, err := json.Marshal(reqBody)
	if err != nil {
		return "", fmt.Errorf("marshaling request: %w", err)
	}

	path := fmt.Sprintf("/zones/%s/dns_records", zoneID)
	resp, err := c.doRequest(ctx, http.MethodPost, path, strings.NewReader(string(bodyBytes)))
	if err != nil {
		return "", fmt.Errorf("creating record: %w", err)
	}

	// Cloudflare accepted the record. An unreadable reply costs only its ID.
	var stored dnsRecord
	if err := json.Unmarshal(resp.Result, &stored); err != nil {
		stored.ID = ""
	}

	c.logger.Info("created DNS record",
		slog.String("zone_id", zoneID),
		slog.String("type", recordType),
		slog.String("name", name),
		slog.String("content", content),
		slog.Int("ttl", ttl),
		slog.Bool("proxied", proxied),
	)

	return stored.ID, nil
}

// CreateSRVRecord creates an SRV record in the specified zone.
// The name should be in the format "_service._proto.name" (e.g., "_minecraft._tcp.example.com").
func (c *Client) CreateSRVRecord(ctx context.Context, zoneID string, name string, priority, weight, port uint16, target string, ttl int) error {
	reqBody := createRecordRequest{
		Type: "SRV",
		Name: name,
		TTL:  ttl,
		Data: &srvRecordData{
			Priority: priority,
			Weight:   weight,
			Port:     port,
			Target:   target,
		},
	}

	bodyBytes, err := json.Marshal(reqBody)
	if err != nil {
		return fmt.Errorf("marshaling request: %w", err)
	}

	path := fmt.Sprintf("/zones/%s/dns_records", zoneID)
	_, err = c.doRequest(ctx, http.MethodPost, path, strings.NewReader(string(bodyBytes)))
	if err != nil {
		return fmt.Errorf("creating SRV record: %w", err)
	}

	c.logger.Info("created SRV record",
		slog.String("zone_id", zoneID),
		slog.String("name", name),
		slog.Uint64("priority", uint64(priority)),
		slog.Uint64("weight", uint64(weight)),
		slog.Uint64("port", uint64(port)),
		slog.String("target", target),
		slog.Int("ttl", ttl),
	)

	return nil
}

// CreateMXRecord creates an MX record in the specified zone.
// target is the mail exchanger hostname and preference is the RFC 1035 MX
// preference, which the Cloudflare API carries in the top-level "priority"
// field alongside "content".
func (c *Client) CreateMXRecord(ctx context.Context, zoneID, name, target string, preference uint16, ttl int) error {
	reqBody := createRecordRequest{
		Type:     "MX",
		Name:     name,
		Content:  target,
		TTL:      ttl,
		Priority: &preference,
	}

	bodyBytes, err := json.Marshal(reqBody)
	if err != nil {
		return fmt.Errorf("marshaling request: %w", err)
	}

	path := fmt.Sprintf("/zones/%s/dns_records", zoneID)
	_, err = c.doRequest(ctx, http.MethodPost, path, strings.NewReader(string(bodyBytes)))
	if err != nil {
		return fmt.Errorf("creating MX record: %w", err)
	}

	c.logger.Info("created MX record",
		slog.String("zone_id", zoneID),
		slog.String("name", name),
		slog.String("target", target),
		slog.Uint64("preference", uint64(preference)),
		slog.Int("ttl", ttl),
	)

	return nil
}

// UpdateMXRecord updates an MX record by ID, replacing its mail exchanger,
// preference and TTL.
func (c *Client) UpdateMXRecord(ctx context.Context, zoneID, recordID, name, target string, preference uint16, ttl int) error {
	reqBody := createRecordRequest{
		Type:     "MX",
		Name:     name,
		Content:  target,
		TTL:      ttl,
		Priority: &preference,
	}

	bodyBytes, err := json.Marshal(reqBody)
	if err != nil {
		return fmt.Errorf("marshaling request: %w", err)
	}

	path := fmt.Sprintf("/zones/%s/dns_records/%s", zoneID, recordID)
	_, err = c.doRequest(ctx, http.MethodPatch, path, strings.NewReader(string(bodyBytes)))
	if err != nil {
		return fmt.Errorf("updating MX record: %w", err)
	}

	c.logger.Info("updated MX record",
		slog.String("zone_id", zoneID),
		slog.String("record_id", recordID),
		slog.String("name", name),
		slog.String("target", target),
		slog.Uint64("preference", uint64(preference)),
		slog.Int("ttl", ttl),
	)

	return nil
}

// DeleteRecord deletes a DNS record by ID.
func (c *Client) DeleteRecord(ctx context.Context, zoneID, recordID string) error {
	path := fmt.Sprintf("/zones/%s/dns_records/%s", zoneID, recordID)
	_, err := c.doRequest(ctx, http.MethodDelete, path, nil)
	if err != nil {
		return fmt.Errorf("deleting record: %w", err)
	}

	c.logger.Info("deleted DNS record",
		slog.String("zone_id", zoneID),
		slog.String("record_id", recordID),
	)

	return nil
}

// UpdateRecord updates a DNS record by ID.
// The recordType, content, ttl, and proxied parameters specify the new values.
func (c *Client) UpdateRecord(ctx context.Context, zoneID, recordID, recordType, name, content string, ttl int, proxied bool) error {
	reqBody := createRecordRequest{
		Type:    recordType,
		Name:    name,
		Content: content,
		TTL:     ttl,
		Proxied: proxied,
	}

	bodyBytes, err := json.Marshal(reqBody)
	if err != nil {
		return fmt.Errorf("marshaling request: %w", err)
	}

	path := fmt.Sprintf("/zones/%s/dns_records/%s", zoneID, recordID)
	resp, err := c.doRequest(ctx, http.MethodPatch, path, strings.NewReader(string(bodyBytes)))
	if err != nil {
		return fmt.Errorf("updating record: %w", err)
	}

	var updated dnsRecord
	if err := json.Unmarshal(resp.Result, &updated); err != nil {
		return fmt.Errorf("parsing updated record response: %w", err)
	}
	if updated.ID == "" {
		return fmt.Errorf("parsing updated record response: missing record ID")
	}

	if differences := updateResponseDifferences(updated, reqBody); len(differences) > 0 {
		c.logger.Warn("Cloudflare update response differs from request",
			slog.String("zone_id", zoneID),
			slog.String("record_id", updated.ID),
			slog.Any("differences", differences),
			slog.String("requested_type", recordType),
			slog.String("actual_type", updated.Type),
			slog.String("requested_name", name),
			slog.String("actual_name", updated.Name),
			slog.String("requested_content", content),
			slog.String("actual_content", updated.Content),
			slog.Int("requested_ttl", ttl),
			slog.Int("actual_ttl", updated.TTL),
			slog.Bool("requested_proxied", proxied),
			slog.Bool("actual_proxied", updated.Proxied),
		)
	}

	// Log the accepted state returned by Cloudflare, not merely the values sent
	// in the request. Cloudflare may normalize fields while still returning a
	// successful response.
	c.logger.Info("updated DNS record",
		slog.String("zone_id", zoneID),
		slog.String("record_id", updated.ID),
		slog.String("type", updated.Type),
		slog.String("name", updated.Name),
		slog.String("content", updated.Content),
		slog.Int("ttl", updated.TTL),
		slog.Bool("proxied", updated.Proxied),
	)

	return nil
}

func updateResponseDifferences(actual dnsRecord, requested createRecordRequest) []string {
	var differences []string
	if !strings.EqualFold(actual.Type, requested.Type) {
		differences = append(differences, "type")
	}
	if !equalDNSName(actual.Name, requested.Name) {
		differences = append(differences, "name")
	}
	if !equalRecordContent(requested.Type, actual.Content, requested.Content) {
		differences = append(differences, "content")
	}
	if actual.TTL != requested.TTL {
		differences = append(differences, "ttl")
	}
	if actual.Proxied != requested.Proxied {
		differences = append(differences, "proxied")
	}
	return differences
}

func equalDNSName(a, b string) bool {
	return strings.EqualFold(strings.TrimSuffix(a, "."), strings.TrimSuffix(b, "."))
}

func equalRecordContent(recordType, a, b string) bool {
	switch strings.ToUpper(recordType) {
	case "A", "AAAA":
		aAddr, aErr := netip.ParseAddr(a)
		bAddr, bErr := netip.ParseAddr(b)
		return aErr == nil && bErr == nil && aAddr == bAddr
	case "CNAME":
		return equalDNSName(a, b)
	default:
		return a == b
	}
}

// FindRecords returns every page of the DNS records with this name and type.
func (c *Client) FindRecords(ctx context.Context, zoneID, recordType, name string) ([]dnsRecord, error) {
	params := url.Values{}
	params.Set("type", recordType)
	params.Set("name", name)

	records, err := c.listPages(ctx, zoneID, params)
	if err != nil {
		return nil, fmt.Errorf("finding record: %w", err)
	}
	return records, nil
}

// FindRecord finds the first DNS record by name and type in the given zone.
// Callers that need to distinguish members of a multi-value RRset must use
// FindRecords and match the record value before mutating it.
func (c *Client) FindRecord(ctx context.Context, zoneID, recordType, name string) (*dnsRecord, error) {
	records, err := c.FindRecords(ctx, zoneID, recordType, name)
	if err != nil {
		return nil, err
	}

	if len(records) == 0 {
		return nil, nil // Not found
	}

	return &records[0], nil
}
