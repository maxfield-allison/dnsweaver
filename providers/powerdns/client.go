package powerdns

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/maxfield-allison/dnsweaver/pkg/httputil"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// apiRecord is a single record entry within a PowerDNS rrset.
type apiRecord struct {
	Content  string `json:"content"`
	Disabled bool   `json:"disabled"`
}

// UnmarshalJSON distinguishes explicitly active records from incomplete data.
func (r *apiRecord) UnmarshalJSON(data []byte) error {
	var wire struct {
		Content  *string `json:"content"`
		Disabled *bool   `json:"disabled"`
	}
	if err := json.Unmarshal(data, &wire); err != nil {
		return err
	}
	if wire.Content == nil || wire.Disabled == nil {
		return errors.New("PowerDNS record is missing content or disabled status")
	}
	r.Content, r.Disabled = *wire.Content, *wire.Disabled
	return nil
}

// rrset is a PowerDNS resource record set: all records sharing a name+type.
// ChangeType is only set on PATCH requests ("REPLACE" or "DELETE").
type rrset struct {
	Name       string      `json:"name"`
	Type       string      `json:"type"`
	TTL        int         `json:"ttl"`
	ChangeType string      `json:"changetype,omitempty"`
	Records    []apiRecord `json:"records,omitempty"`
}

// zoneResponse is the subset of the PowerDNS zone object dnsweaver consumes.
type zoneResponse struct {
	Name   string  `json:"name"`
	RRsets []rrset `json:"rrsets"`
}

// patchRequest is the body of a PATCH .../zones/{zone} call.
type patchRequest struct {
	RRsets []rrset `json:"rrsets"`
}

// apiErrorBody is the PowerDNS error envelope ({"error": "..."}).
type apiErrorBody struct {
	Error string `json:"error"`
}

// canonicalize ensures a name ends in exactly one trailing dot, the canonical
// form PowerDNS uses for rrset names and CNAME/SRV targets.
func canonicalize(name string) string {
	if name == "" {
		return "."
	}
	if strings.HasSuffix(name, ".") {
		return name
	}
	return name + "."
}

// stripDot removes a single trailing dot so the rest of dnsweaver sees bare names.
func stripDot(name string) string {
	return strings.TrimSuffix(name, ".")
}

// quoteTXT formats bare payload as DNS character strings for the PowerDNS API.
func quoteTXT(s string) string {
	const maxCharacterStringBytes = 255
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		if i > 0 && i%maxCharacterStringBytes == 0 {
			b.WriteString(`" "`)
		}
		c := s[i]
		switch {
		case c == '"' || c == '\\':
			b.WriteByte('\\')
			b.WriteByte(c)
		case c < 32 || c >= 127:
			b.WriteByte('\\')
			b.WriteByte('0' + c/100)
			b.WriteByte('0' + c/10%10)
			b.WriteByte('0' + c%10)
		default:
			b.WriteByte(c)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// unquoteTXT joins valid quoted segments as one logical payload. PowerDNS
// also accepts bare content, which is already the payload.
func unquoteTXT(s string) (string, error) {
	if !strings.HasPrefix(s, `"`) {
		return s, nil
	}
	if payload, ok := provider.DecodeTXTStrings(s); ok {
		return payload, nil
	}
	return "", fmt.Errorf("malformed PowerDNS TXT presentation")
}

// encodeSRVContent builds PowerDNS SRV content: "<prio> <weight> <port> <target.>".
func encodeSRVContent(srv *provider.SRVData, target string) string {
	return fmt.Sprintf("%d %d %d %s", srv.Priority, srv.Weight, srv.Port, canonicalize(target))
}

// parseSRVContent parses PowerDNS SRV content into SRVData and the bare target.
func parseSRVContent(content string) (*provider.SRVData, string, error) {
	fields := strings.Fields(content)
	if len(fields) != 4 {
		return nil, "", fmt.Errorf("invalid SRV content %q: expected 4 fields", content)
	}
	prio, err := strconv.ParseUint(fields[0], 10, 16)
	if err != nil {
		return nil, "", fmt.Errorf("invalid SRV priority %q: %w", fields[0], err)
	}
	weight, err := strconv.ParseUint(fields[1], 10, 16)
	if err != nil {
		return nil, "", fmt.Errorf("invalid SRV weight %q: %w", fields[1], err)
	}
	port, err := strconv.ParseUint(fields[2], 10, 16)
	if err != nil {
		return nil, "", fmt.Errorf("invalid SRV port %q: %w", fields[2], err)
	}
	return &provider.SRVData{
		Priority: uint16(prio),
		Weight:   uint16(weight),
		Port:     uint16(port),
	}, stripDot(fields[3]), nil
}

// recordContent converts a provider.Record's value into PowerDNS rrset content.
func recordContent(rec provider.Record) (string, error) {
	switch rec.Type {
	case provider.RecordTypeA, provider.RecordTypeAAAA:
		return rec.Target, nil
	case provider.RecordTypeCNAME:
		return canonicalize(rec.Target), nil
	case provider.RecordTypeTXT:
		return quoteTXT(rec.Target), nil
	case provider.RecordTypeSRV:
		if rec.SRV == nil {
			return "", fmt.Errorf("SRV record requires SRV data")
		}
		return encodeSRVContent(rec.SRV, rec.Target), nil
	default:
		return "", fmt.Errorf("unsupported record type %v", rec.Type)
	}
}

// decodeContent converts PowerDNS rrset content back into provider.Record fields.
func decodeContent(rt provider.RecordType, content string) (target string, srv *provider.SRVData, err error) {
	switch rt {
	case provider.RecordTypeA, provider.RecordTypeAAAA:
		return content, nil, nil
	case provider.RecordTypeCNAME:
		return stripDot(content), nil, nil
	case provider.RecordTypeTXT:
		target, err = unquoteTXT(content)
		return target, nil, err
	case provider.RecordTypeSRV:
		s, tgt, perr := parseSRVContent(content)
		if perr != nil {
			return "", nil, perr
		}
		return tgt, s, nil
	default:
		return "", nil, fmt.Errorf("unsupported record type %v", rt)
	}
}

// apiVersion is the PowerDNS HTTP API version segment.
const apiVersion = "v1"

// errZoneNotFound is returned when the PowerDNS API responds 404 for the zone.
// The provider translates it into an actionable, operator-facing message.
var errZoneNotFound = errors.New("zone not found")

// Client is a PowerDNS Authoritative HTTP API client.
type Client struct {
	baseURL    string // e.g. http://ns1:8081 (no trailing slash, no /api/v1)
	apiKey     string
	serverID   string
	httpClient *http.Client
	logger     *slog.Logger
}

// ClientOption is a functional option for configuring the Client.
type ClientOption func(*Client)

// WithHTTPClient sets a pre-configured HTTP client (with shared TLS/timeout/UA).
func WithHTTPClient(hc *http.Client) ClientOption {
	return func(c *Client) {
		if hc != nil {
			c.httpClient = hc
		}
	}
}

// WithLogger sets a custom logger.
func WithLogger(l *slog.Logger) ClientOption {
	return func(c *Client) {
		if l != nil {
			c.logger = l
		}
	}
}

// NewClient creates a PowerDNS API client. baseURL is the server root
// (e.g. http://ns1:8081); /api/v1/... paths are appended internally.
func NewClient(baseURL, apiKey, serverID string, opts ...ClientOption) *Client {
	c := &Client{
		baseURL:    strings.TrimRight(baseURL, "/"),
		apiKey:     apiKey,
		serverID:   serverID,
		httpClient: http.DefaultClient,
		logger:     slog.Default(),
	}
	for _, opt := range opts {
		opt(c)
	}
	return c
}

// zonePath builds the API path for the configured zone.
func (c *Client) zonePath(zone string) string {
	return fmt.Sprintf("/api/%s/servers/%s/zones/%s",
		apiVersion, url.PathEscape(c.serverID), url.PathEscape(canonicalize(zone)))
}

// doRequest performs an HTTP request and returns the successful body. Reads
// require HTTP 200 because other 2xx statuses do not confirm a full response.
func (c *Client) doRequest(ctx context.Context, method, path string, body io.Reader) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, body)
	if err != nil {
		return nil, fmt.Errorf("creating request: %w", err)
	}
	req.Header.Set("X-API-Key", c.apiKey)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	c.logger.Debug("powerdns API request",
		slog.String("method", method),
		slog.String("path", path),
	)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", provider.ErrProviderUnavailable, err)
	}
	defer resp.Body.Close()

	respBody, err := httputil.ReadBody(resp, 0)
	if err != nil {
		return nil, fmt.Errorf("reading response body: %w", err)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, c.mapError(resp.StatusCode, respBody)
	}
	if method == http.MethodGet && (resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Range") != "") {
		return nil, fmt.Errorf("incomplete PowerDNS response: expected an entire response, got HTTP %d", resp.StatusCode)
	}
	return respBody, nil
}

// mapError translates a non-2xx response into an error wrapping the
// appropriate sentinel. PowerDNS returns {"error": "..."} bodies.
func (c *Client) mapError(status int, body []byte) error {
	msg := strings.TrimSpace(string(body))
	var e apiErrorBody
	if json.Unmarshal(body, &e) == nil && e.Error != "" {
		msg = e.Error
	}
	switch {
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return fmt.Errorf("%w: %s", provider.ErrUnauthorized, msg)
	case status == http.StatusNotFound:
		return errZoneNotFound
	case status == http.StatusUnprocessableEntity:
		return fmt.Errorf("powerdns rejected request (422): %s", msg)
	case status >= 500:
		return fmt.Errorf("%w: server returned %d: %s", provider.ErrProviderUnavailable, status, msg)
	default:
		return fmt.Errorf("powerdns API error (status %d): %s", status, msg)
	}
}

// Ping verifies API connectivity and authentication by listing servers. It
// does not check for a specific zone (that is the provider's responsibility).
func (c *Client) Ping(ctx context.Context) error {
	_, err := c.doRequest(ctx, http.MethodGet, fmt.Sprintf("/api/%s/servers", apiVersion), nil)
	return err
}

// GetZone fetches the full zone object including its rrsets.
func (c *Client) GetZone(ctx context.Context, zone string) (*zoneResponse, error) {
	body, err := c.doRequest(ctx, http.MethodGet, c.zonePath(zone), nil)
	if err != nil {
		return nil, err
	}
	var wire struct {
		Name   string `json:"name"`
		RRsets []struct {
			rrset
			TTL *int `json:"ttl"`
		} `json:"rrsets"`
	}
	if err := json.Unmarshal(body, &wire); err != nil {
		return nil, fmt.Errorf("parsing zone response: %w", err)
	}
	if !strings.EqualFold(wire.Name, canonicalize(zone)) || wire.RRsets == nil {
		return nil, errors.New("PowerDNS returned an unexpected zone name or omitted its record sets")
	}
	type rrsetIdentity struct{ name, recordType string }
	seen := make(map[rrsetIdentity]struct{}, len(wire.RRsets))
	result := &zoneResponse{Name: wire.Name, RRsets: make([]rrset, 0, len(wire.RRsets))}
	for _, entry := range wire.RRsets {
		rs := entry.rrset
		if !strings.HasSuffix(rs.Name, ".") || rs.Type == "" || rs.Records == nil {
			return nil, errors.New("PowerDNS returned an incomplete record set")
		}
		rs.Type = strings.ToUpper(rs.Type)
		id := rrsetIdentity{strings.ToLower(rs.Name), rs.Type}
		if _, exists := seen[id]; exists {
			return nil, fmt.Errorf("PowerDNS returned duplicate record sets for %s %s", rs.Name, rs.Type)
		}
		seen[id] = struct{}{}
		if entry.TTL != nil {
			rs.TTL = *entry.TTL
		} else if len(rs.Records) > 0 {
			return nil, fmt.Errorf("PowerDNS did not report a TTL for %s %s", rs.Name, rs.Type)
		}
		result.RRsets = append(result.RRsets, rs)
	}
	return result, nil
}

// PatchRRsets applies one or more rrset changes (REPLACE/DELETE) to the zone.
func (c *Client) PatchRRsets(ctx context.Context, zone string, rrsets []rrset) error {
	type patchRRset struct {
		rrset
		TTL *int `json:"ttl,omitempty"`
	}
	wire := struct {
		RRsets []patchRRset `json:"rrsets"`
	}{RRsets: make([]patchRRset, 0, len(rrsets))}
	for _, rs := range rrsets {
		entry := patchRRset{rrset: rs}
		if rs.ChangeType != "DELETE" {
			entry.TTL = &rs.TTL
		}
		wire.RRsets = append(wire.RRsets, entry)
	}
	payload, err := json.Marshal(wire)
	if err != nil {
		return fmt.Errorf("marshaling patch request: %w", err)
	}
	_, err = c.doRequest(ctx, http.MethodPatch, c.zonePath(zone), bytes.NewReader(payload))
	return err
}
