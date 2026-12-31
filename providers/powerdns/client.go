package powerdns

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

	"github.com/miekg/dns"

	"github.com/maxfield-allison/dnsweaver/pkg/httputil"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// apiRecord is a single record entry within a PowerDNS rrset.
type apiRecord struct {
	Content  string `json:"content"`
	Disabled bool   `json:"disabled"`
}

// UnmarshalJSON distinguishes disabled=false from an unknown state. Missing
// data must not be interpreted as permission to modify a record.
func (a *apiRecord) UnmarshalJSON(data []byte) error {
	var row struct {
		Content  *string `json:"content"`
		Disabled *bool   `json:"disabled"`
	}
	if err := json.Unmarshal(data, &row); err != nil {
		return err
	}
	if row.Content == nil || row.Disabled == nil {
		return errors.New("incomplete PowerDNS record: content and disabled are required")
	}
	a.Content, a.Disabled = *row.Content, *row.Disabled
	return nil
}

// rrset is a PowerDNS resource record set: all records sharing a name+type.
type rrset struct {
	Name    string      `json:"name"`
	Type    string      `json:"type"`
	TTL     int         `json:"ttl"`
	Records []apiRecord `json:"records,omitempty"`
}

// UnmarshalJSON requires a reported TTL for populated sets, including when the TTL is zero.
func (rs *rrset) UnmarshalJSON(data []byte) error {
	type fields rrset
	row := struct {
		*fields
		TTL *int `json:"ttl"`
	}{fields: (*fields)(rs)}
	if err := json.Unmarshal(data, &row); err != nil {
		return err
	}
	if row.TTL == nil {
		if len(rs.Records) > 0 {
			return fmt.Errorf("PowerDNS record set %q %s is missing its TTL", rs.Name, rs.Type)
		}
		rs.TTL = 0
	} else {
		rs.TTL = *row.TTL
	}
	return nil
}

// zoneResponse is the subset of the PowerDNS zone object dnsweaver consumes.
type zoneResponse struct {
	Name   string  `json:"name"`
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
	var values [3]uint16
	for i, field := range [3]string{"priority", "weight", "port"} {
		content = strings.TrimLeft(content, " \t")
		end := strings.IndexAny(content, " \t")
		if end == -1 {
			return nil, "", fmt.Errorf("invalid SRV content: expected priority, weight, port and target")
		}
		value, err := strconv.ParseUint(content[:end], 10, 16)
		if err != nil {
			return nil, "", fmt.Errorf("invalid SRV %s", field)
		}
		values[i] = uint16(value)
		content = content[end:]
	}
	target, err := decodeRecordTarget(strings.Trim(content, " \t"))
	if err != nil {
		return nil, "", fmt.Errorf("invalid SRV target: %w", err)
	}
	return &provider.SRVData{
		Priority: values[0],
		Weight:   values[1],
		Port:     values[2],
	}, target, nil
}

func decodeRecordTarget(content string) (string, error) {
	if content == "" {
		return "", fmt.Errorf("missing DNS name")
	}
	// PackDomainName checks DNS label and wire lengths. Require a single
	// presentation name here while retaining escaped characters in labels.
	for i := 0; i < len(content); i++ {
		if content[i] == '\\' {
			i++
			continue
		}
		if content[i] <= ' ' || content[i] == 127 {
			return "", fmt.Errorf("unescaped whitespace or control character in DNS name")
		}
	}
	var wire [255]byte
	name := dns.Fqdn(content)
	if _, err := dns.PackDomainName(name, wire[:], 0, nil, false); err != nil {
		return "", fmt.Errorf("invalid DNS name: %w", err)
	}
	return stripDot(name), nil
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
func decodeContent(rt provider.RecordType, content string) (string, *provider.SRVData, error) {
	switch rt {
	case provider.RecordTypeA, provider.RecordTypeAAAA:
		addr, err := netip.ParseAddr(content)
		if err != nil || addr.Zone() != "" || addr.Is4() != (rt == provider.RecordTypeA) {
			return "", nil, fmt.Errorf("invalid %s address", rt)
		}
		return content, nil, nil
	case provider.RecordTypeCNAME:
		target, err := decodeRecordTarget(content)
		return target, nil, err
	case provider.RecordTypeTXT:
		target, err := unquoteTXT(content)
		return target, nil, err
	case provider.RecordTypeSRV:
		srv, target, err := parseSRVContent(content)
		return target, srv, err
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

// doRequest performs an HTTP request and returns the 2xx body. Non-2xx and
// transport errors are mapped to package/shared sentinels via mapError.
func (c *Client) doRequest(ctx context.Context, method, path string, body io.Reader) (result []byte, err error) {
	// A server or proxy can repeat the key in its answer, and callers log it.
	defer func() { err = httputil.RedactRequestError(err, c.apiKey) }()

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
		return nil, fmt.Errorf("expected a complete PowerDNS response, got HTTP %d", resp.StatusCode)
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
	var z zoneResponse
	if err := json.Unmarshal(body, &z); err != nil {
		return nil, fmt.Errorf("parsing zone response: %w", err)
	}
	if !strings.EqualFold(z.Name, canonicalize(zone)) || z.RRsets == nil {
		return nil, errors.New("PowerDNS returned an unexpected zone or missing record sets")
	}
	type key struct{ name, kind string }
	seen := make(map[key]struct{}, len(z.RRsets))
	for i := range z.RRsets {
		rs := &z.RRsets[i]
		if !strings.HasSuffix(rs.Name, ".") || rs.Type == "" || rs.Records == nil {
			return nil, errors.New("incomplete PowerDNS record set")
		}
		rs.Type = strings.ToUpper(rs.Type)
		k := key{strings.ToLower(rs.Name), rs.Type}
		if _, ok := seen[k]; ok {
			return nil, errors.New("duplicate PowerDNS record set")
		}
		seen[k] = struct{}{}
	}
	return &z, nil
}
