package pfsense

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

// client is a low-level HTTP client for the pfSense REST API, as provided by
// the community pfSense-pkg-RESTAPI package (https://pfrest.org), REST API v2.
// It knows about authentication, transport, and the pfrest response envelope,
// but not about DNS concepts — those live on the Provider, which composes this
// client with a resolver.
//
// Auth is a single API key sent in the X-API-Key header. Mutations use the
// resource-appropriate HTTP verb (POST create, filtered DELETE remove), and
// every response is wrapped in pfrest's {code,status,response_id,message,
// data} envelope.
type client struct {
	baseURL    string
	apiKey     string
	res        resolver
	httpClient *http.Client
	logger     *slog.Logger
}

// clientOption configures a client at construction time.
type clientOption func(*client)

// withHTTPClient overrides the HTTP client (primarily for tests and to inject
// the framework-configured transport with unified TLS settings).
func withHTTPClient(h *http.Client) clientOption {
	return func(c *client) {
		if h != nil {
			c.httpClient = h
		}
	}
}

// withLogger sets a structured logger.
func withLogger(logger *slog.Logger) clientOption {
	return func(c *client) {
		if logger != nil {
			c.logger = logger
		}
	}
}

// newClient constructs a client for the given resolver. baseURL must be an
// absolute URL with scheme (http:// or https://); trailing slashes are trimmed
// so path concatenation is unambiguous.
func newClient(baseURL, apiKey string, res resolver, opts ...clientOption) *client {
	c := &client{
		baseURL:    strings.TrimRight(baseURL, "/"),
		apiKey:     apiKey,
		res:        res,
		httpClient: httputil.DefaultClient(),
		logger:     slog.Default(),
	}
	for _, o := range opts {
		o(c)
	}
	return c
}

// envelope is the common pfrest v2 response wrapper. The HTTP status code
// normally mirrors Code. Validate both so an error envelope or an unrelated
// JSON response cannot be mistaken for a successful inventory.
type envelope struct {
	Code       int             `json:"code"`
	Status     string          `json:"status"`
	ResponseID string          `json:"response_id"`
	Message    string          `json:"message"`
	Data       json.RawMessage `json:"data"`
	httpStatus int
}

// wireOverride is the pfrest wire shape of a DNS host override. The ip field is
// an array on the DNS Resolver (Unbound) and a scalar on the DNS Forwarder
// (Dnsmasq), so it is decoded via RawMessage and normalized per resolver.
type wireOverride struct {
	ID     json.Number     `json:"id,omitempty"`
	Host   string          `json:"host"`
	Domain string          `json:"domain"`
	IP     json.RawMessage `json:"ip"`
	Descr  string          `json:"descr"`
}

// do issues a request against the pfrest API and returns the decoded envelope
// on success. Non-2xx responses are mapped to the framework's provider
// sentinels so callers can use errors.Is.
func (c *client) do(ctx context.Context, method, path, rawQuery string, body any) (envelope, error) {
	reqURL := c.baseURL + path
	if rawQuery != "" {
		reqURL += "?" + rawQuery
	}

	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return envelope{}, fmt.Errorf("encoding request body: %w", err)
		}
		reader = bytes.NewReader(encoded)
	}

	if method != http.MethodGet {
		ctx = provider.TraceWrite(ctx)
	}
	req, err := http.NewRequestWithContext(ctx, method, reqURL, reader)
	if err != nil {
		return envelope{}, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("X-API-Key", c.apiKey)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	c.logger.Debug("pfsense request",
		slog.String("method", method),
		slog.String("path", path),
	)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return envelope{}, provider.Unanswered(ctx, fmt.Errorf("%w: %w", provider.ErrProviderUnavailable, err))
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, err := httputil.ReadBody(resp, 0)
	if err != nil {
		return envelope{}, provider.Unanswered(ctx, fmt.Errorf("reading response body: %w", err))
	}

	var env envelope
	// A decode failure is tolerated for error statuses (pfSense can return a
	// bare HTML error page); it is only fatal when the status says success.
	decodeErr := json.Unmarshal(respBody, &env)

	if statusErr := mapStatusError(resp.StatusCode, env.Message, respBody); statusErr != nil {
		return envelope{}, statusErr
	}
	if decodeErr != nil {
		return envelope{}, fmt.Errorf("decoding pfsense response: %w (body: %s)", decodeErr, truncate(string(respBody)))
	}
	if env.Code < http.StatusOK || env.Code >= http.StatusMultipleChoices {
		if err := mapStatusError(env.Code, env.Message, respBody); err != nil {
			return envelope{}, err
		}
		return envelope{}, fmt.Errorf("pfsense response is missing a successful envelope code")
	}
	env.httpStatus = resp.StatusCode
	return env, nil
}

// list returns every host override for the configured resolver, including
// operator-managed ones (the provider filters by ownership).
func (c *client) list(ctx context.Context) ([]hostOverride, error) {
	env, err := c.do(ctx, http.MethodGet, c.res.plural, "", nil)
	if err != nil {
		return nil, err
	}
	if env.httpStatus != http.StatusOK || env.Code != http.StatusOK || env.Status != "ok" ||
		(env.ResponseID != "" && env.ResponseID != "SUCCESS") {
		return nil, fmt.Errorf("pfsense host override list did not confirm HTTP 200 and a successful envelope (HTTP %d, code %d)", env.httpStatus, env.Code)
	}
	rows, err := decodeRows(env.Data)
	if err != nil {
		return nil, fmt.Errorf("decoding pfsense host override list: %w", err)
	}
	return rows, nil
}

// decodeRows decodes the data array of a reply that carries host overrides. A
// reply without the array is an error, never an empty answer.
func decodeRows(data json.RawMessage) ([]hostOverride, error) {
	var rows []*wireOverride
	if err := json.Unmarshal(data, &rows); err != nil {
		return nil, err
	}
	if rows == nil {
		return nil, fmt.Errorf("the reply is missing the data array")
	}
	out := make([]hostOverride, 0, len(rows))
	for i, row := range rows {
		if row == nil {
			return nil, fmt.Errorf("data row %d is null", i)
		}
		out = append(out, hostOverride{
			ID:     strings.TrimSpace(row.ID.String()),
			Host:   row.Host,
			Domain: row.Domain,
			IPs:    decodeIPs(row.IP),
			Descr:  row.Descr,
		})
	}
	return out, nil
}

// create adds a new host override.
func (c *client) create(ctx context.Context, ho hostOverride) error {
	payload, err := c.encodePayload(ho)
	if err != nil {
		return err
	}
	_, err = c.do(ctx, http.MethodPost, c.res.single, "", payload)
	return err
}

// removeMatching deletes the host overrides whose host, domain and description
// all equal the given values, through the plural endpoint's query filters, and
// returns the rows pfSense reports it removed. No position is sent, so a row
// that moved since it was read is neither missed nor swapped for another.
//
// The REST API treats a delete with no filters as "every row", so an empty
// value is refused here rather than sent. No filter on the address is sent: the
// REST API package documents arbitrary query filters, but exact matching of a
// value inside the Unbound address list has not been checked against a firewall,
// and a filter that never matches would make every delete a silent no-op.
func (c *client) removeMatching(ctx context.Context, host, domain, descr string) ([]hostOverride, error) {
	if host == "" || domain == "" || descr == "" {
		return nil, fmt.Errorf("filtered delete requires a host, a domain and a description, got %q, %q and %q", host, domain, descr)
	}
	q := url.Values{}
	q.Set("host", host)
	q.Set("domain", domain)
	q.Set("descr", descr)
	env, err := c.do(ctx, http.MethodDelete, c.res.plural, q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	rows, err := decodeRows(env.Data)
	if err != nil {
		return nil, fmt.Errorf("decoding pfsense filtered delete reply: %w", err)
	}
	return rows, nil
}

// apply reloads the resolver so pending changes take effect.
func (c *client) apply(ctx context.Context) error {
	_, err := c.do(ctx, http.MethodPost, c.res.apply, "", map[string]any{})
	return err
}

// encodePayload builds the pfrest request body for a host override. The ip
// field is serialized as an array for multi-IP resolvers (Unbound) and as a
// scalar otherwise (Dnsmasq). The body carries no id: no write names a row by
// its position.
func (c *client) encodePayload(ho hostOverride) (map[string]any, error) {
	if len(ho.IPs) == 0 {
		return nil, fmt.Errorf("host override %s.%s has no IP targets", ho.Host, ho.Domain)
	}
	payload := map[string]any{
		"host":   ho.Host,
		"domain": ho.Domain,
		"descr":  ho.Descr,
	}
	if c.res.multiIP {
		payload["ip"] = ho.IPs
	} else {
		if len(ho.IPs) > 1 {
			return nil, fmt.Errorf("the %s engine (DNS Forwarder) stores one IP per host override, got %d for %s.%s; use the unbound engine for dual-stack",
				c.res.name, len(ho.IPs), ho.Host, ho.Domain)
		}
		payload["ip"] = ho.IPs[0]
	}
	return payload, nil
}

// decodeIPs normalizes the pfrest ip field, which is an array on the DNS
// Resolver and a scalar string on the DNS Forwarder.
func decodeIPs(raw json.RawMessage) []string {
	if len(raw) == 0 {
		return nil
	}
	var list []string
	if err := json.Unmarshal(raw, &list); err == nil {
		return list
	}
	var single string
	if err := json.Unmarshal(raw, &single); err == nil && single != "" {
		return []string{single}
	}
	return nil
}

// mapStatusError translates common HTTP status codes into the framework's
// provider-level sentinel errors. message is the pfrest envelope message when
// available; body is the raw response for fallback context.
func mapStatusError(status int, message string, body []byte) error {
	detail := strings.TrimSpace(message)
	if detail == "" {
		detail = truncate(string(body))
	}
	switch {
	case status >= 200 && status < 300:
		return nil
	case status == http.StatusUnauthorized, status == http.StatusForbidden:
		return provider.ErrUnauthorized
	case status == http.StatusNotFound:
		return provider.ErrNotFound
	case status >= 500:
		return fmt.Errorf("%w: pfsense returned %d: %s", provider.ErrProviderUnavailable, status, detail)
	default:
		return fmt.Errorf("pfsense returned %d: %s", status, detail)
	}
}

// truncate caps a string for inclusion in error messages so a runaway HTML
// error page or huge JSON body doesn't drown the logs.
func truncate(s string) string {
	const n = 200
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
