// Package webhook implements the DNSWeaver provider interface for webhook-based DNS integrations.
package webhook

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/maxfield-allison/dnsweaver/pkg/httputil"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// Webhook API request/response types.
// These define the contract between DNSWeaver and webhook endpoints.

// RecordRequest is the request body for create operations.
type RecordRequest struct {
	Hostname string   `json:"hostname"`
	Type     string   `json:"type"`
	Value    string   `json:"value"`
	TTL      int      `json:"ttl"`
	SRV      *SRVData `json:"srv,omitempty"` // SRV-specific data (only for SRV records)
}

// SRVData contains SRV record-specific fields for webhook requests.
type SRVData struct {
	Priority uint16 `json:"priority"`
	Weight   uint16 `json:"weight"`
	Port     uint16 `json:"port"`
}

// DeleteRequest is the request body for delete operations.
type DeleteRequest struct {
	Hostname string   `json:"hostname"`
	Type     string   `json:"type,omitempty"`
	Value    string   `json:"value"`
	SRV      *SRVData `json:"srv,omitempty"`
}

// RecordResponse represents a single DNS record returned by the webhook.
type RecordResponse struct {
	Hostname string   `json:"hostname"`
	Type     string   `json:"type"`
	Value    string   `json:"value"`
	TTL      int      `json:"ttl,omitempty"`
	ID       string   `json:"id,omitempty"`
	SRV      *SRVData `json:"srv,omitempty"` // SRV-specific data (only for SRV records)

	ttlUnknown bool
}

// ErrorResponse is the expected error response format from webhooks.
type ErrorResponse struct {
	Error   string `json:"error"`
	Message string `json:"message,omitempty"`
	Code    int    `json:"code,omitempty"`
}

// Client is a webhook HTTP client.
type Client struct {
	baseURL    string
	authHeader string
	authToken  string
	secrets    []string // every form of the credentials, for redaction
	httpClient *http.Client
	logger     *slog.Logger
	retries    int
	retryDelay time.Duration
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

// WithRetries sets the number of retry attempts for transient failures.
func WithRetries(retries int) ClientOption {
	return func(c *Client) {
		if retries >= 0 {
			c.retries = retries
		}
	}
}

// WithRetryDelay sets the base delay between retry attempts.
func WithRetryDelay(delay time.Duration) ClientOption {
	return func(c *Client) {
		if delay >= 0 {
			c.retryDelay = delay
		}
	}
}

// NewClient creates a new webhook client.
func NewClient(baseURL string, timeout time.Duration, authHeader, authToken string, opts ...ClientOption) *Client {
	c := &Client{
		baseURL:    strings.TrimSuffix(baseURL, "/"),
		authHeader: authHeader,
		authToken:  authToken,
		httpClient: httputil.NewClient(&httputil.ClientConfig{Timeout: timeout}),
		logger:     slog.Default(),
		retries:    DefaultRetries,
		retryDelay: DefaultRetryDelay,
	}

	c.secrets = credentials(c.baseURL, authToken)

	for _, opt := range opts {
		opt(c)
	}

	return c
}

// isRetryable returns true if the status code indicates a transient failure.
func isRetryable(statusCode int) bool {
	switch statusCode {
	case http.StatusTooManyRequests,
		http.StatusBadGateway,
		http.StatusServiceUnavailable,
		http.StatusGatewayTimeout:
		return true
	default:
		return false
	}
}

// doRequest performs an HTTP request with retry logic.
func (c *Client) doRequest(ctx context.Context, method, path string, body io.Reader) (*http.Response, []byte, error) {
	return c.doRequestWithHeaders(ctx, method, path, body, nil)
}

// doRequestWithHeaders is doRequest with extra headers on every attempt. The
// protocol 2 identity and idempotency key travel this way, so a retry repeats
// the same key.
func (c *Client) doRequestWithHeaders(ctx context.Context, method, path string, body io.Reader, headers http.Header) (*http.Response, []byte, error) {
	reqURL := c.baseURL + path

	c.logger.Debug("making webhook request",
		slog.String("method", method),
		slog.String("url", safeURL(reqURL)),
	)

	if method != http.MethodGet {
		ctx = provider.TraceWrite(ctx)
	}

	var lastErr error
	for attempt := 0; attempt <= c.retries; attempt++ {
		if attempt > 0 {
			// Wait before retry with exponential backoff
			delay := c.retryDelay * time.Duration(1<<(attempt-1))
			c.logger.Debug("retrying request",
				slog.Int("attempt", attempt),
				slog.Duration("delay", delay),
			)
			select {
			case <-ctx.Done():
				return nil, nil, provider.Unanswered(ctx, fmt.Errorf("%w; last attempt: %w", ctx.Err(), lastErr))
			case <-time.After(delay):
			}

			// Re-read body if it was consumed (need to recreate for retry)
			// This is handled by the caller passing in a fresh reader
		}

		// Create a new body reader for this attempt if body is not nil
		var bodyReader io.Reader
		if body != nil {
			// For retries, we need to be able to re-read the body
			// The caller should pass a *bytes.Reader or similar
			if seeker, ok := body.(io.Seeker); ok {
				_, _ = seeker.Seek(0, io.SeekStart)
			}
			bodyReader = body
		}

		req, err := http.NewRequestWithContext(ctx, method, reqURL, bodyReader)
		if err != nil {
			// The cause quotes the URL, which can hold a password it failed to parse.
			return nil, nil, errors.New("creating request: the configured URL is not valid")
		}

		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		for name, values := range headers {
			req.Header[name] = values
		}

		// Add custom auth header if configured
		if c.authHeader != "" && c.authToken != "" {
			req.Header.Set(c.authHeader, c.authToken)
		}

		resp, err := c.httpClient.Do(req)
		if err != nil {
			lastErr = provider.Unanswered(ctx, fmt.Errorf("executing request: %w", c.safeError(err)))
			continue // Retry on network errors
		}

		respBody, err := httputil.ReadBody(resp, 0)
		resp.Body.Close()
		if err != nil {
			lastErr = provider.Unanswered(ctx, fmt.Errorf("reading response body: %w", c.safeError(err)))
			continue
		}

		// Check if we should retry
		if isRetryable(resp.StatusCode) && attempt < c.retries {
			lastErr = fmt.Errorf("server returned %d", resp.StatusCode)
			continue
		}

		return resp, respBody, nil
	}

	return nil, nil, fmt.Errorf("max retries exceeded: %w", lastErr)
}

// Ping checks connectivity to the webhook endpoint.
// Sends GET /ping and expects 200 OK.
func (c *Client) Ping(ctx context.Context) error {
	resp, _, err := c.doRequest(ctx, http.MethodGet, "/ping", nil)
	if err != nil {
		return fmt.Errorf("ping failed: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("ping failed: unexpected status %d", resp.StatusCode)
	}

	return nil
}

// List retrieves all DNS records from the webhook.
// Sends GET /list and expects a JSON array of RecordResponse.
func (c *Client) List(ctx context.Context) ([]RecordResponse, error) {
	resp, body, err := c.doRequest(ctx, http.MethodGet, "/list", nil)
	if err != nil {
		return nil, fmt.Errorf("list failed: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		return nil, c.statusError("list", resp.StatusCode, body)
	}

	records, err := decodeInventory(body)
	if err != nil {
		return nil, fmt.Errorf("parsing list response: %w", c.safeError(err))
	}

	c.logger.Debug("listed records from webhook",
		slog.Int("count", len(records)),
	)

	return records, nil
}

// Capabilities asks the receiver which protocol it speaks. It returns nil, with
// no error, when the receiver offers no handshake, which is what every
// protocol 1 receiver does. An answer that is not a protocol declaration, such
// as the page a catch-all route returns, counts as no handshake. An error means
// the answer is unknown, so the caller must not assume protocol 1.
func (c *Client) Capabilities(ctx context.Context) (*Capabilities, error) {
	resp, body, err := c.doRequest(ctx, http.MethodGet, pathCapabilities, nil)
	if err != nil {
		return nil, fmt.Errorf("capabilities failed: %w", err)
	}
	status := resp.StatusCode
	switch status {
	case http.StatusOK:
	case http.StatusBadRequest, http.StatusNotFound, http.StatusMethodNotAllowed, http.StatusNotImplemented:
		return nil, nil
	default:
		return nil, c.statusError("capabilities", status, body)
	}
	var caps Capabilities
	if err := json.Unmarshal(body, &caps); err != nil || caps.Protocol == 0 {
		return nil, nil //nolint:nilerr // A body that is not a declaration is a protocol 1 receiver's catch-all, not a failure.
	}
	return &caps, nil
}

// createV2 sends POST /create with the owner and idempotency key.
func (c *Client) createV2(ctx context.Context, id call, request RecordRequest) (createOutcome, error) {
	status, body, err := c.postCreate(ctx, id, request)
	if err != nil {
		return outcomeExisting, err
	}
	switch status {
	case http.StatusCreated:
		c.logCreate(request)
		return outcomeInserted, nil
	case http.StatusOK:
		return outcomeReplayed, nil
	case http.StatusConflict, http.StatusNoContent:
		return outcomeExisting, nil
	default:
		return outcomeExisting, c.statusError(createOperation(request), status, body)
	}
}

// ListOwned sends GET /owned and returns what the receiver says owner created.
func (c *Client) ListOwned(ctx context.Context, owner string) ([]RecordResponse, error) {
	resp, body, err := c.doRequestWithHeaders(ctx, http.MethodGet, pathOwned, nil, call{owner: owner}.headers())
	if err != nil {
		return nil, fmt.Errorf("list owned failed: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, c.statusError("list owned", resp.StatusCode, body)
	}
	records, err := decodeInventory(body)
	if err != nil {
		return nil, fmt.Errorf("parsing owned response: %w", c.safeError(err))
	}
	return records, nil
}

// Create sends POST /create to add a DNS record.
func (c *Client) Create(ctx context.Context, hostname, recordType, value string, ttl int) error {
	_, err := c.create(ctx, RecordRequest{Hostname: hostname, Type: recordType, Value: value, TTL: ttl})
	return err
}

// CreateSRV sends POST /create with SRV-specific data.
func (c *Client) CreateSRV(ctx context.Context, hostname string, priority, weight, port uint16, target string, ttl int) error {
	_, err := c.create(ctx, RecordRequest{
		Hostname: hostname,
		Type:     "SRV",
		Value:    target,
		TTL:      ttl,
		SRV:      &SRVData{Priority: priority, Weight: weight, Port: port},
	})
	return err
}

// create reports whether the receiver asserts insertion with HTTP 201.
func (c *Client) create(ctx context.Context, request RecordRequest) (bool, error) {
	operation := createOperation(request)
	status, body, err := c.postCreate(ctx, call{}, request)
	if err != nil {
		return false, err
	}

	switch status {
	case http.StatusOK, http.StatusCreated, http.StatusNoContent:
		c.logCreate(request)
		return status == http.StatusCreated, nil
	default:
		return false, c.statusError(operation, status, body)
	}
}

func createOperation(request RecordRequest) string {
	if request.SRV != nil {
		return "create SRV"
	}
	return "create"
}

// postCreate sends POST /create and returns the status and body, leaving the
// meaning of the status to the caller: protocol 1 and 2 read it differently.
func (c *Client) postCreate(ctx context.Context, id call, request RecordRequest) (int, []byte, error) {
	operation := createOperation(request)
	bodyBytes, err := json.Marshal(request)
	if err != nil {
		return 0, nil, fmt.Errorf("marshaling request: %w", err)
	}
	resp, body, err := c.doRequestWithHeaders(ctx, http.MethodPost, "/create", bytes.NewReader(bodyBytes), id.headers())
	if err != nil {
		return 0, nil, fmt.Errorf("%s failed: %w", operation, err)
	}
	return resp.StatusCode, body, nil
}

// statusError turns an unexpected status into an error, using the receiver's
// own message, cleaned, when it sent one.
func (c *Client) statusError(operation string, status int, body []byte) error {
	var errResp ErrorResponse
	if json.Unmarshal(body, &errResp) == nil {
		if message := c.clean(errResp.Error); message != "" {
			return fmt.Errorf("%s failed: %s", operation, message)
		}
	}
	return fmt.Errorf("%s failed: unexpected status %d", operation, status)
}

func (c *Client) logCreate(request RecordRequest) {
	if request.SRV != nil {
		c.logger.Info("created SRV record via webhook",
			slog.String("hostname", request.Hostname),
			slog.Uint64("priority", uint64(request.SRV.Priority)),
			slog.Uint64("weight", uint64(request.SRV.Weight)),
			slog.Uint64("port", uint64(request.SRV.Port)),
			slog.String("target", request.Value),
			slog.Int("ttl", request.TTL),
		)
		return
	}
	c.logger.Info("created record via webhook",
		slog.String("hostname", request.Hostname),
		slog.String("type", request.Type),
		slog.String("value", request.Value),
		slog.Int("ttl", request.TTL),
	)
}

// Delete sends a request to delete a DNS record.
// Sends DELETE /delete with DeleteRequest body.
func (c *Client) Delete(ctx context.Context, hostname, recordType, value string, srv *SRVData) error {
	return c.deleteWith(ctx, call{}, hostname, recordType, value, srv)
}

// deleteWith is Delete carrying the protocol 2 headers of id, if any.
func (c *Client) deleteWith(ctx context.Context, id call, hostname, recordType, value string, srv *SRVData) error {
	reqBody := DeleteRequest{
		Hostname: hostname,
		Type:     recordType,
		Value:    value,
		SRV:      srv,
	}

	bodyBytes, err := json.Marshal(reqBody)
	if err != nil {
		return fmt.Errorf("marshaling request: %w", err)
	}

	resp, body, err := c.doRequestWithHeaders(ctx, http.MethodDelete, "/delete", bytes.NewReader(bodyBytes), id.headers())
	if err != nil {
		return fmt.Errorf("delete failed: %w", err)
	}

	// Accept 200 OK, 204 No Content, or 404 Not Found (idempotent delete)
	if resp.StatusCode != http.StatusOK &&
		resp.StatusCode != http.StatusNoContent &&
		resp.StatusCode != http.StatusNotFound {
		return c.statusError("delete", resp.StatusCode, body)
	}

	c.logger.Info("deleted record via webhook",
		slog.String("hostname", hostname),
		slog.String("type", recordType),
	)

	return nil
}

// UpdateRequest is the request body for update operations.
type UpdateRequest struct {
	Hostname string   `json:"hostname"`
	Type     string   `json:"type"`
	OldValue string   `json:"old_value"`
	NewValue string   `json:"new_value"`
	TTL      int      `json:"ttl"`
	SRV      *SRVData `json:"srv,omitempty"`     // SRV-specific data for new value (only for SRV records)
	OldSRV   *SRVData `json:"old_srv,omitempty"` // SRV-specific data for old value (only for SRV records)
}

// Update sends a request to update an existing DNS record.
// Sends PUT /update with UpdateRequest body.
// Webhook endpoints that don't support update will return 404 or 405,
// and the caller should fall back to delete+create.
func (c *Client) Update(ctx context.Context, hostname, recordType, oldValue, newValue string, ttl int) error {
	return c.updateWith(ctx, call{}, hostname, recordType, oldValue, newValue, ttl)
}

// updateWith is Update carrying the protocol 2 headers of id, if any.
func (c *Client) updateWith(ctx context.Context, id call, hostname, recordType, oldValue, newValue string, ttl int) error {
	reqBody := UpdateRequest{
		Hostname: hostname,
		Type:     recordType,
		OldValue: oldValue,
		NewValue: newValue,
		TTL:      ttl,
	}

	bodyBytes, err := json.Marshal(reqBody)
	if err != nil {
		return fmt.Errorf("marshaling request: %w", err)
	}

	resp, body, err := c.doRequestWithHeaders(ctx, http.MethodPut, "/update", bytes.NewReader(bodyBytes), id.headers())
	if err != nil {
		return fmt.Errorf("update failed: %w", err)
	}

	// Accept 200 OK, 204 No Content
	if resp.StatusCode != http.StatusOK &&
		resp.StatusCode != http.StatusNoContent {
		return c.statusError("update", resp.StatusCode, body)
	}

	c.logger.Info("updated record via webhook",
		slog.String("hostname", hostname),
		slog.String("type", recordType),
		slog.String("old_value", oldValue),
		slog.String("new_value", newValue),
		slog.Int("ttl", ttl),
	)

	return nil
}

// UpdateSRV sends a request to update an existing SRV record.
// Sends PUT /update with UpdateRequest body including SRV data.
func (c *Client) UpdateSRV(ctx context.Context, hostname string, oldPriority, oldWeight, oldPort uint16, oldTarget string,
	newPriority, newWeight, newPort uint16, newTarget string, ttl int) error {
	return c.updateSRVWith(ctx, call{}, hostname, oldPriority, oldWeight, oldPort, oldTarget, newPriority, newWeight, newPort, newTarget, ttl)
}

// updateSRVWith is UpdateSRV carrying the protocol 2 headers of id, if any.
func (c *Client) updateSRVWith(ctx context.Context, id call, hostname string, oldPriority, oldWeight, oldPort uint16, oldTarget string,
	newPriority, newWeight, newPort uint16, newTarget string, ttl int) error {
	reqBody := UpdateRequest{
		Hostname: hostname,
		Type:     "SRV",
		OldValue: oldTarget,
		NewValue: newTarget,
		TTL:      ttl,
		OldSRV: &SRVData{
			Priority: oldPriority,
			Weight:   oldWeight,
			Port:     oldPort,
		},
		SRV: &SRVData{
			Priority: newPriority,
			Weight:   newWeight,
			Port:     newPort,
		},
	}

	bodyBytes, err := json.Marshal(reqBody)
	if err != nil {
		return fmt.Errorf("marshaling request: %w", err)
	}

	resp, body, err := c.doRequestWithHeaders(ctx, http.MethodPut, "/update", bytes.NewReader(bodyBytes), id.headers())
	if err != nil {
		return fmt.Errorf("update SRV failed: %w", err)
	}

	// Accept 200 OK, 204 No Content
	if resp.StatusCode != http.StatusOK &&
		resp.StatusCode != http.StatusNoContent {
		return c.statusError("update SRV", resp.StatusCode, body)
	}

	c.logger.Info("updated SRV record via webhook",
		slog.String("hostname", hostname),
		slog.String("old_target", oldTarget),
		slog.String("new_target", newTarget),
		slog.Int("ttl", ttl),
	)

	return nil
}
