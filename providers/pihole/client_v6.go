// Package pihole implements the DNSWeaver provider interface for Pi-hole DNS.
package pihole

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/miekg/dns"

	"github.com/maxfield-allison/dnsweaver/pkg/httputil"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// V6APIClient implements DNSClient for Pi-hole v6's REST API.
// Pi-hole v6 uses session-based authentication via SID tokens.
type V6APIClient struct {
	baseURL    string
	password   string
	zone       string
	httpClient *http.Client
	logger     *slog.Logger

	// Session management
	mu             sync.RWMutex
	sid            string
	sessionExpires time.Time
}

// V6APIClientOption is a functional option for configuring V6APIClient.
type V6APIClientOption func(*V6APIClient)

// WithV6Logger sets a custom logger.
func WithV6Logger(logger *slog.Logger) V6APIClientOption {
	return func(c *V6APIClient) {
		if logger != nil {
			c.logger = logger
		}
	}
}

// WithV6HTTPClient sets a custom HTTP client.
func WithV6HTTPClient(client *http.Client) V6APIClientOption {
	return func(c *V6APIClient) {
		if client != nil {
			c.httpClient = client
		}
	}
}

// NewV6APIClient creates a new Pi-hole v6 API client.
func NewV6APIClient(baseURL, password, zone string, opts ...V6APIClientOption) *V6APIClient {
	c := &V6APIClient{
		baseURL:    strings.TrimSuffix(baseURL, "/"),
		password:   password,
		zone:       zone,
		httpClient: &http.Client{Timeout: 30 * time.Second},
		logger:     slog.Default(),
	}

	for _, opt := range opts {
		opt(c)
	}

	return c
}

// Ensure V6APIClient implements DNSClient.
var _ DNSClient = (*V6APIClient)(nil)

// sessionResponse represents the auth response from Pi-hole v6.
type sessionResponse struct {
	Session struct {
		Valid    bool   `json:"valid"`
		SID      string `json:"sid"`
		CSRF     string `json:"csrf"`
		Validity int    `json:"validity"` // Seconds until expiration
		Message  string `json:"message"`
	} `json:"session"`
}

// authenticate obtains a session ID from Pi-hole v6.
func (c *V6APIClient) authenticate(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	// Check if we have a valid session
	if c.sid != "" && time.Now().Before(c.sessionExpires) {
		return nil
	}

	url := c.baseURL + "/api/auth"

	payload := struct {
		Password string `json:"password"`
	}{
		Password: c.password,
	}

	body, err := json.Marshal(payload) // #nosec G117 -- password sent directly to Pi-hole's own auth endpoint, not logged
	if err != nil {
		return fmt.Errorf("marshaling auth request: %w", err)
	}

	// #nosec G704 -- the operator selects the Pi-hole API endpoint, including private addresses.
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("creating auth request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	// #nosec G704 -- this request targets the operator-configured Pi-hole endpoint.
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("executing auth request: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := httputil.ReadBody(resp, 0)
	if err != nil {
		return fmt.Errorf("reading auth response: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		return httputil.RedactRequestError(fmt.Errorf("auth failed with status %d: %s", resp.StatusCode, respBody), c.password)
	}

	var session sessionResponse
	if err := json.Unmarshal(respBody, &session); err != nil {
		return fmt.Errorf("parsing auth response: %w", err)
	}

	if !session.Session.Valid {
		msg := session.Session.Message
		if msg == "" {
			msg = "invalid credentials"
		}
		return httputil.RedactRequestError(fmt.Errorf("authentication failed: %s", msg), c.password)
	}

	c.sid = session.Session.SID
	// Expire 30 seconds early to avoid race conditions
	validity := time.Duration(session.Session.Validity-30) * time.Second
	if validity < 30*time.Second {
		validity = 30 * time.Second
	}
	c.sessionExpires = time.Now().Add(validity)

	c.logger.Debug("authenticated with Pi-hole v6",
		slog.Duration("validity", validity))

	return nil
}

// getSID returns the current SID, refreshing if necessary.
func (c *V6APIClient) getSID(ctx context.Context) (string, error) {
	if err := c.authenticate(ctx); err != nil {
		return "", err
	}

	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.sid, nil
}

type v6Response struct {
	statusCode      int
	body            []byte
	attempted       bool
	hasContentRange bool
}

// doRequest performs an authenticated request to the Pi-hole v6 API.
func (c *V6APIClient) doRequest(ctx context.Context, client *http.Client, method, path string) (v6Response, error) {
	sid, err := c.getSID(ctx)
	if err != nil {
		return v6Response{}, fmt.Errorf("getting session: %w", err)
	}

	if method != http.MethodGet {
		ctx = provider.TraceWrite(ctx)
	}
	// #nosec G704 -- callers construct API paths; the base URL is operator configuration.
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, nil)
	if err != nil {
		return v6Response{}, fmt.Errorf("creating request: %w", err)
	}

	req.Header.Set("X-FTL-SID", sid)
	req.Header.Set("Accept", "application/json")
	// #nosec G704 -- this request targets the operator-configured Pi-hole endpoint.
	resp, err := client.Do(req)
	if err != nil {
		return v6Response{attempted: true}, provider.Unanswered(ctx, httputil.RedactRequestError(fmt.Errorf("executing request: %w", err), sid, c.password))
	}
	defer resp.Body.Close()

	respBody, err := httputil.ReadBody(resp, 0)
	response := v6Response{
		statusCode: resp.StatusCode, body: respBody, attempted: true,
		hasContentRange: len(resp.Header.Values("Content-Range")) != 0,
	}
	if err != nil {
		return response, provider.Unanswered(ctx, fmt.Errorf("reading response: %w", err))
	}

	// Handle auth errors - session may have expired
	if resp.StatusCode == http.StatusUnauthorized {
		// Clear session and try once more
		c.mu.Lock()
		c.sid = ""
		c.sessionExpires = time.Time{}
		c.mu.Unlock()

		return response, fmt.Errorf("session expired, retry required")
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return response, httputil.RedactRequestError(fmt.Errorf("API error (status %d): %s", resp.StatusCode, respBody), sid, c.password)
	}

	return response, nil
}

type v6DNSConfig struct {
	Hosts        []string `json:"hosts"`
	CnameRecords []string `json:"cnameRecords"`
}

// inventoryFields reads required keys by their exact spelling and checks for
// repeats before decoding can overwrite a value. Other config keys are ignored.
func inventoryFields(raw []byte, keys ...string) (map[string]json.RawMessage, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if open, err := decoder.Token(); err != nil || open != json.Delim('{') {
		return nil, fmt.Errorf("expected a Pi-hole DNS inventory object")
	}
	fields := make(map[string]json.RawMessage, len(keys))
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		if err != nil || !ok {
			return nil, fmt.Errorf("invalid Pi-hole DNS inventory field")
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return nil, fmt.Errorf("decoding Pi-hole DNS inventory field: %w", err)
		}
		for _, required := range keys {
			if !strings.EqualFold(key, required) {
				continue
			}
			if key != required || fields[key] != nil {
				return nil, fmt.Errorf("duplicate Pi-hole DNS inventory field or case alias for %q", required)
			}
			fields[key] = value
		}
	}
	if _, err := decoder.Token(); err != nil {
		return nil, fmt.Errorf("closing Pi-hole DNS inventory object: %w", err)
	}
	for _, key := range keys {
		if value := fields[key]; value == nil || bytes.Equal(value, []byte("null")) {
			return nil, fmt.Errorf("missing or null Pi-hole DNS inventory field %q", key)
		}
	}
	return fields, nil
}

func decodeInventoryStrings(raw json.RawMessage) ([]string, error) {
	var rows []*string
	if err := json.Unmarshal(raw, &rows); err != nil {
		return nil, err
	}
	values := make([]string, len(rows))
	for i, row := range rows {
		if row == nil {
			return nil, fmt.Errorf("entry %d is null", i+1)
		}
		values[i] = *row
	}
	return values, nil
}

func (c *V6APIClient) readDNSConfig(ctx context.Context) (v6DNSConfig, error) {
	return c.readDNSConfigWithClient(ctx, c.httpClient)
}

func (c *V6APIClient) readDNSConfigWithClient(ctx context.Context, client *http.Client) (v6DNSConfig, error) {
	response, err := c.doRequest(ctx, client, http.MethodGet, "/api/config/dns")
	if err != nil {
		return v6DNSConfig{}, fmt.Errorf("fetching config: %w", err)
	}

	if response.statusCode != http.StatusOK || response.hasContentRange {
		return v6DNSConfig{}, fmt.Errorf("expected complete Pi-hole DNS inventory, got HTTP %d", response.statusCode)
	}

	if !json.Valid(response.body) {
		return v6DNSConfig{}, fmt.Errorf("invalid Pi-hole DNS inventory JSON")
	}
	root, err := inventoryFields(response.body, "config")
	if err != nil {
		return v6DNSConfig{}, err
	}
	config, err := inventoryFields(root["config"], "dns")
	if err != nil {
		return v6DNSConfig{}, err
	}
	fields, err := inventoryFields(config["dns"], "hosts", "cnameRecords")
	if err != nil {
		return v6DNSConfig{}, err
	}
	hosts, err := decodeInventoryStrings(fields["hosts"])
	if err != nil {
		return v6DNSConfig{}, fmt.Errorf("parsing Pi-hole hosts inventory: %w", err)
	}
	cnames, err := decodeInventoryStrings(fields["cnameRecords"])
	if err != nil {
		return v6DNSConfig{}, fmt.Errorf("parsing Pi-hole CNAME inventory: %w", err)
	}
	return v6DNSConfig{Hosts: hosts, CnameRecords: cnames}, nil
}

// List retrieves all DNS records from Pi-hole v6.
func (c *V6APIClient) List(ctx context.Context) ([]piholeRecord, error) {
	config, err := c.readDNSConfig(ctx)
	if err != nil {
		return nil, err
	}

	var records []piholeRecord
	for _, entry := range config.Hosts {
		records = append(records, c.parseHostEntry(entry)...)
	}
	for i, entry := range config.CnameRecords {
		row, err := parseCNAMERow(entry)
		if err != nil {
			return nil, fmt.Errorf("parsing CNAME row %d: %w", i+1, err)
		}
		records = append(records, row.members()...)
	}

	c.logger.Debug("listed records from Pi-hole v6", slog.Int("count", len(records)))
	return records, nil
}

// parseHostEntry parses a dns.hosts entry and returns records.
// Format: "IP HOSTNAME [HOSTNAME ...] [# comment]"
func (c *V6APIClient) parseHostEntry(entry string) []piholeRecord {
	body, _ := splitRowComment(entry)
	parts := strings.Fields(body)
	if len(parts) < 2 {
		return nil
	}

	ip := parts[0]
	recordType := provider.RecordTypeA
	if net.ParseIP(ip) != nil && strings.Contains(ip, ":") {
		recordType = provider.RecordTypeAAAA
	}

	var records []piholeRecord
	for _, hostname := range parts[1:] {
		records = append(records, piholeRecord{
			Hostname: hostname,
			Target:   ip,
			Type:     recordType,
			row:      entry,
			owner:    rowOwner(entry),
			names:    len(parts) - 1,
		})
	}

	return records
}

type cnameRow struct {
	raw     string
	aliases []string
	target  string
	ttl     *int
}

func (row cnameRow) members() []piholeRecord {
	members := make([]piholeRecord, 0, len(row.aliases))
	owner := rowOwner(row.raw)
	for _, alias := range row.aliases {
		members = append(members, piholeRecord{
			Hostname: alias, Target: row.target, Type: provider.RecordTypeCNAME, TTL: row.ttl,
			row: row.raw, owner: owner, names: len(row.aliases),
		})
	}
	return members
}

// parseCNAMERow keeps the full input for exact-row deletion. FTL trims fields
// and strips whitespace-delimited comments only when interpreting the row.
func parseCNAMERow(entry string) (cnameRow, error) {
	row := cnameRow{raw: entry}
	if strings.ContainsAny(entry, "\r\n") {
		return cnameRow{}, fmt.Errorf("CNAME row contains a newline")
	}
	for i, ch := range entry {
		if ch == '#' && (i == 0 || unicode.IsSpace(rune(entry[i-1]))) {
			entry = entry[:i]
			break
		}
	}

	parts := strings.Split(entry, ",")
	if len(parts) < 2 {
		return cnameRow{}, fmt.Errorf("CNAME row is missing an alias or target")
	}
	for i, part := range parts {
		parts[i] = strings.TrimSpace(part)
		if parts[i] == "" {
			return cnameRow{}, fmt.Errorf("CNAME row contains an empty field")
		}
	}

	last := parts[len(parts)-1]
	if len(parts) > 2 && strings.Trim(last, "0123456789") == "" {
		seconds, err := strconv.ParseUint(last, 10, 31)
		if err != nil {
			return cnameRow{}, fmt.Errorf("CNAME TTL exceeds the Pi-hole range")
		}
		ttl := int(seconds)
		row.ttl = &ttl
		parts = parts[:len(parts)-1]
	}
	for _, name := range parts {
		if _, ok := dns.IsDomainName(name); !ok {
			return cnameRow{}, fmt.Errorf("CNAME row contains an invalid DNS name")
		}
	}
	row.aliases = parts[:len(parts)-1]
	row.target = parts[len(parts)-1]
	return row, nil
}

// Create adds a new DNS record to Pi-hole v6.
func (c *V6APIClient) Create(ctx context.Context, record piholeRecord) error {
	path, err := createEntryPath(record)
	if err != nil {
		return err
	}
	response, err := c.doRequest(ctx, c.httpClient, http.MethodPut, path)
	if err != nil {
		// Preserve ordinary Create's idempotent handling of earlier duplicate replies.
		if response.duplicateEntry() || strings.Contains(err.Error(), "already exists") ||
			strings.Contains(err.Error(), "duplicate") {
			return nil
		}
		return err
	}
	return nil
}

// CreateWithOutcome uses the Pi-hole array-item PUT contract. HTTP 201 is an
// insertion acknowledgment from that endpoint, and its structured HTTP 400
// duplicate response explicitly identifies a no-op.
func (c *V6APIClient) CreateWithOutcome(ctx context.Context, record piholeRecord) (bool, error) {
	path, err := createEntryPath(record)
	if err != nil {
		return false, err
	}
	client := *c.httpClient
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	response, err := c.doRequest(ctx, &client, http.MethodPut, path)
	switch {
	case response.duplicateEntry():
		return false, nil
	case err == nil && response.statusCode == http.StatusCreated && response.insertReply():
		return true, nil
	case err == nil:
		return false, fmt.Errorf("%w: HTTP %d from array-item PUT", ErrCreateOutcomeUnknown, response.statusCode)
	case response.attempted && (response.statusCode < 400 || response.statusCode >= 500):
		return false, fmt.Errorf("%w: %w", ErrCreateOutcomeUnknown, err)
	default:
		return false, err
	}
}

// createEntryPath is the array-item path that adds one row. A record with an
// owner is written with that owner's comment, which makes the row distinct from
// the same record written by hand.
func createEntryPath(record piholeRecord) (string, error) {
	var section, row string
	switch record.Type {
	case provider.RecordTypeA, provider.RecordTypeAAAA:
		section, row = "hosts", record.Target+" "+record.Hostname
	case provider.RecordTypeCNAME:
		section, row = "cnameRecords", record.Hostname+","+record.Target
	default:
		return "", fmt.Errorf("unsupported record type: %s", record.Type)
	}
	if record.owner != "" {
		row = markedRow(row, record.owner)
	}
	return "/api/config/dns/" + section + "/" + url.PathEscape(row), nil
}

func (r v6Response) duplicateEntry() bool {
	if r.statusCode != http.StatusBadRequest {
		return false
	}
	var payload struct {
		Error struct {
			Key     string `json:"key"`
			Message string `json:"message"`
		} `json:"error"`
	}
	return json.Unmarshal(r.body, &payload) == nil &&
		payload.Error.Key == "bad_request" && payload.Error.Message == "Item already present"
}

// The array-item PUT response has no configuration payload. FTL may include
// its response timing in the otherwise empty JSON object.
func (r v6Response) insertReply() bool {
	if len(bytes.TrimSpace(r.body)) == 0 {
		return true
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(r.body, &fields); err != nil || fields == nil {
		return false
	}
	if len(fields) == 0 {
		return true
	}
	var took *float64
	return len(fields) == 1 && json.Unmarshal(fields["took"], &took) == nil && took != nil
}

// Delete removes a DNS record from Pi-hole v6.
func (c *V6APIClient) Delete(ctx context.Context, record piholeRecord) error {
	switch record.Type {
	case provider.RecordTypeA, provider.RecordTypeAAAA:
		return c.deleteHostEntry(ctx, record)
	case provider.RecordTypeCNAME:
		return c.deleteCNAMEEntry(ctx, record)
	default:
		return fmt.Errorf("unsupported record type: %s", record.Type)
	}
}

// deleteHostEntry removes an A/AAAA row from dns.hosts. It deletes one exact
// string: the row the record was read from, or, for a record built from desired
// state, the row it finds. Pi-hole removes only a string that matches exactly,
// so a row carrying this instance's comment is removed only while it still does,
// and a hand-made row for the same name and address is never the one removed.
// A row that carries another dnsweaver instance's comment, or serves other
// names, is refused.
func (c *V6APIClient) deleteHostEntry(ctx context.Context, record piholeRecord) error {
	row := record.row
	if row != "" && !c.rowServes(row, record) {
		row = "" // not the row this record came from: look it up instead
	}
	if row == "" {
		found, err := c.findHostRow(ctx, record)
		if err != nil {
			return err
		}
		row = found
	}
	if row == "" {
		c.logger.Debug("host entry not found for deletion", slog.String("hostname", record.Hostname))
		return nil
	}
	if err := checkHostDeleteRow(row, record); err != nil {
		return err
	}

	path := "/api/config/dns/hosts/" + url.PathEscape(row)
	response, err := c.doRequest(ctx, c.httpClient, http.MethodDelete, path)
	if err != nil {
		return fmt.Errorf("deleting host entry: %w", err)
	}
	if response.statusCode != http.StatusNoContent {
		return fmt.Errorf("cannot confirm host deletion: HTTP %d", response.statusCode)
	}

	c.logger.Debug("deleted A/AAAA record",
		slog.String("hostname", record.Hostname))

	return nil
}

// rowServes reports whether a row serves the record's name at its address.
func (c *V6APIClient) rowServes(row string, record piholeRecord) bool {
	for _, candidate := range c.parseHostEntry(row) {
		if sameHostRecord(candidate, record) {
			return true
		}
	}
	return false
}

// findHostRow returns the exact row that serves only this record: the row with
// this instance's comment when there is one, otherwise the row with no dnsweaver
// comment. It returns "" when neither exists.
func (c *V6APIClient) findHostRow(ctx context.Context, record piholeRecord) (string, error) {
	config, err := c.readDNSConfig(ctx)
	if err != nil {
		return "", fmt.Errorf("checking host rows before deletion: %w", err)
	}
	var unmarked string
	for _, entry := range config.Hosts {
		for _, candidate := range c.parseHostEntry(entry) {
			if candidate.names != 1 || !sameHostRecord(candidate, record) {
				continue
			}
			switch {
			case record.owner != "" && candidate.owner == record.owner:
				return entry, nil
			case candidate.owner == "" && unmarked == "":
				unmarked = entry
			}
		}
	}
	return unmarked, nil
}

// checkHostDeleteRow refuses a delete that could remove more than the record or
// a row another dnsweaver instance wrote.
func checkHostDeleteRow(row string, record piholeRecord) error {
	if owner := rowOwner(row); owner != "" && owner != record.owner {
		return fmt.Errorf("cannot delete host entry: it belongs to dnsweaver instance %q", owner)
	}
	body, _ := splitRowComment(row)
	if parts := strings.Fields(body); len(parts) != 2 {
		return fmt.Errorf("cannot delete host entry from a shared Pi-hole row")
	}
	return nil
}

// sameHostRecord compares a row's record with the one to delete. Names compare
// case-insensitively and addresses by value, so 2001:db8::1 and its expanded
// spelling are the same address.
func sameHostRecord(row, record piholeRecord) bool {
	if !strings.EqualFold(strings.TrimSuffix(row.Hostname, "."), strings.TrimSuffix(record.Hostname, ".")) {
		return false
	}
	a, b := net.ParseIP(row.Target), net.ParseIP(record.Target)
	return a != nil && a.Equal(b)
}

// deleteCNAMEEntry deletes only an exact, single-alias row. The caller's
// ownership of an alias does not establish ownership of its siblings.
func (c *V6APIClient) deleteCNAMEEntry(ctx context.Context, record piholeRecord) error {
	if record.row == "" {
		return fmt.Errorf("cannot delete CNAME alias without its discovered Pi-hole row identity")
	}
	config, err := c.readDNSConfig(ctx)
	if err != nil {
		return fmt.Errorf("checking CNAME rows before deletion: %w", err)
	}
	if rowErr := checkCNAMEDeleteRow(config.CnameRecords, record); rowErr != nil {
		return rowErr
	}

	path := "/api/config/dns/cnameRecords/" + url.PathEscape(record.row)
	response, err := c.doRequest(ctx, c.httpClient, http.MethodDelete, path)
	if err != nil {
		return fmt.Errorf("deleting CNAME entry: %w", err)
	}
	if response.statusCode != http.StatusNoContent {
		return fmt.Errorf("cannot confirm CNAME deletion: HTTP %d", response.statusCode)
	}

	c.logger.Debug("deleted CNAME record", slog.String("hostname", record.Hostname))
	return nil
}

func checkCNAMEDeleteRow(entries []string, record piholeRecord) error {
	alias := dns.CanonicalName(record.Hostname)
	target := dns.CanonicalName(record.Target)
	found := false
	for i, entry := range entries {
		row, err := parseCNAMERow(entry)
		if err != nil {
			return fmt.Errorf("checking CNAME row %d before deletion: %w", i+1, err)
		}
		for _, candidate := range row.aliases {
			if dns.CanonicalName(candidate) != alias {
				continue
			}
			if len(row.aliases) > 1 {
				return fmt.Errorf("cannot delete CNAME alias from a shared Pi-hole row")
			}
			if owner := rowOwner(row.raw); owner != "" && owner != record.owner {
				return fmt.Errorf("cannot delete CNAME alias: it belongs to dnsweaver instance %q", owner)
			}
			if found || row.raw != record.row || dns.CanonicalName(row.target) != target {
				return fmt.Errorf("cannot delete CNAME alias: Pi-hole row changed or is ambiguous")
			}
			found = true
		}
	}
	if !found {
		return fmt.Errorf("cannot delete CNAME alias: discovered Pi-hole row is missing")
	}
	return nil
}
