package dnsupdate

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

const (
	transportUDP = "udp"
	// TCP transport is required for large ownership RRsets.
	transportTCP = "tcp"
)

// Sentinel errors for RFC 2136 operations.
var (
	// ErrNotConfigured is returned when the client is not properly configured.
	ErrNotConfigured = errors.New("dnsupdate client is not configured")

	// ErrUpdateFailed is returned when the DNS UPDATE operation fails.
	ErrUpdateFailed = errors.New("dns update failed")

	// ErrUpdateRefused wraps ErrUpdateFailed when the server answered REFUSED:
	// it understood the update and its policy turned it down.
	ErrUpdateRefused = errors.New("dns update refused by server policy")

	// ErrUpdateNotImplemented wraps ErrUpdateFailed when the server answered
	// NOTIMP: it does not accept the UPDATE opcode at all.
	ErrUpdateNotImplemented = errors.New("dns update not implemented by server")

	// ErrUpdateNotAuthoritative wraps ErrUpdateFailed when the server answered
	// NOTAUTH without a TSIG error. Servers use it both for a zone they do not
	// serve and for a signature they do not accept, so the caller decides which
	// it means from what it already knows.
	ErrUpdateNotAuthoritative = errors.New("dns update answered NOTAUTH")

	// ErrRecordNotFound is returned when a record cannot be found for deletion/update.
	ErrRecordNotFound = errors.New("record not found")

	// ErrRecordExists is returned when trying to create a record that already exists.
	ErrRecordExists = errors.New("record already exists")

	// ErrAuthenticationFailed is returned when TSIG authentication fails.
	ErrAuthenticationFailed = errors.New("tsig authentication failed")

	// ErrConnectionFailed is returned when the connection to the DNS server fails.
	ErrConnectionFailed = errors.New("connection to dns server failed")

	// ErrZoneMismatch is returned when a record name doesn't match the configured zone.
	ErrZoneMismatch = errors.New("record name does not match configured zone")

	// ErrAXFRFailed is returned when a zone transfer (AXFR) fails.
	// This typically happens when the server blocks zone transfers.
	ErrAXFRFailed = errors.New("zone transfer (AXFR) failed")
)

// Client handles RFC 2136 Dynamic DNS updates.
type Client struct {
	config *Config
	tsig   *TSIG
	logger *slog.Logger

	mu         sync.RWMutex
	dnsClient  *dns.Client
	lastUpdate time.Time
}

// ClientOption is a functional option for configuring the Client.
type ClientOption func(*Client)

// WithLogger sets a custom logger for the DNS update client.
func WithLogger(logger *slog.Logger) ClientOption {
	return func(c *Client) {
		if logger != nil {
			c.logger = logger
		}
	}
}

// NewClient creates a new RFC 2136 Dynamic DNS client with the given configuration.
func NewClient(config *Config, opts ...ClientOption) (*Client, error) {
	if config == nil {
		return nil, errors.New("config is required")
	}

	if err := config.Validate(); err != nil {
		return nil, fmt.Errorf("invalid config: %w", err)
	}

	// Create TSIG if configured
	tsig, err := TSIGFromConfig(config)
	if err != nil {
		return nil, fmt.Errorf("invalid TSIG configuration: %w", err)
	}

	c := &Client{
		config: config,
		tsig:   tsig,
		logger: slog.Default(),
	}

	for _, opt := range opts {
		opt(c)
	}

	// Initialize DNS client
	c.dnsClient = &dns.Client{
		Timeout: config.GetTimeout(),
	}

	switch {
	case config.Transport == transportTLS:
		c.dnsClient.Net = networkTLS
		c.dnsClient.TLSConfig, err = config.tlsConfig(config.Server)
		if err != nil {
			return nil, err
		}
	case config.UseTCP || config.Transport == transportTCP:
		c.dnsClient.Net = transportTCP
	default:
		c.dnsClient.Net = transportUDP
	}

	// Apply TSIG to client if configured
	if tsig != nil {
		tsig.ApplyToClient(c.dnsClient)
	}

	c.logger.Debug("RFC 2136 client initialized",
		slog.String("server", config.GetServer()),
		slog.String("zone", config.Zone),
		slog.Bool("tsig", tsig != nil),
		slog.String("transport", c.dnsClient.Net),
	)

	return c, nil
}

// Ping verifies connectivity with an SOA query and authenticates the response
// when TSIG is configured.
func (c *Client) Ping(ctx context.Context) error {
	c.mu.RLock()
	defer c.mu.RUnlock()

	msg := new(dns.Msg)
	msg.SetQuestion(c.config.Zone, dns.TypeSOA)
	msg.RecursionDesired = false
	c.tsig.ApplyToMessage(msg)

	c.logger.Debug("pinging DNS server",
		slog.String("server", c.config.GetServer()),
		slog.String("zone", c.config.Zone),
	)

	resp, rtt, err := c.exchangeWithContext(ctx, msg)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrConnectionFailed, err)
	}

	if resp.Rcode != dns.RcodeSuccess {
		return fmt.Errorf("%w: server returned %s", ErrConnectionFailed, dns.RcodeToString[resp.Rcode])
	}
	if c.tsig != nil && resp.IsTsig() == nil {
		return fmt.Errorf("%w: %w: unsigned SOA response", ErrConnectionFailed, ErrAuthenticationFailed)
	}

	c.logger.Debug("DNS server ping successful",
		slog.Duration("rtt", rtt),
		slog.Int("answers", len(resp.Answer)),
	)

	return nil
}

// Create adds a new DNS record.
// Returns ErrRecordExists if a record with the same name and type already exists.
func (c *Client) Create(ctx context.Context, record Record) error {
	if err := c.validateRecord(record); err != nil {
		return err
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	rr, err := record.ToRR()
	if err != nil {
		return fmt.Errorf("invalid record: %w", err)
	}

	// Build UPDATE message
	msg := new(dns.Msg)
	msg.SetUpdate(c.config.Zone)

	// Add prerequisite: RRset does not exist (for exact create semantics)
	// Comment this out if you want "create or update" semantics instead
	// msg.Ns = append(msg.Ns, dns.TypeNone)

	// Add the record
	msg.Insert([]dns.RR{rr})

	// Apply TSIG if configured
	if c.tsig != nil {
		c.tsig.ApplyToMessage(msg)
	}

	c.logger.Debug("creating DNS record",
		slog.String("name", record.Name),
		slog.String("type", record.TypeString()),
		slog.String("rdata", record.RData),
		slog.Uint64("ttl", uint64(record.TTL)),
	)

	resp, _, err := c.exchangeWithContext(ctx, msg)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrUpdateFailed, err)
	}

	if err := c.checkResponse(resp); err != nil {
		return err
	}

	c.lastUpdate = time.Now()
	c.logger.Info("DNS record created",
		slog.String("name", record.Name),
		slog.String("type", record.TypeString()),
	)

	return nil
}

// Update modifies an existing DNS record.
// This deletes the old record and creates the new one atomically.
func (c *Client) Update(ctx context.Context, oldRecord, newRecord Record) error {
	if err := c.validateRecord(oldRecord); err != nil {
		return fmt.Errorf("invalid old record: %w", err)
	}
	if err := c.validateRecord(newRecord); err != nil {
		return fmt.Errorf("invalid new record: %w", err)
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	oldRR, err := oldRecord.ToRR()
	if err != nil {
		return fmt.Errorf("invalid old record: %w", err)
	}

	newRR, err := newRecord.ToRR()
	if err != nil {
		return fmt.Errorf("invalid new record: %w", err)
	}
	if oldRR.Header().Rrtype == dns.TypeTXT {
		return c.changeObservedTXT(ctx, oldRR, newRR)
	}

	// Build UPDATE message
	msg := new(dns.Msg)
	msg.SetUpdate(c.config.Zone)

	checkedCNAME := oldRR.Header().Rrtype == dns.TypeCNAME &&
		newRR.Header().Rrtype == dns.TypeCNAME && strings.EqualFold(oldRR.Header().Name, newRR.Header().Name)
	if checkedCNAME {
		// Require the exact old singleton RRset. A successful delete/insert
		// without this prerequisite could claim another writer's new target.
		msg.Used([]dns.RR{dns.Copy(oldRR)})
	}

	// Remove old, insert new
	msg.Remove([]dns.RR{oldRR})
	msg.Insert([]dns.RR{newRR})

	// Apply TSIG if configured
	if c.tsig != nil {
		c.tsig.ApplyToMessage(msg)
	}

	c.logger.Debug("updating DNS record",
		slog.String("name", oldRecord.Name),
		slog.String("type", oldRecord.TypeString()),
		slog.String("old_rdata", oldRecord.RData),
		slog.String("new_rdata", newRecord.RData),
	)

	var resp *dns.Msg
	if checkedCNAME {
		resp, err = c.exchangeCheckedCNAMEUpdate(ctx, msg)
	} else {
		resp, _, err = c.exchangeWithContext(ctx, msg)
	}
	if err != nil {
		return fmt.Errorf("%w: %w", ErrUpdateFailed, err)
	}

	if err := c.checkResponse(resp); err != nil {
		return err
	}

	c.lastUpdate = time.Now()
	c.logger.Info("DNS record updated",
		slog.String("name", newRecord.Name),
		slog.String("type", newRecord.TypeString()),
	)

	return nil
}

// Prerequisites are checked once over reliable transport. A response may be
// lost after the write, so the update must not be replayed.
func (c *Client) exchangeCheckedCNAMEUpdate(ctx context.Context, msg *dns.Msg) (*dns.Msg, error) {
	client := *c.dnsClient
	if client.Net == transportUDP {
		client.Net = transportTCP
	}
	resp, _, err := exchangeDNS(ctx, &client, msg, c.config.GetServer())
	if err != nil {
		return nil, err
	}
	if !validUpdateResponse(msg, resp) {
		return nil, unanswered(msg, errors.New("invalid conditional CNAME update response"))
	}
	return resp, nil
}

func validUpdateResponse(req, resp *dns.Msg) bool {
	return resp != nil && resp.Response && !resp.Truncated && resp.Opcode == dns.OpcodeUpdate &&
		(len(resp.Question) == 0 || (len(resp.Question) == 1 && len(req.Question) == 1 && sameDNSQuestion(resp.Question[0], req.Question[0])))
}

// Delete removes a specific DNS record.
func (c *Client) Delete(ctx context.Context, record Record) error {
	if err := c.validateRecord(record); err != nil {
		return err
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	rr, err := record.ToRR()
	if err != nil {
		return fmt.Errorf("invalid record: %w", err)
	}
	if rr.Header().Rrtype == dns.TypeTXT {
		return c.changeObservedTXT(ctx, rr, nil)
	}

	// Build UPDATE message
	msg := new(dns.Msg)
	msg.SetUpdate(c.config.Zone)

	// Remove the specific record
	msg.Remove([]dns.RR{rr})

	// Apply TSIG if configured
	if c.tsig != nil {
		c.tsig.ApplyToMessage(msg)
	}

	c.logger.Debug("deleting DNS record",
		slog.String("name", record.Name),
		slog.String("type", record.TypeString()),
		slog.String("rdata", record.RData),
	)

	resp, _, err := c.exchangeWithContext(ctx, msg)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrUpdateFailed, err)
	}

	if err := c.checkResponse(resp); err != nil {
		return err
	}

	c.lastUpdate = time.Now()
	c.logger.Info("DNS record deleted",
		slog.String("name", record.Name),
		slog.String("type", record.TypeString()),
	)

	return nil
}

// DeleteAll removes all records of a given type for a name.
func (c *Client) DeleteAll(ctx context.Context, name string, recordType uint16) error {
	fqdn := c.ensureFQDN(name)
	if !c.isInZone(fqdn) {
		return fmt.Errorf("%w: %s not in zone %s", ErrZoneMismatch, fqdn, c.config.Zone)
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	// Build UPDATE message
	msg := new(dns.Msg)
	msg.SetUpdate(c.config.Zone)

	// Remove all RRs of the type for the name
	// Use dns.TypeANY with class NONE to delete all records of a type
	rr := &dns.ANY{
		Hdr: dns.RR_Header{
			Name:   fqdn,
			Rrtype: recordType,
			Class:  dns.ClassANY,
			Ttl:    0,
		},
	}
	msg.Ns = append(msg.Ns, rr)

	// Apply TSIG if configured
	if c.tsig != nil {
		c.tsig.ApplyToMessage(msg)
	}

	c.logger.Debug("deleting all DNS records of type",
		slog.String("name", fqdn),
		slog.String("type", dns.TypeToString[recordType]),
	)

	resp, _, err := c.exchangeWithContext(ctx, msg)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrUpdateFailed, err)
	}

	if err := c.checkResponse(resp); err != nil {
		return err
	}

	c.lastUpdate = time.Now()
	c.logger.Info("DNS records deleted",
		slog.String("name", fqdn),
		slog.String("type", dns.TypeToString[recordType]),
	)

	return nil
}

// Query retrieves existing records of a given type for a name.
// This uses standard DNS queries (not UPDATE).
func (c *Client) Query(ctx context.Context, name string, recordType uint16) ([]Record, error) {
	fqdn := c.ensureFQDN(name)

	resp, err := c.queryMessage(ctx, fqdn, recordType)
	if err != nil {
		return nil, err
	}

	// NXDOMAIN means no records exist
	if resp.Rcode == dns.RcodeNameError {
		return []Record{}, nil
	}

	if resp.Rcode != dns.RcodeSuccess {
		return nil, fmt.Errorf("dns query returned %s", dns.RcodeToString[resp.Rcode])
	}

	records := make([]Record, 0, len(resp.Answer))
	for _, rr := range resp.Answer {
		record, err := RecordFromRR(rr)
		if err != nil {
			c.logger.Warn("failed to parse DNS record",
				slog.String("error", err.Error()),
				slog.String("rr", rr.String()),
			)
			continue
		}
		records = append(records, record)
	}

	c.logger.Debug("DNS query complete",
		slog.String("name", fqdn),
		slog.Int("count", len(records)),
	)

	return records, nil
}

// queryMessage preserves DNS response information needed by catalog reads.
func (c *Client) queryMessage(ctx context.Context, fqdn string, recordType uint16) (*dns.Msg, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	msg := new(dns.Msg)
	msg.SetQuestion(fqdn, recordType)
	msg.RecursionDesired = false
	c.tsig.ApplyToMessage(msg)

	c.logger.Debug("querying DNS records",
		slog.String("name", fqdn),
		slog.String("type", dns.TypeToString[recordType]),
	)

	resp, _, err := c.exchangeWithContext(ctx, msg)
	if err != nil {
		return nil, fmt.Errorf("dns query failed: %w", err)
	}
	if c.tsig != nil && resp.IsTsig() == nil {
		return nil, fmt.Errorf("%w: unsigned DNS query response", ErrAuthenticationFailed)
	}
	return resp, nil
}

// Zone returns the configured zone name.
func (c *Client) Zone() string {
	return c.config.Zone
}

// Server returns the configured server address.
func (c *Client) Server() string {
	return c.config.GetServer()
}

// Transport reports the selected network, including any promotion for compact ownership.
func (c *Client) Transport() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.dnsClient.Net
}

// UseTCP selects reliable transport for compact ownership RRsets and updates.
// It is configured before the provider begins reconciliation.
func (c *Client) UseTCP() {
	c.mu.Lock()
	defer c.mu.Unlock()
	useReliableTransport(c.dnsClient)
}

// Compact ownership and conditional insertion require a stream. TLS is
// already a stream and must retain its certificate and encryption policy.
func useReliableTransport(client *dns.Client) {
	if client.Net == transportUDP {
		client.Net = transportTCP
	}
}

// LastUpdate returns the time of the last successful update operation.
func (c *Client) LastUpdate() time.Time {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.lastUpdate
}

// exchangeWithContext performs DNS exchange with context support.
func (c *Client) exchangeWithContext(ctx context.Context, msg *dns.Msg) (*dns.Msg, time.Duration, error) {
	server := c.config.GetServer()
	request := msg
	if c.dnsClient.Net == transportUDP && msg.Opcode == dns.OpcodeQuery && msg.IsTsig() != nil {
		// miekg/dns removes the TSIG stub when signing. Keep it for a TCP query retry.
		request = msg.Copy()
	}
	resp, rtt, err := exchangeDNS(ctx, c.dnsClient, request, server)
	if err != nil {
		return resp, rtt, err
	}

	// An UPDATE may have taken effect even if its reply is unusable.
	if msg.Opcode == dns.OpcodeUpdate {
		if resp != nil && resp.Truncated {
			return nil, rtt, unanswered(msg, errors.New("truncated DNS UPDATE response"))
		}
		if !validUpdateResponse(msg, resp) {
			return nil, rtt, unanswered(msg, errors.New("invalid DNS UPDATE response"))
		}
		return resp, rtt, nil
	}

	if !resp.Truncated {
		return resp, rtt, nil
	}
	if c.dnsClient.Net == transportUDP {
		tcp := *c.dnsClient
		tcp.Net = transportTCP
		resp, rtt, err = exchangeDNS(ctx, &tcp, msg, server)
		if err != nil {
			// The server already answered the first attempt.
			return nil, rtt, unanswered(msg, err)
		}
		if !resp.Truncated {
			return resp, rtt, nil
		}
	}
	return nil, rtt, unanswered(msg, errors.New("truncated DNS response over TCP"))
}

// changesZone tells an update from a query, and from an update that has only
// prerequisites. A server answers that one without changing anything.
func changesZone(msg *dns.Msg) bool {
	return msg.Opcode == dns.OpcodeUpdate && len(msg.Ns) > 0
}

// unanswered marks the error of a change that was sent without a usable reply.
func unanswered(msg *dns.Msg, err error) error {
	if !changesZone(msg) {
		return err
	}
	return provider.OutcomeUnknown(err)
}

// The DNS library applies deadlines to an exchange, but a cancellation with
// no earlier deadline needs to close the socket to wake an outstanding read.
// A change that was sent is reported, and its error says when there was no
// usable reply.
func exchangeDNS(ctx context.Context, client *dns.Client, msg *dns.Msg, server string) (*dns.Msg, time.Duration, error) {
	conn, err := client.DialContext(ctx, server)
	if err != nil {
		return nil, 0, err
	}
	// The request uses a fresh socket. Close errors after delivery cannot
	// change the DNS result, and cancellation may already have closed it.
	closeConn := func() { _ = conn.Close() }
	defer closeConn()
	stop := context.AfterFunc(ctx, closeConn)
	defer stop()

	// The library removes the request's TSIG stub when it signs the message.
	requestTSIG := msg.IsTsig()
	signedUpdate := msg.Opcode == dns.OpcodeUpdate && requestTSIG != nil
	resp, rtt, err := client.ExchangeWithConnContext(ctx, msg, conn)
	// The library reports no round trip when it could not write the message.
	written := resp != nil || rtt != 0
	if written && changesZone(msg) {
		provider.ReportWrite(ctx)
	}
	// A response code cannot establish a refusal when the library rejected an UPDATE reply.
	unsignedReadRefusal := msg.Opcode != dns.OpcodeUpdate && requestTSIG == nil &&
		resp != nil && resp.Rcode != dns.RcodeSuccess
	if !signedUpdate && (err == nil || unsignedReadRefusal) {
		return resp, rtt, err
	}
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			resp, err = nil, ctxErr
		}
	}
	if !written {
		return nil, rtt, err
	}
	if signedUpdate {
		if err = validateSignedUpdateResponse(msg, resp, requestTSIG, err); err != nil {
			return nil, rtt, unanswered(msg, err)
		}
		return resp, rtt, nil
	}
	return resp, rtt, unanswered(msg, err)
}

func validateSignedUpdateResponse(req, resp *dns.Msg, requestTSIG *dns.TSIG, err error) error {
	// ExchangeWithConnContext verifies a TSIG when present. Require it on
	// every UPDATE reply, including refusals and prerequisite-only results.
	if err != nil {
		if IsSignatureFailure(err) {
			return fmt.Errorf("%w: verifying DNS update response: %w", ErrAuthenticationFailed, err)
		}
		return err
	}
	if resp == nil {
		return fmt.Errorf("%w: no signed DNS update response", ErrUpdateFailed)
	}
	signature := resp.IsTsig()
	if signature == nil || !strings.EqualFold(signature.Hdr.Name, requestTSIG.Hdr.Name) ||
		!strings.EqualFold(signature.Algorithm, requestTSIG.Algorithm) || signature.Error != dns.RcodeSuccess {
		return fmt.Errorf("%w: missing or invalid DNS update response signature", ErrAuthenticationFailed)
	}
	for _, record := range resp.Extra[:len(resp.Extra)-1] {
		if record.Header().Rrtype == dns.TypeTSIG {
			return fmt.Errorf("%w: multiple DNS update response signatures", ErrAuthenticationFailed)
		}
	}
	if !validUpdateResponse(req, resp) {
		return fmt.Errorf("%w: invalid signed DNS update response", ErrUpdateFailed)
	}
	return nil
}

// checkResponse checks the DNS response for errors.
func (c *Client) checkResponse(resp *dns.Msg) error {
	if resp == nil {
		return fmt.Errorf("%w: no response from server", ErrUpdateFailed)
	}

	switch resp.Rcode {
	case dns.RcodeSuccess:
		return nil

	case dns.RcodeYXRrset:
		// RRset exists when it should not (for prerequisites)
		return ErrRecordExists

	case dns.RcodeNXRrset:
		// RRset does not exist when it should (for prerequisites)
		return ErrRecordNotFound

	case dns.RcodeNotAuth:
		// Server is not authoritative or TSIG failed
		if resp.IsTsig() != nil {
			return fmt.Errorf("%w: %s", ErrAuthenticationFailed, dns.RcodeToString[resp.Rcode])
		}
		return fmt.Errorf("%w: server not authoritative for zone: %w", ErrUpdateFailed, ErrUpdateNotAuthoritative)

	case dns.RcodeRefused:
		// Server refused the update (policy or TSIG)
		return fmt.Errorf("%w: update refused (check server policy or TSIG configuration): %w", ErrUpdateFailed, ErrUpdateRefused)

	case dns.RcodeNotImplemented:
		// Authoritative servers answer NOTIMP when dynamic updates are switched off.
		return fmt.Errorf("%w: server does not accept dynamic updates: %w", ErrUpdateFailed, ErrUpdateNotImplemented)

	case dns.RcodeNotZone:
		// Name not in zone
		return ErrZoneMismatch

	default:
		return fmt.Errorf("%w: %s", ErrUpdateFailed, dns.RcodeToString[resp.Rcode])
	}
}

// validateRecord validates a record before operations.
func (c *Client) validateRecord(record Record) error {
	if record.Name == "" {
		return errors.New("record name is required")
	}

	fqdn := c.ensureFQDN(record.Name)
	if !c.isInZone(fqdn) {
		return fmt.Errorf("%w: %s not in zone %s", ErrZoneMismatch, fqdn, c.config.Zone)
	}

	return nil
}

// ensureFQDN ensures the name ends with a dot.
func (c *Client) ensureFQDN(name string) string {
	if strings.HasSuffix(name, ".") {
		return name
	}
	return name + "."
}

// isInZone checks if a FQDN is within the configured zone.
func (c *Client) isInZone(fqdn string) bool {
	return dns.IsSubDomain(dns.Fqdn(c.config.Zone), fqdn)
}

// Close releases any resources held by the client.
// For RFC 2136, this is a no-op as connections are not persistent.
func (c *Client) Close() error {
	return nil
}

// ListByAXFR performs a zone transfer (AXFR) to retrieve all records in the zone.
// This requires the server to allow zone transfers from this client.
// Many DNS servers restrict AXFR to specific IPs for security reasons.
// Returns ErrAXFRFailed and no records if the transfer is refused, incomplete,
// or canceled.
func (c *Client) ListByAXFR(ctx context.Context) ([]Record, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	// dns.Transfer uses a separate plaintext connection. Never send
	// a TLS-only zone request through that path.
	if c.dnsClient.Net == networkTLS {
		return nil, fmt.Errorf("%w: zone transfer unavailable over TLS", ErrAXFRFailed)
	}

	// Supply a context-aware TCP connection to the transfer library. Closing it
	// on cancellation interrupts an outstanding read or write.
	timeout := c.config.GetTimeout()
	dialer := net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, transportTCP, c.config.GetServer())
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrAXFRFailed, err)
	}
	closeConn := func() { _ = conn.Close() } // The transfer also closes a completed stream.
	defer closeConn()
	stop := context.AfterFunc(ctx, closeConn)
	defer stop()
	if deadlineErr := conn.SetWriteDeadline(time.Now().Add(timeout)); deadlineErr != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("%w: %w", ErrAXFRFailed, ctx.Err())
		}
		return nil, fmt.Errorf("%w: setting write deadline: %w", ErrAXFRFailed, deadlineErr)
	}
	transfer := &dns.Transfer{
		Conn:        &dns.Conn{Conn: conn},
		ReadTimeout: timeout,
	}

	// Apply TSIG if configured
	if c.tsig != nil {
		transfer.TsigSecret = map[string]string{
			c.tsig.Name: c.tsig.Secret,
		}
	}

	msg := new(dns.Msg)
	msg.SetAxfr(dns.Fqdn(c.config.Zone))

	// Apply TSIG to the message if configured
	if c.tsig != nil {
		c.tsig.ApplyToMessage(msg)
	}

	c.logger.Debug("initiating AXFR zone transfer",
		slog.String("server", c.config.GetServer()),
		slog.String("zone", c.config.Zone),
	)

	// Perform the zone transfer
	env, err := transfer.In(msg, c.config.GetServer())
	if err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("%w: %w", ErrAXFRFailed, ctx.Err())
		}
		return nil, fmt.Errorf("%w: %w", ErrAXFRFailed, err)
	}

	var records []Record
	var opening, closing dns.RR
	for e := range env {
		if e.Error != nil {
			if ctx.Err() != nil {
				return nil, fmt.Errorf("%w: %w", ErrAXFRFailed, ctx.Err())
			}
			return nil, fmt.Errorf("%w: %w", ErrAXFRFailed, e.Error)
		}
		if len(e.RR) > 0 {
			if opening == nil {
				opening = e.RR[0]
			}
			closing = e.RR[len(e.RR)-1]
		}

		for _, rr := range e.RR {
			// Skip SOA and NS records (zone infrastructure)
			header := rr.Header()
			if header.Rrtype == dns.TypeSOA || header.Rrtype == dns.TypeNS {
				continue
			}

			record, err := RecordFromRR(rr)
			if err != nil {
				c.logger.Debug("skipping unsupported record type",
					slog.String("type", dns.TypeToString[header.Rrtype]),
					slog.String("name", header.Name),
				)
				continue
			}
			records = append(records, record)
		}
	}
	if ctx.Err() != nil {
		return nil, fmt.Errorf("%w: %w", ErrAXFRFailed, ctx.Err())
	}
	// The library checks that both endpoints are SOAs. They must also
	// describe the same snapshot of the requested zone.
	if opening == nil || closing == nil || !strings.EqualFold(opening.Header().Name, msg.Question[0].Name) ||
		!dns.IsDuplicate(opening, closing) {
		return nil, fmt.Errorf("%w: zone transfer SOA records do not match", ErrAXFRFailed)
	}

	c.logger.Debug("AXFR zone transfer complete",
		slog.String("zone", c.config.Zone),
		slog.Int("records", len(records)),
	)

	return records, nil
}

// RcodeToError converts a DNS rcode to an appropriate error.
func RcodeToError(rcode int) error {
	switch rcode {
	case dns.RcodeSuccess:
		return nil
	case dns.RcodeYXRrset:
		return ErrRecordExists
	case dns.RcodeNXRrset:
		return ErrRecordNotFound
	case dns.RcodeNotAuth:
		return ErrAuthenticationFailed
	default:
		return fmt.Errorf("%w: %s", ErrUpdateFailed, dns.RcodeToString[rcode])
	}
}

// IsNetworkError checks if an error is a network-related error.
func IsNetworkError(err error) bool {
	if err == nil {
		return false
	}

	var netErr net.Error
	return errors.As(err, &netErr)
}

// IsAuthError checks if an error is an authentication error.
func IsAuthError(err error) bool {
	return errors.Is(err, ErrAuthenticationFailed)
}

// IsSignatureFailure recognizes the ways a TSIG exchange fails: an unsigned or
// badly signed reply, or a reply that carries a TSIG error such as an unknown
// key, a wrong secret or a clock that is too far off. Technitium 15.6 answers a
// wrong secret with the library's "bad authentication" error.
func IsSignatureFailure(err error) bool {
	return errors.Is(err, ErrAuthenticationFailed) ||
		errors.Is(err, dns.ErrSig) || errors.Is(err, dns.ErrSecret) || errors.Is(err, dns.ErrKeyAlg) ||
		errors.Is(err, dns.ErrTime) || errors.Is(err, dns.ErrNoSig) || errors.Is(err, dns.ErrAuth)
}
