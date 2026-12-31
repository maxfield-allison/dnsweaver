// Package dnsupdate provides RFC 2136 Dynamic DNS update functionality.
package dnsupdate

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// Catalog configuration constants.
const (
	// CatalogPrefix is the prefix for catalog chunk records.
	// Full record name: _dnsweaver-catalog-N.<zone>
	CatalogPrefix = "_dnsweaver-catalog-"

	// CatalogMaxChunkBytes is the maximum size of a catalog chunk in bytes.
	// DNS TXT records are limited by packet size. With EDNS0, typical limit is 4096 bytes.
	// We use 3500 bytes to leave room for DNS headers, TSIG signatures, and safety margin.
	// This is the PRIMARY limit - hostname count is secondary.
	CatalogMaxChunkBytes = 3500

	// CatalogMaxHostnameLen is the maximum allowed hostname length.
	// RFC 1035 limits FQDNs to 253 bytes. We enforce this to prevent
	// any single hostname from being too large for a chunk.
	CatalogMaxHostnameLen = 253

	// CatalogChunkSize is the MAXIMUM number of hostnames per chunk.
	// This is a secondary limit - the byte limit (CatalogMaxChunkBytes) takes precedence.
	// With average hostnames of ~50 bytes, we'd hit byte limit around 70 hostnames.
	// This acts as a hard cap for pathologically short hostnames.
	CatalogChunkSize = 100

	// CatalogTTL is the TTL for catalog records.
	CatalogTTL = 300

	// Include the final absence check in the budget. Unsigned wildcard TXT
	// answers can otherwise make even empty chunks appear to exist forever.
	catalogQueryLimit  = 1024
	catalogLoadTimeout = 30 * time.Second
	// Bound contention independently of the initial read and write deadlines.
	catalogWriteAttempts = 12
	catalogRetryPause    = 15 * time.Millisecond
	catalogRetryTimeout  = 2 * time.Second
	catalogUDPSize       = 4096
)

// Catalog provides hostname enumeration for RFC 2136 zones.
// It stores managed hostnames in chunked TXT records, enabling
// stateless enumeration without AXFR zone transfers.
//
// Structure in DNS:
//
//	_dnsweaver-catalog-0.<zone>  TXT "host1" "host2" "host3" ...
//	_dnsweaver-catalog-1.<zone>  TXT "host101" "host102" ...
//	...
//
// The catalog is self-describing: chunks are discovered by querying
// sequentially until the first owner without a catalog TXT record or the
// last owner that fits in a DNS wire name.
type Catalog struct {
	mu     sync.Mutex
	client *Client
	zone   string
	logger *slog.Logger

	// Cached state (loaded on demand)
	chunks       [][]string       // physical membership, deduplicated within each chunk
	chunkRecords [][]dns.RR       // exact TXT RRsets for RFC 2136 prerequisites
	hostnames    map[string]int   // hostname -> first chunk index
	repeatedIn   map[string][]int // hostname -> any additional chunk indices
	loaded       bool
}

// NewCatalog creates a new Catalog for the given zone.
func NewCatalog(client *Client, zone string, logger *slog.Logger) *Catalog {
	if logger == nil {
		logger = slog.Default()
	}
	return &Catalog{
		client:    client,
		zone:      zone,
		logger:    logger,
		hostnames: make(map[string]int),
	}
}

// chunkRecordName returns the DNS name for a catalog chunk.
// Example: _dnsweaver-catalog-0.example.com.
func (c *Catalog) chunkRecordName(chunkIndex int) string {
	return fmt.Sprintf("%s%d.%s", CatalogPrefix, chunkIndex, c.zone)
}

// IsRecordName reports whether the TXT decoder treats name as catalog data.
func (c *Catalog) IsRecordName(name string) bool {
	return catalogRecordName(AbsoluteName(c.zone, name))
}

// catalogRecordName reports whether the first label of name is that of a chunk.
func catalogRecordName(name string) bool {
	label, _, _ := strings.Cut(strings.ToLower(name), ".")
	index, prefixed := strings.CutPrefix(label, CatalogPrefix)
	return prefixed && index != "" && strings.Trim(index, "0123456789") == ""
}

// catalogChunkScanLimit bounds the scan by both query count and owner name size.
func catalogChunkScanLimit(zone string) (int, error) {
	var wireName [255]byte
	zoneLength, err := dns.PackDomainName(dns.Fqdn(zone), wireName[:], 0, nil, false)
	if err != nil {
		return 0, fmt.Errorf("encoding catalog zone: %w", err)
	}
	// The encoded zone includes the root octet. The catalog label adds its
	// length octet, prefix, and decimal index, whose width never decreases.
	indexBudget := len(wireName) - zoneLength - 1 - len(CatalogPrefix)
	limit := sort.Search(catalogQueryLimit, func(chunk int) bool {
		return len(strconv.Itoa(chunk)) > indexBudget
	})
	if limit == 0 {
		return 0, fmt.Errorf("catalog has no representable owner name")
	}
	return limit, nil
}

func catalogChunkWriteLimit(zone string) (int, error) {
	limit, err := catalogChunkScanLimit(zone)
	// Reserve an absence query when the query budget, rather than the DNS
	// wire name size, limits how many owners a reader can scan.
	return min(limit, catalogQueryLimit-1), err
}

// Load reads all catalog chunks from DNS and populates the cache.
// This should be called before any read operations.
// Safe to call multiple times; subsequent calls refresh the cache.
func (c *Catalog) Load(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.loadLocked(ctx)
}

// loadLocked is the internal implementation of Load. Caller must hold c.mu.
func (c *Catalog) loadLocked(ctx context.Context) error {
	c.invalidateLocked()

	limit, err := catalogChunkScanLimit(c.zone)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, catalogLoadTimeout)
	defer cancel()

	c.logger.Debug("loading catalog from DNS", slog.String("zone", c.zone))

	var chunks [][]string
	var chunkRecords [][]dns.RR
	hostnames := make(map[string]int)
	repeatedIn := make(map[string][]int)
	proofs := make(catalogChunkProofs)
	for chunkIndex := range limit {
		owner := dns.Fqdn(c.chunkRecordName(chunkIndex))
		reply, err := c.client.queryMessage(ctx, owner, dns.TypeTXT)
		if err != nil {
			return fmt.Errorf("querying catalog chunk %d: %w", chunkIndex, err)
		}
		records, err := exactTXTAnswer(reply, owner)
		if err != nil {
			return fmt.Errorf("reading catalog chunk %d: %w", chunkIndex, err)
		}
		if len(records) == 0 {
			break
		}
		// A wildcard TXT answers for every chunk that does not exist.
		exists, err := c.client.NameExists(ctx, owner)
		if err != nil {
			return fmt.Errorf("reading catalog chunk %d: %w", chunkIndex, err)
		}
		if !exists {
			break
		}
		chunk, err := decodeCatalogTXT(records)
		if err != nil {
			return fmt.Errorf("reading catalog chunk %d: %w", chunkIndex, err)
		}

		rrset := make([]dns.RR, 0, len(records))
		for _, record := range records {
			rrset = append(rrset, record)
		}
		chunkRecords = append(chunkRecords, rrset)
		unique := chunk[:0]
		for _, hostname := range chunk {
			previous, seen := hostnames[hostname]
			if !seen {
				hostnames[hostname] = chunkIndex
			} else {
				copies := repeatedIn[hostname]
				if previous == chunkIndex || len(copies) != 0 && copies[len(copies)-1] == chunkIndex {
					continue
				}
				if err := proofs.confirm(ctx, c.client,
					c.chunkObservation(previous, chunkRecords[previous]),
					c.chunkObservation(chunkIndex, rrset),
				); err != nil {
					return err
				}
				repeatedIn[hostname] = append(copies, chunkIndex)
			}
			unique = append(unique, hostname)
		}
		chunks = append(chunks, unique)
	}

	if len(chunks) == catalogQueryLimit {
		return fmt.Errorf("catalog scan reached its %d-query limit before finding the end", catalogQueryLimit)
	}
	c.chunks, c.hostnames, c.loaded = chunks, hostnames, true
	c.chunkRecords = chunkRecords
	c.repeatedIn = repeatedIn
	c.logger.Debug("catalog load complete",
		slog.Int("chunks", len(chunks)),
		slog.Int("total_hostnames", len(hostnames)),
	)
	return nil
}

func (c *Catalog) invalidateLocked() {
	c.chunks = nil
	c.chunkRecords = nil
	c.hostnames = nil
	c.repeatedIn = nil
	c.loaded = false
}

func decodeCatalogTXT(records []*dns.TXT) ([]string, error) {
	var hosts []string
	for _, record := range records {
		if len(record.Txt) == 0 {
			return nil, fmt.Errorf("catalog TXT record has no character strings")
		}
		for _, name := range parseTXTHostnames(strings.Join(record.Txt, " ")) {
			hostname, err := canonicalCatalogHostname(name)
			if err != nil {
				return nil, fmt.Errorf("invalid catalog TXT hostname: %w", err)
			}
			hosts = append(hosts, hostname)
		}
	}
	return hosts, nil
}

func validCatalogHostname(hostname string) bool {
	if hostname == "" || strings.HasSuffix(hostname, ".") {
		return false
	}
	if _, ok := dns.IsDomainName(hostname); !ok {
		return false
	}
	// Preserve short names, DNS service labels and leading wildcard labels.
	if hostname == "*" {
		return true
	}
	hostname = strings.TrimPrefix(hostname, "*.")
	return !strings.ContainsFunc(hostname, func(r rune) bool {
		letter := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z'
		digit := r >= '0' && r <= '9'
		return !letter && !digit && r != '-' && r != '_' && r != '.'
	})
}

// Hostnames returns all hostnames in the catalog.
// Returns a sorted copy to ensure consistent ordering.
// Loads the catalog if not already loaded.
func (c *Catalog) Hostnames(ctx context.Context) ([]string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if !c.loaded {
		if err := c.loadLocked(ctx); err != nil {
			return nil, err
		}
	}

	// Build sorted list
	result := make([]string, 0, len(c.hostnames))
	for hostname := range c.hostnames {
		result = append(result, hostname)
	}
	sort.Strings(result)

	return result, nil
}

// Contains checks if a hostname is in the catalog.
// Loads the catalog if not already loaded.
func (c *Catalog) Contains(ctx context.Context, hostname string) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if !c.loaded {
		if err := c.loadLocked(ctx); err != nil {
			return false, err
		}
	}

	_, exists := c.hostnames[normalizeHostname(hostname)]
	return exists, nil
}

// chunkByteSize calculates the total byte size of hostnames in a chunk.
// This accounts for the actual space each hostname will take in a TXT record.
func chunkByteSize(chunk []string) int {
	if len(chunk) == 0 {
		return 0
	}
	total := 0
	for _, h := range chunk {
		// Each hostname in a TXT record takes: 1 byte length prefix + hostname bytes
		// Plus we need to account for encoding overhead
		total += len(h) + 1 // +1 for TXT segment length byte
	}
	return total
}

// canFitInChunk checks if adding a hostname would exceed chunk limits.
// Returns true if the hostname can fit, false otherwise.
func canFitInChunk(chunk []string, hostname string) bool {
	// Check count limit
	if len(chunk) >= CatalogChunkSize {
		return false
	}

	// Check byte limit
	currentSize := chunkByteSize(chunk)
	hostnameSize := len(hostname) + 1 // +1 for TXT segment length byte
	return (currentSize + hostnameSize) <= CatalogMaxChunkBytes
}

// ErrHostnameTooLong is returned when a hostname exceeds the maximum allowed length.
var ErrHostnameTooLong = fmt.Errorf("hostname exceeds maximum length of %d bytes", CatalogMaxHostnameLen)

// canonicalCatalogHostname checks the supplied characters before lowercasing.
// Reads and writes share the same hostname and length limits.
func canonicalCatalogHostname(name string) (string, error) {
	hostname := strings.TrimSuffix(name, ".")
	if len(hostname) > CatalogMaxHostnameLen {
		return "", ErrHostnameTooLong
	}
	if !validCatalogHostname(hostname) {
		return "", fmt.Errorf("invalid catalog hostname")
	}
	return normalizeHostname(name), nil
}

// Add adds a hostname to the first catalog chunk with available space.
// It returns ErrTXTReplacementPrecondition if the write attempt limit is reached.
func (c *Catalog) Add(ctx context.Context, name string) error {
	return c.mutate(ctx, name, c.addLocked)
}

// Remove removes a hostname from the catalog. An empty nonterminal chunk
// remains present so readers can reach later chunks. It returns
// ErrTXTReplacementPrecondition if the write attempt limit is reached.
func (c *Catalog) Remove(ctx context.Context, name string) error {
	return c.mutate(ctx, name, c.removeLocked)
}

func (c *Catalog) mutate(ctx context.Context, name string, apply func(context.Context, string) error) error {
	hostname, err := canonicalCatalogHostname(name)
	if err != nil {
		return err
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	err = c.tryMutation(ctx, hostname, apply)
	if !errors.Is(err, ErrTXTReplacementPrecondition) {
		return err
	}
	retryCtx, cancel := context.WithTimeout(ctx, catalogRetryTimeout)
	defer cancel()
	for attempt := 1; attempt < catalogWriteAttempts; attempt++ {
		// Spread competing retries before taking a new observation.
		select {
		case <-retryCtx.Done():
			if ctxErr := ctx.Err(); ctxErr != nil {
				return ctxErr
			}
			return fmt.Errorf("catalog contention retry deadline: %w", err)
		case <-time.After(rand.N(catalogRetryPause * time.Duration(attempt))): //nolint:gosec // G404: retry jitter, not a secret
		}
		err = c.tryMutation(retryCtx, hostname, apply)
		if !errors.Is(err, ErrTXTReplacementPrecondition) {
			return err
		}
	}
	return fmt.Errorf("catalog prerequisites failed after %d write attempts: %w", catalogWriteAttempts, err)
}

func (c *Catalog) tryMutation(ctx context.Context, hostname string, apply func(context.Context, string) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := c.loadLocked(ctx); err != nil {
		return fmt.Errorf("loading catalog: %w", err)
	}
	return apply(ctx, hostname)
}

func (c *Catalog) addLocked(ctx context.Context, hostname string) error {
	if _, exists := c.hostnames[hostname]; exists {
		return nil
	}

	targetChunk := len(c.chunks)
	var newChunk []string
	for i, chunk := range c.chunks {
		if canFitInChunk(chunk, hostname) {
			targetChunk = i
			newChunk = slices.Clone(chunk)
			break
		}
	}
	if targetChunk == len(c.chunks) {
		limit, limitErr := catalogChunkWriteLimit(c.zone)
		if limitErr != nil {
			return limitErr
		}
		if targetChunk >= limit {
			return fmt.Errorf("catalog is full: maximum %d chunks", limit)
		}
	}

	newChunk = append(newChunk, hostname)
	if err := c.writeChunk(ctx, targetChunk, newChunk, true); err != nil {
		return fmt.Errorf("writing catalog chunk %d: %w", targetChunk, err)
	}
	if targetChunk == len(c.chunks) {
		c.chunks = append(c.chunks, newChunk)
	} else {
		c.chunks[targetChunk] = newChunk
	}
	c.hostnames[hostname] = targetChunk

	c.logger.Debug("added hostname to catalog",
		slog.String("hostname", hostname),
		slog.Int("chunk", targetChunk),
	)
	return nil
}

func (c *Catalog) removeLocked(ctx context.Context, hostname string) error {
	chunkIndex, exists := c.hostnames[hostname]
	if !exists {
		return nil
	}
	if copies := c.repeatedIn[hostname]; len(copies) != 0 {
		return c.removeRepeatedLocked(ctx, hostname, append([]int{chunkIndex}, copies...))
	}

	newChunk := slices.DeleteFunc(slices.Clone(c.chunks[chunkIndex]), func(h string) bool {
		return h == hostname
	})
	if len(newChunk) == 0 && chunkIndex == len(c.chunks)-1 {
		newChunk = nil
	}
	if err := c.writeChunk(ctx, chunkIndex, newChunk, false); err != nil {
		return fmt.Errorf("writing catalog chunk %d: %w", chunkIndex, err)
	}

	if newChunk == nil {
		c.chunks = c.chunks[:chunkIndex]
	} else {
		c.chunks[chunkIndex] = newChunk
	}
	delete(c.hostnames, hostname)

	c.logger.Debug("removed hostname from catalog",
		slog.String("hostname", hostname),
		slog.Int("former_chunk", chunkIndex),
	)
	return nil
}

// removeRepeatedLocked guards the full observed catalog so a concurrent writer
// cannot add another copy in a chunk that this update leaves alone.
func (c *Catalog) removeRepeatedLocked(ctx context.Context, hostname string, indices []int) error {
	end := len(c.chunks)
	newEnd := end
	remaining := make([][]string, len(indices))
	for i := len(indices) - 1; i >= 0; i-- {
		index := indices[i]
		remaining[i] = slices.DeleteFunc(slices.Clone(c.chunks[index]), func(h string) bool {
			return h == hostname
		})
		if index == newEnd-1 && len(remaining[i]) == 0 {
			newEnd--
		}
	}

	msg := new(dns.Msg).SetUpdate(dns.Fqdn(c.zone))
	replacements := make([][]dns.RR, len(indices))
	for i, index := range indices {
		if index >= newEnd {
			remaining[i] = nil
		}
		replacements[i] = c.replaceChunkInUpdate(msg, index, remaining[i])
	}
	for index := range end {
		c.requireChunk(msg, index)
	}
	limit, err := catalogChunkScanLimit(c.zone)
	if err != nil {
		return err
	}
	if end < limit {
		c.requireChunk(msg, end)
	}
	if msg.Len() > dns.MaxMsgSize-txtReplacementTSIGReserve {
		return fmt.Errorf("%w: repeated catalog member and prerequisites exceed the DNS message size limit", ErrUpdateFailed)
	}
	tailCtx, cancel := context.WithTimeout(ctx, catalogLoadTimeout)
	defer cancel()
	if err := c.client.verifyPhysicalCatalogTailAbsent(tailCtx, c.zone, end); err != nil {
		return fmt.Errorf("checking for a legacy catalog gap before removing a repeated member: %w", err)
	}
	if err := c.sendChunkUpdate(ctx, msg); err != nil {
		c.invalidateLocked()
		return fmt.Errorf("removing a repeated catalog member: %w", err)
	}
	for i, index := range indices {
		c.chunks[index] = remaining[i]
		c.chunkRecords[index] = replacements[i]
	}
	c.chunks = c.chunks[:newEnd]
	c.chunkRecords = c.chunkRecords[:newEnd]
	delete(c.hostnames, hostname)
	delete(c.repeatedIn, hostname)
	c.logger.Debug("removed repeated hostname from catalog",
		slog.String("hostname", hostname),
		slog.Int("chunks", len(indices)),
	)
	return nil
}

// writeChunk replaces the observed TXT RRset in one UPDATE. A nil chunk deletes it.
// A non-nil empty chunk is encoded as a single empty TXT character string.
func (c *Catalog) writeChunk(ctx context.Context, chunkIndex int, chunk []string, guardCatalog bool) error {
	msg := new(dns.Msg).SetUpdate(dns.Fqdn(c.zone))
	appending := chunkIndex == len(c.chunkRecords)
	replacement := c.replaceChunkInUpdate(msg, chunkIndex, chunk)
	if err := c.addChunkPrerequisites(msg, chunkIndex, chunk == nil, guardCatalog); err != nil {
		return err
	}

	if err := c.sendChunkUpdate(ctx, msg); err != nil {
		// A missing reply can follow an applied update. Reload before reuse.
		c.invalidateLocked()
		return err
	}
	if appending {
		c.chunkRecords = append(c.chunkRecords, replacement)
	} else if chunk == nil {
		c.chunkRecords = c.chunkRecords[:chunkIndex]
	} else {
		c.chunkRecords[chunkIndex] = replacement
	}
	return nil
}

func (c *Catalog) replaceChunkInUpdate(msg *dns.Msg, index int, chunk []string) []dns.RR {
	header := dns.RR_Header{
		Name:   dns.Fqdn(c.chunkRecordName(index)),
		Rrtype: dns.TypeTXT,
		Class:  dns.ClassINET,
		Ttl:    CatalogTTL,
	}
	msg.RemoveRRset([]dns.RR{&dns.TXT{Hdr: header}})
	if chunk == nil {
		return nil
	}
	txtStrings := slices.Clone(chunk)
	if len(txtStrings) == 0 {
		txtStrings = []string{""}
	}
	sort.Strings(txtStrings)
	replacement := []dns.RR{&dns.TXT{Hdr: header, Txt: txtStrings}}
	msg.Insert(replacement)
	return replacement
}

func (c *Catalog) addChunkPrerequisites(msg *dns.Msg, index int, deleting, guardCatalog bool) error {
	end := len(c.chunkRecords)
	if !guardCatalog {
		c.requireChunk(msg, index)
		if index == end && index > 0 {
			// The previous chunk might have been deleted since the scan.
			msg.RRsetUsed(c.chunkRecords[index-1][:1])
		}
		if !deleting {
			return nil
		}
	}

	limit, err := catalogChunkScanLimit(c.zone)
	if err != nil {
		return err
	}
	if !guardCatalog {
		if index+1 < limit {
			// If another writer appended first, leave this chunk reachable.
			c.requireChunk(msg, index+1)
		}
		return nil
	}
	if end < limit {
		c.requireChunk(msg, end)
	}
	return c.guardAddChunks(msg, index)
}

func (c *Catalog) requireChunk(msg *dns.Msg, index int) {
	var records []dns.RR
	if index < len(c.chunkRecords) {
		records = c.chunkRecords[index]
	}
	addReplacementPrerequisite(msg, c.chunkObservation(index, records))
}

func (c *Catalog) chunkObservation(index int, records []dns.RR) ObservedRRset {
	return ObservedRRset{Name: dns.Fqdn(c.chunkRecordName(index)), Type: dns.TypeTXT, Records: records}
}

func (c *Catalog) guardAddChunks(msg *dns.Msg, target int) error {
	// Include the target and its neighbors first. For an append the missing
	// target is already covered by the terminal absence prerequisite.
	first, last := max(0, target-1), min(len(c.chunkRecords), target+2)
	for index := first; index < last; index++ {
		c.requireChunk(msg, index)
	}
	budget := dns.MaxMsgSize - msg.Len()
	if c.client.tsig != nil {
		budget -= txtReplacementTSIGReserve
	}
	if budget < 0 {
		return fmt.Errorf("%w: catalog update and adjacent chunk prerequisites exceed the DNS message size limit", ErrUpdateFailed)
	}
	// The message uses uncompressed names, so each RR's length is additive.
	// Leave distant RRsets that do not fit unguarded. A writer can still add
	// the same hostname to an omitted chunk while this update is in flight.
	type chunkSize struct{ index, size int }
	var optional []chunkSize
	for index, records := range c.chunkRecords {
		if index >= first && index < last {
			continue
		}
		size := 0
		for _, record := range records {
			size += dns.Len(record)
		}
		optional = append(optional, chunkSize{index, size})
	}
	// Prefer the smallest remaining RRsets to guard the most chunks.
	slices.SortStableFunc(optional, func(a, b chunkSize) int { return a.size - b.size })
	for _, candidate := range optional {
		if candidate.size > budget {
			break
		}
		c.requireChunk(msg, candidate.index)
		budget -= candidate.size
	}
	return nil
}

func (c *Catalog) sendChunkUpdate(ctx context.Context, msg *dns.Msg) error {
	c.client.mu.RLock()
	client := *c.client.dnsClient
	c.client.mu.RUnlock()
	// An exact prerequisite plus a replacement can exceed the UDP packet
	// budget even when either chunk fits by itself. Keep TLS if selected.
	if msg.Len() > catalogUDPSize-txtReplacementTSIGReserve {
		useReliableTransport(&client)
	}
	if c.client.tsig != nil {
		c.client.tsig.ApplyToMessage(msg)
	}
	resp, _, err := exchangeDNS(ctx, &client, msg, c.client.config.GetServer())
	if err != nil {
		return fmt.Errorf("dns update failed: %w", err)
	}
	if !validUpdateResponse(msg, resp) {
		return unanswered(msg, fmt.Errorf("%w: invalid catalog update response", ErrUpdateFailed))
	}
	switch resp.Rcode {
	case dns.RcodeNameError, dns.RcodeYXDomain, dns.RcodeYXRrset, dns.RcodeNXRrset:
		return fmt.Errorf("%w: %s", ErrTXTReplacementPrecondition, dns.RcodeToString[resp.Rcode])
	}
	return c.client.checkResponse(resp)
}

// Compact reorganizes catalog chunks to eliminate gaps and balance sizes.
// This rewrites all chunks to DNS using byte-based packing.
// Use only with other catalog writers stopped. Moving hostnames across
// chunks spans several updates, and a failure can leave a partial rewrite.
func (c *Catalog) Compact(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if err := c.loadLocked(ctx); err != nil {
		return fmt.Errorf("loading catalog: %w", err)
	}

	// Collect all hostnames
	allHostnames := make([]string, 0, len(c.hostnames))
	for hostname := range c.hostnames {
		allHostnames = append(allHostnames, hostname)
	}
	sort.Strings(allHostnames)

	oldChunkCount := len(c.chunks)

	// Rebuild chunks using byte-based packing
	var newChunks [][]string
	var currentChunk []string

	for _, hostname := range allHostnames {
		// Check if hostname fits in current chunk
		if len(currentChunk) > 0 && !canFitInChunk(currentChunk, hostname) {
			// Current chunk is full, start a new one
			newChunks = append(newChunks, currentChunk)
			currentChunk = nil
		}
		currentChunk = append(currentChunk, hostname)
	}

	// Don't forget the last chunk
	if len(currentChunk) > 0 {
		newChunks = append(newChunks, currentChunk)
	}

	// Ensure chunk 0 exists even if empty
	if len(newChunks) == 0 {
		newChunks = [][]string{{}}
	}

	limit, err := catalogChunkWriteLimit(c.zone)
	if err != nil {
		return err
	}
	if len(newChunks) > limit {
		return fmt.Errorf("compacted catalog would exceed %d chunks", limit)
	}

	newHostnames := make(map[string]int)
	for i, chunk := range newChunks {
		for _, hostname := range chunk {
			newHostnames[hostname] = i
		}
	}

	// Write all new chunks
	for i, chunk := range newChunks {
		if err := c.writeChunk(ctx, i, chunk, false); err != nil {
			return fmt.Errorf("writing compacted chunk %d: %w", i, err)
		}
	}

	// Delete any extra old chunks
	for i := oldChunkCount - 1; i >= len(newChunks); i-- {
		if err := c.writeChunk(ctx, i, nil, false); err != nil {
			return fmt.Errorf("deleting old catalog chunk %d: %w", i, err)
		}
	}

	// Update local state
	c.chunks = newChunks
	c.hostnames = newHostnames
	c.repeatedIn = nil

	c.logger.Info("catalog compacted",
		slog.Int("hostnames", len(allHostnames)),
		slog.Int("chunks", len(newChunks)),
		slog.Int("old_chunks", oldChunkCount),
	)

	return nil
}

// Clear removes all catalog records from DNS.
// This removes all tracking state. Use only with other catalog writers stopped
// if the catalog must be empty when Clear returns.
func (c *Catalog) Clear(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if err := c.loadLocked(ctx); err != nil {
		return fmt.Errorf("loading catalog: %w", err)
	}

	// Delete from the tail so each remaining chunk stays reachable.
	for i := len(c.chunks) - 1; i >= 0; i-- {
		if err := c.writeChunk(ctx, i, nil, false); err != nil {
			return fmt.Errorf("deleting chunk %d: %w", i, err)
		}
	}

	// Clear local state
	c.invalidateLocked()

	c.logger.Info("catalog cleared")

	return nil
}

// Stats returns catalog statistics including byte usage per chunk.
func (c *Catalog) Stats() CatalogStats {
	c.mu.Lock()
	defer c.mu.Unlock()

	stats := CatalogStats{
		Loaded:             c.loaded,
		ChunkCount:         len(c.chunks),
		TotalHostnames:     len(c.hostnames),
		MaxChunkBytes:      CatalogMaxChunkBytes,
		MaxChunkCount:      CatalogChunkSize,
		MaxHostnameLen:     CatalogMaxHostnameLen,
		ChunkBytesUsed:     make([]int, len(c.chunks)),
		ChunkHostnameCount: make([]int, len(c.chunks)),
	}

	for i, chunk := range c.chunks {
		stats.ChunkBytesUsed[i] = chunkByteSize(chunk)
		stats.ChunkHostnameCount[i] = len(chunk)
		stats.TotalBytesUsed += stats.ChunkBytesUsed[i]
	}

	return stats
}

// CatalogStats contains catalog statistics.
type CatalogStats struct {
	Loaded             bool
	ChunkCount         int
	TotalHostnames     int
	TotalBytesUsed     int
	MaxChunkBytes      int   // CatalogMaxChunkBytes
	MaxChunkCount      int   // CatalogChunkSize (max hostnames per chunk)
	MaxHostnameLen     int   // CatalogMaxHostnameLen
	ChunkBytesUsed     []int // Bytes used per chunk
	ChunkHostnameCount []int // Hostname count per chunk
}

// parseTXTHostnames parses hostnames from TXT record data.
// TXT records can contain multiple strings separated by spaces in the RData.
func parseTXTHostnames(rdata string) []string {
	// RData from our Query() comes as space-joined strings
	// Each string was a separate TXT segment
	if rdata == "" {
		return nil
	}

	// Split by space and filter empty strings
	parts := strings.Fields(rdata)
	result := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			result = append(result, p)
		}
	}
	return result
}

// normalizeHostname normalizes a hostname for catalog storage.
// Removes trailing dots and converts to lowercase.
func normalizeHostname(hostname string) string {
	hostname = strings.TrimSuffix(hostname, ".")
	return strings.ToLower(hostname)
}
