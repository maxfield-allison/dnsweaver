package pihole

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/maxfield-allison/dnsweaver/pkg/httputil"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// LegacyCNAMEMigrationOptions supplies the safeguards for replacing Pi-hole's
// entire CNAME array.
type LegacyCNAMEMigrationOptions struct {
	// ExclusiveWindowConfirmed attests that all other writers are paused
	// and will remain paused until the call, including verification, returns.
	ExclusiveWindowConfirmed bool
	// SaveBackup must durably save the exact ordered list for this Pi-hole
	// instance before returning nil. It is only called before a write.
	SaveBackup func(context.Context, []string) error
	// LoadBackup must return the durable, exact pre-write list for this
	// instance and migration attempt. It is required when recovering an
	// already marked candidate set.
	LoadBackup func(context.Context) ([]string, error)
	// VerifyDNS must query the serving Pi-hole and check each alias and target.
	VerifyDNS func(context.Context, []provider.Record) error
}

// MigrateLegacyCNAMERecords replaces exact, unmarked single-alias rows with
// owned rows. The caller supplies current desired records with their original
// ProviderIDs and confirms the exclusive window. Pi-hole has no conditional
// PATCH for the array. An exact, fully completed migration can be verified
// again against its durable backup without writing. A mixed original and
// owned state requires review.
// On error no adoptions are reported, even if the PATCH reached Pi-hole.
func (p *Provider) MigrateLegacyCNAMERecords(ctx context.Context, candidates []provider.Record, options LegacyCNAMEMigrationOptions) ([]provider.Record, error) {
	client, ok := p.dnsClient.(*V6APIClient)
	if p.mode != ModeAPI || !ok || p.owner == "" || strings.ContainsAny(p.owner, "\x00\r\n") ||
		rowOwner(markedRow("row", p.owner)) != p.owner {
		return nil, fmt.Errorf("legacy CNAME migration requires the Pi-hole v6 API and a valid instance owner")
	}
	if !options.ExclusiveWindowConfirmed || options.SaveBackup == nil || options.VerifyDNS == nil {
		return nil, fmt.Errorf("legacy CNAME migration requires a confirmed exclusive window, durable backup and DNS verification")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(candidates) == 0 {
		return nil, nil
	}

	rows, err := legacyCNAMECandidates(candidates, p.owner)
	if err != nil {
		return nil, err
	}
	httpClient := *client.httpClient
	httpClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	initial, err := client.readDNSConfigWithClient(ctx, &httpClient)
	if err != nil {
		return nil, fmt.Errorf("reading legacy CNAME inventory: %w", err)
	}

	replacement, records, needsWrite, err := planLegacyCNAMEReplacement(initial.CnameRecords, rows)
	if err != nil {
		return nil, err
	}
	if needsWrite {
		if applyErr := client.applyLegacyCNAMEReplacement(ctx, &httpClient, initial.CnameRecords, replacement, options.SaveBackup); applyErr != nil {
			return nil, applyErr
		}
	} else if recoveryErr := verifyLegacyCNAMEBackup(ctx, initial.CnameRecords, rows, options.LoadBackup); recoveryErr != nil {
		return nil, recoveryErr
	}

	adopted := make([]provider.Record, 0, len(records))
	for _, record := range records {
		adopted = append(adopted, p.recordFromRow(record))
	}
	if contextErr := ctx.Err(); contextErr != nil {
		return nil, contextErr
	}
	if verifyErr := options.VerifyDNS(ctx, slices.Clone(adopted)); verifyErr != nil {
		return nil, fmt.Errorf("verifying served Pi-hole CNAME records: %w", verifyErr)
	}
	if contextErr := ctx.Err(); contextErr != nil {
		return nil, contextErr
	}
	return adopted, nil
}

func legacyCNAMECandidates(candidates []provider.Record, owner string) (map[string]legacyRow, error) {
	rows := make(map[string]legacyRow, len(candidates))
	for _, candidate := range candidates {
		if candidate.Type != provider.RecordTypeCNAME || strings.ContainsAny(candidate.ProviderID, "#\x00\r\n") {
			return nil, fmt.Errorf("expected an unmarked legacy CNAME row identity")
		}
		row := legacyRow{member: candidate, marked: markedRow(candidate.ProviderID, owner)}
		parsed, err := parseCNAMERow(candidate.ProviderID)
		if err != nil || len(parsed.aliases) != 1 || !row.matches(parsed.members()[0]) {
			return nil, fmt.Errorf("legacy CNAME row identity must contain exactly the desired alias and target")
		}
		key := dns.CanonicalName(candidate.Hostname)
		if _, exists := rows[key]; exists {
			return nil, fmt.Errorf("duplicate legacy CNAME candidate")
		}
		rows[key] = row
	}
	return rows, nil
}

func planLegacyCNAMEReplacement(initial []string, rows map[string]legacyRow) ([]string, []piholeRecord, bool, error) {
	replacement := slices.Clone(initial)
	adopted := make([]piholeRecord, 0, len(rows))
	seen := make(map[string]struct{}, len(initial))
	writes := 0
	for i, entry := range initial {
		parsed, err := parseCNAMERow(entry)
		if err != nil || strings.ContainsRune(entry, '\x00') {
			return nil, nil, false, fmt.Errorf("invalid row in Pi-hole CNAME inventory")
		}
		for _, member := range parsed.members() {
			key := dns.CanonicalName(member.Hostname)
			if _, exists := seen[key]; exists {
				return nil, nil, false, fmt.Errorf("competing rows in Pi-hole CNAME inventory")
			}
			seen[key] = struct{}{}
			row, candidate := rows[key]
			if !candidate {
				continue
			}
			if member.names != 1 || (entry != row.member.ProviderID && entry != row.marked) {
				return nil, nil, false, fmt.Errorf("existing Pi-hole CNAME row changed, is shared or is owned by another instance")
			}
			if entry != row.marked {
				writes++
				replacement[i] = row.marked
				member.row, member.owner = row.marked, rowOwner(row.marked)
			}
			adopted = append(adopted, member)
		}
	}
	if len(adopted) != len(rows) {
		return nil, nil, false, fmt.Errorf("legacy CNAME row disappeared without its exact owned replacement")
	}
	if writes != 0 && writes != len(rows) {
		return nil, nil, false, fmt.Errorf("mixed legacy and owned CNAME rows require review before migration")
	}
	return replacement, adopted, writes != 0, nil
}

func verifyLegacyCNAMEBackup(ctx context.Context, current []string, rows map[string]legacyRow, loadBackup func(context.Context) ([]string, error)) error {
	if loadBackup == nil {
		return fmt.Errorf("recovering Pi-hole CNAME migration requires its durable pre-write backup")
	}
	original, err := loadBackup(ctx)
	if err != nil {
		return fmt.Errorf("loading Pi-hole CNAME migration backup: %w", err)
	}
	expected, _, needsWrite, err := planLegacyCNAMEReplacement(original, rows)
	if err != nil {
		return fmt.Errorf("validating Pi-hole CNAME migration backup: %w", err)
	}
	if !needsWrite {
		return fmt.Errorf("CNAME migration backup must precede replacement of every Pi-hole candidate")
	}
	if !slices.Equal(current, expected) {
		return fmt.Errorf("current Pi-hole CNAME inventory differs from the replacement derived from backup")
	}
	return nil
}

func (c *V6APIClient) applyLegacyCNAMEReplacement(ctx context.Context, client *http.Client, original, replacement []string, saveBackup func(context.Context, []string) error) error {
	if err := saveBackup(ctx, slices.Clone(original)); err != nil {
		return fmt.Errorf("saving Pi-hole CNAME backup: %w", err)
	}
	current, err := c.readDNSConfigWithClient(ctx, client)
	if err != nil {
		return fmt.Errorf("rechecking Pi-hole CNAME inventory: %w", err)
	}
	if !slices.Equal(current.CnameRecords, original) {
		return fmt.Errorf("CNAME inventory changed after Pi-hole backup")
	}
	patchErr := c.patchLegacyCNAMEList(ctx, client, replacement)

	// A transport failure can occur after Pi-hole applied the PATCH. Allow
	// a bounded readback even if the write context was canceled.
	readCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	current, err = c.readDNSConfigWithClient(readCtx, client)
	if err != nil {
		return fmt.Errorf("checking Pi-hole CNAME replacement: %w", errors.Join(patchErr, err))
	}
	if !slices.Equal(current.CnameRecords, replacement) {
		return errors.Join(fmt.Errorf("CNAME readback differs from the expected Pi-hole replacement"), patchErr)
	}
	return nil
}

func (c *V6APIClient) patchLegacyCNAMEList(ctx context.Context, client *http.Client, replacement []string) error {
	var payload struct {
		Config struct {
			DNS struct {
				CnameRecords []string `json:"cnameRecords"`
			} `json:"dns"`
		} `json:"config"`
	}
	payload.Config.DNS.CnameRecords = replacement
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshaling CNAME replacement: %w", err)
	}

	sid, err := c.getSID(ctx)
	if err != nil {
		return httputil.RedactRequestError(fmt.Errorf("getting Pi-hole session: %w", err), c.password)
	}
	ctx = provider.TraceWrite(ctx)
	req, err := http.NewRequestWithContext(ctx, http.MethodPatch, c.baseURL+"/api/config", bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("creating CNAME replacement request: %w", err)
	}
	req.Header.Set("X-FTL-SID", sid)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return provider.Unanswered(ctx, httputil.RedactRequestError(fmt.Errorf("replacing Pi-hole CNAME inventory: %w", err), sid, c.password))
	}
	defer resp.Body.Close()
	// Refresh an expired session on the readback. Never repeat the PATCH.
	if resp.StatusCode == http.StatusUnauthorized {
		c.mu.Lock()
		if c.sid == sid {
			c.sid = ""
			c.sessionExpires = time.Time{}
		}
		c.mu.Unlock()
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("replacing Pi-hole CNAME inventory returned HTTP %d", resp.StatusCode)
	}
	return nil
}
