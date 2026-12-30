package dnsmasq

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// CanConfirmCNAMEUpdate reports whether a replacement checks the exact old
// directive under the same lock as the write and readback.
func (p *Provider) CanConfirmCNAMEUpdate() bool {
	return p.client != nil && p.client.Owned()
}

// CanUpdateInPlace limits native replacement to single-valued aliases.
func (p *Provider) CanUpdateInPlace(kind provider.RecordType) bool {
	return kind == provider.RecordTypeCNAME && p.CanConfirmCNAMEUpdate()
}

// Update changes only the target of a CNAME in this instance's managed file.
// Shared files and cross-type replacements never use this path.
func (p *Provider) Update(ctx context.Context, existing, desired provider.Record) error {
	if !p.CanUpdateInPlace(existing.Type) || desired.Type != existing.Type || aliasName(existing.Hostname) != aliasName(desired.Hostname) {
		return errors.New("dnsmasq update requires the same CNAME in an owned file")
	}
	p.activationMu.Lock()
	defer p.activationMu.Unlock()
	if err := p.checkWritable(); err != nil {
		return err
	}

	changed, err := p.client.replaceAlias(ctx, existing, desired)
	if err != nil {
		p.logger.Warn("dnsmasq alias update unconfirmed, check the managed file and served answer",
			slog.String("hostname", existing.Hostname), slog.String("error", err.Error()))
		return p.holdUncertainWrite(err)
	}
	if !changed {
		return nil
	}
	if err := p.activateAfterWrite(ctx); err != nil {
		return err
	}
	p.logger.Info("updated record",
		slog.String("provider", p.name),
		slog.String("hostname", desired.Hostname),
		slog.String("type", string(desired.Type)),
		slog.String("old_target", existing.Target),
		slog.String("target", desired.Target),
	)
	return nil
}

func (c *Client) replaceAlias(ctx context.Context, existing, desired provider.Record) (bool, error) {
	old := dnsmasqRecord{Hostname: existing.Hostname, Type: existing.Type, Target: existing.Target}
	next := dnsmasqRecord{Hostname: desired.Hostname, Type: desired.Type, Target: desired.Target}
	before, err := c.formatRecord(old)
	if err != nil {
		return false, fmt.Errorf("checking existing alias: %w", err)
	}
	after, err := c.formatRecord(next)
	if err != nil {
		return false, fmt.Errorf("checking desired alias: %w", err)
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if ctxErr := ctx.Err(); ctxErr != nil {
		return false, ctxErr
	}
	path := c.ConfigFilePath()
	data, release, err := c.openForWrite(ctx, path)
	if err != nil {
		return false, err
	}
	defer release()

	// Match one whole generated directive. A changed target, an extended
	// directive or a second alias must never be overwritten from a stale list.
	lines := strings.Split(string(data), "\n")
	index := -1
	for i, line := range lines {
		if strings.TrimSpace(line) == before {
			if index >= 0 {
				return false, errors.New("multiple copies of the previous CNAME")
			}
			index = i
		}
	}
	if index < 0 {
		return false, fmt.Errorf("previous CNAME changed or disappeared: %w", provider.ErrNotFound)
	}
	lines[index] = ""
	if conflict := c.checkAliases(path, []byte(strings.Join(lines, "\n")), []dnsmasqRecord{next}); conflict != nil {
		return false, conflict
	}
	if provider.SameRecordMember(existing, desired) {
		return false, nil
	}
	lines[index] = after
	expected := []byte(strings.Join(lines, "\n"))
	if ctxErr := ctx.Err(); ctxErr != nil {
		return false, ctxErr
	}
	provider.ReportWrite(ctx)
	if writeErr := c.fs.WriteFileAtomic(path, expected, 0644); writeErr != nil {
		return false, &uncertainWrite{before: data, after: expected, cause: fmt.Errorf("replacing alias: %w", writeErr)}
	}
	got, err := c.fs.ReadFile(path)
	if err != nil {
		return false, &uncertainWrite{before: data, after: expected, cause: fmt.Errorf("reading back the replaced alias: %w", err)}
	}
	if !bytes.Equal(got, expected) {
		return false, &uncertainWrite{before: data, after: expected, cause: errors.New("managed file changed during alias readback")}
	}
	return true, nil
}
