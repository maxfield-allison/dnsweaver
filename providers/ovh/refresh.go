package ovh

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/maxfield-allison/dnsweaver/pkg/ownedfile"
)

// stageChange saves a new marker before the request and holds the marker lock
// until the staged request returns. A refresh can only snapshot changes from
// requests that have returned, including requests whose outcome is unknown.
func (p *Provider) stageChange(ctx context.Context, change func() error) error {
	sent := false
	err := p.withRefreshMarker(ctx, true, func(path string) error {
		marker := rand.Text()
		if path == "" {
			p.pendingRefresh = marker
		} else if err := (ownedfile.OS{}).WriteFileAtomic(path, []byte(marker), 0o600); err != nil {
			return err
		}
		sent = true
		return change()
	})
	if err != nil && !sent {
		return fmt.Errorf("saving pending zone refresh, OVH change not sent: %w", err)
	}
	return err
}

// CanPublishInPartialCycle reports that a zone refresh can be retried even
// when the desired state is incomplete. Ordinary OVH writes already refresh
// the whole zone under those conditions.
func (*Provider) CanPublishInPartialCycle() bool { return true }

// RetryPendingPublishWithOutcome publishes previously staged changes during a
// writable full reconciliation.
func (p *Provider) RetryPendingPublishWithOutcome(ctx context.Context) error {
	published, err := p.refreshPending(ctx)
	if err != nil {
		return fmt.Errorf("retrying refresh of OVH zone %q: %w", p.zone, err)
	}
	if published {
		p.logger.Info("published pending OVH zone changes", "provider", p.name, "zone", p.zone)
	}
	return nil
}

// refreshPending snapshots the marker before sending the refresh. A stage
// that runs during the network request replaces the marker, so the older
// refresh cannot clear it even if OVH happened to publish the newer change.
func (p *Provider) refreshPending(ctx context.Context) (bool, error) {
	var marker string
	snapshotErr := p.withRefreshMarker(ctx, false, func(path string) error {
		var readErr error
		marker, readErr = p.readRefreshMarker(path)
		return readErr
	})
	if snapshotErr != nil || marker == "" {
		return false, snapshotErr
	}

	if err := p.client.RefreshZone(ctx, p.zone); err != nil {
		return false, err
	}

	cleared := false
	clearErr := p.withRefreshMarker(ctx, false, func(path string) error {
		current, err := p.readRefreshMarker(path)
		if err != nil || current != marker {
			return err
		}
		if path == "" {
			p.pendingRefresh = ""
		} else if err := os.Remove(path); err != nil {
			return fmt.Errorf("clearing pending zone refresh: %w", err)
		}
		cleared = true
		return nil
	})
	return cleared, clearErr
}

// withRefreshMarker uses the same lock for staging and for checking or clearing
// the marker. A file lock also serializes providers sharing the same state.
func (p *Provider) withRefreshMarker(ctx context.Context, staging bool, use func(string) error) (retErr error) {
	if p.stateDir == "" {
		p.refreshMu.Lock()
		defer p.refreshMu.Unlock()
		return use("")
	}

	if !staging {
		if _, err := os.Stat(p.stateDir); errors.Is(err, os.ErrNotExist) {
			return nil
		} else if err != nil {
			return fmt.Errorf("checking state directory: %w", err)
		}
	}
	ledger, err := p.openLedger()
	if err != nil {
		return err
	}
	path := strings.TrimSuffix(ledger.Path(), ".ids.json") + ".refresh"
	fs := ownedfile.OS{}
	if !staging {
		if _, statErr := fs.Lstat(path); errors.Is(statErr, os.ErrNotExist) {
			return nil
		} else if statErr != nil {
			return fmt.Errorf("checking pending zone refresh: %w", statErr)
		}
	}
	release, err := fs.Lock(ctx, path)
	if err != nil {
		return fmt.Errorf("locking pending zone refresh: %w", err)
	}
	defer func() {
		if err := release(); err != nil {
			retErr = errors.Join(retErr, fmt.Errorf("releasing pending zone refresh lock: %w", err))
		}
	}()
	return use(path)
}

func (p *Provider) readRefreshMarker(path string) (string, error) {
	if path == "" {
		return p.pendingRefresh, nil
	}
	fs := ownedfile.OS{}
	info, err := fs.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("checking pending zone refresh: %w", err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("pending zone refresh at %q is not a regular file", path)
	}
	data, err := fs.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("reading pending zone refresh: %w", err)
	}
	if len(data) == 0 {
		return "", fmt.Errorf("pending zone refresh at %q is empty", path)
	}
	return string(data), nil
}
