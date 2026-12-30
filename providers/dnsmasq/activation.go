package dnsmasq

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"

	"github.com/maxfield-allison/dnsweaver/pkg/ownedfile"
)

// uncertainWrite carries the only file snapshots safe to recover automatically
// after a write or its readback fails.
type uncertainWrite struct {
	before, after []byte
	cause         error
}

func (e *uncertainWrite) Error() string { return "managed file write unconfirmed: " + e.cause.Error() }
func (e *uncertainWrite) Unwrap() error { return e.cause }

func (p *Provider) holdUncertainWrite(err error) error {
	if p.reloadOnWrite && errors.As(err, &p.uncertain) {
		p.pending = true
	}
	return err
}

func (p *Provider) activationConfigured() bool {
	return strings.TrimSpace(p.client.reloadCommand) != ""
}

// PublishPending indicates that reconciliation must hold mutations until
// activation is configured and any previous file changes have been activated.
func (p *Provider) PublishPending() bool {
	p.activationMu.Lock()
	defer p.activationMu.Unlock()
	return !p.activationConfigured() || p.startup || p.pending
}

// RetryPendingPublishWithOutcome reports activation errors to reconciliation.
func (p *Provider) RetryPendingPublishWithOutcome(ctx context.Context) error {
	p.activationMu.Lock()
	defer p.activationMu.Unlock()
	if !p.startup && !p.pending {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return p.retryActivation(ctx)
}

func (p *Provider) retryActivation(ctx context.Context) error {
	data, err := p.activationFile(ctx)
	if err != nil {
		return err
	}

	if p.uncertain != nil {
		switch {
		case (data == nil) == (p.uncertain.before == nil) && bytes.Equal(data, p.uncertain.before):
			p.uncertain = nil
			p.pending = false
			return nil
		case data != nil && bytes.Equal(data, p.uncertain.after):
			p.uncertain = nil
		default:
			return errors.New("managed file differs from both snapshots of the unconfirmed write; inspect the file before activation")
		}
	}

	p.startup = false
	if data == nil && !p.pending {
		return nil
	}
	p.pending = true
	return p.activate(ctx)
}

func (p *Provider) activationFile(ctx context.Context) ([]byte, error) {
	path := p.client.ConfigFilePath()
	exists, err := p.checkActivationPath()
	if err != nil || !exists {
		return nil, err
	}
	if p.client.Owned() {
		release, lockErr := p.client.fs.Lock(ctx, path)
		if lockErr != nil {
			return nil, fmt.Errorf("locking managed file for activation check: %w", lockErr)
		}
		defer func() {
			if releaseErr := release(); releaseErr != nil {
				p.logger.Warn("could not release the config file lock", slog.String("error", releaseErr.Error()))
			}
		}()
		if stillExists, checkErr := p.checkActivationPath(); checkErr != nil || !stillExists {
			return nil, checkErr
		}
	}
	data, err := p.client.fs.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading managed file before activation: %w", err)
	}
	if p.client.Owned() {
		inspection := ownedfile.Inspect(data, headerComment, p.client.owner)
		if err := inspection.Check(path, p.client.owner); err != nil {
			return nil, err
		}
	}
	return data, nil
}

func (p *Provider) checkActivationPath() (bool, error) {
	path := p.client.ConfigFilePath()
	fs, ok := p.client.fs.(interface {
		Lstat(string) (os.FileInfo, error)
	})
	if !ok {
		return false, errors.New("managed filesystem cannot check for symlinks before activation")
	}
	info, err := fs.Lstat(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("checking managed file before activation: %w", err)
	case !info.Mode().IsRegular():
		return false, fmt.Errorf("managed path %q is not a regular file", path)
	default:
		return true, nil
	}
}

func (p *Provider) checkWritable() error {
	if !p.activationConfigured() {
		return errors.New("dnsmasq writes require an explicit RELOAD_COMMAND")
	}
	if p.startup || p.pending {
		return errors.New("dnsmasq writes held pending activation; retry on a complete writable reconciliation")
	}
	return nil
}

func (p *Provider) activateAfterWrite(ctx context.Context) error {
	if !p.reloadOnWrite {
		return nil
	}
	p.pending = true
	return p.activate(ctx)
}

func (p *Provider) activate(ctx context.Context) error {
	if _, err := p.checkActivationPath(); err != nil {
		return err
	}
	if err := p.client.Reload(ctx); err != nil {
		return fmt.Errorf("managed file activation failed and remains pending: %w", err)
	}
	p.pending = false
	return nil
}
