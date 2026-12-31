//go:build integration

package dnsmasq

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/maxfield-allison/dnsweaver/pkg/ownedfile"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// TestSSHLive uses an OpenSSH server with SFTP, flock and a writable scratch
// directory. Its reload commands only touch test files.
func TestSSHLive(t *testing.T) {
	values := make(map[string]string)
	for _, suffix := range []string{"HOST", "PORT", "USER", "KEY_FILE", "KNOWN_HOSTS", "DIR"} {
		key := "DNSMASQ_SSH_TEST_" + suffix
		values[suffix] = os.Getenv(key)
		if values[suffix] == "" {
			t.Skipf("set %s to run the OpenSSH test", key)
		}
	}
	port, err := strconv.Atoi(values["PORT"])
	if err != nil || port < 1 || port > 65535 {
		t.Fatal("DNSMASQ_SSH_TEST_PORT must be a TCP port")
	}
	if !path.IsAbs(values["DIR"]) {
		t.Fatal("DNSMASQ_SSH_TEST_DIR must be an absolute remote path")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	cfg := Config{
		ConfigDir: path.Join(values["DIR"], "dnsmasq-ssh-"+rand.Text()), ConfigFile: "managed.conf",
		InstanceID: "owner", Zone: "example.com", TTL: 300, ReloadCommand: ":",
		SSHHost: values["HOST"], SSHPort: port, SSHUser: values["USER"], SSHKeyFile: values["KEY_FILE"],
		SSHKnownHostsFile: values["KNOWN_HOSTS"], SSHStrictHostKey: true,
	}
	logger := slog.New(slog.DiscardHandler)
	scratch, err := newSSHTransport(ctx, &cfg, logger)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := scratch.Close(); err != nil {
			t.Error(err)
		}
	})
	dir := quoteLiveSSHPath(cfg.ConfigDir)
	if err := scratch.Run(ctx, "mkdir -m 700 -- "+dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer cancel()
		if err := scratch.Run(cleanup, "rm -rf -- "+dir); err != nil {
			t.Errorf("removing remote test directory: %v", err)
		}
	})
	open := func(cfg Config, opts ...ProviderOption) *Provider {
		t.Helper()
		backend, err := New("ssh-test", &cfg, append(opts, WithProviderLogger(logger))...)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := backend.Close(); err != nil {
				t.Error(err)
			}
		})
		return backend
	}

	first, second := open(cfg), open(cfg)
	for _, backend := range []*Provider{first, second} {
		if err := backend.RetryPendingPublishWithOutcome(ctx); err != nil {
			t.Fatal(err)
		}
	}
	left := provider.Record{Hostname: "left.example.com", Type: provider.RecordTypeA, Target: "192.0.2.10"}
	right := provider.Record{Hostname: "right.example.com", Type: provider.RecordTypeA, Target: "192.0.2.11"}
	start, results := make(chan struct{}), make(chan error, 2)
	var writers sync.WaitGroup
	for backend, record := range map[*Provider]provider.Record{first: left, second: right} {
		writers.Go(func() {
			<-start
			inserted, err := backend.CreateWithOutcome(ctx, record)
			if err == nil && !inserted {
				err = fmt.Errorf("record %s was not inserted", record.Hostname)
			}
			results <- err
		})
	}
	close(start)
	writers.Wait()
	for range 2 {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	assertLiveSSHOwned(ctx, t, first, left, right)

	foreignCfg := cfg
	foreignCfg.InstanceID = "other"
	foreign := open(foreignCfg, WithReloadOnWrite(false))
	file := cfg.ConfigFilePath()
	before := readLiveSSHFile(t, scratch, file)
	if err := foreign.Create(ctx, provider.Record{Hostname: "peer.example.com", Type: provider.RecordTypeA, Target: "192.0.2.12"}); !errors.Is(err, ownedfile.ErrNotOwned) {
		t.Fatalf("foreign creation = %v, want ErrNotOwned", err)
	}
	if err := foreign.Delete(ctx, left); !errors.Is(err, ownedfile.ErrNotOwned) {
		t.Fatalf("foreign deletion = %v, want ErrNotOwned", err)
	}
	if after := readLiveSSHFile(t, scratch, file); !bytes.Equal(after, before) {
		t.Fatal("foreign writes changed the managed file")
	}

	const manual = "local=/manual.example.com/\n"
	if err := scratch.WriteFileAtomic(file, append(before, manual...), 0600); err != nil {
		t.Fatal(err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	if err := second.Close(); err != nil {
		t.Fatal(err)
	}
	restarted := open(cfg)
	assertLiveSSHOwned(ctx, t, restarted, left, right)
	if err := restarted.RetryPendingPublishWithOutcome(ctx); err != nil {
		t.Fatal(err)
	}
	before = readLiveSSHFile(t, scratch, file)
	if err := restarted.Delete(ctx, left); err != nil {
		t.Fatal(err)
	}
	assertLiveSSHOwned(ctx, t, restarted, right)
	want := bytes.Replace(before, []byte("address=/left.example.com/192.0.2.10\n"), nil, 1)
	if after := readLiveSSHFile(t, scratch, file); !bytes.Equal(after, want) {
		t.Fatal("removal changed lines other than the selected record")
	}

	reloadCfg := cfg
	reloadCfg.ConfigFile = "reload.conf"
	attempts := path.Join(cfg.ConfigDir, "reload-attempts")
	quotedAttempts := quoteLiveSSHPath(attempts)
	reloadCfg.ReloadCommand = "if test -f " + quotedAttempts + "; then printf 'retry\\n' >> " + quotedAttempts +
		"; else printf 'first\\n' > " + quotedAttempts + "; exit 7; fi"
	reload := open(reloadCfg)
	if err := reload.RetryPendingPublishWithOutcome(ctx); err != nil {
		t.Fatal(err)
	}
	inserted, err := reload.CreateWithOutcome(ctx, left)
	if !inserted || err == nil || !strings.Contains(err.Error(), "exit code 7") || !reload.PublishPending() {
		t.Fatalf("failed reload = inserted %t, err %v, pending %t", inserted, err, reload.PublishPending())
	}
	if err := reload.RetryPendingPublishWithOutcome(ctx); err != nil || reload.PublishPending() {
		t.Fatalf("retry reload = %v, pending %t", err, reload.PublishPending())
	}
	if got := string(readLiveSSHFile(t, scratch, attempts)); got != "first\nretry\n" {
		t.Fatalf("reload attempts = %q, want one failure and one retry", got)
	}
	assertLiveSSHOwned(ctx, t, reload, left)
}

func assertLiveSSHOwned(ctx context.Context, t *testing.T, backend *Provider, want ...provider.Record) {
	t.Helper()
	owned, err := backend.ListOwnedMembers(ctx)
	if err != nil || len(owned) != len(want) {
		t.Fatalf("owned records = %v, %v, want %v", owned, err, want)
	}
	byName := make(map[string]provider.Record, len(owned))
	for _, record := range owned {
		byName[record.Hostname] = record
	}
	for _, record := range want {
		if got := byName[record.Hostname]; !provider.SameRecordMember(got, record) {
			t.Errorf("owned record %s = %v, want %v", record.Hostname, got, record)
		}
	}
}

func readLiveSSHFile(t *testing.T, transport *sshTransport, file string) []byte {
	t.Helper()
	data, err := transport.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func quoteLiveSSHPath(file string) string {
	return "'" + strings.ReplaceAll(file, "'", "'\"'\"'") + "'"
}
