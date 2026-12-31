package dnsmasq

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

func TestActivationCommandRequiredForWrites(t *testing.T) {
	for _, command := range []string{"", " \t\n"} {
		cfg, err := LoadConfigFromMap("lan", map[string]string{"CONFIG_DIR": t.TempDir(), "RELOAD_COMMAND": command})
		if err != nil {
			t.Fatal(err)
		}
		t.Setenv("DNSWEAVER_LAN_RELOAD_COMMAND", command)
		envCfg, err := LoadConfig("lan")
		if err != nil || envCfg.ReloadCommand != "" || cfg.ReloadCommand != "" {
			t.Fatalf("blank command not preserved by loaders, error = %v", err)
		}
		cfg.InstanceID = "prod-01"
		fs := newMockFileSystem()
		client := NewClient(cfg.ConfigDir, cfg.ManagedFile(), command, "", WithOwner(cfg.InstanceID), WithFileSystem(fs))
		p, err := New("lan", cfg, WithClient(client))
		if err != nil {
			t.Fatal(err)
		}
		old := provider.Record{Hostname: "app.example.test", Type: provider.RecordTypeCNAME, Target: "old.example.test"}
		next := old
		next.Target = "new.example.test"
		ctx := t.Context()
		if !p.PublishPending() || p.Create(ctx, old) == nil || p.Delete(ctx, old) == nil || p.Update(ctx, old, next) == nil {
			t.Fatal("missing activation command did not hold every write")
		}
		if _, err := p.List(ctx); err != nil || fs.locks != 0 || len(fs.files) != 0 {
			t.Fatalf("inventory error = %v, write locks = %d, files = %d", err, fs.locks, len(fs.files))
		}
	}
}

func TestActivationReusesConfiguredRunnerAndOnlyRunsOnChanges(t *testing.T) {
	runner := &recordingRunner{}
	client := ownedClient(newMockFileSystem(), nil)
	client.runner = runner
	p, err := New("lan", &Config{ConfigDir: ownedDir, InstanceID: "prod-01", ReloadCommand: "reload"}, WithClient(client))
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	if err := p.RetryPendingPublishWithOutcome(ctx); err != nil {
		t.Fatal(err)
	}
	old := provider.Record{Hostname: "app.example.test", Type: provider.RecordTypeCNAME, Target: "old.example.test"}
	if err := p.Create(ctx, old); err != nil {
		t.Fatal(err)
	}
	if err := p.Create(ctx, old); err != nil {
		t.Fatal(err)
	}
	next := old
	next.Target = "new.example.test"
	runner.err = errors.New("remote command failed")
	if err := p.Update(ctx, old, next); !errors.Is(err, runner.err) || !p.PublishPending() {
		t.Fatalf("update activation error = %v, pending = %v", err, p.PublishPending())
	}
	if err := p.Delete(ctx, next); err == nil || len(runner.commands) != 2 {
		t.Fatalf("a pending activation allowed a write or an extra command, error = %v, commands = %v", err, runner.commands)
	}
	runner.err = nil
	if err := p.RetryPendingPublishWithOutcome(ctx); err != nil {
		t.Fatal(err)
	}
	if p.PublishPending() {
		t.Fatal("successful retry did not clear pending activation")
	}
	if err := p.Delete(ctx, next); err != nil {
		t.Fatal(err)
	}
	if err := p.Delete(ctx, next); err != nil {
		t.Fatal(err)
	}
	if len(runner.commands) != 4 {
		t.Fatalf("activation command attempts = %v, want create, update, retry and delete", runner.commands)
	}
	for _, cmd := range runner.commands {
		if cmd != "reload" {
			t.Fatalf("activation command = %q, want configured command", cmd)
		}
	}
}

func TestStartupActivationRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	runner := &recordingRunner{}
	cfg := &Config{ConfigDir: dir, InstanceID: "prod-01", ReloadCommand: "reload"}
	client := NewClient(dir, cfg.ManagedFile(), cfg.ReloadCommand, "", WithOwner(cfg.InstanceID), WithCommandRunner(runner))
	target := filepath.Join(dir, "other.conf")
	if err := os.WriteFile(target, []byte(ownedHead+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, cfg.ConfigFilePath()); err != nil {
		t.Fatal(err)
	}
	p, err := New("lan", cfg, WithClient(client))
	if err != nil {
		t.Fatal(err)
	}
	if err := p.RetryPendingPublishWithOutcome(t.Context()); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("startup symlink activation error = %v", err)
	}
	if len(runner.commands) != 0 || !p.PublishPending() {
		t.Fatalf("activation attempts = %v, pending = %t", runner.commands, p.PublishPending())
	}
}
