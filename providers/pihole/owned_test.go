package pihole

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

func fileModeProvider(t *testing.T, dir, instanceID string, extra map[string]string) provider.Provider {
	t.Helper()
	config := map[string]string{"MODE": "file", "CONFIG_DIR": dir, "RELOAD_COMMAND": "true"}
	for k, v := range extra {
		config[k] = v
	}
	p, err := Factory()(provider.FactoryConfig{Name: "pihole", InstanceID: instanceID, ProviderConfig: config})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestFileModeWritesAFileOfItsOwnAndListsItAfterARestart(t *testing.T) {
	dir := t.TempDir()
	record := provider.Record{Hostname: "app.example.test", Type: provider.RecordTypeA, Target: "192.0.2.1"}

	first := fileModeProvider(t, dir, "prod-01", nil).(*Provider)
	if !first.PublishPending() {
		t.Fatal("file mode did not forward startup activation hold")
	}
	if err := first.RetryPendingPublishWithOutcome(t.Context()); err != nil {
		t.Fatal(err)
	}
	if first.PublishPending() {
		t.Fatal("file mode did not clear startup activation hold for a missing file")
	}
	if inserted, err := first.CreateWithOutcome(t.Context(), record); !inserted || err != nil {
		t.Fatalf("create = %t, %v", inserted, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "dnsweaver-prod-01.conf")); err != nil {
		t.Fatalf("the instance's own file was not written: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, LegacyConfigFile)); !os.IsNotExist(err) {
		t.Errorf("the 3.x file name %q was written, want it left alone: %v", LegacyConfigFile, err)
	}

	restarted := fileModeProvider(t, dir, "prod-01", nil).(*Provider)
	if !restarted.PublishPending() {
		t.Fatal("file mode did not restore the startup activation hold")
	}
	if err := restarted.RetryPendingPublishWithOutcome(t.Context()); err != nil {
		t.Fatal(err)
	}
	if restarted.PublishPending() {
		t.Fatal("file mode did not clear startup hold after activation")
	}
	owned, err := restarted.ListOwnedMembers(t.Context())
	if err != nil || len(owned) != 1 || owned[0].Hostname != record.Hostname || owned[0].Target != record.Target {
		t.Fatalf("owned after restart = %v, %v; want the record written before it", owned, err)
	}
	for _, rt := range []provider.RecordType{provider.RecordTypeA, provider.RecordTypeCNAME} {
		if got := restarted.InsertionProvenanceFor(rt); got != provider.ProvenanceContainer || !restarted.CanConfirmInsertionFor(rt) {
			t.Errorf("%s provenance = %s, confirm = %t; want a container", rt, got, restarted.CanConfirmInsertionFor(rt))
		}
	}
}

func TestFileModeLeavesAnExistingThreeXFileAloneAndRefusesToWriteIt(t *testing.T) {
	dir := t.TempDir()
	legacy := "address=/app.example.test/192.0.2.1\n"
	if err := os.WriteFile(filepath.Join(dir, LegacyConfigFile), []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	record := provider.Record{Hostname: "web.example.test", Type: provider.RecordTypeA, Target: "192.0.2.2"}

	// With CONFIG_FILE unset, the instance writes its own file beside it.
	fresh := fileModeProvider(t, dir, "prod-01", nil).(*Provider)
	if err := fresh.RetryPendingPublishWithOutcome(t.Context()); err != nil {
		t.Fatal(err)
	}
	if inserted, err := fresh.CreateWithOutcome(t.Context(), record); !inserted || err != nil {
		t.Fatalf("create beside a 3.x file = %t, %v", inserted, err)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, LegacyConfigFile)); string(got) != legacy {
		t.Errorf("3.x file = %q, want it untouched", got)
	}

	// With CONFIG_FILE naming that file, nothing is owned and nothing is written.
	pinned := fileModeProvider(t, dir, "prod-01", map[string]string{"CONFIG_FILE": LegacyConfigFile}).(*Provider)
	if owned, err := pinned.ListOwnedMembers(t.Context()); err != nil || len(owned) != 0 {
		t.Errorf("owned in a 3.x file = %v, %v; want none", owned, err)
	}
	if _, err := pinned.CreateWithOutcome(t.Context(), record); err == nil {
		t.Error("create into a 3.x file succeeded, want a refusal that names the problem")
	}
	if got, _ := os.ReadFile(filepath.Join(dir, LegacyConfigFile)); string(got) != legacy {
		t.Errorf("3.x file = %q after a refused write, want it untouched", got)
	}
}

func TestFileModeWithoutActivationCommandHoldsWrites(t *testing.T) {
	for _, command := range []string{"", " 	"} {
		dir := t.TempDir()
		p := fileModeProvider(t, dir, "prod-01", map[string]string{"RELOAD_COMMAND": command}).(*Provider)
		if err := p.RetryPendingPublishWithOutcome(t.Context()); err != nil {
			t.Fatal(err)
		}
		record := provider.Record{Hostname: "app.example.test", Type: provider.RecordTypeA, Target: "192.0.2.1"}
		if !p.PublishPending() || p.Create(t.Context(), record) == nil {
			t.Fatal("file mode accepted writes without an activation command")
		}
		if _, err := os.Stat(filepath.Join(dir, "dnsweaver-prod-01.conf")); !os.IsNotExist(err) {
			t.Fatalf("stat managed file = %v, want no managed file", err)
		}
	}
}

func TestAPIModeDeclaresRowProvenance(t *testing.T) {
	p, err := New("pihole", &Config{Mode: ModeAPI, URL: "http://pihole.example.test", Password: "x", APIVersion: "v6"},
		WithAPIClient(&fakeDNSClient{}))
	if err != nil {
		t.Fatal(err)
	}
	for rt, want := range map[provider.RecordType]provider.InsertionProvenance{
		provider.RecordTypeA:     provider.ProvenanceRow,
		provider.RecordTypeAAAA:  provider.ProvenanceRow,
		provider.RecordTypeCNAME: provider.ProvenanceRow,
		provider.RecordTypeTXT:   provider.ProvenanceNone,
	} {
		if got := p.InsertionProvenanceFor(rt); got != want || p.CanConfirmInsertionFor(rt) != (want != provider.ProvenanceNone) {
			t.Errorf("%s in API mode reports provenance %s (confirm %t), want %s", rt, got, p.CanConfirmInsertionFor(rt), want)
		}
	}
	if owned, err := p.ListOwnedMembers(t.Context()); err != nil || len(owned) != 0 {
		t.Errorf("owned with an empty Pi-hole = %v, %v; want none", owned, err)
	}
}

// fakeDNSClient is an API client that holds nothing: these tests never write.
type fakeDNSClient struct{}

func (*fakeDNSClient) List(context.Context) ([]piholeRecord, error) { return nil, nil }
func (*fakeDNSClient) Create(context.Context, piholeRecord) error   { return nil }
func (*fakeDNSClient) Delete(context.Context, piholeRecord) error   { return nil }
