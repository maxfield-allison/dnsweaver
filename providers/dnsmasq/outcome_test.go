package dnsmasq

import (
	"errors"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

func TestFileChangesAreReported(t *testing.T) {
	old := provider.Record{Hostname: "app.example.test", Type: provider.RecordTypeCNAME, Target: "before.example.test"}
	next := old
	next.Target = "after.example.test"
	operations := map[string]func(*provider.ProviderInstance) error{
		"delete": func(i *provider.ProviderInstance) error { return i.DeleteMember(t.Context(), old) },
		"update": func(i *provider.ProviderInstance) error { return i.UpdateRecord(t.Context(), old, next) },
	}
	for name, run := range operations {
		for _, tc := range []struct {
			fault   string
			lockErr error
			unsent  bool
		}{
			{fault: "lost acknowledgement"},
			{fault: "before the write", lockErr: errors.New("another process held the lock"), unsent: true},
		} {
			t.Run(name+"/"+tc.fault, func(t *testing.T) {
				fs := &aliasUpdateFS{mockFileSystem: newMockFileSystem(), fault: tc.fault}
				fs.files[ownedDir+"/dnsweaver-prod-01.conf"] = []byte(ownedHead + "\ncname=app.example.test,before.example.test\n")
				p, err := New("lan", &Config{ConfigDir: ownedDir, InstanceID: "prod-01", ReloadCommand: "reload"}, WithClient(ownedClient(fs, nil)))
				if err != nil {
					t.Fatal(err)
				}
				if err := p.RetryPendingPublishWithOutcome(t.Context()); err != nil {
					t.Fatal(err)
				}
				fs.lockErr = tc.lockErr

				err = run(&provider.ProviderInstance{Provider: p})

				if sent, known := provider.WriteSent(err); err == nil || (known && !sent) != tc.unsent {
					t.Fatalf("%v: sent = %t, known = %t; want unsent %t", err, sent, known, tc.unsent)
				}
			})
		}
	}
}
