package technitium

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// companionOf returns the HTTPS records at the test name, as presentation text
// with the DNS library's quoting of parameter values removed.
func companionOf(f *fakeTechnitium) []string {
	var out []string
	for _, record := range f.enabled(appName, "HTTPS") {
		out = append(out, strings.ReplaceAll(record, `"`, ""))
	}
	return out
}

const generatedHTTPS = "1 . alpn=h2"

// Creation: the companion rides in the same signed update as the address
// record, so the name never shows an address without it.
func TestCompanionIsCreatedInTheSameUpdateAsTheAddress(t *testing.T) {
	ctx := context.Background()
	t.Run("insert", func(t *testing.T) {
		f, p := readyProvider(t, nil)

		if _, err := p.CreateWithOutcome(ctx, aRecord(appHost, "192.0.2.10")); err != nil {
			t.Fatal(err)
		}
		if got := companionOf(f); !slices.Equal(got, []string{generatedHTTPS}) {
			t.Fatalf("companion = %v, want %q", got, generatedHTTPS)
		}
		if _, updates := f.writes(); updates != 1 {
			t.Errorf("address and companion took %d updates, want 1", updates)
		}
		if got := f.ttlOf(appName, "HTTPS"); got != 300 {
			t.Errorf("companion TTL = %d, want 300", got)
		}
	})
	t.Run("paired with its claim", func(t *testing.T) {
		f, p := readyProvider(t, nil)
		p.EnableLegacyOwnership()
		member := aRecord(appHost, "192.0.2.10")
		claim := provider.MemberOwnershipRecord(member.Hostname, 300, "writer-a", member, nil)

		if _, err := p.CreatePairedMember(ctx, member, claim); err != nil {
			t.Fatal(err)
		}
		if got := companionOf(f); !slices.Equal(got, []string{generatedHTTPS}) {
			t.Fatalf("companion = %v, want %q", got, generatedHTTPS)
		}
		if _, updates := f.writes(); updates != 1 {
			t.Errorf("answer, claim and companion took %d updates, want 1", updates)
		}
	})
	t.Run("an AAAA record takes one too", func(t *testing.T) {
		f, p := readyProvider(t, nil)
		if _, err := p.CreateWithOutcome(ctx, aaaaRecord(appHost, "2001:db8::10")); err != nil {
			t.Fatal(err)
		}
		if got := companionOf(f); len(got) != 1 {
			t.Errorf("companion = %v, want one", got)
		}
	})
	t.Run("a second address joins the companion that is there", func(t *testing.T) {
		f, p := readyProvider(t, nil)
		if _, err := p.CreateWithOutcome(ctx, aRecord(appHost, "192.0.2.10")); err != nil {
			t.Fatal(err)
		}
		if _, err := p.CreateWithOutcome(ctx, aRecord(appHost, "192.0.2.11")); err != nil {
			t.Fatal(err)
		}
		if got := companionOf(f); !slices.Equal(got, []string{generatedHTTPS}) {
			t.Errorf("companion = %v, want one unchanged", got)
		}
	})
	t.Run("off by configuration", func(t *testing.T) {
		f, p := readyProvider(t, func(c *Config) { c.AutoHTTPSRecords = false })
		if _, err := p.CreateWithOutcome(ctx, aRecord(appHost, "192.0.2.10")); err != nil {
			t.Fatal(err)
		}
		if got := companionOf(f); len(got) != 0 {
			t.Errorf("companion = %v, want none", got)
		}
	})
	t.Run("a CNAME takes none", func(t *testing.T) {
		f, p := readyProvider(t, nil)
		cname := provider.Record{Hostname: appHost, Type: provider.RecordTypeCNAME, Target: "proxy.example.com", TTL: 300}
		if _, err := p.CreateWithOutcome(ctx, cname); err != nil {
			t.Fatal(err)
		}
		if got := companionOf(f); len(got) != 0 {
			t.Errorf("companion = %v, want none", got)
		}
	})
}

// A custom, second or disabled HTTPS record at the name is never touched, and
// no companion is added beside it.
func TestCompanionLeavesAnOperatorsHTTPSRecordsAlone(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name  string
		seed  func(f *fakeTechnitium)
		wantN int // enabled HTTPS records afterwards
	}{
		{"custom priority", func(f *fakeTechnitium) { f.seed(appName, "HTTPS", 300, "2 . alpn=h2", false) }, 1},
		{"custom parameters", func(f *fakeTechnitium) { f.seed(appName, "HTTPS", 300, "1 . alpn=h2 port=8443", false) }, 1},
		{"custom target", func(f *fakeTechnitium) { f.seed(appName, "HTTPS", 300, "1 other.example.com. alpn=h2", false) }, 1},
		{"disabled", func(f *fakeTechnitium) { f.seed(appName, "HTTPS", 300, generatedHTTPS, true) }, 0},
		{"two records", func(f *fakeTechnitium) {
			f.seed(appName, "HTTPS", 300, generatedHTTPS, false)
			f.seed(appName, "HTTPS", 300, "2 . alpn=h3", false)
		}, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, p := readyProvider(t, func(c *Config) { c.AutoHTTPSALPN = "h2,h3" })
			tc.seed(f)
			before := f.stateSnapshot()

			if _, err := p.CreateWithOutcome(ctx, aRecord(appHost, "192.0.2.10")); err != nil {
				t.Fatal(err)
			}
			if got := companionOf(f); len(got) != tc.wantN {
				t.Errorf("enabled HTTPS records = %v, want %d, as the operator left them", got, tc.wantN)
			}
			if f.disabledRows(appName, "HTTPS") != 0 && f.stateSnapshot() == before {
				t.Error("the write changed nothing, but should have added the address")
			}
			// Delete the address again: the operator's records still stand.
			if err := p.Delete(ctx, aRecord(appHost, "192.0.2.10")); err != nil {
				t.Fatal(err)
			}
			if got := companionOf(f); len(got) != tc.wantN {
				t.Errorf("after delete, enabled HTTPS records = %v, want %d", got, tc.wantN)
			}
		})
	}
}

// Repair: a companion whose ALPN or TTL drifted, or that is missing from an
// address that exists, is brought back through the ownership-gated update path.
func TestCompanionIsRepairedThroughTheSnapshotAndUpdate(t *testing.T) {
	ctx := context.Background()
	for _, recordType := range []provider.RecordType{provider.RecordTypeA, provider.RecordTypeAAAA} {
		t.Run(string(recordType), func(t *testing.T) {
			address, rtype := "192.0.2.10", "A"
			if recordType == provider.RecordTypeAAAA {
				address, rtype = "2001:db8::10", "AAAA"
			}
			for _, tc := range []struct {
				name      string
				seed      string // "" seeds no companion
				seedTTL   int
				wantDrift bool
				want      []string
			}{
				{name: "changed ALPN", seed: "1 . alpn=h2", seedTTL: 300, wantDrift: true, want: []string{"1 . alpn=h2,h3"}},
				{name: "changed TTL only", seed: "1 . alpn=h2,h3", seedTTL: 60, wantDrift: true, want: []string{"1 . alpn=h2,h3"}},
				{name: "missing companion", wantDrift: true, want: []string{"1 . alpn=h2,h3"}},
				{name: "already current", seed: "1 . alpn=h2,h3", seedTTL: 300, want: []string{"1 . alpn=h2,h3"}},
				{name: "custom parameters", seed: "1 . alpn=h2 port=8443", seedTTL: 300, want: []string{"1 . alpn=h2 port=8443"}},
				{name: "custom priority", seed: "2 . alpn=h2", seedTTL: 300, want: []string{"2 . alpn=h2"}},
			} {
				t.Run(tc.name, func(t *testing.T) {
					f, p := readyProvider(t, func(c *Config) { c.AutoHTTPSALPN = "h2,h3" })
					f.seed(appName, rtype, 300, address, false)
					if tc.seed != "" {
						f.seed(appName, "HTTPS", tc.seedTTL, tc.seed, false)
					}
					listed, err := p.List(ctx)
					if err != nil {
						t.Fatal(err)
					}
					var existing provider.Record
					for _, record := range listed {
						if record.Type == recordType {
							existing = record
						}
					}
					desired := provider.Record{Hostname: appHost, Type: recordType, Target: address, TTL: 300}

					if got := p.RecordNeedsUpdate(existing, desired); got != tc.wantDrift {
						t.Fatalf("RecordNeedsUpdate = %t, want %t", got, tc.wantDrift)
					}
					if tc.wantDrift {
						if err := p.Update(ctx, existing, desired); err != nil {
							t.Fatalf("Update: %v", err)
						}
					}
					if got := companionOf(f); !slices.Equal(got, tc.want) {
						t.Errorf("companion = %v, want %v", got, tc.want)
					}
					if tc.wantDrift && f.ttlOf(appName, "HTTPS") != 300 {
						t.Errorf("companion TTL = %d, want 300", f.ttlOf(appName, "HTTPS"))
					}
					relisted, err := p.List(ctx)
					if err != nil {
						t.Fatal(err)
					}
					for _, record := range relisted {
						if record.Type == recordType && p.RecordNeedsUpdate(record, desired) {
							t.Error("still drifted after the repair")
						}
					}
				})
			}
		})
	}
}

// Final-address removal: the companion goes with the last address at the name,
// and stays while any address is left, A or AAAA.
func TestCompanionGoesWithTheFinalAddress(t *testing.T) {
	ctx := context.Background()
	t.Run("plain deletes", func(t *testing.T) {
		f, p := readyProvider(t, nil)
		f.seed(appName, "A", 300, "192.0.2.10", false)
		f.seed(appName, "A", 300, "192.0.2.11", false)
		f.seed(appName, "AAAA", 300, "2001:db8::10", false)
		f.seed(appName, "HTTPS", 300, generatedHTTPS, false)

		steps := []struct {
			remove        provider.Record
			wantCompanion bool
		}{
			{aRecord(appHost, "192.0.2.10"), true},       // a sibling A remains
			{aRecord(appHost, "192.0.2.11"), true},       // the AAAA remains
			{aaaaRecord(appHost, "2001:db8::10"), false}, // the final address
		}
		for _, step := range steps {
			if err := p.Delete(ctx, step.remove); err != nil {
				t.Fatalf("Delete %s: %v", step.remove.Target, err)
			}
			if got := len(companionOf(f)) == 1; got != step.wantCompanion {
				t.Errorf("after deleting %s: companion present = %t, want %t", step.remove.Target, got, step.wantCompanion)
			}
		}
	})
	t.Run("paired deletes in one update with the final address", func(t *testing.T) {
		f, p := readyProvider(t, nil)
		p.EnableLegacyOwnership()
		first, second := aRecord(appHost, "192.0.2.10"), aRecord(appHost, "192.0.2.11")
		firstClaim := provider.MemberOwnershipRecord(first.Hostname, 300, "writer-a", first, nil)
		secondClaim := provider.MemberOwnershipRecord(second.Hostname, 300, "writer-a", second, nil)
		for _, pair := range [][2]provider.Record{{first, firstClaim}, {second, secondClaim}} {
			if _, err := p.CreatePairedMember(ctx, pair[0], pair[1]); err != nil {
				t.Fatal(err)
			}
		}
		if len(companionOf(f)) != 1 {
			t.Fatalf("setup: companion = %v", companionOf(f))
		}

		if err := p.DeletePairedMember(ctx, first, firstClaim); err != nil {
			t.Fatal(err)
		}
		if len(companionOf(f)) != 1 {
			t.Error("the companion went with a member that had a sibling")
		}

		f.mu.Lock()
		f.updateWrites = 0
		f.mu.Unlock()
		if err := p.DeletePairedMember(ctx, second, secondClaim); err != nil {
			t.Fatal(err)
		}
		if len(companionOf(f)) != 0 || len(f.enabled(appName, "A")) != 0 {
			t.Errorf("final address left records: A=%v HTTPS=%v", f.enabled(appName, "A"), companionOf(f))
		}
		if _, updates := f.writes(); updates != 1 {
			t.Errorf("final address, claim and companion took %d updates, want 1", updates)
		}
	})
	t.Run("a companion of a different ALPN is still removed", func(t *testing.T) {
		f, p := readyProvider(t, func(c *Config) { c.AutoHTTPSALPN = "h2,h3" })
		f.seed(appName, "A", 300, "192.0.2.10", false)
		f.seed(appName, "HTTPS", 300, "1 . alpn=h2", false)
		if err := p.Delete(ctx, aRecord(appHost, "192.0.2.10")); err != nil {
			t.Fatal(err)
		}
		if got := companionOf(f); len(got) != 0 {
			t.Errorf("companion = %v, want it removed with the final address", got)
		}
	})
	t.Run("a custom companion survives", func(t *testing.T) {
		f, p := readyProvider(t, nil)
		f.seed(appName, "A", 300, "192.0.2.10", false)
		f.seed(appName, "HTTPS", 300, "1 . alpn=h2 port=8443", false)
		if err := p.Delete(ctx, aRecord(appHost, "192.0.2.10")); err != nil {
			t.Fatal(err)
		}
		if got := companionOf(f); len(got) != 1 {
			t.Errorf("companion = %v, want the custom record kept", got)
		}
	})
	t.Run("a leftover companion of a deleted CNAME", func(t *testing.T) {
		f, p := readyProvider(t, nil)
		f.seed(appName, "CNAME", 300, "proxy.example.com.", false)
		f.seed(appName, "HTTPS", 300, generatedHTTPS, false)
		cname := provider.Record{Hostname: appHost, Type: provider.RecordTypeCNAME, Target: "proxy.example.com", TTL: 300}
		if err := p.Delete(ctx, cname); err != nil {
			t.Fatal(err)
		}
		if got := companionOf(f); len(got) != 0 {
			t.Errorf("companion = %v, want the 3.x leftover removed", got)
		}
	})
}

// Technitium 15.6 lists the "." target of an HTTPS record as "", and a 3.x
// companion must still be recognized as generated.
func TestCompanionIsRecognizedWhenTheAPIListsAnEmptyTarget(t *testing.T) {
	f, p := readyProvider(t, nil)
	f.seed(appName, "A", 300, "192.0.2.10", false)
	f.seed(appName, "HTTPS", 300, generatedHTTPS, false)

	listed, err := p.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, record := range listed {
		if record.Type == provider.RecordTypeHTTPS && (record.Target != "." || record.HTTPS == nil || record.HTTPS.TargetName != ".") {
			t.Errorf("HTTPS record target = %q, want %q", record.Target, ".")
		}
		if record.Type == provider.RecordTypeA && record.Metadata[companionStateKey] != "300:alpn|h2" {
			t.Errorf("companion state = %q, want the generated companion", record.Metadata[companionStateKey])
		}
	}
}

// TTL drift applies in place on the address; Technitium keeps one TTL per RRset.
func TestTTLDriftIsAppliedInPlace(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name       string
		rtype      string
		recordType provider.RecordType
		target     string
		listedTTL  int
		desiredTTL int
		wantDrift  bool
	}{
		{"CNAME lowered", "CNAME", provider.RecordTypeCNAME, "proxy.example.com", 300, 60, true},
		{"CNAME raised", "CNAME", provider.RecordTypeCNAME, "proxy.example.com", 60, 3600, true},
		{"CNAME current", "CNAME", provider.RecordTypeCNAME, "proxy.example.com", 60, 60, false},
		{"CNAME falls back to the provider TTL", "CNAME", provider.RecordTypeCNAME, "proxy.example.com", 300, 0, false},
		{"A lowered", "A", provider.RecordTypeA, "192.0.2.10", 300, 60, true},
		{"AAAA lowered", "AAAA", provider.RecordTypeAAAA, "2001:db8::10", 300, 60, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, p := readyProvider(t, func(c *Config) { c.AutoHTTPSRecords = false })
			content := tc.target
			if tc.recordType == provider.RecordTypeCNAME {
				content += "."
			}
			f.seed(appName, tc.rtype, tc.listedTTL, content, false)
			listed, err := p.List(ctx)
			if err != nil {
				t.Fatal(err)
			}
			desired := provider.Record{Hostname: appHost, Type: tc.recordType, Target: tc.target, TTL: tc.desiredTTL}

			if got := p.RecordNeedsUpdate(listed[0], desired); got != tc.wantDrift {
				t.Fatalf("RecordNeedsUpdate = %t, want %t", got, tc.wantDrift)
			}
			if !tc.wantDrift {
				return
			}
			if err := p.Update(ctx, listed[0], desired); err != nil {
				t.Fatalf("Update: %v", err)
			}
			if got := f.ttlOf(appName, tc.rtype); got != tc.desiredTTL {
				t.Errorf("TTL = %d, want %d", got, tc.desiredTTL)
			}
			if _, updates := f.writes(); updates != 1 {
				t.Errorf("TTL repair took %d updates, want 1", updates)
			}
		})
	}
}

func TestTTLDriftIgnoresUnknownTTLAndOtherTypes(t *testing.T) {
	p := &Provider{ttl: 300}
	for _, tc := range []struct {
		name     string
		existing provider.Record
		desired  provider.Record
	}{
		{"listed TTL unknown", provider.Record{Type: provider.RecordTypeCNAME, TTL: 0}, provider.Record{Type: provider.RecordTypeCNAME, TTL: 60}},
		{"TXT is not compared", provider.Record{Type: provider.RecordTypeTXT, TTL: 300}, provider.Record{Type: provider.RecordTypeTXT, TTL: 60}},
		{"SRV is not compared", provider.Record{Type: provider.RecordTypeSRV, TTL: 300}, provider.Record{Type: provider.RecordTypeSRV, TTL: 60}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if p.RecordNeedsUpdate(tc.existing, tc.desired) {
				t.Fatal("unexpected drift")
			}
		})
	}
}
