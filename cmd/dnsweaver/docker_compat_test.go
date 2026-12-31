package main

import (
	"context"
	"encoding/base64"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	sdk "github.com/aws/aws-sdk-go-v2/service/route53"
	"github.com/aws/aws-sdk-go-v2/service/route53/types"

	"github.com/maxfield-allison/dnsweaver/internal/docker"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/providers/rfc2136"
	"github.com/maxfield-allison/dnsweaver/providers/route53"
)

type compatStartupBackend struct {
	provider.Provider
	name    string
	pingErr error
}

func (p *compatStartupBackend) Name() string { return p.name }
func (p *compatStartupBackend) Type() string { return "test" }
func (p *compatStartupBackend) Capabilities() provider.Capabilities {
	return provider.Capabilities{SupportsOwnershipTXT: true}
}
func (p *compatStartupBackend) Ping(context.Context) error { return p.pingErr }
func (p *compatStartupBackend) CreateWithOutcome(context.Context, provider.Record) (bool, error) {
	panic("startup must not test capability by writing DNS")
}

type coarseCompatStartupBackend struct{ *compatStartupBackend }

type qualifiedCompatStartupBackend struct{ coarseCompatStartupBackend }

func (qualifiedCompatStartupBackend) CanConfirmInsertionFor(typ provider.RecordType) bool {
	return typ == provider.RecordTypeA
}

func (qualifiedCompatStartupBackend) InsertionProvenanceFor(typ provider.RecordType) provider.InsertionProvenance {
	if typ == provider.RecordTypeA {
		return provider.ProvenanceConditional
	}
	return provider.ProvenanceNone
}

func TestDockerAutoChoosesCompatibilityForUnqualifiedOrPendingBackends(t *testing.T) {
	for _, tc := range []struct {
		name        string
		unqualified bool
		coarse      bool
		recordType  provider.RecordType
		pending     bool
		compact     bool
		wantLegacy  bool
	}{
		{name: "all qualified"},
		{name: "all qualified compact", compact: true},
		{name: "reporting method alone does not qualify", unqualified: true, wantLegacy: true},
		{name: "unqualified wrapped backend", unqualified: true, compact: true, wantLegacy: true},
		{name: "coarse proof without record proof", coarse: true, wantLegacy: true},
		{name: "coarse proof without record proof under compact ownership", coarse: true, compact: true, wantLegacy: true},
		{name: "configured type lacks record proof", recordType: provider.RecordTypeAAAA, wantLegacy: true},
		{name: "pending qualified backend", pending: true, wantLegacy: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reg := provider.NewRegistry(slog.Default())
			if tc.compact {
				reg.SetOwnershipStorage("compact")
			}
			unavailable := tc.pending
			recordType := tc.recordType
			if recordType == "" {
				recordType = provider.RecordTypeA
			}
			target := "192.0.2.10"
			if recordType == provider.RecordTypeAAAA {
				target = "2001:db8::10"
			}
			reg.RegisterFactory("test", func(cfg provider.FactoryConfig) (provider.Provider, error) {
				backend := &compatStartupBackend{name: cfg.Name}
				if cfg.Name == "second" {
					if unavailable {
						backend.pingErr = errors.New("temporarily unavailable")
					}
					if tc.unqualified {
						return backend, nil
					}
					if tc.coarse {
						return coarseCompatStartupBackend{backend}, nil
					}
				}
				return qualifiedCompatStartupBackend{coarseCompatStartupBackend{backend}}, nil
			})
			manager := provider.NewManager(reg)
			names := []string{"first", "second"}
			for _, name := range names {
				if err := manager.InitializeProvider(provider.ProviderInstanceConfig{
					Name: name, TypeName: "test", RecordType: recordType, Target: target, TTL: 300,
					Domains: []string{"*.example.test"}, ProviderConfig: map[string]string{"ZONE": "example.test"},
				}); err != nil {
					t.Fatal(err)
				}
			}
			if tc.compact {
				instance, ok := reg.Get("first")
				if !ok {
					t.Fatal("qualified instance did not register")
				}
				if _, wrapped := instance.Provider.(*provider.CompactOwnershipProvider); !wrapped {
					t.Fatal("fixture did not enable compact wrapping")
				}
			}
			if got := useLegacyDockerAuto(names, reg, slog.Default()); got != tc.wantLegacy {
				t.Fatalf("use legacy auto = %t; want %t", got, tc.wantLegacy)
			}
			if tc.wantLegacy && !tc.pending {
				// A ready provider without insertion proof is reported as
				// unqualified, not pending.
				startErr := legacyDockerAutoStartError(docker.ErrNotManager, names, reg)
				_, unqualified, _ := strings.Cut(startErr.Error(), "cannot confirm insertion (")
				if !strings.Contains(startErr.Error(), "not ready at startup ()") || !strings.Contains(unqualified, "second") {
					t.Fatalf("worker start error = %v; want no pending provider and second as unqualified", startErr)
				}
			}
			if tc.pending {
				// A Swarm worker refusing 3.x discovery must say the pause came
				// from a provider that was only pending, so a restart can help.
				startErr := legacyDockerAutoStartError(docker.ErrNotManager, names, reg)
				if !errors.Is(startErr, docker.ErrNotManager) || !strings.Contains(startErr.Error(), "not ready at startup (second)") {
					t.Fatalf("worker start error = %v; want ErrNotManager naming the pending provider", startErr)
				}
				// Supply the now-ready instance exactly as the background manager would.
				// Re-evaluating on a fresh startup can then admit mixed discovery.
				unavailable = false
				if err := reg.CreateInstance(provider.ProviderInstanceConfig{
					Name: "second", TypeName: "test", RecordType: recordType, Target: target, TTL: 300,
					Domains: []string{"*.example.test"},
				}); err != nil {
					t.Fatal(err)
				}
				if useLegacyDockerAuto(names, reg, slog.Default()) {
					t.Fatal("a fresh policy evaluation did not admit both ready providers")
				}
			}
		})
	}
}

func TestDockerAutoRequiresSignedStreamForRFC2136(t *testing.T) {
	for _, tc := range []struct {
		name, transport, storage string
		defaultType              provider.RecordType
		unsigned, wantLegacy     bool
	}{
		{name: "signed explicit TCP", transport: "tcp"},
		{name: "signed TLS", transport: "tls"},
		{name: "signed stream with proof for a hypothetical TXT default", transport: "tcp", defaultType: provider.RecordTypeTXT},
		{name: "signed stream without insertion proof for MX", transport: "tcp", defaultType: provider.RecordTypeMX, wantLegacy: true},
		{name: "signed UDP", transport: "udp", wantLegacy: true},
		{name: "signed UDP with legacy tracking", transport: "udp", storage: "legacy", wantLegacy: true},
		{name: "signed UDP with compact tracking", transport: "udp", storage: "compact", wantLegacy: true},
		{name: "unsigned TLS", transport: "tls", unsigned: true, wantLegacy: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logger := slog.New(slog.DiscardHandler)
			reg := provider.NewRegistry(logger)
			reg.SetOwnershipStorage(tc.storage)
			reg.RegisterFactory("rfc2136", rfc2136.Factory())
			settings := map[string]string{"SERVER": "ns.example.test", "ZONE": "example.test.", "TRANSPORT": tc.transport}
			if !tc.unsigned {
				settings["TSIG_KEY_NAME"] = "startup-test."
				settings["TSIG_SECRET"] = base64.StdEncoding.EncodeToString([]byte("startup-only fixture"))
			}
			if err := reg.CreateInstance(provider.ProviderInstanceConfig{
				Name: "internal", TypeName: "rfc2136", RecordType: provider.RecordTypeA, Target: "192.0.2.10", TTL: 300,
				Domains: []string{"*.example.test"}, ProviderConfig: settings,
			}); err != nil {
				t.Fatal(err)
			}
			inst, _ := reg.Get("internal")
			if tc.storage != "" && !inst.CanConfirmInsertionFor(provider.Record{Type: provider.RecordTypeA}) {
				t.Fatal("ownership tracking did not promote the signed UDP client to a stream")
			}
			if tc.defaultType != "" {
				// Set the type directly to exercise startup policy independently
				// of config validation, which rejects TXT defaults.
				inst.RecordType = tc.defaultType
			}
			if got := useLegacyDockerAuto([]string{"internal"}, reg, logger); got != tc.wantLegacy {
				t.Errorf("use legacy auto = %t, want %t", got, tc.wantLegacy)
			}
		})
	}
}

func TestRoute53FactoryIsRegistered(t *testing.T) {
	reg := provider.NewRegistry(slog.New(slog.DiscardHandler))
	registerProviderFactories(reg)
	reg.SetInstanceID("startup-writer")
	reg.SetOwnershipStorage("legacy")
	// The registered factory rejects an omitted zone ID before loading the SDK.
	err := reg.CreateInstance(provider.ProviderInstanceConfig{
		Name: "route53-test", TypeName: "route53", RecordType: provider.RecordTypeA, Target: "192.0.2.10", TTL: 300,
		Domains: []string{"*.example.test"}, ProviderConfig: map[string]string{"ZONE": "example.test"},
	})
	if err == nil || !strings.Contains(err.Error(), "route53 requires an explicit hosted zone ID") {
		t.Fatalf("registered Route 53 factory returned %v, want zone ID validation error", err)
	}
}

func TestDockerAutoRequiresReadyPairedInsertionForRoute53(t *testing.T) {
	for _, tc := range []struct {
		name                                        string
		recordType                                  provider.RecordType
		target                                      string
		pending, unsupported, unwrapped, compact    bool
		wrongOwner, unqualifiedProvider, wantLegacy bool
	}{
		{name: "A", recordType: provider.RecordTypeA, target: "192.0.2.10"},
		{name: "AAAA", recordType: provider.RecordTypeAAAA, target: "2001:db8::10"},
		{name: "CNAME", recordType: provider.RecordTypeCNAME, target: "target.example.net"},
		{name: "TXT data is unsupported", unsupported: true, wantLegacy: true},
		{name: "pending provider", pending: true, wantLegacy: true},
		{name: "legacy wrapper is missing", unwrapped: true, wantLegacy: true},
		{name: "compact wrapper", compact: true, wantLegacy: true},
		{name: "owner mismatch", wrongOwner: true, wantLegacy: true},
		{name: "also configured with an unqualified provider", unqualifiedProvider: true, wantLegacy: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logger := slog.New(slog.DiscardHandler)
			reg := provider.NewRegistry(logger)
			reg.SetInstanceID("startup-writer")
			reg.SetOwnershipStorage("legacy")
			reg.RegisterFactory("route53", func(cfg provider.FactoryConfig) (provider.Provider, error) {
				return route53.New(cfg.Name, cfg.ProviderConfig["ZONE_ID"], cfg.ProviderConfig["ZONE"],
					cfg.InstanceID, cfg.OwnershipStorage, route53StartupAPI{unavailable: tc.pending})
			})
			manager := provider.NewManager(reg)
			cfg := provider.ProviderInstanceConfig{
				Name: "route53-test", TypeName: "route53", RecordType: tc.recordType, Target: tc.target, TTL: 300,
				Domains: []string{"*.example.test"}, ProviderConfig: map[string]string{"ZONE": "example.test", "ZONE_ID": "ZSTARTUP"},
			}
			if cfg.RecordType == "" {
				cfg.RecordType, cfg.Target = provider.RecordTypeA, "192.0.2.10"
			}
			if err := manager.InitializeProvider(cfg); err != nil {
				t.Fatal(err)
			}
			inst, ready := reg.Get(cfg.Name)
			if ready == tc.pending {
				t.Fatalf("Route 53 ready = %t, want %t", ready, !tc.pending)
			}
			if ready {
				wrapped, ok := inst.Provider.(*provider.CompactOwnershipProvider)
				if !ok {
					t.Fatal("registered Route 53 instance has no ownership wrapper")
				}
				if tc.unsupported {
					// Exercise startup independently of static default-type validation.
					inst.RecordType = provider.RecordTypeTXT
				}
				if tc.unwrapped {
					inst.Provider = wrapped.Unwrap()
				}
				if tc.compact {
					compact, err := provider.NewCompactOwnershipProvider(wrapped.Unwrap(), inst.InstanceID, "example.test", logger, nil)
					if err != nil {
						t.Fatal(err)
					}
					inst.Provider = compact
				}
				if tc.wrongOwner {
					inst.InstanceID = "different-writer"
				}
				record := provider.Record{Type: cfg.RecordType}
				if inst.CanConfirmInsertionFor(record) {
					t.Fatal("paired insertion qualified the generic insertion path")
				}
				if inserted, err := inst.CreateMember(t.Context(), record, true); inserted || !errors.Is(err, provider.ErrAtomicOwnershipRequired) {
					t.Fatalf("generic insertion = (%t, %v), want atomic ownership required", inserted, err)
				}
			}
			names := []string{cfg.Name}
			if tc.unqualifiedProvider {
				reg.RegisterFactory("test", func(cfg provider.FactoryConfig) (provider.Provider, error) {
					return &compatStartupBackend{name: cfg.Name}, nil
				})
				other := provider.ProviderInstanceConfig{
					Name: "unqualified", TypeName: "test", RecordType: provider.RecordTypeA, Target: "192.0.2.20", TTL: 300,
					Domains: []string{"*.example.test"},
				}
				if err := manager.InitializeProvider(other); err != nil {
					t.Fatal(err)
				}
				if _, ready := reg.Get(other.Name); !ready {
					t.Fatal("unqualified provider did not become ready")
				}
				names = append(names, other.Name)
			}
			if got := useLegacyDockerAuto(names, reg, logger); got != tc.wantLegacy {
				t.Errorf("use legacy Docker auto = %t, want %t", got, tc.wantLegacy)
			}
		})
	}
}

type route53StartupAPI struct {
	route53.API
	unavailable bool
}

func (f route53StartupAPI) GetHostedZone(context.Context, *sdk.GetHostedZoneInput, ...func(*sdk.Options)) (*sdk.GetHostedZoneOutput, error) {
	if f.unavailable {
		return nil, errors.New("fixture zone temporarily unavailable")
	}
	return &sdk.GetHostedZoneOutput{HostedZone: &types.HostedZone{
		Id: aws.String("/hostedzone/ZSTARTUP"), Name: aws.String("example.test."),
	}}, nil
}

func (route53StartupAPI) ListResourceRecordSets(_ context.Context, input *sdk.ListResourceRecordSetsInput, _ ...func(*sdk.Options)) (*sdk.ListResourceRecordSetsOutput, error) {
	return &sdk.ListResourceRecordSetsOutput{
		MaxItems: input.MaxItems, ResourceRecordSets: []types.ResourceRecordSet{},
	}, nil
}
