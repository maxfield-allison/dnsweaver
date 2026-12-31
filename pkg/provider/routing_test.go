package provider

import (
	"strings"
	"testing"
)

func TestRequireSelectionCannotBeBypassedByBackendAlias(t *testing.T) {
	reg := NewRegistry(testLogger())
	reg.RegisterFactory("test", func(cfg FactoryConfig) (Provider, error) { return &mockProvider{name: cfg.Name, typeName: "test"}, nil })
	cfg := ProviderInstanceConfig{Name: "selected", TypeName: "test", RecordType: RecordTypeA, Target: "192.0.2.1", TTL: 300, Domains: []string{"*.example.test"}, RequireSelection: true}
	if err := reg.CreateInstance(cfg); err != nil {
		t.Fatal(err)
	}
	if len(reg.MatchingProviders("app.example.test")) != 0 || len(reg.MatchingProvidersForHostname("app.example.test", nil)) != 0 || reg.FirstMatchingProvider("app.example.test") != nil {
		t.Fatal("bare hostname reached a restricted provider")
	}
	cfg.Name = "automatic"
	cfg.RequireSelection = false
	if err := reg.CreateInstance(cfg); err == nil || !strings.Contains(err.Error(), "require_selection") {
		t.Fatalf("mixed policy alias: %v", err)
	}
}
