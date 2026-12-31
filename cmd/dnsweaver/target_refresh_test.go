package main

import (
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/maxfield-allison/dnsweaver/internal/config"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

type recoveredTargetProvider struct{ provider.Provider }

func (recoveredTargetProvider) Name() string { return "late" }

func TestStartProviderTargetSetsRecoveredInstanceBeforeFirstUse(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = fmt.Fprint(w, "192.0.2.83") }))
	defer server.Close()
	cfg := &config.Config{ProviderInstances: []*config.ProviderInstanceConfig{
		{Name: "early"},
		{Name: "late", TargetMode: "public", TargetPublicEndpoints: []string{server.URL}},
	}}
	inst := &provider.ProviderInstance{Provider: recoveredTargetProvider{}, RecordType: provider.RecordTypeA, Target: "192.0.2.7"}
	triggered := false
	refresher := startProviderTarget(t.Context(), cfg, inst, func() { triggered = true }, slog.New(slog.DiscardHandler))
	if refresher == nil {
		t.Fatal("missing refresher")
	}
	defer refresher.Stop()
	if !triggered || inst.EffectiveTarget() != "192.0.2.83" {
		t.Fatalf("target still on fallback: %s", inst.EffectiveTarget())
	}
}
