package main

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeMessage(t *testing.T, buffer *bytes.Buffer, value any) {
	t.Helper()
	if err := json.NewEncoder(buffer).Encode(value); err != nil {
		t.Fatal(err)
	}
}

func validStream(t *testing.T, includeFinding bool) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writeMessage(t, &buffer, map[string]any{"config": scanConfig{
		ProtocolVersion: expectedProtocol,
		ScannerName:     "govulncheck",
		ScannerVersion:  "v1.8.0",
		DB:              "https://vuln.go.dev",
		DBLastModified:  "2026-09-15T18:39:25Z",
		GoVersion:       "go1.26.8",
		ScanLevel:       "symbol",
		ScanMode:        "source",
	}})
	writeMessage(t, &buffer, map[string]any{"SBOM": map[string]any{
		"go_version": "go1.26.8",
		"modules":    []map[string]string{{"path": "example.test/app"}},
		"roots":      []string{"example.test/app"},
	}})
	if includeFinding {
		writeMessage(t, &buffer, map[string]any{"osv": map[string]string{"id": "GO-2099-0001"}})
		writeMessage(t, &buffer, map[string]any{"finding": map[string]any{
			"osv": "GO-2099-0001",
			"trace": []map[string]string{{
				"module": "example.test/dependency", "version": "v1.2.3",
				"package": "example.test/dependency/client", "function": "Open",
			}},
		}})
	}
	return buffer.Bytes()
}

func TestParseStreamCleanAndFinding(t *testing.T) {
	for _, includeFinding := range []bool{false, true} {
		_, _, _, findings, err := parseStream(bytes.NewReader(validStream(t, includeFinding)), "v1.8.0")
		if err != nil {
			t.Fatal(err)
		}
		if got, want := len(findings), 0; includeFinding {
			want = 1
			if got != want {
				t.Fatalf("findings=%d, want %d", got, want)
			}
		} else if got != want {
			t.Fatalf("findings=%d, want %d", got, want)
		}
	}
}

func TestParseStreamRejectsInvalidCompletionEvidence(t *testing.T) {
	tests := map[string][]byte{
		"truncated":        append(validStream(t, false), []byte(`{"finding":`)...),
		"missing-sbom":     bytes.Split(validStream(t, false), []byte("\n"))[0],
		"unsupported-kind": append(validStream(t, false), []byte("{\"complete\":{}}\n")...),
	}
	for name, input := range tests {
		t.Run(name, func(t *testing.T) {
			if _, _, _, _, err := parseStream(bytes.NewReader(input), "v1.8.0"); err == nil {
				t.Fatal("expected invalid stream to fail")
			}
		})
	}

	wrongVersion := strings.Replace(string(validStream(t, false)), "v1.8.0", "v1.8.1", 1)
	if _, _, _, _, err := parseStream(strings.NewReader(wrongVersion), "v1.8.0"); err == nil {
		t.Fatal("expected scanner version mismatch to fail")
	}
}

func TestExceptionDecisionMatrix(t *testing.T) {
	finding := normalizedFinding{
		ID:            "GO-2099-0001",
		Module:        "example.test/dependency",
		ModuleVersion: "v1.2.3",
		Reachability:  "symbol",
		Packages:      []string{"example.test/dependency/client"},
	}
	accepted := exception{
		ID: finding.ID, Module: finding.Module, ModuleVersion: finding.ModuleVersion,
		Reachability: finding.Reachability, Packages: finding.Packages,
		Status: "accepted", Owner: "maintainer", Rationale: "bounded test rationale",
		EvidenceRevision: strings.Repeat("a", 64), DecisionReference: "decision-1",
		DecisionDate: "2026-09-15", ReviewDate: "2026-10-16", ExpiresAt: "2026-12-16",
		ReviewTriggers: []string{"dependency or reachability changes"},
	}
	asOf := time.Date(2026, 9, 16, 0, 0, 0, 0, time.UTC)
	tests := []struct {
		name       string
		exceptions []exception
		want       string
	}{
		{name: "missing", want: "fail"},
		{name: "accepted", exceptions: []exception{accepted}, want: "pass"},
		{name: "proposed", exceptions: []exception{func() exception { value := accepted; value.Status = "proposed"; return value }()}, want: "fail"},
		{name: "wrong-package", exceptions: []exception{func() exception {
			value := accepted
			value.Packages = []string{"example.test/dependency/other"}
			return value
		}()}, want: "fail"},
		{name: "expired", exceptions: []exception{func() exception { value := accepted; value.ExpiresAt = "2026-09-16"; return value }()}, want: "fail"},
		{name: "review-due", exceptions: []exception{func() exception { value := accepted; value.ReviewDate = "2026-09-16"; return value }()}, want: "fail"},
		{name: "missing-authority", exceptions: []exception{func() exception { value := accepted; value.DecisionReference = ""; return value }()}, want: "fail"},
		{name: "legacy-revision", exceptions: []exception{func() exception { value := accepted; value.EvidenceRevision = strings.Repeat("a", 40); return value }()}, want: "fail"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, _ := decide(finding, exceptionPolicy{SchemaVersion: 1, Exceptions: test.exceptions}, asOf)
			if got != test.want {
				t.Fatalf("decision=%q, want %q", got, test.want)
			}
		})
	}
}

func TestApprovedPolicyHasNoActiveExceptions(t *testing.T) {
	// The five Docker scopes were retired when the github.com/docker/docker
	// module was replaced (security/govulncheck-exception-review.md). A new
	// exception needs its own reviewed entry and a test that pins its exact scope.
	policyPath := filepath.Join("..", "..", "security", "govulncheck-exceptions.json")
	policy, err := readPolicy(policyPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(policy.Exceptions) != 0 {
		t.Fatalf("approved exceptions = %d, want 0", len(policy.Exceptions))
	}
}

func TestParseStreamRequiresFindingOSV(t *testing.T) {
	input := strings.Replace(string(validStream(t, true)), "{\"osv\":{\"id\":\"GO-2099-0001\"}}\n", "", 1)
	if _, _, _, _, err := parseStream(strings.NewReader(input), "v1.8.0"); err == nil {
		t.Fatal("finding without OSV record passed")
	}
}
