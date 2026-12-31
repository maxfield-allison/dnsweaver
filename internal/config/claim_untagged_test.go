package config

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/maxfield-allison/dnsweaver/internal/settings"
)

func TestClaimUntaggedRecordsConfig(t *testing.T) {
	const instance = "DNSWEAVER_INSTANCE_ID"
	claim := settings.ClaimUntaggedRecords.Name
	for _, tt := range []struct {
		name, file, envClaim, envID string
		want, wantError             bool
	}{
		{name: "default off"},
		{name: "env on", envClaim: "true", envID: "new-owner", want: true},
		{name: "env without ID", envClaim: "true", want: true, wantError: true},
		{name: "YAML on", file: "instance_id: new-owner\nclaim_untagged_records: true", want: true},
		{name: "YAML without ID", file: "claim_untagged_records: true", want: true, wantError: true},
		{name: "invalid YAML ID", file: "instance_id: ' '\nclaim_untagged_records: true", want: true, wantError: true},
		{name: "env ID with YAML on", file: "claim_untagged_records: true", envID: "new-owner", want: true},
		{name: "env disables YAML", file: "claim_untagged_records: true", envClaim: "false"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv(claim, tt.envClaim)
			t.Setenv(instance, tt.envID)
			var file FileConfig
			if err := yaml.Unmarshal([]byte(tt.file), &file); err != nil {
				t.Fatal(err)
			}
			cfg, errs := mergeGlobalConfig(file.ToGlobalConfig())
			if cfg.ClaimUntaggedRecords != tt.want {
				t.Fatalf("claim_untagged_records = %t, want %t", cfg.ClaimUntaggedRecords, tt.want)
			}
			if tt.wantError {
				if len(errs) != 1 || !strings.Contains(errs[0].Error(), claim) || !strings.Contains(errs[0].Error(), instance) {
					t.Fatalf("want error naming both settings, got %v", errs)
				}
			} else if len(errs) != 0 {
				t.Fatalf("unexpected errors: %v", errs)
			}
		})
	}
}
