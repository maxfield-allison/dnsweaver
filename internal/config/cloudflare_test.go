package config

import (
	"slices"
	"testing"
)

func TestValidateCloudflareOwnershipMarker(t *testing.T) {
	const marker = "DNSWEAVER_EDGE_OWNERSHIP_MARKER"
	for _, tt := range []struct {
		name, marker, instanceID string
		tracking                 bool
		want                     []string // fields reported
	}{
		{name: "default"},
		{name: "txt", marker: "txt"},
		{name: "comment", marker: "comment", instanceID: "home", tracking: true},
		{name: "comment in capitals", marker: " Comment ", instanceID: "home", tracking: true},
		{name: "unknown", marker: "tags", want: []string{marker}},
		{name: "comment without an ID", marker: "comment", tracking: true, want: []string{"DNSWEAVER_INSTANCE_ID"}},
		{name: "comment without tracking", marker: "comment", instanceID: "home", want: []string{"DNSWEAVER_OWNERSHIP_TRACKING"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			inst := &ProviderInstanceConfig{Name: "edge", TypeName: "cloudflare", ProviderConfig: map[string]string{"OWNERSHIP_MARKER": tt.marker}}
			var got []string
			for _, err := range validateCloudflare(inst, &GlobalConfig{InstanceID: tt.instanceID, OwnershipTracking: tt.tracking}) {
				got = append(got, err.Field)
			}
			if !slices.Equal(got, tt.want) {
				t.Fatalf("reported %q, want %q", got, tt.want)
			}
		})
	}
}
