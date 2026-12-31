package route53

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/maxfield-allison/dnsweaver/pkg/httputil"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

func TestFactoryRequiresExplicitLegacyStorage(t *testing.T) {
	cfg := provider.FactoryConfig{
		Name: "route53-test", InstanceID: "writer", OwnershipStorage: "compact",
		ProviderConfig: map[string]string{"ZONE_ID": zoneID, "ZONE": zoneName},
	}
	if _, err := Factory()(cfg); !errors.Is(err, provider.ErrOwnershipState) {
		t.Fatalf("factory error=%v, want legacy ownership gate", err)
	}
}

func TestFactoryRejectsTLSVerificationOverride(t *testing.T) {
	cfg := provider.FactoryConfig{
		Name: "route53-test", InstanceID: "writer", OwnershipStorage: "legacy",
		ProviderConfig: map[string]string{"ZONE_ID": zoneID, "ZONE": zoneName},
		HTTP:           provider.HTTPConfig{TLSSkipVerify: true},
	}
	if _, err := Factory()(cfg); err == nil {
		t.Fatal("TLS override was accepted")
	}
}

func TestRequestTimeoutFallsBackToDefault(t *testing.T) {
	cases := []struct {
		name       string
		configured time.Duration
		want       time.Duration
	}{
		{name: "unset", configured: 0, want: httputil.DefaultTimeout},
		{name: "negative", configured: -time.Second, want: httputil.DefaultTimeout},
		{name: "configured", configured: 5 * time.Second, want: 5 * time.Second},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := requestTimeout(tc.configured); got != tc.want {
				t.Fatalf("requestTimeout(%s) = %s, want %s", tc.configured, got, tc.want)
			}
		})
	}
}

// A Route 53 endpoint that accepts the request and never answers must fail
// the call at the client deadline rather than hold the reconciler.
func TestFactoryClientTimesOutOnStalledEndpoint(t *testing.T) {
	release := make(chan struct{})
	var requests atomic.Int32
	stalled := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		requests.Add(1)
		<-release
	}))
	t.Cleanup(func() {
		close(release)
		stalled.Close()
	})

	t.Setenv("AWS_ENDPOINT_URL_ROUTE_53", stalled.URL)
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIDTEST")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test-secret")
	t.Setenv("AWS_CONFIG_FILE", "/dev/null")
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", "/dev/null")
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	t.Setenv("AWS_MAX_ATTEMPTS", "1")

	cfg := provider.FactoryConfig{
		Name: "route53-test", InstanceID: "writer", OwnershipStorage: "legacy",
		ProviderConfig: map[string]string{"ZONE_ID": zoneID, "ZONE": zoneName},
		HTTP:           provider.HTTPConfig{Timeout: 200 * time.Millisecond},
	}
	p, err := Factory()(cfg)
	if err != nil {
		t.Fatalf("factory: %v", err)
	}

	// The outer context is only a backstop so a regression fails instead of
	// hanging the test binary.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	start := time.Now()
	_, err = p.List(ctx)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("List against a stalled endpoint returned no error")
	}
	if ctx.Err() != nil {
		t.Fatalf("List waited for the backstop context (%s), not the client deadline: %v", elapsed, err)
	}
	if elapsed > 5*time.Second {
		t.Fatalf("List took %s against a 200ms client deadline", elapsed)
	}
	if requests.Load() == 0 {
		t.Fatalf("List failed before reaching the endpoint: %v", err)
	}
	// The provider reports a sanitized error without the transport cause, so
	// the timing shows the failure came from the deadline: it waited for it,
	// and no longer.
	if elapsed < 150*time.Millisecond {
		t.Fatalf("List failed after %s, before the 200ms client deadline: %v", elapsed, err)
	}
}

func TestOfflineFactoryDoesNotAskEC2WhereItRuns(t *testing.T) {
	metadata := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("the offline check requested %s", r.URL.Path)
		http.NotFound(w, r)
	}))
	t.Cleanup(metadata.Close)
	t.Setenv("AWS_DEFAULTS_MODE", "auto")
	t.Setenv("AWS_EC2_METADATA_DISABLED", "false")
	t.Setenv("AWS_EC2_METADATA_SERVICE_ENDPOINT", metadata.URL)
	t.Setenv("AWS_CONFIG_FILE", "/dev/null")
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", "/dev/null")

	if _, err := Factory()(provider.FactoryConfig{
		Name: "route53-test", InstanceID: "writer", OwnershipStorage: "legacy", Offline: true,
		ProviderConfig: map[string]string{"ZONE_ID": zoneID, "ZONE": zoneName},
	}); err != nil {
		t.Fatalf("factory: %v", err)
	}
}
