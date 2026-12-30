package dnsupdate

import (
	"errors"
	"fmt"
	"testing"

	"github.com/miekg/dns"
)

func TestIsSignatureFailure(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"unsigned reply", fmt.Errorf("update: %w", dns.ErrNoSig), true},
		{"bad signature", fmt.Errorf("update: %w", dns.ErrSig), true},
		{"unknown key", fmt.Errorf("update: %w", dns.ErrSecret), true},
		{"bad algorithm", fmt.Errorf("update: %w", dns.ErrKeyAlg), true},
		{"clock too far off", fmt.Errorf("update: %w", dns.ErrTime), true},
		// Technitium 15.6 answers a wrong secret with this error.
		{"bad authentication", fmt.Errorf("%w: %w", ErrUpdateFailed, dns.ErrAuth), true},
		{"server refusal", fmt.Errorf("%w: %w", ErrUpdateFailed, ErrUpdateRefused), false},
		{"other error", errors.New("connection reset"), false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsSignatureFailure(tc.err); got != tc.want {
				t.Errorf("IsSignatureFailure(%v) = %t, want %t", tc.err, got, tc.want)
			}
		})
	}
}
