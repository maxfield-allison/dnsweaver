package provider

import (
	"context"
	"errors"
	"fmt"
	"testing"
)

type silentBackend struct{ Provider }

type reportingBackend struct{ Provider }

func (reportingBackend) ReportsWrites() {}

func TestTrackWritesProvesThatNothingWasSent(t *testing.T) {
	cause := errors.New("connection refused")
	fails := func(context.Context) error { return cause }
	sends := func(ctx context.Context) error {
		ReportWrite(ctx)
		return cause
	}
	for _, tc := range []struct {
		name    string
		backend Provider
		run     func(*ProviderInstance) func(context.Context) error
		unsent  bool
	}{
		{"nothing sent", reportingBackend{}, func(*ProviderInstance) func(context.Context) error { return fails }, true},
		{"change sent", reportingBackend{}, func(*ProviderInstance) func(context.Context) error { return sends }, false},
		{"backend that does not report", silentBackend{}, func(*ProviderInstance) func(context.Context) error { return fails }, false},
		{"under an ownership wrapper", &CompactOwnershipProvider{Provider: reportingBackend{}}, func(*ProviderInstance) func(context.Context) error { return fails }, true},
		{"a later step fails before it sends", reportingBackend{}, func(pi *ProviderInstance) func(context.Context) error {
			return func(ctx context.Context) error {
				_ = pi.TrackWrites(ctx, sends)
				return fails(ctx)
			}
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pi := &ProviderInstance{Provider: tc.backend}
			err := pi.TrackWrites(t.Context(), tc.run(pi))
			if sent, known := WriteSent(err); known != tc.unsent || sent || !errors.Is(err, cause) {
				t.Fatalf("%v: sent = %t, known = %t; want unsent %t", err, sent, known, tc.unsent)
			}
		})
	}
}

func TestWriteSentReadsTheOutermostMark(t *testing.T) {
	cause := errors.New("connection refused")
	for _, tc := range []struct {
		name        string
		err         error
		sent, known bool
	}{
		{"no error", nil, false, false},
		{"unmarked", cause, false, false},
		{"not sent", fmt.Errorf("updating: %w", NotSent(cause)), false, true},
		{"unknown", fmt.Errorf("updating: %w", OutcomeUnknown(cause)), true, true},
		{"a later attempt fails to connect", OutcomeUnknown(NotSent(cause)), true, true},
		{"a check before the write loses its reply", NotSent(OutcomeUnknown(cause)), false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if sent, known := WriteSent(tc.err); sent != tc.sent || known != tc.known {
				t.Fatalf("WriteSent = %t, %t; want %t, %t", sent, known, tc.sent, tc.known)
			}
			if tc.err != nil && !errors.Is(tc.err, cause) {
				t.Fatalf("%v hides its cause", tc.err)
			}
		})
	}
}

func TestReadFailedSaysNothingAboutTheRecord(t *testing.T) {
	cause := errors.New("404 page not found")
	err := ReadFailed(OutcomeUnknown(fmt.Errorf("%w: %w", ErrNotFound, cause)))
	if errors.Is(err, ErrNotFound) || !errors.Is(err, cause) {
		t.Fatalf("%v: want the cause without ErrNotFound", err)
	}
	if sent, known := WriteSent(err); !sent || !known {
		t.Fatalf("WriteSent = %t, %t; want the outcome mark kept", sent, known)
	}
	if ReadFailed(nil) != nil || !errors.Is(ReadFailed(cause), cause) {
		t.Fatal("other errors must pass through")
	}
}
