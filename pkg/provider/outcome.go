package provider

import (
	"context"
	"errors"
	"net/http/httptrace"
	"sync/atomic"
)

// WriteReporter is implemented by a backend that calls ReportWrite, or sends its
// requests with TraceWrite, for every change it sends. The absence of a report
// then proves that nothing was sent.
type WriteReporter interface {
	ReportsWrites()
}

type (
	sentWriteKey   struct{}
	tracedWriteKey struct{}
)

type sentWrite struct {
	sent  atomic.Bool
	outer *sentWrite
}

// ReportWrite tells the caller of an operation that a change has left for the
// backend. A backend calls it for every change, also when no answer follows. It
// does not call it for a read, or for a connection that failed.
func ReportWrite(ctx context.Context) {
	write, _ := ctx.Value(sentWriteKey{}).(*sentWrite)
	for ; write != nil; write = write.outer {
		write.sent.Store(true)
	}
}

// TraceWrite returns a context for an HTTP request that changes something. The
// request is reported once its headers are on the wire.
func TraceWrite(ctx context.Context) context.Context {
	traced := context.WithValue(ctx, tracedWriteKey{}, true)
	return httptrace.WithClientTrace(traced, &httptrace.ClientTrace{WroteHeaders: func() { ReportWrite(ctx) }})
}

// Unanswered marks the error of an HTTP request that got no complete answer, if
// ctx is from TraceWrite. It leaves the error of a read alone.
func Unanswered(ctx context.Context, err error) error {
	if ctx.Value(tracedWriteKey{}) == nil {
		return err
	}
	return OutcomeUnknown(err)
}

// TrackWrites runs one operation. If it fails before the backend was asked to
// change anything, the error says so. That needs a WriteReporter, and errors of
// any other backend come back as they are.
func (pi *ProviderInstance) TrackWrites(ctx context.Context, operation func(context.Context) error) error {
	return trackWrites(ctx, pi.backend(), operation)
}

func trackWrites(ctx context.Context, backend Provider, operation func(context.Context) error) error {
	if _, ok := backend.(WriteReporter); !ok {
		return operation(ctx)
	}
	write := &sentWrite{}
	write.outer, _ = ctx.Value(sentWriteKey{}).(*sentWrite)
	err := operation(context.WithValue(ctx, sentWriteKey{}, write))
	if err == nil || write.sent.Load() {
		return err
	}
	return NotSent(err)
}

// writeOutcome says about a failed write whether the backend can have applied it.
type writeOutcome struct {
	err  error
	sent bool
}

func (o *writeOutcome) Error() string { return o.err.Error() }
func (o *writeOutcome) Unwrap() error { return o.err }

// NotSent marks the error of an operation that failed before the backend was
// asked to change anything that the operation is about.
func NotSent(err error) error {
	return &writeOutcome{err: err}
}

// OutcomeUnknown marks the error of a write that was sent and got no usable
// answer, or that could not be confirmed afterwards. The backend can have
// applied it. A "not found" from a later step, such as a reload, does not mean
// that there was nothing to change, so the result does not match ErrNotFound.
func OutcomeUnknown(err error) error {
	return &writeOutcome{err: ReadFailed(err), sent: true}
}

// WriteSent reports what NotSent or OutcomeUnknown said about err. The outermost
// mark counts, since it speaks for the whole operation. known is false when
// neither was used, as for a refusal that the backend itself answered with.
func WriteSent(err error) (sent, known bool) {
	var outcome *writeOutcome
	if !errors.As(err, &outcome) {
		return false, false
	}
	return outcome.sent, true
}
