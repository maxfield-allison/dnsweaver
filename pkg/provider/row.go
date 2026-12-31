package provider

import "context"

// RowIdentifier is implemented by a backend that gives every stored record its
// own ID and lists it as ProviderID. The ID stays the same when the record
// changes, and a record that is deleted and created again gets another one.
//
// Such a backend calls ReportRow in each write, so a caller always knows which
// record it wrote. A backend that builds ProviderID from the record's content
// must not implement this: its ID says nothing about who wrote the record.
type RowIdentifier interface {
	IdentifiesRows()
}

// IdentifiesRows reports whether the backend is a RowIdentifier.
func (pi *ProviderInstance) IdentifiesRows() bool {
	_, ok := pi.backend().(RowIdentifier)
	return ok
}

type writtenRowKey struct{}

// WrittenRow receives the ID of the record that one write created or changed.
// It serves a single write and is not safe for concurrent use.
type WrittenRow struct {
	record Record
	id     string
}

// ID returns the reported ID. It is empty when the backend has no row IDs, or
// when the write ended before it was known which record it concerns.
func (w *WrittenRow) ID() string { return w.id }

// TrackRow returns a context for one write of record, and the place where
// ReportRow puts the record's ID.
func TrackRow(ctx context.Context, record Record) (context.Context, *WrittenRow) {
	row := &WrittenRow{record: record}
	return context.WithValue(ctx, writtenRowKey{}, row), row
}

// ReportRow tells the caller of a write which stored record holds record. A
// create reports it once the backend has confirmed the insertion, and an update
// before it sends the change. Rows the same operation writes for other records,
// such as pages of ownership state, are not what the caller asked about.
func ReportRow(ctx context.Context, record Record, id string) {
	row, ok := ctx.Value(writtenRowKey{}).(*WrittenRow)
	if !ok || normalizeOwnershipName(record.Hostname) != normalizeOwnershipName(row.record.Hostname) ||
		!SameRecordMember(record, row.record) {
		return
	}
	row.id = id
}
