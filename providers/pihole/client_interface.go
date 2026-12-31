// Package pihole implements the DNSWeaver provider interface for Pi-hole DNS.
package pihole

import (
	"context"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// piholeRecord represents a local DNS record from Pi-hole's API.
type piholeRecord struct {
	Hostname string
	Type     provider.RecordType
	Target   string
	TTL      *int // nil when the API row omits its TTL.

	// row is the exact string Pi-hole holds for this record, with any comment.
	// Delete addresses a row by it. It is empty for a record not read from
	// Pi-hole.
	row string
	// owner is the dnsweaver instance named in the row's comment when the
	// record is read, and the instance whose comment to write when it is
	// created. Empty means the row carries none.
	owner string
	// names is how many hostnames or aliases the row serves. Only a row that
	// serves one can be removed without removing someone else's name.
	names int
}

// DNSClient defines the interface for Pi-hole v6 DNS operations.
type DNSClient interface {
	// List retrieves all DNS records from Pi-hole.
	// Returns custom DNS entries (A/AAAA) and CNAME records.
	List(ctx context.Context) ([]piholeRecord, error)

	// Create adds a new DNS record to Pi-hole.
	// Supported types: A, AAAA, CNAME.
	Create(ctx context.Context, record piholeRecord) error

	// Delete removes a DNS record from Pi-hole.
	// CNAME cleanup requires the raw identity returned by List.
	Delete(ctx context.Context, record piholeRecord) error
}
