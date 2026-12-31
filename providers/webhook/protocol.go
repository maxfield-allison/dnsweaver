package webhook

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// Protocol 2 is the receiver contract that lets dnsweaver prove it inserted a
// record. A receiver opts in by answering GET /capabilities. A protocol 1
// receiver cannot confirm creation, so reconciliation holds new workload records.
//
// dnsweaver cannot see inside a receiver. A receiver qualifies by declaring the
// contract and passing the startup probe (see probe.go); the probe checks that
// it behaves, and the contract is the receiver's promise about the rest.
const (
	// ProtocolVersion is the protocol version this client speaks.
	ProtocolVersion = 2

	// CapabilityInsertionProvenance is the receiver's promise that it follows the
	// whole protocol 2 contract: 201 only for a true insert, idempotent creates by
	// key, and a list of what each instance created.
	CapabilityInsertionProvenance = "insertion-provenance"

	// HeaderInstance names the dnsweaver instance that owns the request.
	HeaderInstance = "X-Dnsweaver-Instance"
	// HeaderIdempotencyKey identifies one logical write across its retries.
	HeaderIdempotencyKey = "Idempotency-Key"

	pathCapabilities = "/capabilities"
	pathOwned        = "/owned"
)

// Capabilities is the receiver's answer to GET /capabilities.
type Capabilities struct {
	Protocol     int      `json:"protocol"`
	Capabilities []string `json:"capabilities"`
}

// DeclaresInsertionProvenance reports whether the receiver speaks protocol 2
// and promises insertion provenance.
func (c Capabilities) DeclaresInsertionProvenance() bool {
	return c.Protocol == ProtocolVersion && slices.Contains(c.Capabilities, CapabilityInsertionProvenance)
}

// call carries the protocol 2 identity of one request. The zero value is a
// protocol 1 request and adds no header.
type call struct {
	owner string
	key   string
}

func (c call) headers() http.Header {
	if c.owner == "" && c.key == "" {
		return nil
	}
	h := make(http.Header)
	if c.owner != "" {
		h.Set(HeaderInstance, c.owner)
	}
	if c.key != "" {
		h.Set(HeaderIdempotencyKey, c.key)
	}
	return h
}

// idempotencyKey derives the key of one logical write from the owner, the
// operation and its fields. The key is a function of what is written, not a
// random value, so it is the same across retries, across reconcile cycles and
// across a restart. A write whose reply was lost therefore meets the same key
// again whenever it is repeated, and the receiver can say it already applied it.
// A fresh insert after a delete reuses the key; the receiver binds a key to a
// member only while that member exists.
func idempotencyKey(owner, operation string, fields ...string) string {
	sum := sha256.New()
	for _, field := range append([]string{owner, operation}, fields...) {
		// Length-prefix each field so ("ab","c") and ("a","bc") differ.
		_, _ = sum.Write([]byte(strconv.Itoa(len(field)) + ":" + field))
	}
	return "dw2-" + hex.EncodeToString(sum.Sum(nil))[:32]
}

func srvFields(srv *SRVData) []string {
	if srv == nil {
		return nil
	}
	return []string{
		strconv.Itoa(int(srv.Priority)), strconv.Itoa(int(srv.Weight)), strconv.Itoa(int(srv.Port)),
	}
}

// createKey is the key of creating one exact member.
func createKey(owner string, request RecordRequest) string {
	fields := append([]string{request.Hostname, request.Type, request.Value}, srvFields(request.SRV)...)
	return idempotencyKey(owner, "create", fields...)
}

// memberKey is the key of an operation on one exact member.
func memberKey(owner, operation, hostname, recordType, value string, srv *SRVData) string {
	fields := append([]string{hostname, recordType, value}, srvFields(srv)...)
	return idempotencyKey(owner, operation, fields...)
}

// updateKey is the key of replacing one exact member with another.
func updateKey(owner string, request UpdateRequest) string {
	fields := []string{request.Hostname, request.Type, request.OldValue, request.NewValue}
	fields = append(fields, srvFields(request.OldSRV)...)
	fields = append(fields, "to")
	fields = append(fields, srvFields(request.SRV)...)
	return idempotencyKey(owner, "update", fields...)
}

// createOutcome is what a protocol 2 receiver says about a create.
type createOutcome int

const (
	// outcomeInserted is 201: this request inserted the member.
	outcomeInserted createOutcome = iota
	// outcomeReplayed is 200: this key already inserted the member.
	outcomeReplayed
	// outcomeExisting is 409, or 204: the member exists and this key did not insert it.
	outcomeExisting
)

// errExisting reports that a member exists that this instance did not insert.
var errExisting = fmt.Errorf("%w: the receiver already holds this record and this instance did not insert it", provider.ErrConflict)

// errNotDeclared is returned by the probe when a receiver does not declare protocol 2.
var errNotDeclared = errors.New("receiver does not declare protocol 2 with insertion provenance")
