// Package webhook implements the in-memory HTTP receiver used in the webhook provider guide.
//
// NewHandler serves the protocol 1 contract. NewHandlerV2 adds protocol 2: a
// capability handshake, idempotent creates by key, and a list of the members
// each dnsweaver instance created. See docs/providers/webhook.md for both.
package webhook

import (
	"crypto/subtle"
	"encoding/json"
	"io"
	"net/http"
	"sync"
)

type srvData struct {
	Priority uint16 `json:"priority"`
	Weight   uint16 `json:"weight"`
	Port     uint16 `json:"port"`
}

type member struct {
	Hostname string   `json:"hostname"`
	Type     string   `json:"type"`
	Value    string   `json:"value"`
	SRV      *srvData `json:"srv,omitempty"`
}

type record struct {
	member
	TTL int `json:"ttl"`
}

type updateRequest struct {
	Hostname string   `json:"hostname"`
	Type     string   `json:"type"`
	OldValue string   `json:"old_value"`
	NewValue string   `json:"new_value"`
	TTL      int      `json:"ttl"`
	OldSRV   *srvData `json:"old_srv,omitempty"`
	SRV      *srvData `json:"srv,omitempty"`
}

// memberKey identifies one value within a DNS RRset, including the full SRV tuple.
type memberKey struct {
	hostname, rrType, value string
	srv                     srvData
}

func (m member) key() memberKey {
	key := memberKey{hostname: m.Hostname, rrType: m.Type, value: m.Value}
	if m.SRV != nil {
		key.srv = *m.SRV
	}
	return key
}

func (m member) valid() bool {
	if m.Hostname == "" || (m.Value == "" && m.Type != "TXT") {
		return false
	}
	switch m.Type {
	case "A", "AAAA", "CNAME", "TXT":
		return m.SRV == nil
	case "SRV":
		return m.SRV != nil
	default:
		return false
	}
}

// entry is a stored record with the protocol 2 facts about who created it.
// Protocol 1 leaves owner and key empty.
type entry struct {
	record
	// owner is the dnsweaver instance that created the record.
	owner string
	// createKey is the idempotency key of the create that inserted this member,
	// and updateKey the key of the update that last wrote it.
	createKey, updateKey string
}

// Protocol 2 header names. They match providers/webhook; the reference receiver
// repeats them so that it stays a self-contained example.
const (
	headerInstance       = "X-Dnsweaver-Instance"
	headerIdempotencyKey = "Idempotency-Key"
)

type receiver struct {
	mu      sync.Mutex
	records map[memberKey]entry
	v2      bool
}

// NewHandler starts with an empty in-memory record store and serves protocol 1.
// Set headerName and headerValue for authentication, or pass empty strings for
// local exercises.
func NewHandler(headerName, headerValue string) http.Handler {
	return newHandler(headerName, headerValue, false)
}

// NewHandlerV2 is NewHandler plus protocol 2. It answers GET /capabilities,
// files each record under the instance that sent it, and serves GET /owned.
// A write with neither protocol 2 header comes from dnsweaver 3.x and gets the
// protocol 1 behavior, so 3.x works before the upgrade and after a rollback.
func NewHandlerV2(headerName, headerValue string) http.Handler {
	return newHandler(headerName, headerValue, true)
}

func newHandler(headerName, headerValue string, v2 bool) http.Handler {
	store := &receiver{records: make(map[memberKey]entry), v2: v2}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /ping", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	if v2 {
		mux.HandleFunc("GET /capabilities", store.capabilities)
		mux.HandleFunc("GET /owned", store.owned)
	}
	mux.HandleFunc("GET /list", store.list)
	mux.HandleFunc("POST /create", store.create)
	mux.HandleFunc("PUT /update", store.update)
	mux.HandleFunc("DELETE /delete", store.delete)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if headerName != "" && (headerValue == "" ||
			subtle.ConstantTimeCompare([]byte(r.Header.Get(headerName)), []byte(headerValue)) != 1) {
			http.Error(w, "invalid authorization", http.StatusUnauthorized)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func decode(w http.ResponseWriter, r *http.Request, dst any) bool {
	const maxRequestBytes = 64 << 10
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRequestBytes))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dst); err != nil {
		http.Error(w, "invalid JSON request", http.StatusBadRequest)
		return false
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		http.Error(w, "expected one JSON value", http.StatusBadRequest)
		return false
	}
	return true
}

func (s *receiver) capabilities(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"protocol":2,"capabilities":["insertion-provenance"]}`))
}

func (s *receiver) list(w http.ResponseWriter, _ *http.Request) {
	s.respondWithRecords(w, func(entry) bool { return true })
}

// owned lists only what the requesting instance created.
func (s *receiver) owned(w http.ResponseWriter, r *http.Request) {
	owner := r.Header.Get(headerInstance)
	if owner == "" {
		http.Error(w, "missing "+headerInstance, http.StatusBadRequest)
		return
	}
	s.respondWithRecords(w, func(e entry) bool { return e.owner == owner })
}

func (s *receiver) respondWithRecords(w http.ResponseWriter, include func(entry) bool) {
	s.mu.Lock()
	records := make([]record, 0, len(s.records))
	for _, e := range s.records {
		if include(e) {
			records = append(records, e.record)
		}
	}
	s.mu.Unlock()

	body, err := json.Marshal(records)
	if err != nil {
		http.Error(w, "could not encode records", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	// A disconnected client can no longer receive an error response.
	_, _ = w.Write(body)
}

// writer returns the protocol 2 identity of a write, or false after answering
// 400. Protocol 1 writes carry neither header and have no owner. One header
// without the other, or an empty one, is a mistake, not a 3.x request.
func (s *receiver) writer(w http.ResponseWriter, r *http.Request) (owner, key string, ok bool) {
	if !s.v2 {
		return "", "", true
	}
	owner, key = r.Header.Get(headerInstance), r.Header.Get(headerIdempotencyKey)
	present := len(r.Header.Values(headerInstance)) > 0 || len(r.Header.Values(headerIdempotencyKey)) > 0
	if present && (owner == "" || key == "") {
		http.Error(w, "missing "+headerInstance+" or "+headerIdempotencyKey, http.StatusBadRequest)
		return "", "", false
	}
	return owner, key, true
}

// create answers 201 for a member it inserted and 204 for one it already held
// (protocol 1). Protocol 2 answers 200 when the same key inserted the member
// and 409 when anything else did, including 3.x. A key is tied to a member only
// while the member exists, so no key needs expiring.
func (s *receiver) create(w http.ResponseWriter, r *http.Request) {
	owner, key, ok := s.writer(w, r)
	if !ok {
		return
	}
	var rec record
	if !decode(w, r, &rec) {
		return
	}
	if !rec.valid() || rec.TTL < 0 {
		http.Error(w, "invalid record", http.StatusBadRequest)
		return
	}
	memberID := rec.key()
	s.mu.Lock()
	existing, exists := s.records[memberID]
	if !exists {
		s.records[memberID] = entry{record: rec, owner: owner, createKey: key}
	}
	s.mu.Unlock()
	switch {
	case !exists:
		w.WriteHeader(http.StatusCreated)
	case owner == "":
		w.WriteHeader(http.StatusNoContent)
	case existing.owner == owner && existing.createKey == key:
		w.WriteHeader(http.StatusOK)
	default:
		http.Error(w, "record exists and this key did not insert it", http.StatusConflict)
	}
}

func (s *receiver) update(w http.ResponseWriter, r *http.Request) {
	owner, key, ok := s.writer(w, r)
	if !ok {
		return
	}
	var change updateRequest
	if !decode(w, r, &change) {
		return
	}
	old := member{Hostname: change.Hostname, Type: change.Type, Value: change.OldValue, SRV: change.OldSRV}
	next := record{
		member: member{Hostname: change.Hostname, Type: change.Type, Value: change.NewValue, SRV: change.SRV},
		TTL:    change.TTL,
	}
	if !old.valid() || !next.valid() || next.TTL < 0 {
		http.Error(w, "invalid record update", http.StatusBadRequest)
		return
	}

	s.mu.Lock()
	status := s.replace(old.key(), entry{record: next, owner: owner, updateKey: key})
	s.mu.Unlock()
	switch status {
	case http.StatusNoContent:
		w.WriteHeader(http.StatusNoContent)
	case http.StatusConflict:
		http.Error(w, "record belongs to another instance or the new value exists", http.StatusConflict)
	default:
		http.Error(w, "old record not found", http.StatusNotFound)
	}
}

// replace runs under the store lock so list cannot see an intermediate state.
// It returns the status to answer. A protocol 2 receiver keeps the owner of the
// record it replaces, whoever asks, refuses an instance that asks for another
// instance's record, and refuses a new value that already exists.
func (s *receiver) replace(old memberKey, next entry) int {
	key := next.key()
	current, exists := s.records[old]
	if !exists {
		// A repeated update can arrive after the earlier response was lost.
		repeated, ok := s.records[key]
		if ok && repeated.TTL == next.TTL && (next.owner == "" || (mayWrite(next.owner, repeated) && repeated.updateKey == next.updateKey)) {
			return http.StatusNoContent
		}
		return http.StatusNotFound
	}
	if s.v2 {
		if !mayWrite(next.owner, current) {
			return http.StatusConflict
		}
		next.owner = current.owner
		if _, taken := s.records[key]; taken && key != old {
			return http.StatusConflict
		}
	}
	// The same member keeps the key that inserted it, so a late retry of that
	// create still answers 200 after a TTL change.
	if key == old {
		next.createKey = current.createKey
	}
	delete(s.records, old)
	s.records[key] = next
	return http.StatusNoContent
}

// mayWrite reports whether owner may change or delete an existing record. An
// instance may not touch another instance's. A record that 3.x created has no
// owner here and a 3.x request names none, so in both cases dnsweaver's own
// ownership TXT records decide, as they do with a protocol 1 receiver.
func mayWrite(owner string, existing entry) bool {
	return owner == "" || existing.owner == "" || existing.owner == owner
}

// delete removes one exact member. Protocol 2 answers 409 to an instance that
// asks for another instance's member.
func (s *receiver) delete(w http.ResponseWriter, r *http.Request) {
	owner, _, ok := s.writer(w, r)
	if !ok {
		return
	}
	var target member
	if !decode(w, r, &target) {
		return
	}
	if !target.valid() {
		http.Error(w, "invalid record", http.StatusBadRequest)
		return
	}

	s.mu.Lock()
	memberID := target.key()
	existing, exists := s.records[memberID]
	foreign := exists && !mayWrite(owner, existing)
	if exists && !foreign {
		delete(s.records, memberID)
	}
	s.mu.Unlock()
	switch {
	case foreign:
		http.Error(w, "record belongs to another instance", http.StatusConflict)
	case !exists:
		w.WriteHeader(http.StatusNotFound)
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}
