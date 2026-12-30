package webhook

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
)

const appRecord = `{"hostname":"app.example.com","type":"A","value":"192.0.2.10","ttl":300}`

func send(t *testing.T, h http.Handler, method, path, body, owner, key string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader(body))
	if owner != "" {
		req.Header.Set(headerInstance, owner)
	}
	if key != "" {
		req.Header.Set(headerIdempotencyKey, key)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestProtocol1HandlerHasNoProtocol2Routes(t *testing.T) {
	h := NewHandler("", "")
	for _, path := range []string{"/capabilities", "/owned"} {
		if got := send(t, h, http.MethodGet, path, "", "x", "").Code; got != http.StatusNotFound {
			t.Errorf("GET %s = %d on the protocol 1 handler, want 404", path, got)
		}
	}
	if got := send(t, h, http.MethodPost, "/create", appRecord, "", "").Code; got != http.StatusCreated {
		t.Errorf("first create = %d, want 201", got)
	}
	if got := send(t, h, http.MethodPost, "/create", appRecord, "", "").Code; got != http.StatusNoContent {
		t.Errorf("repeated create = %d, want 204", got)
	}
}

func TestProtocol2CreateAnswers(t *testing.T) {
	h := NewHandlerV2("", "")
	steps := []struct {
		name, owner, key string
		want             int
	}{
		{"a new member", "a", "k1", http.StatusCreated},
		{"the same key again", "a", "k1", http.StatusOK},
		{"a new key", "a", "k2", http.StatusConflict},
		{"the same key from another instance", "b", "k1", http.StatusConflict},
		{"no key", "a", "", http.StatusBadRequest},
		{"no instance", "", "k1", http.StatusBadRequest},
	}
	for _, step := range steps {
		if got := send(t, h, http.MethodPost, "/create", appRecord, step.owner, step.key).Code; got != step.want {
			t.Errorf("%s: create = %d, want %d", step.name, got, step.want)
		}
	}
}

func TestProtocol2KeyIsTiedToTheMemberOnlyWhileItExists(t *testing.T) {
	h := NewHandlerV2("", "")
	send(t, h, http.MethodPost, "/create", appRecord, "a", "k1")
	if got := send(t, h, http.MethodDelete, "/delete", `{"hostname":"app.example.com","type":"A","value":"192.0.2.10"}`, "a", "d1").Code; got != http.StatusNoContent {
		t.Fatalf("delete = %d, want 204", got)
	}
	if got := send(t, h, http.MethodPost, "/create", appRecord, "a", "k1").Code; got != http.StatusCreated {
		t.Errorf("create with the old key after a delete = %d, want 201: the member was gone, so this inserts", got)
	}
}

func TestProtocol2LateCreateRetryAfterTTLUpdate(t *testing.T) {
	h := NewHandlerV2("", "")
	send(t, h, http.MethodPost, "/create", appRecord, "a", "k1")
	const newTTL = `{"hostname":"app.example.com","type":"A","old_value":"192.0.2.10","new_value":"192.0.2.10","ttl":60}`
	if got := send(t, h, http.MethodPut, "/update", newTTL, "a", "u1").Code; got != http.StatusNoContent {
		t.Fatalf("TTL update = %d, want 204", got)
	}
	if got := send(t, h, http.MethodPost, "/create", appRecord, "a", "k1").Code; got != http.StatusOK {
		t.Errorf("late retry of the create = %d, want 200: that key inserted this member", got)
	}
	if got := send(t, h, http.MethodPost, "/create", appRecord, "a", "u1").Code; got != http.StatusConflict {
		t.Errorf("create with the update's key = %d, want 409", got)
	}
}

func TestProtocol2OwnedListIsPerInstance(t *testing.T) {
	h := NewHandlerV2("", "")
	send(t, h, http.MethodPost, "/create", appRecord, "a", "k1")
	send(t, h, http.MethodPost, "/create", strings.ReplaceAll(appRecord, "app.", "other."), "b", "k2")

	for owner, want := range map[string]string{"a": "app.example.com", "b": "other.example.com"} {
		rec := send(t, h, http.MethodGet, "/owned", "", owner, "")
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), want) || strings.Count(rec.Body.String(), `"hostname"`) != 1 {
			t.Errorf("owned list of %s = %d %s, want only %s", owner, rec.Code, rec.Body.String(), want)
		}
	}
	if got := strings.Count(send(t, h, http.MethodGet, "/list", "", "", "").Body.String(), `"hostname"`); got != 2 {
		t.Errorf("/list holds %d records, want both", got)
	}
	if got := send(t, h, http.MethodGet, "/owned", "", "", "").Code; got != http.StatusBadRequest {
		t.Errorf("owned list without an instance = %d, want 400", got)
	}
}

func TestProtocol2DeleteRefusesAnotherInstancesMember(t *testing.T) {
	h := NewHandlerV2("", "")
	send(t, h, http.MethodPost, "/create", appRecord, "a", "k1")
	const target = `{"hostname":"app.example.com","type":"A","value":"192.0.2.10"}`
	if got := send(t, h, http.MethodDelete, "/delete", target, "b", "d1").Code; got != http.StatusConflict {
		t.Errorf("delete by another instance = %d, want 409", got)
	}
	if got := send(t, h, http.MethodDelete, "/delete", target, "a", "d2").Code; got != http.StatusNoContent {
		t.Errorf("delete by the owner = %d, want 204", got)
	}
	if got := send(t, h, http.MethodDelete, "/delete", target, "a", "d3").Code; got != http.StatusNotFound {
		t.Errorf("delete of an absent member = %d, want 404", got)
	}
}

func TestProtocol2UpdateKeepsTheOwnerAndRepeatsSafely(t *testing.T) {
	h := NewHandlerV2("", "")
	send(t, h, http.MethodPost, "/create", appRecord, "a", "k1")
	const change = `{"hostname":"app.example.com","type":"A","old_value":"192.0.2.10","new_value":"192.0.2.11","ttl":300}`
	for _, owner := range []string{"a", "a"} { // the second is a repeat after a lost reply
		if got := send(t, h, http.MethodPut, "/update", change, owner, "u1").Code; got != http.StatusNoContent {
			t.Errorf("update by %s = %d, want 204", owner, got)
		}
	}
	if got := send(t, h, http.MethodPut, "/update", change, "b", "u2").Code; got != http.StatusNotFound {
		t.Errorf("update of a value that is gone = %d, want 404", got)
	}
	if body := send(t, h, http.MethodGet, "/owned", "", "a", "").Body.String(); !strings.Contains(body, "192.0.2.11") {
		t.Errorf("owned list after the update = %s, want the new value", body)
	}
	const takeOver = `{"hostname":"app.example.com","type":"A","old_value":"192.0.2.11","new_value":"192.0.2.12","ttl":300}`
	if got := send(t, h, http.MethodPut, "/update", takeOver, "b", "u3").Code; got != http.StatusConflict {
		t.Errorf("update of another instance's member = %d, want 409", got)
	}
}

func TestProtocol2ConcurrentWritersWithDistinctKeysInsertOnce(t *testing.T) {
	h := NewHandlerV2("", "")
	const writers = 64
	statuses := make([]int, writers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			statuses[i] = send(t, h, http.MethodPost, "/create", appRecord, "a", "key-"+strconv.Itoa(i)).Code
		}()
	}
	close(start)
	wg.Wait()
	counts := map[int]int{}
	for _, s := range statuses {
		counts[s]++
	}
	if counts[http.StatusCreated] != 1 || counts[http.StatusConflict] != writers-1 {
		t.Errorf("statuses = %v, want one 201 and %d 409", counts, writers-1)
	}
}

// dnsweaver 3.x sends neither protocol 2 header. It has to keep working against
// an upgraded receiver, because the receiver is upgraded first and a rollback
// returns to 3.x.
func TestProtocol2ReceiverServes3x(t *testing.T) {
	const (
		target   = `{"hostname":"app.example.com","type":"A","value":"192.0.2.10"}`
		moved    = `{"hostname":"app.example.com","type":"A","value":"192.0.2.11"}`
		change   = `{"hostname":"app.example.com","type":"A","old_value":"192.0.2.10","new_value":"192.0.2.11","ttl":300}`
		ownedNew = "192.0.2.11"
	)
	type step struct {
		name, method, path, body, owner, key string
		want                                 int
	}
	run := func(t *testing.T, h http.Handler, steps []step) {
		t.Helper()
		for _, s := range steps {
			if got := send(t, h, s.method, s.path, s.body, s.owner, s.key).Code; got != s.want {
				t.Errorf("%s = %d, want %d", s.name, got, s.want)
			}
		}
	}

	t.Run("4.0 takes over what 3.x created", func(t *testing.T) {
		h := NewHandlerV2("", "")
		run(t, h, []step{
			{"3.x create", http.MethodPost, "/create", appRecord, "", "", http.StatusCreated},
			{"3.x repeat", http.MethodPost, "/create", appRecord, "", "", http.StatusNoContent},
			{"4.0 create of the same record", http.MethodPost, "/create", appRecord, "a", "k1", http.StatusConflict},
			{"4.0 update", http.MethodPut, "/update", change, "a", "u1", http.StatusNoContent},
			{"4.0 update after a lost reply", http.MethodPut, "/update", change, "a", "u1", http.StatusNoContent},
		})
		if body := send(t, h, http.MethodGet, "/owned", "", "a", "").Body.String(); strings.Contains(body, "app.example.com") {
			t.Errorf("owned list = %s, want no record that 3.x created", body)
		}
		run(t, h, []step{{"4.0 delete", http.MethodDelete, "/delete", moved, "a", "d1", http.StatusNoContent}})
	})

	t.Run("3.x after a rollback", func(t *testing.T) {
		h := NewHandlerV2("", "")
		run(t, h, []step{
			{"4.0 create", http.MethodPost, "/create", appRecord, "a", "k1", http.StatusCreated},
			{"3.x update", http.MethodPut, "/update", change, "", "", http.StatusNoContent},
			{"3.x update after a lost reply", http.MethodPut, "/update", change, "", "", http.StatusNoContent},
		})
		if body := send(t, h, http.MethodGet, "/owned", "", "a", "").Body.String(); !strings.Contains(body, ownedNew) {
			t.Errorf("owned list = %s, want the record 3.x changed to keep its owner", body)
		}
		run(t, h, []step{
			{"3.x delete", http.MethodDelete, "/delete", moved, "", "", http.StatusNoContent},
			{"3.x delete of an absent record", http.MethodDelete, "/delete", target, "", "", http.StatusNotFound},
		})
	})
}

func TestAuthenticationAppliesToProtocol2Routes(t *testing.T) {
	h := NewHandlerV2("X-API-Key", "secret")
	if got := send(t, h, http.MethodGet, "/capabilities", "", "", "").Code; got != http.StatusUnauthorized {
		t.Errorf("unauthenticated handshake = %d, want 401", got)
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/capabilities", nil)
	req.Header.Set("X-API-Key", "secret")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("authenticated handshake = %d, want 200", rec.Code)
	}
}

// A header that is present makes a protocol 2 request, even when it is empty.
func TestProtocol2RefusesEmptyHeaders(t *testing.T) {
	for _, tc := range []struct {
		name    string
		headers map[string]string
	}{
		{"empty instance alone", map[string]string{headerInstance: ""}},
		{"empty key alone", map[string]string{headerIdempotencyKey: ""}},
		{"both empty", map[string]string{headerInstance: "", headerIdempotencyKey: ""}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := NewHandlerV2("", "")
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/create", strings.NewReader(appRecord))
			for name, value := range tc.headers {
				req.Header.Set(name, value)
			}
			rec := httptest.NewRecorder()

			h.ServeHTTP(rec, req)

			if rec.Code != http.StatusBadRequest {
				t.Errorf("create = %d, want 400", rec.Code)
			}
		})
	}
}
