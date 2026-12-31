package pihole

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSignInAnswersThatRepeatThePasswordAreRedacted(t *testing.T) {
	const password = `correct "horse" battery`
	tests := []struct {
		name string
		// answer turns the request body into the server's reply.
		status int
		answer func(body string) string
	}{
		{name: "refused", status: http.StatusBadRequest, answer: func(body string) string { return "rejected " + body }},
		{name: "invalid session", status: http.StatusOK, answer: func(string) string {
			return `{"session":{"valid":false,"message":"wrong password correct \"horse\" battery"}}`
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body) // a short read only weakens the echo
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.answer(string(body)))
			}))
			defer server.Close()
			var log bytes.Buffer
			client := NewV6APIClient(server.URL, password, "example.com", WithV6Logger(slog.New(slog.NewTextHandler(&log, nil))))

			_, err := client.List(context.Background())

			if err == nil || !strings.Contains(err.Error(), "REDACTED") {
				t.Fatalf("List = %v, want the sign-in answer with the password redacted", err)
			}
			for _, leak := range []string{password, `correct \"horse\" battery`} {
				if strings.Contains(err.Error(), leak) || strings.Contains(log.String(), leak) {
					t.Errorf("password shows in the error %v or the log %s", err, log.String())
				}
			}
		})
	}
}
