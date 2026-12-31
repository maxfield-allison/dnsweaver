package dnsupdate

import (
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

func TestCNAMEUpdateRequiresExactOldMember(t *testing.T) {
	const oldTarget, newTarget = "old.catalog.test.", "new.catalog.test."
	old := NewCNAMERecord(insertHost, oldTarget, 300)
	desired := NewCNAMERecord(insertHost, newTarget, 600)
	for _, tc := range []struct {
		name   string
		stored string
		signed bool
		want   error
		sent   bool // whether the error says that the change may be applied
	}{
		{name: "old member exists", stored: oldTarget, signed: true},
		{name: "another writer already set desired answer", stored: newTarget, signed: true, want: ErrRecordNotFound},
		{name: "missing signed acknowledgement", stored: oldTarget, want: ErrAuthenticationFailed, sent: true},
		{name: "unsigned refusal", stored: newTarget, want: ErrAuthenticationFailed, sent: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key, err := NewTSIG("fixture.catalog.test.", base64.StdEncoding.EncodeToString([]byte("test signing material")), dns.HmacSHA256)
			if err != nil {
				t.Fatal(err)
			}
			client, requests := serveCatalogWithTSIG(t, 1, key, func(req *dns.Msg, _ int) *dns.Msg {
				if req.Opcode != dns.OpcodeUpdate || len(req.Answer) != 1 || len(req.Ns) != 2 {
					t.Errorf("expected singleton prerequisite and atomic delete/insert: %v", req)
					return new(dns.Msg).SetRcode(req, dns.RcodeFormatError)
				}
				condition, ok := req.Answer[0].(*dns.CNAME)
				if !ok || condition.Hdr.Name != insertHost || condition.Target != oldTarget ||
					condition.Hdr.Class != dns.ClassINET || condition.Hdr.Ttl != 0 {
					t.Errorf("invalid exact old answer prerequisite: %v", req.Answer)
				}
				remove, removed := req.Ns[0].(*dns.CNAME)
				insert, inserted := req.Ns[1].(*dns.CNAME)
				if !removed || !inserted || remove.Target != oldTarget || remove.Hdr.Class != dns.ClassNONE ||
					insert.Target != newTarget || insert.Hdr.Class != dns.ClassINET || insert.Hdr.Ttl != 600 {
					t.Errorf("invalid atomic mutation: %v", req.Ns)
				}
				resp := new(dns.Msg).SetReply(req)
				if condition != nil && condition.Target != tc.stored {
					resp.Rcode = dns.RcodeNXRrset
				}
				if tc.signed {
					resp.SetTsig(key.Name, key.Algorithm, 300, time.Now().Unix())
				}
				return resp
			})
			err = client.Update(t.Context(), old, desired)
			if !errors.Is(err, tc.want) {
				t.Errorf("Update error = %v, want %v", err, tc.want)
			}
			if sent, _ := provider.WriteSent(err); sent != tc.sent {
				t.Errorf("%v: marked as possibly applied = %t, want %t", err, sent, tc.sent)
			}
			if requests.Load() != 1 {
				t.Errorf("sent %d requests, want one checked update", requests.Load())
			}
			if client.LastUpdate().IsZero() != (tc.want != nil) {
				t.Error("update timestamp did not reflect the checked result")
			}
		})
	}
}
