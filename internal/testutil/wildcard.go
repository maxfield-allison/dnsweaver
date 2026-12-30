package testutil

import (
	"strings"

	"github.com/miekg/dns"
)

// WildcardAnswer returns what an authoritative server holding records answers
// for a name only a wildcard covers (RFC 4592), and nothing when the name has
// records or names below it.
func WildcardAnswer(records []dns.RR, question dns.Question) []dns.RR {
	exists := func(name string) bool {
		for _, rr := range records {
			if dns.IsSubDomain(name, rr.Header().Name) {
				return true
			}
		}
		return false
	}
	parent := question.Name
	for !exists(parent) {
		_, rest, below := strings.Cut(parent, ".")
		if !below || rest == "" {
			return nil
		}
		parent = rest
	}
	if parent == question.Name {
		return nil
	}
	var answer []dns.RR
	for _, rr := range records {
		h := rr.Header()
		if strings.EqualFold(h.Name, "*."+parent) && (h.Rrtype == question.Qtype || h.Rrtype == dns.TypeCNAME) {
			synthesized := dns.Copy(rr)
			synthesized.Header().Name = question.Name
			answer = append(answer, synthesized)
		}
	}
	return answer
}
