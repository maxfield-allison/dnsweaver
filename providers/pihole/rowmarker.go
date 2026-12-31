package pihole

import (
	"strings"

	"github.com/maxfield-allison/dnsweaver/pkg/ownedfile"
)

// Pi-hole v6 keeps each local DNS record as one string in dns.hosts or
// dns.cnameRecords, and FTL accepts a trailing comment on such a string and
// stores it as written. dnsweaver writes its ownership marker there, in the
// same PUT that adds the row, so a row never exists without it:
//
//	192.0.2.10 app.example.test # dnsweaver-owner=v1 instance=prod-01
//	app.example.test,target.example.test # dnsweaver-owner=v1 instance=prod-01
//
// The marked string differs from the same record written by hand, so an add
// of it never meets a record another writer made, and Pi-hole's own rule that
// an identical string is refused makes the add create-only. The marker uses the
// same text as the first line of the dnsmasq and AdGuard files.

// splitRowComment separates a row from its trailing comment. A comment starts
// at a '#' that begins the string or follows white space, the same rule FTL
// applies. The comment is returned with its '#'.
func splitRowComment(entry string) (row, comment string) {
	for i, ch := range entry {
		if ch == '#' && (i == 0 || entry[i-1] == ' ' || entry[i-1] == '\t') {
			return strings.TrimSpace(entry[:i]), entry[i:]
		}
	}
	return strings.TrimSpace(entry), ""
}

// rowOwner returns the dnsweaver instance a row's comment names, or "" when the
// row has no dnsweaver comment.
func rowOwner(entry string) string {
	_, comment := splitRowComment(entry)
	owner, _ := ownedfile.OwnerFromLine(comment, "#")
	return owner
}

// markedRow appends the ownership comment for owner to a row.
func markedRow(row, owner string) string {
	return row + " " + ownedfile.HeaderLine("#", owner)
}
