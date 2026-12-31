package provider

import (
	"context"
	"slices"
)

type namesToListKey struct{}

// AlsoList returns a context for one List that has to cover these names too.
// Some backends cannot list a zone and look up the names their ownership claims
// mention. They would miss a record whose claim was just withdrawn, and the
// caller would take it for deleted. A backend that lists the whole zone needs
// no hint.
func AlsoList(ctx context.Context, hostnames ...string) context.Context {
	if len(hostnames) == 0 {
		return ctx
	}
	return context.WithValue(ctx, namesToListKey{}, slices.Clone(hostnames))
}

// NamesToList returns the names given to AlsoList.
func NamesToList(ctx context.Context) []string {
	names, _ := ctx.Value(namesToListKey{}).([]string)
	return names
}
