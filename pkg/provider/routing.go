package provider

import (
	"fmt"
	"slices"

	"github.com/maxfield-allison/dnsweaver/internal/matcher"
)

// RoutingRule is the part of an instance needed to evaluate one source claim.
// It carries no provider client or credentials.
type RoutingRule struct {
	Name             string
	Matcher          *matcher.DomainMatcher
	MetadataFilters  map[string][]string
	RequireSelection bool
}

// RoutingRule compiles the same domain patterns used at startup, without
// instantiating the provider or resolving a dynamic target.
func (cfg ProviderInstanceConfig) RoutingRule() (RoutingRule, error) {
	m, err := matcher.NewDomainMatcher(matcher.DomainMatcherConfig{
		Includes: cfg.GetIncludes(), Excludes: cfg.GetExcludes(), UseRegex: cfg.UseRegex(),
	})
	if err != nil {
		return RoutingRule{}, fmt.Errorf("creating domain matcher for %s: %w", cfg.Name, err)
	}
	return RoutingRule{cfg.Name, m, cfg.MetadataFilters, cfg.RequireSelection}, nil
}

// RoutingRule returns the instance's active filters.
func (pi *ProviderInstance) RoutingRule() RoutingRule {
	return RoutingRule{pi.Name(), pi.Matcher, pi.MetadataFilters, pi.RequireSelection}
}

// RouteReason identifies the first decisive rule in configuration order.
type RouteReason string

const (
	RouteEligible          RouteReason = "eligible"
	RouteExcluded          RouteReason = "excluded_domain"
	RouteOutsideDomain     RouteReason = "outside_domain"
	RouteMetadataMismatch  RouteReason = "metadata_mismatch"
	RouteNotSelected       RouteReason = "not_selected"
	RouteSelectionRequired RouteReason = "selection_required"
)

// EvaluateRoutes returns one reason per rule in input order. An unknown
// instance invalidates the whole selection, even with a record override.
// A nil selection means the workload supplied no selector.
func EvaluateRoutes(rules []RoutingRule, hostname string, metadata map[string]string, selected []string, override string) ([]RouteReason, error) {
	exists := func(name string) bool {
		return slices.ContainsFunc(rules, func(rule RoutingRule) bool { return rule.Name == name })
	}
	for _, name := range selected {
		if !exists(name) {
			return nil, fmt.Errorf("selected provider %q not found", name)
		}
	}
	if override != "" && !exists(override) {
		return nil, fmt.Errorf("explicit provider %q not found", override)
	}
	reasons := make([]RouteReason, len(rules))
	for i, rule := range rules {
		included, excluded := rule.Matcher.MatchDomain(hostname)
		switch {
		case excluded:
			reasons[i] = RouteExcluded
		case !included:
			reasons[i] = RouteOutsideDomain
		case !matchesMetadataFilters(metadata, rule.MetadataFilters):
			reasons[i] = RouteMetadataMismatch
		case override != "":
			if override == rule.Name {
				reasons[i] = RouteEligible
			} else {
				reasons[i] = RouteNotSelected
			}
		case selected != nil:
			if slices.Contains(selected, rule.Name) {
				reasons[i] = RouteEligible
			} else {
				reasons[i] = RouteNotSelected
			}
		case rule.RequireSelection:
			reasons[i] = RouteSelectionRequired
		default:
			reasons[i] = RouteEligible
		}
	}
	return reasons, nil
}
