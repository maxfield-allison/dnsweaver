package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/maxfield-allison/dnsweaver/internal/config"
	"github.com/maxfield-allison/dnsweaver/internal/reconciler"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/source"
	"github.com/maxfield-allison/dnsweaver/sources/traefik"
)

type routeExplanation struct {
	Version   int                 `json:"version"`
	Hostname  string              `json:"hostname"`
	Selection string              `json:"selection"`
	Metadata  string              `json:"metadata"`
	Providers []explainedProvider `json:"providers"`
	Unknown   []string            `json:"unknown"`
}

type explainedProvider struct {
	Name              string               `json:"name"`
	Eligible          bool                 `json:"eligible"`
	Reason            provider.RouteReason `json:"reason"`
	MissingEntrypoint bool                 `json:"missing_entrypoint"`
}

const explainUsage = `Usage: dnsweaver explain [flags] HOSTNAME

Check one claim against the routing rules without connecting to any services.
Omitted selectors model an unlabelled workload. Missing metadata acts as a wildcard.

  --config PATH         YAML configuration (DNSWEAVER_CONFIG takes precedence)
  --label LIST          value of the Docker dnsweaver.instances label
  --annotation LIST     value of the Kubernetes dnsweaver.dev/instances annotation
  --provider NAME       per-record provider override
  --entrypoint NAME     one Traefik entrypoint
  --traefik-defaults     model a router with no declared entrypoints
  --srv                 check an SRV service name
  --json                emit versioned JSON

Exit codes are 0 for an eligible instance, 1 for none and 2 for invalid input.
`

// Never echo flag parse errors or config values. They can include credentials.
func runExplain(args []string, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("explain", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	options := make(map[string]string)
	for _, k := range []string{configFlagName, "label", "annotation", "provider", "entrypoint"} {
		fs.Func(k, "", func(s string) error {
			if _, dup := options[k]; dup || strings.TrimSpace(s) == "" {
				return errors.New("expected one non-empty value")
			}
			options[k] = s
			return nil
		})
	}
	defaults := fs.Bool("traefik-defaults", false, "")
	srv := fs.Bool("srv", false, "")
	structured := fs.Bool("json", false, "")
	err := fs.Parse(args)
	if errors.Is(err, flag.ErrHelp) {
		say(out, "%s", explainUsage)
		return 0
	}
	if err != nil || fs.NArg() != 1 || (*defaults && options["entrypoint"] != "") || strings.Contains(options["entrypoint"], ",") {
		say(errOut, "%s", explainUsage)
		return exitUsage
	}
	name := fs.Arg(0)
	validate := source.ValidateHostname
	if *srv {
		validate = source.ValidateSRVHostname
	}
	if validate(name) != nil {
		say(errOut, "Invalid hostname. Supply one DNS name.\n")
		return exitUsage
	}
	labels, annotations := map[string]string{}, map[string]string{}
	if v := options["label"]; v != "" {
		labels["dnsweaver.instances"] = v
	}
	if v := options["annotation"]; v != "" {
		annotations["dnsweaver.dev/instances"] = v
	}
	selected, err := source.ParseInstances(labels, annotations)
	if err != nil {
		say(errOut, "Invalid or conflicting instance lists. Use the same comma-separated names on both surfaces.\n")
		return exitUsage
	}
	routing, err := config.LoadRouting(options[configFlagName])
	if err != nil {
		var styleErr *config.DomainPatternStyleError
		if errors.As(err, &styleErr) {
			say(errOut, "Cannot load routing rules. %s.\n", styleErr)
			return exitUsage
		}
		say(errOut, "Cannot load routing rules. Check the configuration file, instance names, selection settings and domain patterns.\n")
		return exitUsage
	}

	report := routeExplanation{Version: 1, Hostname: source.NormalizeHostname(name), Selection: "implicit", Metadata: "unspecified", Unknown: []string{"provider_health", "backend_identity", "dns_state", "ownership", "writes"}}
	if selected != nil {
		report.Selection = "workload"
	}
	if options["provider"] != "" {
		report.Selection = "record"
	}
	var entries []string
	if *defaults {
		if !routing.Traefik {
			say(errOut, "Traefik is not a configured source.\n")
			return exitUsage
		}
		entries = routing.DefaultEntryPoints
		report.Metadata = "traefik_defaults"
		if len(entries) > 1 {
			report.Metadata = "traefik_defaults_first"
		}
		if len(entries) == 0 {
			report.Metadata = "wildcard"
		}
	} else if ep := options["entrypoint"]; ep != "" {
		entries = []string{strings.TrimSpace(ep)}
		report.Metadata = "supplied"
	}
	matched, err := report.evaluate(routing.Rules, selected, options["provider"], entries)
	if err != nil {
		say(errOut, "Unknown selected provider. Check the workload list and record override against configured instance names.\n")
		return exitUsage
	}
	if *structured {
		if err := json.NewEncoder(out).Encode(report); err != nil {
			return exitUsage
		}
	} else {
		say(out, "%s  selection=%s  metadata=%s\n", report.Hostname, report.Selection, report.Metadata)
		if report.Metadata == "traefik_defaults_first" {
			say(out, "  The first default entrypoint takes precedence for this name.\n")
		}
		for _, p := range report.Providers {
			suffix := ""
			if p.MissingEntrypoint {
				suffix = " (missing entrypoint matches any value)"
			}
			say(out, "  %s  %s%s\n", p.Name, strings.ReplaceAll(string(p.Reason), "_", " "), suffix)
		}
		say(out, "Offline routing only. Backend identity, health, DNS state, ownership and writes are unknown.\n")
	}
	if !matched {
		return 1
	}
	return 0
}

// Apply the same claim precedence as the live reconciler before matching.
func (r *routeExplanation) evaluate(rules []provider.RoutingRule, selected []string, override string, entries []string) (bool, error) {
	if len(entries) == 0 {
		entries = []string{""}
	}
	r.Providers = make([]explainedProvider, len(rules))
	matched := false
	claims := make(source.Hostnames, len(entries))
	for i, entry := range entries {
		claims[i].Name = r.Hostname
		if entry != "" {
			claims[i].Metadata = map[string]string{traefik.MetadataKeyEntryPoint: entry}
		}
	}
	for _, claim := range reconciler.SelectRoutingClaims(claims) {
		reasons, err := provider.EvaluateRoutes(rules, r.Hostname, claim.Metadata, selected, override)
		if err != nil {
			return false, fmt.Errorf("evaluating routes: %w", err)
		}
		for i, why := range reasons {
			if r.Providers[i].Eligible {
				continue
			}
			eligible := why == provider.RouteEligible
			_, filtered := rules[i].MetadataFilters[traefik.MetadataKeyEntryPoint]
			_, supplied := claim.Metadata[traefik.MetadataKeyEntryPoint]
			r.Providers[i] = explainedProvider{Name: rules[i].Name, Eligible: eligible, Reason: why, MissingEntrypoint: filtered && !supplied && eligible}
			matched = matched || eligible
		}
	}
	return matched, nil
}
