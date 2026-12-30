package settings

import "strings"

// envPrefix starts every dnsweaver environment variable.
const envPrefix = "DNSWEAVER_"

// catalog holds every Spec in declaration order. define fills it while the
// package variables below initialize.
var catalog []*Spec

func define(s Spec) *Spec {
	spec := &s
	catalog = append(catalog, spec)
	return spec
}

// All returns every cataloged setting in declaration order.
func All() []*Spec {
	out := make([]*Spec, len(catalog))
	copy(out, catalog)
	return out
}

// Match finds the setting that an environment variable name belongs to. For a
// per-instance setting it also returns the instance prefix, including the
// trailing underscore (for example "DNSWEAVER_INTERNAL_DNS_"). A fixed global
// name always wins over a per-instance suffix, so DNSWEAVER_INCUS_TLS_SKIP_VERIFY
// is the global setting, not an instance called INCUS.
func Match(variable string) (spec *Spec, prefix string, ok bool) {
	for _, s := range catalog {
		if s.Scope == ScopeGlobal && s.Name == variable {
			return s, "", true
		}
	}
	if !strings.HasPrefix(variable, envPrefix) {
		return nil, "", false
	}
	var best *Spec
	for _, s := range catalog {
		if s.Scope != ScopeInstance {
			continue
		}
		suffix := "_" + s.Name
		if !strings.HasSuffix(variable, suffix) || len(variable) <= len(envPrefix)+len(suffix) {
			continue
		}
		if best == nil || len(s.Name) > len(best.Name) {
			best = s
		}
	}
	if best == nil {
		return nil, "", false
	}
	return best, variable[:len(variable)-len(best.Name)], true
}

// spellTrue is the one spelling every 3.x reading accepts as true.
const spellTrue = "true"

// Readings. Each helper is one historical 3.x rule; a setting names the one it
// used. They are functions so no caller can change a shared slice.

// fourZeroTrue is the set of spellings 4.0 reads as true; several 3.x readings
// accept the same set.
func fourZeroTrue() []string { return []string{spellTrue, "1", "yes", "on"} }

// readingLikeFour0 is the 4.0 spelling table with an error for anything else.
// Settings that 3.x already read this way never produce a finding.
func readingLikeFour0() Reading {
	return Reading{
		True:  fourZeroTrue(),
		False: []string{"false", "0", "no", "off"},
		Trim:  true,
		Other: FallbackError,
	}
}

// readingKeepDefault is the reading of the global settings: the 4.0 spellings,
// and a typo silently keeps the default.
func readingKeepDefault() Reading {
	r := readingLikeFour0()
	r.Other = FallbackDefault
	return r
}

// readingTrueOrOne is the reading of the Technitium and RFC 2136 settings:
// only "true" and "1" are true, whatever else is written is false.
func readingTrueOrOne() Reading {
	return Reading{True: []string{spellTrue, "1"}, Other: FallbackFalse}
}

// Global settings.
var (
	LogCompress = define(Spec{
		Name: "DNSWEAVER_LOG_COMPRESS", Scope: ScopeGlobal, Default: true,
		Description: "Compress rotated log files.",
		Legacy:      readingKeepDefault(),
	})
	DryRun = define(Spec{
		Name: "DNSWEAVER_DRY_RUN", Scope: ScopeGlobal, Default: false,
		Description: "Log the changes dnsweaver would make without writing any DNS record.",
		Legacy:      readingKeepDefault(),
	})
	CleanupOrphans = define(Spec{
		Name: "DNSWEAVER_CLEANUP_ORPHANS", Scope: ScopeGlobal, Default: true,
		Description: "Delete DNS records when their workloads are removed.",
		Legacy:      readingKeepDefault(),
	})
	CleanupOnStop = define(Spec{
		Name: "DNSWEAVER_CLEANUP_ON_STOP", Scope: ScopeGlobal, Default: true,
		Description: "Docker: delete DNS records when a container stops, not only when it is removed.",
		Legacy:      readingKeepDefault(),
	})
	OwnershipTracking = define(Spec{
		Name: "DNSWEAVER_OWNERSHIP_TRACKING", Scope: ScopeGlobal, Default: true,
		Description: "Track record ownership with TXT records.",
		Legacy:      readingKeepDefault(),
	})
	ClaimUntaggedRecords = define(Spec{
		Name: "DNSWEAVER_CLAIM_UNTAGGED_RECORDS", Scope: ScopeGlobal, Default: false,
		Description:   "Transfer matching untagged TXT markers to the configured instance ID.",
		NewInFourZero: true,
	})
	AdoptExisting = define(Spec{
		Name: "DNSWEAVER_ADOPT_EXISTING", Scope: ScopeGlobal, Default: false,
		Description: "Global default for adopting existing DNS records that dnsweaver did not create.",
		Legacy:      readingKeepDefault(),
	})
	K8sWatchIngress = define(Spec{
		Name: "DNSWEAVER_K8S_WATCH_INGRESS", Scope: ScopeGlobal, Default: true,
		Description: "Kubernetes: watch Ingress resources.",
		Legacy:      readingKeepDefault(),
	})
	K8sWatchIngressRoute = define(Spec{
		Name: "DNSWEAVER_K8S_WATCH_INGRESSROUTE", Scope: ScopeGlobal, Default: true,
		Description: "Kubernetes: watch Traefik IngressRoute resources.",
		Legacy:      readingKeepDefault(),
	})
	K8sWatchHTTPRoute = define(Spec{
		Name: "DNSWEAVER_K8S_WATCH_HTTPROUTE", Scope: ScopeGlobal, Default: true,
		Description: "Kubernetes: watch Gateway API HTTPRoute resources.",
		Legacy:      readingKeepDefault(),
	})
	K8sWatchServices = define(Spec{
		Name: "DNSWEAVER_K8S_WATCH_SERVICES", Scope: ScopeGlobal, Default: false,
		Description: "Kubernetes: watch Service resources (opt-in, can be noisy).",
		Legacy:      readingKeepDefault(),
	})
	ProxmoxTLSSkipVerify = define(Spec{
		Name: "DNSWEAVER_PROXMOX_TLS_SKIP_VERIFY", Scope: ScopeGlobal, Default: false,
		Description: "Proxmox VE: skip TLS certificate verification. Prefer a CA file.",
		Legacy:      readingKeepDefault(),
	})
	ProxmoxVerifyTLS = define(Spec{
		Name: "DNSWEAVER_PROXMOX_VERIFY_TLS", Scope: ScopeGlobal, Default: true,
		Description: "Deprecated, inverted alias of DNSWEAVER_PROXMOX_TLS_SKIP_VERIFY: false skips verification.",
		Legacy:      readingKeepDefault(),
	})
	IncusAllProjects = define(Spec{
		Name: "DNSWEAVER_INCUS_ALL_PROJECTS", Scope: ScopeGlobal, Default: false,
		Description: "Incus: watch every project.",
		Legacy:      readingKeepDefault(),
	})
	IncusTLSSkipVerify = define(Spec{
		Name: "DNSWEAVER_INCUS_TLS_SKIP_VERIFY", Scope: ScopeGlobal, Default: false,
		Description: "Incus: skip TLS certificate verification. Prefer a CA file or a pinned fingerprint.",
		Legacy:      readingKeepDefault(),
	})
	HealthAllowNetwork = define(Spec{
		Name: "DNSWEAVER_HEALTH_ALLOW_NETWORK", Scope: ScopeGlobal, Default: false,
		Description: "Allow the management listener to bind a non-loopback address.",
		Legacy:      readingLikeFour0(),
	})
	ValidateOnly = define(Spec{
		Name: "DNSWEAVER_VALIDATE_ONLY", Scope: ScopeGlobal, Default: false,
		Description: "Validate the configuration and exit instead of running.",
		Legacy:      Reading{True: []string{"1", spellTrue, "yes"}, Other: FallbackFalse},
	})
)

// RequireSelection was introduced in 4.0 and has no 3.x migration rule.
var RequireSelection = &Spec{
	Name: "REQUIRE_SELECTION", Scope: ScopeInstance,
	Description: "Require workloads to explicitly select this provider instance.",
}

// Per-instance settings, read as DNSWEAVER_{NAME}_{KEY}.
var (
	InstanceAdoptExisting = define(Spec{
		Name: "ADOPT_EXISTING", Scope: ScopeInstance,
		DefaultNote: "`DNSWEAVER_ADOPT_EXISTING`",
		Description: "Adopt existing DNS records for this provider instance; overrides the global setting.",
		Legacy:      readingLikeFour0(),
	})
	AdoptExistingAllowOverrides = define(Spec{
		Name: "ADOPT_EXISTING_ALLOW_OVERRIDES", Scope: ScopeInstance, Default: false,
		Description: "Let workload labels turn adoption on for this provider instance.",
		Legacy:      readingLikeFour0(),
	})
	UpgradeWritersPaused = define(Spec{
		Name: "UPGRADE_WRITERS_PAUSED", Scope: ScopeInstance, AppliesTo: "pihole, adguard",
		Description:   "Attest that all other writers are paused during this provider's upgrade.",
		NewInFourZero: true,
	})
	TLSSkipVerify = define(Spec{
		Name: "TLS_SKIP_VERIFY", Scope: ScopeInstance, Default: false,
		Description: "Skip TLS certificate verification for this provider. Prefer a CA file.",
		Legacy:      readingLikeFour0(),
	})
	InsecureSkipVerify = define(Spec{
		Name: "INSECURE_SKIP_VERIFY", Scope: ScopeInstance, Default: false,
		Description: "Deprecated alias of TLS_SKIP_VERIFY.",
		Legacy:      readingLikeFour0(),
	})
	Proxied = define(Spec{
		Name: "PROXIED", Scope: ScopeInstance, AppliesTo: "cloudflare", Default: true,
		Description: "Cloudflare: proxy new records through Cloudflare.",
		Legacy: Reading{
			True:  fourZeroTrue(),
			Trim:  true,
			Other: FallbackFalse,
		},
	})
	AutoHTTPSRecords = define(Spec{
		Name: "AUTO_HTTPS_RECORDS", Scope: ScopeInstance, AppliesTo: "technitium", Default: true,
		Description: "Technitium: create a companion HTTPS record next to each address record.",
		Legacy:      readingTrueOrOne(),
	})
	DNSUpdateAutoProvision = define(Spec{
		Name: "DNSUPDATE_AUTOPROVISION", Scope: ScopeInstance, AppliesTo: "powerdns, technitium", Default: true,
		Description:   "PowerDNS and Technitium: create the TSIG key and the zone's update settings through the HTTP API.",
		NewInFourZero: true,
	})
	// USE_TLS was added by downstream builds. No stock 3.x setting
	// should be rewritten when an operator upgrades from such a build.
	UseTLS = define(Spec{
		Name: "USE_TLS", Scope: ScopeInstance, AppliesTo: "rfc2136", Default: false,
		Description: "RFC 2136 compatibility switch for DNS over TLS. Prefer TRANSPORT=tls.",
		Legacy:      readingLikeFour0(),
	})
	UseTCP = define(Spec{
		Name: "USE_TCP", Scope: ScopeInstance, AppliesTo: "rfc2136", Default: false,
		Description: "RFC 2136: send updates over TCP instead of UDP.",
		Legacy:      readingTrueOrOne(),
	})
	SSHStrictHostKeyChecking = define(Spec{
		Name: "SSH_STRICT_HOST_KEY_CHECKING", Scope: ScopeInstance, AppliesTo: "dnsmasq", Default: true,
		Description: "Require a known-hosts file for dnsmasq SSH connections",
		Legacy: Reading{
			True:  []string{spellTrue},
			False: []string{"false"},
			Trim:  true,
			Other: FallbackDefault,
		},
	})
)

// Library settings: read only by the public pkg/* loaders.
var (
	LibrarySSHStrictHostKeyChecking = define(Spec{
		Name: "STRICT_HOST_KEY_CHECKING", Scope: ScopeLibrary, Default: false,
		Description: "pkg/sshutil: verify the SSH host key. dnsweaver itself does not read this variable.",
		Legacy:      Reading{True: []string{spellTrue}, Other: FallbackFalse},
	})
)
