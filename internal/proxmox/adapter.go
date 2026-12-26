package proxmox

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"github.com/maxfield-allison/dnsweaver/pkg/workload"
)

const (
	resourceTypeLXC  = "lxc"
	resourceTypeQEMU = "qemu"
	tagLabelValue    = "true"

	stateRunning = "running"

	// StateFilterAll disables state filtering so every guest is listed,
	// whatever its status.
	StateFilterAll = "all"
)

// Metadata/log field keys shared between logging and the toWorkload metadata map.
const (
	metaKeyNode   = "node"
	metaKeyVMID   = "vmid"
	metaKeyTags   = "tags"
	metaKeyStatus = "status"
	metaKeyPool   = "pool"
	metaKeyIP     = "ip"
	metaKeyIP6    = "ip6"
)

// IPVersion selects which address families the Proxmox source resolves.
type IPVersion string

const (
	// IPVersionIPv4 resolves IPv4 only and emits A records. This is the
	// default and preserves historical behavior.
	IPVersionIPv4 IPVersion = "ipv4"

	// IPVersionIPv6 resolves IPv6 only and emits AAAA records.
	IPVersionIPv6 IPVersion = "ipv6"

	// IPVersionDual resolves both families, emitting an A record and an AAAA
	// record for guests that have both.
	IPVersionDual IPVersion = "dual"
)

// ParseIPVersion parses a string into an IPVersion. Empty input maps to the
// default (IPVersionIPv4). Returns an error for unrecognized values.
func ParseIPVersion(s string) (IPVersion, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", string(IPVersionIPv4), "4", "v4":
		return IPVersionIPv4, nil
	case string(IPVersionIPv6), "6", "v6":
		return IPVersionIPv6, nil
	case string(IPVersionDual), "both", "dualstack", "dual-stack":
		return IPVersionDual, nil
	default:
		return "", fmt.Errorf("invalid proxmox ip version %q (must be one of: ipv4, ipv6, dual)", s)
	}
}

// wantsV4 reports whether A records should be produced.
func (v IPVersion) wantsV4() bool {
	return v != IPVersionIPv6
}

// wantsV6 reports whether AAAA records should be produced.
func (v IPVersion) wantsV6() bool {
	return v == IPVersionIPv6 || v == IPVersionDual
}

// AdapterConfig holds filtering options for the WorkloadListerAdapter.
type AdapterConfig struct {
	// NodeFilter restricts listing to a specific Proxmox node name.
	// Empty string means all nodes.
	NodeFilter string

	// TagFilter restricts listing to resources that have at least one tag
	// with the given prefix (e.g., "dnsweaver"). Matching is case-sensitive.
	// Empty string means all resources regardless of tags.
	TagFilter string

	// StateFilter restricts listing to resources in the given state.
	// Typical values: "running", "stopped". Defaults to "running" if empty.
	// StateFilterAll ("all", case-insensitive) lists every guest regardless of
	// status. A guest that is not running resolves its address from static
	// configuration only (LXC netN ip=, QEMU cloud-init ipconfigN ip=); a
	// guest without one is skipped.
	StateFilter string

	// InterfacePreference selects a specific guest interface name to use for IP resolution.
	// Empty string means no preference and the adapter will use the allow-list below.
	InterfacePreference string

	// AllowedInterfaces is a list of interface names that are allowed for IP resolution.
	// If provided, the resolver will only consider those interfaces in order.
	AllowedInterfaces []string

	// IPVersion selects which address families to resolve.
	// Defaults to IPVersionIPv4 if empty.
	IPVersion IPVersion
}

// WorkloadListerAdapter wraps a Proxmox Client to implement the workload.Lister interface.
// It fetches VMs and LXC containers from the Proxmox cluster, applies configured
// filters, resolves IP addresses, and converts each resource to a platform-agnostic
// workload.Workload.
type WorkloadListerAdapter struct {
	client *Client
	cfg    AdapterConfig
	logger *slog.Logger
}

// NewWorkloadListerAdapter creates a new adapter that wraps a Proxmox Client.
func NewWorkloadListerAdapter(c *Client, cfg AdapterConfig, logger *slog.Logger) *WorkloadListerAdapter {
	stateFilter := cfg.StateFilter
	if stateFilter == "" {
		stateFilter = stateRunning
	}
	ipVersion := cfg.IPVersion
	if ipVersion == "" {
		ipVersion = IPVersionIPv4
	}
	return &WorkloadListerAdapter{
		client: c,
		cfg: AdapterConfig{
			NodeFilter:          cfg.NodeFilter,
			TagFilter:           cfg.TagFilter,
			StateFilter:         stateFilter,
			InterfacePreference: cfg.InterfacePreference,
			AllowedInterfaces:   cfg.AllowedInterfaces,
			IPVersion:           ipVersion,
		},
		logger: logger,
	}
}

// ListWorkloads returns Proxmox VMs and LXC containers as platform-agnostic workloads.
// Applies node, tag, and state filters. Resolves IP addresses via LXC config parsing
// or the qemu-guest-agent. A guest whose addresses cannot be read this cycle,
// such as a running VM with an absent agent and an incomplete static fallback,
// is returned with AddressesUnavailable set, so the reconciler holds that
// guest's names and continues cleanup for everything else.
func (a *WorkloadListerAdapter) ListWorkloads(ctx context.Context) ([]workload.Workload, error) {
	resources, err := a.client.ListClusterResources(ctx)
	if err != nil {
		return nil, fmt.Errorf("listing proxmox cluster resources: %w", err)
	}

	var result []workload.Workload

	for _, r := range resources {
		if !a.matchesFilters(r) {
			continue
		}

		interfacePreference := parseInterfacePreferenceFromTags(r.Tags, a.cfg.InterfacePreference)
		// Only a running guest has a live address to query. Any other status
		// resolves from static configuration alone.
		staticOnly := r.Status != stateRunning
		ips, err := ResolveIPs(ctx, a.client, r, a.logger, ResolveOptions{
			InterfacePreference: interfacePreference,
			AllowedInterfaces:   a.cfg.AllowedInterfaces,
			WantV6:              a.cfg.IPVersion.wantsV6(),
			SkipV4:              !a.cfg.IPVersion.wantsV4(),
			StaticOnly:          staticOnly,
		})
		if err != nil {
			var absentAgent *ErrAgentNotRunning
			var configErr *vmConfigReadError
			// A config denial for a stopped VM remains a hard error. For a running
			// VM, it means the absent agent's optional fallback is unavailable.
			fallbackUnavailable := errors.As(err, &absentAgent)
			configUnavailable := errors.As(err, &configErr) && (!staticOnly || !isPermissionDenied(err))
			if ctx.Err() != nil || (!fallbackUnavailable && !configUnavailable) {
				return nil, fmt.Errorf("resolving IP for proxmox resource %s/%d: %w", r.Node, r.VMID, err)
			}
			a.logger.Warn("proxmox guest addresses unavailable; keeping its existing records",
				slog.String(metaKeyNode, r.Node),
				slog.Int(metaKeyVMID, r.VMID),
				slog.String("name", r.Name),
				slog.String(metaKeyStatus, r.Status),
				slog.String("reason", unavailableReason(err)),
			)
			held := toWorkload(r, ResolvedIPs{}, a.cfg.IPVersion)
			held.AddressesUnavailable = true
			result = append(result, held)
			continue
		}

		if staticOnly && ips.IsEmpty() {
			a.logger.Debug("proxmox guest is not running and has no static IP in its configuration; it will be skipped",
				slog.String(metaKeyNode, r.Node),
				slog.Int(metaKeyVMID, r.VMID),
				slog.String("name", r.Name),
				slog.String(metaKeyStatus, r.Status),
			)
		}

		w := toWorkload(r, ips, a.cfg.IPVersion)
		result = append(result, w)
	}

	return result, nil
}

// Platform returns PlatformProxmox, identifying this adapter as a Proxmox source.
func (a *WorkloadListerAdapter) Platform() workload.Platform {
	return workload.PlatformProxmox
}

// matchesFilters returns true if the given resource passes all configured filters.
func (a *WorkloadListerAdapter) matchesFilters(r ClusterResource) bool {
	// A template is a disk image to clone, not a guest. It is always stopped, so
	// a state filter that admits stopped guests would otherwise publish it.
	if bool(r.Template) {
		return false
	}
	if !a.matchesState(r) {
		return false
	}
	if a.cfg.NodeFilter != "" && r.Node != a.cfg.NodeFilter {
		return false
	}
	if a.cfg.TagFilter != "" && !hasTagWithPrefix(r.Tags, a.cfg.TagFilter) {
		return false
	}
	return true
}

// matchesState reports whether the resource's status passes the state filter.
func (a *WorkloadListerAdapter) matchesState(r ClusterResource) bool {
	if a.cfg.StateFilter == "" || strings.EqualFold(a.cfg.StateFilter, StateFilterAll) {
		return true
	}
	return r.Status == a.cfg.StateFilter
}

// toWorkload converts a ClusterResource and its resolved addresses into a
// platform-agnostic Workload. Only the families selected by ipVersion are
// recorded, so an IPv4-only deployment never sees an ip6 key.
func toWorkload(r ClusterResource, ips ResolvedIPs, ipVersion IPVersion) workload.Workload {
	kind := workload.KindVM
	if r.Type == resourceTypeLXC {
		kind = workload.KindLXC
	}

	meta := map[string]string{
		metaKeyNode:   r.Node,
		metaKeyVMID:   fmt.Sprintf("%d", r.VMID),
		metaKeyTags:   r.Tags,
		metaKeyStatus: r.Status,
	}
	if r.Pool != "" {
		meta[metaKeyPool] = r.Pool
	}
	if ipVersion.wantsV4() && ips.V4 != "" {
		meta[metaKeyIP] = ips.V4
	}
	if ipVersion.wantsV6() && ips.V6 != "" {
		meta[metaKeyIP6] = ips.V6
	}

	// Parse PVE tags into workload labels so sources can act on them.
	// Proxmox tags are semicolon-delimited. We expose them as
	// "proxmox.tag/<tagvalue>" = "true" labels.
	labels := parseTags(r.Tags)

	// Expose the PVE resource pool as a label so provider label selectors can
	// route by pool — the closest thing PVE has to a tenant boundary.
	if r.Pool != "" {
		labels["proxmox.pool/"+r.Pool] = tagLabelValue
	}

	return workload.Workload{
		ID:       fmt.Sprintf("%s/%d", r.Node, r.VMID),
		Name:     r.Name,
		Labels:   labels,
		Platform: workload.PlatformProxmox,
		Kind:     kind,
		Metadata: meta,
	}
}

// hasTagWithPrefix returns true if the semicolon-delimited tags string contains
// at least one tag that starts with the given prefix.
func hasTagWithPrefix(tags, prefix string) bool {
	if tags == "" {
		return false
	}
	for _, tag := range strings.Split(tags, ";") {
		tag = strings.TrimSpace(tag)
		if strings.HasPrefix(tag, prefix) {
			return true
		}
	}
	return false
}

// parseTags converts a semicolon-delimited PVE tags string into a labels map.
// Each tag becomes a "proxmox.tag/<value>" = "true" entry.
func parseTags(tags string) map[string]string {
	labels := make(map[string]string)
	if tags == "" {
		return labels
	}
	for _, tag := range strings.Split(tags, ";") {
		tag = strings.TrimSpace(tag)
		if tag == "" {
			continue
		}
		labels["proxmox.tag/"+tag] = tagLabelValue
	}
	return labels
}

// unavailableReason names why a guest's addresses could not be read without
// echoing the upstream error text, which can carry part of a response body.
func unavailableReason(err error) string {
	var absentAgent *ErrAgentNotRunning
	var configErr *vmConfigReadError
	switch {
	case errors.As(err, &configErr) && isPermissionDenied(err):
		return "config read denied"
	case errors.As(err, &configErr):
		return "config read failed"
	case errors.As(err, &absentAgent):
		return "guest agent absent and static config incomplete"
	default:
		return "addresses unavailable"
	}
}
