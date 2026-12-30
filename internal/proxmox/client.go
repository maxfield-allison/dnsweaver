// Package proxmox provides a client for interacting with the Proxmox VE REST API.
//
// The client authenticates using PVE API tokens (the recommended method for
// automation) and supports listing QEMU/KVM virtual machines and LXC containers
// across a Proxmox cluster or standalone node.
//
// Authentication uses the API token header format:
//
//	Authorization: PVEAPIToken=<tokenid>=<secret>
//
// where tokenid is in the form USER@REALM!TOKENNAME (e.g., "root@pam!dnsweaver").
//
// Example usage:
//
//	client, err := proxmox.NewClient(proxmox.ClientConfig{
//	    BaseURL:     "https://pve.example.com:8006",
//	    TokenID:     "root@pam!dnsweaver",
//	    TokenSecret: "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx",
//	})
//	if err != nil {
//	    log.Fatal(err)
//	}
//
//	resources, err := client.ListClusterResources(ctx)
package proxmox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/maxfield-allison/dnsweaver/pkg/httputil"
)

// ClientConfig holds configuration for the Proxmox API client.
type ClientConfig struct {
	// BaseURL is the Proxmox API base URL (e.g., "https://pve.example.com:8006").
	// Must not have a trailing slash.
	BaseURL string

	// TokenID is the API token identifier in USER@REALM!TOKENNAME format.
	// Example: "root@pam!dnsweaver"
	TokenID string

	// TokenSecret is the API token secret (UUID format).
	TokenSecret string

	// TLS configures optional overrides such as a custom CA or mTLS.
	// When nil, the client verifies certificates using the system roots.
	TLS *httputil.TLSConfig

	// HTTPTimeout is the HTTP client timeout. Defaults to 15 seconds if zero.
	HTTPTimeout time.Duration

	// Logger is the slog logger. Defaults to slog.Default() if nil.
	Logger *slog.Logger
}

// Client is a Proxmox VE API client.
type Client struct {
	baseURL     string
	tokenHeader string
	http        *http.Client
	logger      *slog.Logger
}

// NewClient creates a new Proxmox API client from the given config.
// Returns an error if required fields are missing.
func NewClient(cfg ClientConfig) (*Client, error) {
	if cfg.BaseURL == "" {
		return nil, fmt.Errorf("proxmox: BaseURL is required")
	}
	if cfg.TokenID == "" {
		return nil, fmt.Errorf("proxmox: TokenID is required")
	}
	if cfg.TokenSecret == "" {
		return nil, fmt.Errorf("proxmox: TokenSecret is required")
	}

	timeout := cfg.HTTPTimeout
	if timeout == 0 {
		timeout = 15 * time.Second
	}

	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	httpClient := httputil.NewClient(&httputil.ClientConfig{
		Timeout:   timeout,
		TLS:       cfg.TLS,
		UserAgent: httputil.DefaultUserAgent,
		Logger:    logger,
	})

	return &Client{
		baseURL:     cfg.BaseURL,
		tokenHeader: "PVEAPIToken=" + cfg.TokenID + "=" + cfg.TokenSecret,
		http:        httpClient,
		logger:      logger,
	}, nil
}

// ClusterResource represents a single entry from the PVE cluster resources API.
// This covers both QEMU VMs and LXC containers.
type ClusterResource struct {
	// VMID is the unique VM/container ID within the cluster.
	VMID int `json:"vmid"`

	// Name is the human-readable name of the VM or container.
	Name string `json:"name"`

	// Node is the Proxmox node that hosts this VM/container.
	Node string `json:"node"`

	// Type is "qemu" for VMs or "lxc" for containers.
	Type string `json:"type"`

	// Status is the current state (e.g., "running", "stopped").
	Status string `json:"status"`

	// Tags is the semicolon-delimited list of tags assigned to the resource.
	// Example: "dns;web;production"
	Tags string `json:"tags"`

	// Pool is the PVE resource pool the VM/container belongs to, or empty if
	// it is not pooled. Populated by /cluster/resources when the token holds
	// Pool.Audit (which dnsweaver already requires).
	Pool string `json:"pool"`

	// Template is set for a VM or container that is a template. PVE reports it
	// as 1 on templates and omits it elsewhere.
	Template pveFlag `json:"template"`
}

// pveFlag is a PVE boolean, which the API sends as 0 or 1 and some versions
// send as true or false. An absent or unrecognized value reads as false.
type pveFlag bool

// UnmarshalJSON accepts 0, 1, true, false and their quoted forms.
func (f *pveFlag) UnmarshalJSON(data []byte) error {
	switch strings.Trim(string(data), `"`) {
	case "1", "true":
		*f = true
	default:
		*f = false
	}
	return nil
}

// LXCConfig holds the parsed configuration of a single LXC container.
// Only fields relevant to IP resolution are populated.
type LXCConfig struct {
	// Nets holds every netN interface definition keyed by its config key
	// ("net0", "net1", ...). Values are the raw PVE config strings, e.g.
	// "name=eth0,bridge=vmbr0,hwaddr=AA:BB:CC:DD:EE:FF,ip=192.0.2.50/24,ip6=auto".
	Nets map[string]string
}

// lxcNetKeyPattern matches PVE LXC network config keys ("net0" ... "netN").
var lxcNetKeyPattern = regexp.MustCompile(`^net(\d+)$`)

// UnmarshalJSON collects every netN key from the raw LXC config object.
// PVE exposes each interface as its own top-level key, so a fixed struct field
// can only ever see net0; containers with additional NICs need the whole set.
func (c *LXCConfig) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}

	c.Nets = make(map[string]string)
	for key, value := range raw {
		if !lxcNetKeyPattern.MatchString(key) {
			continue
		}
		var s string
		if err := json.Unmarshal(value, &s); err != nil {
			// A netN key that is not a string is malformed; skip it rather
			// than failing the whole config fetch for one bad interface.
			continue
		}
		c.Nets[key] = s
	}
	return nil
}

// SortedNetKeys returns the netN keys in numeric order (net0, net1, ... net10),
// so interface iteration is deterministic rather than map-random.
func (c *LXCConfig) SortedNetKeys() []string {
	keys := make([]string, 0, len(c.Nets))
	for k := range c.Nets {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		return lxcNetIndex(keys[i]) < lxcNetIndex(keys[j])
	})
	return keys
}

// lxcNetIndex extracts the numeric suffix of a netN key for ordering.
func lxcNetIndex(key string) int {
	m := lxcNetKeyPattern.FindStringSubmatch(key)
	if m == nil {
		return -1
	}
	n, err := strconv.Atoi(m[1])
	if err != nil {
		return -1
	}
	return n
}

// VMConfig holds the parsed configuration of a single QEMU VM. Only fields
// relevant to static IP resolution are populated.
type VMConfig struct {
	// IPConfigs holds every cloud-init ipconfigN entry keyed by its config key
	// ("ipconfig0", "ipconfig1", ...). Values are the raw PVE config strings,
	// e.g. "ip=192.0.2.50/24,gw=192.0.2.1,ip6=auto".
	IPConfigs map[string]string
}

// vmIPConfigKeyPattern matches PVE QEMU cloud-init keys ("ipconfig0" ... "ipconfigN").
var vmIPConfigKeyPattern = regexp.MustCompile(`^ipconfig(\d+)$`)

// UnmarshalJSON collects every ipconfigN key from the raw QEMU config object.
func (c *VMConfig) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}

	c.IPConfigs = make(map[string]string)
	for key, value := range raw {
		if !vmIPConfigKeyPattern.MatchString(key) {
			continue
		}
		var s string
		if err := json.Unmarshal(value, &s); err != nil {
			// Skip a malformed entry rather than failing the whole fetch.
			continue
		}
		c.IPConfigs[key] = s
	}
	return nil
}

// SortedIPConfigKeys returns the ipconfigN keys in numeric order so interface
// iteration is deterministic rather than map-random.
func (c *VMConfig) SortedIPConfigKeys() []string {
	keys := make([]string, 0, len(c.IPConfigs))
	for k := range c.IPConfigs {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		return vmIPConfigIndex(keys[i]) < vmIPConfigIndex(keys[j])
	})
	return keys
}

// vmIPConfigIndex extracts the numeric suffix of an ipconfigN key for ordering.
func vmIPConfigIndex(key string) int {
	m := vmIPConfigKeyPattern.FindStringSubmatch(key)
	if m == nil {
		return -1
	}
	n, err := strconv.Atoi(m[1])
	if err != nil {
		return -1
	}
	return n
}

// LXCInterface represents a single entry from the LXC interfaces API
// (/nodes/{node}/lxc/{vmid}/interfaces).
//
// Unlike the QEMU guest agent, this endpoint reads the container's live
// network namespace via `ip --json a`, so it reports DHCP-assigned addresses
// that never appear in the container config. It requires only VM.Audit.
type LXCInterface struct {
	// Name is the interface name inside the container (e.g., "eth0").
	Name string `json:"name"`

	// HardwareAddress is the interface MAC address.
	HardwareAddress string `json:"hardware-address"`

	// Inet is the legacy single IPv4 address in CIDR form ("10.0.0.5/24").
	// Retained for PVE versions that predate the ip-addresses array.
	Inet string `json:"inet"`

	// Inet6 is the legacy single IPv6 address in CIDR form.
	Inet6 string `json:"inet6"`

	// IPAddresses is the modern per-address list. Note that PVE populates
	// ip-address-type from `ip --json a`, so the family strings here are
	// "inet"/"inet6" rather than the "ipv4"/"ipv6" the QEMU guest agent uses.
	IPAddresses []AgentIPAddress `json:"ip-addresses"`
}

// AgentNetworkInterface represents a single network interface from
// the qemu-guest-agent network-get-interfaces response.
type AgentNetworkInterface struct {
	// Name is the interface name (e.g., "eth0").
	Name string `json:"name"`

	// IPAddresses contains the IP addresses assigned to this interface.
	IPAddresses []AgentIPAddress `json:"ip-addresses"`
}

// AgentIPAddress represents a single IP address from the guest agent response.
type AgentIPAddress struct {
	// IPAddressType is "ipv4" or "ipv6".
	IPAddressType string `json:"ip-address-type"`

	// IPAddress is the IP address string (without prefix length).
	IPAddress string `json:"ip-address"`
}

// ListClusterResources returns all QEMU VMs and LXC containers in the cluster.
// Works on both standalone nodes and full cluster configurations. It fails
// when a guest is missing its node or runtime status.
func (c *Client) ListClusterResources(ctx context.Context) ([]ClusterResource, error) {
	return c.listClusterResources(ctx, "")
}

// listClusterResources checks runtime status only for guests in the node scope.
func (c *Client) listClusterResources(ctx context.Context, node string) ([]ClusterResource, error) {
	var result struct {
		Data []*ClusterResource `json:"data"`
	}

	if err := c.get(ctx, "/api2/json/cluster/resources?type=vm", &result); err != nil {
		return nil, fmt.Errorf("listing cluster resources: %w", err)
	}

	if result.Data == nil {
		return nil, fmt.Errorf("listing cluster resources: expected a data array")
	}

	resources := make([]ClusterResource, 0, len(result.Data))
	for i, resource := range result.Data {
		if resource == nil {
			return nil, fmt.Errorf("listing cluster resources: null resource at index %d", i)
		}
		if strings.TrimSpace(resource.Node) == "" {
			return nil, fmt.Errorf("listing cluster resources: node unavailable for guest %d", resource.VMID)
		}
		if node != "" && resource.Node != node {
			continue
		}
		// PVE emits "unknown" before it has guest telemetry. That row can
		// also lack the name and template data used by discovery.
		status := strings.TrimSpace(resource.Status)
		if status == "" || strings.EqualFold(status, "unknown") {
			return nil, fmt.Errorf("listing cluster resources: runtime status unavailable for guest %d on node %q", resource.VMID, resource.Node)
		}
		resources = append(resources, *resource)
	}
	return resources, nil
}

// GetLXCConfig returns the configuration of an LXC container.
// node is the Proxmox node name, vmid is the container ID.
func (c *Client) GetLXCConfig(ctx context.Context, node string, vmid int) (*LXCConfig, error) {
	var result struct {
		Data *LXCConfig `json:"data"`
	}

	path := fmt.Sprintf("/api2/json/nodes/%s/lxc/%d/config", node, vmid)
	if err := c.get(ctx, path, &result); err != nil {
		return nil, fmt.Errorf("getting LXC config for %s/%d: %w", node, vmid, err)
	}

	if result.Data == nil {
		return nil, fmt.Errorf("getting LXC config for %s/%d: expected a data object", node, vmid)
	}

	return result.Data, nil
}

// GetVMConfig returns the configuration of a QEMU VM, including its cloud-init
// ipconfigN entries. It needs only VM.Audit, like GetLXCConfig.
func (c *Client) GetVMConfig(ctx context.Context, node string, vmid int) (*VMConfig, error) {
	var result struct {
		Data *VMConfig `json:"data"`
	}

	path := fmt.Sprintf("/api2/json/nodes/%s/qemu/%d/config", node, vmid)
	if err := c.get(ctx, path, &result); err != nil {
		return nil, fmt.Errorf("getting VM config for %s/%d: %w", node, vmid, err)
	}

	if result.Data == nil {
		return nil, fmt.Errorf("getting VM config for %s/%d: expected a data object", node, vmid)
	}

	return result.Data, nil
}

// GetLXCInterfaces returns the live network interfaces of a running LXC
// container from /nodes/{node}/lxc/{vmid}/interfaces.
//
// This is the only way to learn the address of a DHCP-configured container:
// the container config records "ip=dhcp" with no address, while this endpoint
// inspects the running network namespace. It needs only VM.Audit, the same
// privilege already required to list resources.
//
// PVE returns a null payload (not an error) when the container is not running,
// because the lookup starts by resolving the container PID. A null payload
// yields a nil slice and a nil error. An explicit empty array yields a non-nil
// empty slice.
func (c *Client) GetLXCInterfaces(ctx context.Context, node string, vmid int) ([]LXCInterface, error) {
	var result struct {
		Data []LXCInterface `json:"data"`
	}

	path := fmt.Sprintf("/api2/json/nodes/%s/lxc/%d/interfaces", node, vmid)
	if err := c.get(ctx, path, &result); err != nil {
		var apiErr *apiError
		if errors.As(err, &apiErr) && apiErr.status == http.StatusNotImplemented {
			return nil, fmt.Errorf("%w: %w", errLXCInterfacesUnsupported, err)
		}
		return nil, fmt.Errorf("getting LXC interfaces for %s/%d: %w", node, vmid, err)
	}

	return result.Data, nil
}

var errLXCInterfacesUnsupported = errors.New("proxmox live LXC interfaces endpoint is unsupported")

type apiError struct {
	status int
	path   string
	body   string
}

func (e *apiError) Error() string {
	return fmt.Sprintf("proxmox api error: status %d for %s: %s", e.status, e.path, e.body)
}

// GetVMAgentNetworks returns network interface information from the qemu-guest-agent.
// Returns ErrAgentNotRunning if the guest agent is not available.
func (c *Client) GetVMAgentNetworks(ctx context.Context, node string, vmid int) ([]AgentNetworkInterface, error) {
	var result struct {
		Data struct {
			Result []AgentNetworkInterface `json:"result"`
		} `json:"data"`
	}

	path := fmt.Sprintf("/api2/json/nodes/%s/qemu/%d/agent/network-get-interfaces", node, vmid)
	if err := c.get(ctx, path, &result); err != nil {
		return nil, err
	}

	if result.Data.Result == nil {
		return nil, fmt.Errorf("getting guest agent interfaces for %s/%d: expected a data.result array", node, vmid)
	}

	return result.Data.Result, nil
}

// ErrAgentNotRunning is returned when the qemu-guest-agent is not available on a VM.
type ErrAgentNotRunning struct {
	Node string
	VMID int
}

func (e *ErrAgentNotRunning) Error() string {
	return fmt.Sprintf("proxmox: qemu-guest-agent not running on %s/%d", e.Node, e.VMID)
}

// get performs a GET request to the given API path and decodes the JSON response
// into dst. The path must start with "/".
func (c *Client) get(ctx context.Context, path string, dst any) error {
	url := c.baseURL + path

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return fmt.Errorf("creating request: %w", err)
	}

	req.Header.Set("Authorization", c.tokenHeader)
	req.Header.Set("Accept", "application/json")

	c.logger.Debug("proxmox api request", slog.String("path", path))

	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("performing request to %s: %w", path, err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("reading response body from %s: %w", path, err)
	}

	if resp.StatusCode == http.StatusInternalServerError && strings.HasSuffix(path, "/agent/network-get-interfaces") {
		// PVE returns 500 when the guest agent is not running.
		// Disabled agents use a top-level message; stopped agents may use
		// an errors map. Only this optional VM endpoint permits that skip.
		var errResp struct {
			Errors  map[string]string `json:"errors"`
			Message string            `json:"message"`
		}
		if jsonErr := json.Unmarshal(body, &errResp); jsonErr == nil {
			if containsAgentError(errResp.Message) {
				return parseAgentNotRunning(path)
			}
			for _, msg := range errResp.Errors {
				if containsAgentError(msg) {
					return parseAgentNotRunning(path)
				}
			}
		}
	}

	if resp.StatusCode != http.StatusOK {
		return &apiError{status: resp.StatusCode, path: path, body: truncate(string(body), 200)}
	}

	if err := json.Unmarshal(body, dst); err != nil {
		return fmt.Errorf("decoding response from %s: %w", path, err)
	}

	return nil
}

// containsAgentError returns true if the PVE error message indicates the
// guest agent is not running or not enabled.
func containsAgentError(msg string) bool {
	agentErrors := []string{
		"QEMU guest agent is not running",
		"guest agent is not running",
		"No QEMU guest agent",
	}
	for _, e := range agentErrors {
		if len(msg) >= len(e) {
			for i := 0; i <= len(msg)-len(e); i++ {
				if msg[i:i+len(e)] == e {
					return true
				}
			}
		}
	}
	return false
}

// parseAgentNotRunning extracts the guest identity without scanning a slash-
// delimited path with %s (which would consume every remaining path segment).
func parseAgentNotRunning(path string) error {
	parts := strings.Split(strings.TrimPrefix(path, "/api2/json/nodes/"), "/")
	if len(parts) != 5 || parts[0] == "" || parts[1] != "qemu" || parts[3] != "agent" || parts[4] != "network-get-interfaces" {
		return fmt.Errorf("proxmox: guest agent unavailable at %s", path)
	}
	vmid, err := strconv.Atoi(parts[2])
	if err != nil {
		return fmt.Errorf("proxmox: invalid VM ID in agent path: %w", err)
	}
	return &ErrAgentNotRunning{Node: parts[0], VMID: vmid}
}

// truncate returns s truncated to at most n bytes.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
