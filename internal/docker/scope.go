package docker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/moby/moby/api/types/swarm"
	"github.com/moby/moby/api/types/system"
	"github.com/moby/moby/client"
)

// SwarmRole is the role reported by a Docker daemon.
type SwarmRole string

const (
	SwarmInactive SwarmRole = "inactive"
	SwarmWorker   SwarmRole = "worker"
	SwarmManager  SwarmRole = "manager"
)

// DiscoveryScope identifies the workload kinds and endpoint identities selected
// at connection time. Auto discovery verifies this value on every successful read.
// Explicit standalone leaves identities and role unset because it does not read /info.
// Explicit Swarm reports startup identities as supplied, without checking them on scans.
type DiscoveryScope struct {
	ConfiguredMode Mode
	Role           SwarmRole
	DaemonID       string
	NodeID         string
	ClusterID      string
	legacyAuto     bool
}

// DiscoversContainers reports whether the scope includes local containers.
func (s DiscoveryScope) DiscoversContainers() bool {
	return s.ConfiguredMode == ModeStandalone || s.ConfiguredMode == ModeAuto && (!s.legacyAuto || s.Role == SwarmInactive)
}

// DiscoversServices reports whether the scope includes cluster services.
func (s DiscoveryScope) DiscoversServices() bool {
	return s.ConfiguredMode == ModeSwarm || s.ConfiguredMode == ModeAuto && s.Role == SwarmManager
}

var (
	// ErrInvalidDiscoveryScope indicates daemon information could not establish a supported scope.
	ErrInvalidDiscoveryScope = errors.New("invalid Docker discovery scope")
	// ErrDiscoveryScopeChanged indicates auto discovery could not verify the startup scope.
	ErrDiscoveryScopeChanged = errors.New("discovery scope changed for Docker endpoint")
)

// Scope returns the selected startup scope. After a failed scan it still describes
// the original selection, which may be unavailable until the endpoint recovers.
func (c *Client) Scope() DiscoveryScope {
	return c.scope
}

func (s DiscoveryScope) id() string {
	if s.ConfiguredMode != ModeAuto || s.DaemonID == "" {
		return ""
	}
	// Keep this ordering and encoding stable for persisted v1 scope IDs.
	fields := []string{s.DaemonID, string(s.Role), s.NodeID, s.ClusterID,
		strconv.FormatBool(s.DiscoversContainers()), strconv.FormatBool(s.DiscoversServices())}
	encoded, _ := json.Marshal(fields) // A slice of strings always marshals.
	sum := sha256.Sum256(encoded)
	prefix := "v1-"
	if s.legacyAuto {
		prefix = "legacy-v1-"
	}
	return prefix + hex.EncodeToString(sum[:16])
}

func (c *Client) readAutoScope(ctx context.Context) (DiscoveryScope, error) {
	ctx, response := c.observeDiscoveryResponse(ctx)
	result, err := c.docker.Info(ctx, client.InfoOptions{})
	if err != nil {
		return DiscoveryScope{}, c.apiError(ctx, "reading Docker /info in auto mode (allow /info, or select explicit standalone mode for a restricted socket proxy)", response.status(), err)
	}
	if partialErr := response.err(); partialErr != nil {
		return DiscoveryScope{}, fmt.Errorf("reading Docker /info in auto mode: %w", partialErr)
	}
	scope, err := autoScope(result.Info)
	scope.legacyAuto = c.legacyAuto
	return scope, err
}

func autoScope(info system.Info) (DiscoveryScope, error) {
	if strings.TrimSpace(info.ID) == "" {
		return DiscoveryScope{}, fmt.Errorf("%w: /info is missing the daemon ID", ErrInvalidDiscoveryScope)
	}
	state := info.Swarm
	if state.Error != "" {
		return DiscoveryScope{}, fmt.Errorf("%w: /info reports a Swarm error", ErrInvalidDiscoveryScope)
	}
	scope := DiscoveryScope{ConfiguredMode: ModeAuto, DaemonID: info.ID}
	switch state.LocalNodeState {
	case swarm.LocalNodeStateInactive:
		if state.ControlAvailable || state.NodeID != "" || state.Cluster != nil {
			return DiscoveryScope{}, fmt.Errorf("%w: inactive Swarm reports active membership", ErrInvalidDiscoveryScope)
		}
		scope.Role = SwarmInactive
	case swarm.LocalNodeStateActive:
		if strings.TrimSpace(state.NodeID) == "" {
			return DiscoveryScope{}, fmt.Errorf("%w: active Swarm is missing the node ID", ErrInvalidDiscoveryScope)
		}
		scope.Role, scope.NodeID = SwarmWorker, state.NodeID
		// A worker may omit Cluster. Its Swarm node ID still identifies its membership.
		if state.Cluster != nil {
			if strings.TrimSpace(state.Cluster.ID) == "" {
				return DiscoveryScope{}, fmt.Errorf("%w: /info reports a cluster without an ID", ErrInvalidDiscoveryScope)
			}
			scope.ClusterID = state.Cluster.ID
		}
		if state.ControlAvailable {
			if scope.ClusterID == "" {
				return DiscoveryScope{}, fmt.Errorf("%w: Swarm manager is missing the cluster ID", ErrInvalidDiscoveryScope)
			}
			scope.Role = SwarmManager
		}
	case swarm.LocalNodeStatePending, swarm.LocalNodeStateError, swarm.LocalNodeStateLocked:
		return DiscoveryScope{}, fmt.Errorf("%w: Swarm state is %s", ErrInvalidDiscoveryScope, state.LocalNodeState)
	default:
		return DiscoveryScope{}, fmt.Errorf("%w: /info has an unknown or missing Swarm state", ErrInvalidDiscoveryScope)
	}
	return scope, nil
}

func (c *Client) verifyAutoScope(ctx context.Context) error {
	if c.mode != ModeAuto {
		return nil
	}
	observed, err := c.readAutoScope(ctx)
	if err != nil {
		return err
	}
	if observed != c.scope {
		return fmt.Errorf("%w: expected Swarm role %s, got %s (daemon ID changed: %t, node ID changed: %t, cluster ID changed: %t)",
			ErrDiscoveryScopeChanged, c.scope.Role, observed.Role, observed.DaemonID != c.scope.DaemonID,
			observed.NodeID != c.scope.NodeID, observed.ClusterID != c.scope.ClusterID)
	}
	return ctx.Err()
}

// Docker and its proxies can echo credentials in request errors. Keep the cause
// available to callers while presenting only known classifications in auto mode.
type autoRequestError struct {
	operation string
	cause     error
}

func (e autoRequestError) Error() string {
	return e.operation
}

func (e autoRequestError) Unwrap() error {
	return e.cause
}

func dockerAutoRequestError(operation string, status int, err error) error {
	var reason string
	switch {
	case errors.Is(err, context.Canceled):
		reason = "request canceled"
	case errors.Is(err, context.DeadlineExceeded):
		reason = "request timed out"
	case status == http.StatusUnauthorized:
		reason = "unauthorized"
	case status == http.StatusForbidden:
		reason = "forbidden"
	case status == http.StatusServiceUnavailable:
		reason = "Service Unavailable"
	case status == http.StatusNotFound:
		reason = "not found"
	default:
		reason = "failed request or invalid response"
	}
	return autoRequestError{operation: operation + ": " + reason, cause: err}
}

func (c *Client) apiError(ctx context.Context, operation string, status int, err error) error {
	if c.mode != ModeAuto {
		return fmt.Errorf("%s: %w", operation, err)
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		err, status = ctxErr, 0
	}
	return dockerAutoRequestError(operation, status, err)
}
