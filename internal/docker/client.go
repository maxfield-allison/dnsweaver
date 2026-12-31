// Package docker provides a client for interacting with Docker in both standalone and Swarm modes.
//
// The client exposes Docker Swarm services and standalone containers through a
// unified Workload type.
//
// Mode Detection:
//   - ModeAuto: Discover local standalone containers and, on a manager, Swarm services (default)
//   - ModeSwarm: Force Swarm mode (fails if not in Swarm)
//   - ModeStandalone: Force standalone mode
//
// Example usage:
//
//	client, err := docker.NewClient(ctx, docker.WithHost("unix:///var/run/docker.sock"))
//	if err != nil {
//	    log.Fatal(err)
//	}
//	defer client.Close()
//
//	workloads, err := client.ListWorkloads(ctx)
//	for _, w := range workloads {
//	    log.Printf("%s: %s (%s)", w.Type, w.Name, w.ID)
//	}
package docker

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/moby/moby/api/types/swarm"
	"github.com/moby/moby/client"
)

// Mode represents the Docker operation mode.
type Mode string

const (
	// ModeAuto discovers workload kinds according to the Docker daemon's role.
	ModeAuto Mode = "auto"
	// ModeSwarm forces Swarm mode operation.
	ModeSwarm Mode = "swarm"
	// ModeStandalone forces standalone container mode operation.
	ModeStandalone Mode = "standalone"
)

// String returns the string representation of the mode.
func (m Mode) String() string {
	return string(m)
}

var (
	// ErrNotSwarmMode is returned when a Swarm-only operation is outside the discovery scope.
	ErrNotSwarmMode = errors.New("operation requires Docker Swarm mode")
	// ErrNotStandaloneMode is returned when a standalone-only operation is attempted in Swarm mode.
	ErrNotStandaloneMode = errors.New("operation requires Docker standalone mode")
	// ErrNotManager is returned when the node is in Swarm mode but not a manager.
	ErrNotManager = errors.New("swarm mode detected but this node is not a manager")
	// ErrSwarmNotActive is returned when Swarm mode is forced but Swarm is not active.
	ErrSwarmNotActive = errors.New("swarm mode forced but swarm is not active")
	// ErrWorkloadTypeRequired is returned for ID-only lookup on a mixed endpoint.
	ErrWorkloadTypeRequired = errors.New("workload type is required when discovering Docker containers and services")
	// ErrSwarmTaskContainer identifies a task container excluded from auto discovery.
	ErrSwarmTaskContainer = errors.New("task container is excluded from automatic Docker discovery")
	// ErrWorkloadNotFound indicates that a typed auto lookup received a 404 within the verified scope.
	ErrWorkloadNotFound = errors.New("workload not found within Docker discovery scope")
)

// Client wraps the Docker SDK client with DNSWeaver-specific functionality.
//
// Use ListWorkloads for a complete inventory across the configured scope.
type Client struct {
	docker         *client.Client
	mode           Mode
	detectedMode   Mode
	legacyAuto     bool
	scope          DiscoveryScope
	logger         *slog.Logger
	host           string
	cleanupOnStop  bool          // If true, only list running containers; if false, include stopped
	connectTimeout time.Duration // Max time to retry the initial connect before failing hard; 0 = fail immediately
}

// NewClient creates a new Docker client with the given options.
//
// By default, the client:
//   - Uses DOCKER_HOST environment variable or the default socket
//   - Discovers supported workload kinds based on the daemon role
//   - Uses slog.Default() for logging
//
// Options can be provided to customize behavior:
//
//	client, err := docker.NewClient(ctx,
//	    docker.WithHost("tcp://docker.example.com:2375"),
//	    docker.WithMode(docker.ModeSwarm),
//	    docker.WithLogger(myLogger),
//	)
func NewClient(ctx context.Context, opts ...Option) (*Client, error) {
	c := &Client{
		mode:          ModeAuto,
		logger:        slog.Default(),
		cleanupOnStop: true, // Default: only list running containers
	}

	// Apply options
	for _, opt := range opts {
		opt(c)
	}

	// Build Docker client options
	var dockerOpts []client.Opt
	// API version negotiation is on by default in the moby client; a fixed
	// DOCKER_API_VERSION from FromEnv still disables it.
	dockerOpts = append(dockerOpts, client.FromEnv)
	if c.mode == ModeAuto {
		dockerOpts = append(dockerOpts, client.WithHTTPResponseHook(observeDockerResponse))
	}

	if c.host != "" {
		dockerOpts = append(dockerOpts, client.WithHost(c.host))
	}

	// Create Docker client
	dockerClient, err := client.New(dockerOpts...)
	if err != nil {
		if c.mode == ModeAuto {
			return nil, dockerAutoRequestError("creating Docker client in auto mode (check the Docker connection configuration)", 0, err)
		}
		return nil, fmt.Errorf("creating docker client: %w", err)
	}
	c.docker = dockerClient

	// Detect or verify mode, retrying the initial connection for up to
	// connectTimeout. This tolerates a dependency that isn't ready the instant
	// dnsweaver starts (e.g. a label-driven socket proxy that authorizes this
	// container a few seconds after it comes up, #125) while still failing hard
	// if the endpoint never becomes usable.
	if err := c.connectWithRetry(ctx); err != nil {
		dockerClient.Close()
		return nil, err
	}

	c.logger.Info("docker client initialized",
		slog.String("mode", c.detectedMode.String()),
		slog.String("configured_mode", c.mode.String()),
		slog.String("swarm_role", string(c.scope.Role)),
		slog.Bool("local_containers", c.scope.DiscoversContainers()),
		slog.Bool("cluster_services", c.scope.DiscoversServices()),
	)
	if c.mode == ModeAuto && c.scope.Role == SwarmWorker {
		c.logger.Info("discovering local standalone containers on Docker Swarm worker; cluster services require a manager endpoint")
	}

	return c, nil
}

// connectWithRetry runs initializeMode, retrying with capped exponential
// backoff until it succeeds or connectTimeout elapses. A connectTimeout of 0
// means fail immediately on the first error (strict fail-fast). Configuration
// errors that can't be fixed by waiting (e.g. Swarm mode forced but this node
// is not a manager) fail immediately regardless of the timeout.
func (c *Client) connectWithRetry(ctx context.Context) error {
	err := c.initializeMode(ctx)
	if err == nil {
		return nil
	}
	// Never retry deterministic misconfiguration — waiting won't fix it.
	if c.connectTimeout <= 0 || isTerminalModeErr(err) {
		return err
	}

	deadline := time.Now().Add(c.connectTimeout)
	backoff := 500 * time.Millisecond
	const maxBackoff = 5 * time.Second

	for {
		wait := backoff
		if remaining := time.Until(deadline); remaining < wait {
			wait = remaining
		}
		if wait <= 0 {
			return fmt.Errorf("connecting to docker after %s: %w", c.connectTimeout, err)
		}

		c.logger.Info("waiting for docker endpoint to become available",
			slog.String("configured_mode", c.mode.String()),
			slog.String("error", err.Error()),
			slog.Duration("retry_in", wait),
		)

		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return fmt.Errorf("connecting to docker: %w", ctx.Err())
		case <-timer.C:
		}

		err = c.initializeMode(ctx)
		if err == nil {
			return nil
		}
		if isTerminalModeErr(err) {
			return err
		}
		if backoff < maxBackoff {
			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
		}
	}
}

// isTerminalModeErr reports whether an initializeMode error is a deterministic
// misconfiguration that retrying cannot resolve, so we should fail immediately
// instead of waiting out the connect timeout.
func isTerminalModeErr(err error) bool {
	return errors.Is(err, ErrNotManager) || errors.Is(err, ErrSwarmNotActive)
}

// initializeMode detects or verifies the Docker mode based on configuration.
func (c *Client) initializeMode(ctx context.Context) error {
	if c.mode == ModeAuto {
		scope, err := c.readAutoScope(ctx)
		if err != nil {
			return err
		}
		if scope.legacyAuto && scope.Role == SwarmWorker {
			return ErrNotManager
		}
		c.scope = scope
		c.detectedMode = ModeStandalone
		if scope.DiscoversServices() {
			c.detectedMode = ModeSwarm
		}
		return nil
	}

	// Standalone needs nothing from /info, which a locked-down socket proxy
	// (e.g. docker-socket-proxy with INFO=0) refuses: a ping proves the daemon is there.
	if c.mode == ModeStandalone {
		if _, err := c.docker.Ping(ctx, client.PingOptions{NegotiateAPIVersion: true}); err != nil {
			return fmt.Errorf("pinging docker: %w", err)
		}
		c.detectedMode = ModeStandalone
		c.scope = DiscoveryScope{ConfiguredMode: ModeStandalone}
		return nil
	}

	infoResult, err := c.docker.Info(ctx, client.InfoOptions{})
	if err != nil {
		return fmt.Errorf("getting docker info: %w", err)
	}
	info := infoResult.Info

	if c.mode == ModeSwarm {
		if info.Swarm.LocalNodeState != swarm.LocalNodeStateActive {
			return ErrSwarmNotActive
		}
		if !info.Swarm.ControlAvailable {
			return ErrNotManager
		}
		c.detectedMode = ModeSwarm
		c.scope = DiscoveryScope{
			ConfiguredMode: ModeSwarm,
			Role:           SwarmManager,
			DaemonID:       info.ID,
			NodeID:         info.Swarm.NodeID,
		}
		if info.Swarm.Cluster != nil {
			c.scope.ClusterID = info.Swarm.Cluster.ID
		}
	}

	return nil
}

// Mode returns the legacy projection of the startup scope. See Scope for the
// enabled workload kinds, including local containers on an automatic manager.
func (c *Client) Mode() Mode {
	return c.detectedMode
}

// IsSwarm reports whether the startup scope includes Swarm service discovery.
func (c *Client) IsSwarm() bool {
	if c.mode == ModeAuto {
		return c.scope.DiscoversServices()
	}
	return c.detectedMode == ModeSwarm
}

func (c *Client) discoversContainers() bool {
	if c.mode == ModeAuto {
		return c.scope.DiscoversContainers()
	}
	return c.detectedMode == ModeStandalone
}

// Close closes the underlying Docker client connection.
func (c *Client) Close() error {
	if c.docker != nil {
		return c.docker.Close()
	}
	return nil
}

// Ping verifies connectivity to the Docker daemon.
func (c *Client) Ping(ctx context.Context) error {
	_, err := c.docker.Ping(ctx, client.PingOptions{NegotiateAPIVersion: true})
	if err != nil {
		return fmt.Errorf("pinging docker: %w", err)
	}
	return nil
}

// RawClient returns the underlying Docker SDK client for advanced operations.
// Use with caution — prefer using the wrapped methods when possible.
func (c *Client) RawClient() *client.Client {
	return c.docker
}

// Service represents a Docker Swarm service with relevant fields for DNS management.
type Service struct {
	ID     string
	Name   string
	Labels map[string]string
}

// Container represents a Docker container with relevant fields for DNS management.
type Container struct {
	ID     string
	Name   string
	Labels map[string]string
}

// ListServices returns all Swarm services with their labels.
// Returns ErrNotSwarmMode if not in Swarm mode.
func (c *Client) ListServices(ctx context.Context) ([]Service, error) {
	if !c.IsSwarm() {
		return nil, ErrNotSwarmMode
	}
	if err := c.verifyAutoScope(ctx); err != nil {
		return nil, err
	}
	services, err := c.listServices(ctx)
	if err != nil {
		return nil, err
	}
	if err := c.verifyAutoScope(ctx); err != nil {
		return nil, err
	}
	return services, nil
}

func (c *Client) listServices(ctx context.Context) ([]Service, error) {
	ctx, response := c.observeDiscoveryResponse(ctx)
	services, err := c.docker.ServiceList(ctx, client.ServiceListOptions{})
	if err != nil {
		return nil, c.apiError(ctx, "listing services", response.status(), err)
	}
	if partialErr := response.err(); partialErr != nil {
		return nil, fmt.Errorf("listing services: %w", partialErr)
	}

	ids, err := c.inventoryIDs(ctx, services.Items == nil, len(services.Items), "services")
	if err != nil {
		return nil, err
	}
	result := make([]Service, 0, len(services.Items))
	for _, svc := range services.Items {
		if err := validateInventoryItem(ids, "service", svc.ID, svc.Spec.Name); err != nil {
			return nil, err
		}
		result = append(result, Service{
			ID:     svc.ID,
			Name:   svc.Spec.Name,
			Labels: svc.Spec.Labels,
		})
	}

	c.logger.Debug("listed swarm services",
		slog.Int("count", len(result)),
	)

	return result, nil
}

// ListContainers returns containers with their labels.
// If cleanupOnStop is true (default), only running containers are returned.
// If cleanupOnStop is false, both running and stopped containers are returned,
// allowing DNS records to persist through stop/restart cycles.
// Explicit Swarm returns ErrNotStandaloneMode. Auto excludes Swarm task containers.
func (c *Client) ListContainers(ctx context.Context) ([]Container, error) {
	if !c.discoversContainers() {
		return nil, ErrNotStandaloneMode
	}
	if err := c.verifyAutoScope(ctx); err != nil {
		return nil, err
	}
	containers, err := c.listContainers(ctx)
	if err != nil {
		return nil, err
	}
	if err := c.verifyAutoScope(ctx); err != nil {
		return nil, err
	}
	return containers, nil
}

func (c *Client) listContainers(ctx context.Context) ([]Container, error) {
	// Docker's running set includes paused and restarting containers. A status
	// allow-list would narrow that set and miss new states in removal-only mode.
	listOpts := client.ContainerListOptions{All: !c.cleanupOnStop}

	ctx, response := c.observeDiscoveryResponse(ctx)
	containers, err := c.docker.ContainerList(ctx, listOpts)
	if err != nil {
		return nil, c.apiError(ctx, "listing containers", response.status(), err)
	}
	if partialErr := response.err(); partialErr != nil {
		return nil, fmt.Errorf("listing containers: %w", partialErr)
	}

	ids, err := c.inventoryIDs(ctx, containers.Items == nil, len(containers.Items), "containers")
	if err != nil {
		return nil, err
	}
	result := make([]Container, 0, len(containers.Items))
	for _, ctr := range containers.Items {
		name := normalizeContainerName(ctr.Names)
		if err := validateInventoryItem(ids, "container", ctr.ID, name); err != nil {
			return nil, err
		}
		if c.mode == ModeAuto && !c.legacyAuto && IsSwarmTask(ctr.Labels) {
			continue
		}
		result = append(result, Container{
			ID:     ctr.ID,
			Name:   name,
			Labels: ctr.Labels,
		})
	}

	c.logger.Debug("listed containers",
		slog.Int("count", len(result)),
		slog.Bool("include_stopped", !c.cleanupOnStop),
	)

	return result, nil
}

func (c *Client) inventoryIDs(ctx context.Context, nullList bool, size int, kind string) (map[string]struct{}, error) {
	if c.mode != ModeAuto {
		return nil, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if nullList {
		return nil, fmt.Errorf("listing %s: expected an array, got null", kind)
	}
	return make(map[string]struct{}, size), nil
}

func validateInventoryItem(ids map[string]struct{}, kind, id, name string) error {
	if ids == nil {
		return nil // Explicit modes retain their existing list response handling.
	}
	if strings.TrimSpace(id) == "" || strings.TrimSpace(name) == "" {
		return fmt.Errorf("invalid Docker %s listing: item is missing an ID or name", kind)
	}
	if _, exists := ids[id]; exists {
		return fmt.Errorf("invalid Docker %s listing: duplicate ID", kind)
	}
	ids[id] = struct{}{}
	return nil
}

// IsSwarmTask reports whether Docker labels or event attributes identify a Swarm task.
func IsSwarmTask(labels map[string]string) bool {
	_, taskMarker := labels["com.docker.swarm.task"]
	_, taskID := labels["com.docker.swarm.task.id"]
	return taskMarker || taskID
}

// normalizeContainerName extracts a clean container name from Docker's name list.
// Container names from Docker start with "/" which we strip.
func normalizeContainerName(names []string) string {
	if len(names) == 0 {
		return ""
	}
	name := names[0]
	if len(name) > 0 && name[0] == '/' {
		return name[1:]
	}
	return name
}

// GetServiceLabels returns the labels for a specific Swarm service by ID.
func (c *Client) GetServiceLabels(ctx context.Context, serviceID string) (map[string]string, error) {
	if !c.IsSwarm() {
		return nil, ErrNotSwarmMode
	}
	if err := c.verifyAutoScope(ctx); err != nil {
		return nil, err
	}

	requestCtx, response := c.observeDiscoveryResponse(ctx)
	svc, err := c.docker.ServiceInspect(requestCtx, serviceID, client.ServiceInspectOptions{})
	if partialErr := response.err(); partialErr != nil {
		return nil, fmt.Errorf("inspecting service: %w", partialErr)
	}
	if finishErr := c.finishLabelRead(ctx, "service", serviceID, response.status(), err); finishErr != nil {
		return nil, finishErr
	}
	if c.mode == ModeAuto && (strings.TrimSpace(svc.Service.ID) == "" || strings.TrimSpace(svc.Service.Spec.Name) == "") {
		return nil, errors.New("invalid Docker service inspection: missing ID or name")
	}

	return svc.Service.Spec.Labels, nil
}

// GetContainerLabels returns the labels for a specific container by ID.
func (c *Client) GetContainerLabels(ctx context.Context, containerID string) (map[string]string, error) {
	if !c.discoversContainers() {
		return nil, ErrNotStandaloneMode
	}
	if err := c.verifyAutoScope(ctx); err != nil {
		return nil, err
	}

	requestCtx, response := c.observeDiscoveryResponse(ctx)
	ctr, err := c.docker.ContainerInspect(requestCtx, containerID, client.ContainerInspectOptions{})
	if partialErr := response.err(); partialErr != nil {
		return nil, fmt.Errorf("inspecting container: %w", partialErr)
	}
	if finishErr := c.finishLabelRead(ctx, "container", containerID, response.status(), err); finishErr != nil {
		return nil, finishErr
	}
	if ctr.Container.Config == nil || c.mode == ModeAuto && strings.TrimSpace(ctr.Container.ID) == "" {
		return nil, errors.New("invalid Docker container inspection: missing ID or config")
	}

	labels := ctr.Container.Config.Labels
	if c.mode == ModeAuto && !c.legacyAuto && IsSwarmTask(labels) {
		return nil, ErrSwarmTaskContainer
	}
	return labels, nil
}

func (c *Client) finishLabelRead(ctx context.Context, kind, id string, status int, inspectErr error) error {
	if c.mode == ModeAuto && (inspectErr == nil || status == http.StatusNotFound) {
		// A 404 is evidence of absence only while the original scope still answers.
		if err := c.verifyAutoScope(ctx); err != nil {
			return err
		}
		if status == http.StatusNotFound {
			return fmt.Errorf("inspecting %s: %w", kind, ErrWorkloadNotFound)
		}
	}
	if inspectErr != nil {
		if c.mode == ModeAuto {
			return c.apiError(ctx, "inspecting "+kind, status, inspectErr)
		}
		return fmt.Errorf("inspecting %s %s: %w", kind, id, inspectErr)
	}
	return nil
}

// ListWorkloads returns a complete inventory of every enabled workload kind.
// Auto validates the startup scope before and after listing.
func (c *Client) ListWorkloads(ctx context.Context) ([]Workload, error) {
	localContainers, swarmServices := c.discoversContainers(), c.IsSwarm()
	if !localContainers && !swarmServices {
		return nil, ErrNotStandaloneMode
	}
	if err := c.verifyAutoScope(ctx); err != nil {
		return nil, err
	}
	var containers []Container
	var services []Service
	var err error
	if localContainers {
		containers, err = c.listContainers(ctx)
		if err != nil {
			return nil, err
		}
	}
	if swarmServices {
		services, err = c.listServices(ctx)
		if err != nil {
			return nil, err
		}
	}
	if err := c.verifyAutoScope(ctx); err != nil {
		return nil, err
	}

	workloads := make([]Workload, 0, len(containers)+len(services))
	for _, ctr := range containers {
		workloads = append(workloads, Workload{
			ID:     ctr.ID,
			Name:   ctr.Name,
			Labels: ctr.Labels,
			Type:   WorkloadTypeContainer,
		})
	}
	for _, svc := range services {
		workloads = append(workloads, Workload{
			ID:     svc.ID,
			Name:   svc.Name,
			Labels: svc.Labels,
			Type:   WorkloadTypeService,
		})
	}
	return workloads, nil
}

// GetWorkloadLabels looks up an ID within a single-kind scope. Use
// GetWorkloadLabelsByType when both workload kinds are enabled.
func (c *Client) GetWorkloadLabels(ctx context.Context, workloadID string) (map[string]string, error) {
	if c.IsSwarm() {
		if c.discoversContainers() {
			return nil, ErrWorkloadTypeRequired
		}
		return c.GetServiceLabels(ctx, workloadID)
	}
	return c.GetContainerLabels(ctx, workloadID)
}

// GetWorkloadLabelsByType retrieves labels through the endpoint for the given kind.
func (c *Client) GetWorkloadLabelsByType(ctx context.Context, kind WorkloadType, id string) (map[string]string, error) {
	switch kind {
	case WorkloadTypeContainer:
		return c.GetContainerLabels(ctx, id)
	case WorkloadTypeService:
		return c.GetServiceLabels(ctx, id)
	default:
		return nil, errors.New("unsupported Docker workload type")
	}
}
