// dnsweaver provides automatic DNS record management for Docker containers
// and Kubernetes workloads. It watches platform events, extracts hostnames from
// reverse proxy labels/resources (Traefik, Ingress, etc.), and syncs DNS records
// to one or more providers.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/maxfield-allison/dnsweaver/internal/config"
	"github.com/maxfield-allison/dnsweaver/internal/docker"
	"github.com/maxfield-allison/dnsweaver/internal/health"
	incusclient "github.com/maxfield-allison/dnsweaver/internal/incus"
	k8s "github.com/maxfield-allison/dnsweaver/internal/kubernetes"
	"github.com/maxfield-allison/dnsweaver/internal/metrics"
	proxmoxclient "github.com/maxfield-allison/dnsweaver/internal/proxmox"
	"github.com/maxfield-allison/dnsweaver/internal/reconciler"
	"github.com/maxfield-allison/dnsweaver/internal/settings"
	"github.com/maxfield-allison/dnsweaver/internal/target"
	"github.com/maxfield-allison/dnsweaver/internal/watcher"
	"github.com/maxfield-allison/dnsweaver/pkg/dnsupdate"
	"github.com/maxfield-allison/dnsweaver/pkg/httputil"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/source"
	"github.com/maxfield-allison/dnsweaver/pkg/workload"
	"github.com/maxfield-allison/dnsweaver/providers/pihole"
)

const configFlagName = "config"

// Version and BuildDate are set via ldflags during build.
// Example: -ldflags="-X main.Version=v1.0.0 -X main.BuildDate=2026-01-03"
var (
	Version   = "dev"
	BuildDate = "unknown"
	// UpgradeEvidenceProducers is a comma-separated build-time allowlist
	// for warning builds whose evidence can authorize first-upgrade migration.
	// A release compares it with warning_producers in ci/release-inputs.json.
	UpgradeEvidenceProducers = "v3.7.1"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "explain" {
		os.Exit(runExplain(os.Args[2:], os.Stdout, os.Stderr))
	}
	// "dnsweaver config check" is a subcommand with its own flags.
	if len(os.Args) > 1 && os.Args[1] == "config" {
		os.Exit(runConfigCommand(os.Args[2:], os.Environ(), os.Stdout, os.Stderr))
	}

	if len(os.Args) > 1 && os.Args[1] == "webhook" {
		ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		code := runWebhookCommand(ctx, os.Args[2:], os.Environ(), os.Stdout, os.Stderr)
		cancel()
		os.Exit(code)
	}

	if len(os.Args) > 1 && os.Args[1] == "upgrade" {
		ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		code := runUpgradeCommand(ctx, os.Args[2:], os.Stdout, os.Stderr)
		cancel()
		os.Exit(code)
	}

	if len(os.Args) > 1 && os.Args[1] == "ownership" {
		ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		code := runOwnershipCommand(ctx, os.Args[2:], os.Stdout, os.Stderr)
		cancel()
		os.Exit(code)
	}

	// Parse command-line flags
	configPath := flag.String(configFlagName, "", "Path to YAML configuration file")
	showVersion := flag.Bool("version", false, "Show version and exit")
	validateOnly := flag.Bool("validate", false, "Validate configuration and exit")
	healthcheckOnly := flag.Bool("healthcheck", false, "Probe the running health endpoint and exit")
	readycheckOnly := flag.Bool("readycheck", false, "Probe the running readiness endpoint and exit")
	flag.Usage = func() {
		// A failed write of the usage text has nowhere to be reported.
		_, _ = fmt.Fprintf(flag.CommandLine.Output(), "Usage: dnsweaver [flags]\n       dnsweaver config check [flags]\n       dnsweaver explain [flags] HOSTNAME\n       dnsweaver upgrade inspect|preview|import|status [flags]\n       dnsweaver upgrade producers\n       dnsweaver ownership preview [flags]\n       dnsweaver ownership bind [flags]\n       dnsweaver webhook conformance --url URL [flags]\n\nFlags:\n")
		flag.PrintDefaults()
	}
	flag.Parse()

	if *showVersion {
		fmt.Printf("dnsweaver %s (built %s)\n", Version, BuildDate)
		os.Exit(0)
	}

	// If --config flag is set, set it as env var so config.Load() picks it up
	// This maintains the priority: env var (DNSWEAVER_CONFIG) > --config flag
	if *configPath != "" && os.Getenv("DNSWEAVER_CONFIG") == "" {
		if err := os.Setenv("DNSWEAVER_CONFIG", *configPath); err != nil {
			slog.Error("failed to set DNSWEAVER_CONFIG", slog.String("error", err.Error()))
			os.Exit(1)
		}
	}

	if *healthcheckOnly {
		if err := runHealthcheck(); err != nil {
			fmt.Fprintf(os.Stderr, "Health check failed: %s\n", err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	if *readycheckOnly {
		if err := runReadinessCheck(); err != nil {
			fmt.Fprintf(os.Stderr, "Readiness check failed: %s\n", err)
			os.Exit(1)
		}
		os.Exit(0)
	}

	// Surface environment variables with a misspelled DNSWEAVER prefix (e.g.
	// DNSWEVAER_...) before loading config. Such variables are silently ignored
	// and otherwise show up only as a confusing "required but not set" error for
	// the value the user thought they had set.
	config.WarnOnMisspelledEnvPrefixes(slog.Default())

	shouldValidate, err := resolveValidateOnly(*validateOnly)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Configuration error: %s\n", err)
		os.Exit(1)
	}

	if shouldValidate {
		if err := runValidate(); err != nil {
			fmt.Fprintf(os.Stderr, "Configuration validation failed:\n%s\n", err)
			os.Exit(1)
		}
		fmt.Println("Configuration is valid.")
		os.Exit(0)
	}

	if err := run(); err != nil {
		slog.Error("fatal error", slog.String("error", err.Error()))
		os.Exit(1)
	}
}

// Either control can request validation-only mode, so a false flag cannot
// turn an existing validation-only invocation into normal startup.
func resolveValidateOnly(flagValue bool) (bool, error) {
	spec := settings.ValidateOnly
	envValue, err := spec.ReadStrict(spec.Name, os.Getenv(spec.Name), spec.Default)
	return flagValue || envValue, err
}

// runValidate loads and validates the configuration, printing a summary.
// Returns nil if configuration is valid, or an error with details.
func runValidate() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	// A provider left pending at startup must not look ready in an offline check.
	for _, inst := range cfg.ProviderInstances {
		if inst.TypeName == "rfc2136" {
			update := dnsupdate.Config{TSIGAlgorithm: inst.ProviderConfig["TSIG_ALGORITHM"]}
			if err := update.ValidateTSIGAlgorithm(); err != nil {
				return fmt.Errorf("providers[%s].config.TSIG_ALGORITHM: %w", inst.Name, err)
			}
		}
	}

	if err := checkProviders(cfg); err != nil {
		return err
	}

	// Print configuration summary
	fmt.Println("Configuration Summary:")
	fmt.Printf("  Platform:           %s\n", cfg.Platform())
	fmt.Printf("  Log Level:          %s\n", cfg.LogLevel())
	fmt.Printf("  Log Format:         %s\n", cfg.LogFormat())
	if cfg.LogFile() != "" {
		fmt.Printf("  Log File:           %s\n", cfg.LogFile())
	}
	fmt.Printf("  Dry Run:            %v\n", cfg.DryRun())
	fmt.Printf("  Default TTL:        %d\n", cfg.Global.DefaultTTL)
	fmt.Printf("  Reconcile Interval: %s\n", cfg.ReconcileInterval())
	fmt.Printf("  Shutdown Timeout:   %s\n", cfg.ShutdownTimeout())
	fmt.Printf("  Health Port:        %d\n", cfg.HealthPort())
	fmt.Printf("  Health Address:     %s\n", cfg.HealthAddress())
	fmt.Printf("  Ownership storage:  %s\n", cfg.Global.OwnershipStorage)
	if cfg.InstanceID() != "" {
		fmt.Printf("  Instance ID:        %s\n", cfg.InstanceID())
	}
	fmt.Printf("  Providers:          %d configured\n", len(cfg.ProviderNames))
	for _, name := range cfg.ProviderNames {
		inst, ok := cfg.GetProviderInstance(name)
		if ok {
			fmt.Printf("    - %s (type: %s, record: %s, domains: %d)\n",
				name, inst.TypeName, inst.RecordType, len(inst.Domains)+len(inst.DomainsRegex))
		}
	}

	return nil
}

func run() error {
	// Load configuration first (fail fast per DECISIONS.md)
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("loading configuration: %w", err)
	}

	// Set up structured logging
	logger := setupLogger(cfg)
	slog.SetDefault(logger)

	// Set build info metrics
	metrics.SetBuildInfo(Version, runtime.Version())

	logger.Info("dnsweaver starting",
		slog.String("version", Version),
		slog.String("build_date", BuildDate),
		slog.String("go_version", runtime.Version()),
		slog.String("platform", cfg.Platform()),
		slog.Bool("dry_run", cfg.DryRun()),
		slog.Bool("adopt_existing", cfg.AdoptExisting()),
		slog.String("instance_id", cfg.InstanceID()),
		slog.String("log_file", cfg.LogFile()),
	)

	// Log validated configuration summary
	for _, name := range cfg.ProviderNames {
		inst, ok := cfg.GetProviderInstance(name)
		if ok {
			domainCount := len(inst.Domains) + len(inst.DomainsRegex)
			logger.Info("provider configured",
				slog.String("name", name),
				slog.String("type", inst.TypeName),
				slog.String("record_type", string(inst.RecordType)),
				slog.String("mode", string(inst.Mode)),
				slog.Int("domains", domainCount),
				slog.Int("ttl", inst.TTL),
			)
			pihole.WarnAboutAPIZone(inst.ToProviderConfig(), logger)
		}
	}

	// Create context with cancellation for graceful shutdown
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Register signal handler early so SIGINT/SIGTERM during initialization
	// still triggers graceful shutdown instead of an ungraceful kill.
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

	// Initialize source registry
	sourceRegistry := source.NewRegistry(logger)
	if sourceErr := registerSources(sourceRegistry, cfg, logger); sourceErr != nil {
		return fmt.Errorf("registering sources: %w", sourceErr)
	}

	// Initialize provider registry and manager (#125)
	// The manager handles graceful initialization - providers that fail to connect
	// are retried in the background instead of causing a fatal error.
	providerRegistry := newProviderRegistry(cfg, logger)
	if cfg.InstanceID() != "" {
		logger.Info("multi-instance mode enabled",
			slog.String("instance_id", cfg.InstanceID()),
		)
	}

	managerCfg := provider.DefaultManagerConfig()
	managerCfg.RequiresVersionConfirmation = pihole.RequiresVersionConfirmation
	providerManager := provider.NewManager(providerRegistry,
		provider.WithManagerLogger(logger),
		provider.WithManagerConfig(managerCfg),
	)
	if providerErr := initializeProviders(providerManager, cfg); providerErr != nil {
		return fmt.Errorf("initializing providers: %w", providerErr)
	}

	// Surface backend identity collisions once at startup. When two instances
	// share the same provider identity + record type they will race over the
	// same physical records; the reconciler resolves this via first-match-wins
	// (issue #86) but the user should be told their config is ambiguous.
	providerRegistry.WarnDuplicateIdentities()

	// Log provider status summary (manager background retry starts later, after health server)
	if providerManager.PendingCount() > 0 {
		logger.Warn("some providers failed to initialize and will be retried",
			slog.Int("ready", providerManager.ReadyCount()),
			slog.Int("pending", providerManager.PendingCount()),
		)
		for _, status := range providerManager.PendingProviders() {
			logger.Warn("pending provider",
				slog.String("provider", status.Name),
				slog.String("type", status.Type),
				slog.String("error", status.LastError),
			)
		}
	}

	// Initialize Docker client (when platform includes docker)
	var dockerClient *docker.Client
	var dockerCompatibilityRoutes []provider.RoutingRule
	if cfg.UseDocker() {
		mode := parseDockerMode(cfg.DockerMode())
		legacyAuto := mode == docker.ModeAuto && useLegacyDockerAuto(cfg.ProviderNames, providerRegistry, logger)
		if legacyAuto {
			dockerCompatibilityRoutes, err = configuredDockerCompatibilityRoutes(cfg)
			if err != nil {
				return err
			}
		}
		dockerClient, err = docker.NewClient(ctx,
			docker.WithHost(cfg.DockerHost()),
			docker.WithMode(mode),
			docker.WithLegacyAuto(legacyAuto),
			docker.WithLogger(logger),
			docker.WithCleanupOnStop(cfg.CleanupOnStop()),
			docker.WithConnectTimeout(cfg.DockerConnectTimeout()),
		)
		if err != nil {
			// Classify the providers before closing: Close empties the registry,
			// which would report every provider as pending.
			if legacyAuto && errors.Is(err, docker.ErrNotManager) {
				err = legacyDockerAutoStartError(err, cfg.ProviderNames, providerRegistry)
			}
			if closeErr := providerRegistry.Close(); closeErr != nil {
				logger.Warn("closing providers after Docker startup failure", slog.String("error", closeErr.Error()))
			}
			return fmt.Errorf("creating docker client: %w", err)
		}
		defer func() { _ = dockerClient.Close() }()

		logger.Info("docker client connected",
			slog.String("mode", dockerClient.Mode().String()),
		)
	}

	// Initialize reconciler
	reconcilerCfg := reconciler.Config{
		DryRun:                    cfg.DryRun(),
		CleanupOrphans:            cfg.CleanupOrphans(),
		OwnershipTracking:         cfg.OwnershipTracking(),
		AdoptExisting:             cfg.AdoptExisting(),
		ReconcileInterval:         cfg.ReconcileInterval(),
		Enabled:                   true,
		InstanceID:                cfg.InstanceID(),
		ClaimUntaggedRecords:      cfg.Global.ClaimUntaggedRecords,
		DockerCompatibilityRoutes: dockerCompatibilityRoutes,
	}

	// Build workload listers for each enabled platform
	var listers []workload.Lister
	if dockerClient != nil {
		dockerLister := docker.NewWorkloadListerAdapter(dockerClient)
		listers = append(listers, dockerLister)
	}

	// Initialize Kubernetes watcher (when platform includes kubernetes).
	// Created before reconciler so it can be included as a lister.
	// The reconcile callback is set after reconciler creation via SetReconcileFunc.
	var k8sWatcher *k8s.Watcher
	if cfg.UseKubernetes() {
		k8sCfg := buildK8sConfig(cfg)
		clients, err := k8s.NewClients(k8sCfg.Kubeconfig)
		if err != nil {
			return fmt.Errorf("creating kubernetes clients: %w", err)
		}

		k8sWatcher = k8s.New(clients,
			k8s.WithConfig(k8sCfg),
			k8s.WithLogger(logger),
		)
		listers = append(listers, k8sWatcher)

		logger.Info("kubernetes watcher configured",
			slog.Bool("ingress", k8sCfg.WatchIngress),
			slog.Bool("ingressroute", k8sCfg.WatchIngressRoute),
			slog.Bool("httproute", k8sCfg.WatchHTTPRoute),
			slog.Bool("services", k8sCfg.WatchServices),
			slog.String("namespaces", cfg.K8sNamespaces()),
		)
	}

	// Initialize Proxmox VE lister when DNSWEAVER_PROXMOX_URL is set.
	if cfg.UseProxmox() {
		pveClient, err := proxmoxclient.NewClient(proxmoxclient.ClientConfig{
			BaseURL:     cfg.ProxmoxURL(),
			TokenID:     cfg.ProxmoxTokenID(),
			TokenSecret: cfg.ProxmoxTokenSecret(),
			TLS:         cfg.ProxmoxTLS(),
			Logger:      logger,
		})
		if err != nil {
			return fmt.Errorf("creating proxmox client: %w", err)
		}
		proxmoxLister := proxmoxclient.NewWorkloadListerAdapter(pveClient, proxmoxclient.AdapterConfig{
			NodeFilter:          cfg.ProxmoxNodeFilter(),
			TagFilter:           cfg.ProxmoxTagFilter(),
			StateFilter:         cfg.ProxmoxStateFilter(),
			InterfacePreference: cfg.ProxmoxInterfaceTagPrefix(),
			AllowedInterfaces:   cfg.ProxmoxAllowedInterfaces(),
			IPVersion:           proxmoxIPVersion(cfg),
		}, logger)
		listers = append(listers, proxmoxLister)
		logger.Info("proxmox lister configured",
			slog.String("url", cfg.ProxmoxURL()),
			slog.String("node_filter", cfg.ProxmoxNodeFilter()),
			slog.String("tag_filter", cfg.ProxmoxTagFilter()),
			slog.String("ip_version", string(proxmoxIPVersion(cfg))),
		)
	}

	// Initialize Incus lister(s) when DNSWEAVER_INCUS_URL or _SOCKET_PATH is set.
	// Project scope is controlled by DNSWEAVER_INCUS_ALL_PROJECTS (watch every
	// project via all-projects mode), DNSWEAVER_INCUS_PROJECTS (an explicit list,
	// one client per project), or DNSWEAVER_INCUS_PROJECT (a single project).
	var incusClients []*incusclient.Client
	if cfg.UseIncus() {
		incusTLS := cfg.IncusTLS()

		// Resolve the client certificate: reuse a persisted keypair, enroll a
		// new one via a trust token, or fall back to configured cert/key files
		// (#134). Only applies to remote HTTPS endpoints; socket mode needs no
		// client certificate.
		if cfg.IncusURL() != "" {
			var fallbackCert, fallbackKey string
			if incusTLS != nil {
				fallbackCert, fallbackKey = incusTLS.CertFile, incusTLS.KeyFile
			}
			cc, err := incusclient.EnsureClientCert(ctx, incusclient.EnrollConfig{
				BaseURL:   cfg.IncusURL(),
				Token:     cfg.IncusTrustToken(),
				CertStore: cfg.IncusCertStore(),
				Projects:  cfg.IncusProjects(),
				TLS:       incusTLS,
				Logger:    logger,
			}, fallbackCert, fallbackKey)
			if err != nil {
				return fmt.Errorf("resolving incus client certificate: %w", err)
			}
			if cc.CertFile != "" || cc.KeyFile != "" {
				if incusTLS == nil {
					incusTLS = &httputil.TLSConfig{}
				}
				incusTLS.CertFile = cc.CertFile
				incusTLS.KeyFile = cc.KeyFile
			}
			// Pin the server's leaf certificate (from the trust token or the
			// persisted store) so ongoing lister/watcher connections verify
			// without a CA file, matching the enrollment handshake (#146).
			if cc.PinnedSHA256 != "" {
				if incusTLS == nil {
					incusTLS = &httputil.TLSConfig{}
				}
				incusTLS.PinnedSHA256 = cc.PinnedSHA256
			}
		}

		baseCfg := incusclient.ClientConfig{
			BaseURL:    cfg.IncusURL(),
			SocketPath: cfg.IncusSocketPath(),
			TLS:        incusTLS,
			Logger:     logger,
		}

		var clientCfgs []incusclient.ClientConfig
		var scope string
		switch {
		case cfg.IncusAllProjects():
			c := baseCfg
			c.AllProjects = true
			clientCfgs = append(clientCfgs, c)
			scope = "all-projects"
		case len(cfg.IncusProjects()) > 0:
			for _, p := range cfg.IncusProjects() {
				c := baseCfg
				c.Project = p
				clientCfgs = append(clientCfgs, c)
			}
			scope = strings.Join(cfg.IncusProjects(), ",")
		default:
			c := baseCfg
			c.Project = cfg.IncusProject()
			clientCfgs = append(clientCfgs, c)
			if scope = cfg.IncusProject(); scope == "" {
				scope = "default"
			}
		}

		for _, cc := range clientCfgs {
			incusClient, err := incusclient.NewClient(cc)
			if err != nil {
				return fmt.Errorf("creating incus client: %w", err)
			}
			incusClients = append(incusClients, incusClient)
			incusLister := incusclient.NewWorkloadListerAdapter(incusClient, incusclient.AdapterConfig{
				StateFilter: cfg.IncusStateFilter(),
			}, logger)
			listers = append(listers, incusLister)
		}
		logger.Info("incus lister configured",
			slog.String("endpoint", incusEndpoint(cfg)),
			slog.String("projects", scope),
		)
	}

	if len(listers) == 0 && len(sourceRegistry.DiscoverableSources()) == 0 {
		return fmt.Errorf("no workload listers or discovery sources configured: set DNSWEAVER_PLATFORM to docker, kubernetes, or both; set DNSWEAVER_PROXMOX_URL for Proxmox VE; set DNSWEAVER_INCUS_URL/DNSWEAVER_INCUS_SOCKET_PATH for Incus; or, when running standalone (DNSWEAVER_PLATFORM=none), configure a file-discovery source such as DNSWEAVER_SOURCE_TRAEFIK_FILE_PATHS")
	}

	if len(listers) == 0 {
		logger.Info("running in standalone mode with file discovery only (no workload listers)",
			slog.String("platform", cfg.Platform()),
		)
	}

	rec := reconciler.New(listers, sourceRegistry, providerRegistry,
		reconciler.WithConfig(reconcilerCfg),
		reconciler.WithLogger(logger),
		reconciler.WithUpgradeEvidence(warningUpgradeProducers(), providerManager.IsFullyReady),
	)

	doReconcile := func(reason string) bool {
		if ctx.Err() != nil || !providerManager.ReconciliationAllowed() {
			return false
		}
		result, err := rec.Reconcile(ctx)
		if err != nil {
			logger.Error("reconciliation failed",
				slog.String("reason", reason),
				slog.String("error", err.Error()),
			)
			return errors.Is(err, reconciler.ErrListingWorkloads) && ctx.Err() == nil
		}
		logger.Info("reconciliation complete",
			slog.String("reason", reason),
			slog.Int("created", result.CreatedCount()),
			slog.Int("deleted", result.DeletedCount()),
			slog.Int("skipped", len(result.Skipped())),
			slog.Int("errors", result.FailedCount()),
			slog.Duration("duration", result.Duration()),
		)
		return false
	}

	gate := newReconcileGate(doReconcile)
	triggerReconcile := gate.trigger

	// Set reconcile callback on K8s watcher (now that triggerReconcile exists)
	if k8sWatcher != nil {
		k8sWatcher.SetReconcileFunc(triggerReconcile)
	}

	// Initialize Docker event watcher (#5)
	var dockerWatcher *watcher.Watcher
	if dockerClient != nil {
		dockerWatcher = watcher.New(dockerClient, triggerReconcile,
			watcher.WithLogger(logger),
			watcher.WithConfig(watcher.Config{
				DebounceInterval:  2 * time.Second,
				ReconnectInterval: 5 * time.Second,
			}),
		)
	}

	// Initialize Incus event watcher(s) for near-instant DNS updates (#132).
	// One watcher per Incus client (one per project, or a single all-projects
	// watcher).
	var incusWatchers []*incusclient.WorkloadWatcher
	for _, incusClient := range incusClients {
		incusWatchers = append(incusWatchers,
			incusclient.NewWatcher(incusClient, triggerReconcile,
				incusclient.WithWatcherLogger(logger),
			),
		)
	}

	// Initialize file watcher for sources with file discovery (#22)
	var fileWatcher *source.FileWatcher
	if cfg.HasFileDiscovery() {
		// The watcher is shared by all sources, so it polls at the shortest
		// configured interval (DNSWEAVER_SOURCE_<NAME>_POLL_INTERVAL /
		// file_discovery.poll_interval).
		watcherOpts := []source.FileWatcherOption{source.WithWatcherLogger(logger)}
		pollInterval := cfg.FileDiscoveryPollInterval()
		if pollInterval > 0 {
			watcherOpts = append(watcherOpts, source.WithPollInterval(pollInterval))
		}
		logger.Info("file discovery enabled, starting file watcher",
			slog.Duration("poll_interval", pollInterval),
		)
		fileWatcher = source.NewFileWatcher(sourceRegistry,
			func(sourceName string, hostnames []source.Hostname) {
				logger.Info("file watcher detected changes",
					slog.String("source", sourceName),
					slog.Int("hostnames", len(hostnames)),
				)
				triggerReconcile()
			},
			watcherOpts...,
		)
	}

	// Start health server with provider manager status (#10, #125)
	healthServer := health.New(cfg.HealthPort(),
		health.WithLogger(logger),
		health.WithAddress(cfg.HealthAddress()),
		health.WithTimeout(cfg.HealthTimeout()),
		health.WithCheckInterval(cfg.HealthInterval()),
	)

	// The main goroutine runs this for initially ready instances. After
	// Start only the manager's retry loop appends, until Stop joins it.
	var targetRefreshers []*target.Refresher
	prepareTarget := func(ctx context.Context, inst *provider.ProviderInstance) {
		// The first resolution precedes registration. The ready callback
		// requests that scan once routing includes the recovered instance.
		onChange := func() {
			if current, ok := providerRegistry.Get(inst.Name()); ok && current == inst {
				triggerReconcile()
			}
		}
		if refresher := startProviderTarget(ctx, cfg, inst, onChange, logger); refresher != nil {
			targetRefreshers = append(targetRefreshers, refresher)
		}
	}
	providerManager.SetBeforePublish(prepareTarget)

	// Register provider health checkers for /ready endpoint
	// Ready providers get connectivity checks
	for _, inst := range providerRegistry.All() {
		prepareTarget(ctx, inst)
		healthServer.RegisterChecker("provider:"+inst.Name(), func(ctx context.Context) error {
			return inst.Ping(ctx)
		})
	}

	// Register a degraded checker for pending providers (#125)
	// This reports degraded status (not unhealthy) when providers are pending
	healthServer.RegisterDegradedChecker("provider-manager", func(ctx context.Context) (bool, string) {
		if providerManager.PendingCount() > 0 {
			pending := providerManager.PendingProviders()
			names := make([]string, len(pending))
			for i, p := range pending {
				names[i] = p.Name
			}
			return true, fmt.Sprintf("%d providers pending: %v", len(pending), names)
		}
		return false, ""
	})

	// Register recovered-provider callback so health checkers are added
	// when pending providers come online (#127). Must be set before Start().
	providerManager.SetOnProviderReady(func(name string, inst *provider.ProviderInstance) {
		healthServer.RegisterChecker("provider:"+name, func(ctx context.Context) error {
			return inst.Ping(ctx)
		})
		triggerReconcile()
		logger.Info("registered health checker for recovered provider",
			slog.String("provider", name),
		)
	})

	// Start provider manager background retry loop (after health callback is wired)
	if err := providerManager.Start(ctx); err != nil {
		return fmt.Errorf("starting provider manager: %w", err)
	}
	defer providerManager.Stop()

	if err := healthServer.Start(); err != nil {
		return fmt.Errorf("starting health server: %w", err)
	}

	// Start watchers
	if dockerWatcher != nil {
		if err := dockerWatcher.Start(ctx); err != nil {
			return fmt.Errorf("starting docker watcher: %w", err)
		}
	}

	if k8sWatcher != nil {
		if err := k8sWatcher.Start(ctx); err != nil {
			return fmt.Errorf("starting kubernetes watcher: %w", err)
		}
	}

	for _, incusWatcher := range incusWatchers {
		if err := incusWatcher.Start(ctx); err != nil {
			return fmt.Errorf("starting incus watcher: %w", err)
		}
	}

	if fileWatcher != nil {
		if err := fileWatcher.Start(ctx); err != nil {
			return fmt.Errorf("starting file watcher: %w", err)
		}
	}

	startReconciliation := func() {
		if ctx.Err() != nil {
			return
		}
		// Seed the reconciler's known hostnames from the ownership TXT records the
		// providers hold (#40), so an event for a name this instance already manages
		// waits for a full reconciliation after a restart. Withdrawal does not depend
		// on it: each full reconciliation reads the durable markers itself.
		if err := rec.RecoverOwnership(ctx); err != nil {
			logger.Warn("failed to recover ownership state", slog.String("error", err.Error()))
			// Continue anyway - this is not fatal, the next full reconciliation reads the markers itself
		}

		gate.start()
	}

	// Do not scan and write until every auto-mode Pi-hole is known to be v6.
	// Let health checks and provider retries run while version detection is pending.
	var wg sync.WaitGroup
	select {
	case <-providerManager.ReconciliationReady():
		logger.Info("running initial reconciliation")
		startReconciliation()
	default:
		logger.Warn("waiting for Pi-hole auto detection before reconciliation",
			slog.String("configuration", "Set API_VERSION=v6 for a Pi-hole server known to run v6"),
		)
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case <-ctx.Done():
			case <-providerManager.ReconciliationReady():
				logger.Info("Pi-hole API versions confirmed, running initial reconciliation")
				startReconciliation()
			}
		}()
	}

	// Start periodic reconciliation timer as a safety net
	// This catches any missed events and ensures eventual consistency
	if cfg.ReconcileInterval() > 0 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ticker := time.NewTicker(cfg.ReconcileInterval())
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					logger.Debug("periodic reconciliation triggered",
						slog.Duration("interval", cfg.ReconcileInterval()),
					)
					triggerReconcile()
				}
			}
		}()
		logger.Info("periodic reconciliation enabled",
			slog.Duration("interval", cfg.ReconcileInterval()),
		)
	}

	logger.Info("dnsweaver initialized, watching for changes",
		slog.String("platform", cfg.Platform()),
		slog.Int("sources", sourceRegistry.Count()),
		slog.Int("providers", providerRegistry.Count()),
		slog.Int("health_port", cfg.HealthPort()),
		slog.String("health_address", cfg.HealthAddress()),
	)

	// Handle shutdown signals
	// (sigChan registered early — see top of run())

	select {
	case sig := <-sigChan:
		logger.Info("received shutdown signal", slog.String("signal", sig.String()))
	case <-providerManager.FatalInitialization():
		cancel()
	}

	// Graceful shutdown sequence:
	// 1. Mark health as shutting down (returns 503 to load balancers)
	// 2. Stop accepting new events (watchers)
	// 3. Cancel periodic reconciliation
	// 4. Wait for in-flight reconciliation to complete (with timeout)
	// 5. Cancel context and clean up

	logger.Info("shutting down gracefully",
		slog.Duration("timeout", cfg.ShutdownTimeout()),
	)

	// Step 1: Health endpoint returns 503, signaling orchestrators to drain
	healthServer.SetShuttingDown()

	// Step 2: Stop watchers — no new events will trigger reconciliation
	reconcileDone := gate.stop()
	if dockerWatcher != nil {
		dockerWatcher.Stop()
		logger.Debug("docker watcher stopped")
	}
	if k8sWatcher != nil {
		k8sWatcher.Stop()
		logger.Debug("kubernetes watcher stopped")
	}
	for _, incusWatcher := range incusWatchers {
		incusWatcher.Stop()
	}
	if len(incusWatchers) > 0 {
		logger.Debug("incus watchers stopped")
	}
	if fileWatcher != nil {
		fileWatcher.Stop()
		logger.Debug("file watcher stopped")
	}
	// Step 3: Cancel context to stop periodic reconciliation goroutine
	cancel()
	providerManager.Stop()
	wg.Wait()
	stopTargetRefreshers(targetRefreshers)
	if len(targetRefreshers) > 0 {
		logger.Debug("target refreshers stopped")
	}

	logger.Debug("periodic reconciliation stopped")

	// Step 4: Wait for in-flight reconciliation to complete (with timeout)
	select {
	case <-reconcileDone:
		logger.Info("in-flight operations completed")
	case <-time.After(cfg.ShutdownTimeout()):
		logger.Warn("shutdown timeout exceeded, in-flight operations may be incomplete",
			slog.Duration("timeout", cfg.ShutdownTimeout()),
		)
	}

	// Step 5: Shutdown health server
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutdownCancel()
	if err := healthServer.Shutdown(shutdownCtx); err != nil {
		logger.Warn("health server shutdown error", slog.String("error", err.Error()))
	}

	logger.Info("dnsweaver shutdown complete")
	return providerManager.InitializationError()
}

// proxmoxIPVersion resolves the Proxmox address families from config.
// Validation happens during config load — this returns the default for any
// unrecognized value to keep the adapter strict-typed.
func proxmoxIPVersion(cfg *config.Config) proxmoxclient.IPVersion {
	version, err := proxmoxclient.ParseIPVersion(cfg.ProxmoxIPVersion())
	if err != nil {
		return proxmoxclient.IPVersionIPv4
	}
	return version
}

func configuredDockerCompatibilityRoutes(cfg *config.Config) ([]provider.RoutingRule, error) {
	rules := make([]provider.RoutingRule, 0, len(cfg.ProviderInstances))
	for _, instance := range cfg.ProviderInstances {
		rule, err := instance.ToProviderConfig().RoutingRule()
		if err != nil {
			return nil, fmt.Errorf("configuring Docker compatibility routes: %w", err)
		}
		rules = append(rules, rule)
	}
	return rules, nil
}
