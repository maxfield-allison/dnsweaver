// Package provider contains the provider registry for managing multiple provider instances.
package provider

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/maxfield-allison/dnsweaver/pkg/httputil"
)

// HTTPConfig contains HTTP client configuration passed from the framework to providers.
// This allows centralized HTTP settings (timeouts, TLS, user-agent) to be applied
// consistently across all HTTP-based providers.
type HTTPConfig struct {
	// Timeout is the HTTP client timeout.
	Timeout time.Duration

	// TLS is the unified per-instance TLS configuration (custom CA, mTLS,
	// SNI override, min version, skip-verify). Nil or zero means "use
	// stdlib defaults". Providers should pass this verbatim to
	// httputil.NewClient — no per-provider TLS interpretation should be
	// required.
	TLS *httputil.TLSConfig

	// TLSSkipVerify is a legacy convenience shortcut for TLS.InsecureSkip.
	// Retained for back-compat with provider factories that have not yet
	// migrated to the unified TLS struct. Deprecated: prefer TLS.
	TLSSkipVerify bool

	// UserAgent is the User-Agent header to use for requests.
	UserAgent string

	// Logger is the logger to use for HTTP debug logging.
	Logger *slog.Logger
}

// FactoryConfig contains all configuration needed to create a provider instance.
// This is passed to Factory functions and includes both provider-specific config
// and shared HTTP configuration.
type FactoryConfig struct {
	// Context ends when dnsweaver stops. A factory that contacts its backend
	// derives its deadline from it. Nil means no limit from outside.
	Context context.Context

	// Name is the unique instance name for this provider.
	Name string

	// RecordTTL is the instance's effective record TTL, including inheritance.
	// Zero means a caller supplied only provider-specific configuration.
	RecordTTL int

	// InstanceID is the stable owner of persisted DNS claims. A provider
	// requiring atomic ownership must reject an empty value.
	InstanceID string

	// OwnershipStorage is the selected DNS claim layout (legacy or compact).
	// Providers that can mutate only one layout must reject the other.
	OwnershipStorage string

	// DryRun disables startup and runtime mutations for providers that probe
	// their write path. These providers can still read inventory.
	DryRun bool

	// Offline asks only whether the configuration can produce a provider. A
	// factory that would contact its backend must skip that call. The result is
	// discarded and never reads or writes DNS records.
	Offline bool

	// ProviderConfig contains provider-specific key-value configuration.
	ProviderConfig map[string]string

	// HTTP contains shared HTTP client configuration.
	HTTP HTTPConfig
}

// Factory is a function that creates a new provider instance from configuration.
type Factory func(cfg FactoryConfig) (Provider, error)

// WithTimeout returns a context for one request of the factory.
func (c FactoryConfig) WithTimeout(timeout time.Duration) (context.Context, context.CancelFunc) {
	parent := c.Context
	if parent == nil {
		parent = context.Background()
	}
	return context.WithTimeout(parent, timeout)
}

// filteredStore is a store that keeps the names of all zones, and the zone that
// one instance lists there.
type filteredStore struct {
	id   ProviderIdentity
	zone string
}

// configuredRecord is the provider type of an instance, and the record that it is
// configured to write for a name.
type configuredRecord struct {
	typeName, target string
	recordType       RecordType
}

// Registry manages provider type factories and active provider instances.
type Registry struct {
	mu               sync.RWMutex
	factories        map[string]Factory           // type name -> factory function
	priority         map[string]int               // configured position, including temporarily unavailable providers
	configured       map[string]configuredRecord  // every configured instance, including temporarily unavailable ones
	identities       map[string]ProviderIdentity  // backend of each provider that was built, whether or not it started
	filteredStores   map[string]filteredStore     // the store of each provider that was built and is ZoneFiltered
	instances        []*ProviderInstance          // instances in priority order
	byName           map[string]*ProviderInstance // instance name -> instance
	instanceID       string                       // dnsweaver instance ID for multi-instance mode
	ownershipStorage string                       // selected DNS claim layout
	compactOwnership bool
	legacyOwnership  bool
	dryRun           bool
	offline          bool // factories check configuration without contacting backends
	ownershipMutexes map[ProviderIdentity]*sync.Mutex
	logger           *slog.Logger
}

// NewRegistry creates a new provider registry.
func NewRegistry(logger *slog.Logger) *Registry {
	if logger == nil {
		logger = slog.Default()
	}
	return &Registry{
		factories:        make(map[string]Factory),
		identities:       make(map[string]ProviderIdentity),
		filteredStores:   make(map[string]filteredStore),
		instances:        make([]*ProviderInstance, 0),
		byName:           make(map[string]*ProviderInstance),
		ownershipMutexes: make(map[ProviderIdentity]*sync.Mutex),
		logger:           logger,
	}
}

// SetInstanceID sets the dnsweaver instance ID for multi-instance coordination.
// This must be called before creating any provider instances.
func (r *Registry) SetInstanceID(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.instanceID = id
}

// SetDryRun sets the process mode before creating any provider instances.
// It also applies to instances created by the provider manager on retry.
func (r *Registry) SetDryRun(enabled bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.dryRun = enabled
}

// SetCompactOwnership selects DNS-backed compact storage before creating providers.
// Unsupported providers retain their existing capability-specific ownership behavior.
func (r *Registry) SetCompactOwnership(enabled bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.compactOwnership = enabled
	if enabled {
		r.ownershipStorage = ownershipStorageCompact
	} else {
		r.ownershipStorage = ""
	}
}

// SetOwnershipStorage enables compact-aware reads in either DNS storage mode.
func (r *Registry) SetOwnershipStorage(mode string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ownershipStorage = mode
	r.compactOwnership = mode == ownershipStorageCompact
	r.legacyOwnership = mode == "legacy"
}

// RegisterFactory registers a provider factory for a given type.
func (r *Registry) RegisterFactory(typeName string, factory Factory) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.factories[typeName] = factory
	r.logger.Debug("registered provider factory", slog.String("type", typeName))
}

// FactoryTypes returns the registered provider type names in sorted order.
func (r *Registry) FactoryTypes() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.factoryTypesLocked()
}

func (r *Registry) factoryTypesLocked() []string {
	types := make([]string, 0, len(r.factories))
	for name := range r.factories {
		types = append(types, name)
	}
	sort.Strings(types)
	return types
}

// CheckConfigs builds every provider the way startup does, without contacting
// a backend, and returns all configuration errors. Use a registry made for the
// check: it keeps the offline instances so that conflicts between providers
// are found too.
func (r *Registry) CheckConfigs(configs []ProviderInstanceConfig) error {
	r.mu.Lock()
	r.offline = true
	r.mu.Unlock()

	var errs []error
	for _, cfg := range configs {
		if err := r.CreateInstance(cfg); err != nil {
			errs = append(errs, fmt.Errorf("providers[%s]: %w", cfg.Name, err))
		}
	}
	return errors.Join(errs...)
}

// CreateInstance creates and registers a provider instance from configuration.
func (r *Registry) CreateInstance(cfg ProviderInstanceConfig) error {
	inst, err := r.buildInstance(context.Background(), cfg, nil)
	if err != nil {
		return err
	}
	return r.publish(cfg, inst)
}

// buildBackend constructs the client without publishing it or probing readiness.
// Version detection uses the same TLS and factory settings as startup. A factory
// can wait for its backend, so it runs without the lock that reconciliation of
// the other instances needs.
func (r *Registry) buildBackend(ctx context.Context, cfg ProviderInstanceConfig) (Provider, error) {
	r.mu.RLock()
	factory, ok := r.factories[cfg.TypeName]
	known := r.factoryTypesLocked()
	factoryCfg := FactoryConfig{
		Context:          ctx,
		Name:             cfg.Name,
		RecordTTL:        cfg.TTL,
		InstanceID:       r.instanceID,
		OwnershipStorage: r.ownershipStorage,
		DryRun:           r.dryRun,
		Offline:          r.offline,
		ProviderConfig:   cfg.ProviderConfig,
	}
	r.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("unknown provider type %q (known types: %s)", cfg.TypeName, strings.Join(known, ", "))
	}

	// Build FactoryConfig with HTTP settings, lifting any per-instance TLS
	// settings out of ProviderConfig so every HTTP-based factory consumes
	// them through the same shared HTTPConfig.TLS field rather than each
	// re-parsing the map. The TLS_* keys are added to providerConfigFields
	// in internal/config and so always live in the map when set.
	tlsCfg, err := extractTLSConfig(cfg.ProviderConfig, cfg.Name)
	if err != nil {
		return nil, fmt.Errorf("invalid TLS configuration for provider %q: %w", cfg.Name, err)
	}
	if tlsCfg != nil {
		if _, buildErr := tlsCfg.Build(); buildErr != nil {
			return nil, fmt.Errorf("invalid TLS configuration for provider %q: %w", cfg.Name, buildErr)
		}
	}
	factoryCfg.HTTP = HTTPConfig{
		TLS:           tlsCfg,
		TLSSkipVerify: tlsCfg != nil && tlsCfg.InsecureSkip,
		Logger:        r.logger,
	}

	// Create the underlying provider
	provider, err := factory(factoryCfg)
	if err != nil {
		return nil, fmt.Errorf("creating provider %s: %w", cfg.Name, err)
	}
	return provider, nil
}

func (r *Registry) buildInstance(ctx context.Context, cfg ProviderInstanceConfig, prepared Provider) (*ProviderInstance, error) {
	if err := r.checkInstance(cfg); err != nil {
		return nil, err
	}
	provider := prepared
	if provider == nil {
		var err error
		provider, err = r.buildBackend(ctx, cfg)
		if err != nil {
			return nil, err
		}
	}
	return r.wrapInstance(cfg, provider)
}

// checkInstance refuses a configuration before anything contacts its backend.
func (r *Registry) checkInstance(cfg ProviderInstanceConfig) error {
	r.mu.RLock()
	defer r.mu.RUnlock()

	// Validate configuration
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("invalid configuration for provider %q: %w", cfg.Name, err)
	}
	if cfg.TypeName == "route53" {
		// Route 53's only mutation path couples each answer with its exact
		// legacy TXT claim. No mode may infer authority from an unclaimed
		// answer or use generic CRUD as a fallback.
		if !r.legacyOwnership || r.instanceID == "" ||
			(cfg.Mode != "" && cfg.Mode != ModeManaged) ||
			(cfg.AdoptExisting != nil && *cfg.AdoptExisting) || cfg.AdoptExistingAllowOverrides {
			return fmt.Errorf("route53 requires managed mode, ownership tracking with legacy storage, a stable instance ID, and adoption disabled")
		}
	}

	// Check for duplicate names
	if _, exists := r.byName[cfg.Name]; exists {
		return fmt.Errorf("provider instance %q already exists", cfg.Name)
	}
	return nil
}

// wrapInstance adds the ownership storage and the routing rule to a backend.
func (r *Registry) wrapInstance(cfg ProviderInstanceConfig, provider Provider) (*ProviderInstance, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.identities[cfg.Name] = IdentityOf(provider)
	if filtered, ok := provider.(ZoneFiltered); ok {
		store, zone := filtered.FilteredStore()
		r.filteredStores[cfg.Name] = filteredStore{ProviderIdentity{Type: r.identities[cfg.Name].Type, Endpoint: store}, zone}
	}
	if (r.compactOwnership || r.legacyOwnership) && provider.Capabilities().SupportsOwnershipTXT {
		identity := IdentityOf(provider)
		zone := cfg.ProviderConfig["ZONE"]
		if identity.Type == "cloudflare" {
			zone = ""
		}
		if zone == "" && identity.Type != "cloudflare" {
			zone = identity.Zone
		}
		_, resolvable := provider.(OwnershipZoneResolver)
		if zone != "" || resolvable {
			mutex := r.ownershipMutexes[identity]
			if mutex == nil {
				mutex = &sync.Mutex{}
				r.ownershipMutexes[identity] = mutex
			}
			if enabler, ok := provider.(interface{ EnableCompactOwnership() }); ok {
				enabler.EnableCompactOwnership()
			}
			if r.legacyOwnership {
				if enabler, ok := provider.(interface{ EnableLegacyOwnership() }); ok {
					enabler.EnableLegacyOwnership()
				}
			}
			storage, err := NewCompactOwnershipProvider(provider, r.instanceID, zone, r.logger, mutex)
			if err != nil {
				return nil, fmt.Errorf("configuring compact ownership for %s: %w", cfg.Name, err)
			}
			storage.legacy = r.legacyOwnership
			provider = storage
			r.logger.Info("DNS ownership storage enabled", "provider", cfg.Name, "owner", r.instanceID, "compact", r.compactOwnership)
		} else {
			r.logger.Info("using provider-native ownership", "provider", cfg.Name, "reason", "no DNS zone enumeration")
		}
	}

	rule, err := cfg.RoutingRule()
	if err != nil {
		return nil, err
	}
	// Create provider instance
	instance := &ProviderInstance{
		Provider:                    provider,
		Matcher:                     rule.Matcher,
		RecordType:                  cfg.RecordType,
		Target:                      cfg.Target,
		TTL:                         cfg.TTL,
		Mode:                        cfg.Mode,
		AdoptExisting:               cfg.AdoptExisting,
		AdoptExistingAllowOverrides: cfg.AdoptExistingAllowOverrides,
		RequireSelection:            cfg.RequireSelection,
		InstanceID:                  r.instanceID,
		MetadataFilters:             cfg.MetadataFilters,
		Identity:                    IdentityOf(provider),
	}

	// Default to managed mode if not set
	if instance.Mode == "" {
		instance.Mode = ModeManaged
	}

	if err := r.checkSharedBackendLocked(instance); err != nil {
		return nil, err
	}
	return instance, nil
}

// checkSharedBackendLocked refuses an instance that disagrees with a running
// one of the same backend on a setting that belongs to the backend.
func (r *Registry) checkSharedBackendLocked(instance *ProviderInstance) error {
	for _, other := range r.instances {
		if other.Identity != instance.Identity {
			continue
		}
		if other.RequireSelection != instance.RequireSelection {
			return fmt.Errorf("providers %q and %q share a backend and must agree on require_selection", other.Name(), instance.Name())
		}
		if other.Provider.Capabilities().SupportsOwnershipTXT != instance.Provider.Capabilities().SupportsOwnershipTXT {
			return fmt.Errorf("providers %q and %q share a backend and must agree on where ownership is kept", other.Name(), instance.Name())
		}
	}
	return nil
}

// Recheck conflicts after readiness. Another registration can finish while a
// client is being checked outside the registry lock.
func (r *Registry) publish(cfg ProviderInstanceConfig, instance *ProviderInstance) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.byName[cfg.Name]; exists {
		return fmt.Errorf("provider instance %q already exists", cfg.Name)
	}
	if err := r.checkSharedBackendLocked(instance); err != nil {
		return err
	}
	r.expectLocked(cfg)
	r.instances = append(r.instances, instance)
	if r.priority != nil {
		sort.SliceStable(r.instances, func(i, j int) bool { return r.priority[r.instances[i].Name()] < r.priority[r.instances[j].Name()] })
	}
	r.byName[cfg.Name] = instance

	r.logger.Info("created provider instance",
		slog.String("name", cfg.Name),
		slog.String("type", cfg.TypeName),
		slog.String("record_type", string(cfg.RecordType)),
		slog.String("target", cfg.Target),
		slog.String("mode", string(instance.Mode)),
	)

	return nil
}

// Get returns a provider instance by name.
func (r *Registry) Get(name string) (*ProviderInstance, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	p, ok := r.byName[name]
	return p, ok
}

// UnstartedSiblings returns, for each running instance, a configured one that
// has not started and can share its backend. Until that one starts, nobody knows
// which records it wants there. One whose provider could not even be built has
// not shown its backend, so it counts for every instance of its type.
func (r *Registry) UnstartedSiblings() map[string]string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	siblings := make(map[string]string)
	for name, missing := range r.configured {
		if r.byName[name] != nil {
			continue
		}
		_, known := r.identities[name]
		for _, instance := range r.instances {
			if r.configured[instance.Name()].typeName != missing.typeName || known && !r.shareStoreLocked(name, instance.Name()) {
				continue
			}
			first, found := siblings[instance.Name()]
			if !found || r.priority[name] < r.priority[first] || r.priority[name] == r.priority[first] && name < first {
				siblings[instance.Name()] = name
			}
		}
	}
	return siblings
}

// shareStoreLocked reports whether two instances that were built can see the
// same records.
func (r *Registry) shareStoreLocked(first, second string) bool {
	a, b := r.identities[first], r.identities[second]
	if a == b {
		return true
	}
	storeA, filteredA := r.filteredStores[first]
	storeB, filteredB := r.filteredStores[second]
	return filteredA && filteredB && storeA.id == storeB.id && zonesOverlap(storeA.zone, storeB.zone)
}

// StoreOf identifies the store that holds the records of an instance. Instances
// with different identities can have the same one.
func (r *Registry) StoreOf(instance *ProviderInstance) ProviderIdentity {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if store, filtered := r.filteredStores[instance.Name()]; filtered {
		return store.id
	}
	return instance.Identity
}

// SharingStore returns the other running instances that can see the records of
// this one although their identities differ.
func (r *Registry) SharingStore(instance *ProviderInstance) []*ProviderInstance {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var sharing []*ProviderInstance
	for _, other := range r.instances {
		if other.Identity != instance.Identity && r.shareStoreLocked(instance.Name(), other.Name()) {
			sharing = append(sharing, other)
		}
	}
	return sharing
}

// Unstarted reports whether an instance is configured and has not started.
func (r *Registry) Unstarted(name string) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	_, configured := r.configured[name]
	return configured && r.byName[name] == nil
}

// ConfiguredRecord returns the type and the target that an instance is configured
// to write, whether or not it has started. A target that is resolved at runtime
// can be empty or differ.
func (r *Registry) ConfiguredRecord(name string) Record {
	r.mu.RLock()
	defer r.mu.RUnlock()
	configured := r.configured[name]
	return Record{Type: configured.recordType, Target: configured.target}
}

// expect records an instance that is configured, whether or not it has started.
func (r *Registry) expect(cfg ProviderInstanceConfig) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.expectLocked(cfg)
}

func (r *Registry) expectLocked(cfg ProviderInstanceConfig) {
	if r.configured == nil {
		r.configured = make(map[string]configuredRecord)
	}
	r.configured[cfg.Name] = configuredRecord{cfg.TypeName, cfg.Target, cfg.RecordType}
}

// RoutingView provides read access to the provider roster and its routing data.
type RoutingView interface {
	All() []*ProviderInstance
	Get(name string) (*ProviderInstance, bool)
	Unstarted(name string) bool
	UnstartedSiblings() map[string]string
	ConfiguredRecord(name string) Record
	StoreOf(instance *ProviderInstance) ProviderIdentity
	SharingStore(instance *ProviderInstance) []*ProviderInstance
}

// SnapshotRouting captures ready providers and pending configuration together.
// It shares the provider instances so their live clients remain usable.
func (r *Registry) SnapshotRouting() RoutingView {
	r.mu.RLock()
	defer r.mu.RUnlock()

	return &Registry{
		priority:       maps.Clone(r.priority),
		configured:     maps.Clone(r.configured),
		identities:     maps.Clone(r.identities),
		filteredStores: maps.Clone(r.filteredStores),
		instances:      slices.Clone(r.instances),
		byName:         maps.Clone(r.byName),
	}
}

// All returns all provider instances in priority order.
func (r *Registry) All() []*ProviderInstance {
	r.mu.RLock()
	defer r.mu.RUnlock()

	// Return a copy to prevent external modification
	result := make([]*ProviderInstance, len(r.instances))
	copy(result, r.instances)
	return result
}

// MatchingProviders returns automatic matches for an unselected hostname.
// The order matches the priority order from DNSWEAVER_INSTANCES.
//
// This domain-only variant ignores MetadataFilters. Prefer
// MatchingProvidersForHostname when full hostname metadata is available so
// that DNSWEAVER_{NAME}_ENTRYPOINTS-style scoping takes effect.
func (r *Registry) MatchingProviders(hostname string) []*ProviderInstance {
	r.mu.RLock()
	defer r.mu.RUnlock()

	var matches []*ProviderInstance
	for _, inst := range r.instances {
		if !inst.RequireSelection && inst.Matches(hostname) {
			matches = append(matches, inst)
		}
	}

	return matches
}

// MatchingProvidersForHostname returns automatic instances that match
// the given hostname AND satisfy any configured metadata filters. The order
// matches the priority order from DNSWEAVER_INSTANCES, so callers can pick
// the first match for first-match-wins precedence.
func (r *Registry) MatchingProvidersForHostname(hostname string, metadata map[string]string) []*ProviderInstance {
	r.mu.RLock()
	defer r.mu.RUnlock()

	var matches []*ProviderInstance
	for _, inst := range r.instances {
		if !inst.RequireSelection && inst.MatchesWithMetadata(hostname, metadata) {
			matches = append(matches, inst)
		}
	}

	return matches
}

// FirstMatchingProvider returns the first automatic match for the hostname.
// Returns nil if no provider matches.
func (r *Registry) FirstMatchingProvider(hostname string) *ProviderInstance {
	r.mu.RLock()
	defer r.mu.RUnlock()

	for _, inst := range r.instances {
		if !inst.RequireSelection && inst.Matches(hostname) {
			return inst
		}
	}

	return nil
}

// PingAll checks connectivity to all provider instances.
// Returns a map of instance name to error (nil if healthy).
func (r *Registry) PingAll(ctx context.Context) map[string]error {
	r.mu.RLock()
	instances := make([]*ProviderInstance, len(r.instances))
	copy(instances, r.instances)
	r.mu.RUnlock()

	results := make(map[string]error, len(instances))
	for _, inst := range instances {
		err := inst.Ping(ctx)
		results[inst.Name()] = err
		if err != nil {
			r.logger.Warn("provider ping failed",
				slog.String("provider", inst.Name()),
				slog.String("error", err.Error()),
			)
		}
	}

	return results
}

// Remove removes a provider instance by name.
// Returns true if the provider was found and removed, false otherwise.
func (r *Registry) Remove(name string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()

	inst, ok := r.byName[name]
	if !ok {
		return false
	}

	// Nothing waits for an instance that was removed on purpose.
	delete(r.byName, name)
	delete(r.configured, name)
	delete(r.identities, name)
	delete(r.filteredStores, name)

	// Remove from instances slice
	for i, p := range r.instances {
		if p == inst {
			r.instances = append(r.instances[:i], r.instances[i+1:]...)
			break
		}
	}

	r.logger.Debug("removed provider instance", slog.String("name", name))
	return true
}

// Close cleanly shuts down all provider instances.
// This allows providers to release resources if needed.
func (r *Registry) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()

	var firstErr error
	for _, inst := range r.instances {
		// Providers holding long-lived resources (e.g. SSH/SFTP sessions)
		// implement Closer; release them on shutdown.
		if closer, ok := inst.Provider.(Closer); ok {
			if err := closer.Close(); err != nil {
				r.logger.Warn("error closing provider instance",
					slog.String("name", inst.Name()),
					slog.String("error", err.Error()),
				)
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
		}
		r.logger.Debug("closing provider instance", slog.String("name", inst.Name()))
	}

	r.instances = nil
	r.byName = make(map[string]*ProviderInstance)

	return firstErr
}

// Count returns the number of registered provider instances.
func (r *Registry) Count() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.instances)
}

// WarnDuplicateIdentities scans all registered instances and emits one WARN
// log entry per group of instances that share the same backend identity AND
// RecordType. Such instances will collide when both match the same hostname
// (one will overwrite the other every reconciliation, see #86), so the
// reconciler resolves the collision via first-match-wins. Surfacing the
// collision once at startup makes the misconfiguration visible without
// spamming a warning on every reconcile.
//
// Intended to be called from main() once after all providers are loaded.
func (r *Registry) WarnDuplicateIdentities() {
	r.mu.RLock()
	defer r.mu.RUnlock()

	type identityKey struct {
		Identity   ProviderIdentity
		RecordType RecordType
	}
	groups := make(map[identityKey][]string, len(r.instances))
	order := make([]identityKey, 0)
	for _, inst := range r.instances {
		k := identityKey{Identity: inst.Identity, RecordType: inst.RecordType}
		if _, seen := groups[k]; !seen {
			order = append(order, k)
		}
		groups[k] = append(groups[k], inst.Name())
	}

	for _, k := range order {
		names := groups[k]
		if len(names) < 2 {
			continue
		}
		// A webhook URL can carry a password, or a token in its query.
		endpoint := k.Identity.Endpoint
		if u, err := url.Parse(endpoint); err == nil && u.Host != "" {
			u.User, u.RawQuery, u.ForceQuery = nil, "", false
			endpoint = u.String()
		}
		r.logger.Warn("multiple provider instances share the same backend identity; only the first to match a hostname will write",
			slog.String("provider_type", k.Identity.Type),
			slog.String("endpoint", endpoint),
			slog.String("zone", k.Identity.Zone),
			slog.String("record_type", string(k.RecordType)),
			slog.Any("instances", names),
			slog.String("winner", names[0]),
			slog.String("hint", "ensure each backend (type+endpoint+zone+record_type) is referenced by at most one DNSWEAVER_INSTANCES entry, or use DNSWEAVER_{NAME}_ENTRYPOINTS / metadata filters to make scopes mutually exclusive"),
		)
	}
}
