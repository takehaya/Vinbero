package cplane

import (
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	"github.com/takehaya/vinbero/pkg/ownership"
)

// Quotas bound what one plugin may hold at once.
//
// The capability model says what a plugin may do; a quota says how much.
// The two answer different questions: a plugin granted `headend` is meant
// to write headend entries, and the question a quota settles is whether a
// bug in it can fill the map and take the entries of every other writer
// with it.
//
// Zero means the default; a negative value means unbounded, which is a
// deliberate escape hatch rather than a value anyone should reach for.
// Observations always have a hard limit of 1,024 host keys per registration.
type Quotas struct {
	MaxMapEntries         int
	MaxPublications       int
	MaxSRPolicyCandidates int
	// MaxHeadendEntries caps owned forwarding keys: v4/v6 headends, MUP
	// uplinks, EVPN peers and EVPN MACs. Equivalent service declarations
	// share one key; shared MUP gates and reverse entries are not charged.
	MaxHeadendEntries int
	// MaxAdvertisedRoutes caps the routes one plugin may originate. It is
	// the quota that reaches other routers: a plugin that advertises
	// without bound spends its peers' memory, not only this node's.
	MaxAdvertisedRoutes int
	// MaxLocalSIDs caps the SIDs one plugin may hold. A locator is finite
	// and shared with vinbero's own allocations.
	MaxLocalSIDs    int
	MaxECMPGroups   int
	MaxProbeTargets int
	MaxObservedKeys int
}

// DefaultQuotas are generous enough that an ordinary plugin never meets
// them and small enough that a runaway one is stopped while the data
// plane is still usable.
func DefaultQuotas() Quotas {
	return Quotas{
		MaxMapEntries:         131072,
		MaxPublications:       1024,
		MaxSRPolicyCandidates: 256,
		MaxHeadendEntries:     4096,
		MaxAdvertisedRoutes:   4096,
		MaxLocalSIDs:          256,
		MaxECMPGroups:         256, MaxProbeTargets: 256,
		MaxObservedKeys: 1024,
	}
}

// withDefaults fills zero fields from DefaultQuotas.
func (q Quotas) withDefaults() Quotas {
	d := DefaultQuotas()
	if q.MaxMapEntries == 0 {
		q.MaxMapEntries = d.MaxMapEntries
	}
	if q.MaxPublications == 0 {
		q.MaxPublications = d.MaxPublications
	}
	if q.MaxSRPolicyCandidates == 0 {
		q.MaxSRPolicyCandidates = d.MaxSRPolicyCandidates
	}
	if q.MaxHeadendEntries == 0 {
		q.MaxHeadendEntries = d.MaxHeadendEntries
	}
	if q.MaxAdvertisedRoutes == 0 {
		q.MaxAdvertisedRoutes = d.MaxAdvertisedRoutes
	}
	if q.MaxLocalSIDs == 0 {
		q.MaxLocalSIDs = d.MaxLocalSIDs
	}
	if q.MaxECMPGroups == 0 {
		q.MaxECMPGroups = d.MaxECMPGroups
	}
	if q.MaxProbeTargets == 0 {
		q.MaxProbeTargets = d.MaxProbeTargets
	}
	if q.MaxObservedKeys <= 0 || q.MaxObservedKeys > d.MaxObservedKeys {
		q.MaxObservedKeys = d.MaxObservedKeys
	}
	return q
}

// QuotaError reports a refused resource declaration.
type QuotaError = ownership.QuotaError

// limit reports the effective cap, and whether one applies at all.
func limitOf(n int) (int, bool) {
	if n < 0 {
		return 0, false
	}
	return n, true
}

// PluginStats is what an operator can see about one running plugin.
//
// A plugin that has fallen behind, that is restarting in a loop, or that
// is quietly refusing every event looks identical from outside to one
// that has nothing to do. These counters are what tell those apart, which
// is the whole reason a sandboxed component needs them: nothing else about
// it is observable.
//
// It is the caller's own copy: nothing in it shares memory with the running
// registration, so editing it changes nothing about the plugin.
type PluginStats struct {
	Publications                            int
	PublicationState                        string
	Backend                                 string
	NativeID, NativeVersion, NativeIdentity string
	Input                                   *v1.CplaneInputPolicy
	InputReady                              bool
	InputFault                              string
	CleanupPending                          bool
	DesiredRevision, AppliedRevision        uint64
	OutputFailure                           string
	Name                                    string
	// Capabilities and Behaviors are what it was granted and what it
	// claimed, so an operator can check a deployment without reading back
	// the registration.
	Capabilities []string
	Behaviors    []uint16
	Families     []string
	// DeliveryIdle reports that accepted deliveries and replay barriers have
	// finished, with no replay being held or owed. It is a point-in-time
	// observation, not a promise about future events or periodic ticks.
	DeliveryIdle bool
	// Scope is where those capabilities may be exercised. It is reported
	// beside them because neither half describes the grant on its own.
	Scope Scope
	// DroppedEvents counts event batches discarded because the plugin
	// could not keep up.
	DroppedEvents uint64
	// Restarts counts instances lost to a trap or an overrun budget since
	// the last successful delivery or tick to an instance that had finished
	// its replay, or the larger count of consecutive tick failures or
	// observation failures since the last successful self replay.
	// The plugin is stopped once it exceeds the limit.
	Restarts int
	// Quarantined counts events the plugin asked the host to stop
	// redelivering.
	Quarantined uint64
	// UnnamedRoutes counts the routes an input policy skipped because the
	// host could not encode them and cannot name their path.
	UnnamedRoutes uint64
	// Snapshots counts rib replays delivered to it.
	Snapshots uint64
	// Dead reports a plugin left stopped after repeated failures. The
	// state of a plugin with an input policy is removed, CleanupPending
	// until that succeeded; a plugin without one keeps its state
	// installed, simply no longer fed.
	Dead bool
	// PendingDeclarations is how many of its declarations are waiting on
	// something that does not exist yet, retried in the background. A
	// plugin stuck this way looks idle in every other counter.
	PendingDeclarations int
	SuppressedRoutes    int
	// HeadendEntries, AdvertisedRoutes and LocalSIDs are what it holds
	// right now, against the quota that bounds each.
	HeadendEntries   int
	AdvertisedRoutes int
	LocalSIDs        int
	Quotas           Quotas
	// MemoryPages, MemoryPeakPages and MemoryMaxPages describe a WASM
	// plugin's linear memory in 64 KiB pages: the running instance's size,
	// the largest size any instance of this registration reached, and the
	// limit. Linear memory never shrinks, so MemoryPages is also the running
	// instance's high-water mark; the peak keeps the figure of an instance
	// that was lost to a restart, such as one that ran out of memory. All
	// three are zero for a native plugin, whose memory is not bounded.
	MemoryPages, MemoryPeakPages, MemoryMaxPages uint32
	// Since is when the current instance started.
	Since time.Time
}

// memoryReporter is implemented by backends whose guest memory is bounded.
type memoryReporter interface{ MemoryStats() wasm.MemoryStats }

func instanceMemory(inst pluginInstance) wasm.MemoryStats {
	if r, ok := inst.(memoryReporter); ok {
		return r.MemoryStats()
	}
	return wasm.MemoryStats{}
}

// counters is the mutable half of a plugin's statistics.
type counters struct {
	mu          sync.Mutex
	quarantined uint64
	unnamed     uint64
	snapshots   uint64
	since       time.Time
	// memoryPeak is the largest linear memory, in pages, of the instances
	// this registration has replaced.
	memoryPeak uint32
}

func newCounters() *counters {
	return &counters{since: time.Now()}
}

func (c *counters) addQuarantined(n int) {
	if n <= 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.quarantined += uint64(n)
}

// addUnnamed counts a route skipped as unnamed and returns the count.
func (c *counters) addUnnamed() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.unnamed++
	return c.unnamed
}

func (c *counters) unnamedRoutes() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.unnamed
}

func (c *counters) addSnapshot() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.snapshots++
}

// restarted records that the instance was replaced, which resets the
// clock: Since describes the instance that is running, not the
// registration.
func (c *counters) restarted() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.since = time.Now()
}

// retired keeps the memory figure of an instance that is being replaced.
func (c *counters) retired(memory wasm.MemoryStats) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.memoryPeak = max(c.memoryPeak, memory.Pages)
}

func (c *counters) snapshot() (quarantined, snapshots uint64, since time.Time, memoryPeak uint32) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.quarantined, c.snapshots, c.since, c.memoryPeak
}

// Stats returns what is known about every running plugin, sorted by name
// so two snapshots can be diffed.
func (m *Manager) Stats() []PluginStats {
	m.mu.Lock()
	plugins := make([]*plugin, 0, len(m.plugins))
	for _, p := range m.plugins {
		plugins = append(plugins, p)
	}
	m.mu.Unlock()

	out := make([]PluginStats, 0, len(plugins))
	for _, p := range plugins {
		out = append(out, m.statsFor(p))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// StatsFor returns what is known about one plugin.
func (m *Manager) StatsFor(name string) (PluginStats, bool) {
	m.mu.Lock()
	p, ok := m.plugins[name]
	m.mu.Unlock()
	if !ok {
		return PluginStats{}, false
	}
	return m.statsFor(p), true
}

func (p *plugin) restartCountLocked() int {
	n := max(p.restarts, p.tickFailures)
	if p.worker != nil {
		n = max(n, int(p.worker.observationFailures.Load()), int(p.worker.publicationFailures.Load()))
	}
	return n
}

// statsFor gathers one plugin's numbers.
func (m *Manager) statsFor(p *plugin) PluginStats {
	m.mu.Lock()
	restarts := p.restartCountLocked()
	dead := p.isDead()
	reg := p.reg
	memory := instanceMemory(p.inst)
	idle := !dead && !p.snapshotting && p.pendingSnapshots == 0 && !p.ops.inputRecoveryPending() && p.worker.idle()
	m.mu.Unlock()
	// What is returned must not reach the running registration. Its input
	// policy decides what the plugin is delivered and delegated, and is what
	// a later registration is compared with.
	ownRegistrationAuthority(&reg)
	reg.Input = proto.Clone(reg.Input).(*v1.CplaneInputPolicy)
	families := make([]string, 0, len(reg.Families))
	for _, family := range reg.Families {
		families = append(families, string(family))
	}
	sort.Strings(families)

	quarantined, snapshots, since, memoryPeak := p.counters.snapshot()
	owner := p.ops.Owner()
	ready, fault, cleanup := p.ops.inputStateForStats()
	desired, applied, failure := p.ops.OutputState()
	forwarding, inventoryErr := p.ops.services.forwardingCount(owner)
	for _, af := range []AddressFamily{AFv4, AFv6} {
		count, err := p.ops.headend.OwnedCount(owner, af)
		forwarding += count
		inventoryErr = errors.Join(inventoryErr, err)
	}
	if inventoryErr != nil {
		if failure != "" {
			failure += "; "
		}
		failure += fmt.Sprintf("forwarding inventory incomplete: %v", inventoryErr)
	}
	published := m.publications.get(p.name)
	return PluginStats{
		Publications: len(published.values), PublicationState: published.state,
		Backend: reg.Backend, NativeID: reg.NativeID, NativeVersion: reg.NativeVersion, NativeIdentity: reg.NativeIdentity,
		Name:  p.name,
		Input: reg.Input, InputReady: ready, InputFault: fault, CleanupPending: cleanup, DesiredRevision: desired, AppliedRevision: applied, OutputFailure: failure,
		Capabilities:        reg.Capabilities.Names(),
		Scope:               reg.Scope,
		Behaviors:           reg.Behaviors,
		Families:            families,
		DeliveryIdle:        idle,
		DroppedEvents:       p.worker.droppedCount(),
		Restarts:            restarts,
		Quarantined:         quarantined,
		UnnamedRoutes:       p.counters.unnamedRoutes(),
		Snapshots:           snapshots,
		Dead:                dead,
		PendingDeclarations: p.ops.PendingDeclarations(),
		SuppressedRoutes:    int(p.ops.suppressed.Load()),
		HeadendEntries:      forwarding,
		AdvertisedRoutes:    m.advertise.LiveCount(owner),
		LocalSIDs:           m.localSIDs.LiveCount(owner),
		Quotas:              m.quotas,
		MemoryPages:         memory.Pages,
		MemoryPeakPages:     max(memoryPeak, memory.Pages),
		MemoryMaxPages:      memory.MaxPages,
		Since:               since,
	}
}
