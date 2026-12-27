package cplane

import (
	"fmt"
	"iter"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
)

const publishKind = v1.PluginApplyKind_PLUGIN_APPLY_KIND_PUBLISH
const maxPublicationKeys = 1 << 16

func decodePublications(items []*v1.PluginPublication, limit int) (map[string]string, error) {
	if limit < 0 || limit > maxPublicationKeys {
		limit = maxPublicationKeys
	}
	if len(items) > limit {
		return nil, fmt.Errorf("publication quota %d exceeded", limit)
	}
	values := make(map[string]string, len(items))
	total := 0
	for _, item := range items {
		key := string(item.GetKey())
		total += len(item.GetValue())
		if len(key) == 0 || len(key) > 256 || len(item.GetValue()) > 4096 || total > 4<<20 {
			return nil, fmt.Errorf("publish: need a 1..256 byte key, at most 4096 bytes per value and 4 MiB of values")
		}
		if _, dup := values[key]; dup {
			return nil, fmt.Errorf("publish: duplicate key %q", key)
		}
		values[key] = string(item.Value)
	}
	return values, nil
}

func (s Scope) observationSources() (host, publishers []string) {
	for _, topic := range s.Observe {
		if strings.HasPrefix(topic, "map:") {
			continue
		}
		if name, ok := strings.CutPrefix(topic, "plugin:"); ok {
			publishers = append(publishers, name)
		} else {
			host = append(host, topic)
		}
	}
	return
}

func (s Scope) hasPublications() bool {
	return slices.ContainsFunc(s.Observe, func(t string) bool { return strings.HasPrefix(t, "plugin:") })
}

func validateTopics(topics []string) error {
	for _, topic := range topics {
		kind, name, ok := strings.Cut(topic, ":")
		if ok && name != "" {
			switch kind {
			case "link", "peer", "route":
				continue // HostFeed.filters validates the selector against the host.
			case "map":
				if mapID.MatchString(name) {
					continue
				}
			case "plugin":
				if bpf.ValidatePluginBundleName(name) == nil {
					continue
				}
			}
		}

		return fmt.Errorf("invalid observation topic %q", topic)
	}
	return nil
}

// CheckObservationGuest checks a reader's negotiated features and buffer
// in both the daemon and the conformance harness.
func (s Scope) CheckObservationGuest(limits wasm.Limits, features uint64) error {
	if !slices.ContainsFunc(s.Observe, func(t string) bool { return !strings.HasPrefix(t, "map:") }) {
		return nil
	}
	// Room for the largest key and value plus the event envelope.
	minimum := 1024
	if s.hasPublications() {
		minimum = 4608
	}
	if envelopeBufferLimit(Registration{Limits: limits}) < minimum {
		return fmt.Errorf("%w: observations require a buffer of at least %d bytes", wasm.ErrAdmission, minimum)
	}
	if features&wasm.FeatureObservation == 0 {
		return fmt.Errorf("%w: observation grant requires guest observation support", wasm.ErrAdmission)
	}
	return nil
}

// Snapshots are immutable. A reader keeps its own reference even when a
// commit replaces the whole set while the reader is sending a batch.
type publicationSnapshot struct {
	state  string
	values map[string]string
	timer  *time.Timer
}

var absent = &publicationSnapshot{state: "absent"}
var pendingPublication = &publicationSnapshot{state: "pending"}

// mu protects the name index and subscriptions. Nothing here waits on a
// plugin lock. A publisher only queues a wake for each interested reader.
type publicationBook struct {
	mu      sync.Mutex
	sets    map[string]*publicationSnapshot
	readers map[string]map[*publicationFeed]bool
}

func (b *publicationBook) get(name string) *publicationSnapshot {
	b.mu.Lock()
	defer b.mu.Unlock()
	if s := b.sets[name]; s != nil {
		return s
	}
	return absent
}

// Publications iterates one immutable snapshot in byte order by key.
func (m *Manager) Publications(name string) (string, iter.Seq2[string, string]) {
	s := m.publications.get(name)
	return s.state, func(yield func(string, string) bool) {
		for _, k := range slices.Sorted(maps.Keys(s.values)) {
			if !yield(k, s.values[k]) {
				return
			}
		}
	}
}

func (b *publicationBook) replaceLocked(name string, next *publicationSnapshot) {
	old := b.sets[name]
	if old == next {
		return
	}
	if old != nil && old.timer != nil {
		old.timer.Stop()
	}
	if next == nil {
		delete(b.sets, name)
	} else {
		if b.sets == nil {
			b.sets = make(map[string]*publicationSnapshot)
		}
		b.sets[name] = next
	}
	for f := range b.readers[name] {
		f.noteLocked(name, old == nil || next == nil || old.state != next.state)
	}
}

func (b *publicationBook) remove(name string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.replaceLocked(name, nil)
}

// Reserve the names before any restored reader can start a replay. Only
// a reservation that never reached handover can disappear on failure.
func (b *publicationBook) beginRestore(regs []Registration) *publicationSnapshot {
	restoring := &publicationSnapshot{state: "pending"}
	b.mu.Lock()
	defer b.mu.Unlock()
	for i := range regs {
		reg := &regs[i]
		if reg.Capabilities.Has(wasm.CapPublish) && b.sets[reg.Name] == nil {
			b.replaceLocked(reg.Name, restoring)
		}
	}
	return restoring
}

func (p *PluginOps) declarePublications(txn *applyTxn) {
	b, name := p.publications, p.policyName
	b.mu.Lock()
	old := b.sets[name]
	if old == nil || old.state != "current" || !maps.Equal(old.values, txn.values) {
		b.replaceLocked(name, &publicationSnapshot{state: "current", values: txn.values})
	}
	b.mu.Unlock()
	p.markApplied(txn)
}

// A trap leaves the registration's declaration standing. Input loss
// invalidates it even if another output's cleanup needs a retry.
func (p *PluginOps) invalidatePublications(trap bool) {
	b, name := p.publications, p.policyName
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	old := b.sets[name]
	if old == nil {
		return
	}
	if !trap {
		b.replaceLocked(name, pendingPublication)
	} else if old.state == "current" {
		b.replaceLocked(name, &publicationSnapshot{state: "stale", values: old.values})
	}
}

// Called only after the predecessor stops. A second replacement must not
// restart the clock on a declaration the first one never confirmed.
func (b *publicationBook) take(p *plugin) {
	name := p.name
	if !p.ops.caps.Has(wasm.CapPublish) {
		b.remove(name)
		return
	}
	p.ops.applyMu.Lock()
	hold := p.ops.restoredHold()
	p.ops.applyMu.Unlock()
	b.mu.Lock()
	defer b.mu.Unlock()
	old := b.sets[name]
	if old == nil {
		b.replaceLocked(name, pendingPublication)
	} else if old.state == "pending" {
		// Claim a restore reservation without restarting a reader's replay.
		b.sets[name] = pendingPublication
	} else if old.timer == nil {
		next := &publicationSnapshot{state: "stale", values: old.values}
		next.timer = time.AfterFunc(hold, func() { b.expire(name, next) })
		b.replaceLocked(name, next)
	}
}

func (b *publicationBook) expire(name string, held *publicationSnapshot) {
	b.replaceIf(name, held, pendingPublication)
}

func (b *publicationBook) replaceIf(name string, held, next *publicationSnapshot) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.sets[name] == held {
		b.replaceLocked(name, next)
	}
}
