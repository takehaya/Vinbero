package cplane

import (
	"maps"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
)

// One wake for the whole reader, outside the BGP queue. Even a reader
// stuck in a guest call only pins one version per topic. Newer versions
// coalesce in the book. No publisher ever takes the reader's lock.
type publicationFeed struct {
	book   *publicationBook
	worker *worker
	seq    *atomic.Uint64
	limit  int

	// Under book.mu. A state change requires a replay even if the publisher
	// unregisters and comes back before this reader next runs.
	dirty          map[string]bool
	queue          []string
	queued, closed bool
	nextChange     time.Time
	timer          *time.Timer

	// Worker only. Finish one frozen batch sequence before the next diff.
	seen     map[string]*publicationSnapshot
	topic    string
	snapshot *publicationSnapshot
	keys     []string
	end      bool
	initial  int
}

func (m *Manager) subscribePublications(p *plugin) {
	topics := p.reg.Scope.Observe
	if len(topics) == 0 {
		return
	}
	b := &m.publications
	b.mu.Lock()
	defer b.mu.Unlock()
	if p.feed != nil || p.worker.stopped() {
		return
	}
	f := &publicationFeed{book: b, worker: p.worker, seq: &m.seq, limit: min(64, envelopeBufferLimit(p.reg)/4608),
		dirty: map[string]bool{}, seen: map[string]*publicationSnapshot{}}
	p.feed = f
	if b.readers == nil {
		b.readers = map[string]map[*publicationFeed]bool{}
	}
	for _, topic := range topics {
		name := strings.TrimPrefix(topic, "plugin:")
		if b.readers[name] == nil {
			b.readers[name] = map[*publicationFeed]bool{}
		}
		b.readers[name][f] = true
		f.noteLocked(name, true)
	}
	f.initial = len(f.queue)
}

func (b *publicationBook) unsubscribe(p *plugin) {
	b.mu.Lock()
	defer b.mu.Unlock()
	f := p.feed
	if f == nil {
		return
	}
	f.closed = true
	p.feed = nil
	for _, topic := range p.reg.Scope.Observe {
		name := strings.TrimPrefix(topic, "plugin:")
		delete(b.readers[name], f)
		if len(b.readers[name]) == 0 {
			delete(b.readers, name)
		}
	}
	if f.timer != nil {
		f.timer.Stop()
		p.worker.publicationWork.Add(-1)
		return
	}
	select {
	case <-p.worker.publications:
		p.worker.publicationWork.Add(-1)
	default:
	}
}

func (f *publicationFeed) noteLocked(name string, replay bool) {
	if _, exists := f.dirty[name]; !exists {
		f.queue = append(f.queue, name)
	}
	f.dirty[name] = f.dirty[name] || replay
	if !f.queued {
		f.scheduleLocked()
	}
}

// Count the delayed wake as work until delivery or unsubscribe. Only a
// new change waits, never the remaining pages of a frozen snapshot.
func (f *publicationFeed) scheduleLocked() {
	f.queued = true
	f.worker.publicationWork.Add(1)
	if delay := time.Until(f.nextChange); delay > 0 && !f.end && len(f.keys) == 0 {
		f.timer = time.AfterFunc(delay, func() {
			f.book.mu.Lock()
			defer f.book.mu.Unlock()
			f.timer = nil
			if !f.closed {
				f.worker.publications <- f
			}
		})
		return
	}
	f.worker.publications <- f
}

func (f *publicationFeed) deliver() {
	w := f.worker
	defer w.publicationWork.Add(-1)
	if w.halted != nil && w.halted() {
		return
	}
	if batch := f.next(); batch != nil {
		w.publishing = true
		ok := w.deliver(batch)
		w.publishing = false
		if !ok {
			return
		}
		if w.afterBatch != nil {
			w.afterBatch()
		}
	}
	if f.initial == 0 && !f.end && len(f.keys) == 0 {
		w.publicationFailures.Store(0)
	}
	f.book.mu.Lock()
	defer f.book.mu.Unlock()
	if !f.closed && (len(f.queue) > 0 || f.end || len(f.keys) > 0) {
		f.scheduleLocked()
	} else {
		f.queued = false
	}
}

func (f *publicationFeed) advance() bool {
	b := f.book
	b.mu.Lock()
	if f.initial == 0 {
		f.nextChange = time.Now().Add(100 * time.Millisecond)
	}
	name := f.queue[0]
	f.queue = f.queue[1:]
	replay := f.dirty[name]
	delete(f.dirty, name)
	next := b.sets[name]
	b.mu.Unlock()
	if next == nil {
		next = absent
	}
	old := f.seen[name]
	f.seen[name] = next
	f.topic, f.snapshot = "plugin:"+name, next
	if old == nil {
		f.initial--
	}
	if replay {
		f.end = next.state != "pending"
		old = absent
	}
	for k, v := range next.values {
		if prev, ok := old.values[k]; !ok || prev != v {
			f.keys = append(f.keys, k)
		}
	}
	for k := range old.values {
		if _, ok := next.values[k]; !ok {
			// Disjoint sets can require twice the topic limit in deltas.
			// Replay just this topic instead of buffering those removals.
			if len(f.keys) == maxPublicationKeys {
				f.keys = slices.Collect(maps.Keys(next.values))
				f.end = true
				return true
			}
			f.keys = append(f.keys, k)
		}
	}
	return replay
}

func (f *publicationFeed) next() *v1.PluginEventBatch {
	var batch v1.PluginEventBatch
	event := func(kind v1.PluginEventKind) *v1.PluginEvent {
		ev := &v1.PluginEvent{Kind: kind, Sequence: f.seq.Add(1), Observation: &v1.PluginObservation{Topic: f.topic, PublicationState: f.snapshot.state}}
		batch.Events = append(batch.Events, ev)
		return ev
	}
	switch {
	case len(f.keys) == 0 && f.end:
		f.end = false
		event(v1.PluginEventKind_PLUGIN_EVENT_KIND_END_OF_REPLAY).ReplaySource = f.topic
	case len(f.keys) == 0 && f.advance():
		event(v1.PluginEventKind_PLUGIN_EVENT_KIND_START_OF_REPLAY).ReplaySource = f.topic
	default:
		for len(f.keys) > 0 && len(batch.Events) < f.limit {
			k := f.keys[0]
			f.keys[0] = ""
			f.keys = f.keys[1:]
			v, ok := f.snapshot.values[k]
			o := event(v1.PluginEventKind_PLUGIN_EVENT_KIND_OBSERVATION).Observation
			o.PublicationKey, o.Value, o.Removed = []byte(k), []byte(v), !ok
		}
	}
	if len(batch.Events) == 0 {
		return nil
	}
	return &batch
}
