package cplane

import (
	"bytes"
	"maps"
	"slices"
	"sync"
	"sync/atomic"

	"go.uber.org/zap"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
)

type reason = v1.PluginItemStatus_Reason
type issues map[string]reason

// Reasons determine both the state and the entire payload. An error's
// wording (or an attempt number in it) cannot trigger another update.
var selfValues = func() map[reason][]byte {
	values := make(map[reason][]byte)
	add := func(state v1.PluginItemStatus_State, r reason, text string) {
		status := &v1.PluginItemStatus{State: state, Reason: r, Text: text}
		values[r], _ = proto.Marshal(status)
	}
	const (
		wait = v1.PluginItemStatus_STATE_WAITING
		fail = v1.PluginItemStatus_STATE_FAILED
		hide = v1.PluginItemStatus_STATE_SUPPRESSED
	)
	add(wait, v1.PluginItemStatus_REASON_CAPACITY, "waiting for capacity")
	add(fail, v1.PluginItemStatus_REASON_NOT_INSTALLABLE, "cannot install SR Policy candidate")
	add(wait, v1.PluginItemStatus_REASON_BINDING, "VRF binding unavailable")
	add(wait, v1.PluginItemStatus_REASON_LOCATOR, "locator unavailable")
	add(wait, v1.PluginItemStatus_REASON_SID, "local SID or layout unavailable")
	add(wait, v1.PluginItemStatus_REASON_LEASE, "another owner holds the route")
	add(wait, v1.PluginItemStatus_REASON_FORWARDING, "waiting for forwarding")
	add(wait, v1.PluginItemStatus_REASON_HOLD, "waiting for another transaction")
	add(fail, v1.PluginItemStatus_REASON_ENCODING, "cannot encode route")
	add(fail, v1.PluginItemStatus_REASON_ADVERTISE, "BGP advertisement failed")
	add(fail, v1.PluginItemStatus_REASON_WITHDRAW, "BGP withdrawal failed")
	add(hide, v1.PluginItemStatus_REASON_VRF_CAP, "VRF route limit reached")
	add(hide, v1.PluginItemStatus_REASON_SHARED_KEY, "another VRF won the same route key")
	add(fail, v1.PluginItemStatus_REASON_APPLY, "declaration could not be applied")
	add(hide, v1.PluginItemStatus_REASON_GROUP_SIZE, "group exceeds the size limit")
	add(wait, v1.PluginItemStatus_REASON_UNPROBED, "unprobed: prober disabled")
	return values
}()

// FitSelfEvent returns the space an event needs in a batch, reserving the
// largest sequence number. It drops optional text if needed and returns zero
// if the event still cannot fit. The caller owns ev and its observation.
func FitSelfEvent(ev *v1.PluginEvent, limit int) int {
	seq := ev.Sequence
	ev.Sequence = ^uint64(0)
	defer func() { ev.Sequence = seq }()
	size := func() int { return 1 + protowire.SizeBytes(proto.Size(ev)) }
	if n := size(); n <= limit {
		return n
	}
	var status v1.PluginItemStatus
	o := ev.Observation
	if o != nil && o.Topic == "self" && proto.Unmarshal(o.Value, &status) == nil && status.Text != "" {
		status.Text = ""
		o.Value, _ = proto.Marshal(&status)
		if n := size(); n <= limit {
			return n
		}
	}
	return 0
}

// The parts of the self topic change independently. Only route
// reconciliation compares the route part, never a tick or a group edit.
type observations struct {
	mu                                 sync.Mutex
	worker                             *worker
	seq                                *atomic.Uint64
	limit                              int
	routes, kinds, policies, mapIssues issues
	observationTopic                   // self
	external                           []*observationTopic
	cursor                             int
	publish                            func()

	// The worker can hold a refused composition while a route pass is
	// retrying an earlier one. Each reports only its own completed work.
	heldComposition  bool
	forwardingReason reason
}

type change struct{ before, after []byte }

// Self and host topics of one instance share a lock and one wake, never a change map.
type observationTopic struct {
	name                    string
	active, start, complete bool
	current, replay         map[string][]byte
	pending                 map[string]change
	source                  *hostWatch
}

func (t *observationTopic) reset() {
	t.active, t.start = true, true
	t.pending = make(map[string]change)
	t.replay = nil
}

func (t *observationTopic) ready() bool {
	return t.active && (t.start || t.replay != nil || len(t.pending) > 0)
}

const observationDepth = 256

func (o *observations) replace(part *issues, next issues) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.replaceLocked(part, next)
}

func (o *observations) replaceLocked(part *issues, next issues) {
	old := *part
	*part = next
	if !o.active || o.start {
		return
	}
	for k, r := range old {
		o.note(k, selfValues[r], selfValues[next[k]])
	}
	for k, r := range next {
		if old[k] == 0 {
			o.note(k, nil, selfValues[r])
		}
	}
	o.signalLocked()
}

// An empty encoded message still denotes a present key.
func sameObservation(a, b []byte) bool { return (a == nil) == (b == nil) && bytes.Equal(a, b) }

func (o *observationTopic) note(k string, before, after []byte) {
	if sameObservation(before, after) || o.start {
		return
	}
	d, queued := o.pending[k]
	if queued {
		before = d.before
	}
	switch {
	case sameObservation(before, after):
		delete(o.pending, k)
	case o.name == "" && !queued && len(o.pending) >= observationDepth: // Only self lacks a grant bound.
		o.start, o.complete = true, false
		clear(o.pending)
	default:
		o.pending[k] = change{before, after}
	}
}

// Wake the worker without taking a place in its BGP queue. Include this
// wake in WaitIdle, even while the worker is inside the guest.
func (o *observations) signalLocked() {
	if o.readyTopic() == nil {
		return
	}
	w := o.worker
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.abandoned || w.stopped() {
		return
	}
	select {
	case w.observe <- o:
		w.submitted++
	default:
	}
}

func (o *observations) readyTopic() *observationTopic {
	for range len(o.external) + 1 {
		if o.cursor == len(o.external) {
			if o.ready() {
				return &o.observationTopic
			}
		} else if t := o.external[o.cursor]; t.ready() {
			return t
		}
		o.cursor = (o.cursor + 1) % (len(o.external) + 1)
	}
	return nil
}

func (o *observations) snapshotLocked(t *observationTopic) map[string][]byte {
	if t != &o.observationTopic {
		return maps.Clone(t.current)
	}
	snapshot := make(map[string][]byte, len(o.routes)+len(o.kinds)+len(o.policies)+len(o.mapIssues))
	for _, part := range []issues{o.routes, o.kinds, o.policies, o.mapIssues} {
		for k, r := range part {
			snapshot[k] = selfValues[r]
		}
	}
	return snapshot
}

func (o *observations) next() *v1.PluginEventBatch {
	o.mu.Lock()
	defer o.mu.Unlock()
	t := o.readyTopic()
	if t == nil {
		return nil
	}
	o.cursor = (o.cursor + 1) % (len(o.external) + 1)
	defer o.signalLocked()
	topic := t.name
	if topic == "" {
		topic = "self"
	}
	if t.start || t.replay != nil && len(t.replay) == 0 {
		ev := &v1.PluginEvent{Kind: v1.PluginEventKind_PLUGIN_EVENT_KIND_END_OF_REPLAY,
			ReplaySource: topic, Observation: &v1.PluginObservation{Topic: topic}}
		t.replay = nil
		if t.start {
			t.start = false
			ev.Kind = v1.PluginEventKind_PLUGIN_EVENT_KIND_START_OF_REPLAY
			if FitSelfEvent(ev, o.limit) == 0 {
				o.worker.logOversizedObservation()
				t.active = false
				return nil
			}
			// Freeze at dequeue. Changes accumulate behind END.
			t.replay = o.snapshotLocked(t)
		}
		ev.Sequence = o.seq.Add(1)
		return &v1.PluginEventBatch{Events: []*v1.PluginEvent{ev}}
	}
	return o.valuesLocked(t, topic)
}

func (o *observations) valuesLocked(t *observationTopic, topic string) *v1.PluginEventBatch {
	var batch v1.PluginEventBatch
	remaining, budget := o.limit, 64
	add := func(key string, r []byte) bool {
		// Oversized keys also count toward the work between BGP batches.
		if budget == 0 {
			return false
		}
		budget--
		ev := &v1.PluginEvent{Kind: v1.PluginEventKind_PLUGIN_EVENT_KIND_OBSERVATION,
			Observation: &v1.PluginObservation{Topic: topic, Key: key, Removed: r == nil, Value: r}}
		size := FitSelfEvent(ev, o.limit)
		if size == 0 {
			o.worker.logOversizedObservation()
			return true
		}
		if size > remaining {
			return false
		}
		remaining -= size
		ev.Sequence = o.seq.Add(1)
		batch.Events = append(batch.Events, ev)
		return true
	}
	if t.replay != nil {
		for k, r := range t.replay {
			if !add(k, r) {
				break
			}
			delete(t.replay, k)
		}
	} else {
		drain := func(t *observationTopic) bool {
			for k, d := range t.pending {
				if !add(k, d.after) {
					return false
				}
				delete(t.pending, k)
			}
			return true
		}
		// Changes from one host read can span topics. Never cross a
		// replay marker or include self in a host observation batch.
		if drain(t) && t != &o.observationTopic {
			for _, other := range o.external {
				if other == t || other.start || other.replay != nil || !other.active {
					continue
				}
				topic = other.name
				if !drain(other) {
					break
				}
			}
		}
	}
	if len(batch.Events) == 0 {
		return nil
	}
	return &batch
}

// newObservations is nil unless inst opted in.
func (m *Manager) newObservations(p *plugin, inst pluginInstance) *observations {
	f, ok := inst.(interface{ GuestFeatures() uint64 })
	if !ok || f.GuestFeatures()&wasm.FeatureObservation == 0 {
		return nil
	}
	return &observations{worker: p.worker, seq: &m.seq, limit: envelopeBufferLimit(p.reg)}
}

// Set up a restarted instance before publication, which may have changed
// the bits. Writers hold applyMu for the route snapshot and mu for kind
// summaries. A new registration must not wait for them: its predecessor
// can hold applyMu for as long as it publishes.
func (m *Manager) observeRestart(p *plugin, inst pluginInstance) {
	ops, next := p.ops, m.newObservations(p, inst)
	if next == nil && ops.observations == nil {
		return
	}
	ops.applyMu.Lock()
	defer ops.applyMu.Unlock()
	ops.mu.Lock()
	defer ops.mu.Unlock()
	if o := ops.observations; o != nil {
		o.mu.Lock()
		o.active = false
		o.stopSourcesLocked()
		o.mu.Unlock()
	}
	if next == nil {
		// A second restart can opt back in before the worker takes
		// the old wake. Leave its one slot free for the next replay.
		select {
		case <-p.worker.observe:
			p.worker.settle()
		default:
		}
		ops.observations = nil
		return
	}
	if ops.observations == nil {
		ops.observations = next
		if s := ops.policyState(); s != nil {
			next.policies = s.issues
		}
		if s := ops.mapOwner(); s != nil {
			next.mapIssues = s.problems
		}
		// An omitted route awaiting withdrawal has no declaration to
		// count. Rebuild before replay, still honoring each BGP deadline.
		if ops.gen == genHolds && (ops.edits.scheduled() || ops.waiting.Load()+ops.suppressed.Load() != 0 || ops.withdrawalOwed()) {
			ops.edits.markRoutes()
		}
	}
}

// Only the worker samples pending declarations and groups, after the whole
// batch or retry has finished. A concurrent route pass must not sample a
// group waiting for its first apply or a retry between attempts.
func (p *PluginOps) observeKinds(publish bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	o := p.observations
	if o == nil {
		return
	}
	next := issues{}
	for i, k := range headendKinds {
		if p.unprobed[i] {
			next[kindName(k)] = v1.PluginItemStatus_REASON_UNPROBED
		}
	}
	for k, txn := range p.pending {
		next[kindName(k)] = v1.PluginItemStatus_REASON_APPLY
		if txn.pathCapacity {
			next[kindName(k)] = v1.PluginItemStatus_REASON_CAPACITY
		}
	}
	if p.groupsLiveLocked() {
		switch {
		case len(p.groupDecl) != 0 || p.groupSweepDueLocked() || p.groupRefused != "" || p.groupFailure != "" || p.groupCleanupFailure != "":
			next["groups"] = v1.PluginItemStatus_REASON_APPLY
			if p.groupFailure != "" && p.groupCapacity {
				next["groups"] = v1.PluginItemStatus_REASON_CAPACITY
			}
		case len(p.oversized) != 0:
			next["groups"] = v1.PluginItemStatus_REASON_GROUP_SIZE
		}
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.heldComposition = next["composition"] != 0
	if o.forwardingReason != 0 {
		next["composition"] = o.forwardingReason
	}
	o.replaceLocked(&o.kinds, next)
	if publish && !o.active {
		o.reset()
		o.signalLocked()
	}
}

// Called under applyMu after a forwarding pass or removal. A batch ending
// during the writes continues to see the previous outcome.
func (p *PluginOps) observeForwardingLocked() {
	o := p.observations
	if o == nil {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	previous := o.forwardingReason
	o.forwardingReason = 0
	if p.forwardPending.Load() {
		o.forwardingReason = v1.PluginItemStatus_REASON_APPLY
		if p.forwardCapacity {
			o.forwardingReason = v1.PluginItemStatus_REASON_CAPACITY
		}
	}
	if o.heldComposition || previous == o.forwardingReason {
		return
	}
	next := issues{}
	maps.Copy(next, o.kinds)
	if o.forwardingReason != 0 {
		next["composition"] = o.forwardingReason
	} else {
		delete(next, "composition")
	}
	o.replaceLocked(&o.kinds, next)
}

func (w *worker) logOversizedObservation() {
	w.statusLog.Warn(w.logger, "skipping a plugin observation", "event exceeds buffer limit", zap.String("plugin", w.name))
}

// Observation batches do not drive retries. A guest reacting to a failed
// declaration must not cause the host to attempt it again immediately.
func (w *worker) deliverObservation(o *observations) {
	if w.halted != nil && w.halted() {
		return
	}
	b := o.next()
	if b == nil {
		return
	}
	w.observing = true
	if w.deliver(b) && b.Events[0].Kind == v1.PluginEventKind_PLUGIN_EVENT_KIND_END_OF_REPLAY {
		if name := b.Events[0].ReplaySource; name == "self" {
			w.observationFailures.Store(0)
		} else {
			o.completed(name)
		}
	}
	w.observing = false
	if w.afterBatch != nil {
		w.afterBatch()
	}
}

// publishAfterObservations runs at the BGP publication barrier. A second
// barrier can supersede one waiting for observations. Neither may publish
// a replay invalidated by an input drop, a trap or a replacement.
func (m *Manager) publishAfterObservations(p *plugin, inst pluginInstance, epoch uint64) {
	publish := func() {
		if epoch == 0 || p.worker.snapshotCurrent(epoch) {
			m.publish(p, inst)
		}
	}
	hostTopics, _ := p.reg.Scope.observationSources()
	if len(hostTopics) == 0 {
		publish()
		return
	}
	m.mu.Lock()
	live := m.plugins[p.name] == p && p.inst == inst && !p.isDead()
	m.mu.Unlock()
	if !live {
		return
	}
	p.ops.mu.Lock()
	o := p.ops.observations
	p.ops.mu.Unlock()
	if o == nil {
		publish()
		return
	}
	o.mu.Lock()
	if p.worker.stopped() {
		o.mu.Unlock()
		return
	}
	if len(o.external) == 0 {
		filters, err := m.feed.filters(hostTopics, m.quotas.MaxObservedKeys)
		if err != nil {
			o.mu.Unlock()
			return
		} // checked at registration
		for name, keys := range filters {
			m.feed.subscribe(o, name, keys)
		}
	}
	if !o.allCompleteLocked() {
		o.publish = publish
		o.mu.Unlock()
		return
	}
	o.mu.Unlock()
	publish()
}

func (o *observations) allCompleteLocked() bool {
	return !slices.ContainsFunc(o.external, func(t *observationTopic) bool { return !t.complete })
}

func (o *observations) completed(name string) {
	o.mu.Lock()
	for _, t := range o.external {
		if t.name == name && t.active && !t.start {
			t.complete = true
		}
	}
	var publish func()
	if o.allCompleteLocked() {
		publish, o.publish = o.publish, nil
	}
	o.mu.Unlock()
	if publish != nil {
		publish()
	}
}

func (o *observations) stopSourcesLocked() {
	for _, t := range o.external {
		t.source.stop()
	}
	o.external, o.publish, o.cursor = nil, nil, 0
}

type hostUpdate struct {
	w     *hostWatch
	key   string
	value []byte
	first bool
}

func (o *observations) applyHost(batch []hostUpdate) {
	o.mu.Lock()
	defer o.mu.Unlock()
	var ready int
	for _, u := range batch {
		w := u.w
		if w.stopped {
			continue
		}
		t := w.t
		if t.active {
			t.note(u.key, t.current[u.key], u.value)
		}
		if u.value == nil {
			delete(t.current, u.key)
		} else {
			t.current[u.key] = u.value
		}
		if u.first {
			w.remaining--
			if w.remaining == 0 {
				t.reset()
				ready++
			}
		}
	}
	o.signalLocked()
	for range ready {
		o.worker.settle()
	}
}
