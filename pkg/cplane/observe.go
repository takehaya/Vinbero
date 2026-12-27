package cplane

import (
	"maps"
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
	if o != nil && proto.Unmarshal(o.Value, &status) == nil && status.Text != "" {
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
	active, start                      bool
	replay                             issues
	pending                            map[string]change

	// The worker can hold a refused composition while a route pass is
	// retrying an earlier one. Each reports only its own completed work.
	heldComposition  bool
	forwardingReason reason
}

type change struct{ before, after reason }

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
		o.note(k, r, next[k])
	}
	for k, r := range next {
		if old[k] == 0 {
			o.note(k, 0, r)
		}
	}
	o.signalLocked()
}

func (o *observations) note(k string, before, after reason) {
	if before == after || o.start {
		return
	}
	d, queued := o.pending[k]
	if queued {
		before = d.before
	}
	switch {
	case before == after:
		delete(o.pending, k)
	case !queued && len(o.pending) >= observationDepth:
		o.start = true
		clear(o.pending)
	default:
		o.pending[k] = change{before, after}
	}
}

// Wake the worker without taking a place in its BGP queue. Include this
// wake in WaitIdle, even while the worker is inside the guest.
func (o *observations) signalLocked() {
	if !o.start && o.replay == nil && len(o.pending) == 0 {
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

func (o *observations) next() *v1.PluginEventBatch {
	o.mu.Lock()
	defer o.mu.Unlock()
	if !o.active {
		return nil
	}
	defer o.signalLocked()
	if o.start || o.replay != nil && len(o.replay) == 0 {
		ev := &v1.PluginEvent{Kind: v1.PluginEventKind_PLUGIN_EVENT_KIND_END_OF_REPLAY,
			ReplaySource: "self", Observation: &v1.PluginObservation{Topic: "self"}}
		o.replay = nil
		if o.start {
			o.start = false
			ev.Kind = v1.PluginEventKind_PLUGIN_EVENT_KIND_START_OF_REPLAY
			if FitSelfEvent(ev, o.limit) == 0 {
				o.worker.logOversizedObservation()
				o.active = false
				return nil
			}
			// Freeze at dequeue. Changes accumulate behind END.
			o.replay = make(issues, len(o.routes)+len(o.kinds))
			maps.Copy(o.replay, o.routes)
			maps.Copy(o.replay, o.kinds)
			maps.Copy(o.replay, o.policies)
			maps.Copy(o.replay, o.mapIssues)
		}
		ev.Sequence = o.seq.Add(1)
		return &v1.PluginEventBatch{Events: []*v1.PluginEvent{ev}}
	}
	var batch v1.PluginEventBatch
	remaining, budget := o.limit, 64
	add := func(key string, r reason) bool {
		// Oversized keys also count toward the work between BGP batches.
		if budget == 0 {
			return false
		}
		budget--
		ev := &v1.PluginEvent{Kind: v1.PluginEventKind_PLUGIN_EVENT_KIND_OBSERVATION,
			Observation: &v1.PluginObservation{Topic: "self", Key: key, Removed: r == 0, Value: selfValues[r]}}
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
	if o.replay != nil {
		for k, r := range o.replay {
			if !add(k, r) {
				break
			}
			delete(o.replay, k)
		}
	} else {
		for k, d := range o.pending {
			if !add(k, d.after) {
				break
			}
			delete(o.pending, k)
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
		o.active, o.start = true, true
		o.pending = make(map[string]change)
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
		w.observationFailures.Store(0)
	}
	w.observing = false
	if w.afterBatch != nil {
		w.afterBatch()
	}
}
