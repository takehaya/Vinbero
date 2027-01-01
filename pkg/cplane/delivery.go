package cplane

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	sdk "github.com/takehaya/vinbero/sdk/go/cplane"
)

// deliveryQueueDepth is how many event batches may wait for one plugin.
//
// It is small on purpose. A plugin that cannot keep up is not helped by a
// deep queue: it just falls further behind while holding stale routes.
// Dropping and recording is the honest failure, and a level-triggered
// consumer recovers on the next snapshot rather than from the backlog.
const deliveryQueueDepth = 256

// retryInterval is how often a worker repeats the work owed to its plugin
// when no event is arriving to carry it.
//
// Slow on purpose: it does nothing at all in the ordinary case, and what
// it repairs -- a declaration whose locator did not exist yet -- is
// something an operator has just created by hand. Seconds of delay there
// are not worth a busy timer on every plugin.
const retryInterval = 15 * time.Second

// The pause after a wake, as a multiple of what the retry took. The cap keeps
// a retry that waited for another plugin's apply from delaying later releases.
const (
	wakeRest    = 10
	maxWakeRest = time.Second
)

// maxDrainRounds bounds how long releasing a snapshot's hold will chase
// events that keep arriving before it forces the hold shut.
const maxDrainRounds = 8

// delivery carries a guest batch and its completion, or a host-only barrier
// when batch is nil. Both use the same queue to preserve processing order.
type delivery struct {
	batch    *v1.PluginEventBatch
	complete func()
	// lost, when set, is called once a delivery with a batch will not be
	// handed to the plugin after all: dropped from the hold, refused by its
	// preparation or the guest, or left behind by a stopped worker.
	lost func()
	live bool
	// superseded marks a held live route a newer event of its path replaced
	// in the hold. It is never sent.
	superseded bool
	// claimed is marked once the worker dequeues the delivery or abandon()
	// drains it from the queue, so sentToQueue only reports deliveries that
	// landed in the queue after abandon() already ran.
	claimed *atomic.Bool
	// Only needed while the plugin holds restored headends or SR Policies.
	replayEnd uint64 // snapshot epoch at the start of this replay
	counted   int64  // queued live routes represented by the batch
}

func (d delivery) claim() {
	if d.claimed != nil {
		d.claimed.Store(true)
	}
}

// worker owns all delivery to one plugin.
//
// It exists because guest calls must not happen on the BGP watch
// goroutine. That goroutine's contract is that it never blocks, and a call
// into a plugin can take up to the call budget -- two seconds by default.
// Running one there would stall every other consumer of the demux, the
// built-in applier included, and turn one slow plugin into a daemon-wide
// convergence problem. So dispatch hands the batch over and returns.
//
// One worker per plugin also serializes delivery, which the guest requires
// anyway: a WebAssembly instance has a single linear memory and a single
// allocator behind it.
type worker struct {
	publications        chan *publicationFeed
	publicationWork     atomic.Int32
	publicationFailures atomic.Int32
	publishing          bool // worker only

	observe   chan *observations
	observing bool // worker only
	// Successful BGP batches cannot clear a trap on every self replay.
	observationFailures atomic.Int32

	routeWake    chan struct{}
	prepare      func(*v1.PluginEventBatch) (*v1.PluginEventBatch, error)
	onInputError func(error)
	name         string
	logger       *zap.Logger
	queue        chan delivery
	stop         chan struct{}
	done         chan struct{}
	handler      func(ctx context.Context, batch []byte) ([]byte, error)
	onFail       func(err error)
	onStatus     func(*v1.PluginEventStatus)
	// statusLog bounds the warnings about the statuses the plugin returns.
	statusLog wasm.RepeatLog
	// tick fires the plugin's periodic callback. It runs on this
	// goroutine like everything else, so a tick can never overlap an event
	// batch inside the guest.
	tick     func() error
	interval time.Duration
	// Opt-in live route coalescing never waits for another event. Byte bounds
	// reserve every authorized context plus nested protobuf length growth.
	maxBatchEvents, maxBatchBytes, contextBytes int

	mu      sync.Mutex
	dropped uint64
	// submitted and processed count batches accepted and finished. They
	// exist so a caller can tell when delivery has caught up, which
	// otherwise has no observable moment now that it is asynchronous.
	// submitted is incremented before the send, so a batch is never
	// invisible to a caller waiting for delivery to finish.
	submitted uint64
	processed uint64
	// owesSnapshot records that a drop left the plugin's view incomplete.
	owesSnapshot bool
	// snapshotEpoch changes whenever replay starts or the view becomes
	// incomplete. Consuming the debt flag cannot make an old EOR current.
	snapshotEpoch uint64
	// Only a replay whose end reached the guest and whose live backlog
	// drained can replace the forwarding left by an earlier daemon.
	replayEnd  atomic.Uint64
	liveQueued atomic.Int64
	trackLive  atomic.Bool
	// holding is set while a snapshot is being delivered, and pending
	// holds the live events that arrived meanwhile.
	//
	// Both go into one queue, so without this a live update can land
	// between two snapshot events and be overtaken by the stale copy that
	// follows it: a withdraw delivered first and the snapshot's older
	// advertise for the same NLRI second leaves the plugin holding a
	// route that no longer exists. Holding the live events until the
	// snapshot finishes makes the snapshot a prefix of the stream, which
	// is the order the plugin is entitled to assume.
	holding bool
	pending []delivery
	// heldPaths indexes, while holding, the newest held live route of each
	// path in pending, and heldCount counts the held deliveries no newer one
	// superseded: a path that changes while the replay runs holds one place,
	// its newest event, not one per change (holdLocked).
	heldPaths map[sdk.BGPPathKey]int
	heldCount int
	// holdOverflowed is set when the hold dropped a live route since the
	// replay began; the replay that ends so waits before the next one.
	holdOverflowed bool
	// leftover is the coalescer's lookahead the worker held when it
	// stopped. abandoned is set once abandon took what the stopped worker
	// accepted and will never deliver: a delivery that reaches the queue
	// after it is reported by whoever put it there.
	leftover  []delivery
	abandoned bool

	// beforeBatch runs on this goroutine ahead of each delivery, and on a
	// slow timer of its own. It is where work that has to happen off the
	// BGP watch goroutine, but before the plugin declares anything, goes.
	//
	// The timer matters because a plugin may legitimately receive nothing:
	// one that only allocates a local SID and advertises it has no route
	// to wait for, so work deferred to "the next event" would wait
	// forever.
	beforeBatch func()
	// afterBatch runs on this goroutine after each batch handed to the
	// guest, whatever the delivery returned. A failing delivery calls
	// onFail first.
	afterBatch func()
	// onDrop is told of held live events dropped without the demux
	// handler knowing: when the hold is released into a full queue, or the
	// worker stops while releasing it.
	onDrop func(*v1.PluginEventBatch)
	// onUnhandled is told of a delivery other than a live route that the
	// stopped worker accepted and will never run, past abandon's inventory.
	onUnhandled func()
	// beforeBlockingSend, when set, runs in enqueueBlocking after its stop
	// check. Tests only.
	beforeBlockingSend func()
	// onSuperseded is told of a held live route that a newer event of the
	// same path replaced in the hold. It is not a drop: the plugin is
	// handed the newer state of the path.
	onSuperseded func(*v1.PluginEventBatch)
	// replaceable, when set, reports whether a held advertisement may be
	// replaced by a newer event of its path: only one that shows the path
	// to the plugin may (holdLocked). Unset, any advertisement may; a held
	// withdrawal never is.
	replaceable func(*v1.PluginEventBatch) bool
	// halted reports that the plugin was stopped for good (the restart
	// limit, a death while taking over): the batches still queued are not
	// handed to its instance, whose memory a trap left undefined, and are
	// reported as unrun instead.
	halted func() bool
}

// newWorker starts the delivery goroutine for one plugin.
func newWorker(
	name string,
	logger *zap.Logger,
	handler func(ctx context.Context, batch []byte) ([]byte, error),
	onFail func(err error),
	onStatus func(*v1.PluginEventStatus),
	tick func() error,
	interval time.Duration,
	beforeBatch func(),
) *worker {
	w := &worker{
		publications: make(chan *publicationFeed, 1),

		observe:     make(chan *observations, 1),
		routeWake:   make(chan struct{}, 1),
		name:        name,
		logger:      logger,
		queue:       make(chan delivery, deliveryQueueDepth),
		stop:        make(chan struct{}),
		done:        make(chan struct{}),
		handler:     handler,
		onFail:      onFail,
		onStatus:    onStatus,
		tick:        tick,
		interval:    interval,
		beforeBatch: beforeBatch,
	}
	go w.run()
	return w
}

// submit queues a live batch, dropping it if the plugin is too far behind.
//
// It never blocks: the caller is the BGP watch goroutine, and making it
// wait on a plugin is the thing this whole type exists to prevent.
//
// A drop leaves the plugin's view with a hole in it, which for a consumer
// that declares desired sets is worse than a delay -- the next declaration
// prunes the state it can no longer see. So a drop is recorded as owing a
// snapshot, and the manager rebuilds the view from the rib rather than
// letting the plugin act on a partial one.
// It reports whether the batch was accepted. Most callers have nothing to
// do with the answer -- a dropped route is repaired by the snapshot the
// drop owes -- but an event the snapshot cannot regenerate has to know.
func (w *worker) submit(batch *v1.PluginEventBatch) bool {
	return w.submitDelivery(delivery{batch: batch})
}

func (w *worker) submitLiveRoute(batch *v1.PluginEventBatch) bool {
	return w.submitDelivery(delivery{batch: batch, live: true})
}

func (w *worker) submitDelivery(next delivery) bool {
	w.mu.Lock()
	w.submitted++
	if w.abandoned || w.stopped() {
		// Checked under the lock abandon takes, so nothing is accepted
		// that abandon does not see. The caller treats it as a drop.
		w.processed++
		w.mu.Unlock()
		return false
	}
	if next.live && w.trackLive.Load() {
		next.counted = 1
		w.liveQueued.Add(1)
	}
	if w.holding {
		// A snapshot is in flight. Hold this until it finishes rather
		// than letting it be overtaken by an older copy of the same NLRI.
		held, replaced := w.holdLocked(next)
		if held {
			w.mu.Unlock()
			if replaced != nil && w.onSuperseded != nil {
				w.onSuperseded(replaced)
			}
			return true
		}
	} else {
		select {
		case w.queue <- next:
			w.mu.Unlock()
			return true
		default:
		}
	}
	warn := w.dropLocked(next)
	w.mu.Unlock()
	if warn != 0 {
		w.warnDrop(warn)
	}
	return false
}

// holdLocked adds next to the hold. A live route of a path the hold already
// has a route of replaces it, in the place of the newer one: the plugin is
// handed each path's newest state after the replay, in the order the newest
// events arrived, and a path changing quickly during a long replay does not
// fill the hold. It reports whether next is held, and the batch it replaced
// if any. The caller holds w.mu.
//
// Only a held route that shows the path to the plugin is replaced. Moving
// the newest event later leaves the path, between the two places, in the
// state it had before the replaced one; after a route that showed it, that
// is at most as many paths as the plugin was shown, so max_paths holds
// wherever it held in arrival order. A withdrawal, or a route the input
// policy matches to no context, keeps its place, and the newer event takes
// one of its own.
func (w *worker) holdLocked(next delivery) (held bool, replaced *v1.PluginEventBatch) {
	key, keyed := heldPathKey(next)
	if keyed {
		if i, ok := w.heldPaths[key]; ok && eventSeq(next) > eventSeq(w.pending[i]) && w.replaceableLocked(w.pending[i]) {
			replaced = w.pending[i].batch
			w.uncount(w.pending[i])
			w.pending[i] = delivery{superseded: true}
			// The replaced one will never be delivered.
			w.processed++
			w.heldPaths[key] = len(w.pending)
			w.pending = append(w.pending, next)
			w.compactHoldLocked()
			return true, replaced
		}
	}
	if w.heldCount >= deliveryQueueDepth {
		return false, nil
	}
	if keyed {
		if w.heldPaths == nil {
			w.heldPaths = make(map[sdk.BGPPathKey]int)
		}
		if i, ok := w.heldPaths[key]; !ok || eventSeq(next) > eventSeq(w.pending[i]) {
			w.heldPaths[key] = len(w.pending)
		}
	}
	w.pending = append(w.pending, next)
	w.heldCount++
	w.compactHoldLocked()
	return true, nil
}

// replaceableLocked reports whether the held route d shows its path to the
// plugin, so a newer event of the path may replace it. The caller holds
// w.mu.
func (w *worker) replaceableLocked(d delivery) bool {
	if d.batch.Events[0].GetRoute().GetIsWithdraw() {
		return false
	}
	return w.replaceable == nil || w.replaceable(d.batch)
}

// compactHoldLocked drops the superseded places once they are as many as
// the held ones, so the hold's slice stays within twice its bound. The
// caller holds w.mu.
func (w *worker) compactHoldLocked() {
	if len(w.pending) < 2*deliveryQueueDepth {
		return
	}
	n := len(w.pending)
	kept := w.pending[:0]
	for _, d := range w.pending {
		if !d.superseded {
			kept = append(kept, d)
		}
	}
	clear(w.pending[len(kept):n])
	w.pending = kept
	clear(w.heldPaths)
	for i, d := range w.pending {
		if key, ok := heldPathKey(d); ok {
			if j, seen := w.heldPaths[key]; !seen || eventSeq(d) > eventSeq(w.pending[j]) {
				w.heldPaths[key] = i
			}
		}
	}
}

// takeHoldLocked empties the hold and returns what it held, without the
// superseded places. The caller holds w.mu.
func (w *worker) takeHoldLocked() []delivery {
	held := make([]delivery, 0, w.heldCount)
	for _, d := range w.pending {
		if !d.superseded {
			held = append(held, d)
		}
	}
	w.pending, w.heldPaths, w.heldCount = nil, nil, 0
	return held
}

// heldPathKey is the path a held live route is of, if it names one.
func heldPathKey(d delivery) (sdk.BGPPathKey, bool) {
	if d.superseded || !liveRoute(d) {
		return sdk.BGPPathKey{}, false
	}
	return inputSDKRoute(d.batch.Events[0].GetRoute()).BGPKey()
}

// eventSeq is the sequence of a held live route's event.
func eventSeq(d delivery) uint64 {
	if d.batch == nil || len(d.batch.Events) == 0 {
		return 0
	}
	return d.batch.Events[0].GetSequence()
}

// takeHoldOverflow reports, and clears, whether the hold dropped a live
// route since the replay began.
func (w *worker) takeHoldOverflow() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	overflowed := w.holdOverflowed
	w.holdOverflowed = false
	return overflowed
}

// run consumes the queue, and fires the periodic callback, until stopped.
func (w *worker) run() {
	defer close(w.done)

	var ticks <-chan time.Time
	if w.tick != nil && w.interval > 0 {
		t := time.NewTicker(w.interval)
		defer t.Stop()
		ticks = t.C
	}

	var retries <-chan time.Time
	if w.beforeBatch != nil {
		t := time.NewTicker(retryInterval)
		defer t.Stop()
		retries = t.C
	}

	// A lookahead item stays ahead of newer queue entries, including barriers.
	carry := make(chan delivery, 1)
	wake := w.routeWake
	var rest <-chan time.Time
	for {
		source := w.queue
		if len(carry) != 0 {
			source = carry
		}
		select {
		case <-w.stop:
			select {
			case d := <-carry:
				w.mu.Lock()
				w.leftover = append(w.leftover, d)
				w.mu.Unlock()
			default:
			}
			return
		case next := <-source:
			next.claim()
			var count int
			var following *delivery
			next, count, following = w.coalesce(next)
			if following != nil {
				carry <- *following
			}
			ok := true
			switch {
			case next.batch == nil:
			case w.halted != nil && w.halted():
				ok = false
				w.reportUnrun(next)
			default:
				if ok = w.deliverBatch(next); !ok && next.lost != nil {
					next.lost()
				}
			}
			if ok && next.complete != nil {
				next.complete()
			}
			w.mu.Lock()
			w.processed += uint64(count)
			w.mu.Unlock()
		case f := <-w.publications:
			f.deliver()
		case o := <-w.observe:
			w.deliverObservation(o)
			w.settle()
		case <-wake:
			start := time.Now()
			w.beforeBatch()
			// A wake retries all pending work under the lock the releasing
			// owner needs. Let releases coalesce while that owner makes progress.
			wake, rest = nil, time.After(min(wakeRest*time.Since(start), maxWakeRest))
		case <-rest:
			wake, rest = w.routeWake, nil
		case <-retries:
			// Nothing to do in the ordinary case; this exists for the
			// plugin that is owed work and has no traffic to carry it.
			w.beforeBatch()
		case <-ticks:
			// A tick that fails costs the instance, like any other call
			// into the guest, so it goes through the same handler.
			if err := w.tick(); err != nil {
				w.onFail(err)
			}
		}
	}
}

// deliverBatch hands one batch to the guest between the work that runs
// before and after each.
func (w *worker) deliverBatch(next delivery) bool {
	if w.beforeBatch != nil {
		w.beforeBatch()
	}
	w.uncount(next)
	if next.replayEnd != 0 {
		w.replayEnd.Store(next.replayEnd)
	}
	ok := w.deliver(next.batch)
	if w.afterBatch != nil {
		w.afterBatch()
	}
	return ok
}

func liveRoute(d delivery) bool {
	return d.live && d.complete == nil && d.batch != nil &&
		len(d.batch.Events) == 1 && len(d.batch.ProtoReflect().GetUnknown()) == 0 &&
		d.batch.Events[0].GetKind() == v1.PluginEventKind_PLUGIN_EVENT_KIND_ROUTE &&
		d.batch.Events[0].GetRoute() != nil
}

// coalesce preserves every event and sequence. Preparation and guest failure
// apply to the combined group; enabling batching opts into that failure unit.
func (w *worker) coalesce(first delivery) (delivery, int, *delivery) {
	if w.maxBatchEvents < 2 || !liveRoute(first) || len(w.queue) == 0 {
		return first, 1, nil
	}
	// Only contexts are added during input preparation. Each singleton's size
	// already includes its framing; 20 bounds growth of the two nested lengths.
	size := proto.Size(first.batch) + w.contextBytes + 20
	if size > w.maxBatchBytes {
		return first, 1, nil
	}
	count := 1
	out := first
	for count < w.maxBatchEvents {
		select {
		case next := <-w.queue:
			next.claim()
			if !liveRoute(next) {
				return out, count, &next
			}
			n := proto.Size(next.batch) + w.contextBytes + 20
			if n > w.maxBatchBytes-size {
				return out, count, &next
			}
			if count == 1 {
				out.batch = &v1.PluginEventBatch{Events: make([]*v1.PluginEvent, 0, w.maxBatchEvents)}
				out.batch.Events = append(out.batch.Events, first.batch.Events...)
			}
			out.counted += next.counted
			out.batch.Events = append(out.batch.Events, next.batch.Events...)
			size += n
			count++
		default:
			return out, count, nil
		}
	}
	return out, count, nil
}

// snapshotBatcher packs contiguous snapshot route events into batches up to
// maxBatchEvents and maxBatchBytes before enqueuing them on the worker.
// When batching is disabled (maxBatchEvents < 2), each event is submitted as a
// singleton.
type snapshotBatcher struct {
	w       *worker
	events  []*v1.PluginEvent
	size    int
	count   int
	stopped bool
}

func newSnapshotBatcher(w *worker) *snapshotBatcher {
	return &snapshotBatcher{w: w}
}

func (b *snapshotBatcher) add(single *v1.PluginEventBatch) bool {
	if b.stopped {
		return false
	}
	if b.w.maxBatchEvents < 2 || single == nil || len(single.Events) != 1 {
		b.flushPending()
		if b.stopped {
			return false
		}
		if b.w.submitBlocking(single) {
			if single != nil {
				b.count += len(single.Events)
			}
			return true
		}
		b.stopped = true
		return false
	}
	n := proto.Size(single) + b.w.contextBytes + 20
	if len(b.events) > 0 && (len(b.events) >= b.w.maxBatchEvents || n > b.w.maxBatchBytes-b.size) {
		b.flushPending()
		if b.stopped {
			return false
		}
	}
	if n > b.w.maxBatchBytes {
		if b.w.submitBlocking(single) {
			b.count++
			return true
		}
		b.stopped = true
		return false
	}
	if b.events == nil {
		b.events = make([]*v1.PluginEvent, 0, b.w.maxBatchEvents)
	}
	b.events = append(b.events, single.Events[0])
	b.size += n
	if len(b.events) >= b.w.maxBatchEvents {
		b.flushPending()
	}
	return !b.stopped
}

func (b *snapshotBatcher) flushPending() {
	if len(b.events) == 0 || b.stopped {
		b.events, b.size = nil, 0
		return
	}
	batch := &v1.PluginEventBatch{Events: b.events}
	n := len(b.events)
	b.events, b.size = nil, 0
	if b.w.submitBlocking(batch) {
		b.count += n
	} else {
		b.stopped = true
	}
}

func (b *snapshotBatcher) flush() int {
	b.flushPending()
	return b.count
}

// deliver hands one batch to the guest and acts on what comes back.
func (w *worker) deliver(batch *v1.PluginEventBatch) bool {
	if w.prepare != nil {
		prepared, err := w.prepare(batch)
		if err != nil {
			if w.onInputError != nil {
				w.onInputError(err)
			}
			return false
		}
		batch = prepared
	}
	raw, err := proto.Marshal(batch)
	if err != nil {
		w.logger.Error("encoding a plugin event batch",
			zap.String("plugin", w.name), zap.Error(err))
		return false
	}
	status, err := w.handler(context.Background(), raw)
	if err != nil {
		if w.publishing {
			w.publicationFailures.Add(1)
		}
		if w.observing {
			w.observationFailures.Add(1)
		}
		w.onFail(err)
		return false
	}
	if len(status) == 0 {
		w.onStatus(&v1.PluginEventStatus{})
		return true
	}
	status = w.boundStatus(status, len(batch.Events))
	var msg v1.PluginEventStatus
	if err := proto.Unmarshal(status, &msg); err != nil {
		w.statusLog.Warn(w.logger, "plugin returned an undecodable status", err.Error(),
			zap.String("plugin", w.name))
		// The guest handled the batch successfully. Ignore the malformed
		// report, including any partially decoded fields, without losing
		// a replay completion or counting this call as a runtime failure.
		msg = v1.PluginEventStatus{}
	}
	w.onStatus(&msg)
	return true
}

// stopped reports whether the worker was told to stop.
func (w *worker) stopped() bool {
	select {
	case <-w.stop:
		return true
	default:
		return false
	}
}

// sentToQueue runs after a send put d in the queue outside the lock: if
// the stopped worker's queue was already abandoned, nothing will deliver d,
// and it is reported as unrun.
func (w *worker) sentToQueue(d delivery) {
	w.mu.Lock()
	late := w.abandoned && (d.claimed == nil || !d.claimed.Load())
	if late {
		w.processed++
	}
	w.mu.Unlock()
	if late {
		w.reportUnrun(d)
	}
}

// abandon takes, once the worker stopped and returned, every delivery it
// accepted and will never deliver: the queue, the coalescer's lookahead
// and the hold. It reports whether there was any. Anything accepted
// afterwards is refused (submitDelivery) or reported by the sender
// (sentToQueue).
func (w *worker) abandon() (any bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.abandoned {
		return false
	}
	w.abandoned = true
	// A wake counts toward WaitIdle but carries no input to lose.
	select {
	case <-w.observe:
		w.processed++
	default:
	}
	left := append(w.leftover, w.takeHoldLocked()...)
	w.leftover = nil
	for done := false; !done; {
		select {
		case d := <-w.queue:
			d.claim()
			left = append(left, d)
		default:
			done = true
		}
	}
	w.processed += uint64(len(left))
	return len(left) > 0
}

// close stops the worker and waits for the in-flight batch to finish, so a
// caller that then closes the instance cannot pull it out from under a
// call already inside the guest.
func (w *worker) close() {
	w.mu.Lock()
	if !w.stopped() {
		close(w.stop)
	}
	w.mu.Unlock()
	<-w.done
}

// droppedCount is how many batches were discarded, for tests and
// diagnostics.
func (w *worker) droppedCount() uint64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.dropped
}

// caughtUp reports whether every accepted batch has been delivered.
func (w *worker) caughtUp() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.publicationWork.Load() == 0 && w.submitted == w.processed
}

// reserve counts a batch not submitted yet, so caughtUp stays false until
// settle: a replay queued from a goroutine of its own reserves before the
// call that started it returns, and settles once it has queued all it
// replays.
func (w *worker) reserve() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.submitted++
}

// settle ends what reserve counted.
func (w *worker) settle() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.processed++
}

// idle also excludes a held or incomplete replay. An empty queue alone is
// insufficient: all discarded batches count as processed and may owe a replay.
func (w *worker) idle() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.publicationWork.Load() == 0 && w.submitted == w.processed && !w.holding && !w.owesSnapshot
}

// takeSnapshotDebt reports whether a drop has left the plugin's view
// incomplete, clearing the flag. The caller is expected to deliver a
// snapshot; if that fails it should hand the debt back with owe.
func (w *worker) takeSnapshotDebt() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	owed := w.owesSnapshot
	w.owesSnapshot = false
	return owed
}

// owesReplay reports whether a drop left the plugin's view incomplete and
// no replay has taken the debt yet.
func (w *worker) owesReplay() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.owesSnapshot
}

// owe records that the plugin still needs a snapshot.
func (w *worker) owe() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.oweLocked()
}

// dropLocked accounts for a delivery that will never run. A delivery its
// sender sends again itself (it has lost set: a LOCAL_SID notice, which the
// rib's replay would not repeat anyway) is neither counted as a dropped
// event nor owes a snapshot: it is retried before each batch, and counting
// each refusal would add one drop per batch while the hold stays full. It
// returns the total to log after releasing w.mu, or zero when no warning
// is due. The live queue, snapshot hold and final drain share one count.
func (w *worker) dropLocked(d delivery) uint64 {
	if w.holding && d.live {
		w.holdOverflowed = true
	}
	w.processed++ // it will never be delivered; do not wait for it
	if d.lost != nil {
		return 0
	}
	w.dropped++
	w.oweLocked()
	w.uncount(d)
	if w.dropped == 1 || w.dropped%1000 == 0 {
		return w.dropped
	}
	return 0
}

func (w *worker) warnDrop(total uint64) {
	w.logger.Warn("dropping events for a plugin that cannot keep up",
		zap.String("plugin", w.name),
		zap.Uint64("dropped_total", total))
}

// Batches can include several live routes while a policy hold is active.
func (w *worker) uncount(d delivery) {
	if d.counted != 0 {
		w.liveQueued.Add(-d.counted)
	}
}

func (w *worker) oweLocked() {
	w.owesSnapshot = true
	w.snapshotEpoch++
}

// beginSnapshot starts holding live events, so a snapshot is delivered as
// an uninterrupted prefix of the stream.
func (w *worker) beginSnapshot() uint64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.holding = true
	w.holdOverflowed = false
	w.snapshotEpoch++
	return w.snapshotEpoch
}

func (w *worker) snapshotCurrent(epoch uint64) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.snapshotEpoch == epoch
}

// A drop invalidates the epoch before the dropped route leaves the
// count. Observe both under mu so an old replay cannot end a hold.
func (w *worker) completeReplay(epoch uint64) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.snapshotEpoch == epoch && w.liveQueued.Load() == 0
}

// endSnapshot releases the live events that arrived during the snapshot,
// in the order they arrived.
func (w *worker) endSnapshot() {
	// Held events are drained while holding is still set, so an event
	// arriving mid-drain queues behind them rather than overtaking them:
	// holding A and B, a C arriving then must not be delivered A, C, B.
	//
	// The rounds are bounded because arrivals do not stop. A plugin slower
	// than its traffic would keep the hold populated forever, and the hold
	// is released by whoever took the snapshot -- a replay goroutine that
	// would never end, and the plugin, whose replay it reserves, would
	// never be idle for WaitIdle or WaitRestored.
	for round := 0; round < maxDrainRounds; round++ {
		w.mu.Lock()
		held := w.takeHoldLocked()
		if len(held) == 0 {
			w.holding = false
			w.mu.Unlock()
			return
		}
		w.mu.Unlock()

		for _, next := range held {
			next.claimed = new(atomic.Bool)
			select {
			case w.queue <- next:
				w.sentToQueue(next)
			case <-w.stop:
				w.mu.Lock()
				w.processed++
				w.mu.Unlock()
				w.reportUnrun(next)
			}
		}
	}

	// The last round runs under the lock, so nothing can arrive between
	// the final hand-off and the release. That means the sends cannot
	// block, so what does not fit is dropped -- which is the same thing
	// that happens to a live event when the queue is full, and it owes the
	// same snapshot.
	w.mu.Lock()
	var lost, unrun []delivery
	var warnings []uint64
	for _, next := range w.takeHoldLocked() {
		select {
		case w.queue <- next:
			if w.abandoned {
				w.processed++
				unrun = append(unrun, next)
			}
		default:
			if total := w.dropLocked(next); total != 0 {
				warnings = append(warnings, total)
			}
			lost = append(lost, next)
		}
	}
	w.holding = false
	w.mu.Unlock()
	for _, total := range warnings {
		w.warnDrop(total)
	}
	for _, next := range lost {
		if next.lost != nil {
			next.lost()
		}
		w.reportDrop(next)
	}
	for _, next := range unrun {
		w.reportUnrun(next)
	}
}

// reportUnrun reports a delivery the stopped worker accepted and will
// never run: a live route as a drop, anything else as unhandled.
func (w *worker) reportUnrun(d delivery) {
	if d.lost != nil {
		d.lost()
	}
	if d.live && d.batch != nil {
		w.reportDrop(d)
		return
	}
	if w.onUnhandled != nil {
		w.onUnhandled()
	}
}

// reportDrop tells onDrop of a live event that will not be delivered.
func (w *worker) reportDrop(d delivery) {
	if w.onDrop != nil && d.live && d.batch != nil {
		w.onDrop(d.batch)
	}
}

// submitBlocking queues a batch, waiting for room rather than dropping.
//
// It is for a snapshot, where the caller is rebuilding the plugin's whole
// view and dropping part of it would defeat the purpose. Blocking is safe
// here precisely because the caller is not the BGP watch goroutine: a
// snapshot runs on whoever asked for it.
//
// Going through the queue rather than calling the guest directly keeps
// the guest's calls serialized. Live events are held while a snapshot is
// in flight (see beginSnapshot), so a plugin cannot see a route from the
// snapshot after the update that superseded it.
//
// It reports false if the worker stopped before the batch was accepted.
func (w *worker) submitBlocking(batch *v1.PluginEventBatch) bool {
	return w.enqueueBlocking(delivery{batch: batch})
}

func (w *worker) enqueueBlocking(next delivery) bool {
	if w.stopped() {
		return false
	}
	w.mu.Lock()
	if w.abandoned || w.stopped() {
		w.mu.Unlock()
		return false
	}
	w.submitted++
	w.mu.Unlock()
	if w.beforeBlockingSend != nil {
		w.beforeBlockingSend()
	}
	next.claimed = new(atomic.Bool)
	select {
	case w.queue <- next:
		// A send that lands after abandon took the queue is never run.
		w.sentToQueue(next)
		return true
	case <-w.stop:
		w.mu.Lock()
		w.processed++ // nobody will deliver it
		w.mu.Unlock()
		return false
	}
}

// submitNotice queues a batch the rib's replay does not repeat, without
// blocking: handed runs once the plugin was given it, lost once it will
// not be. It reports whether the batch was accepted; when it was not,
// neither runs.
func (w *worker) submitNotice(batch *v1.PluginEventBatch, handed, lost func()) bool {
	return w.submitDelivery(delivery{batch: batch, complete: handed, lost: lost})
}

func (w *worker) submitCompletion(batch *v1.PluginEventBatch, complete func()) bool {
	return w.enqueueBlocking(delivery{batch: batch, complete: complete})
}

func (w *worker) submitBarrier(complete func()) bool {
	return w.enqueueBlocking(delivery{complete: complete})
}
