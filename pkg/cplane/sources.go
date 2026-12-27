package cplane

import (
	"crypto/sha256"
	"iter"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	sdk "github.com/takehaya/vinbero/sdk/go/cplane"
	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"
)

// A keyed group names the paths it was built from: its sources. The host
// keeps a group only while each of its sources is live in the group's
// context (docs/design/ja/cplane-plugin.md, "source の取り下げ"). A source is
// live in context C when the worker last handed its path in C (handed) and
// no event the demux saw and the worker has not handed yet (seen) withdraws
// it or takes it out of C. seen is written before the event is queued, so a
// dropped event counts, and only the handing of that same event clears it.
//
// An event that takes a source out of a context condemns the groups naming
// it there. The demux only records that; the group is removed off the BGP
// watch goroutine when the delivery carrying the event returns, at once if
// the event was dropped, and at the latest sourceStaleAfter after it was
// seen, unless a declaration checked after the condemnation replaced it.
//
// Lock order: applyMu, then the plugin ops' mu, then the tracker's mu.

const (
	// sourceStaleAfter bounds how long a condemned group stays installed
	// while the delivery carrying its event has not returned.
	sourceStaleAfter = 5 * time.Second
	// sourcePathsPerMaxPath bounds the paths a tracker holds, as a multiple
	// of the policy's max_paths. The events the queue and the hold keep
	// (sourcePathsInFlight) come on top.
	sourcePathsPerMaxPath = 4
	// sourcePathsInFlight is how many live events the worker's queue and
	// its hold during a replay keep at most: each may hold a record of a
	// path the plugin is not shown yet.
	sourcePathsInFlight = 2 * deliveryQueueDepth
	// condemnedRetryMin and condemnedRetryMax bound the wait between two
	// attempts at removing a condemned group whose removal failed.
	condemnedRetryMin = time.Second
	condemnedRetryMax = 15 * time.Second
)

// sourceTracker is one plugin's record of which sources are live.
type sourceTracker struct {
	// sweepMu runs one sweep at a time (sweepCondemned), so a sweep that
	// finds nothing due returns only once a removal another goroutine took
	// the due condemnations for has finished. Taken before applyMu and mu.
	sweepMu sync.Mutex
	policy  *inputPolicy
	logger  *zap.Logger
	limit   int
	stale   time.Duration
	// handle derives a path's source handle; tests replace it.
	handle func(sdk.BGPPathKey) uint64
	// wake asks the sweeper to look at the condemnations now.
	wake func()

	mu    sync.Mutex
	paths map[uint64]*sourcePath
	// named is each source's groups and their context, for the groups the
	// store holds.
	named map[uint64]map[string]string
	// stamps is each such group's stamp (outputGroup.gen).
	stamps map[string]uint64
	// condemned holds withdrawal/context-removal condemnations tied to a
	// delivery sequence; lossCondemned holds input-loss and trap condemnations
	// indexed by group key for O(1) coalescing per affected group.
	condemned     []condemnation
	lossCondemned map[string]condemnation
	// handing is the delivery under way's events, whose condemnations are due once it returns.
	handing []uint64
	// gen numbers condemnations. A group is stamped with the number read
	// before its sources were checked, so a group whose check came after a
	// condemnation is not removed by it.
	gen uint64
	// replayStart is the sequence of the last replay's start.
	replayStart uint64
	// unpublished is set from a replay's start to its publication, across
	// handoffs: a path not handed since may be live all the same, and only
	// the publication tells, so a handoff removes no group for it.
	unpublished bool
	// A drop reaches the tracker before the manager marks the input
	// lost. It already prevents this replay from publishing.
	replayLost bool
	// startsQueued counts the replay starts queued to the worker that it
	// has not handled yet (beginReplay). Such a replay may already have
	// read a path the tracker has no record of, and hand it in a context
	// after a live event of the path, so that event matters
	// (mattersLocked).
	startsQueued int
	// inherited is, from a handoff during such a replay to the adoption, the
	// predecessor's named, and takenOut the condemnations of the groups in it
	// that an event seen meanwhile took a source from, or an input loss
	// affected, by group. They follow their events as condemned and
	// lossCondemned do, and the adoption stamps them into those. A strict
	// input failure before the adoption drops both (inputFailedStrictly).
	inherited map[uint64]map[string]string
	takenOut  map[string][]condemnation
	// overflowed is set when the tracker went over its bound: no source is
	// live until the next replay starts.
	overflowed bool
	// traps records the plugin's traps as bounded (gen, at) marks so a group
	// stamped before an earlier trap keeps its original deadline even after
	// later traps occur.
	traps []lossMark
	// closed is set when the registry switched to the plugin's successor:
	// an event that reaches the tracker afterwards belongs to the successor,
	// and the tracker holds no path and judges no group. successor is the
	// tracker its paths moved to, if any, which a late hand goes to, until
	// the worker stopped (detach).
	closed    bool
	successor *sourceTracker
	// unordered is set when a predecessor's worker handed an event or began
	// a replay after the registry switched (late). What it handed cannot be
	// ordered against this tracker's record, so until this tracker's own
	// worker begins a replay, a drop of a path's newest event is a loss.
	unordered bool
	// handedLost is set when handOver moved a path still lost (or an
	// overflowed tracker) to a successor: teardown's handoff check must see
	// it after the paths are gone.
	handedLost bool
	// lossOwed is set when the tracker went over its bound: the plugin's
	// input is lost. It and collision, the first two paths found sharing a
	// handle, are reported by the sweeper, off the BGP watch goroutine.
	lossOwed      bool
	collision     []string
	collisionSaid bool
	// failed is how many condemned groups could not be removed, retryAt
	// when the sweeper tries again and retryDelay the wait after that.
	failed     int
	retryAt    time.Time
	retryDelay time.Duration
	failedSaid bool
	// cleanupOwed is set while an input cleanup is owed or failed: the
	// sweeper runs it at cleanupAt, with the same backoff as a failed
	// removal after a failure.
	cleanupOwed  bool
	cleanupSeq   uint64
	cleanupAt    time.Time
	cleanupDelay time.Duration
}

type sourcePath struct {
	key      sdk.BGPPathKey
	collided bool
	// handed is nil when the plugin is not shown the path.
	handed       []string
	handedKey    string
	handedDigest [32]byte
	// handedGen is the generation the plugin was first handed this value in:
	// a group checked before it was declared from another one.
	handedGen uint64
	// prior is what the plugin was handed when the replay under way began,
	// which emptied handed. No group is applied until the replay is
	// published, so the installed ones were declared from prior, or from
	// something older. Nil when the plugin was not shown the path then, and
	// when no replay is under way.
	prior *handedState
	seen  *seenEvent
	// lastSeq is the newest live event see recorded for the path: a
	// dropped event older than it is superseded (dropped).
	lastSeq uint64
	// lostSeq is the sequence of a dropped event that differed from what
	// was handed: the plugin's view of the path is out of date, and the
	// path is not live, until a current event is handed (hand). Zero when
	// nothing was lost.
	lostSeq uint64
	// losses records the path's input losses as bounded (gen, at) marks so a
	// group stamped before an earlier loss keeps its original deadline even if
	// the path recovers and later drops again.
	losses []lossMark
	// equalDrop records a newest-seen drop whose value matched handed at the
	// time of the drop: if an older queued event is handed afterwards and
	// diverges from it, the path becomes lost as of equalDrop.at.
	equalDrop *droppedEvent
	// left is, per context, the generation of the last event that took the
	// path out of it: a group of that context checked before it is condemned
	// when indexed.
	left map[string]uint64
	// outGen is the same for every context: the generation the record was
	// made in, as a path is forgotten only after such an event or at a
	// replay's start. The latter took it out of no context, so a record made
	// while a replay is unpublished has none.
	outGen uint64
}

type lossMark struct {
	gen uint64
	at  time.Time
}

const maxLossMarks = 16

// recordLossMark records a loss at (gen, at) while keeping the history bounded:
// already-expired marks (at >= m.at + stale) collapse into one leading expired
// mark, consecutive unrecovered drops (sameEpisode) advance the last mark's gen
// in place without extending its deadline, and any overflow beyond maxLossMarks
// coalesces the last two marks to the earlier timestamp.
func recordLossMark(marks []lossMark, gen uint64, at time.Time, stale time.Duration, sameEpisode bool) []lossMark {
	var expGen uint64
	var expAt time.Time
	kept := marks[:0]
	for _, m := range marks {
		if !at.Before(m.at.Add(stale)) {
			expGen = max(expGen, m.gen)
			if expAt.IsZero() || m.at.Before(expAt) {
				expAt = m.at
			}
			continue
		}
		kept = append(kept, m)
	}
	if expGen != 0 {
		out := make([]lossMark, 0, len(kept)+2)
		out = append(out, lossMark{gen: expGen, at: expAt})
		kept = append(out, kept...)
	}
	if sameEpisode && len(kept) > 0 {
		kept[len(kept)-1].gen = max(kept[len(kept)-1].gen, gen)
		return kept
	}
	kept = append(kept, lossMark{gen: gen, at: at})
	if len(kept) > maxLossMarks {
		last := len(kept) - 1
		kept[last-1].gen = max(kept[last-1].gen, kept[last].gen)
		if kept[last].at.Before(kept[last-1].at) {
			kept[last-1].at = kept[last].at
		}
		kept = kept[:last]
	}
	return kept
}

type seenEvent struct {
	seq        uint64
	contexts   []string
	contextKey string
	digest     [32]byte
	withdraw   bool
}

type handedState struct {
	contextKey string
	digest     [32]byte
	gen        uint64
}

// is reports whether the plugin was handed exactly this value.
func (p *handedState) is(contextKey string, digest [32]byte) bool {
	return p != nil && p.digest == digest && p.contextKey == contextKey
}

type droppedEvent struct {
	seq        uint64
	contextKey string
	digest     [32]byte
	// shown: the event put the path in a context.
	shown bool
	at    time.Time
}

func (d *droppedEvent) differsFrom(handed []string, contextKey string, digest [32]byte) bool {
	if !d.shown || handed == nil {
		return d.shown != (handed != nil)
	}
	return d.digest != digest || d.contextKey != contextKey
}

// routeDigest is a collision-resistant fingerprint of the complete
// plugin-visible route state (NLRI, attributes, encoding error, path
// metadata, communities, and flattened fields), except the path's best
// flag: only a replay's route carries it (live events do not), so an
// event equal to the replayed route would otherwise differ from it.
func routeDigest(r *v1.PluginRoute) [32]byte {
	if r == nil {
		return [32]byte{}
	}
	if md := r.GetBgpPath().GetMetadata(); md != nil && md.Best != nil {
		r = proto.Clone(r).(*v1.PluginRoute)
		r.BgpPath.Metadata.Best = nil
	}
	b, _ := (proto.MarshalOptions{Deterministic: true}).Marshal(r)
	return sha256.Sum256(b)
}

// condemnation is one group to remove because a source it names stopped
// being live in its context, or because an input loss or trap affected it.
// due is set once the delivery carrying the event returned or the event was
// dropped.
type condemnation struct {
	key      string
	gen, seq uint64
	at       time.Time
	due      bool
	loss     bool
}

func newSourceTracker(policy *inputPolicy, logger *zap.Logger) *sourceTracker {
	stale := policy.stale
	if stale <= 0 {
		stale = sourceStaleAfter
	}
	return &sourceTracker{
		policy: policy, logger: logger, limit: sourcePathsPerMaxPath*policy.maxPaths + sourcePathsInFlight, stale: stale,
		handle: sourceHandle, wake: func() {},
		paths: map[uint64]*sourcePath{}, named: map[uint64]map[string]string{}, stamps: map[string]uint64{},
	}
}

// routeContextKey is what decides a route's contexts besides its identity:
// its NLRI, its extended communities (the route targets) and whether its
// attributes failed to encode. Two events with the same key are in the same
// contexts, so the demux computes them only when it changes.
func routeContextKey(r *v1.PluginRoute) string {
	var b strings.Builder
	if p := r.GetBgpPath(); p != nil {
		b.WriteString(p.EncodingError)
		b.WriteByte(0)
		b.Write(p.Nlri)
		for _, a := range p.Attributes {
			if len(a) > 1 && a[1] == 16 {
				b.Write(a)
			}
		}
	}
	return b.String()
}

// see records a live event the demux is about to queue, and condemns the
// groups it takes a source from. It runs on the BGP watch goroutine and
// takes only the tracker's mutex. It reports whether the tracker is closed,
// which records nothing, and whether the event is unseen: it puts a path in
// no context that the tracker has no record of and whose record does not
// matter (mattersLocked). The worker would hand the plugin nothing for it
// and change nothing the tracker judges, so the demux does not queue it,
// and a full queue cannot lose the input to routes no grant matches.
func (t *sourceTracker) see(r *v1.PluginRoute, seq uint64) (gone, unseen bool) {
	if t == nil || r == nil {
		return false, false
	}
	key, ok := inputSDKRoute(r).BGPKey()
	if !ok {
		// The worker skips it (unnamedRoute) or fails the input when it
		// reaches it.
		return false, false
	}
	h, contextKey, digest := t.handle(key), routeContextKey(r), routeDigest(r)
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return true, false
	}
	path, lost := t.paths[h], false
	contexts, judged := t.seenContextsLocked(r, path, contextKey)
	if path != nil || len(contexts) > 0 || t.mattersLocked(h) {
		// pathLocked also marks a handle another path already has.
		path, lost = t.pathLocked(h, key)
	} else {
		// An event whose contexts cannot be computed goes on: the worker
		// fails the input on it. An overflowed tracker lost its records.
		unseen = judged && !t.overflowed
	}
	var left []string
	if path != nil {
		left = path.leaves(contexts)
		path.lastSeq = max(path.lastSeq, seq)
		if path.equalDrop != nil && seq > path.equalDrop.seq {
			path.equalDrop = nil
		}
		path.seen = &seenEvent{seq: seq, contexts: contexts, contextKey: contextKey, digest: digest, withdraw: r.IsWithdraw}
	}
	condemned := t.condemnLocked(h, path, contexts, seq)
	for name, ctx := range t.inherited[h] {
		if path != nil && path.collided || !slices.Contains(contexts, ctx) {
			t.takeOutLocked(condemnation{key: name, seq: seq, at: time.Now()})
		}
	}
	if len(left) > 0 {
		if !condemned {
			t.gen++
		}
		path.left = markLeft(path.left, left, t.gen)
	}
	noted := t.collision != nil
	t.mu.Unlock()
	if condemned || lost || noted {
		t.wake()
	}
	return false, unseen
}

// mattersLocked reports whether the record of path h, which the tracker
// has none of, matters for an event that puts it in no context: a group
// names it, or one inherited does, or a replay is unpublished, whose copy
// of the path may be handed in a context before this event. Otherwise the
// plugin is not shown the path and nothing is in flight for it, so the
// event, handed or dropped, changes nothing the tracker judges: recording
// it would only fill the tracker with routes no grant matches. The caller
// holds t.mu.
func (t *sourceTracker) mattersLocked(h uint64) bool {
	return t.unpublished || t.startsQueued > 0 || len(t.named[h]) > 0 || len(t.inherited[h]) > 0
}

// replayQueued counts a replay start about to be queued, before the replay
// reads the rib; replayNotQueued takes it back for a start that was not
// queued, and beginReplay when the worker handles it.
func (t *sourceTracker) replayQueued() {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.startsQueued++
	t.mu.Unlock()
}

func (t *sourceTracker) replayNotQueued() {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.startsQueued = max(t.startsQueued-1, 0)
	t.mu.Unlock()
}

// report logs what see found, off the BGP watch goroutine, and reports,
// once, that the tracker went over its bound, which loses the input.
func (t *sourceTracker) report() (lost bool) {
	t.mu.Lock()
	lost, collision := t.lossOwed, t.collision
	t.lossOwed, t.collision = false, nil
	t.mu.Unlock()
	if lost {
		t.logger.Warn("a plugin's input holds more paths than its source tracker keeps; its input is lost until the next replay",
			zap.Int("limit", t.limit))
	}
	if collision != nil {
		t.logger.Error("two paths share one source handle; groups naming it are removed and it is never live",
			zap.String("path", collision[0]), zap.String("other", collision[1]))
	}
	return lost
}

// handOverSources runs at the registry swap, under the manager's mutex.
// The old generation's tracker is closed, and with its input preserved its
// paths and generation move to the successor's, which starts from them and
// infers nothing. What the old tracker condemned is settled at its teardown.
func handOverSources(old, next *plugin, preserve bool) {
	if old == nil || old.input.tracker() == nil {
		return
	}
	var to *sourceTracker
	if preserve {
		to = next.input.tracker()
	}
	old.input.sources.handOver(to)
}

// handOver closes t and moves its per-path state, trap record and
// generation to next, if any. It is the only place two trackers are held:
// t's mutex, then next's.
func (t *sourceTracker) handOver(next *sourceTracker) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.overflowed {
		t.handedLost = true
	}
	for _, path := range t.paths {
		if path.lostSeq != 0 {
			t.handedLost = true
			break
		}
	}
	if next != nil {
		next.mu.Lock()
		next.paths, next.gen, next.replayStart, next.overflowed = t.paths, t.gen, t.replayStart, t.overflowed
		next.unordered = t.unordered
		next.traps = slices.Clone(t.traps)
		// A copy of the named groups is enough: while a replay is
		// unpublished, the input is not ready (beginInputReplay), so no
		// apply names or moves a sourced group on this tracker
		// (groupsLiveLocked).
		if next.unpublished = t.unpublished; t.unpublished {
			next.inherited, next.takenOut = make(map[uint64]map[string]string, len(t.named)), nil
			for h, named := range t.named {
				next.inherited[h] = maps.Clone(named)
			}
		}
		next.mu.Unlock()
	}
	t.closed, t.paths, t.successor = true, map[uint64]*sourcePath{}, next
}

// handedOver reports whether a failed source check could be due to the
// registry swap. Only a non-nil tracker can fail a check.
func (t *sourceTracker) handedOver() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.closed
}

// detach forgets the successor once the worker stopped, so a retired
// tracker kept alive does not keep later generations' too.
func (t *sourceTracker) detach() {
	if t != nil {
		t.mu.Lock()
		t.successor = nil
		t.mu.Unlock()
	}
}

// lossAffects reports whether input-loss state is live: a path still lost
// (here, or moved to a successor at the swap), an overflowed tracker, or a
// pending loss/trap condemnation for a group still older than it.
func (t *sourceTracker) lossAffects(groups map[string]*outputGroup) bool {
	if t == nil {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.handedLost || t.overflowed {
		return true
	}
	for _, path := range t.paths {
		if path.lostSeq != 0 {
			return true
		}
	}
	for _, c := range t.condemned {
		if g := groups[c.key]; c.loss && g != nil && g.gen < c.gen {
			return true
		}
	}
	for key, c := range t.lossCondemned {
		if g := groups[key]; g != nil && g.gen < c.gen {
			return true
		}
	}
	return false
}

// pathLocked is the tracker's record of a path, made if it has none. It is
// nil while the tracker is over its bound. The caller holds t.mu.
func (t *sourceTracker) pathLocked(h uint64, key sdk.BGPPathKey) (*sourcePath, bool) {
	path := t.paths[h]
	if path == nil {
		if t.overflowed {
			return nil, false
		}
		if len(t.paths) >= t.limit {
			t.overflowed, t.lossOwed = true, true
			t.paths = map[uint64]*sourcePath{}
			return nil, true
		}
		path = t.newPathLocked(h, key)
	}
	t.collideLocked(path, key)
	return path, false
}

// newPathLocked makes the record of a path. The caller holds t.mu.
func (t *sourceTracker) newPathLocked(h uint64, key sdk.BGPPathKey) *sourcePath {
	path := &sourcePath{key: key}
	if !t.unpublished {
		path.outGen = t.gen
	}
	t.paths[h] = path
	return path
}

// collideLocked marks a handle two paths share. It is never live again.
func (t *sourceTracker) collideLocked(path *sourcePath, key sdk.BGPPathKey) {
	if path.key == key || path.collided {
		return
	}
	path.collided = true
	if !t.collisionSaid {
		t.collisionSaid = true
		t.collision = []string{key.Destination, path.key.Destination}
	}
}

// seenContextsLocked is the contexts a live event puts its path in. They
// are computed only when what decides them changed since the last event
// the tracker knows of; one that cannot be computed is in none (judged is
// false), and the worker fails the input when it reaches it, unless the
// path carries an encoding error (routeContexts). The caller holds t.mu.
func (t *sourceTracker) seenContextsLocked(r *v1.PluginRoute, path *sourcePath, contextKey string) (contexts []string, judged bool) {
	if r.IsWithdraw {
		return nil, true
	}
	if path != nil {
		if s := path.seen; s != nil && !s.withdraw && s.contextKey == contextKey {
			return s.contexts, true
		}
		if path.seen == nil && path.handed != nil && path.handedKey == contextKey {
			return path.handed, true
		}
	}
	contexts, err := t.policy.memberships(r)
	if err != nil {
		return nil, r.GetBgpPath().GetEncodingError() != ""
	}
	return contexts, true
}

// keepsOnLoss reports whether the policy's on_input_loss is keep.
func (t *sourceTracker) keepsOnLoss() bool {
	return t != nil && t.policy.perGroup && !t.policy.removeOnLoss
}

// condemnLocked condemns each group naming h in a context the event does
// not put it in. The caller holds t.mu.
func (t *sourceTracker) condemnLocked(h uint64, path *sourcePath, contexts []string, seq uint64) bool {
	named := t.named[h]
	if len(named) == 0 {
		return false
	}
	collided := path != nil && path.collided
	t.gen++
	n := len(t.condemned)
	for key, ctx := range named {
		if collided || !slices.Contains(contexts, ctx) {
			t.condemned = append(t.condemned, condemnation{key: key, gen: t.gen, seq: seq, at: time.Now()})
		}
	}
	return len(t.condemned) > n
}

// dropped records that the live event seq for route r will never be
// handed over: the groups it condemned are removed at once. If it was the
// newest event for its path and differs from what the plugin was handed,
// the path is lost until a current event is handed, and the groups naming
// it are affected (lostLocked).
func (t *sourceTracker) dropped(r *v1.PluginRoute, seq uint64) {
	if t == nil {
		return
	}
	var h uint64
	key, identified := sdk.BGPPathKey{}, false
	if r != nil {
		key, identified = inputSDKRoute(r).BGPKey()
	}
	if identified {
		h = t.handle(key)
	}
	t.mu.Lock()
	if t.unpublished {
		t.replayLost = true
	}
	path := t.paths[h]
	if !identified {
		path = nil
	}
	found := false
	if path != nil && t.policy.perGroup && path.lastSeq > seq {
		// Superseded: the newer event condemns what it still takes out of
		// a context, and the plugin will be handed it.
		t.discardLocked(seq)
	} else {
		found = t.dueLocked(seq)
	}
	if path != nil && !t.closed && t.policy.perGroup {
		if path.differs(seq) || t.unordered && path.seen != nil && path.seen.seq == seq {
			wasLost := path.lostSeq != 0
			path.lostSeq = seq
			path.equalDrop = nil
			found = t.lostLocked(h, path, path.seen.dropped(), wasLost) || found
		} else if s := path.seen; s != nil && s.seq == seq {
			path.equalDrop = s.dropped()
			if s.shown() && t.declaredFromLocked(path) != nil {
				// The plugin has the value, but the drop puts off what it
				// has not applied yet: a group declared from another value
				// is out of date.
				found = t.lostLocked(h, path, path.equalDrop, false) || found
			}
		}
	}
	t.mu.Unlock()
	if found {
		t.wake()
	}
}

// differs reports whether seq is the newest event seen for the path and
// tells the plugin something other than what it was handed. An event that
// puts the path in no context tells it nothing when it was not shown the
// path either. While a replay has not handed the path yet, what the plugin
// was handed before it counts. The replay's copy is then compared with the
// drop (hand), and a replay that does not hand the path loses it (publishLocked).
func (p *sourcePath) differs(seq uint64) bool {
	s := p.seen
	if s == nil || s.seq != seq {
		// Superseded: the newer event is what the plugin will be handed.
		return false
	}
	if p.handed == nil && p.prior != nil && s.shown() {
		return !p.prior.is(s.contextKey, s.digest)
	}
	if !s.shown() || p.handed == nil {
		return s.shown() != (p.handed != nil)
	}
	return s.digest != p.handedDigest || s.contextKey != p.handedKey
}

// shown reports whether the event puts its path in a context.
func (s *seenEvent) shown() bool { return !s.withdraw && len(s.contexts) > 0 }

// dropped is the record of the event, dropped now.
func (s *seenEvent) dropped() *droppedEvent {
	return &droppedEvent{seq: s.seq, contextKey: s.contextKey, digest: s.digest, shown: s.shown(), at: time.Now()}
}

// declaredFromLocked is the value an installed group naming the path was
// declared from if it was checked in or after that value's generation: what
// the plugin was handed last or, as no group is applied while a replay is
// unpublished, what it was handed before the replay. Nil when there is none.
// The caller holds t.mu.
func (t *sourceTracker) declaredFromLocked(path *sourcePath) *handedState {
	if t.unpublished {
		return path.prior
	}
	if len(path.handed) == 0 {
		return nil
	}
	return &handedState{contextKey: path.handedKey, digest: path.handedDigest, gen: path.handedGen}
}

// lostLocked affects the groups naming h after the drop ed: each is
// condemned, tied to no delivery. With on_input_loss REMOVE the condemnation
// is due at once; with KEEP it becomes due at T_stale. A declaration of the
// group applied after the plugin was handed the path's current state carries
// a newer stamp and is spared. So are the groups declared from the very value
// that was dropped: they are up to date, even if the plugin must be handed
// the path again. The caller holds t.mu.
func (t *sourceTracker) lostLocked(h uint64, path *sourcePath, ed *droppedEvent, wasLost bool) bool {
	if from := t.declaredFromLocked(path); !t.unordered && ed.shown && from.is(ed.contextKey, ed.digest) {
		// Only a group checked before the plugin was handed this value is
		// out of date. One not indexed yet is judged by the mark
		// (lostSinceLocked).
		gen := from.gen
		if !slices.ContainsFunc(path.losses, func(m lossMark) bool { return m.gen >= gen && !m.at.After(ed.at) }) {
			// Once per value: a mark that covers these groups is as good,
			// and the marks are few (maxLossMarks).
			path.losses = recordLossMark(path.losses, gen, ed.at, t.stale, wasLost)
		}
		return t.condemnLostLocked(func(yield func(string) bool) {
			for key := range t.named[h] {
				if t.stamps[key] < gen && !yield(key) {
					return
				}
			}
		}, gen, ed.at)
	}
	t.gen++
	path.losses = recordLossMark(path.losses, t.gen, ed.at, t.stale, wasLost)
	for name := range t.inherited[h] {
		// The path's record, and its loss marks with it, may be gone by
		// the adoption.
		t.takeOutLocked(condemnation{key: name, at: ed.at, due: t.policy.removeOnLoss, loss: true})
	}
	return t.condemnLostLocked(maps.Keys(t.named[h]), t.gen, ed.at)
}

// takeOutLocked keeps c for the adoption. A group a due record removes
// needs no other, and its losses coalesce as in lossCondemned, so a group's
// records are bounded by its events in flight: an event the worker refuses
// is neither delivered nor dropped, but fails the input strictly, which
// drops them all. The caller holds t.mu.
func (t *sourceTracker) takeOutLocked(c condemnation) {
	kept := t.takenOut[c.key]
	for i := range kept {
		o := &kept[i]
		switch {
		case o.due:
			return
		case o.loss && c.loss:
			o.at, o.due = minTime(o.at, c.at), c.due
			return
		}
	}
	if t.takenOut == nil {
		t.takenOut = map[string][]condemnation{}
	}
	t.takenOut[c.key] = append(kept, c)
}

// takenOutDueLocked makes the records of events seqs due, and keeps one
// record of each group a due record removes. The caller holds t.mu.
func (t *sourceTracker) takenOutDueLocked(seqs []uint64) {
	for key, kept := range t.takenOut {
		first := -1
		for i := range kept {
			c := &kept[i]
			c.due = c.due || c.seq != 0 && slices.Contains(seqs, c.seq)
			if c.due && first < 0 {
				first = i
			}
		}
		if first >= 0 {
			kept[first].seq = 0
			t.takenOut[key] = []condemnation{kept[first]}
		}
	}
}

// inputFailedStrictly runs when the input failed strictly. Before the
// adoption, the cleanup that failure owes to the handover's end removes
// every group the successor takes over, or its death does, so nothing is
// kept for their adoption any more.
func (t *sourceTracker) inputFailedStrictly() {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.inherited, t.takenOut = nil, nil
	t.mu.Unlock()
}

func minTime(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

// affectAll affects every group naming a source, after a trap: the
// restart's replay restates them, and one it does not reach is removed
// within T_stale (or at once under REMOVE).
func (t *sourceTracker) affectAll() {
	if t == nil {
		return
	}
	t.mu.Lock()
	keys := map[string]bool{}
	for _, named := range t.named {
		for key := range named {
			keys[key] = true
		}
	}
	affected := false
	if !t.closed && t.policy.perGroup {
		now := time.Now()
		t.gen++
		t.traps = recordLossMark(t.traps, t.gen, now, t.stale, false)
		affected = t.condemnLostLocked(maps.Keys(keys), t.gen, now)
	}
	t.mu.Unlock()
	if affected {
		t.wake()
	}
}

// condemnLostLocked condemns the groups keys checked before gen for a loss at
// now, tied to no delivery: due at once under REMOVE, at T_stale under KEEP.
// The caller holds t.mu.
func (t *sourceTracker) condemnLostLocked(keys iter.Seq[string], gen uint64, now time.Time) bool {
	any := false
	for key := range keys {
		t.putLossCondemnationLocked(key, gen, now, t.policy.removeOnLoss)
		any = true
	}
	return any
}

// putLossCondemnationLocked records or coalesces a loss condemnation for key,
// keeping the newest generation number and earliest deadline so repeated drops
// on an unrecovered path do not accumulate duplicate entries. The caller holds
// t.mu.
func (t *sourceTracker) putLossCondemnationLocked(key string, gen uint64, at time.Time, due bool) {
	if t.lossCondemned == nil {
		t.lossCondemned = map[string]condemnation{}
	}
	if c, ok := t.lossCondemned[key]; ok {
		c.gen = max(c.gen, gen)
		if at.Before(c.at) {
			c.at = at
		}
		c.due = c.due || due
		t.lossCondemned[key] = c
		return
	}
	t.lossCondemned[key] = condemnation{key: key, gen: gen, at: at, due: due, loss: true}
}

// armCleanupNow asks the sweeper to run a newly owed input cleanup right
// away, without disturbing an active retry backoff.
func (t *sourceTracker) armCleanupNow() {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.cleanupSeq++
	t.cleanupOwed = true
	if t.cleanupDelay == 0 {
		t.cleanupAt = time.Time{}
	}
	t.mu.Unlock()
	t.wake()
}

// cleanupToken returns the current cleanup request sequence so noteCleanup
// only clears cleanupOwed if no newer armCleanupNow arrived while cleanup ran.
func (t *sourceTracker) cleanupToken() uint64 {
	if t == nil {
		return 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.cleanupSeq
}

// noteCleanup records whether an input cleanup succeeded. A failed one is
// retried by the sweeper after a delay that doubles from
// condemnedRetryMin to condemnedRetryMax. A successful cleanup only clears
// cleanupOwed if no newer cleanup request arrived since token was captured.
func (t *sourceTracker) noteCleanup(now time.Time, token uint64, err error) {
	if t == nil {
		return
	}
	t.mu.Lock()
	if err == nil {
		if t.cleanupSeq != token {
			// A newer cleanup request arrived while this attempt ran; keep
			// it due immediately for the sweeper.
			t.cleanupOwed, t.cleanupDelay, t.cleanupAt = true, 0, time.Time{}
			t.mu.Unlock()
			t.wake()
			return
		}
		t.cleanupOwed, t.cleanupDelay, t.cleanupAt = false, 0, time.Time{}
		t.mu.Unlock()
		return
	}
	t.cleanupOwed = true
	t.cleanupDelay = min(max(2*t.cleanupDelay, condemnedRetryMin), condemnedRetryMax)
	t.cleanupAt = now.Add(t.cleanupDelay)
	t.mu.Unlock()
	t.wake()
}

// cleanupDue reports whether an owed or failed input cleanup is due now.
func (t *sourceTracker) cleanupDue(now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.cleanupOwed && !now.Before(t.cleanupAt)
}

// discardLocked drops the condemnations of event seq. The caller holds t.mu.
func (t *sourceTracker) discardLocked(seq uint64) {
	ofSeq := func(c condemnation) bool { return c.seq == seq }
	t.condemned = slices.DeleteFunc(t.condemned, ofSeq)
	for key, kept := range t.takenOut {
		if kept = slices.DeleteFunc(kept, ofSeq); len(kept) > 0 {
			t.takenOut[key] = kept
		} else {
			delete(t.takenOut, key)
		}
	}
}

// delivered makes the handed events' condemnations due: their delivery returned.
func (t *sourceTracker) delivered() {
	if t != nil {
		t.mu.Lock()
		t.dueLocked(t.handing...)
		t.handing = nil
		t.mu.Unlock()
	}
}

// dueLocked makes the condemnations of events seqs due. The caller holds t.mu.
func (t *sourceTracker) dueLocked(seqs ...uint64) bool {
	if len(t.takenOut) > 0 {
		t.takenOutDueLocked(seqs)
	}
	// Only a pending event can still be superseded. Once due, the
	// highest generation for a key covers all its earlier removals.
	found := false
	due := map[string]int{}
	kept := t.condemned[:0]
	for _, c := range t.condemned {
		if !c.due && slices.Contains(seqs, c.seq) {
			c.due, found = true, true
		}
		if c.due {
			c.seq = 0
			if i, ok := due[c.key]; ok {
				kept[i].gen = max(kept[i].gen, c.gen)
				continue
			}
			due[c.key] = len(kept)
		}
		kept = append(kept, c)
	}
	clear(t.condemned[len(kept):])
	t.condemned = kept
	return found
}

// hand records what the worker hands to the plugin for a path: the
// contexts it is shown in, none when it is not shown. A closed tracker's
// worker can still hand an event it took before the registry switched; that
// goes to the successor that has the paths (lateLocked).
func (t *sourceTracker) hand(key sdk.BGPPathKey, seq uint64, contexts []string, contextKey string, digest [32]byte) {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.handing = append(t.handing, seq)
	t, late := t.followLocked()
	var wake bool
	if late {
		wake = t.lateLocked(&key)
	} else {
		wake = t.handLocked(key, seq, contexts, contextKey, digest)
	}
	t.mu.Unlock()
	if wake {
		t.wake()
	}
}

// followLocked returns the tracker that has t's paths, locked in place of
// t: t itself, or the successor of a closed t, then late is set. It holds
// one tracker's mutex at a time. The caller holds t.mu.
func (t *sourceTracker) followLocked() (_ *sourceTracker, late bool) {
	for t.closed && t.successor != nil {
		next := t.successor
		t.mu.Unlock()
		t, late = next, true
		t.mu.Lock()
	}
	return t, late
}

// handLocked records a handed event for its path, and reports whether it
// made the path lost. The caller holds t.mu.
func (t *sourceTracker) handLocked(key sdk.BGPPathKey, seq uint64, contexts []string, contextKey string, digest [32]byte) (wake bool) {
	h := t.handle(key)
	if t.closed || len(contexts) == 0 && t.paths[h] == nil {
		return false
	}
	// A snapshot need not have passed through see. Its paths count
	// against the same bound as live events.
	path, lost := t.pathLocked(h, key)
	if path == nil {
		return lost
	}
	if path.handed == nil || path.handedDigest != digest || path.handedKey != contextKey {
		t.gen++
		path.handedGen = t.gen
		if path.prior.is(contextKey, digest) {
			path.handedGen = path.prior.gen
		}
	}
	path.handed, path.handedKey, path.handedDigest = contexts, contextKey, digest
	if path.lostSeq != 0 && seq > path.lostSeq && (t.replayStart > path.lostSeq || path.seen != nil && path.seen.seq == seq) {
		// Current: the newest live event, or anything a replay that began
		// after the drop hands. A copy from a replay that began before it
		// may be older, whatever its sequence.
		path.lostSeq = 0
	}
	if ed := path.equalDrop; ed != nil {
		if seq >= ed.seq && (t.replayStart > ed.seq || path.seen != nil && path.seen.seq == seq) {
			path.equalDrop = nil
		} else if !t.closed && t.policy.perGroup && ed.differsFrom(contexts, contextKey, digest) {
			wake = t.lostEqualDropLocked(h, path)
		}
	}
	if path.seen != nil && path.seen.seq == seq {
		path.seen = nil
	}
	t.forgetLocked(h, path)
	return wake
}

// lateLocked notes what a predecessor's worker did after the registry
// switched: it handed an event for key, or began a replay (no key). A
// replay holds live events back, so sequences cannot order it against what
// t recorded since, and t keeps its record as it is. Instead the tracker is
// unordered, and an equal drop already recorded is a loss. The caller holds
// t.mu.
func (t *sourceTracker) lateLocked(key *sdk.BGPPathKey) (wake bool) {
	if t.closed {
		return false
	}
	if key != nil {
		if path := t.paths[t.handle(*key)]; path != nil {
			t.collideLocked(path, *key)
		}
	}
	if t.unordered {
		return false
	}
	t.unordered = true
	if !t.policy.perGroup {
		return false
	}
	for h, path := range t.paths {
		if path.equalDrop != nil {
			wake = t.lostEqualDropLocked(h, path) || wake
		}
	}
	return wake
}

// lostEqualDropLocked makes the path lost as of its equal drop, which an
// event handed after it differs from. The caller holds t.mu.
func (t *sourceTracker) lostEqualDropLocked(h uint64, path *sourcePath) bool {
	ed := path.equalDrop
	wasLost := path.lostSeq != 0
	path.lostSeq = ed.seq
	path.equalDrop = nil
	return t.lostLocked(h, path, ed, wasLost)
}

// markLeft records gen in marks for each of the contexts a path left.
func markLeft(marks map[string]uint64, left []string, gen uint64) map[string]uint64 {
	if marks == nil {
		marks = make(map[string]uint64, len(left))
	}
	for _, ctx := range left {
		marks[ctx] = gen
	}
	return marks
}

// forgetLocked drops a path the tracker has nothing to say about. The
// caller holds t.mu.
func (t *sourceTracker) forgetLocked(h uint64, path *sourcePath) {
	if path.handed == nil && path.prior == nil && path.seen == nil && !path.collided && path.lostSeq == 0 && path.equalDrop == nil {
		delete(t.paths, h)
	}
}

// beginReplay runs when the worker hands the plugin a replay's start: what
// was handed before is shown again by the replay or is gone. A closed
// tracker's worker can still begin one after the registry switched; that is
// late for the successor (lateLocked).
func (t *sourceTracker) beginReplay(seq uint64) {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.startsQueued = max(t.startsQueued-1, 0)
	t, late := t.followLocked()
	if late {
		wake := t.lateLocked(nil)
		t.mu.Unlock()
		if wake {
			t.wake()
		}
		return
	}
	defer t.mu.Unlock()
	// A replay that begins before the last one was published finds the
	// groups declared before that one: prior stays.
	restarted := t.unpublished
	t.replayStart, t.overflowed = seq, false
	t.unpublished, t.unordered, t.replayLost = true, false, false
	for h, path := range t.paths {
		if !restarted && len(path.handed) > 0 {
			path.prior = &handedState{contextKey: path.handedKey, digest: path.handedDigest, gen: path.handedGen}
		}
		path.handed, path.handedKey = nil, ""
		t.forgetLocked(h, path)
	}
}

// publishLocked runs when a replay is published. An event seen before the
// replay began is in what the replay read, so it no longer restricts a
// path. It returns the groups naming a source the replay did not show in
// their context, with a condemnation number newer than every group's stamp.
// They are judged under the same lock: a closed tracker, whose paths the
// successor judges, returns false, and one closed right after has judged.
// The caller holds t.mu.
func (t *sourceTracker) publishLocked(groups map[string]*outputGroup) (unshown []string, gen uint64, open bool) {
	if t.closed {
		return nil, 0, false
	}
	t.unpublished, t.inherited, t.takenOut, t.unordered = false, nil, nil, false
	for h, path := range t.paths {
		if path.seen != nil && path.seen.seq < t.replayStart {
			path.seen = nil
		}
		if path.lostSeq != 0 && path.lostSeq < t.replayStart {
			// The replay read the path as it is now, or found it gone.
			path.lostSeq = 0
		}
		if path.equalDrop != nil && path.equalDrop.seq < t.replayStart {
			path.equalDrop = nil
		}
		path.prior = nil
		if ed := path.equalDrop; ed != nil && ed.shown && path.handed == nil {
			// Dropped with the value the plugin had before the replay, which
			// did not hand it again.
			t.lostEqualDropLocked(h, path)
		}
		t.forgetLocked(h, path)
	}
	for key, g := range groups {
		if len(g.sources) > 0 && !t.liveLocked(g.sources, g.context) {
			unshown = append(unshown, key)
		}
	}
	t.gen++
	return unshown, t.gen, true
}

// live reports whether every source is live in ctx. Without a tracker (a
// plugin built outside a manager) there is nothing to check against.
func (t *sourceTracker) live(sources []uint64, ctx string) bool {
	if t == nil {
		return true
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.liveLocked(sources, ctx)
}

func (t *sourceTracker) presentInContextLocked(sources []uint64, ctx string) bool {
	if t.overflowed {
		return false
	}
	for _, h := range sources {
		path := t.paths[h]
		if path == nil || path.collided || !slices.Contains(path.handed, ctx) {
			return false
		}
		if s := path.seen; s != nil && !slices.Contains(s.contexts, ctx) {
			return false
		}
	}
	return true
}

func (t *sourceTracker) liveLocked(sources []uint64, ctx string) bool {
	if !t.presentInContextLocked(sources, ctx) {
		return false
	}
	for _, h := range sources {
		if t.paths[h].lostSeq != 0 {
			return false
		}
	}
	return true
}

// declarable reports whether a declared group may be applied: one that
// deletes its key or names no source always may, one with headends only
// while its sources are live in its context. gen is the group's stamp,
// read with the check, so only a condemnation after the check removes it.
func (t *sourceTracker) declarable(g *v1.PluginGroupReplace) (ok bool, gen uint64) {
	if t == nil {
		return true, 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(g.Headends) == 0 || len(g.Sources) == 0 || t.liveLocked(g.Sources, g.Context), t.gen
}

// applyStamp checks that no source of a pending group was withdrawn or lost
// since commit. The stamp is as of now: a withdrawal since commit may have
// condemned the old group for a source the replacement does not name. A
// plugin need not declare again when a source changes and its group does
// not, so such a declaration stands. It keeps its stamp from commit, as it
// was built from the older value and a loss judges it by that.
func (t *sourceTracker) applyStamp(pg *pendingGroup) (bool, uint64) {
	g := pg.g
	if t == nil || len(g.Headends) == 0 || len(g.Sources) == 0 {
		return t.declarable(g)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	newer := func(m lossMark) bool { return m.gen > pg.gen }
	if !t.liveLocked(g.Sources, g.Context) || slices.ContainsFunc(t.traps, newer) {
		return false, 0
	}
	stamp := t.gen
	for _, h := range g.Sources {
		path := t.paths[h]
		if max(path.left[g.Context], path.outGen) > pg.gen || slices.ContainsFunc(path.losses, newer) {
			return false, 0
		}
		if path.handedGen > pg.gen {
			stamp = pg.gen
		}
	}
	return true, stamp
}

// name records the sources of a group the store holds, or forgets them.
// A group installed after an event took one of its sources, which the
// demux could not condemn as it was not named yet, is condemned at once.
// A closed tracker leaves that to the successor's adoption.
func (t *sourceTracker) name(key string, g *outputGroup, add bool) {
	if t == nil || len(g.sources) == 0 {
		return
	}
	t.mu.Lock()
	t.nameLocked(key, g, add)
	stale := add && !t.closed && t.staleLocked(key, g)
	// During the write a withdrawal can still target the old group's
	// key. Advance past it only after checking this group's own paths,
	// including any loss or trap since the apply check.
	if add && !t.closed && !stale && g.gen < t.gen && !slices.ContainsFunc(g.sources, func(h uint64) bool {
		return t.paths[h].handedGen > g.gen
	}) {
		g.gen, t.stamps[key] = t.gen, t.gen
	}
	t.mu.Unlock()
	if stale {
		t.wake()
	}
}

// staleLocked condemns g at once if a source is not live in its context or
// an event seen after its check took one out, and otherwise as the input
// losses and traps since its check affected the groups indexed then. The
// caller holds t.mu.
func (t *sourceTracker) staleLocked(key string, g *outputGroup) bool {
	if t.presentInContextLocked(g.sources, g.context) && !t.outSinceLocked(g) {
		return t.lostSinceLocked(key, g)
	}
	t.condemnStaleLocked(key)
	return true
}

// lostSinceLocked condemns g, indexed late, if one of its sources was lost
// or the plugin trapped after its check: with the newest such loss's
// number, so only a declaration checked after it spares the group, and the
// earliest one's time, so the group is gone T_stale after the loss that
// first left it behind. The caller holds t.mu.
func (t *sourceTracker) lostSinceLocked(key string, g *outputGroup) bool {
	var gen uint64
	var at time.Time
	note := func(lossGen uint64, lossAt time.Time) {
		if lossGen <= g.gen {
			return
		}
		gen = max(gen, lossGen)
		if at.IsZero() || lossAt.Before(at) {
			at = lossAt
		}
	}
	for _, m := range t.traps {
		note(m.gen, m.at)
	}
	for _, h := range g.sources {
		if path := t.paths[h]; path != nil {
			for _, m := range path.losses {
				note(m.gen, m.at)
			}
		}
	}
	if gen == 0 {
		return false
	}
	t.putLossCondemnationLocked(key, gen, at, t.policy.removeOnLoss)
	return true
}

func (t *sourceTracker) nameLocked(key string, g *outputGroup, add bool) {
	if !add {
		delete(t.lossCondemned, key)
		delete(t.stamps, key)
	} else {
		t.stamps[key] = g.gen
		if c, ok := t.lossCondemned[key]; ok && c.gen <= g.gen {
			delete(t.lossCondemned, key)
		}
	}
	for _, h := range g.sources {
		if !add {
			delete(t.named[h], key)
			if len(t.named[h]) == 0 {
				delete(t.named, h)
			}
			continue
		}
		if t.named[h] == nil {
			t.named[h] = map[string]string{}
		}
		t.named[h][key] = g.context
	}
}

// groupsReset forgets the groups the store held, after they were removed.
func (t *sourceTracker) groupsReset() {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.named, t.stamps = map[uint64]map[string]string{}, map[string]uint64{}
	t.condemned = nil
	t.lossCondemned = nil
	t.failed = 0
}

// adopt takes over a predecessor's groups, which keep their stamps: the
// tracker holds the predecessor's paths and continues its generation, so
// each group is checked as indexing checks it. While a replay is
// unpublished a path not handed since it began says nothing: only the groups
// an event took a source from since the handoff are condemned, as the ones
// before it are in the predecessor's tracker. Adopting nil, when the groups
// are not taken over, forgets what the handoff left for the adoption.
func (t *sourceTracker) adopt(groups map[string]*outputGroup) {
	if t == nil {
		return
	}
	t.mu.Lock()
	condemned := false
	for key, g := range groups {
		if len(g.sources) == 0 {
			continue
		}
		t.nameLocked(key, g, true)
		switch {
		case !t.unpublished:
			condemned = t.staleLocked(key, g) || condemned
		case t.overflowed:
			t.condemnStaleLocked(key)
			condemned = true
		default:
			condemned = t.lostSinceLocked(key, g) || condemned
		}
	}
	for key, kept := range t.takenOut {
		if g := groups[key]; g == nil || len(g.sources) == 0 {
			continue
		}
		for _, c := range kept {
			t.gen++
			if c.loss {
				t.putLossCondemnationLocked(key, t.gen, c.at, c.due)
			} else {
				c.gen = t.gen
				t.condemned = append(t.condemned, c)
			}
			condemned = true // due, or due at its T_stale
		}
	}
	t.inherited, t.takenOut = nil, nil
	t.mu.Unlock()
	if condemned {
		t.wake()
	}
}

// condemnStaleLocked condemns a group at once. The caller holds t.mu.
func (t *sourceTracker) condemnStaleLocked(key string) {
	t.gen++
	t.condemned = append(t.condemned, condemnation{key: key, gen: t.gen, at: time.Now(), due: true})
}

// outSinceLocked reports whether an event seen after g's check took one
// of its sources out of its context. The caller holds t.mu.
func (t *sourceTracker) outSinceLocked(g *outputGroup) bool {
	for _, h := range g.sources {
		if path := t.paths[h]; path != nil && max(path.outGen, path.left[g.context]) > g.gen {
			return true
		}
	}
	return false
}

// leaves is the contexts the path was last in that contexts lacks; a path
// whose handle is shared leaves them all.
func (p *sourcePath) leaves(contexts []string) []string {
	last := p.handed
	if p.seen != nil {
		last = p.seen.contexts
	}
	if p.collided {
		return last
	}
	var left []string
	for _, ctx := range last {
		if !slices.Contains(contexts, ctx) {
			left = append(left, ctx)
		}
	}
	return left
}

// takeDue removes and returns the condemnations to act on now: those whose
// event was handed over and returned or dropped, those seen longer than the
// stale bound ago, or all of them. retry reports whether a failed removal
// is due again.
func (t *sourceTracker) takeDue(now time.Time, all bool) (due []condemnation, retry bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	kept := t.condemned[:0]
	for _, c := range t.condemned {
		if all || c.due || !now.Before(c.at.Add(t.stale)) {
			due = append(due, c)
			continue
		}
		kept = append(kept, c)
	}
	clear(t.condemned[len(kept):])
	t.condemned = kept
	for key, c := range t.lossCondemned {
		if all || c.due || !now.Before(c.at.Add(t.stale)) {
			due = append(due, c)
			delete(t.lossCondemned, key)
		}
	}
	return due, t.failed > 0 && (all || !now.Before(t.retryAt))
}

// failing reports whether a condemned group could not be removed.
func (t *sourceTracker) failing() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.failed > 0
}

// noteRemoval records how many condemned groups are still installed after
// an attempt to remove them, and when to try again. The sweeper is woken
// to wait for that, whichever goroutine made the attempt.
//
// The caller holds applyMu, so the counts are recorded in the order the
// attempts were made. It logs after releasing the tracker's mutex, which
// the BGP watch goroutine takes.
func (t *sourceTracker) noteRemoval(now time.Time, failed int, err error) {
	if failed == 0 {
		t.mu.Lock()
		t.failed, t.retryDelay, t.failedSaid = 0, 0, false
		t.mu.Unlock()
		return
	}
	t.mu.Lock()
	t.failed = failed
	t.retryDelay = min(max(2*t.retryDelay, condemnedRetryMin), condemnedRetryMax)
	t.retryAt = now.Add(t.retryDelay)
	first := !t.failedSaid
	t.failedSaid = true
	t.mu.Unlock()
	t.wake()
	if first {
		t.logger.Warn("a group naming a source that is no longer live could not be removed and will keep being retried",
			zap.Int("groups", failed), zap.Error(err))
		return
	}
	t.logger.Debug("a group naming a source that is no longer live still cannot be removed", zap.Error(err))
}

// nextWake is when a condemnation or a retry is due, zero when
// none is waiting.
func (t *sourceTracker) nextWake() time.Time {
	t.mu.Lock()
	defer t.mu.Unlock()
	var next time.Time
	if t.failed > 0 {
		next = t.retryAt
	}
	if t.cleanupOwed && (next.IsZero() || t.cleanupAt.Before(next)) {
		next = t.cleanupAt
	}
	for _, c := range t.condemned {
		if at := c.at.Add(t.stale); next.IsZero() || at.Before(next) {
			next = at
		}
	}
	for _, c := range t.lossCondemned {
		if at := c.at.Add(t.stale); next.IsZero() || at.Before(next) {
			next = at
		}
	}
	return next
}

// pendingRemovals is how many condemned groups are still installed.
func (t *sourceTracker) pendingRemovals() int {
	if t == nil {
		return 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.failed
}
