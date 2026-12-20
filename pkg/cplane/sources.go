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
	// of the policy's max_paths.
	sourcePathsPerMaxPath = 4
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
	// beforeReplay is, while a replay is open, what the plugin had been
	// handed before it for each path a group names: the replay's start
	// clears that from paths. It makes no source live. A handoff puts back
	// the paths nothing else was handed for since (settleReplayLocked). The
	// groups installed when the replay began bound it.
	beforeReplay map[uint64]*priorPath
	// atClose is the same as the registry switched, when no replay was
	// open: the old worker may still begin one it had queued.
	atClose map[uint64]*priorPath
	// overflowed is set when the tracker went over its bound: no source is
	// live until the next replay starts.
	overflowed bool
	// traps records the plugin's traps as bounded (gen, at) marks so a group
	// stamped before an earlier trap keeps its original deadline even after
	// later traps occur.
	traps []lossMark
	// closed is set when the registry switched to the plugin's successor:
	// an event that reaches the tracker afterwards belongs to the successor,
	// and the tracker holds no path and judges no group.
	closed bool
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
	seen         *seenEvent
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
	// replay's start (newPathLocked has the exception).
	outGen uint64
}

// priorPath is a path's record from before the first unpublished replay.
type priorPath struct {
	key          sdk.BGPPathKey
	handed       []string
	handedKey    string
	handedDigest [32]byte
	left         map[string]uint64
	outGen       uint64
	// since is the generation the record was set aside at: a context left
	// later was left during the replay.
	since uint64
	// changed is set once the path was handed as something else.
	changed bool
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

type droppedEvent struct {
	seq        uint64
	contextKey string
	digest     [32]byte
	withdraw   bool
	at         time.Time
}

func (d *droppedEvent) differsFrom(handed []string, contextKey string, digest [32]byte) bool {
	if d.withdraw || handed == nil {
		return d.withdraw != (handed == nil)
	}
	return d.digest != digest || d.contextKey != contextKey
}

// routeDigest is a collision-resistant fingerprint of the complete
// plugin-visible route state (NLRI, attributes, encoding error, path
// metadata, communities, and flattened fields).
func routeDigest(r *v1.PluginRoute) [32]byte {
	if r == nil {
		return [32]byte{}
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
		policy: policy, logger: logger, limit: sourcePathsPerMaxPath * policy.maxPaths, stale: stale,
		handle: sourceHandle, wake: func() {},
		paths: map[uint64]*sourcePath{}, named: map[uint64]map[string]string{},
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
// which records nothing.
func (t *sourceTracker) see(r *v1.PluginRoute, seq uint64) (gone bool) {
	if t == nil || r == nil {
		return false
	}
	key, ok := inputSDKRoute(r).BGPKey()
	if !ok {
		// The worker fails the input when it reaches it.
		return false
	}
	h, contextKey, digest := t.handle(key), routeContextKey(r), routeDigest(r)
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return true
	}
	path, lost := t.pathLocked(h, key)
	contexts := t.seenContextsLocked(r, path, contextKey)
	var left []string
	if path != nil {
		left = path.leaves(contexts)
	}
	if path != nil {
		path.lastSeq = max(path.lastSeq, seq)
		if path.equalDrop != nil && seq > path.equalDrop.seq {
			path.equalDrop = nil
		}
		path.seen = &seenEvent{seq: seq, contexts: contexts, contextKey: contextKey, digest: digest, withdraw: r.IsWithdraw}
	}
	condemned := t.condemnLocked(h, path, contexts, seq)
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
	return false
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
// generation to next, if any. A replay not yet published is settled first.
// It is the only place two trackers are held: t's mutex, then next's.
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
		t.settleReplayLocked()
		next.mu.Lock()
		next.paths, next.gen, next.replayStart, next.overflowed = t.paths, t.gen, t.replayStart, t.overflowed
		next.traps = slices.Clone(t.traps)
		next.mu.Unlock()
	}
	if t.beforeReplay == nil {
		t.atClose = t.namedPathsLocked()
	}
	t.closed, t.paths = true, map[uint64]*sourcePath{}
}

// settleReplayLocked ends a replay that was not published, for a handoff.
// Only a publication tells that a path the replay has not shown is gone, so
// such a path is put back as it was before the replay, if nothing else was
// handed for it since. That is done for the groups that then have all their
// sources; the others are condemned, for the teardown to remove before the
// groups are handed over. The caller holds t.mu.
func (t *sourceTracker) settleReplayLocked() {
	if t.beforeReplay == nil {
		return
	}
	absent, lacking := map[string][]uint64{}, map[string]bool{}
	for h, named := range t.named {
		prior := t.beforeReplay[h]
		for key, ctx := range named {
			path := t.paths[h]
			switch {
			case path != nil && path.seen != nil && !slices.Contains(path.seen.contexts, ctx):
				// Condemned when that event was seen, until its delivery.
			case prior != nil && prior.left[ctx] > prior.since:
				lacking[key] = true
			case path != nil && path.handed != nil:
				lacking[key] = lacking[key] || !t.presentInContextLocked([]uint64{h}, ctx)
			case prior == nil || prior.changed || !slices.Contains(prior.handed, ctx):
				lacking[key] = true
			default:
				absent[key] = append(absent[key], h)
			}
		}
	}
	for _, c := range t.condemned {
		// On its way out already: its sources need not be put back.
		delete(absent, c.key)
	}
	for key, sources := range absent {
		if !lacking[key] && !t.restoreLocked(sources) {
			lacking[key] = true
		}
	}
	for h, prior := range t.beforeReplay {
		t.forgetValueLocked(h, prior, lacking)
	}
	t.gen++
	for key, lacks := range lacking {
		if lacks {
			t.condemned = append(t.condemned, condemnation{key: key, gen: t.gen, at: time.Now(), due: true})
		}
	}
}

// forgetValueLocked makes a dropped event for a path a loss whatever it
// says, if the replay showed another value and a group that stays names the
// path: it may be built from either. No route has the zero digest. prior
// takes the value the plugin has now, which a late delivery is compared
// with. The caller holds t.mu.
func (t *sourceTracker) forgetValueLocked(h uint64, prior *priorPath, lacking map[string]bool) {
	path := t.paths[h]
	if path == nil || path.handed == nil || path.handedDigest == prior.handedDigest {
		return
	}
	prior.handedDigest = path.handedDigest
	for key := range t.named[h] {
		if !lacking[key] {
			path.handedDigest = [32]byte{}
		}
	}
}

// restoreLocked puts back the paths of sources, or none if the tracker's
// bound has no room for all. The caller holds t.mu.
func (t *sourceTracker) restoreLocked(sources []uint64) bool {
	missing := 0
	for _, h := range sources {
		if t.paths[h] == nil {
			missing++
		}
	}
	if len(t.paths)+missing > t.limit {
		return false
	}
	for _, h := range sources {
		prior, path := t.beforeReplay[h], t.paths[h]
		if path == nil {
			path = t.newPathLocked(h, prior.key)
		}
		path.handed, path.handedKey, path.handedDigest = prior.handed, prior.handedKey, prior.handedDigest
	}
	return true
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
			t.paths, t.beforeReplay = map[uint64]*sourcePath{}, nil
			return nil, true
		}
		path = t.newPathLocked(h, key)
	}
	t.collideLocked(path, key)
	return path, false
}

// newPathLocked makes the record of a path. One a replay's start made the
// tracker forget goes on from what it was, as the start took it out of no
// context; another path under its handle collides with it. The caller holds
// t.mu.
func (t *sourceTracker) newPathLocked(h uint64, key sdk.BGPPathKey) *sourcePath {
	path := &sourcePath{key: key, outGen: t.gen}
	if prior := t.beforeReplay[h]; prior != nil {
		path.key, path.left, path.outGen = prior.key, maps.Clone(prior.left), prior.outGen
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
// the tracker knows of; one that cannot be computed is in none, and the
// worker fails the input when it reaches it. The caller holds t.mu.
func (t *sourceTracker) seenContextsLocked(r *v1.PluginRoute, path *sourcePath, contextKey string) []string {
	if r.IsWithdraw {
		return nil
	}
	if path != nil {
		if s := path.seen; s != nil && !s.withdraw && s.contextKey == contextKey {
			return s.contexts
		}
		if path.seen == nil && path.handed != nil && path.handedKey == contextKey {
			return path.handed
		}
	}
	contexts, err := t.policy.memberships(r)
	if err != nil {
		return nil
	}
	return contexts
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
		if path.differs(seq) {
			wasLost := path.lostSeq != 0
			path.lostSeq = seq
			path.equalDrop = nil
			found = t.lostLocked(h, path, time.Now(), wasLost) || found
		} else if s := path.seen; s != nil && s.seq == seq {
			path.equalDrop = &droppedEvent{
				seq:        seq,
				contextKey: s.contextKey,
				digest:     s.digest,
				withdraw:   s.withdraw,
				at:         time.Now(),
			}
		}
	}
	t.mu.Unlock()
	if found {
		t.wake()
	}
}

// differs reports whether seq is the newest event seen for the path and
// tells the plugin something other than what it was handed.
func (p *sourcePath) differs(seq uint64) bool {
	s := p.seen
	if s == nil || s.seq != seq {
		// Superseded: the newer event is what the plugin will be handed.
		return false
	}
	if s.withdraw || p.handed == nil {
		return s.withdraw != (p.handed == nil)
	}
	return s.digest != p.handedDigest || s.contextKey != p.handedKey
}

// lostLocked affects every group naming h after an input loss: each is
// condemned, stamped now and tied to no delivery. With on_input_loss
// REMOVE the condemnation is due at once; with KEEP it becomes due at
// T_stale. A declaration of the group applied after the plugin was handed
// the path's current state carries a newer stamp and is spared. The caller
// holds t.mu.
func (t *sourceTracker) lostLocked(h uint64, path *sourcePath, at time.Time, wasLost bool) bool {
	t.gen++
	path.losses = recordLossMark(path.losses, t.gen, at, t.stale, wasLost)
	return t.affectLocked(maps.Keys(t.named[h]), at)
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
		affected = t.affectLocked(maps.Keys(keys), now)
	}
	t.mu.Unlock()
	if affected {
		t.wake()
	}
}

// affectLocked condemns the groups keys with the loss numbered t.gen at
// now, tied to no delivery: due at once under REMOVE, at T_stale under
// KEEP. The caller holds t.mu and advanced t.gen for the loss.
func (t *sourceTracker) affectLocked(keys iter.Seq[string], now time.Time) bool {
	any := false
	for key := range keys {
		t.putLossCondemnationLocked(key, t.gen, now, t.policy.removeOnLoss)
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
	t.condemned = slices.DeleteFunc(t.condemned, func(c condemnation) bool { return c.seq == seq })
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
	found := false
	for i := range t.condemned {
		if slices.Contains(seqs, t.condemned[i].seq) {
			t.condemned[i].due = true
			found = true
		}
	}
	return found
}

// hand records what the worker hands to the plugin for a path: the
// contexts it is shown in, none when it is not shown.
func (t *sourceTracker) hand(key sdk.BGPPathKey, seq uint64, contexts []string, contextKey string, digest [32]byte) {
	if t == nil {
		return
	}
	h := t.handle(key)
	wake := false
	t.mu.Lock()
	t.handing = append(t.handing, seq)
	path := t.paths[h]
	if prior := t.beforeReplay[h]; prior != nil {
		t.showLocked(h, path, prior, key, contexts, digest)
	}
	if path == nil {
		if t.overflowed || len(contexts) == 0 || t.closed {
			t.mu.Unlock()
			return
		}
		path = t.newPathLocked(h, key)
	}
	t.collideLocked(path, key)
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
			wasLost := path.lostSeq != 0
			path.lostSeq = ed.seq
			path.equalDrop = nil
			wake = t.lostLocked(h, path, ed.at, wasLost)
		}
	}
	if path.seen != nil && path.seen.seq == seq {
		path.seen = nil
	}
	t.forgetLocked(h, path)
	t.mu.Unlock()
	if wake {
		t.wake()
	}
}

// showLocked notes what is handed for a path set aside while a replay is
// open, and marks the contexts that takes the path out of as left. The
// caller holds t.mu.
func (t *sourceTracker) showLocked(h uint64, path *sourcePath, prior *priorPath, key sdk.BGPPathKey, contexts []string, digest [32]byte) {
	var left []string
	for _, ctx := range prior.handed {
		if key != prior.key || !slices.Contains(contexts, ctx) {
			left = append(left, ctx)
		}
	}
	prior.changed = prior.changed || len(left) > 0 || digest != prior.handedDigest
	if t.closed {
		// Handed over after the registry switched, so the handoff did not
		// judge it, and the successor does not know of another value.
		for name, ctx := range t.named[h] {
			if digest != prior.handedDigest || slices.Contains(left, ctx) {
				t.gen++
				t.condemned = append(t.condemned, condemnation{key: name, gen: t.gen, at: time.Now(), due: true})
			}
		}
		return
	}
	if len(left) == 0 {
		return
	}
	t.gen++
	prior.left = markLeft(prior.left, left, t.gen)
	if path != nil {
		path.left = markLeft(path.left, left, t.gen)
	}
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
	if path.handed == nil && path.seen == nil && !path.collided && path.lostSeq == 0 && path.equalDrop == nil {
		delete(t.paths, h)
	}
}

// beginReplay runs when the worker hands the plugin a replay's start: what
// was handed before is shown again by the replay or is gone. Which of the
// two is known only at the publication, so it is kept aside for the groups
// installed (beforeReplay).
func (t *sourceTracker) beginReplay(seq uint64) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.replayStart, t.overflowed = seq, false
	switch {
	case t.closed && t.beforeReplay == nil:
		t.beforeReplay = t.atClose
	case t.beforeReplay == nil:
		// What an earlier unpublished replay showed is no state the groups
		// were built from, so its record stays.
		t.beforeReplay = t.namedPathsLocked()
	}
	for h, path := range t.paths {
		path.handed, path.handedKey = nil, ""
		t.forgetLocked(h, path)
	}
}

// namedPathsLocked is what was handed for each path a group names. The
// caller holds t.mu.
func (t *sourceTracker) namedPathsLocked() map[uint64]*priorPath {
	named := map[uint64]*priorPath{}
	for h := range t.named {
		if path := t.paths[h]; path != nil && path.handed != nil {
			named[h] = &priorPath{
				key: path.key, handed: path.handed, handedKey: path.handedKey, handedDigest: path.handedDigest,
				left: maps.Clone(path.left), outGen: path.outGen, since: t.gen,
			}
		}
	}
	return named
}

// published runs when a replay was published. An event seen before the
// replay began is in what the replay read, so it no longer restricts a
// path. It returns the groups naming a source the replay did not show in
// their context, with a condemnation number newer than every group's stamp.
// They are judged under the same lock: a closed tracker, whose paths the
// successor judges, returns false, and one closed right after has judged.
func (t *sourceTracker) published(groups map[string]*outputGroup) (unshown []string, gen uint64, open bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return nil, 0, false
	}
	t.beforeReplay = nil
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
	t.gen++
	t.condemned = append(t.condemned, condemnation{key: key, gen: t.gen, at: time.Now(), due: true})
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
	} else if c, ok := t.lossCondemned[key]; ok && c.gen <= g.gen {
		delete(t.lossCondemned, key)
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
	t.named = map[uint64]map[string]string{}
	t.condemned = nil
	t.lossCondemned = nil
	t.failed = 0
}

// adopt takes over a predecessor's groups, which keep their stamps: the
// tracker holds the predecessor's paths and continues its generation, so
// each group is checked as indexing checks it.
func (t *sourceTracker) adopt(groups map[string]*outputGroup) {
	if t == nil {
		return
	}
	t.mu.Lock()
	condemned := false
	for key, g := range groups {
		if len(g.sources) > 0 {
			t.nameLocked(key, g, true)
			condemned = t.staleLocked(key, g) || condemned
		}
	}
	t.mu.Unlock()
	if condemned {
		t.wake()
	}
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

// nextWake is how long until a condemnation or a retry is due, zero when
// none is waiting.
func (t *sourceTracker) nextWake(now time.Time) time.Duration {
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
	if next.IsZero() {
		return 0
	}
	return max(next.Sub(now), time.Millisecond)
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
