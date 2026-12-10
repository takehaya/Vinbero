package cplane

import (
	"slices"
	"strings"
	"sync"
	"time"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	sdk "github.com/takehaya/vinbero/sdk/go/cplane"
	"go.uber.org/zap"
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
	policy *inputPolicy
	logger *zap.Logger
	limit  int
	stale  time.Duration
	// handle derives a path's source handle; tests replace it.
	handle func(sdk.BGPPathKey) uint64
	// wake asks the sweeper to look at the condemnations now.
	wake func()

	mu    sync.Mutex
	paths map[uint64]*sourcePath
	// named is each source's groups and their context, for the groups the
	// store holds.
	named     map[uint64]map[string]string
	condemned []condemnation
	// gen numbers condemnations. A group is stamped with the number read
	// before its sources were checked, so a group whose check came after a
	// condemnation is not removed by it.
	gen uint64
	// replayStart is the sequence of the last replay's start.
	replayStart uint64
	// overflowed is set when the tracker went over its bound: no source is
	// live until the next replay starts.
	overflowed bool
	// keepAll keeps the paths of every event until a predecessor's groups
	// are adopted or a replay starts, so the adoption can tell what changed
	// since this generation began receiving events.
	keepAll bool
	// closed is set when the plugin's worker stopped: an event that reaches
	// the tracker afterwards belongs to the plugin's successor.
	closed bool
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
}

type sourcePath struct {
	key      sdk.BGPPathKey
	collided bool
	// handed is nil when the plugin is not shown the path.
	handed    []string
	handedKey string
	seen      *seenEvent
	// outGen is the generation of the last event that took the path out
	// of a context: a group checked before it is condemned when indexed.
	outGen uint64
}

type seenEvent struct {
	seq        uint64
	contexts   []string
	contextKey string
	withdraw   bool
}

// condemnation is one group to remove because a source it names stopped
// being live in its context. due is set once the delivery carrying the
// event returned or the event was dropped.
type condemnation struct {
	key      string
	gen, seq uint64
	at       time.Time
	due      bool
}

func newSourceTracker(policy *inputPolicy, logger *zap.Logger) *sourceTracker {
	return &sourceTracker{
		policy: policy, logger: logger, limit: sourcePathsPerMaxPath * policy.maxPaths, stale: sourceStaleAfter,
		handle: sourceHandle, wake: func() {},
		paths: map[uint64]*sourcePath{}, named: map[uint64]map[string]string{}, keepAll: true,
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
	h, contextKey := t.handle(key), routeContextKey(r)
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return true
	}
	path, lost := t.pathLocked(h, key)
	contexts := t.seenContextsLocked(r, path, contextKey)
	out := path != nil && path.takenOut(contexts)
	if path != nil {
		path.seen = &seenEvent{seq: seq, contexts: contexts, contextKey: contextKey, withdraw: r.IsWithdraw}
	}
	condemned := t.condemnLocked(h, path, contexts, seq)
	if out {
		if !condemned {
			t.gen++
		}
		path.outGen = t.gen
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

// close marks the plugin's worker stopped. What the tracker condemned
// until then is settled by the caller.
func (t *sourceTracker) close() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.closed = true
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
		path = &sourcePath{key: key}
		t.paths[h] = path
	}
	t.collideLocked(path, key)
	return path, false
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

// dropped records that the live event seq will never be handed over: the
// groups it condemned are removed at once.
func (t *sourceTracker) dropped(seq uint64) {
	if t == nil {
		return
	}
	t.mu.Lock()
	found := t.dueLocked(seq)
	t.mu.Unlock()
	if found {
		t.wake()
	}
}

// dueLocked makes the condemnations of event seq due. The caller holds t.mu.
func (t *sourceTracker) dueLocked(seq uint64) bool {
	found := false
	for i := range t.condemned {
		if t.condemned[i].seq == seq {
			t.condemned[i].due = true
			found = true
		}
	}
	return found
}

// hand records what the worker hands to the plugin for a path: the
// contexts it is shown in, none when it is not shown.
func (t *sourceTracker) hand(key sdk.BGPPathKey, seq uint64, contexts []string, contextKey string) {
	if t == nil {
		return
	}
	h := t.handle(key)
	t.mu.Lock()
	defer t.mu.Unlock()
	t.dueLocked(seq)
	path := t.paths[h]
	if path == nil {
		if t.overflowed || (len(contexts) == 0 && !t.keepAll) {
			return
		}
		path = &sourcePath{key: key}
		t.paths[h] = path
	}
	t.collideLocked(path, key)
	path.handed, path.handedKey = contexts, contextKey
	if path.seen != nil && path.seen.seq == seq {
		path.seen = nil
	}
	t.forgetLocked(h, path)
}

// forgetLocked drops a path the tracker has nothing to say about. The
// caller holds t.mu.
func (t *sourceTracker) forgetLocked(h uint64, path *sourcePath) {
	if path.handed == nil && path.seen == nil && !path.collided && !t.keepAll {
		delete(t.paths, h)
	}
}

// beginReplay runs when the worker hands the plugin a replay's start: what
// was handed before is shown again by the replay or is gone.
func (t *sourceTracker) beginReplay(seq uint64) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.replayStart, t.overflowed, t.keepAll = seq, false, false
	for h, path := range t.paths {
		path.handed, path.handedKey = nil, ""
		t.forgetLocked(h, path)
	}
}

// published runs when a replay was published. An event seen before the
// replay began is in what the replay read, so it no longer restricts a
// path. It returns a condemnation number newer than every group's stamp.
func (t *sourceTracker) published() uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	for h, path := range t.paths {
		if path.seen != nil && path.seen.seq < t.replayStart {
			path.seen = nil
		}
		t.forgetLocked(h, path)
	}
	t.gen++
	return t.gen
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

func (t *sourceTracker) liveLocked(sources []uint64, ctx string) bool {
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
func (t *sourceTracker) name(key string, g *outputGroup, add bool) {
	if t == nil || len(g.sources) == 0 {
		return
	}
	t.mu.Lock()
	t.nameLocked(key, g, add)
	stale := add && (!t.liveLocked(g.sources, g.context) || t.outSinceLocked(g))
	if stale {
		t.gen++
		t.condemned = append(t.condemned, condemnation{key: key, gen: t.gen, at: time.Now(), due: true})
	}
	t.mu.Unlock()
	if stale {
		t.wake()
	}
}

func (t *sourceTracker) nameLocked(key string, g *outputGroup, add bool) {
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
	t.failed = 0
}

// adopt takes over a predecessor's groups. A source whose path had an
// event since this generation began is checked against that event: a group
// it took the source from is condemned at once.
func (t *sourceTracker) adopt(groups map[string]*outputGroup) {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.keepAll = false
	t.gen++
	n := len(t.condemned)
	for key, g := range groups {
		t.nameLocked(key, g, true)
		for _, h := range g.sources {
			if path := t.paths[h]; path != nil && (!path.holds(g.context) || path.outGen > g.gen) {
				t.condemned = append(t.condemned, condemnation{key: key, gen: t.gen, at: time.Now(), due: true})
			}
		}
	}
	for h, path := range t.paths {
		t.forgetLocked(h, path)
	}
	condemned := len(t.condemned) > n
	t.mu.Unlock()
	if condemned {
		t.wake()
	}
}

// outSinceLocked reports whether an event seen after g's check took one
// of its sources out of a context. The caller holds t.mu.
func (t *sourceTracker) outSinceLocked(g *outputGroup) bool {
	for _, h := range g.sources {
		if path := t.paths[h]; path != nil && path.outGen > g.gen {
			return true
		}
	}
	return false
}

// takenOut reports whether contexts lacks one the path was last in, the
// path's handle is shared, or its earlier contexts are not known.
func (p *sourcePath) takenOut(contexts []string) bool {
	if p.handed == nil && p.seen == nil {
		return true
	}
	last := p.handed
	if p.seen != nil {
		last = p.seen.contexts
	}
	for _, ctx := range last {
		if !slices.Contains(contexts, ctx) {
			return true
		}
	}
	return p.collided
}

// holds reports whether the newest the tracker knows of the path puts it
// in ctx.
func (p *sourcePath) holds(ctx string) bool {
	if p.collided {
		return false
	}
	if p.seen != nil {
		return slices.Contains(p.seen.contexts, ctx)
	}
	return slices.Contains(p.handed, ctx)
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
	for _, c := range t.condemned {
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
