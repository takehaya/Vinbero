package apply

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/vpnid"
	"github.com/takehaya/vinbero/pkg/bpf"
)

// A MUP session is keyed on its RD, but the entry it writes is not: a
// downlink entry is keyed on {VRF, UE prefix} and an uplink entry on {VRF,
// endpoint, TEID, TEID prefix length}, and the entry's owner carries the RD.
// When several RDs carry the same session (two controllers advertising the
// same UE), only one of them can hold the entry. mupSlotTable records which
// one does, and groups the sessions that share a data-plane key apart from
// the VRF, so that when the holder lets the entry go the others are
// evaluated again at once, in RD order (compareMUPRD), rather than when an
// unrelated route or the retry happens to visit them. The groups are what
// bounds that work: it depends on how many RDs carry the same session, not
// on how many sessions there are.
//
// Guarded by mupMu.
type mupSlotTable struct {
	// t1stHolder / t2stHolder name the holder of each entry the applier
	// wrote and has not removed: a session's, or one the earlier run left
	// under graceful restart until it is adopted or swept.
	t1stHolder map[mupT1STSlot]mupHold[mupT1STKey]
	t2stHolder map[mupT2STSlot]mupHold[mupT2STKey]
	// t1stGroups / t2stGroups index the tracked sessions by the data-plane
	// key without the VRF: the canonical UE prefix, the F-TEID.
	t1stGroups map[string]map[mupT1STKey]struct{}
	t2stGroups map[mupFTEID]map[mupT2STKey]struct{}
	// Groups whose entries were released or passed to a session by
	// the restart sweep since the last settleMUPSlotsLocked.
	t1stFreed map[string]struct{}
	t2stFreed map[mupFTEID]struct{}
	// A tracked pass can visit a session during a move, takeover and
	// slot settlement. Report a failed session once across those visits.
	failures map[*mupSessionState]struct{}
}

func (t *mupSlotTable) recordFailure(st *mupSessionState) {
	if t.failures != nil {
		t.failures[st] = struct{}{}
	}
}

// mupT1STSlot is the data-plane key of a downlink entry.
type mupT1STSlot struct {
	vrf    uint32
	prefix string // canonicalPrefix
}

// mupFTEID is the data-plane key of an uplink entry without the VRF. The
// TEID is masked to its prefix length, as the map key is (bits past it name
// the same entry).
type mupFTEID struct {
	endpoint netip.Addr
	teid     uint32
	teidLen  uint8
}

func newMUPFTEID(endpoint netip.Addr, teid uint32, teidLen uint8) mupFTEID {
	return mupFTEID{endpoint: endpoint, teid: maskMUPTEID(teid, teidLen), teidLen: teidLen}
}

// maskMUPTEID keeps the teidLen leading bits of teid, as the uplink map key
// does: a shift by 32 yields 0 (teidLen 0) and by 0 keeps everything.
func maskMUPTEID(teid uint32, teidLen uint8) uint32 {
	if teidLen >= 32 {
		return teid
	}
	return teid & (^uint32(0) << (32 - teidLen))
}

// mupT2STSlot is the data-plane key of an uplink entry.
type mupT2STSlot struct {
	instance uint32
	fteid    mupFTEID
}

func mupT1STGroupOf(key mupT1STKey) string { return canonicalPrefix(key.prefix) }

// mupT2STKeyOf is the session key of an uplink route.
func mupT2STKeyOf(r *bgp.MUPRoute) mupT2STKey {
	return mupT2STKey{rd: r.RD, endpoint: r.Endpoint, teid: r.TEID, teidLen: r.TEIDLen}
}

func mupFTEIDOf(key mupT2STKey) mupFTEID {
	ep, _ := netip.ParseAddr(key.endpoint) // validated before the session is tracked
	return newMUPFTEID(ep, key.teid, key.teidLen)
}

func addToSet[G comparable, K comparable](m *map[G]map[K]struct{}, g G, k K) map[K]struct{} {
	if *m == nil {
		*m = make(map[G]map[K]struct{})
	}
	set := (*m)[g]
	if set == nil {
		set = make(map[K]struct{}, 1)
		(*m)[g] = set
	}
	set[k] = struct{}{}
	return set
}

func removeFromSet[G comparable, K comparable](m map[G]map[K]struct{}, g G, k K) {
	set := m[g]
	delete(set, k)
	if len(set) == 0 {
		delete(m, g)
	}
}

// freeT1ST / freeT2ST mark a group for settleMUPSlotsLocked once one of its
// entries is let go. A group no session is tracked in has nobody to wait for
// the entry; a session that arrives later is evaluated on arrival.
func (t *mupSlotTable) freeT1ST(g string) {
	if _, ok := t.t1stGroups[g]; ok {
		markFreed(&t.t1stFreed, g)
	}
}

func (t *mupSlotTable) freeT2ST(g mupFTEID) {
	if _, ok := t.t2stGroups[g]; ok {
		markFreed(&t.t2stFreed, g)
	}
}

func markFreed[G comparable](m *map[G]struct{}, g G) {
	if *m == nil {
		*m = make(map[G]struct{})
	}
	(*m)[g] = struct{}{}
}

// mupHold is who holds an entry: the owner it was written with and the
// session that wrote it, or no session (the zero key) for an entry the
// earlier run left. Two sessions of the same RD can share an entry too (two
// UE prefix spellings of one prefix, two TEIDs that differ only past the
// prefix length), so the owner alone does not name the holder.
type mupHold[K comparable] struct {
	owner bpf.OwnerTag
	key   K
}

// blocks reports whether the entry is not the session's to write: it holds
// it, or it is the earlier run's entry of the same owner, which the session
// adopts by writing it.
func (h mupHold[K]) blocks(owner bpf.OwnerTag, key K) bool {
	var none K
	return h.owner != owner || (h.key != none && h.key != key)
}

func (t *mupSlotTable) holdT1ST(s mupT1STSlot, owner bpf.OwnerTag, key mupT1STKey) {
	if t.t1stHolder == nil {
		t.t1stHolder = make(map[mupT1STSlot]mupHold[mupT1STKey])
	}
	t.t1stHolder[s] = mupHold[mupT1STKey]{owner: owner, key: key}
}

// t1stBlocked returns the owner holding s and whether that keeps the session
// key, writing with owner, from writing s.
func (t *mupSlotTable) t1stBlocked(s mupT1STSlot, owner bpf.OwnerTag, key mupT1STKey) (bpf.OwnerTag, bool) {
	h, ok := t.t1stHolder[s]
	return h.owner, ok && h.blocks(owner, key)
}

// releaseT1ST forgets the holder of s once owner's entry there is gone, and
// marks s's group for settleMUPSlotsLocked. An entry another owner holds is
// left alone.
func (t *mupSlotTable) releaseT1ST(s mupT1STSlot, owner bpf.OwnerTag) {
	if h, ok := t.t1stHolder[s]; !ok || h.owner != owner {
		return
	}
	delete(t.t1stHolder, s)
	t.freeT1ST(s.prefix)
}

func (t *mupSlotTable) holdT2ST(s mupT2STSlot, owner bpf.OwnerTag, key mupT2STKey) {
	if t.t2stHolder == nil {
		t.t2stHolder = make(map[mupT2STSlot]mupHold[mupT2STKey])
	}
	t.t2stHolder[s] = mupHold[mupT2STKey]{owner: owner, key: key}
}

// t2stBlocked is t1stBlocked for an uplink entry.
func (t *mupSlotTable) t2stBlocked(s mupT2STSlot, owner bpf.OwnerTag, key mupT2STKey) (bpf.OwnerTag, bool) {
	h, ok := t.t2stHolder[s]
	return h.owner, ok && h.blocks(owner, key)
}

// releaseT2ST is releaseT1ST for an uplink entry.
func (t *mupSlotTable) releaseT2ST(s mupT2STSlot, owner bpf.OwnerTag) {
	if h, ok := t.t2stHolder[s]; !ok || h.owner != owner {
		return
	}
	delete(t.t2stHolder, s)
	t.freeT2ST(s.fteid)
}

// trackMUPT1ST / trackMUPT2ST add a newly tracked session to its group and
// to its RD's index (mupRDIndex). trackMUPT2ST returns the downlinks whose
// GTP4 source anchor the new uplink changes.
func (a *Applier) trackMUPT1ST(key mupT1STKey) {
	st := a.mupT1ST[key]
	st.t1stPeers = addToSet(&a.mupSlots.t1stGroups, mupT1STGroupOf(key), key)
	a.indexMUPT1ST(key, st)
}

func (a *Applier) trackMUPT2ST(key mupT2STKey) []mupT1STKey {
	st := a.mupT2ST[key]
	st.t2stPeers = addToSet(&a.mupSlots.t2stGroups, mupFTEIDOf(key), key)
	return a.addMUPT2STAnchor(key, st)
}

// forgetMUPT1ST / forgetMUPT2ST stop tracking a session. Its entry, if it
// held one, was let go before (or is retried apart from the session).
func (a *Applier) forgetMUPT1ST(key mupT1STKey) {
	if st, ok := a.mupT1ST[key]; ok {
		a.unindexMUPT1ST(key, st)
		delete(a.mupT1ST, key)
		a.retryAfterReleaseLocked(&a.capacity.t1st)
	}
	removeFromSet(a.mupSlots.t1stGroups, mupT1STGroupOf(key), key)
}

func (a *Applier) forgetMUPT2ST(key mupT2STKey) {
	if st, ok := a.mupT2ST[key]; ok {
		// A forgotten session was withdrawn first (withdrawMUPT2ST), so
		// its anchor is gone already.
		a.dropMUPT2STAnchor(key, st)
		delete(a.mupT2ST, key)
		a.retryAfterReleaseLocked(&a.capacity.t2st)
	}
	removeFromSet(a.mupSlots.t2stGroups, mupFTEIDOf(key), key)
}

// compareMUPRD is the order in which the sessions that carry the same
// data-plane key under different RDs are evaluated, and so which of them
// takes a free entry: by the RD's 8-octet encoding (RFC 4364 §4.2), that is
// type, then administrator, then assigned number. An RD that does not parse
// comes after every one that does, in the order of its text.
func compareMUPRD(a, b string) int {
	ra, okA := mupRDEncoding(a)
	rb, okB := mupRDEncoding(b)
	switch {
	case okA && okB:
		if c := bytes.Compare(ra[:], rb[:]); c != 0 {
			return c
		}
	case okA:
		return -1
	case okB:
		return 1
	}
	return strings.Compare(a, b)
}

// mupRDEncoding returns the 8-octet encoding of an RD as the route carries
// it in text. An RD of a type GoBGP does not know is printed as the type in
// decimal and the six value octets in 12 hex digits, which no known type's
// assigned number fills (at most 10 decimal digits), so it is read as such
// before the known forms.
func mupRDEncoding(s string) ([8]byte, bool) {
	var rd [8]byte
	if typ, value, ok := strings.Cut(s, ":"); ok && len(value) == 12 {
		t, errT := strconv.ParseUint(typ, 10, 16)
		v, errV := hex.DecodeString(value)
		if errT == nil && errV == nil {
			binary.BigEndian.PutUint16(rd[:2], uint16(t))
			copy(rd[2:], v)
			return rd, true
		}
	}
	id, err := vpnid.Parse(s)
	if err != nil {
		return rd, false
	}
	return id.RouteDistinguisher(), true
}

// compareMUPSessions is the order in which the sessions of one group are
// evaluated: those that have an entry first, so that one letting its entry
// go, or moving it to another VRF, does so before a waiting session looks
// for a free entry; then those that are not LLGR_STALE before stale ones
// (RFC 9494 §4.4); then by RD (compareMUPRD). So among the sessions that
// can take a free entry, one that is installed in another VRF and moves
// takes it first (it is never left without an entry), and of the waiting
// ones the lowest RD of those that are fresh.
func compareMUPSessions(x, y *mupSessionState, rdX, rdY string) int {
	ix := x != nil && x.installedSID != ""
	iy := y != nil && y.installedSID != ""
	if ix != iy {
		if ix {
			return -1
		}
		return 1
	}
	sx := x != nil && x.llgrStale
	sy := y != nil && y.llgrStale
	if sx != sy {
		if sy {
			return -1
		}
		return 1
	}
	return compareMUPRD(rdX, rdY)
}

// A stale session yields its slot to a fresh session that can write
// it (RFC 9494 §4.4). Pick the first such owner per VRF in group order.
// Compute this once per step, since a move may change the source a
// session can reuse. Never sort the group again for each stale session.
type mupFreshOwners map[uint32]bpf.OwnerTag

func (ops mupGroupOps[K]) freshOwners(keys []K) mupFreshOwners {
	if !slices.ContainsFunc(keys, func(k K) bool { return ops.sessions[k].llgrStale }) {
		return nil
	}
	var owners mupFreshOwners
	for _, k := range keys {
		p := ops.sessions[k]
		if p.withdrawn || p.llgrStale {
			continue
		}
		vrf, owner := ops.candidate(p)
		if owner == "" || owners[vrf] != "" {
			continue
		}
		if owners == nil {
			owners = make(mupFreshOwners)
		}
		owners[vrf] = owner
	}
	return owners
}

func (a *Applier) mupT1STCandidate(p *mupSessionState) (uint32, bpf.OwnerTag) {
	inst, accepted := a.mupVRFForRoute(p.fam, &p.route)
	if !accepted {
		return 0, ""
	}
	if base, layout := a.resolveInterworkSID(p, p.endpoint); base == "" || layout.err != nil {
		return 0, ""
	}
	if _, embedded := a.mupGTP4DownlinkSrc(&p.route, p.endpoint); !embedded && !a.mupHasEncapSource(p) {
		return 0, ""
	}
	return a.mupHeadendVRF(inst), a.mupSessionOwner(p)
}

func (a *Applier) mupT2STCandidate(p *mupSessionState) (uint32, bpf.OwnerTag) {
	inst, accepted := a.mupVRFForRoute(p.fam, &p.route)
	if !accepted || a.resolveDirectSID(&p.route) == "" || !a.mupHasEncapSource(p) {
		return 0, ""
	}
	return inst, a.mupSessionOwner(p)
}

// mupHasEncapSource reports whether session p has an outer source to write
// with: the source locator's, or for a session written before the one it
// was written with (mupEncapSource).
func (a *Applier) mupHasEncapSource(p *mupSessionState) bool {
	if _, err := a.encapSource(); err == nil {
		return true
	}
	return p.installedSID != "" && (p.locatorSrc != [16]byte{} || p.installedSrc != [16]byte{})
}

// mupT1STGroupKeys returns the sessions of one downlink group in the order
// compareMUPSessions gives; sessions of one RD (two spellings of one UE
// prefix) in the order of their prefix text.
func (a *Applier) mupT1STGroupKeys(group string) []mupT1STKey {
	set := a.mupSlots.t1stGroups[group]
	keys := make([]mupT1STKey, 0, len(set))
	for k := range set {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(x, y mupT1STKey) int {
		if c := compareMUPSessions(a.mupT1ST[x], a.mupT1ST[y], x.rd, y.rd); c != 0 {
			return c
		}
		return strings.Compare(x.prefix, y.prefix)
	})
	return keys
}

// mupT2STGroupKeys is mupT1STGroupKeys for an uplink group; sessions of one
// RD (TEIDs that differ past the prefix length) in TEID order.
func (a *Applier) mupT2STGroupKeys(group mupFTEID) []mupT2STKey {
	set := a.mupSlots.t2stGroups[group]
	keys := make([]mupT2STKey, 0, len(set))
	for k := range set {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(x, y mupT2STKey) int {
		if c := compareMUPSessions(a.mupT2ST[x], a.mupT2ST[y], x.rd, y.rd); c != 0 {
			return c
		}
		if c := cmp.Compare(x.teid, y.teid); c != 0 {
			return c
		}
		return strings.Compare(x.endpoint, y.endpoint)
	})
	return keys
}

// reconcileAllMUPT1STLocked / reconcileAllMUPT2STLocked evaluate every
// tracked session and return how many writes failed: a session alone in its
// group directly, as it comes (see reconcileMUPT1STGroup), and the groups of
// several sessions each in order after that.
func (a *Applier) reconcileAllMUPT1STLocked() int {
	failed := 0
	var shared map[string]struct{}
	for k, st := range a.mupT1ST {
		if len(st.t1stPeers) > 1 {
			markFreed(&shared, mupSessionUEPrefix(st))
			continue
		}
		failed += mupFailures(a.reconcileMUPT1ST(k, nil))
	}
	for g := range shared {
		failed += a.reconcileMUPT1STGroupInOrder(g)
	}
	return failed
}

func (a *Applier) reconcileAllMUPT2STLocked() int {
	failed := 0
	var shared map[mupFTEID]struct{}
	for k, st := range a.mupT2ST {
		if len(st.t2stPeers) > 1 {
			markFreed(&shared, mupFTEIDOf(k))
			continue
		}
		failed += mupFailures(a.reconcileMUPT2ST(k, nil))
	}
	for g := range shared {
		failed += a.reconcileMUPT2STGroupInOrder(g)
	}
	return failed
}

// settleMUPSlotsLocked evaluates again, in RD order, the sessions of every
// group one of whose entries was let go, so that the next session of the
// same key takes it at once. Evaluating them can let another entry go (a
// session that moves VRF), so it runs until no group is left, evaluating
// one group at most maxMUPSettleRounds times. It returns how many writes
// failed. Every operation
// that takes mupMu and may let an entry go calls it before unlocking.
func (a *Applier) settleMUPSlotsLocked() int {
	failed := 0
	t := &a.mupSlots
	var rounds1 map[string]int
	var rounds2 map[mupFTEID]int
	for len(t.t1stFreed) > 0 || len(t.t2stFreed) > 0 {
		for g := range t.t1stFreed {
			delete(t.t1stFreed, g)
			if settleMUPRound(&rounds1, g) {
				failed += a.reconcileMUPT1STGroup(g)
			}
		}
		for g := range t.t2stFreed {
			delete(t.t2stFreed, g)
			if settleMUPRound(&rounds2, g) {
				failed += a.reconcileMUPT2STGroup(g)
			}
		}
	}
	// Drained: a map keeps the room a large batch grew it to, and ranging
	// over it would cost that much on every later call.
	t.t1stFreed, t.t2stFreed = nil, nil
	return failed
}

// maxMUPSettleRounds bounds how often one settleMUPSlotsLocked evaluates the
// same group. A group's evaluation takes every entry its own moves free, so
// a second round is rare; the bound keeps a group whose evaluation does not
// settle (a session that is written and removed in turn) from holding mupMu.
// Whatever is left is evaluated by the next operation on the group.
const maxMUPSettleRounds = 3

func settleMUPRound[G comparable](rounds *map[G]int, g G) bool {
	if *rounds == nil {
		*rounds = make(map[G]int)
	}
	(*rounds)[g]++
	return (*rounds)[g] <= maxMUPSettleRounds
}

// reconcileMUPT1STGroup / reconcileMUPT2STGroup evaluate the sessions of one
// group in order and return how many writes failed. A session that arrives
// or moves is evaluated with its group, so that it does not take a free
// entry ahead of a session of a lower RD that waits for it.
//
// A session alone in its group, nearly every one, is evaluated once: with
// nobody to order it against or to move ahead of it, the three steps of
// reconcileMUPGroup come to that one evaluation.
func (a *Applier) reconcileMUPT1STGroup(g string) int {
	if k, alone := soleMUPSession(a.mupSlots.t1stGroups[g]); alone {
		return mupFailures(a.reconcileMUPT1ST(k, nil))
	}
	return a.reconcileMUPT1STGroupInOrder(g)
}

func (a *Applier) reconcileMUPT1STGroupInOrder(g string) int {
	return reconcileMUPGroup(mupGroupOps[mupT1STKey]{
		keys:      func() []mupT1STKey { return a.mupT1STGroupKeys(g) },
		stays:     a.mupT1STStays,
		classify:  a.mupT1STMove,
		sessions:  a.mupT1ST,
		candidate: a.mupT1STCandidate,
		reconcile: a.reconcileMUPT1ST,
	})
}

func (a *Applier) reconcileMUPT2STGroup(g mupFTEID) int {
	if k, alone := soleMUPSession(a.mupSlots.t2stGroups[g]); alone {
		return mupFailures(a.reconcileMUPT2ST(k, nil))
	}
	return a.reconcileMUPT2STGroupInOrder(g)
}

func (a *Applier) reconcileMUPT2STGroupInOrder(g mupFTEID) int {
	return reconcileMUPGroup(mupGroupOps[mupT2STKey]{
		keys:      func() []mupT2STKey { return a.mupT2STGroupKeys(g) },
		stays:     a.mupT2STStays,
		classify:  a.mupT2STMove,
		sessions:  a.mupT2ST,
		candidate: a.mupT2STCandidate,
		reconcile: a.reconcileMUPT2ST,
	})
}

// soleMUPSession returns the session of a group of one.
func soleMUPSession[K comparable](set map[K]struct{}) (K, bool) {
	var none K
	if len(set) != 1 {
		return none, false
	}
	for k := range set {
		return k, true
	}
	return none, false
}

func mupFailures(ok bool) int {
	if ok {
		return 0
	}
	return 1
}

// mupGroupOps is what reconcileMUPGroup needs of one group: its sessions in
// order, which of them have an entry they do not move (or are withdrawn),
// where a moving one stands, and how to evaluate one.
type mupGroupOps[K comparable] struct {
	keys      func() []K
	stays     func(K) bool
	classify  func(K) (mupMoveKind, K)
	sessions  map[K]*mupSessionState
	candidate func(*mupSessionState) (uint32, bpf.OwnerTag)
	reconcile func(K, mupFreshOwners) bool
}

// step takes a fresh view of the group after any moves or withdrawals
// in the previous step.
func (ops mupGroupOps[K]) step() ([]K, func(K) bool) {
	keys := ops.keys()
	fresh := ops.freshOwners(keys)
	return keys, func(k K) bool { return ops.reconcile(k, fresh) }
}

// reconcileMUPGroup evaluates one group in three steps. The sessions that
// have an entry and do not move go first, so that one letting its entry go
// (withdrawn, its SID gone) frees it before the others move. Then the moves
// (settleMUPMoves). Then every session, in the order the moves left: a
// session that gave up its entry waits behind lower RDs, and one whose move
// is still blocked gives up its old entry. The order holds when the writes
// succeed; when one fails, another session may end up with the entry, and
// the retry the failure asks for goes on until every write succeeds.
func reconcileMUPGroup[K comparable](ops mupGroupOps[K]) int {
	failed := 0
	keys, reconcile := ops.step()
	for _, k := range keys {
		if ops.stays(k) && !reconcile(k) {
			failed++
		}
	}
	keys, reconcile = ops.step()
	failed += settleMUPMoves(keys, ops.classify, reconcile)
	keys, reconcile = ops.step()
	for _, k := range keys {
		if !reconcile(k) {
			failed++
		}
	}
	return failed
}

// mupMoveKind is where an installed session stands whose route names
// another VRF than the one its entry is in.
type mupMoveKind int

const (
	mupNoMove          mupMoveKind = iota // not installed, or staying
	mupMoveFree                           // no other session holds the entry there
	mupMoveBlocked                        // a session that stays, or an earlier run's entry, holds it
	mupMoveBlockedLeft                    // a session that leaves it holds it: it moves, or it is withdrawn
)

// settleMUPMoves evaluates the sessions of one group (keys, in order) that
// move to another VRF, one at a time, until none is left: the first whose
// entry there is free moves; else the first that a staying holder blocks
// gives up its entry and waits; else, when the holders move in a cycle,
// the holder of the entry the first session of the cycle moves to gives
// its entry up, which lets that one move. A session whose holder leaves
// otherwise (its move failed, it is withdrawn) is left to the evaluation
// that follows. So of the
// sessions that move to one entry, the first in order takes it however the
// moves are chained, and a session gives up its entry only when it cannot
// get the new one. Each session is evaluated at most once; keys is one
// group, a handful of sessions. It returns how many writes failed.
func settleMUPMoves[K comparable](keys []K, classify func(K) (mupMoveKind, K), reconcile func(K) bool) int {
	done := make([]bool, len(keys))
	failed := 0
	for {
		next := firstMUPMove(keys, done, classify, mupMoveFree)
		if next < 0 {
			next = firstMUPMove(keys, done, classify, mupMoveBlocked)
		}
		if next < 0 {
			next = mupMoveCycleBreaker(keys, done, classify)
		}
		if next < 0 {
			return failed
		}
		done[next] = true
		if !reconcile(keys[next]) {
			failed++
		}
	}
}

func firstMUPMove[K comparable](keys []K, done []bool, classify func(K) (mupMoveKind, K), kind mupMoveKind) int {
	for i, k := range keys {
		if !done[i] {
			if c, _ := classify(k); c == kind {
				return i
			}
		}
	}
	return -1
}

// mupMoveCycleBreaker returns the session to give up its entry for the
// first cycle of moves keys has (each session's new entry held by the next
// one), or -1: the holder of the entry the cycle's first session moves to.
func mupMoveCycleBreaker[K comparable](keys []K, done []bool, classify func(K) (mupMoveKind, K)) int {
	for i, k := range keys {
		if c, _ := classify(k); done[i] || c != mupMoveBlockedLeft {
			continue
		}
		path := []int{i}
		for cur := i; ; {
			c, h := classify(keys[cur])
			next := slices.Index(keys, h)
			if c != mupMoveBlockedLeft || next < 0 {
				break // the chain ends at a holder that leaves otherwise
			}
			if p := slices.Index(path, next); p >= 0 {
				_, h := classify(keys[slices.Min(path[p:])])
				if j := slices.Index(keys, h); j >= 0 && !done[j] {
					return j
				}
				break
			}
			path = append(path, next)
			cur = next
		}
	}
	return -1
}

// mupT1STStays reports whether a downlink session has an entry in the VRF
// its route names.
func (a *Applier) mupT1STStays(k mupT1STKey) bool {
	st := a.mupT1ST[k]
	_, moves := a.mupT1STMoveTarget(st)
	return st != nil && st.installedSID != "" && !moves
}

// mupT1STMove classifies a downlink session for settleMUPMoves, with the
// session holding the entry it moves to. A holder whose session is gone
// (its removal is retried, mupT1STStale) leaves.
func (a *Applier) mupT1STMove(k mupT1STKey) (mupMoveKind, mupT1STKey) {
	var none mupT1STKey
	vrf, moves := a.mupT1STMoveTarget(a.mupT1ST[k])
	if !moves {
		return mupNoMove, none
	}
	h, held := a.mupSlots.t1stHolder[mupT1STSlot{vrf: vrf, prefix: mupT1STGroupOf(k)}]
	if !held || !h.blocks(bpf.OwnerBGPMUP(a.localASN, k.rd), k) {
		return mupMoveFree, none
	}
	if h.key == none {
		return mupMoveBlocked, none // an earlier run's entry, until the sweep
	}
	hs := a.mupT1ST[h.key]
	if _, leaves := a.mupT1STMoveTarget(hs); hs == nil || leaves {
		return mupMoveBlockedLeft, h.key
	}
	return mupMoveBlocked, none
}

// mupT1STMoveTarget returns the VRF an installed downlink session's route
// names, and whether that is not the one its entry is in.
func (a *Applier) mupT1STMoveTarget(st *mupSessionState) (uint32, bool) {
	if st == nil || st.installedSID == "" {
		return 0, false
	}
	inst, _ := a.mupVRFForRoute(st.fam, &st.route)
	vrf := a.mupHeadendVRF(inst)
	return vrf, vrf != st.headendVRF
}

// mupT2STStays is mupT1STStays for an uplink session; a withdrawn one
// counts, as it is to be removed first.
func (a *Applier) mupT2STStays(k mupT2STKey) bool {
	st := a.mupT2ST[k]
	if st == nil {
		return false
	}
	_, moves := a.mupT2STMoveTarget(st)
	return st.withdrawn || (st.installedSID != "" && !moves)
}

// mupT2STMove is mupT1STMove for an uplink session; a withdrawn holder
// leaves.
func (a *Applier) mupT2STMove(k mupT2STKey) (mupMoveKind, mupT2STKey) {
	var none mupT2STKey
	inst, moves := a.mupT2STMoveTarget(a.mupT2ST[k])
	if !moves {
		return mupNoMove, none
	}
	h, held := a.mupSlots.t2stHolder[mupT2STSlot{instance: inst, fteid: mupFTEIDOf(k)}]
	if !held || !h.blocks(bpf.OwnerBGPMUP(a.localASN, k.rd), k) {
		return mupMoveFree, none
	}
	if h.key == none {
		return mupMoveBlocked, none // an earlier run's entry, until the sweep
	}
	hs := a.mupT2ST[h.key]
	if _, leaves := a.mupT2STMoveTarget(hs); hs == nil || hs.withdrawn || leaves {
		return mupMoveBlockedLeft, h.key
	}
	return mupMoveBlocked, none
}

// mupT2STMoveTarget is mupT1STMoveTarget for an uplink session; a session
// no binding accepts is removed, not moved.
func (a *Applier) mupT2STMoveTarget(st *mupSessionState) (uint32, bool) {
	if st == nil || st.withdrawn || st.installedSID == "" {
		return 0, false
	}
	inst, accepted := a.mupVRFForRoute(st.fam, &st.route)
	return inst, accepted && inst != st.instance
}

// reconcileTrackedMUPLocked is the MUP part of ReconcileTracked: it writes
// again what failed, evaluates every session and returns how many writes or
// removals still fail. A downlink entry whose removal failed during the
// pass (mupT1STStale) counts too, wherever it failed, and so does what the
// owned cleanup still has to remove, such as the uplink entry a session that
// moved to another VRF in this pass left in the old one.
func (a *Applier) reconcileTrackedMUPLocked() int {
	a.retryMUPOwnedCleanup()
	a.retryMUPT1STStale()
	a.mupSlots.failures = make(map[*mupSessionState]struct{})
	defer func() { a.mupSlots.failures = nil }()
	failed := a.payMUPGateDebt()
	// Retry moves first. A successful move adopts its destination and
	// lets the sweep release the retained gate in this same pass.
	a.reconcileAllMUPT1STLocked()
	a.reconcileAllMUPT2STLocked()
	failed += a.retrySweepRetainedMUPLocked()
	a.settleMUPSlotsLocked()
	return failed + len(a.mupSlots.failures) + len(a.mupT1STStale) + a.mupOwnedCleanupLeft()
}

// logMUPStandby logs once, when it starts or the holder's owner changes,
// that a session is not written because another session's entry holds its
// data-plane key. It is not a failure: the session is written when that
// entry is let go.
func (a *Applier) logMUPStandby(st *mupSessionState, typ string, holder bpf.OwnerTag, fields ...zap.Field) {
	st.failure.clear()
	if st.heldBy == holder {
		return
	}
	st.heldBy = holder
	a.logger.Info("MUP "+typ+" not installed while another session holds the same data-plane entry",
		append([]zap.Field{zap.String("rd", st.route.RD), zap.String("holder", string(holder))}, fields...)...)
}
