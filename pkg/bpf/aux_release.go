package bpf

import (
	"fmt"
	"slices"
	"time"

	"go.uber.org/zap"
)

// AuxReleaseGrace is how long an aux index stays allocated, with its aux
// intact, after the dispatch entry that referred to it was replaced, held or
// removed, or after its plugin freed it. A packet copies the entry when it is dispatched and reads
// the aux through the copied index later in the same XDP run; the index must
// not be zeroed, freed or reused under it.
var AuxReleaseGrace = time.Second

// auxRelease is an aux index waiting for its release. It is owned as builtin
// until then; a plugin's index is handed over when the plugin frees it.
type auxRelease struct {
	idx     uint32
	key     *LpmKeyV6 // the SID that referred to it (nil: unknown)
	due     time.Time
	inPlace bool // its SID was changed in place: never released early
	plugin  bool // the SID may have had a decap grant; see WithholdPluginAux
	failed  bool // a try failed and was logged
}

// WithholdPluginAux keeps the indices of control-plane plugins' SIDs
// allocated while on. Under graceful restart the programs of the earlier
// process run until the take-over, reading the pinned SIDs but their own
// decap-VRF grants: an index they hold a grant for must not go to another
// SID before that. Other SIDs have no grants, so their indices are released
// as always. vinberod turns it on before CollectUnreferencedBuiltinAux and
// off after TakeOverPrograms.
func (m *MapOperations) WithholdPluginAux(on bool) {
	m.sidLifecycle.Lock()
	defer m.sidLifecycle.Unlock()
	m.withholdPluginAux = on
}

// releaseAuxLater queues idx, which the entry at key no longer refers to,
// for ReleaseDueAux. Plugin-owned indices are left alone: they wait for
// PluginAuxFree or PluginAuxPurge. The release reads the entries first, so an
// index that one still refers to may be queued too and is kept (H15). The
// owner row of key is still there. The caller holds sidLifecycle.
func (m *MapOperations) releaseAuxLater(key *LpmKeyV6, idx uint32, inPlace bool) {
	if idx == 0 || m.auxAlloc.OwnerOf(idx) != AuxOwnerBuiltin {
		return
	}
	m.queueAuxRelease(auxRelease{
		idx: idx, key: key, due: m.sidNow().Add(AuxReleaseGrace), inPlace: inPlace,
		plugin: inPlace || m.ownedByPlugin(key)})
}

// ownedByPlugin reports whether the SID at key belongs to a control-plane
// plugin. A failed read counts as yes.
func (m *MapOperations) ownedByPlugin(key *LpmKeyV6) bool {
	owner, _, err := m.sidFunctionOwners.Lookup(key)
	if err != nil {
		return true
	}
	plugin, ok, _ := ParsePluginOwnerTag(string(owner))
	return ok && plugin.IsBundle()
}

// queueAuxRelease queues r, in place of an earlier release of the same index.
func (m *MapOperations) queueAuxRelease(r auxRelease) {
	m.auxReleases = slices.DeleteFunc(m.auxReleases, func(q auxRelease) bool {
		if q.idx == r.idx {
			r.plugin = r.plugin || q.plugin
			if q.inPlace { // its SID keeps the claim, and releaseSharedAux asks for it
				r.inPlace, r.key = true, q.key
			}
		}
		return q.idx == r.idx
	})
	m.auxReleases = append(m.auxReleases, r)
}

// discardAux releases idx, which was allocated for key but with which no
// packet was dispatched, at once. A failure leaves it queued. The caller
// holds sidLifecycle.
func (m *MapOperations) discardAux(key *LpmKeyV6, idx uint32) {
	m.queueAuxRelease(auxRelease{idx: idx, key: key, due: m.sidNow()})
	m.releaseQueuedAux(func(r auxRelease) bool { return r.idx == idx })
}

// ReleaseDueAux releases the queued aux indices whose grace period has
// passed and returns how many it freed. One that cannot be released is
// logged once and tried again by the next call. vinberod calls it every
// AuxReleaseGrace; what a stop leaves is queued
// again by CollectUnreferencedBuiltinAux at the next start.
func (m *MapOperations) ReleaseDueAux() int {
	m.sidLifecycle.Lock()
	defer m.sidLifecycle.Unlock()
	now := m.sidNow()
	return m.releaseQueuedAux(func(r auxRelease) bool { return !r.due.After(now) })
}

// ReleaseAllAux releases what is queued without waiting. vinberod calls it
// when it closes, after the last change of a SID: an index left to the next
// start could keep that start from installing its SIDs.
func (m *MapOperations) ReleaseAllAux() int {
	m.sidLifecycle.Lock()
	defer m.sidLifecycle.Unlock()
	return m.releaseQueuedAux(func(auxRelease) bool { return true })
}

// makeAuxRoom releases the index that has waited longest before its time
// when no index is free, so that SIDs replaced or removed a moment ago do
// not make a create fail. The index of a SID changed in place always gets
// its time: that SID promises to lose no packet. The caller holds
// sidLifecycle.
func (m *MapOperations) makeAuxRoom() {
	for m.auxAlloc.full() {
		taken := false
		m.releaseQueuedAux(func(r auxRelease) bool {
			take := !taken && !r.inPlace && !r.failed
			taken = taken || take
			return take
		})
		if !taken {
			return
		}
	}
}

// releaseQueuedAux tries to release the queued indices take selects, except
// those withheld (WithholdPluginAux). Those that fail keep their place in the
// queue.
func (m *MapOperations) releaseQueuedAux(take func(auxRelease) bool) (freed int) {
	var kept, taken []auxRelease
	for _, r := range m.auxReleases {
		if !(r.plugin && m.withholdPluginAux) && take(r) {
			taken = append(taken, r)
		} else {
			kept = append(kept, r)
		}
	}
	if len(taken) == 0 {
		return 0
	}
	refs, scanErr := m.auxReferences()
	var failed []auxRelease
	for _, r := range taken {
		err := scanErr
		if err == nil {
			if _, used := refs[r.idx]; used {
				err = m.releaseSharedAux(r)
			} else if err = m.releaseAux(r.idx); err == nil {
				freed++
			}
		}
		if err == nil {
			continue
		}
		if !r.failed {
			prefix := ""
			if r.key != nil {
				prefix = lpmKeyV6ToString(r.key)
			}
			m.sidLog().Warn("aux index of a changed or removed SID not released; trying again",
				zap.Uint32("aux_index", r.idx), zap.String("prefix", prefix), zap.Error(err))
			r.failed = true
		}
		failed = append(failed, r)
	}
	m.auxReleases = append(failed, kept...)
	return freed
}

// withdrawGrant deletes the decap-VRF grant of entry, which is being removed
// from key; its owner row is still there. Only the SIDs of control-plane
// plugins have one. In pinned maps of a version that freed plugin aux under
// its SIDs another SID can share the index with one of them: that grant is
// not touched here. releaseAux deletes whatever grant is left. The caller
// holds sidLifecycle.
func (m *MapOperations) withdrawGrant(key *LpmKeyV6, entry SidFunctionEntry) error {
	if entry.AuxIndex == 0 {
		return nil
	}
	if !m.ownedByPlugin(key) {
		return nil
	}
	return m.DeleteEndtVRFGrant(uint32(entry.AuxIndex))
}

// releaseSharedAux handles a due index that an entry still refers to: the
// index stays, and the removal of that entry queues it again. When it was
// queued by an in-place change and another SID is on it, the grant goes: it
// was that of the SID that moved away.
func (m *MapOperations) releaseSharedAux(r auxRelease) error {
	if !r.inPlace || m.auxReferencedAt(r.key, r.idx) {
		return nil
	}
	return m.DeleteEndtVRFGrant(r.idx)
}

// releaseAux frees an unreferenced builtin index, its decap-VRF grant first:
// an index is never free with a grant.
func (m *MapOperations) releaseAux(idx uint32) error {
	if err := m.DeleteEndtVRFGrant(idx); err != nil {
		return fmt.Errorf("withdraw its decap-VRF grant: %w", err)
	}
	m.freeBuiltinAux(idx)
	return nil
}
