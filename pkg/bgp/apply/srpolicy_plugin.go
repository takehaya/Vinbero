package apply

import (
	"fmt"
	"net/netip"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// ApplyPluginSRPolicy replaces one owner's candidate. Nil segments withdraw it.
// The caller retries a rejected change. Never leave that change on the table's
// independent BGP retry queue, where it could outlive the registration.
func (a *Applier) ApplyPluginSRPolicy(key bgp.SRPolicyKey, preference uint32, segments []netip.Addr, pool int) error {
	var lists []bgp.WeightedSegmentList
	if segments != nil {
		lists = []bgp.WeightedSegmentList{{Segments: segments}}
	}
	return a.ApplyPluginSRPolicyLists(key, preference, lists, pool)
}

func (a *Applier) ApplyPluginSRPolicyLists(key bgp.SRPolicyKey, preference uint32, lists []bgp.WeightedSegmentList, pool int) error {
	var segments []netip.Addr
	if len(lists) > 0 {
		segments = lists[0].Segments
	}
	t := a.srPolicy
	t.mu.Lock()
	k := policyKey{key.Color, key.Endpoint}
	was := t.failedLocked(k)
	err := t.pluginLocked(k, bgp.CandidatePath{
		Origin: bgp.OriginPlugin, Distinguisher: key.Distinguisher, Preference: preference, SegmentList: segments, SegmentLists: lists,
	}, pool)
	failed := !was && t.failedLocked(k)
	freed := t.takeRoomFreedLocked()
	t.mu.Unlock()
	t.notifyWriteFailed(failed)
	t.notifyRoomFreed(freed)
	return err
}

func (t *srPolicyTable) admitPluginLocked(key policyKey, cp bgp.CandidatePath, pool int) error {
	if err := t.validateLists(key.color, key.endpoint, cp); err != nil {
		return err
	}
	if t.pluginKeys[key] == 0 && len(t.pluginKeys) >= pool {
		return bgp.ErrSRPolicyCapacity
	}
	return nil
}

func (t *srPolicyTable) pluginLocked(key policyKey, cp bgp.CandidatePath, pool int) error {
	cid := candidateID{origin: cp.Origin, distinguisher: cp.Distinguisher}
	src := bgp.PathSource{}
	st := t.byKey[key]
	allocated := st == nil && t.retainedIDs[key] == 0
	remove := cp.SegmentLists == nil
	if remove && (st == nil || st.candidates[cid] == nil) {
		return nil
	}
	if !remove {
		if err := t.admitPluginLocked(key, cp, pool); err != nil {
			return err
		}
		if st == nil {
			st = t.newStateLocked(key)
		}
	}
	old, had := st.candidates[cid][src]
	failed := t.failedLocked(key)
	_, waiting := t.waiting[key]
	if remove {
		st.dropPath(cid, src)
	} else {
		st.setPath(cid, src, cp)
	}
	if !t.reconcile(key, st) {
		_, full := t.waiting[key]
		if had {
			st.setPath(cid, src, old)
		} else {
			st.dropPath(cid, src)
		}
		if st.cleanup {
			// Retry only the restored state or removal of the orphan.
			delete(t.waiting, key)
		} else if allocated {
			// This ID never reached the map, even during restart retention.
			t.releaseStateLocked(key, st)
		} else if !failed {
			t.settledLocked(key, st)
			t.gc(key, st)
		} else if waiting {
			t.waiting[key] = struct{}{}
		} else {
			delete(t.waiting, key)
		}
		if full {
			return bgp.ErrSRPolicyCapacity
		}
		return fmt.Errorf("cannot write SR Policy %d/%s", key.color, key.endpoint)
	}
	if allocated {
		t.markDirty()
	}
	if remove {
		t.pluginKeys[key]--
		if t.pluginKeys[key] == 0 {
			delete(t.pluginKeys, key)
		}
		t.gc(key, st)
	} else if !had {
		if t.pluginKeys == nil {
			t.pluginKeys = make(map[policyKey]int)
		}
		t.pluginKeys[key]++
	}
	return nil
}
