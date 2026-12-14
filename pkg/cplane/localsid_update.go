package cplane

import (
	"errors"
	"fmt"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bpf"
)

// inPlaceSIDFunctionOps is the map surface for changing a SID's slot and
// aux without removing it. *bpf.MapOperations satisfies it; without it a
// changed declaration is removed and installed again.
type inPlaceSIDFunctionOps interface {
	UpdateSidFunctionInPlace(triggerPrefix string, owner bpf.OwnerTag, slot uint8, aux *bpf.SidAuxEntry, grantIfindex uint32) (uint32, error)
}

// changesInPlace reports whether want changes only what the SID's dispatch
// entry carries -- its aux bytes or its slot -- on a SID this process
// installed and confirmed, keeping its locator, address, prefix length
// (argument length) and decap VRF. A record still loaded from the inventory
// keeps the restart path (adoptPinned or reinstall).
func (a AllocatedSID) changesInPlace(want LocalSID) bool {
	return !a.stranded && !a.fromInventory && a.Locator == want.Locator &&
		a.decapVRF == want.DecapVRF && a.argumentLen == want.ArgumentLen && !a.matches(want)
}

// updateInPlace changes an eligible SID's slot and aux without removing its
// dispatch entry (bpf.UpdateSidFunctionInPlace), so the SID never stops
// dispatching and its routes are not withdrawn: it keeps its address, its
// structure and its VRF. The inventory record is written first; a failure
// writes the old record back and leaves the old binding in the maps. ok is
// false, with nothing changed, when the change is not eligible or the map
// layer cannot make it in place; the caller then removes and reinstalls.
func (l *LocalSIDSet) updateInPlace(owner bpf.OwnerTag, got AllocatedSID, want LocalSID) (AllocatedSID, bool, error) {
	ops, supported := l.sids.(inPlaceSIDFunctionOps)
	if !supported || !got.changesInPlace(want) {
		return AllocatedSID{}, false, nil
	}
	updated := got
	updated.slot, updated.auxRaw = want.Slot, append([]byte(nil), want.AuxRaw...)
	updated.awaitingRedeclare = false
	if l.inventory != nil {
		records := l.inventoryRecords("", "")
		for i := range records {
			r := &records[i]
			if !r.Draining && r.Owner == owner && r.Name == got.Name {
				r.Slot, r.AuxRaw = updated.slot, updated.auxRaw
				break
			}
		}
		if err := l.write(records); err != nil {
			l.restoreRecord(owner, got)
			return AllocatedSID{}, false, err
		}
	}
	auxIndex, err := l.switchInPlace(ops, owner, got, want)
	if err != nil {
		l.restoreRecord(owner, got)
		if errors.Is(err, bpf.ErrNotInPlace) {
			return AllocatedSID{}, false, nil
		}
		return AllocatedSID{}, false, fmt.Errorf("local sid %q: change in place: %w", want.Name, err)
	}
	updated.auxIndex = auxIndex
	l.mu.Lock()
	l.live[owner][got.Name] = updated
	l.mu.Unlock()
	_ = l.changed(updated.decapVRF, nil)
	return updated, true, nil
}

// switchInPlace resolves the decap VRF, under the grant lease, and makes
// the map change.
func (l *LocalSIDSet) switchInPlace(ops inPlaceSIDFunctionOps, owner bpf.OwnerTag, got AllocatedSID, want LocalSID) (uint32, error) {
	var aux *bpf.SidAuxEntry
	if len(want.AuxRaw) > 0 || want.DecapVRF != "" {
		aux = bpf.NewSidAuxPluginRaw(want.AuxRaw)
	}
	var ifindex uint32
	if want.DecapVRF != "" {
		if l.grantLease != nil {
			l.grantLease.Lock()
			defer l.grantLease.Unlock()
		}
		idx, err := l.decapIfindex(want)
		if err != nil {
			return 0, err
		}
		ifindex = idx
	}
	return ops.UpdateSidFunctionInPlace(got.dispatchPrefix(), owner, uint8(want.Slot), aux, ifindex)
}

// restoreRecord writes the inventory back as the live set has it, after an
// in-place change that did not happen. A failure leaves the new record on
// disk with the old binding in the maps: the next start finds them
// different and installs the SID again.
func (l *LocalSIDSet) restoreRecord(owner bpf.OwnerTag, got AllocatedSID) {
	if l.inventory == nil {
		return
	}
	if err := l.write(l.inventoryRecords("", "")); err != nil {
		l.logger.Error("could not write back the inventory record of a local SID whose in-place change failed",
			zap.String("owner", string(owner)), zap.String("name", got.Name), zap.Error(err))
	}
}
