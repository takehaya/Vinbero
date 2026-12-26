package apply

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/headend"
)

// retainedMUPState holds the earlier run's MUP T1ST downlinks, T2ST uplinks,
// and shared gate references kept across graceful restart until SweepRetained.
// Guarded by mupMu after NewApplier.
//
// unlisted are the owner listings that failed: what the earlier run left in
// those maps is not known yet. Each tracked pass lists them again, and an
// entry a listing shows that no session of this run holds is the earlier
// run's: retained until the sweep, or removed at once after it.
type retainedMUPState struct {
	t1st     map[mupT1STEntry]struct{}
	t2st     map[mupRecoveryKey]struct{}
	gates    map[mupGateKey]bool
	inv      retainedInventory
	unlisted map[mupInventory]struct{}
	// listFailures is how each listing in unlisted last failed, so that one
	// failing the same way at every pass is logged once.
	listFailures map[mupInventory]failureNote
	swept        bool
}

// mupInventory names one owner listing of the earlier run's MUP entries.
type mupInventory uint8

const (
	mupInventoryDownlinksV4 mupInventory = iota
	mupInventoryDownlinksV6
	mupInventoryUplinksV4
	mupInventoryUplinksV6
)

func (i mupInventory) String() string {
	return [...]string{"headend_v4", "headend_v6", "mup_uplink_v4", "mup_uplink_v6"}[i]
}

func newRetainedMUPState() *retainedMUPState {
	return &retainedMUPState{
		t1st:     make(map[mupT1STEntry]struct{}),
		t2st:     make(map[mupRecoveryKey]struct{}),
		gates:    make(map[mupGateKey]bool),
		unlisted: make(map[mupInventory]struct{}),
	}
}

func (rm *retainedMUPState) empty() bool {
	return len(rm.t1st) == 0 && len(rm.t2st) == 0 && len(rm.gates) == 0 && len(rm.unlisted) == 0
}

func (a *Applier) mupRetainedGateOwner() bpf.OwnerTag {
	return bpf.OwnerTag(string(bpf.OwnerBGPMUPGate(a.localASN)) + ":retained")
}

// retainEarlierMUP inventories OwnerBGPMUP(localASN, ...) T1ST downlinks and
// T2ST uplinks left in the pinned maps by an earlier run and holds their shared
// MUP gates referenced until SweepRetained. Runs in NewApplier before any route
// arrives.
func (a *Applier) retainEarlierMUP(dp dataPlane) {
	rm := newRetainedMUPState()
	rm.inv, _ = dp.(retainedInventory)
	for _, i := range []mupInventory{mupInventoryDownlinksV4, mupInventoryDownlinksV6, mupInventoryUplinksV4, mupInventoryUplinksV6} {
		rm.unlisted[i] = struct{}{}
	}
	if a.relistRetainedMUPLocked(rm) > 0 {
		// Asks for the tracked pass, which lists them again.
		a.mupFailed()
		a.flushTrackedFailure(&a.mupWriteFailed)
	}
	if !rm.empty() {
		a.mupRetained = rm
	}
	a.logger.Info("graceful restart: inventoried MUP forwarding state of the earlier run",
		zap.Int("mup_t1st", len(rm.t1st)),
		zap.Int("mup_t2st", len(rm.t2st)),
		zap.Int("mup_gates", len(rm.gates)),
		zap.Int("mup_unlisted_maps", len(rm.unlisted)))
}

// relistRetainedMUPLocked reads the owner listings rm has not read yet and
// records what they show of the earlier run, holding the gates of its
// uplinks. It returns how many listings still fail. Callers hold mupMu
// (or run before any route arrives).
func (a *Applier) relistRetainedMUPLocked(rm *retainedMUPState) int {
	keep := make(map[mupGateKey]netip.Addr)
	failed := 0
	for i := range rm.unlisted {
		if err := a.listRetainedMUP(rm, i, keep); err != nil {
			if rm.listFailures == nil {
				rm.listFailures = make(map[mupInventory]failureNote)
			}
			note := rm.listFailures[i]
			note.log(a.logger, "graceful restart: list the MUP entries the earlier run left; listing again on the next tracked pass", err,
				zap.Stringer("map", i))
			rm.listFailures[i] = note
			failed++
			continue
		}
		delete(rm.unlisted, i)
		delete(rm.listFailures, i)
	}
	a.holdRetainedMUPGates(rm, keep)
	return failed
}

// listRetainedMUP reads one owner listing and records the earlier run's
// entries in it. A data plane without the listing has nothing to list.
func (a *Applier) listRetainedMUP(rm *retainedMUPState, i mupInventory, keep map[mupGateKey]netip.Addr) error {
	prefix := string(bpf.OwnerBGPMUP(a.localASN, ""))
	switch i {
	case mupInventoryDownlinksV4, mupInventoryDownlinksV6:
		if rm.inv == nil {
			return nil
		}
		list := rm.inv.ListHeadendV4OwnerIDs
		if i == mupInventoryDownlinksV6 {
			list = rm.inv.ListHeadendV6OwnerIDs
		}
		owners, err := list()
		if err != nil {
			return err
		}
		for id, o := range owners {
			if strings.HasPrefix(string(o), prefix) {
				a.retainMUPT1STListed(rm, mupT1STEntry{vrf: id.VRF, prefix: canonicalPrefix(id.Prefix), owner: o})
			}
		}
		return nil
	}
	inv, ok := a.mupUplink.(mupOwnerInventory)
	if !ok {
		return nil
	}
	if i == mupInventoryUplinksV6 {
		return a.retainMUPUplinksV6(rm, inv, prefix, keep)
	}
	v4, err := inv.ListMupUplinkV4Owners()
	if err != nil {
		return err
	}
	for k, o := range v4 {
		if !strings.HasPrefix(string(o), prefix) {
			continue
		}
		rk := mupRecoveryKey{
			instance: binary.BigEndian.Uint32(k.Instance[:]),
			endpoint: netip.AddrFrom4(k.Endpoint),
			teid:     binary.BigEndian.Uint32(k.Teid[:]),
			bits:     uint8(k.Prefixlen - 64),
			owner:    o,
		}
		a.retainMUPT2STSlot(rm, rk, keep)
	}
	return nil
}

func (a *Applier) retainMUPUplinksV6(rm *retainedMUPState, inv mupOwnerInventory, prefix string, keep map[mupGateKey]netip.Addr) error {
	v6, err := inv.ListMupUplinkV6Owners()
	if err != nil {
		return err
	}
	for k, o := range v6 {
		if !strings.HasPrefix(string(o), prefix) {
			continue
		}
		rk := mupRecoveryKey{
			instance: binary.BigEndian.Uint32(k.Instance[:]),
			endpoint: netip.AddrFrom16(k.Endpoint),
			teid:     binary.BigEndian.Uint32(k.Teid[:]),
			bits:     uint8(k.Prefixlen - 160),
			owner:    o,
		}
		a.retainMUPT2STSlot(rm, rk, keep)
	}
	return nil
}

// retainMUPT1STListed records one downlink entry of the earlier run: it
// holds its key until it is adopted or swept. An entry whose key is held is
// one this run wrote, or one recorded already: a listing read again after a
// failure shows those too.
func (a *Applier) retainMUPT1STListed(rm *retainedMUPState, e mupT1STEntry) {
	slot := mupT1STSlot{vrf: e.vrf, prefix: e.prefix}
	if _, held := a.mupSlots.t1stHolder[slot]; held {
		return
	}
	rm.t1st[e] = struct{}{}
	a.mupSlots.holdT1ST(slot, e.owner, mupT1STKey{})
}

// retainMUPT2STSlot records one uplink entry of the earlier run: it holds
// its key, and the gate of its VRF, until it is adopted or swept. As for a
// downlink, an entry whose key is held, or that the owned cleanup is
// removing, is not the earlier run's to record.
func (a *Applier) retainMUPT2STSlot(rm *retainedMUPState, rk mupRecoveryKey, keep map[mupGateKey]netip.Addr) {
	if _, held := a.mupSlots.t2stHolder[mupT2STSlot{instance: rk.instance, fteid: newMUPFTEID(rk.endpoint, rk.teid, rk.bits)}]; held {
		return
	}
	if a.mupRecovery != nil {
		if _, removing := a.mupRecovery.pending[rk]; removing {
			return
		}
	}
	rm.t2st[rk] = struct{}{}
	a.mupSlots.holdT2ST(mupT2STSlot{instance: rk.instance, fteid: newMUPFTEID(rk.endpoint, rk.teid, rk.bits)}, rk.owner, mupT2STKey{})
	dp := a.mupT2STDataPlane(rk.endpoint, rk.endpoint.String())
	keep[mupGateKey{vrf: a.mupHeadendVRF(rk.instance), prefix: dp.gatePrefix}] = rk.endpoint
}

func (a *Applier) holdRetainedMUPGates(rm *retainedMUPState, keep map[mupGateKey]netip.Addr) {
	owner := a.mupRetainedGateOwner()
	for gk, ep := range keep {
		dp := a.mupT2STDataPlane(ep, ep.String())
		af, _ := gateFamily(gk.prefix)
		var err error
		if shared, ok := a.headend.(interface {
			KeepGateReferences(headend.Family, uint32, string, uint8, bpf.OwnerTag, int) error
		}); ok {
			rm.gates[gk] = true
			err = shared.KeepGateReferences(af, gk.vrf, gk.prefix, dp.gateMode, owner, 1)
		} else if !rm.gates[gk] {
			err = a.acquireMUPGate(gk.vrf, gk.prefix, dp.gateMode, bpf.OwnerBGPMUPGate(a.localASN), dp.createGate)
			rm.gates[gk] = err == nil
		}
		if err != nil {
			a.logMUPGateFailure(gk, mupGateHoldRetained, "graceful restart: hold retained MUP gate", err)
		} else {
			a.mupGateSettled(gk, mupGateHoldRetained)
		}
	}
}

// Adoption helpers: all called while holding mupMu.

func (a *Applier) adoptRetainedMUPT1STLocked(vrfID uint32, prefix string, owner bpf.OwnerTag) {
	rm := a.mupRetained
	if rm == nil {
		return
	}
	delete(rm.t1st, mupT1STEntry{vrf: vrfID, prefix: canonicalPrefix(prefix), owner: owner})
}

func (a *Applier) adoptRetainedMUPT2STLocked(instance uint32, endpoint netip.Addr, teid uint32, bits uint8, owner bpf.OwnerTag) {
	rm := a.mupRetained
	if rm == nil {
		return
	}
	// The inventory lists map keys, whose TEID is masked to its prefix.
	delete(rm.t2st, mupRecoveryKey{
		instance: instance,
		endpoint: endpoint.Unmap(),
		teid:     maskMUPTEID(teid, bits),
		bits:     bits,
		owner:    owner,
	})
}

// sweepRetainedMUPLocked removes un-adopted earlier-run MUP T1ST downlinks and
// T2ST uplinks, routing any failed uplink delete into rememberMUPOwnedCleanup
// before releasing retained gates so gates remain continuously protected.
// Caller holds mupMu.
func (a *Applier) sweepRetainedMUPLocked(out *RetainedSweep, errs *[]error) {
	rm := a.mupRetained
	if rm == nil {
		return
	}
	rm.swept = true
	if n := a.relistRetainedMUPLocked(rm); n > 0 {
		a.mupFailed()
		out.Failed += n
		*errs = append(*errs, fmt.Errorf("MUP: %d owner listings failed; the entries they hold are removed once they can be read", n))
	}
	a.sweepRetainedMUPEntriesLocked(rm, out, errs)
	a.releaseRetainedMUPGatesLocked(rm, out, errs)
	if rm.empty() {
		a.mupRetained = nil
	}
	// Sessions of other RDs that waited for a swept entry take it now.
	a.settleMUPSlotsLocked()
}

// sweepRetainedMUPEntriesLocked removes the earlier run's downlinks and
// uplinks rm still records. Caller holds mupMu.
func (a *Applier) sweepRetainedMUPEntriesLocked(rm *retainedMUPState, out *RetainedSweep, errs *[]error) {
	for e := range rm.t1st {
		delete(rm.t1st, e)
		if a.removeMUPT1STEntry(e) {
			out.MUPDownlinks++
			continue
		}
		out.Failed++
		*errs = append(*errs, fmt.Errorf("MUP T1ST vrf %d %s: delete failed (queued for retry)", e.vrf, e.prefix))
	}
	for rk := range rm.t2st {
		delete(rm.t2st, rk)
		var err error
		if rk.endpoint.Is4() {
			err = a.mupUplink.DeleteMupUplinkV4Owned(rk.instance, rk.endpoint.String(), rk.teid, rk.bits, rk.owner)
		} else {
			err = a.mupUplink.DeleteMupUplinkV6Owned(rk.instance, rk.endpoint.String(), rk.teid, rk.bits, rk.owner)
		}
		// Removed or not, the entry is no session's: one that waits for it
		// is written now, or fails, while it remains, as for a remnant of a
		// moved session (rekeyMUPT2ST).
		a.mupSlots.releaseT2ST(mupT2STSlot{instance: rk.instance, fteid: newMUPFTEID(rk.endpoint, rk.teid, rk.bits)}, rk.owner)
		if errors.Is(err, bpf.ErrEntryOwnerMismatch) {
			continue
		}
		if err != nil {
			// Hand off to recovery BEFORE releasing retained gates so the gate
			// never drops to 0 references while the uplink still exists.
			a.rememberMUPOwnedCleanup(rk, err)
			out.Failed++
			*errs = append(*errs, fmt.Errorf("MUP T2ST %s teid %d: %w", rk.endpoint, rk.teid, err))
			continue
		}
		out.MUPUplinks++
	}
}

func (a *Applier) releaseRetainedMUPGatesLocked(rm *retainedMUPState, out *RetainedSweep, errs *[]error) {
	owner := a.mupRetainedGateOwner()
	for gk, acquired := range rm.gates {
		a.mupGateSettled(gk, mupGateHoldRetained)
		if !acquired {
			delete(rm.gates, gk)
			continue
		}
		af, mode := gateFamily(gk.prefix)
		if shared, ok := a.headend.(sharedMUPGate); ok {
			if err := shared.SetGateReferences(af, gk.vrf, gk.prefix, mode, owner, 0); err != nil {
				a.logMUPGateFailure(gk, mupGateReleaseRetained, "graceful restart: release retained MUP gate", err)
				a.mupFailed()
				out.Failed++
				*errs = append(*errs, fmt.Errorf("MUP gate vrf %d %s: %w", gk.vrf, gk.prefix, err))
				continue
			}
			a.mupGateSettled(gk, mupGateReleaseRetained)
			delete(rm.gates, gk)
			continue
		}
		ep := strings.SplitN(gk.prefix, "/", 2)[0]
		addr, err := netip.ParseAddr(ep)
		if err != nil {
			delete(rm.gates, gk)
			continue
		}
		dp := a.mupT2STDataPlane(addr, ep)
		if !a.releaseMUPGate(gk.vrf, gk.prefix, bpf.OwnerBGPMUPGate(a.localASN), dp.deleteGate) {
			a.mupFailed()
			out.Failed++
			*errs = append(*errs, fmt.Errorf("MUP gate vrf %d %s: release failed", gk.vrf, gk.prefix))
			continue
		}
		delete(rm.gates, gk)
	}
}

// retrySweepRetainedMUPLocked lists again the maps whose listing failed and,
// once SweepRetained ran, removes what they show of the earlier run and
// retries releasing any retained MUP gates whose release failed. It returns
// how many listings and releases still fail; a failed removal is counted by
// the queue it waits in. Caller holds mupMu.
func (a *Applier) retrySweepRetainedMUPLocked() int {
	rm := a.mupRetained
	if rm == nil {
		return 0
	}
	var out RetainedSweep
	var errs []error
	if len(rm.unlisted) > 0 {
		out.Failed += a.relistRetainedMUPLocked(rm)
		if rm.swept {
			// A removal that fails here is queued (mupT1STStale, owned
			// cleanup), and the tracked pass counts those queues.
			var entries RetainedSweep
			a.sweepRetainedMUPEntriesLocked(rm, &entries, &errs)
		}
	}
	if !rm.swept {
		return out.Failed
	}
	a.releaseRetainedMUPGatesLocked(rm, &out, &errs)
	if rm.empty() {
		a.mupRetained = nil
	}
	return out.Failed
}
