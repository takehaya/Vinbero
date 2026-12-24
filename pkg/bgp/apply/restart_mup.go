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
type retainedMUPState struct {
	t1st  map[mupT1STEntry]struct{}
	t2st  map[mupRecoveryKey]struct{}
	gates map[mupGateKey]bool
	swept bool
}

func newRetainedMUPState() *retainedMUPState {
	return &retainedMUPState{
		t1st:  make(map[mupT1STEntry]struct{}),
		t2st:  make(map[mupRecoveryKey]struct{}),
		gates: make(map[mupGateKey]bool),
	}
}

func (rm *retainedMUPState) empty() bool {
	return len(rm.t1st) == 0 && len(rm.t2st) == 0 && len(rm.gates) == 0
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
	prefix := string(bpf.OwnerBGPMUP(a.localASN, ""))
	a.inventoryRetainedMUPT1ST(dp, rm, prefix)
	keepGates := a.inventoryRetainedMUPT2ST(rm, prefix)
	a.holdRetainedMUPGates(rm, keepGates)
	if !rm.empty() {
		a.mupRetained = rm
	}
	a.logger.Info("graceful restart: inventoried MUP forwarding state of the earlier run",
		zap.Int("mup_t1st", len(rm.t1st)),
		zap.Int("mup_t2st", len(rm.t2st)),
		zap.Int("mup_gates", len(rm.gates)))
}

func (a *Applier) inventoryRetainedMUPT1ST(dp dataPlane, rm *retainedMUPState, prefix string) {
	inv, ok := dp.(retainedInventory)
	if !ok {
		return
	}
	for _, f := range []struct {
		name string
		list func() (map[bpf.HeadendID]bpf.OwnerTag, error)
	}{
		{"headend_v4", inv.ListHeadendV4OwnerIDs},
		{"headend_v6", inv.ListHeadendV6OwnerIDs},
	} {
		owners, err := f.list()
		if err != nil {
			a.logger.Error("graceful restart: list MUP T1ST owners; those not listed are not swept",
				zap.String("map", f.name), zap.Error(err))
			continue
		}
		for id, o := range owners {
			if strings.HasPrefix(string(o), prefix) {
				rm.t1st[mupT1STEntry{vrf: id.VRF, prefix: canonicalPrefix(id.Prefix), owner: o}] = struct{}{}
				// The entry holds its key until it is adopted or swept.
				a.mupSlots.holdT1ST(mupT1STSlot{vrf: id.VRF, prefix: canonicalPrefix(id.Prefix)}, o, mupT1STKey{})
			}
		}
	}
}

func (a *Applier) inventoryRetainedMUPT2ST(rm *retainedMUPState, prefix string) map[mupGateKey]netip.Addr {
	keep := make(map[mupGateKey]netip.Addr)
	inv, ok := a.mupUplink.(mupOwnerInventory)
	if !ok {
		return keep
	}
	v4, err4 := inv.ListMupUplinkV4Owners()
	if err4 != nil {
		a.logger.Error("graceful restart: list MUP v4 uplink owners; those not listed are not swept", zap.Error(err4))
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
	v6, err6 := inv.ListMupUplinkV6Owners()
	if err6 != nil {
		a.logger.Error("graceful restart: list MUP v6 uplink owners; those not listed are not swept", zap.Error(err6))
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
	return keep
}

// retainMUPT2STSlot records one uplink entry of the earlier run: it holds
// its key, and the gate of its VRF, until it is adopted or swept.
func (a *Applier) retainMUPT2STSlot(rm *retainedMUPState, rk mupRecoveryKey, keep map[mupGateKey]netip.Addr) {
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
			if err == nil {
				rm.gates[gk] = true
			}
		}
		if err != nil {
			a.logger.Error("graceful restart: hold retained MUP gate",
				zap.Uint32("vrf_id", gk.vrf), zap.String("gate", gk.prefix), zap.Error(err))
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
			a.logger.Error("graceful restart: sweep MUP T2ST uplink failed; handing off to recovery cleanup",
				zap.Uint32("instance", rk.instance), zap.Stringer("endpoint", rk.endpoint),
				zap.Uint32("teid", rk.teid), zap.Error(err))
			// Hand off to recovery BEFORE releasing retained gates so the gate
			// never drops to 0 references while the uplink still exists.
			a.rememberMUPOwnedCleanup(rk)
			a.mupFailed()
			out.Failed++
			*errs = append(*errs, fmt.Errorf("MUP T2ST %s teid %d: %w", rk.endpoint, rk.teid, err))
			continue
		}
		out.MUPUplinks++
	}
	a.releaseRetainedMUPGatesLocked(rm, out, errs)
	if rm.empty() {
		a.mupRetained = nil
	}
	// Sessions of other RDs that waited for a swept entry take it now.
	a.settleMUPSlotsLocked()
}

func (a *Applier) releaseRetainedMUPGatesLocked(rm *retainedMUPState, out *RetainedSweep, errs *[]error) {
	owner := a.mupRetainedGateOwner()
	for gk := range rm.gates {
		af, mode := gateFamily(gk.prefix)
		if shared, ok := a.headend.(sharedMUPGate); ok {
			if err := shared.SetGateReferences(af, gk.vrf, gk.prefix, mode, owner, 0); err != nil {
				a.logger.Error("graceful restart: release retained MUP gate",
					zap.Uint32("vrf_id", gk.vrf), zap.String("gate", gk.prefix), zap.Error(err))
				a.mupFailed()
				out.Failed++
				*errs = append(*errs, fmt.Errorf("MUP gate vrf %d %s: %w", gk.vrf, gk.prefix, err))
				continue
			}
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

// retrySweepRetainedMUPLocked retries releasing any retained MUP gates whose
// release failed during SweepRetained. Caller holds mupMu.
func (a *Applier) retrySweepRetainedMUPLocked() int {
	rm := a.mupRetained
	if rm == nil || !rm.swept {
		return 0
	}
	var out RetainedSweep
	var errs []error
	a.releaseRetainedMUPGatesLocked(rm, &out, &errs)
	if rm.empty() {
		a.mupRetained = nil
	}
	return out.Failed
}
