package apply

import (
	"encoding/binary"
	"errors"
	"fmt"
	"github.com/takehaya/vinbero/pkg/headend"
	"net"
	"net/netip"
	"strings"

	"github.com/takehaya/vinbero/pkg/bpf"
	"go.uber.org/zap"
)

// Owner inventories include cleanup remnants whose forward entry is gone.
// Drain FDB references before freeing peers; replay recreates the current RIB.
// It returns how many entries it removed and whether it removed them all.
func (a *Applier) sweepOwnedEVPNEntries() (int, bool) {
	owner := bpf.OwnerBGPEVPN(a.localASN)
	fdbs, err := a.fdbBd.ListFdbOwners()
	if err != nil {
		a.logger.Error("list EVPN FDB owners", zap.Error(err))
		return 0, false
	}
	removed := 0
	complete := true
	for key, tag := range fdbs {
		if tag != owner {
			continue
		}
		if err := a.fdbBd.DeleteFdbOwned(key.BdId, net.HardwareAddr(key.Mac[:]), owner); err != nil {
			a.logger.Error("sweep owned EVPN FDB", zap.Error(err))
			complete = false
			continue
		}
		removed++
	}
	if !complete {
		return removed, false
	}
	peers, err := a.fdbBd.ListBdPeerOwners()
	if err != nil {
		a.logger.Error("list EVPN peer owners", zap.Error(err))
		return removed, false
	}
	for key, tag := range peers {
		if tag != owner {
			continue
		}
		if _, err := a.fdbBd.DeleteBdPeerOwned(key.BdId, key.Index, owner); err != nil {
			a.logger.Error("sweep owned EVPN peer", zap.Error(err))
			complete = false
			continue
		}
		removed++
	}
	return removed, complete
}

// Startup remnants are distinct from replayed session state. A replay must not
// overwrite a pending key and then have the old cleanup delete its replacement.
type mupRecoveryKey struct {
	instance uint32
	endpoint netip.Addr
	teid     uint32
	bits     uint8
	owner    bpf.OwnerTag
}

// pending are the remnants still to remove, each with how its removal last
// failed, and gates the recovery gates kept for them, each with how its
// restore or release last failed: a cleanup that keeps failing the same way is
// logged once per remnant or gate, and the inventory once while rescan holds.
type mupStartupRecovery struct {
	pending   map[mupRecoveryKey]failureNote
	gates     map[mupGateKey]failureNote
	rescan    bool
	inventory failureNote
}

func newMUPStartupRecovery(rescan bool) *mupStartupRecovery {
	return &mupStartupRecovery{pending: map[mupRecoveryKey]failureNote{}, gates: map[mupGateKey]failureNote{}, rescan: rescan}
}

type mupOwnerInventory interface {
	ListMupUplinkV4Owners() (map[bpf.MupUplinkV4Key]bpf.OwnerTag, error)
	ListMupUplinkV6Owners() (map[bpf.MupUplinkV6Key]bpf.OwnerTag, error)
}

// A live instance move can leave the same kind of owned remnant as startup.
// Protect it independently of the current session's gate reference. The
// caller has just failed to remove it, so it is not tried again here: its
// gate is kept, and the removal is left to the tracked pass, which it asks
// for. Trying every remnant at each one recorded would cost the whole cleanup
// per remnant while removals fail (a restart sweep records one per entry).
func (a *Applier) rememberMUPOwnedCleanup(key mupRecoveryKey) {
	if a.mupRecovery == nil {
		a.mupRecovery = newMUPStartupRecovery(false)
	}
	recovery := a.mupRecovery
	if _, ok := recovery.pending[key]; !ok {
		recovery.pending[key] = ""
	}
	dp := a.mupT2STDataPlane(key.endpoint, key.endpoint.String())
	keep := map[mupGateKey]netip.Addr{{vrf: a.mupHeadendVRF(key.instance), prefix: dp.gatePrefix}: key.endpoint}
	a.keepMUPRecoveryGates(recovery, keep, mupRecoveryGateOwner(a.localASN))
	a.mupFailed()
}

// mupRecoveryGateOwner is the owner of the gate references the owned cleanup
// keeps for its remnants.
func mupRecoveryGateOwner(localASN uint32) bpf.OwnerTag {
	return bpf.OwnerTag(string(bpf.OwnerBGPMUPGate(localASN)) + ":recovery")
}

// Reset built-in MUP entries before replay, leaving every foreign owner alone.
func (a *Applier) resetMUPOwned() {
	if _, ok := a.mupUplink.(mupOwnerInventory); !ok {
		return
	}
	a.mupRecovery = newMUPStartupRecovery(true)
	a.retryMUPOwnedCleanup()
}

func (a *Applier) scanMUPOwned() bool {
	inventory := a.mupUplink.(mupOwnerInventory)
	v4, err4 := inventory.ListMupUplinkV4Owners()
	v6, err6 := inventory.ListMupUplinkV6Owners()
	if err := errors.Join(err4, err6); err != nil {
		a.mupRecovery.inventory.log(a.logger, "MUP owner inventory", err)
		return false
	}
	a.mupRecovery.inventory.clear()
	prefix := string(bpf.OwnerBGPMUP(a.localASN, ""))
	for k, o := range v4 {
		if strings.HasPrefix(string(o), prefix) {
			a.mupRecovery.pending[mupRecoveryKey{binary.BigEndian.Uint32(k.Instance[:]), netip.AddrFrom4(k.Endpoint), binary.BigEndian.Uint32(k.Teid[:]), uint8(k.Prefixlen - 64), o}] = ""
		}
	}
	for k, o := range v6 {
		if strings.HasPrefix(string(o), prefix) {
			a.mupRecovery.pending[mupRecoveryKey{binary.BigEndian.Uint32(k.Instance[:]), netip.AddrFrom16(k.Endpoint), binary.BigEndian.Uint32(k.Teid[:]), uint8(k.Prefixlen - 160), o}] = ""
		}
	}
	a.mupRecovery.rescan = false
	return true
}

// RetryMUPOwnedCleanup runs the owned cleanup now, and evaluates the uplink
// sessions still being removed and those waiting for an entry it frees. The
// tracked pass (ReconcileTracked) runs the same cleanup, and a cleanup that
// fails asks for it, so nothing has to call this for the cleanup to finish:
// the daemon does not call it per route or per plugin batch, where it would
// cost the whole cleanup and a walk of every uplink session each time while
// a removal keeps failing.
func (a *Applier) RetryMUPOwnedCleanup() {
	a.mupMu.Lock()
	defer a.mupMu.Unlock()
	// A write that fails here (a waiting session taking an entry the
	// cleanup freed) asks for the tracked retry, as on every other path.
	defer a.flushTrackedFailure(&a.mupWriteFailed)
	hasRecovery := a.mupRecovery != nil && (a.mupRecovery.rescan || len(a.mupRecovery.pending) > 0 || len(a.mupRecovery.gates) > 0)
	if hasRecovery {
		a.retryMUPOwnedCleanup()
	}
	defer a.settleMUPSlotsLocked()
	// Each group with a session to evaluate is evaluated as a whole, in
	// order, so that a session does not take a free entry ahead of a lower
	// RD's (see mupSlotTable). Without recovery work that is the sessions
	// still being removed, usually none.
	groups := make(map[mupFTEID]struct{})
	for key, st := range a.mupT2ST {
		if hasRecovery || st.withdrawn || (st.gateHeld && st.installedSID == "") {
			groups[mupFTEIDOf(key)] = struct{}{}
		}
	}
	for g := range groups {
		a.reconcileMUPT2STGroup(g)
	}
}

// retryMUPOwnedCleanup removes the remnants still pending and releases the
// recovery gates they no longer need. What is still left (mupOwnedCleanupLeft)
// is recorded as a failed write, so that whoever runs it asks for the tracked
// pass: nothing else comes back for a remnant a VRF move left in the VRF its
// session left, which forwards there until it is removed.
func (a *Applier) retryMUPOwnedCleanup() {
	recovery := a.mupRecovery
	if recovery == nil {
		return
	}
	if !recovery.rescan || a.scanMUPOwned() {
		keep := a.sweepPendingMUPUplinks(recovery)
		owner := mupRecoveryGateOwner(a.localASN)
		a.keepMUPRecoveryGates(recovery, keep, owner)
		a.releaseUnusedMUPRecoveryGates(recovery, keep, owner)
	}
	if a.mupOwnedCleanupLeft() > 0 {
		a.mupFailed()
	}
}

// mupOwnedCleanupLeft counts what the owned cleanup still has to do: one for
// an inventory it could not read, else the remnants still to remove, else the
// recovery gates whose release failed (a gate stays recorded while a remnant
// needs it, so with none pending each one recorded is a failed release).
func (a *Applier) mupOwnedCleanupLeft() int {
	recovery := a.mupRecovery
	switch {
	case recovery == nil:
		return 0
	case recovery.rescan:
		return 1
	case len(recovery.pending) > 0:
		return len(recovery.pending)
	}
	return len(recovery.gates)
}

func (a *Applier) sweepPendingMUPUplinks(recovery *mupStartupRecovery) map[mupGateKey]netip.Addr {
	keep := map[mupGateKey]netip.Addr{}
	for k, note := range recovery.pending {
		var err error
		if k.endpoint.Is4() {
			err = a.mupUplink.DeleteMupUplinkV4Owned(k.instance, k.endpoint.String(), k.teid, k.bits, k.owner)
		} else {
			err = a.mupUplink.DeleteMupUplinkV6Owned(k.instance, k.endpoint.String(), k.teid, k.bits, k.owner)
		}
		// An entry another owner holds is no remnant of ours any more, and
		// removing it again cannot succeed (as in sweepRetainedMUPLocked).
		if err != nil && !errors.Is(err, bpf.ErrEntryOwnerMismatch) {
			note.log(a.logger, "MUP startup cleanup; retaining gate", err,
				zap.Uint32("instance", k.instance), zap.Stringer("endpoint", k.endpoint), zap.Uint32("teid", k.teid))
			recovery.pending[k] = note
			// The remnant forwards through the gate of its own instance's VRF.
			dp := a.mupT2STDataPlane(k.endpoint, k.endpoint.String())
			keep[mupGateKey{vrf: a.mupHeadendVRF(k.instance), prefix: dp.gatePrefix}] = k.endpoint
		} else {
			delete(recovery.pending, k)
			// A session of another RD may wait for this entry.
			a.mupSlots.freeT2ST(newMUPFTEID(k.endpoint, k.teid, k.bits))
		}
	}
	return keep
}

func (a *Applier) keepMUPRecoveryGates(recovery *mupStartupRecovery, keep map[mupGateKey]netip.Addr, owner bpf.OwnerTag) {
	for gk, ep := range keep {
		dp := a.mupT2STDataPlane(ep, ep.String())
		af, _ := gateFamily(gk.prefix)
		var err error
		if shared, ok := a.headend.(interface {
			KeepGateReferences(headend.Family, uint32, string, uint8, bpf.OwnerTag, int) error
		}); ok {
			// Record the dependency even if restoring the physical map entry fails.
			if _, ok := recovery.gates[gk]; !ok {
				recovery.gates[gk] = ""
			}
			err = shared.KeepGateReferences(af, gk.vrf, gk.prefix, dp.gateMode, owner, 1)
		} else if _, kept := recovery.gates[gk]; !kept {
			err = a.acquireMUPGate(gk.vrf, gk.prefix, dp.gateMode, bpf.OwnerBGPMUPGate(a.localASN), dp.createGate)
			if err == nil {
				recovery.gates[gk] = ""
			}
		}
		if err != nil {
			a.logMUPRecoveryGate(recovery, gk, "restore MUP recovery gate", err)
		} else if _, kept := recovery.gates[gk]; kept {
			recovery.gates[gk] = "" // restored: its next failure is logged
		}
	}
}

func (a *Applier) releaseUnusedMUPRecoveryGates(recovery *mupStartupRecovery, keep map[mupGateKey]netip.Addr, owner bpf.OwnerTag) {
	for gk := range recovery.gates {
		if _, held := keep[gk]; held {
			continue
		}
		af, mode := gateFamily(gk.prefix)
		if shared, ok := a.headend.(sharedMUPGate); ok {
			if err := shared.SetGateReferences(af, gk.vrf, gk.prefix, mode, owner, 0); err != nil {
				a.logMUPRecoveryGate(recovery, gk, "release MUP recovery gate", err)
				continue
			}
		} else {
			ep := strings.SplitN(gk.prefix, "/", 2)[0]
			addr, err := netip.ParseAddr(ep)
			if err != nil {
				delete(recovery.gates, gk)
				continue
			}
			dp := a.mupT2STDataPlane(addr, ep)
			if !a.releaseMUPGate(gk.vrf, gk.prefix, bpf.OwnerBGPMUPGate(a.localASN), dp.deleteGate) {
				continue
			}
		}
		delete(recovery.gates, gk)
	}
}

// logMUPRecoveryGate logs a failed restore or release of a recovery gate once
// while it keeps failing that way. Without a shared gate writer (the daemon
// always has one) a gate whose first restore failed is not recorded, so
// nothing keeps its note and it is logged each time.
func (a *Applier) logMUPRecoveryGate(recovery *mupStartupRecovery, gk mupGateKey, msg string, err error) {
	note := recovery.gates[gk]
	note.log(a.logger, msg, err, zap.Uint32("vrf_id", gk.vrf), zap.String("gate", gk.prefix))
	if _, ok := recovery.gates[gk]; ok {
		recovery.gates[gk] = note
	}
}

func (a *Applier) createMUPUplinkOwned(instance uint32, endpoint string, teid uint32, bits uint8, entry *bpf.HeadendEntry, owner bpf.OwnerTag) error {
	ep, err := netip.ParseAddr(endpoint)
	if err != nil {
		return err
	}
	if r := a.mupRecovery; r != nil {
		// A failed inventory has unknown keys, so defer new uplink writes until it
		// can be read. Sessions and discovery routes are still retained for replay.
		if r.rescan {
			return fmt.Errorf("MUP startup inventory unavailable")
		}
		// Pending keys are map keys, whose TEID is masked to its prefix.
		if _, pending := r.pending[mupRecoveryKey{instance, ep, maskMUPTEID(teid, bits), bits, owner}]; pending {
			return fmt.Errorf("MUP startup cleanup pending for key")
		}
	}
	if ep.Is4() {
		return a.mupUplink.CreateMupUplinkV4Owned(instance, endpoint, teid, bits, entry, owner)
	}
	return a.mupUplink.CreateMupUplinkV6Owned(instance, endpoint, teid, bits, entry, owner)
}
