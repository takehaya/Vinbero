package cplane

import (
	"net/netip"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
)

// A MUP controller can ask for withdrawals independently of its replacement.
// Only the host knows which set was accepted, including retries and replay.
// Keep the accepted values and revision for the sessions still requested.
// The full replacement remains refused and eligible for retry.
func (p *PluginOps) pruneMUPOmissionsLocked(next *v1.PluginApplyChunk) error {
	if p.forward == nil || !p.forward.desired.pruneMUP || !p.composed || len(p.advertiseDecl) != 0 {
		return nil
	}
	txn := *p.forward.txn
	old := txn.composition
	keep := &v1.PluginApplyChunk{
		DesiredRevision: old.DesiredRevision, PruneMupOnRefusal: true,
		ForwardingHeadends: retainedSessions(old.ForwardingHeadends, next.ForwardingHeadends, mupDownlinkID),
		MupUplinks:         retainedSessions(old.MupUplinks, next.MupUplinks, mupUplinkID),
	}
	if compositionCount(keep) == compositionCount(old) {
		return nil
	}
	txn.composition = keep
	d, err := p.normalizeForwarding(keep)
	if err != nil {
		return err
	}
	goal := &forwardingGoal{txn: &txn, desired: d}
	if err := p.checkForwardingLocked(goal); err != nil {
		return err
	}
	p.setForwardLocked(goal)
	p.forwardPending.Store(true)
	return p.finishForwardingLocked()
}

func retainedSessions[T any, K comparable](old, next []T, key func(T) K) []T {
	wanted := make(map[K]bool, len(next))
	for _, entry := range next {
		wanted[key(entry)] = true
	}
	var keep []T
	for _, entry := range old {
		if wanted[key(entry)] {
			keep = append(keep, entry)
		}
	}
	return keep
}

// Compare the plugin's keys before host VRF and MUP instance resolution.
// Both declarations have passed normalization.
func mupDownlinkID(h *v1.PluginForwardingHeadend) [3]string {
	vrf := h.Entry.Vrf
	if vrf == "global" {
		vrf = ""
	}
	prefix, _ := netip.ParsePrefix(h.Entry.TriggerPrefix)
	return [3]string{h.Context, vrf, prefix.Masked().String()}
}

type mupSessionKey struct {
	context, endpoint string
	teid, bits        uint32
}

func mupUplinkID(u *v1.PluginMupUplink) mupSessionKey {
	return mupSessionKey{u.Context, u.Endpoint, u.Teid & (^uint32(0) << (32 - u.TeidBits)), u.TeidBits}
}
