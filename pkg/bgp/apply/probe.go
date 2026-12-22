package apply

import (
	"net/netip"
	"slices"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/prober"
	"go.uber.org/zap"
)

// SetProber hands the applier the liveness prober to keep in sync with the
// ECMP groups it programs. Must be called before the BGP session starts
// (alongside NewApplier); the default is the no-op registry.
func (a *Applier) SetProber(p prober.Registry) {
	a.prober = p
}

// probeTargets renders one prober target per programmed group member.
//
// The probe traverses the member's transport segments and terminates at
// dsts[i] -- the advertising PE's routable address (its BGP next hop), the
// liveness question the group actually asks. A member steered onto an SR
// Policy prepends the policy's installed transport, mirroring what the XDP
// program composes ahead of the service SID, so the probe walks the same
// waypoints the traffic does. The member's terminal segment is the remote
// service SID and is deliberately not part of the probe journey: a service
// SID is not an End behavior, and per RFC 8986 its endpoint drops
// SRH-carrying packets with segments left, so probing "through" it could
// never succeed. A member whose next hop is unknown or unparseable yields a
// target with no destination, which the prober pins permanently up rather
// than failing it on probes that cannot be sent.
func (a *Applier) probeTargets(paths []bpf.EcmpPath, dsts []string) []prober.Target {
	out := make([]prober.Target, 0, len(paths))
	for i, p := range paths {
		t := prober.Target{PathIndex: uint8(i)}
		// The two slices are built pairwise by every caller; a future
		// producer that filters one but not the other must degrade to an
		// unprobeable (pinned-up) path, not panic or probe the wrong PE.
		if i < len(dsts) {
			if addr, err := netip.ParseAddr(dsts[i]); err == nil && addr.Is6() && !addr.Is4In6() {
				t.Dst = addr
			}
		}
		// An id whose policy is not (yet) installed contributes nothing: the
		// XDP lookup-miss falls the member back to its bare service SID, and
		// the probe matches that by going straight to the PE.
		//
		// The transport's own terminal segment is dropped too, for a reason
		// specific to the probe's shape: an SR Policy's last segment lands on
		// the policy endpoint, and a Linux endpoint's End behavior refuses to
		// forward to an address the node itself owns (the post-End lookup
		// excludes local routes as an anti-loop measure and the packet hits a
		// discard dst). Traffic never notices -- after that End it proceeds
		// to the service SID, a route, not a local address -- but a probe
		// whose next hop after the terminal End is the same node's loopback
		// would be dropped there forever, permanently failing a healthy
		// path. Ending the journey at Dst instead asks the same node the
		// same liveness question. The cost is real but bounded: a terminal
		// transport segment on a node other than the endpoint goes unprobed.
		if tr := a.srPolicy.transportOf(p.Entry.PolicyId); len(tr) > 1 {
			t.Segments = append(t.Segments, tr[:len(tr)-1]...)
		}
		n := int(p.Entry.NumSegments)
		for s := 0; s < n-1; s++ {
			t.Segments = append(t.Segments, netip.AddrFrom16(p.Entry.Segments[s]))
		}
		out = append(out, t)
	}
	return out
}

// reprobeSRPolicy re-registers the probe targets of every VPN group with a
// member steered onto key, after that policy's installed transport changed.
// The groups' data-plane entries need no rewrite -- they reference the policy
// by its stable id -- but a probe registration embeds the transport itself,
// so leaving the old one standing would probe a journey the traffic no
// longer takes: it could fail a member that forwards fine, or keep reporting
// a dead transport as up. Invoked from the srPolicyTable's transport-change
// hook, on whichever goroutine changed the policy (the BGP route handler or
// an SRPolicyService RPC).
func (a *Applier) reprobeSRPolicy(key policyKey) {
	a.vpnMu.Lock()
	defer a.vpnMu.Unlock()
	for dk, d := range a.vpnGroups.dests {
		if !d.probed {
			// No live registration to refresh: the group was never
			// programmed, or its last write failed and reconcile already
			// dropped the registration to keep the mixed-generation group
			// fail-open. Re-registering here from the desired member set
			// would impose a bitmap whose bit positions do not match the
			// data plane; reconcile owns the retry.
			continue
		}
		ms := d.members()
		if !steersOnto(ms, key) {
			continue
		}
		a.reprobeVPNGroupLocked(dk, d, ms)
	}
}

// steersOnto reports whether any of the members ms is steered onto key.
func steersOnto(ms []*vpnPath, key policyKey) bool {
	for _, m := range ms {
		if m.steer != nil && *m.steer == key {
			return true
		}
	}
	return false
}

// reprobeVPNGroupLocked registers again the probe targets of the probed
// group d, whose members ms include one steered onto the changed policy. When
// the targets cannot be rebuilt it unregisters the group instead and marks it
// unprobed. The caller holds a.vpnMu.
func (a *Applier) reprobeVPNGroupLocked(dk vpnDestKey, d *vpnDest, ms []*vpnPath) {
	src, err := a.encapSource()
	if err != nil {
		// The source locator is gone, so the journey cannot be rebuilt.
		// Fail open, as for a registration that cannot be refreshed.
		a.unprobeVPNGroupLocked(d)
		return
	}
	if !slices.Equal(groupFingerprint(ms, src), d.groupLayout) {
		// The desired members have drifted from what the data plane
		// holds (a reconcile retry is owed, e.g. an earlier reconcile
		// bailed before writing). The standing registration matches the
		// installed layout but its journey now embeds a dead transport,
		// and the installed member set can no longer be rebuilt from
		// state -- fail open rather than probe either wrong shape.
		a.unprobeVPNGroupLocked(d)
		return
	}
	paths, ok := a.probePathsLocked(dk, ms, src)
	if !ok {
		// A registration that cannot be refreshed describes the old
		// journey; failing open beats failing a healthy member on it.
		a.unprobeVPNGroupLocked(d)
		return
	}
	dsts := make([]string, len(ms))
	for i, m := range ms {
		dsts[i] = m.nh
	}
	a.prober.Register(d.groupID, a.probeTargets(paths, dsts))
}

// probePathsLocked builds the ECMP path of each member of ms with source
// src, stamping a steered member with its policy's id. If a member's entry
// cannot be built it logs that member, builds no further paths and reports
// false. The caller holds a.vpnMu.
func (a *Applier) probePathsLocked(dk vpnDestKey, ms []*vpnPath, src [16]byte) ([]bpf.EcmpPath, bool) {
	paths := make([]bpf.EcmpPath, 0, len(ms))
	for _, m := range ms {
		entry, err := buildHeadendEntryFrom(src, m.sid, m.reduced)
		if err != nil {
			a.logger.Error("rebuild probe targets after SR Policy transport change",
				zap.String("prefix", dk.prefix), zap.String("sid", m.sid), zap.Error(err))
			return nil, false
		}
		if m.steer != nil {
			entry.PolicyId = a.srPolicy.idOf(m.steer.color, m.steer.endpoint)
		}
		paths = append(paths, bpf.EcmpPath{Entry: entry, Weight: 1})
	}
	return paths, true
}

// unprobeVPNGroupLocked drops d's probe registration and marks d unprobed,
// which leaves the group fail-open. The caller holds a.vpnMu.
func (a *Applier) unprobeVPNGroupLocked(d *vpnDest) {
	a.prober.Unregister(d.groupID)
	d.probed = false
}

// EncapSourceAddr resolves the SRv6 encapsulation source as an address, for
// callers outside the applier (the prober stamps it as the probe source).
func (a *Applier) EncapSourceAddr() (netip.Addr, error) {
	src, err := a.encapSource()
	if err != nil {
		return netip.Addr{}, err
	}
	return netip.AddrFrom16(src), nil
}
