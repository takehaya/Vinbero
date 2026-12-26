package apply

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
)

type vpnDiagnostic uint8

const (
	vpnPathOK vpnDiagnostic = iota
	vpnImportDenied
	vpnSIDMissing
	vpnSteeringInvalidNextHop
	vpnSteeringNonIPv6NextHop
)

// selectVPNPath evaluates one replacement advertisement. The caller resolves
// importAllowed from the current family bindings and removes the previous path
// when the result is nil. Diagnostics for steering leave the path eligible for
// unsteered forwarding. The caller manages policy references for all retained
// candidates, including those outside the programmed ECMP set.
func selectVPNPath(vr *bgp.VPNRoute, importAllowed bool) (*vpnPath, vpnDiagnostic) {
	if !importAllowed {
		return nil, vpnImportDenied
	}
	// Decode removes SID information whose structure is invalid, but not a
	// SID whose address no remote PE can be reached at (::, ::1, link-local,
	// multicast, IPv4-mapped). Either is a path without a valid SID, which
	// RFC 9252 Sec. 7 makes ineligible, and a replacement without one must
	// also remove any previously accepted version of the path.
	if !isUsableSRv6SID(vr.SRv6SID) {
		return nil, vpnSIDMissing
	}
	path := &vpnPath{
		sid:     vr.SRv6SID,
		reduced: vr.SIDStructure.Classification(vr.EndpointBehavior) == bgp.SIDClassNextCSID,
		nh:      vr.NextHop,
	}
	path.foldKind, path.foldSlots = serviceFold(vr)
	if vr.Color == 0 {
		return path, vpnPathOK
	}
	endpoint, err := netip.ParseAddr(vr.NextHop)
	if err != nil {
		return path, vpnSteeringInvalidNextHop
	}
	if !endpoint.Is6() {
		return path, vpnSteeringNonIPv6NextHop
	}
	path.steer = &policyKey{color: vr.Color, endpoint: endpoint}
	return path, vpnPathOK
}

// serviceFold is independent of the policy, including whether it exists.
// Store the block length too: identical prefix bytes at different locator
// boundaries do not identify the same block. selectVPNPath validated the SID.
func serviceFold(vr *bgp.VPNRoute) (kind, slots uint8) {
	st := vr.SIDStructure
	block := int(st.LocatorBlockLen) / 8
	if block == 0 || block >= 16 || st.LocatorBlockLen%8 != 0 {
		return 0, 0
	}
	raw := netip.MustParseAddr(vr.SRv6SID).As16()
	var zero [16]byte
	if slices.Equal(raw[block:], zero[block:]) {
		return 0, 0 // a NEXT endpoint would see the end of the container
	}
	lnf := int(st.LocatorNodeLen) + int(st.FunctionLen)
	// A REPLACE endpoint supplies the index itself. Only fold a service
	// that accepts this argument and has no other argument bits to keep.
	if st.ValidForCompression() && st.ArgumentLen >= 8 && (lnf == 16 || lnf == 32) &&
		slices.Equal(raw[block+lnf/8:], zero[block+lnf/8:]) {
		switch vr.EndpointBehavior {
		case bgp.BehaviorEndDT4ReplaceCSID, bgp.BehaviorEndDT6ReplaceCSID, bgp.BehaviorEndDT46ReplaceCSID,
			bgp.BehaviorEndDT4, bgp.BehaviorEndDT6, bgp.BehaviorEndDT46:
			return bpf.FoldReplace | uint8(lnf/8), uint8(block<<4 | 1)
		}
	}
	// NEXT must reconstruct the entire advertised suffix (Sec.6.2 S13).
	width := int(st.LocatorNodeLen)
	bits := lnf + int(st.ArgumentLen)
	if bgp.IsReplaceCSIDBehavior(vr.EndpointBehavior) || (width != 16 && width != 32) ||
		bits%width != 0 || block+bits/8 > 16 || !slices.Equal(raw[block+bits/8:], zero[block+bits/8:]) {
		return 0, 0
	}
	return uint8(width / 8), uint8(block<<4 | bits/width)
}

// selectVPNMembers picks the paths to program, in a deterministic order.
//
// Sorting matters beyond tidiness: the data plane selects by hash modulo
// the member list, so if the order depended on Go's map iteration the same
// set of paths would spread flows differently on every reconcile and every
// restart. Sorting by SID pins it.
//
// Two paths that resolve to the same SID are the same forwarding outcome
// (typically one PE re-advertised under a second RD), so they are deduped:
// programming both would silently double that PE's share of the traffic.
func selectVPNMembers(paths map[vpnPathKey]*vpnPath) []*vpnPath {
	type keyed struct {
		key vpnPathKey
		p   *vpnPath
	}
	hasFresh := false
	for _, p := range paths {
		if !p.llgrStale {
			hasFresh = true
			break
		}
	}
	all := make([]keyed, 0, len(paths))
	for k, p := range paths {
		if hasFresh && p.llgrStale {
			continue
		}
		all = append(all, keyed{k, p})
	}
	slices.SortFunc(all, func(a, b keyed) int { return compareVPNPaths(a.key, a.p, b.key, b.p) })
	out := make([]*vpnPath, 0, len(all))
	for _, k := range all {
		out = append(out, k.p)
	}
	out = slices.CompactFunc(out, func(a, b *vpnPath) bool { return a.sid == b.sid })
	if len(out) > bpf.EcmpMaxPaths {
		out = out[:bpf.EcmpMaxPaths]
	}
	return out
}

// compareVPNPaths is the order the members are picked in (selectVPNMembers)
// and the order in which a destination keeps its paths at maxPathsPerDest. SID
// orders the paths, but SortFunc is not stable and two paths can share a SID,
// so the key breaks the tie. Without it the survivor of the dedupe would
// depend on map iteration order -- and since the paths sharing a SID can carry
// different colors, the programmed policy id would flip between reconciles
// and defeat the unchanged-set skip.
func compareVPNPaths(ka vpnPathKey, a *vpnPath, kb vpnPathKey, b *vpnPath) int {
	if a.llgrStale != b.llgrStale {
		if !a.llgrStale {
			return -1
		}
		return 1
	}
	if c := cmp.Compare(a.sid, b.sid); c != 0 {
		return c
	}
	if c := cmp.Compare(ka.origin, kb.origin); c != 0 {
		return c
	}
	if c := cmp.Compare(ka.rd, kb.rd); c != 0 {
		return c
	}
	if c := cmp.Compare(ka.etag, kb.etag); c != 0 {
		return c
	}
	if c := cmp.Compare(ka.mac, kb.mac); c != 0 {
		return c
	}
	if c := cmp.Compare(ka.source.Peer.String(), kb.source.Peer.String()); c != 0 {
		return c
	}
	return cmp.Compare(ka.source.PathID, kb.source.PathID)
}

// memberFingerprint renders the programmed member set so an unchanged
// reconcile can be skipped. The steering target is part of it: a path whose
// color changed keeps its SID but must be rewritten with a new policy id.
func memberFingerprint(ms []*vpnPath) []string {
	out := make([]string, len(ms))
	for i, m := range ms {
		target := m.sid
		if m.steer != nil {
			target = fmt.Sprintf("%s@%d/%s", m.sid, m.steer.color, m.steer.endpoint)
		}
		out[i] = fmt.Sprintf("%s>%s;r=%t;fold=%d/%d", target, m.nh, m.reduced, m.foldKind, m.foldSlots)
	}
	return out
}
