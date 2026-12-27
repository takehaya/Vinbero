package cplane

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"

	gp "github.com/osrg/gobgp/v4/pkg/packet/bgp"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	"github.com/takehaya/vinbero/pkg/headend"
	sdk "github.com/takehaya/vinbero/sdk/go/cplane"
	"github.com/takehaya/vinbero/sdk/go/cplane/gobgppath"
	"go.uber.org/zap"
)

func compositionCount(m *v1.PluginApplyChunk) int {
	return len(m.ForwardingHeadends) + len(m.MupUplinks) + len(m.EvpnForwards) + len(m.BgpAdvertisements)
}
func (p *PluginOps) outputContext(name string) (*inputContext, error) {
	if p.policy != nil {
		for i := range p.policy.contexts {
			c := &p.policy.contexts[i]
			if c.spec.Name == name {
				return c, nil
			}
		}
	}
	return nil, fmt.Errorf("ungranted output context %q", name)
}
func contextFamily(c *inputContext, family string) bool {
	for _, f := range c.families {
		if f == family {
			return true
		}
	}
	return false
}
func outputAddress(raw string) (netip.Addr, error) {
	a, e := netip.ParseAddr(raw)
	if e != nil || !a.Is6() || a.Is4In6() || !a.IsGlobalUnicast() || a.Zone() != "" {
		return a, fmt.Errorf("usable IPv6 address required: %q", raw)
	}
	return a, nil
}
func outputEntry(segments []string, source string, mode uint8) (bpf.HeadendEntry, error) {
	var e bpf.HeadendEntry
	if len(segments) == 0 || len(segments) > bpf.MaxSegments {
		return e, fmt.Errorf("invalid segment count")
	}
	src, err := outputAddress(source)
	if err != nil {
		return e, err
	}
	e.SrcAddr = src.As16()
	e.Mode = mode
	e.NumSegments = uint8(len(segments))
	for i, raw := range segments {
		a, err := outputSegment(i, raw)
		if err != nil {
			return e, err
		}
		e.Segments[i] = a.As16()
	}
	e.DstAddr = e.Segments[0]
	return e, nil
}

// outputSegment parses segment i of an output's list. The first is the
// outer destination and must be a usable address (outputAddress); a later
// one may be a packed REPLACE-C-SID container (bpf.IsSRv6Segment).
func outputSegment(i int, raw string) (netip.Addr, error) {
	if i == 0 {
		return outputAddress(raw)
	}
	a, e := netip.ParseAddr(raw)
	if e != nil || !bpf.IsSRv6Segment(i, a) {
		return a, fmt.Errorf("IPv6 address or packed C-SID container required: %q", raw)
	}
	return a, nil
}

type compositionDesired struct {
	// Opted-in MUP sets check the combined quota after normalization,
	// when the host can distinguish a refusal from a malformed set.
	pruneMUP     bool
	serviceCount int
	// v4 and v6 carry the VRF id their names resolved to when the
	// composition was normalized.
	v4, v6  []declaredHeadend
	uplinks []uplinkDesired
	peers   []peerDesired
	routes  []AdvertisedRoute
}

func (p *PluginOps) normalizeForwardingHeadend(h *v1.PluginForwardingHeadend, out *compositionDesired) error {
	if h == nil || h.Entry == nil || !p.caps.Has(wasm.CapHeadend) {
		return fmt.Errorf("headend capability and entry required")
	}
	if _, err := p.outputContext(h.Context); err != nil {
		return err
	}
	prefix, err := netip.ParsePrefix(h.Entry.TriggerPrefix)
	if err != nil {
		return err
	}
	af := AFv4
	if prefix.Addr().Is6() {
		af = AFv6
	}
	d, err := decodeHeadend(h.Entry, af, netip.Addr{})
	if err != nil {
		return err
	}
	if err = p.guard.checkHeadendIn(af, d.VRFName, d.TriggerPrefix, d.Entry.Mode); err != nil {
		return err
	}
	if err = d.paths.checkProbes(p.guard.scope); err != nil {
		return err
	}
	if len(h.Entry.Paths) > 0 {
		for _, path := range h.Entry.Paths {
			if _, err = outputAddress(path.SrcAddr); err != nil {
				return err
			}
		}
	} else {
		if _, err = outputAddress(h.Entry.SrcAddr); err != nil {
			return err
		}
		for i, seg := range h.Entry.Segments {
			if _, err = outputSegment(i, seg); err != nil {
				return err
			}
		}
	}
	// Retain the decoded paths for the commit's quota even if a VRF
	// is missing. Only resolved declarations can reach a write.
	resolved, err := resolveDeclared(p.vrfs, []declaredHeadend{d})
	if err == nil {
		d.HeadendDesired = resolved[0]
	}
	if af == AFv4 {
		out.v4 = append(out.v4, d)
	} else {
		out.v6 = append(out.v6, d)
	}
	return err
}

func teidAllowed(teid, bits uint32, scopes []teidScope) bool {
	for _, g := range scopes {
		gm := ^uint32(0) << (32 - g.bits)
		if uint32(g.bits) <= bits && teid&gm == g.value {
			return true
		}
	}
	return false
}

func endpointAllowed(endpoint netip.Addr, scopes []netip.Prefix) bool {
	for _, g := range scopes {
		if g.Contains(endpoint) {
			return true
		}
	}
	return false
}

func (p *PluginOps) normalizeMupUplink(u *v1.PluginMupUplink) (uplinkDesired, error) {
	if u == nil || !p.caps.Has(wasm.CapMUP) || !p.caps.Has(wasm.CapHeadend) {
		return uplinkDesired{}, fmt.Errorf("MUP uplink requires mup and headend capabilities")
	}
	c, err := p.outputContext(u.Context)
	if err != nil {
		return uplinkDesired{}, err
	}
	if !containsUint32(c.spec.DelegateMupTypes, 4) {
		return uplinkDesired{}, fmt.Errorf("ST2 input was not delegated")
	}
	endpoint, err := netip.ParseAddr(u.Endpoint)
	if err != nil || !endpoint.Is4() || !endpoint.IsGlobalUnicast() {
		return uplinkDesired{}, fmt.Errorf("GTP4 endpoint required")
	}
	if !endpointAllowed(endpoint, c.endpoints) {
		return uplinkDesired{}, fmt.Errorf("MUP endpoint outside grant")
	}
	if u.TeidBits > 32 {
		return uplinkDesired{}, fmt.Errorf("invalid TEID prefix length")
	}
	mask := ^uint32(0) << (32 - u.TeidBits)
	teid := u.Teid & mask
	if !teidAllowed(teid, u.TeidBits, c.teids) {
		return uplinkDesired{}, fmt.Errorf("TEID outside grant")
	}
	if err = p.guard.checkUplinkGate(endpoint); err != nil {
		return uplinkDesired{}, err
	}
	if p.resolveMUPInstance == nil {
		return uplinkDesired{}, fmt.Errorf("MUP instance resolver unavailable")
	}
	instance, err := p.resolveMUPInstance(c.spec.MupVrf)
	if err != nil {
		return uplinkDesired{}, err
	}
	e, err := outputEntry(u.Segments, u.SrcAddr, uint8(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS))
	if err != nil {
		return uplinkDesired{}, err
	}
	e.ArgsOffset = bpf.MupArgsOffsetNone
	return uplinkDesired{instance: instance, endpoint: endpoint.String(), teid: teid, bits: uint8(u.TeidBits), entry: e}, nil
}

// checkUplinkGate refuses a MUP uplink whose endpoint's gate, the headend
// entry in front of it, is outside the scope.
func (g *Guard) checkUplinkGate(endpoint netip.Addr) error {
	return g.checkHeadend(AFv4, netip.PrefixFrom(endpoint, 32).String(), uint8(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_M_GTP4_D_TEID))
}

func (p *PluginOps) normalizeEvpnForward(v *v1.PluginEvpnForward) (peerDesired, error) {
	if v == nil || !p.caps.Has(wasm.CapEVPN) {
		return peerDesired{}, fmt.Errorf("EVPN capability required")
	}
	c, err := p.outputContext(v.Context)
	if err != nil {
		return peerDesired{}, err
	}
	if !c.spec.DelegateEvpn || c.spec.BridgeDomain == 0 || c.spec.BridgeDomain > 65535 {
		return peerDesired{}, fmt.Errorf("EVPN bridge domain not delegated")
	}
	e, err := outputEntry(v.Segments, v.SrcAddr, uint8(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2))
	if err != nil {
		return peerDesired{}, err
	}
	e.BdId = uint16(c.spec.BridgeDomain)
	if !v.Flood {
		e.Flags |= bpf.HeadendFlagFloodExclude
	}
	remote, err := outputAddress(v.RemoteSrc)
	if err != nil {
		return peerDesired{}, err
	}
	d := peerDesired{bd: e.BdId, entry: e, remote: remote.As16()}
	if v.Mac != "" {
		mac, err := net.ParseMAC(v.Mac)
		if err != nil || len(mac) != 6 || mac[0]&1 != 0 || bytes.Equal(mac, make([]byte, 6)) {
			return peerDesired{}, fmt.Errorf("unicast MAC required")
		}
		d.macs = []net.HardwareAddr{mac}
	} else if !v.Flood {
		return peerDesired{}, fmt.Errorf("EVPN output requires MAC or flood")
	}
	return d, nil
}

func validateEVPNPeerConflicts(evpnPeers []peerDesired) (peerCount, macCount int, err error) {
	macs := map[string]string{}
	reverse := map[string]string{}
	peers := map[string]peerDesired{}
	for _, v := range evpnPeers {
		if len(v.macs) > 0 {
			key := fmt.Sprintf("%d/%x", v.bd, v.remote)
			if old, ok := reverse[key]; ok && old != v.key() {
				return 0, 0, fmt.Errorf("ambiguous EVPN unicast reverse peer")
			}
			reverse[key] = v.key()
		}
		if old, ok := peers[v.key()]; ok && old.entry.SrcAddr != v.entry.SrcAddr {
			return 0, 0, fmt.Errorf("ambiguous EVPN source")
		}
		peers[v.key()] = v
		for _, mac := range v.macs {
			k := fmt.Sprintf("%d/%s", v.bd, mac)
			if old, ok := macs[k]; ok && old != v.key() {
				return 0, 0, fmt.Errorf("ambiguous EVPN MAC")
			}
			macs[k] = v.key()
		}
	}
	return len(peers), len(macs), nil
}

func (p *PluginOps) validateCompositionConflicts(out *compositionDesired) error {
	keys := map[bpf.HeadendID]bpf.HeadendEntry{}
	for _, set := range [][]declaredHeadend{out.v4, out.v6} {
		for _, h := range set {
			if old, ok := keys[h.ID()]; ok && old != *h.Entry {
				return fmt.Errorf("ambiguous headend trigger")
			}
			keys[h.ID()] = *h.Entry
		}
	}
	us := map[string]bpf.HeadendEntry{}
	for _, u := range out.uplinks {
		if _, ok := keys[bpf.HeadendID{VRF: u.gate().vrf, Prefix: u.endpoint + "/32"}]; ok {
			return fmt.Errorf("headend trigger conflicts with MUP gate")
		}
		if old, ok := us[u.key()]; ok && old != u.entry {
			return fmt.Errorf("ambiguous MUP key")
		}
		us[u.key()] = u.entry
	}
	peerCount, macCount, err := validateEVPNPeerConflicts(out.peers)
	if err != nil {
		return err
	}
	out.serviceCount = len(us) + peerCount + macCount
	if !out.pruneMUP && len(out.v4)+len(out.v6)+len(us)+peerCount+macCount > p.quotas.MaxHeadendEntries && p.quotas.MaxHeadendEntries >= 0 {
		return fmt.Errorf("forwarding quota exceeded")
	}
	return nil
}

func (p *PluginOps) normalizeBgpAdvertisement(a *v1.PluginBgpAdvertisement) (AdvertisedRoute, error) {
	if a == nil || !p.caps.Has(wasm.CapAdvertise) || p.advertise == nil {
		return AdvertisedRoute{}, fmt.Errorf("advertise capability unavailable")
	}
	c, err := p.outputContext(a.Context)
	if err != nil {
		return AdvertisedRoute{}, err
	}
	if p.advertise.advertiserFor(p.owner) == nil {
		return AdvertisedRoute{}, fmt.Errorf("advertiser unavailable")
	}
	r, err := decodeRawAdvertisement(a)
	if err != nil {
		return AdvertisedRoute{}, err
	}
	if !contextFamily(c, string(r.Family)) {
		return AdvertisedRoute{}, fmt.Errorf("advertised family outside context")
	}
	return normalizeAdvertised(r)
}

func (p *PluginOps) normalizeForwarding(m *v1.PluginApplyChunk) (compositionDesired, error) {
	var out compositionDesired
	if m == nil || m.DesiredRevision == 0 {
		return out, fmt.Errorf("nonzero desired revision required")
	}
	if compositionCount(m) > p.entryLimit(v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION) {
		return out, fmt.Errorf("composition entry limit exceeded")
	}
	for _, h := range m.ForwardingHeadends {
		if err := p.normalizeForwardingHeadend(h, &out); err != nil {
			return out, err
		}
	}
	for _, u := range m.MupUplinks {
		d, err := p.normalizeMupUplink(u)
		if err != nil {
			return out, err
		}
		out.uplinks = append(out.uplinks, d)
	}
	for _, v := range m.EvpnForwards {
		d, err := p.normalizeEvpnForward(v)
		if err != nil {
			return out, err
		}
		out.peers = append(out.peers, d)
	}
	out.pruneMUP = m.PruneMupOnRefusal && len(m.EvpnForwards)+len(m.BgpAdvertisements) == 0
	if err := p.validateCompositionConflicts(&out); err != nil {
		return out, err
	}
	return out, nil
}
func (p *PluginOps) normalizeComposition(m *v1.PluginApplyChunk) (compositionDesired, error) {
	out, err := p.normalizeForwarding(m)
	if err != nil {
		return out, err
	}
	for _, a := range m.BgpAdvertisements {
		r, err := p.normalizeBgpAdvertisement(a)
		if err != nil {
			return out, err
		}
		out.routes = append(out.routes, r)
	}
	if len(out.routes) > p.quotas.MaxAdvertisedRoutes && p.quotas.MaxAdvertisedRoutes >= 0 {
		return out, fmt.Errorf("advertisement quota exceeded")
	}
	if err := p.checkAdvertiseDeclLocked(out.routes, true); err != nil {
		return out, err
	}
	return out, nil
}

// applyComposedHeadends writes the composition's headend sets, as the
// plugin's group "", in place of what the host kept of the composition of the
// instance this one replaced (outputs_kept.go).
func (p *PluginOps) compositionGroups(d compositionDesired, named map[string]bool) []groupDeclared {
	groups := []groupDeclared{{v4: d.v4, v6: d.v6}}
	for _, key := range p.groups.heldFor(v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION) {
		if !named[key] {
			groups = append(groups, groupDeclared{key: key, removal: true})
		}
	}
	return groups
}

func (p *PluginOps) applyComposedHeadends(goal *forwardingGoal) error {
	named := p.pendingClaimsLocked()
	groups := p.compositionGroups(goal.desired, named)
	if named != nil {
		groups[0].nameClaims(named)
	}
	return p.applyProtectingLocked(groups, named)
}

// Warn once per changed composition, even if many MACs use the same peer.
// A ten-segment flood peer can still receive copies in tc mode.
func (p *PluginOps) warnEVPNHeadroom(peers []peerDesired) {
	for i := range peers {
		e := &peers[i].entry
		limit := bpf.MaxHeadendSegments(uint32(e.Mode))
		if int(e.NumSegments) <= limit {
			continue
		}
		p.logger.Warn("EVPN output exceeds H.Encaps.L2 headroom in XDP: unicast and XDP flood copies can be dropped. This limit does not apply to tc flooding",
			zap.Uint16("bd_id", e.BdId), zap.String("remote_src", netip.AddrFrom16(peers[i].remote).String()),
			zap.Int("evpn_forward_index", i), zap.Bool("output_flood", e.Flags&bpf.HeadendFlagFloodExclude == 0),
			zap.Int("segments", int(e.NumSegments)), zap.Int("limit", limit))
		return
	}
}

func decodeAdvertisementNLRI(nlri gp.NLRI, w *v1.PluginBGPPath, r *AdvertisedRoute) error {
	if op, ok := nlri.(*gp.PluginOpaqueNLRI); ok {
		spec, found := bgp.LookupOpaqueFamilyCode(uint16(w.Afi), uint8(w.Safi))
		if !found {
			return fmt.Errorf("unregistered opaque advertisement family %d/%d", w.Afi, w.Safi)
		}
		if spec.HasRD {
			if spec.RDOffset+8 > len(w.Nlri) || !bytes.Equal(w.Nlri[spec.RDOffset:spec.RDOffset+8], make([]byte, 8)) {
				return fmt.Errorf("opaque output requires zero RD placeholder")
			}
		}
		r.Family = spec.Name
		r.OpaqueNLRI = append([]byte(nil), w.Nlri...)
		r.OpaqueRouteKey = hex.EncodeToString(op.RouteKey())
		return nil
	}
	prefix, ok := nativePrefix(nlri)
	if !ok {
		return fmt.Errorf("unsupported advertisement NLRI")
	}
	r.Prefix = prefix.Masked().String()
	fam, err := decodeAdvertisementFamily(nlri, prefix, w)
	if err != nil {
		return err
	}
	r.Family = fam
	return nil
}

func decodeAdvertisementFamily(nlri gp.NLRI, prefix netip.Prefix, w *v1.PluginBGPPath) (bgp.Family, error) {
	switch n := nlri.(type) {
	case *gp.LabeledVPNIPAddrPrefix:
		if w.Safi != 128 || (w.Afi != 1 && w.Afi != 2) {
			return "", fmt.Errorf("unsupported VPN family")
		}
		rd, err := n.RD.Serialize()
		if err != nil || !bytes.Equal(rd, make([]byte, 8)) || len(n.Labels.Labels) != 1 || n.Labels.Labels[0] != 0 {
			return "", fmt.Errorf("VPN output requires zero RD and label placeholders")
		}
		if prefix.Addr().Is4() {
			return bgp.FamilyVPNv4, nil
		}
		return bgp.FamilyVPNv6, nil
	case *gp.IPAddrPrefix:
		if w.Afi != 2 || w.Safi != 1 {
			return "", fmt.Errorf("unsupported unicast family")
		}
		if !prefix.Addr().Is6() {
			return "", fmt.Errorf("only IPv6 unicast output supported")
		}
		return bgp.FamilyIPv6Unicast, nil
	default:
		return "", fmt.Errorf("unsupported advertisement family")
	}
}

func validatePrefixSIDAttribute(x *gp.PathAttributePrefixSID, family bgp.Family, r *AdvertisedRoute) error {
	if byte(x.Flags)&^byte(0x10) != 0xc0 {
		return fmt.Errorf("unsupported Prefix-SID flags")
	}
	if family == bgp.FamilyIPv6Unicast || len(x.TLVs) != 1 {
		return fmt.Errorf("unsupported Prefix-SID shape")
	}
	svc, ok := x.TLVs[0].(*gp.SRv6ServiceTLV)
	if !ok || svc.Type != gp.TLVTypeSRv6L3Service || len(svc.SubTLVs) != 1 {
		return fmt.Errorf("single L3 service required")
	}
	info, ok := svc.SubTLVs[0].(*gp.SRv6InformationSubTLV)
	if !ok {
		return fmt.Errorf("single SID information required")
	}
	// AdvertisedRoute has no field for the SID Flags, and
	// gobgppath.ReadServiceSID ignores them as a receiver does (RFC 9252
	// Sec. 3.1), so a flagged SID is refused here rather than advertised
	// without its flags.
	if info.Flags != 0 {
		return fmt.Errorf("unsupported SID flags")
	}
	return extractPrefixSIDSubSubTLVs(info.SubSubTLVs, r)
}

func extractPrefixSIDSubSubTLVs(subSubs []gp.PrefixSIDTLVInterface, r *AdvertisedRoute) error {
	seenCustom := make(map[uint8]struct{})
	seenStructure := false
	for i, ss := range subSubs {
		switch sub := ss.(type) {
		case *gp.SRv6SIDStructureSubSubTLV:
			if seenStructure || i != 0 {
				return fmt.Errorf("SID Structure Sub-Sub-TLV must appear at most once and precede custom Sub-Sub-TLVs")
			}
			seenStructure = true
		case *gp.PrefixSIDUnknownTLV:
			entry := bgp.PrefixSIDSubSubTLV{
				Type:  uint8(sub.Type),
				Value: append([]byte(nil), sub.Value...),
			}
			if err := bgp.ValidatePrefixSIDSubSubTLV(entry); err != nil {
				return err
			}
			if _, dup := seenCustom[entry.Type]; dup {
				return fmt.Errorf("duplicate Prefix-SID Sub-Sub-TLV type %d", entry.Type)
			}
			seenCustom[entry.Type] = struct{}{}
			if len(seenCustom) > bgp.MaxPrefixSIDSubSubTLVs {
				return fmt.Errorf("Prefix-SID Sub-Sub-TLV count exceeds limit %d", bgp.MaxPrefixSIDSubSubTLVs)
			}
			r.PrefixSIDSubSubTLVs = append(r.PrefixSIDSubSubTLVs, entry)
		default:
			return fmt.Errorf("unsupported SID sub-TLV")
		}
	}
	return nil
}

func validateLargeCommunitiesAttribute(x *gp.PathAttributeLargeCommunities, r *AdvertisedRoute) error {
	if byte(x.Flags)&^byte(0x10) != 0xc0 {
		return fmt.Errorf("unsupported LARGE_COMMUNITIES flags")
	}
	if len(x.Values) == 0 || len(x.Values) > bgp.MaxLargeCommunities {
		return fmt.Errorf("LARGE_COMMUNITIES count %d must be in [1,%d]", len(x.Values), bgp.MaxLargeCommunities)
	}
	seen := make(map[bgp.LargeCommunity]struct{}, len(x.Values))
	for _, v := range x.Values {
		if v == nil {
			return fmt.Errorf("nil large community entry")
		}
		lc := bgp.LargeCommunity{GlobalAdmin: v.ASN, LocalData1: v.LocalData1, LocalData2: v.LocalData2}
		if _, dup := seen[lc]; dup {
			return fmt.Errorf("duplicate large community %s", lc)
		}
		seen[lc] = struct{}{}
		r.LargeCommunities = append(r.LargeCommunities, lc)
	}
	return nil
}

func validateAdvertisementAttribute(attr gp.PathAttributeInterface, raw []byte, w *v1.PluginBGPPath, r *AdvertisedRoute) error {
	encoded, err := attr.Serialize()
	if err != nil || !bytes.Equal(encoded, raw) {
		return fmt.Errorf("non-reproducible output attribute")
	}
	switch x := attr.(type) {
	case *gp.PathAttributeOrigin:
		if byte(x.Flags)&^byte(0x10) != 0x40 {
			return fmt.Errorf("unsupported ORIGIN flags")
		}
		if x.Value != 0 {
			return fmt.Errorf("only IGP origin supported")
		}
	case *gp.PathAttributeMpReachNLRI:
		if byte(x.Flags)&^byte(0x10) != 0x80 {
			return fmt.Errorf("unsupported MP_REACH flags")
		}
		if len(x.Value) != 1 || x.Value[0].ID != 0 || x.LinkLocalNexthop.IsValid() || x.AFI != uint16(w.Afi) || x.SAFI != uint8(w.Safi) {
			return fmt.Errorf("single matching MP_REACH required")
		}
		nlri, err := x.Value[0].NLRI.Serialize()
		if err != nil || !bytes.Equal(nlri, w.Nlri) {
			return fmt.Errorf("MP_REACH NLRI mismatch")
		}
		r.NextHop = x.Nexthop.String()
	case *gp.PathAttributePrefixSID:
		return validatePrefixSIDAttribute(x, r.Family, r)
	case *gp.PathAttributeLargeCommunities:
		return validateLargeCommunitiesAttribute(x, r)
	default:
		return fmt.Errorf("unsupported output attribute %d", attr.GetType())
	}
	return nil
}

// decodeRawAdvertisement accepts the documented single-service SRv6 profile.
// Attributes that the host cannot reproduce are refused, never discarded.
func decodeRawAdvertisement(a *v1.PluginBgpAdvertisement) (AdvertisedRoute, error) {
	var r AdvertisedRoute
	r.VRF = a.Vrf
	w := a.Path
	if w == nil || w.Afi > 65535 || w.Safi > 255 {
		return r, fmt.Errorf("invalid advertised packet")
	}
	packet := &sdk.BGPPath{Codec: w.Codec, AFI: uint16(w.Afi), SAFI: uint8(w.Safi), NLRI: w.Nlri, Attributes: w.Attributes}
	path, err := gobgppath.DecodePacket(packet)
	if err != nil {
		return r, err
	}
	if err := decodeAdvertisementNLRI(path.NLRI, w, &r); err != nil {
		return r, err
	}
	seen := map[gp.BGPAttrType]bool{}
	for i, attr := range path.Attributes {
		if seen[attr.GetType()] {
			return r, fmt.Errorf("duplicate output attribute")
		}
		seen[attr.GetType()] = true
		if err := validateAdvertisementAttribute(attr, w.Attributes[i], w, &r); err != nil {
			return r, err
		}
	}
	if !seen[gp.BGP_ATTR_TYPE_ORIGIN] || !seen[gp.BGP_ATTR_TYPE_MP_REACH_NLRI] {
		return r, fmt.Errorf("origin and MP_REACH required")
	}
	if r.Family != bgp.FamilyIPv6Unicast {
		sid, err := gobgppath.ReadServiceSID(path.Attributes, gp.TLVTypeSRv6L3Service)
		if err != nil {
			return r, err
		}
		r.SRv6SID = sid.Address.String()
		r.EndpointBehavior = sid.Behavior
		s := sid.Structure
		r.SIDStructure = bgp.SIDStructure{LocatorBlockLen: s.LocatorBlock, LocatorNodeLen: s.LocatorNode, FunctionLen: s.Function, ArgumentLen: s.Argument}
		if sid.Behavior == 0 || (sid.HasStructure && r.SIDStructure.IsZero()) {
			return r, fmt.Errorf("unsupported unspecified SID behavior or zero structure")
		}
	}
	return r, nil
}

func (p *PluginOps) OutputState() (uint64, uint64, string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	failure := p.outputFailure
	for _, part := range []string{p.groupFailure, p.groupStateLocked()} {
		if part == "" {
			continue
		}
		if failure != "" {
			failure += "; "
		}
		failure += "groups: " + part
	}
	return p.desiredRevision, p.appliedRevision, failure
}

// payRebuildWithdrawLocked repeats a withdrawal of every route of the owner
// that failed (withdrawalOwed): a composition rebuild's, or one by an
// instance of the plugin before this one. Called with applyMu held.
func (p *PluginOps) payRebuildWithdrawLocked() error {
	if !p.withdrawalOwed() {
		return nil
	}
	return p.withdrawOwnerLocked(context.Background())
}

// withdrawalOwed reports whether a withdrawal of every route of the owner
// failed and is owed (AdvertiseSet.WithdrawalOwed). It is the owner's, so an
// instance of the plugin owes what one before it failed to withdraw.
func (p *PluginOps) withdrawalOwed() bool {
	return p.advertise != nil && p.advertise.WithdrawalOwed(p.owner)
}

// pendingClaimsLocked protects groups committed during replay but still
// waiting for Publish to finish applying the staged compositions. Resolve
// names before holding the VRFs of the composition. The caller holds applyMu.
func (p *PluginOps) pendingClaimsLocked() map[string]bool {
	if !p.groups.keepsAny() {
		return nil
	}
	named := map[string]bool{}
	for _, pg := range p.pendingGroupsLocked() {
		p.nameHeldGroups(pg.g, named)
	}
	return named
}

// applyServicesLocked also handles a full headend map while adding a
// MUP gate. The service map lock is released before making room.
func (p *PluginOps) applyServicesLocked(d compositionDesired) error {
	apply := func() error { return p.services.apply(p.owner, d.uplinks, d.peers) }
	err := apply()
	var full *headend.MapFullError
	if !errors.As(err, &full) {
		return err
	}
	remove := p.keptBesides(full, p.pendingClaimsLocked())
	if len(remove) == 0 {
		return err
	}
	defer p.retirePathsLocked()
	if err := p.replaceGroupsLocked(remove, nil); err != nil {
		return err
	}
	return apply()
}

// waitingCompositionLocked includes a rebuild of an applied revision and
// the interval when RetryPending has taken it out of the queue. The caller
// holds applyMu and mu.
func (p *PluginOps) waitingCompositionLocked() *applyTxn {
	kind := v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION
	for _, t := range []*applyTxn{p.pending[kind], p.retrying[kind]} {
		if t != nil && t.seq >= p.lastDesired[kind] && t.seq > p.lastApplied[kind] {
			return t
		}
	}
	if p.forwardPending.Load() {
		return p.forward.txn
	}
	return nil
}
