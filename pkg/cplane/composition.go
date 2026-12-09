package cplane

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"

	gp "github.com/osrg/gobgp/v4/pkg/packet/bgp"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	sdk "github.com/takehaya/vinbero/sdk/go/cplane"
	"github.com/takehaya/vinbero/sdk/go/cplane/gobgppath"
	"google.golang.org/protobuf/proto"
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
		a, err := outputAddress(raw)
		if err != nil {
			return e, err
		}
		e.Segments[i] = a.As16()
	}
	e.DstAddr = e.Segments[0]
	return e, nil
}

type compositionDesired struct {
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
	trigger, e, err := DecodeHeadendEntry(h.Entry, af, netip.Addr{})
	if err != nil {
		return err
	}
	if _, err = outputAddress(h.Entry.SrcAddr); err != nil {
		return err
	}
	for _, seg := range h.Entry.Segments {
		if _, err = outputAddress(seg); err != nil {
			return err
		}
	}
	if err = p.guard.checkHeadendIn(af, h.Entry.Vrf, trigger, e.Mode); err != nil {
		return err
	}
	d := declaredHeadend{HeadendDesired: HeadendDesired{TriggerPrefix: trigger, Entry: e}, VRFName: h.Entry.Vrf}
	resolved, err := resolveDeclared(p.vrfs, []declaredHeadend{d})
	if err != nil {
		return err
	}
	d.HeadendDesired = resolved[0]
	if af == AFv4 {
		out.v4 = append(out.v4, d)
	} else {
		out.v6 = append(out.v6, d)
	}
	return nil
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
	gate := netip.PrefixFrom(endpoint, 32).String()
	if err = p.guard.checkHeadend(AFv4, gate, uint8(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_M_GTP4_D_TEID)); err != nil {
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
		e.FloodExclude = 1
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
	if len(out.v4)+len(out.v6)+len(us)+peerCount+macCount > p.quotas.MaxHeadendEntries && p.quotas.MaxHeadendEntries >= 0 {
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
	if r, err = p.guard.resolveAdvertised(r); err != nil {
		return AdvertisedRoute{}, err
	}
	if r, err = p.bindOwnedAdvertisementSID(r, true); err != nil {
		return AdvertisedRoute{}, err
	}
	if r, err = normalizeAdvertised(r); err != nil {
		return AdvertisedRoute{}, err
	}
	return p.advertise.canonicalize(r)
}

func (p *PluginOps) normalizeComposition(m *v1.PluginApplyChunk) (compositionDesired, error) {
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
	if err := p.validateCompositionConflicts(&out); err != nil {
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
	if err := p.guard.checkAdvertiseSet(out.routes); err != nil {
		return out, err
	}
	return out, nil
}

func compositionDigest(m *v1.PluginApplyChunk, d compositionDesired) (hash [32]byte, err error) {
	hashInput := proto.Clone(m).(*v1.PluginApplyChunk)
	hashInput.DesiredRevision = 0
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(hashInput)
	if err != nil {
		return hash, err
	}
	hasher := sha256.New()
	_, _ = hasher.Write(raw)
	for _, u := range d.uplinks {
		_, _ = fmt.Fprintf(hasher, "/instance=%d", u.instance)
	}
	// The VRF ids are derived from the declared names, as the instances are.
	for _, set := range [][]declaredHeadend{d.v4, d.v6} {
		for _, h := range set {
			if h.VRF != 0 {
				_, _ = fmt.Fprintf(hasher, "/vrf=%s=%d", h.TriggerPrefix, h.VRF)
			}
		}
	}
	derived, err := json.Marshal(d.routes)
	if err != nil {
		return hash, err
	}
	_, _ = hasher.Write(derived)
	copy(hash[:], hasher.Sum(nil))
	return hash, nil
}

// applyComposedHeadends writes the composition's headend sets. The VRFs
// they name are held against the start of their deletion only from the
// name lookup to this write, not across the BGP and service work around
// it. A name that resolves to another id than it did when the composition
// was normalized (its VRF was deleted and created again in between) fails
// the apply, and the retry normalizes again.
func (p *PluginOps) applyComposedHeadends(d compositionDesired) error {
	sets, release, err := holdDeclared(p.vrfs, d.v4, d.v6)
	if err != nil {
		return err
	}
	defer release()
	for i, set := range [][]declaredHeadend{d.v4, d.v6} {
		for j, h := range set {
			if sets[i][j].VRF != h.VRF {
				return fmt.Errorf("headend entry for %q: VRF %q changed while the composition was applied", h.TriggerPrefix, h.VRFName)
			}
		}
	}
	txn, err := p.groups.begin([]groupReplace{{v4: sets[0], v6: sets[1]}})
	if err != nil {
		return err
	}
	_, stamp, err := p.headend.ApplyDelta(p.owner, p.groups.stamp, txn.changes, p.quotas.MaxHeadendEntries, txn.full)
	if err != nil {
		p.groups.stamp = 0
		return err
	}
	txn.commit(stamp)
	return nil
}

// applyComposition orders dependents before their forwarding changes. Failure
// retains ownership and the latest desired set for a bounded retry.
func (p *PluginOps) applyComposition(txn *applyTxn) error {
	m := txn.composition
	d, err := p.normalizeComposition(m)
	if err != nil {
		return err
	}
	hash, err := compositionDigest(m, d)
	if err != nil {
		return err
	}
	if p.compositionValid && hash == p.compositionHash {
		return nil
	}
	p.compositionValid = false
	if p.advertise != nil {
		if err = p.advertise.WithdrawOwner(context.Background(), p.owner); err != nil {
			return err
		}
	}
	if p.services == nil && (len(d.uplinks) > 0 || len(d.peers) > 0) {
		return fmt.Errorf("service output unavailable")
	}
	if err = p.services.prune(p.owner, d.uplinks, d.peers); err != nil {
		return err
	}
	if err = p.applyComposedHeadends(d); err != nil {
		return err
	}
	if p.services != nil {
		if err = p.services.apply(p.owner, d.uplinks, d.peers); err != nil {
			return err
		}
	}
	if len(d.routes) > 0 {
		if _, err = p.advertise.Apply(context.Background(), p.owner, d.routes, p.quotas.MaxAdvertisedRoutes); err != nil {
			return err
		}
	}
	p.compositionHash = hash
	p.compositionValid = true
	return nil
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
	return p.desiredRevision, p.appliedRevision, p.outputFailure
}

// A binding edit can change host-derived IDs and attributes without a guest
// revision. Withdraw dependents and reconcile the latest declaration again.
func (p *PluginOps) reconcileComposition(ctx context.Context) (int, error) {
	p.applyMu.Lock()
	p.mu.Lock()
	retired := p.retired
	p.mu.Unlock()
	if retired {
		p.applyMu.Unlock()
		return 0, nil
	}
	p.mu.Lock()
	txn := p.latestComposition
	ready := p.inputReady && p.inputFault == ""
	fullyApplied := p.outputFailure == "" && !p.inputCleanupPending &&
		p.appliedRevision == p.desiredRevision && len(p.pending) == 0
	p.mu.Unlock()
	// A notification may concern another VRF. Revalidate first and preserve
	// the complete applied set only if its host-derived values still match.
	if p.compositionValid && txn != nil && ready && fullyApplied {
		if desired, err := p.normalizeComposition(txn.composition); err == nil {
			if digest, err := compositionDigest(txn.composition, desired); err == nil && digest == p.compositionHash {
				p.applyMu.Unlock()
				return 0, nil
			}
		}
	}
	p.compositionValid = false
	if p.advertise != nil {
		if err := p.advertise.WithdrawOwner(ctx, p.owner); err != nil {
			p.applyMu.Unlock()
			return 0, err
		}
	}
	p.applyMu.Unlock()
	if txn == nil || !ready {
		return 0, nil
	}
	if err := p.applyTransaction(txn); err != nil {
		p.holdForRetry(txn)
		return 0, err
	}
	return 0, nil
}
