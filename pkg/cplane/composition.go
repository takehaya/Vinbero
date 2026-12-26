package cplane

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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
	for i, seg := range h.Entry.Segments {
		if _, err = outputSegment(i, seg); err != nil {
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

// applyComposedHeadends writes the composition's headend sets, as the
// plugin's group "", in place of what the host kept of the composition of the
// instance this one replaced (outputs_kept.go).
func (p *PluginOps) applyComposedHeadends(d compositionDesired) error {
	named := p.pendingClaimsLocked()
	groups := []groupDeclared{{v4: d.v4, v6: d.v6}}
	for _, key := range p.groups.heldFor(v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION) {
		if !named[key] {
			groups = append(groups, groupDeclared{key: key, removal: true})
		}
	}
	if named != nil {
		groups[0].nameClaims(named)
	}
	return p.applyProtectingLocked(groups, named)
}

// applyComposition orders dependents before their forwarding changes. Failure
// retains ownership and the latest desired set for a bounded retry.
//
// With routesSuperseded an ADVERTISE declaration committed after txn says what
// the plugin advertises, so the composition's own routes are not advertised:
// the caller re-derives that declaration once the rest is applied.
func (p *PluginOps) applyComposition(txn *applyTxn, routesSuperseded bool) error {
	if err := p.payRebuildWithdrawLocked(); err != nil {
		return err
	}
	// The input can be lost while the withdrawal runs (markInputLost takes
	// only p.mu).
	if p.isStale(txn) {
		return errStaleAfterWithdrawal
	}
	m := txn.composition
	d, err := p.normalizeComposition(m)
	if err != nil {
		return err
	}
	hash, err := compositionDigest(m, d)
	if err != nil {
		return err
	}
	// A declaration of a replay begun after the restart was decided is the
	// last that takes restored EVPN entries over: the rest go once it is
	// applied.
	p.mu.Lock()
	sweepRestored := p.restoredSweepDueLocked(txn.inputEpoch)
	p.mu.Unlock()
	// An ADVERTISE declaration committed since the composition was applied
	// is older than this one, which takes the routes back.
	if p.compositionValid && hash == p.compositionHash && !(p.advertiseDeclHeld && p.advertiseDeclSeq < txn.seq) {
		if sweepRestored && p.services.holdsRestoredEVPN(p.owner) {
			return p.sweepRestoredEVPNLocked()
		}
		return nil
	}
	p.compositionValid = false
	if p.advertise != nil {
		if err = p.withdrawAllLocked(context.Background()); err != nil {
			return err
		}
		if p.isStale(txn) {
			return errStaleAfterWithdrawal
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
		err = p.applyServicesLocked(d)
		if sweepRestored && p.services.holdsRestoredEVPN(p.owner) {
			// The prune above handed the entries this declaration names to
			// it, whether or not all of them could be written.
			err = errors.Join(err, p.sweepRestoredEVPNLocked())
		}
		if err != nil {
			return err
		}
	}
	if len(d.routes) > 0 && !routesSuperseded {
		if _, err = p.advertise.Apply(context.Background(), p.owner, d.routes, p.quotas.MaxAdvertisedRoutes); err != nil {
			return err
		}
	}
	p.keptServices = nil
	p.compositionHash = hash
	p.compositionValid = true
	p.warnEVPNHeadroom(d.peers)
	return nil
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

// A binding edit can change host-derived IDs and attributes without a guest
// revision. Withdraw dependents and reconcile the latest declaration again.
func (p *PluginOps) reconcileComposition(ctx context.Context) (int, error) {
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	p.mu.Lock()
	follows := p.bindingsFollowedLocked()
	p.mu.Unlock()
	if !follows {
		return 0, nil
	}
	_, err := p.reconcileCompositionLocked(ctx, unreadyRebuilds)
	return 0, err
}

// unreadyMode is what reconcileCompositionLocked does when the input is not
// ready, as during a replay.
type unreadyMode int

const (
	// unreadyRebuilds withdraws every route and applies nothing again.
	unreadyRebuilds unreadyMode = iota
	// unreadyDefers leaves the routes as they are and the binding edit
	// owed to the replay's publication (see ReconcileAdvertised).
	unreadyDefers
	// unreadySkips leaves the routes as they are and returns
	// errInputNotReady, owing nothing: for a caller that is not a binding
	// edit (DrainLocalSIDs).
	unreadySkips
)

// errInputNotReady: the input is not ready, so a composition was not rebuilt
// (unreadySkips).
var errInputNotReady = errors.New("composition: the input is not ready")

// reconcileCompositionLocked is reconcileComposition for a caller that holds
// applyMu and has seen the generation follow bindings. The withdrawal and the
// re-application run under one hold of it, so no declaration lands between
// them. It reports whether it rebuilt the composition, which then also put
// back a later ADVERTISE declaration (restoreNewerAdvertiseLocked). An input
// that is not ready is handled as unready says.
func (p *PluginOps) reconcileCompositionLocked(ctx context.Context, unready unreadyMode) (bool, error) {
	p.mu.Lock()
	txn := p.latestComposition
	ready := p.inputReady && p.inputFault == ""
	if !ready && unready == unreadyDefers {
		p.bindingReconcileOwed = true
	}
	fullyApplied := p.outputFailure == "" && !p.inputCleanupPending &&
		p.appliedRevision == p.desiredRevision && len(p.pending) == 0
	p.mu.Unlock()
	switch {
	case !ready && unready == unreadyDefers:
		return true, nil
	case !ready && unready == unreadySkips:
		return false, errInputNotReady
	}
	// A notification may concern another VRF. Revalidate first and preserve
	// the complete applied set only if its host-derived values still match.
	if p.compositionValid && txn != nil && ready && fullyApplied {
		if desired, err := p.normalizeComposition(txn.composition); err == nil {
			if digest, err := compositionDigest(txn.composition, desired); err == nil && digest == p.compositionHash {
				return false, nil
			}
		}
	}
	saved := p.advertiseDeclStateLocked()
	applied, deferred, err := p.withdrawAndReapplyLocked(ctx, txn, ready, unready, saved)
	switch {
	case deferred && unready == unreadySkips:
		return false, errInputNotReady
	case deferred:
		return true, nil
	}
	ready = p.readyAfterWithdrawalLocked(ready, unready != unreadySkips)
	superseded := saved.newerThan(p.compositionSeq(txn))
	switch {
	case ready && superseded && applied:
		// The re-application put the later declaration back.
	case ready && superseded:
		// Reported, and retried (reconcileBindingAdvertisedLocked).
		_, rerr := p.restoreNewerAdvertiseLocked(saved, p.compositionSeq(txn))
		err = errors.Join(err, rerr)
	case p.declSupersededLocked() && !p.declAppliedOverLocked():
		// The composition that replaced the declaration was not applied,
		// and a replay can discard it; the declaration then decides the
		// routes again, so it is kept and its re-derivation owed
		// (reconcileBindingAdvertisedLocked).
		p.setAdvertiseReconcileOwed(true)
	default:
		// Everything was withdrawn, and nothing declared later puts
		// routes back.
		p.forgetAdvertiseDeclLocked()
	}
	return true, err
}

// withdrawAndReapplyLocked withdraws every route of the owner and applies txn
// again if it may be, reporting whether it tried. A failure of either step
// holds txn for retry, and a failed withdrawal is repeated first by the
// retry. A replay that began since the caller looked leaves the routes as
// they are, before anything is withdrawn (deferred), unless unready says to
// rebuild; with unreadyDefers it owes the edit too. Called with applyMu held.
func (p *PluginOps) withdrawAndReapplyLocked(ctx context.Context, txn *applyTxn, ready bool, unready unreadyMode, saved advertiseDeclState) (applied, deferred bool, err error) {
	reapply := txn != nil && ready && !p.isStale(txn)
	if txn != nil && ready && !reapply && p.replayBegunSinceLocked(unready) {
		return false, true, nil
	}
	p.compositionValid = false
	if p.advertise != nil {
		if err := p.advertise.WithdrawOwner(ctx, p.owner); err != nil {
			// Owed (withdrawalOwed): repeated by the retry of txn, or on
			// its own (retryRebuildWithdraw) when there is nothing to
			// apply.
			if reapply {
				p.holdForRetry(txn)
			}
			return false, false, err
		}
	}
	// The input can be lost while the withdrawal runs (markInputLost takes
	// only p.mu); a declaration of the lost input is not applied.
	if reapply && p.isStale(txn) {
		reapply = false
	}
	if !reapply {
		return false, false, nil
	}
	restoreErr, err := p.applyCompositionTxnWithLocked(txn, saved)
	if err != nil {
		p.holdForRetry(txn)
		return true, false, errors.Join(err, restoreErr)
	}
	// A retry an earlier rebuild of txn held is done. A later declaration
	// that could not be put back is retried on its own.
	p.dropPending(txn.kind, txn.seq)
	return true, false, restoreErr
}

// readyAfterWithdrawalLocked looks at the input again once a rebuild
// withdrew, as either move takes only p.mu. A replay that began meanwhile is
// owed the edit, and a later ADVERTISE declaration is still put back, as
// ADVERTISE routes follow an edit during a replay; an input lost meanwhile
// puts back nothing. Without owe (a drain, not a binding edit) nothing is
// owed. Called with applyMu held; it takes p.mu.
func (p *PluginOps) readyAfterWithdrawalLocked(ready, owe bool) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !ready || p.inputFault != "" {
		return false
	}
	if !p.inputReady && owe {
		p.bindingReconcileOwed = true
	}
	return true
}

// replayBegunSinceLocked reports whether the input stopped being ready, for a
// caller that does not rebuild then (unready); a binding edit's
// (unreadyDefers) is owed to the replay's publication (replayBegunLocked).
// Called with applyMu held; it takes p.mu.
func (p *PluginOps) replayBegunSinceLocked(unready unreadyMode) bool {
	switch unready {
	case unreadyDefers:
		return p.replayBegunLocked()
	case unreadySkips:
		p.mu.Lock()
		defer p.mu.Unlock()
		return !p.inputReady
	}
	return false
}

// replayBegunLocked reports whether the input stopped being ready, and owes
// the binding edit to the replay's publication if so. Called with applyMu
// held; it takes p.mu.
func (p *PluginOps) replayBegunLocked() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.inputReady {
		return false
	}
	p.bindingReconcileOwed = true
	return true
}

// errStaleAfterWithdrawal: the declaration being applied went stale while
// the owner's routes were withdrawn first, so the rest of it is not applied.
var errStaleAfterWithdrawal = errors.New("composition: the input changed while the plugin's routes were withdrawn")

// payRebuildWithdrawLocked repeats a withdrawal of every route of the owner
// that failed (withdrawalOwed): a composition rebuild's, or one by an
// instance of the plugin before this one. Called with applyMu held.
func (p *PluginOps) payRebuildWithdrawLocked() error {
	if !p.withdrawalOwed() {
		return nil
	}
	return p.advertise.WithdrawOwner(context.Background(), p.owner)
}

// withdrawalOwed reports whether a withdrawal of every route of the owner
// failed and is owed (AdvertiseSet.WithdrawalOwed). It is the owner's, so an
// instance of the plugin owes what one before it failed to withdraw.
func (p *PluginOps) withdrawalOwed() bool {
	return p.advertise != nil && p.advertise.WithdrawalOwed(p.owner)
}

// compositionSeq is the commit sequence of the newest composition: txn, or
// one applied after it.
func (p *PluginOps) compositionSeq(txn *applyTxn) uint64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	seq := p.lastApplied[v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION]
	if txn != nil && txn.seq > seq {
		seq = txn.seq
	}
	return seq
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
	if err := p.replaceGroupsLocked(remove, nil); err != nil {
		return err
	}
	return apply()
}

// waitingCompositionLocked includes a rebuild of an applied revision and
// the interval when RetryPending has taken it out of the queue. The caller
// holds applyMu and mu.
func (p *PluginOps) waitingCompositionLocked() *applyTxn {
	t := p.latestComposition
	if t != nil && (!p.compositionValid || t.seq > p.lastApplied[t.kind]) {
		return t
	}
	return nil
}
