package export

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"

	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/vpnid"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/evpn"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/sidhold"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// endpointActionDT2U / endpointActionDT2M are the L2 bridge-domain endpoint
// actions: End.DT2 (FDB lookup) is the RT2 unicast service SID a remote PE
// targets to reach a local MAC; End.DT2M (BUM flood) is the RT3 service SID a
// remote PE targets to flood BUM traffic toward this node.
const (
	endpointActionDT2U = uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT2)
	endpointActionDT2M = uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT2M)
)

// EVPNAdvertiser is the subset of bgp.EVPNController the EVPN exporter drives:
// RT2 (MAC/IP) for local MACs, RT3 (Inclusive Multicast) for the bridge domain's
// BUM flood endpoint, and RT4 (Ethernet Segment) for a locally-attached ES.
type EVPNAdvertiser interface {
	PushEVPNMac(ctx context.Context, r bgp.EVPNRoute) error
	WithdrawEVPNMac(ctx context.Context, key bgp.EVPNMACKey) error
	PushEVPNInclusiveMulticast(ctx context.Context, r bgp.EVPNRoute) error
	WithdrawEVPNInclusiveMulticast(ctx context.Context, key bgp.EVPNMcastKey) error
	PushEVPNEthernetSegment(ctx context.Context, r bgp.EVPNRoute) error
	WithdrawEVPNEthernetSegment(ctx context.Context, key bgp.EVPNESKey) error
}

// bdState is the per-bridge-domain EVPN export bookkeeping: the binding, the
// minted End.DT2U (RT2 unicast) and End.DT2M (RT3 BUM flood) service SIDs, the
// locator base (the RX reverse-map key carried as RemoteSrc), whether RT3 is
// advertised, the locally-learned MACs the bridge holds, and those currently
// advertised as RT2.
type bdState struct {
	binding       vrfbgp.Binding
	bridgeIfindex uint32     // the BD's Linux bridge device, for the re-enable idempotency check
	sid           netip.Addr // End.DT2U (RT2 unicast)
	sidStr        string     // sid.String(), rendered once (constant per BD)
	dt2mSID       netip.Addr // End.DT2M (RT3 BUM flood)
	dt2mSIDStr    string
	structure     bgp.SIDStructure // SID Structure of both SIDs, from the default locator
	locBehavior   locator.Behavior // behavior of the default locator the SIDs were cut from
	locPrefix     netip.Prefix     // of the default locator the SIDs were cut from
	remoteSrc     string
	rt3Advertised bool
	rt3Refused    bool // already warned that another producer owns this RT3
	// local are the MACs the bridge holds, advertised or not, so a MAC whose
	// RT2 push failed is pushed again by the next EnableBD of the same
	// binding.
	local map[bgp.EVPNMACKey]struct{}
	// advertised maps each MAC advertised as RT2 to the MAC Mobility
	// sequence number its RT2 carries.
	advertised map[bgp.EVPNMACKey]uint32
	// waiting are the MACs of local the cap held back, so a withdraw finds
	// the next one without walking the bridge domain.
	waiting *waitingSet[bgp.EVPNMACKey]
	// refused are the MACs and hosts of local and localHosts whose RT2
	// another producer (an operator's RPC) advertises, so the refusal is
	// logged once rather than at every pass that pushes it again.
	refused map[bgp.EVPNMACKey]struct{}
	// localHosts, advertisedHosts, waitingHosts track local SVI ARP/ND host
	// bindings ({RD, ETag, MAC, IP}) for Symmetric EVPN IRB Dual-TLV RT2.
	localHosts      map[bgp.EVPNMACKey]struct{}
	advertisedHosts map[bgp.EVPNMACKey]struct{}
	waitingHosts    *waitingSet[bgp.EVPNMACKey]
	// hostsByMAC holds the keys of localHosts by MAC, so a MAC that is
	// local again finds its hosts without walking localHosts.
	hostsByMAC map[string]map[bgp.EVPNMACKey]struct{}
	// atLimit is set once the BD crosses into the MaxPrefixes-capped state, so the
	// cap-reached warning fires once per crossing rather than per flooded MAC.
	atLimit bool
}

// EVPNExporter turns local bridge-domain state into EVPN advertisements, the
// EVPN counterpart of the L3VPN Exporter. EnableBD mints the bridge domain's
// End.DT2U (RT2 unicast) and End.DT2M (RT3 BUM flood) service SIDs from the
// binding's default locator (symmetric with the L3VPN Exporter's DT4/DT6) and
// advertises RT3; locally-learned MACs then advertise as RT2 through OnLocalMAC
// (the netlinkwatch.MACSink the FDBWatcher feeds). An operator only binds the BD.
//
// Only locally-learned MACs reach this exporter: the EVPN receive path installs
// remote MACs into the BPF fdb_map with IsRemote=1, never into the kernel bridge
// FDB the FDBWatcher observes, so re-advertising cannot loop.
type EVPNExporter struct {
	mu       sync.Mutex
	evpn     EVPNAdvertiser
	sidOps   SidOps
	locators *locator.Manager
	// nextHop is the BGP next hop stamped on every RT2: this PE's reachable IPv6
	// address (its loopback), NOT the locator base -- same rule as the L3VPN path.
	nextHop string
	// srcLocator names the locator whose prefix is this PE's outer source
	// (bgp.global.source_locator), "" when unknown. See SetSourceLocator.
	srcLocator string
	logger     *zap.Logger
	bds        map[uint16]*bdState
	// bdsByRD indexes bds by canonical RD, so an enable finds the other
	// bridge domains with its RD without a walk of bds.
	bdsByRD map[string]map[uint16]struct{}
	irbCfg  map[uint16]*BDIRBExportConfig
	// es maps a locally-attached Ethernet Segment ID to the RD and address its
	// RT4 was advertised with, so DisableES can build the withdraw key and
	// EnableES can tell a changed address. RT4 carries no SRv6 SID, so there is
	// no per-ES SID to track.
	es       map[[bpf.ESILen]byte]esAdvert
	records  *ServiceSIDRecords
	retained *RetainedSIDs
	// mobility gives the MAC Mobility sequence number of a local MAC; nil
	// advertises every MAC with none.
	mobility MACMobility
}

// MACMobility gives the MAC Mobility sequence number (RFC 7432 Sec. 15.1) an
// RT2 for a local MAC carries: one above the highest the received RT2s for
// the MAC carried when this PE took it over, 0 when it did not. An RT2 with
// 0 carries no extended community of its own; when GoBGP holds RT2s for the
// MAC from other PEs, it gives it one with the highest number of those plus
// 1 (0 when none carries the community). The route applier keeps
// it. LocalMACSeq is called with the exporter's lock held and
// must not wait on anything that calls into the exporter.
type MACMobility interface {
	LocalMACSeq(bdID uint16, mac net.HardwareAddr) uint32
}

// SetMACMobility installs the source of MAC Mobility sequence numbers. Call
// it before the FDB watcher delivers local MACs.
func (e *EVPNExporter) SetMACMobility(m MACMobility) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.mobility = m
}

// localMACSeqLocked is the sequence number the RT2 of key is to carry. The
// caller holds e.mu.
func (e *EVPNExporter) localMACSeqLocked(bdID uint16, key bgp.EVPNMACKey) uint32 {
	if e.mobility == nil {
		return 0
	}
	mac, err := net.ParseMAC(key.MAC)
	if err != nil {
		return 0
	}
	return e.mobility.LocalMACSeq(bdID, mac)
}

// SetServiceSIDRecords makes the EVPN exporter record each End.DT2 and
// End.DT2M SID it installs, and forget it when explicitly disabled. Call it
// before EnableBD.
func (e *EVPNExporter) SetServiceSIDRecords(r *ServiceSIDRecords) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.records = r
}

// SetRetainedSIDs lets EnableBD / ApplyBD adopt End.DT2 and End.DT2M service
// SIDs that survived in sid_function_map across a graceful restart. Call it
// before EnableBD.
func (e *EVPNExporter) SetRetainedSIDs(r *RetainedSIDs) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.retained = r
}

// NewEVPNExporter wires an EVPN exporter (RT2 + RT3 per bridge domain, RT4 per
// Ethernet Segment). nextHop is the advertising
// PE's reachable IPv6 address (its loopback); the caller resolves a bridge domain
// to its binding and passes it to EnableBD.
func NewEVPNExporter(evpn EVPNAdvertiser, sidOps SidOps, locators *locator.Manager, nextHop string, logger *zap.Logger) *EVPNExporter {
	return &EVPNExporter{
		evpn:     evpn,
		sidOps:   sidOps,
		locators: locators,
		nextHop:  nextHop,
		logger:   logger.Named("bgp.export.evpn"),
		bds:      make(map[uint16]*bdState),
		bdsByRD:  make(map[string]map[uint16]struct{}),
		irbCfg:   make(map[uint16]*BDIRBExportConfig),
		es:       make(map[[bpf.ESILen]byte]esAdvert),
	}
}

// SetSourceLocator names the locator whose prefix this PE uses as the outer
// source of its encapsulated frames (bgp.global.source_locator). A receiver
// derives that source from the SIDs this exporter advertises, which come from
// the binding's default_locator, so EnableBD warns when the two do not give
// the same address. Call it before the first EnableBD.
func (e *EVPNExporter) SetSourceLocator(name string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.srcLocator = name
}

// warnSourceLocatorMismatchLocked reports a bridge domain whose advertised
// SIDs lead a receiver to an outer source this PE does not use. The caller
// holds e.mu.
func (e *EVPNExporter) warnSourceLocatorMismatchLocked(b vrfbgp.Binding, bdID uint16, remoteSrc string) {
	if e.srcLocator == "" || e.srcLocator == b.DefaultLocator {
		return
	}
	src, ok := e.locators.Get(e.srcLocator)
	if !ok || src.Prefix.Masked().Addr().String() == remoteSrc {
		return
	}
	e.logger.Warn("EVPN SIDs come from a locator other than the source locator; peers will not match this PE's frames to its routes",
		zap.String("vrf", b.VRFName), zap.Uint16("bd_id", bdID),
		zap.String("default_locator", b.DefaultLocator), zap.String("source_locator", e.srcLocator),
		zap.String("derived_source", remoteSrc), zap.String("outer_source", src.Prefix.Masked().Addr().String()))
}

// warnSharedRDLocked reports another enabled bridge domain with b's RD. Their
// RT3s have one key (the RD and Ethernet Tag 0), so the later one replaces
// the other's (readvertiseSharedRT3Locked brings it back when that one is
// withdrawn); their RT2s for one MAC have one key too. RFC 7432 Sec. 7.9
// gives each MAC-VRF an RD of its own. Both stay enabled, as before. The
// caller holds e.mu.
func (e *EVPNExporter) warnSharedRDLocked(b vrfbgp.Binding, bdID uint16) {
	for other := range e.bdsByRD[vpnid.Canonical(b.RD)] {
		if other == bdID {
			continue
		}
		e.logger.Warn("EVPN bridge domains share an RD; the later RT3 replaces the other's, so remote PEs flood BUM to one of them only. Give each bridge domain an RD of its own",
			zap.String("vrf", b.VRFName), zap.Uint16("bd_id", bdID), zap.String("rd", b.RD),
			zap.String("other_vrf", e.bds[other].binding.VRFName), zap.Uint16("other_bd_id", other))
	}
}

// readvertiseSharedRT3Locked advertises again the RT3 of the other enabled
// bridge domains with rd, after the RT3 of bdID was withdrawn: it had their
// key, so the withdrawal took theirs too. The caller holds e.mu.
func (e *EVPNExporter) readvertiseSharedRT3Locked(bdID uint16, rd string) {
	for other := range e.bdsByRD[vpnid.Canonical(rd)] {
		if st := e.bds[other]; other != bdID && st != nil {
			st.rt3Advertised = false
			e.pushRT3Locked(other, st)
		}
	}
}

// indexBDRDLocked records bdID under rd in bdsByRD. The caller holds e.mu.
func (e *EVPNExporter) indexBDRDLocked(bdID uint16, rd string) {
	k := vpnid.Canonical(rd)
	if e.bdsByRD[k] == nil {
		e.bdsByRD[k] = make(map[uint16]struct{})
	}
	e.bdsByRD[k][bdID] = struct{}{}
}

// unindexBDRDLocked drops bdID from rd in bdsByRD. The caller holds e.mu.
func (e *EVPNExporter) unindexBDRDLocked(bdID uint16, rd string) {
	k := vpnid.Canonical(rd)
	delete(e.bdsByRD[k], bdID)
	if len(e.bdsByRD[k]) == 0 {
		delete(e.bdsByRD, k)
	}
}

// esAdvert is what an Ethernet Segment's RT4 was advertised with: the RD and
// the segment's local PE address, which is both the originating router's IP in
// the NLRI and the next hop.
type esAdvert struct {
	rd      string
	localPE netip.Addr
}

// EnableES advertises an EVPN RT4 (Ethernet Segment route) for a locally-attached
// Ethernet Segment so peers run DF election with this PE as a candidate.
// The RT4 names this PE by localPE, the segment's local_pe_src_addr: it is the
// originating router's IP and the next hop, because every PE of the segment
// elects the DF over the RT4 next hops of the others and its own
// local_pe_src_addr. Advertising another address (bgp.global.next_hop) would
// make two PEs order the same candidates differently. The ES-Import route
// target is auto-derived from the high-order 6 octets of the ESI value (RFC 7432
// Sec. 7.6); RT4 carries no SRv6 SID. rd must be set. It is idempotent: an ES
// already advertised is replaced. A push failure is returned (the caller logs
// it; the ES data-plane entry is unaffected).
func (e *EVPNExporter) EnableES(esi [bpf.ESILen]byte, rd string, localPE [bpf.IPv6AddrLen]byte) error {
	if err := evpn.ValidateESI(esi); err != nil {
		return fmt.Errorf("ESI %s is not advertised: %w", bpf.FormatESI(esi), err)
	}
	if rd == "" {
		return fmt.Errorf("rd is required for EVPN RT4 auto advertise")
	}
	src, err := bgp.ValidateIPv6NextHop(netip.AddrFrom16(localPE).String())
	if err != nil {
		// The RT4 still up, if any, names an address this PE no longer
		// elects with, so it goes too.
		e.DisableES(esi)
		return fmt.Errorf("local_pe_src_addr %w", err)
	}
	// Another spelling of the RD in use is the same NLRI: withdrawn as the
	// superseded one below, it would take the new RT4 with it.
	rd = vpnid.Canonical(rd)
	// ESI byte 0 is the type; bytes 1..6 are the MAC encoded as the ES-Import RT.
	esImportRT := net.HardwareAddr(esi[1:7]).String()

	e.mu.Lock()
	defer e.mu.Unlock()
	prev, hadPrev := e.es[esi]
	if hadPrev && prev.localPE != src {
		// The old RT4 names an address this PE no longer elects with, so it
		// goes first, whether or not the RD changed: kept up after a failed
		// push it would stay a candidate at the peers. Under another RD the
		// new push does not touch it, since the session takes it for another
		// route. The session fails a withdrawal only when it is stopped (the
		// push below then fails too), so a failure is logged and the push
		// goes on.
		e.disableESLocked(esi)
		hadPrev = false
	}
	r := bgp.EVPNRoute{
		Type:       bgp.EVPNRouteTypeEthernetSegment,
		RD:         rd,
		ESI:        esi,
		ESImportRT: esImportRT,
		NextHop:    src.String(),
	}
	// Push the new RT4 FIRST. gobgp AddPath supersedes a same-NLRI path, so for an
	// unchanged RD and address this replaces the prior advertisement in place; for a
	// changed RD under the same address the old NLRI survives and is withdrawn
	// below. Pushing first means a
	// push failure returns with the prior advertisement still intact rather than
	// having withdrawn it for a replacement that never landed.
	if err := e.evpn.PushEVPNEthernetSegment(context.Background(), r); err != nil {
		return fmt.Errorf("advertise RT4 for esi %s: %w", bpf.FormatESI(esi), err)
	}
	if hadPrev && prev.rd != rd {
		// The RD changed, so the new push created a different NLRI (RD+ESI) and did
		// not supersede the old one; withdraw it explicitly. Non-fatal: the new RT4
		// is already up.
		if err := e.evpn.WithdrawEVPNEthernetSegment(context.Background(), bgp.EVPNESKey{RD: prev.rd, ESI: esi}); err != nil {
			e.logger.Warn("withdraw superseded RT4 after RD change",
				zap.String("esi", bpf.FormatESI(esi)), zap.String("old_rd", prev.rd), zap.Error(err))
		}
	}
	e.es[esi] = esAdvert{rd: rd, localPE: src}
	e.logger.Info("ethernet segment enabled for EVPN RT4 auto advertise",
		zap.String("esi", bpf.FormatESI(esi)), zap.String("rd", rd),
		zap.String("local_pe", src.String()), zap.String("es_import_rt", esImportRT))
	return nil
}

// DisableES withdraws the RT4 advertised for the Ethernet Segment. A no-op for an
// ES that was not advertised.
func (e *EVPNExporter) DisableES(esi [bpf.ESILen]byte) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.disableESLocked(esi)
}

// RDForESI returns the route distinguisher the ES's RT4 is currently advertised
// with, so EsList can echo the operator-supplied RD that lives only in this
// control-plane state (the BPF esi_map carries no RD). ok=false for an ES that
// is not auto-advertised.
func (e *EVPNExporter) RDForESI(esi [bpf.ESILen]byte) (string, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	adv, ok := e.es[esi]
	return adv.rd, ok
}

// disableESLocked withdraws the ES's RT4 and drops its state. The caller holds e.mu.
func (e *EVPNExporter) disableESLocked(esi [bpf.ESILen]byte) {
	adv, ok := e.es[esi]
	if !ok {
		return
	}
	if err := e.evpn.WithdrawEVPNEthernetSegment(context.Background(), bgp.EVPNESKey{RD: adv.rd, ESI: esi}); err != nil {
		e.logger.Warn("withdraw RT4 on disable", zap.String("esi", bpf.FormatESI(esi)), zap.Error(err))
	}
	delete(e.es, esi)
}

// locatorEVPNStructure derives the RFC 9252 SID Structure for EVPN End.DT2U
// and End.DT2M SIDs cut from loc. A receiver derives this PE's outer source
// from the SID's locator length, which only the SID Structure tells it;
// without one it assumes /48. ArgumentLen is the advertised behavior's
// argument width, and End.DT2U and End.DT2M (without ESI filtering) use none,
// as End.DT4 / End.DT6 do in the L3VPN exporter.
func locatorEVPNStructure(loc locator.Locator) bgp.SIDStructure {
	return bgp.SIDStructure{
		LocatorBlockLen: loc.BlockLen,
		LocatorNodeLen:  loc.NodeLen,
		FunctionLen:     loc.FunctionLen,
	}
}

// bdSIDsUnchanged reports whether st's already-installed End.DT2U and End.DT2M
// SIDs match b and bridgeIfindex (same bridge, locator, locator prefix and
// structure, and VRF identity), so a re-enable that changes only RD or EVPN
// export RTs can keep the existing SIDs in place without flapping
// sid_function_map or minting new service SIDs.
func bdSIDsUnchanged(st *bdState, b vrfbgp.Binding, bridgeIfindex uint32, loc locator.Locator) bool {
	return st.bridgeIfindex == bridgeIfindex &&
		st.locPrefix == loc.Prefix.Masked() && // a locator registered again under its name may have moved
		st.locBehavior == loc.Behavior &&
		st.structure == locatorEVPNStructure(loc) &&
		st.binding.VRFID == b.VRFID && // the SIDs name the VRF object
		st.binding.VRFName == b.VRFName &&
		st.binding.DefaultLocator == b.DefaultLocator
}

// bdAdvertiseUnchanged reports whether re-enabling the bridge domain with binding
// b and bridgeIfindex would produce the same advertisements and SIDs as the
// current state st, so EnableBD can skip a needless disable + SID re-mint + RT3
// re-advertise. It compares only the fields that shape what this exporter
// originates: the RD and export RTs scoped to FamilyEVPN (RT2/RT3 keys +
// attributes), the default locator and its prefix/structure (SID minting +
// RemoteSrc + SID Structure) and the bridge ifindex (the End.DT2 L2 aux).
// Per-family scoping keeps a vpnv4-only RT mutation from flapping RT3 +
// replayFDB. Receive-only fields (import RTs, redistribute) do not affect
// origination, so changing them alone is a no-op here. The RT2 MaxPrefixes cap
// is not compared: refreshBDLocked applies a new one to the enabled bridge
// domain without touching its SIDs or RT3.
func bdAdvertiseUnchanged(st *bdState, b vrfbgp.Binding, bridgeIfindex uint32, loc locator.Locator) bool {
	return bdSIDsUnchanged(st, b, bridgeIfindex, loc) &&
		st.binding.RD == b.RD &&
		sameStringSet(st.binding.ExportRTsForFamily(bgp.FamilyEVPN), b.ExportRTsForFamily(bgp.FamilyEVPN))
}

// sameStringSet reports whether two string lists carry the same set, ignoring
// order. Used for the re-bind idempotency check on fields that are semantically
// unordered sets: BGP route-target extended communities and the redistribute
// protocol list. Reordering them (e.g. a config rewrite) is the same
// advertisement and must not trigger a re-enable. The lists are tiny; sort clones
// and compare (also handles duplicates).
func sameStringSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	ac, bc := slices.Clone(a), slices.Clone(b)
	slices.Sort(ac)
	slices.Sort(bc)
	return slices.Equal(ac, bc)
}

// EnableBD is ApplyBD for a caller that does not replay the bridge's FDB.
func (e *EVPNExporter) EnableBD(b vrfbgp.Binding, bdID uint16, bridgeIfindex uint32) error {
	_, err := e.ApplyBD(b, bdID, bridgeIfindex)
	return err
}

// CheckBD reports why ApplyBD would refuse b for the bridge domain before it
// installs anything, or nil. It changes nothing.
func (e *EVPNExporter) CheckBD(b vrfbgp.Binding, bdID uint16) error {
	_, err := e.checkBD(b.Normalize(), bdID)
	return err
}

// checkBD is CheckBD for a normalized binding. It returns the binding's
// default locator.
func (e *EVPNExporter) checkBD(b vrfbgp.Binding, bdID uint16) (locator.Locator, error) {
	if _, err := bgp.ValidateIPv6NextHop(e.nextHop); err != nil {
		return locator.Locator{}, fmt.Errorf("vrf %q: bgp.global.next_hop %w", b.VRFName, err)
	}
	if bdID == 0 {
		return locator.Locator{}, fmt.Errorf("vrf %q: bd_id is required for EVPN auto advertise", b.VRFName)
	}
	if b.RD == "" {
		return locator.Locator{}, fmt.Errorf("vrf %q: rd is required for EVPN auto advertise", b.VRFName)
	}
	if b.DefaultLocator == "" {
		return locator.Locator{}, fmt.Errorf("vrf %q: default_locator is required for EVPN auto advertise", b.VRFName)
	}
	loc, ok := e.locators.Get(b.DefaultLocator)
	if !ok {
		return locator.Locator{}, fmt.Errorf("vrf %q: unknown locator %q", b.VRFName, b.DefaultLocator)
	}
	return loc, nil
}

// ApplyBD makes a bridge domain eligible for EVPN auto-advertise: it mints the
// End.DT2U (RT2 unicast) and End.DT2M (RT3 BUM flood) service SIDs from the
// binding's default locator, installs them into sid_function_map keyed to the
// bridge, and advertises RT3 so remote PEs flood BUM toward this node; local MACs
// then advertise as RT2 via OnLocalMAC. bdID and bridgeIfindex identify the
// bridge domain and its Linux bridge device -- both come from the VRF's bridge
// facet, needed for the L2 aux entry and the exporter's per-BD keying. A zero
// bdID, or a binding without an RD or a default locator, is rejected. It is
// idempotent: a re-enable whose advertisement-affecting fields are unchanged,
// and whose SIDs the locator still counts as allocated, keeps the SIDs and the RT3, pushes the RT3 again if its push failed, and
// brings the RT2s in line with the MACs the bridge holds (refreshBDLocked):
// it withdraws those of MACs no longer local, pushes again those whose push
// failed, and fills or trims to a changed max_prefixes. Any real change
// installs the new SIDs,
// then replaces the prior enablement. enabled reports a (re-)enable: the
// bridge's FDB must then be replayed through OnLocalMAC, as the RT2s went
// with the prior enablement. An error, a SID that cannot be installed
// included, leaves the prior enablement as it was.
func (e *EVPNExporter) ApplyBD(b vrfbgp.Binding, bdID uint16, bridgeIfindex uint32) (enabled bool, err error) {
	// Normalize so the per-AF ExportRTsForFamily(FamilyEVPN) on b returns
	// the synthesized EVPN RT list when a unit-test or legacy caller hands
	// a binding whose Families map has not been populated.
	b = b.Normalize()
	e.mu.Lock()
	defer e.mu.Unlock()
	// Read the locator under e.mu, so the comparison below is with the
	// locator current when the previous ApplyBD released it.
	loc, err := e.checkBD(b, bdID)
	if err != nil {
		return false, err
	}
	locPrefix := loc.Prefix.Masked()
	// Idempotent re-enable: if the BD is already enabled and nothing that affects
	// its advertisements changed, skip the disable + SID re-mint + RT3 re-advertise
	// that would otherwise flap the bridge domain's routes for no change. A
	// VrfBgpBind re-binds the same VRF on every call, so without this an unchanged
	// re-bind would withdraw and re-originate RT3 + every RT2 and rewrite
	// sid_function_map each time. SIDs whose allocation a forced locator
	// delete dropped are not kept: the locator would no longer count them.
	prior, ok := e.bds[bdID]
	sidsKept := ok && bdSIDsUnchanged(prior, b, bridgeIfindex, loc) &&
		e.sidsAllocated(b.DefaultLocator, locPrefix, prior.sid, prior.dt2mSID)
	if sidsKept && bdAdvertiseUnchanged(prior, b, bridgeIfindex, loc) {
		e.refreshBDLocked(bdID, prior, b)
		return false, nil
	}
	if sidsKept {
		// Only RD or EVPN export RTs changed: keep the installed service SIDs
		// in place (preserving persisted SIDs across rebinds), withdraw the
		// old routes, and advertise under the new binding.
		e.withdrawBDRoutesLocked(bdID, prior)
		e.installBDStateLocked(bdID, b, bridgeIfindex, prior.sid, prior.dt2mSID, loc)
		return true, nil
	}
	// Install the new SIDs before the prior enablement goes, so a failure
	// leaves it working.
	ref := bindingVRF(b)
	dt2uSID, err := e.installL2SID(ref, prior, b.DefaultLocator, bdID, bridgeIfindex, endpointActionDT2U)
	if err != nil {
		return false, fmt.Errorf("vrf %q: install End.DT2U SID: %w", b.VRFName, err)
	}
	dt2mSID, err := e.installL2SID(ref, prior, b.DefaultLocator, bdID, bridgeIfindex, endpointActionDT2M)
	if err != nil {
		// Roll the DT2U SID back so a half-enabled BD leaves no orphan. If the
		// rollback delete itself fails, surface it: the DT2U SID is then stranded
		// in sid_function_map and would block a later VrfBridgeDetach reference check.
		if rbErr := e.removeL2SID(dt2uSID, keepPersistedRecords); rbErr != nil {
			return false, fmt.Errorf("vrf %q: install End.DT2M SID: %w; rolling back the End.DT2U SID failed (%v): it may be stranded in sid_function_map", b.VRFName, err, rbErr)
		}
		return false, fmt.Errorf("vrf %q: install End.DT2M SID: %w", b.VRFName, err)
	}
	// The locator may have been registered again since it was read: what the
	// routes carry comes from the one the SIDs were cut from.
	if loc, err = e.sidsLocator(b, dt2uSID, dt2mSID); err != nil {
		// As for the End.DT2M rollback above, a SID whose delete fails is
		// named in the error (removeL2SID names it): it may be stranded in
		// sid_function_map. One that was removed is not named.
		if rbErr := errors.Join(e.removeL2SID(dt2uSID, keepPersistedRecords), e.removeL2SID(dt2mSID, keepPersistedRecords)); rbErr != nil {
			return false, fmt.Errorf("%w; rolling back its SIDs failed (%v): the SIDs named there may be stranded in sid_function_map", err, rbErr)
		}
		return false, err
	}
	// Replace any existing enablement without dropping persisted records, then
	// record the newly committed SIDs.
	e.disableBDLocked(bdID, keepPersistedRecords)
	e.records.putBD(dt2uSID, ref.Name, bdID, endpointActionDT2U)
	e.records.putBD(dt2mSID, ref.Name, bdID, endpointActionDT2M)
	e.installBDStateLocked(bdID, b, bridgeIfindex, dt2uSID, dt2mSID, loc)
	return true, nil
}

func (e *EVPNExporter) installBDStateLocked(bdID uint16, b vrfbgp.Binding, bridgeIfindex uint32, dt2uSID, dt2mSID netip.Addr, loc locator.Locator) {
	locPrefix := loc.Prefix.Masked()
	remoteSrc := locPrefix.Addr().String()
	e.warnSourceLocatorMismatchLocked(b, bdID, remoteSrc)
	st := &bdState{
		binding:         b,
		bridgeIfindex:   bridgeIfindex,
		sid:             dt2uSID,
		sidStr:          dt2uSID.String(),
		dt2mSID:         dt2mSID,
		dt2mSIDStr:      dt2mSID.String(),
		structure:       locatorEVPNStructure(loc),
		locBehavior:     loc.Behavior,
		locPrefix:       locPrefix,
		remoteSrc:       remoteSrc,
		local:           make(map[bgp.EVPNMACKey]struct{}),
		advertised:      make(map[bgp.EVPNMACKey]uint32),
		waiting:         newWaitingSet(compareMACKeys),
		refused:         make(map[bgp.EVPNMACKey]struct{}),
		localHosts:      make(map[bgp.EVPNMACKey]struct{}),
		advertisedHosts: make(map[bgp.EVPNMACKey]struct{}),
		waitingHosts:    newWaitingSet(compareMACKeys),
		hostsByMAC:      make(map[string]map[bgp.EVPNMACKey]struct{}),
	}
	if prior := e.bds[bdID]; prior != nil {
		e.unindexBDRDLocked(bdID, prior.binding.RD)
	}
	e.warnSharedRDLocked(b, bdID)
	e.bds[bdID] = st
	e.indexBDRDLocked(bdID, b.RD)
	e.pushRT3Locked(bdID, st)
	e.logger.Info("bridge domain enabled for EVPN auto advertise",
		zap.String("vrf", b.VRFName), zap.Uint16("bd_id", bdID), zap.String("rd", b.RD),
		zap.String("dt2u_sid", st.sidStr), zap.String("dt2m_sid", st.dt2mSIDStr))
}

// sidsLocator returns b's default locator as it is now, and an error unless
// every SID is still allocated from it: the locator was then deleted, and
// maybe registered again, while they were allocated. A locator registered
// again under the same name and a prefix that covers the SIDs does not count:
// its deletion dropped their allocations. The caller holds e.mu.
func (e *EVPNExporter) sidsLocator(b vrfbgp.Binding, sids ...netip.Addr) (locator.Locator, error) {
	loc, ok := e.locators.Get(b.DefaultLocator)
	if ok && e.sidsAllocated(b.DefaultLocator, loc.Prefix.Masked(), sids...) {
		return loc, nil
	}
	return locator.Locator{}, fmt.Errorf("vrf %q: locator %q was deleted while its SIDs were allocated; bind again", b.VRFName, b.DefaultLocator)
}

// sidsAllocated reports whether the locator manager records every sid as
// allocated from the locator named name, and each lies in prefix.
func (e *EVPNExporter) sidsAllocated(name string, prefix netip.Prefix, sids ...netip.Addr) bool {
	return !slices.ContainsFunc(sids, func(sid netip.Addr) bool {
		bound, ok := e.locators.BindingOf(sid)
		return !ok || bound.LocatorName != name || !prefix.Contains(sid)
	})
}

func evpnL2BehaviorForLocator(behavior locator.Behavior, replaceCode uint16) uint16 {
	if behavior == locator.BehaviorReplaceCSID {
		return replaceCode
	}
	return 0
}

// pushRT3Locked advertises the bridge domain's RT3 so remote PEs flood
// BUM traffic toward its End.DT2M. On failure RT2 unicast still works.
// The next FDB pass or unchanged bind retries the RT3. The caller holds e.mu.
func (e *EVPNExporter) pushRT3Locked(bdID uint16, st *bdState) {
	r3 := bgp.EVPNRoute{
		Type:             bgp.EVPNRouteTypeInclusiveMulticast,
		RD:               st.binding.RD,
		RTs:              st.binding.ExportRTsForFamily(bgp.FamilyEVPN),
		EthernetTag:      0,
		SRv6SID:          st.dt2mSIDStr,
		SIDStructure:     st.structure,
		EndpointBehavior: evpnL2BehaviorForLocator(st.locBehavior, bgp.BehaviorEndDT2MReplaceCSID),
		NextHop:          e.nextHop,
		RemoteSrc:        st.remoteSrc,
	}
	err := e.evpn.PushEVPNInclusiveMulticast(context.Background(), r3)
	if errors.Is(err, bgp.ErrAdvertisedByAnotherProducer) {
		if !st.rt3Refused {
			e.logger.Warn("another producer advertises the same RT3; retrying at each FDB pass",
				zap.String("vrf", st.binding.VRFName), zap.Uint16("bd_id", bdID), zap.Error(err))
			st.rt3Refused = true
		}
		return
	}
	st.rt3Refused = false
	if err != nil {
		e.logger.Error("advertise RT3 inclusive multicast",
			zap.String("vrf", st.binding.VRFName), zap.Uint16("bd_id", bdID), zap.Error(err))
		return
	}
	st.rt3Advertised = true
}

// refreshBDLocked brings an enabled bridge domain whose binding b did not
// change what it advertises up to date: it takes b's RT2 cap (max_prefixes),
// pushes the RT3 again if its push failed, withdraws the RT2 of a MAC that
// left the bridge (its withdraw failed, or it is no longer a local entry of
// fdb_map), withdraws the RT2s over a lowered
// cap, and pushes the RT2 of every MAC the bridge holds that is not
// advertised yet while the cap leaves room. The caller holds e.mu.
func (e *EVPNExporter) refreshBDLocked(bdID uint16, st *bdState, b vrfbgp.Binding) {
	if st.binding.MaxPrefixes != b.MaxPrefixes {
		e.logger.Info("bridge domain MAC limit changed",
			zap.Uint16("bd_id", bdID), zap.Uint32("old_max", st.binding.MaxPrefixes), zap.Uint32("max", b.MaxPrefixes))
		st.atLimit = false
	}
	st.binding = b
	if !st.rt3Advertised {
		e.pushRT3Locked(bdID, st)
	}
	e.reconcileMACsLocked(bdID, st)
}

// DisableBD withdraws the bridge domain's RT3 and every advertised RT2, and
// releases its End.DT2U and End.DT2M SIDs. A no-op for an unknown BD.
func (e *EVPNExporter) DisableBD(bdID uint16) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.disableBDLocked(bdID, dropPersistedRecords)
}

// ActiveServiceSIDs returns the End.DT2 and End.DT2M SIDs currently active for
// enabled bridge domains.
func (e *EVPNExporter) ActiveServiceSIDs() []netip.Addr {
	if e == nil {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]netip.Addr, 0, len(e.bds)*2)
	for _, st := range e.bds {
		if st.sid.IsValid() {
			out = append(out, st.sid)
		}
		if st.dt2mSID.IsValid() {
			out = append(out, st.dt2mSID)
		}
	}
	return out
}

// SIDsForBD returns the sid_function_map keys ("<addr>/128") of the End.DT2U and
// End.DT2M SIDs the exporter installed for the bridge domain, so VrfBridgeDetach can
// exclude these lifecycle-owned SIDs from its bridge-reference check. nil for a
// BD the exporter has not enabled.
func (e *EVPNExporter) SIDsForBD(bdID uint16) []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	st, ok := e.bds[bdID]
	if !ok {
		return nil
	}
	return []string{st.sidStr + "/128", st.dt2mSIDStr + "/128"}
}

// Close disables every enabled bridge domain, withdrawing its RT2s/RT3 and
// releasing its End.DT2U/DT2M SIDs without dropping persisted ServiceSIDRecords
// so the next daemon start reuses the same SIDs.
func (e *EVPNExporter) Close() {
	e.mu.Lock()
	defer e.mu.Unlock()
	for bdID := range e.bds {
		e.disableBDLocked(bdID, keepPersistedRecords)
	}
	clear(e.irbCfg)
	for esi := range e.es {
		e.disableESLocked(esi)
	}
}

// Detach stops exporting for a graceful restart: it clears in-memory bridge
// domain, IRB, and ES bookkeeping without withdrawing RT2/RT3/RT4 from GoBGP
// and without deleting End.DT2U/End.DT2M service SIDs from sid_function_map so
// peers keep forwarding to them while the daemon restarts.
func (e *EVPNExporter) Detach() {
	e.mu.Lock()
	defer e.mu.Unlock()
	clear(e.bds)
	clear(e.bdsByRD)
	clear(e.irbCfg)
	clear(e.es)
}

func (e *EVPNExporter) withdrawBDRoutesLocked(bdID uint16, st *bdState) {
	if st.rt3Advertised {
		if err := e.evpn.WithdrawEVPNInclusiveMulticast(context.Background(),
			bgp.EVPNMcastKey{RD: st.binding.RD, EthernetTag: 0}); err != nil {
			e.logger.Warn("withdraw RT3 on disable", zap.Uint16("bd_id", bdID), zap.Error(err))
		}
		e.readvertiseSharedRT3Locked(bdID, st.binding.RD)
	}
	keys := slices.Collect(maps.Keys(st.advertised))
	for key := range st.advertisedHosts {
		keys = append(keys, key)
	}
	for i, err := range e.withdrawMACs(keys) {
		if err != nil {
			e.logger.Warn("withdraw RT2 on disable", zap.Uint16("bd_id", bdID),
				zap.String("mac", keys[i].MAC), zap.String("ip", keys[i].IPAddr), zap.Error(err))
		}
	}
}

// withdrawMACs withdraws the RT2s of keys and returns one error per key, in
// the order of keys. An advertiser that can withdraw several in one call
// (bgp.EVPNMACBatchWithdrawer, as the gobgp session does) gets them all at
// once, so disabling a bridge domain of many MACs is one RIB update.
func (e *EVPNExporter) withdrawMACs(keys []bgp.EVPNMACKey) []error {
	if len(keys) == 0 {
		return nil
	}
	if bw, ok := e.evpn.(bgp.EVPNMACBatchWithdrawer); ok {
		if errs := bw.WithdrawEVPNMacs(context.Background(), keys); len(errs) == len(keys) {
			return errs
		}
	}
	errs := make([]error, len(keys))
	for i, key := range keys {
		errs[i] = e.evpn.WithdrawEVPNMac(context.Background(), key)
	}
	return errs
}

func (e *EVPNExporter) disableBDLocked(bdID uint16, policy recordPolicy) {
	st, ok := e.bds[bdID]
	if !ok {
		return
	}
	e.withdrawBDRoutesLocked(bdID, st)
	// Teardown is best-effort; removeL2SID logs a delete failure internally.
	_ = e.removeL2SID(st.sid, policy)
	_ = e.removeL2SID(st.dt2mSID, policy)
	delete(e.bds, bdID)
	e.unindexBDRDLocked(bdID, st.binding.RD)
	e.logger.Info("bridge domain disabled for EVPN auto advertise", zap.Uint16("bd_id", bdID))
}

// OnLocalMAC is the netlinkwatch.MACSink callback: a MAC learned (added=true) or
// aged/removed (added=false) on a watched local bridge. For an enabled BD it
// advertises (or withdraws) the MAC as an EVPN RT2. A MAC in an unbound BD is
// ignored.
func (e *EVPNExporter) OnLocalMAC(bdID uint16, mac net.HardwareAddr, added bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	st, ok := e.bds[bdID]
	if !ok {
		return
	}
	key := bgp.EVPNMACKey{RD: st.binding.RD, EthernetTag: 0, MAC: mac.String()}
	if added {
		st.local[key] = struct{}{}
		_ = e.advertiseMACLocked(bdID, st, key)
		e.advertiseHostsOfMACLocked(bdID, st, key)
		return
	}
	delete(st.local, key)
	st.waiting.remove(key)
	delete(st.refused, key)
	if _, ok := st.advertised[key]; !ok {
		// Never advertised (a failed push, or a MAC we did not originate): skip
		// the withdraw so we do not touch another owner's same-NLRI path.
		return
	}
	if err := e.withdrawMACLocked(bdID, st, key); err != nil {
		return
	}
	e.refillAllRT2Locked(bdID, st)
}

// WithdrawGoneMACs withdraws the RT2 of every advertised MAC that is no
// longer a local entry of fdb_map, and the MAC+IP RT2 of every host whose
// MAC is a remote entry, in every enabled bridge domain, and lets
// the MACs the cap held back take the places that frees. The data plane
// turns a local entry into a remote one when a frame from the MAC arrives
// through the core (the host moved to another PE), and a received RT2 that
// wins over the MAC writes a remote entry over it; neither sends an event,
// and ageing passes remote entries by. The FDBWatcher calls this from its
// periodic reconciliation (netlinkwatch.MACReconciler), so such an RT2 is
// withdrawn within one pass instead of drawing traffic for good. It looks
// up each advertised MAC and host once, as the pass already does for every
// local entry it re-announces. The same pass retries any RT3 that failed,
// even if the bridge has no local MACs.
func (e *EVPNExporter) WithdrawGoneMACs() {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, bdID := range slices.Sorted(maps.Keys(e.bds)) {
		st := e.bds[bdID]
		if !st.rt3Advertised {
			e.pushRT3Locked(bdID, st)
		}
		withdrew := false
		for _, key := range slices.SortedFunc(maps.Keys(st.advertised), compareMACKeys) {
			if !e.forgetGoneMACLocked(bdID, st, key) {
				continue
			}
			if e.withdrawMACLocked(bdID, st, key) == nil {
				withdrew = true
			}
		}
		if e.withdrawGoneHostsLocked(bdID, st) {
			withdrew = true
		}
		if withdrew {
			e.refillAllRT2Locked(bdID, st)
		}
	}
}

func (e *EVPNExporter) bdRT2RoomLocked(st *bdState) bool {
	limit := st.binding.MaxPrefixes
	return limit == 0 || uint32(len(st.advertised)+len(st.advertisedHosts)) < limit
}

// refillMACsLocked advertises the MACs the cap held back, in MAC order,
// while there is room. It stops at a failed push: the next reconcile goes
// through the rest. The caller holds e.mu.
func (e *EVPNExporter) refillMACsLocked(bdID uint16, st *bdState) {
	room := func() bool { return e.bdRT2RoomLocked(st) }
	advertise := func(key bgp.EVPNMACKey) bool { return e.advertiseMACLocked(bdID, st, key) != nil }
	if refillWaiting(st.waiting, room, advertise) {
		return
	}
	if st.waiting.Len() > 0 {
		e.warnMACLimitLocked(bdID, st)
	}
}

// localMACChecker is the part of the map operations that tells whether a MAC
// is a local entry of fdb_map; a SidOps without it vouches for every MAC.
type localMACChecker interface {
	LocalFdbSeen(bdID uint16, mac net.HardwareAddr, withinNs uint64) bool
}

// forgetGoneMACLocked forgets a remembered MAC that is no longer a local
// entry of fdb_map: it moved to another PE, or was deleted or aged. The
// watcher does not report each of these, or reports it after another MAC's
// event, and an RT2 for it draws traffic this PE cannot deliver. A MAC that
// comes back is announced again. The caller holds e.mu.
func (e *EVPNExporter) forgetGoneMACLocked(bdID uint16, st *bdState, key bgp.EVPNMACKey) bool {
	c, ok := e.sidOps.(localMACChecker)
	if !ok {
		return false
	}
	mac, err := net.ParseMAC(key.MAC)
	if err != nil || c.LocalFdbSeen(bdID, mac, 0) {
		return false
	}
	delete(st.local, key)
	st.waiting.remove(key)
	delete(st.refused, key)
	return true
}

// warnMACLimitLocked logs the crossing into the cap, once per crossing so a
// flood of MACs does not also flood the log; atLimit clears when a withdraw
// frees headroom. The caller holds e.mu.
func (e *EVPNExporter) warnMACLimitLocked(bdID uint16, st *bdState) {
	if st.atLimit {
		return
	}
	e.logger.Warn("bridge domain MAC limit reached; capping EVPN RT2 auto-advertise",
		zap.Uint16("bd_id", bdID), zap.Uint32("max", st.binding.MaxPrefixes))
	st.atLimit = true
}

// reconcileMACsLocked makes the RT2s of st match the MACs the bridge holds:
// it withdraws the RT2 of a MAC that left the bridge (its withdraw failed
// before, or nothing reported it), then those over the cap (one lowered
// since), the last in MAC order first, then pushes, in MAC order, the RT2 of every MAC not
// advertised yet while the cap leaves room. A failed withdraw is not made up
// for by withdrawing another MAC: the next reconcile tries it again. The
// caller holds e.mu.
func (e *EVPNExporter) reconcileMACsLocked(bdID uint16, st *bdState) {
	var held []bgp.EVPNMACKey // advertised, and still in the bridge
	for _, key := range slices.SortedFunc(maps.Keys(st.advertised), compareMACKeys) {
		if _, ok := st.local[key]; ok && !e.forgetGoneMACLocked(bdID, st, key) {
			held = append(held, key)
			continue
		}
		_ = e.withdrawMACLocked(bdID, st, key)
	}
	heldHosts := e.pruneStaleHostsLocked(bdID, st)
	if limit := st.binding.MaxPrefixes; limit > 0 {
		e.trimBDToLimitLocked(bdID, st, held, heldHosts, limit)
	}
	for _, key := range slices.SortedFunc(maps.Keys(st.local), compareMACKeys) {
		_ = e.advertiseMACLocked(bdID, st, key)
	}
	e.reconcileHostsLocked(bdID, st, false)
}

func (e *EVPNExporter) trimBDToLimitLocked(bdID uint16, st *bdState, heldMACs, heldHosts []bgp.EVPNMACKey, limit uint32) {
	excess := len(heldMACs) + len(heldHosts) - int(limit)
	if excess <= 0 {
		return
	}
	for i := len(heldHosts) - 1; i >= 0 && excess > 0; i-- {
		_ = e.withdrawHostLocked(bdID, st, heldHosts[i])
		excess--
	}
	for i := len(heldMACs) - 1; i >= 0 && excess > 0; i-- {
		_ = e.withdrawMACLocked(bdID, st, heldMACs[i])
		excess--
	}
}

// advertiseMACLocked pushes the RT2 of a MAC the bridge holds, unless it is
// advertised already with the sequence number it is to carry, no longer
// local, or the BD's cap is reached. An advertised MAC whose sequence number
// changed (this PE took it over from another PE) is pushed again in its
// place. A MAC whose push fails stays in local for the next reconcile. The
// caller holds e.mu.
func (e *EVPNExporter) advertiseMACLocked(bdID uint16, st *bdState, key bgp.EVPNMACKey) error {
	if e.forgetGoneMACLocked(bdID, st, key) {
		return nil
	}
	seq := e.localMACSeqLocked(bdID, key)
	was, dup := st.advertised[key]
	if dup && was == seq {
		return nil
	}
	if !dup && !e.bdRT2RoomLocked(st) {
		// Per-BD MAC cap reached: stop originating RT2 so a local-MAC flood into
		// a bound bridge cannot amplify into unbounded off-box advertisements
		// (the same blast-radius bound the L3VPN path applies). Which MACs land
		// under the cap follows FDB event/dump order, not a deterministic
		// selection.
		st.waiting.add(key)
		e.warnMACLimitLocked(bdID, st)
		return nil
	}
	r := bgp.EVPNRoute{
		Type: bgp.EVPNRouteTypeMACIP,
		RD:   st.binding.RD,
		RTs:  st.binding.ExportRTsForFamily(bgp.FamilyEVPN),
		// EthernetTag 0: VLAN-based EVI, one bridge domain = one EVI. ESI is
		// left zero -- single-homed; multi-homing RT2 ESI is a future
		// increment that needs the bridge's ES attribute.
		EthernetTag:      0,
		MAC:              key.MAC,
		SRv6SID:          st.sidStr,
		SIDStructure:     st.structure,
		EndpointBehavior: evpnL2BehaviorForLocator(st.locBehavior, bgp.BehaviorEndDT2UReplaceCSID),
		NextHop:          e.nextHop,
		RemoteSrc:        st.remoteSrc,
		MobilitySeq:      seq,
	}
	if err := e.evpn.PushEVPNMac(context.Background(), r); err != nil {
		e.logPushErrorLocked(st, key, "advertise RT2 for local MAC", err,
			zap.Uint16("bd_id", bdID), zap.String("mac", r.MAC))
		return err
	}
	st.advertised[key] = seq
	st.waiting.remove(key)
	delete(st.refused, key)
	e.logger.Info("auto-advertised local MAC as EVPN RT2",
		zap.Uint16("bd_id", bdID), zap.String("mac", r.MAC), zap.String("sid", r.SRv6SID), zap.Uint32("seq", seq))
	return nil
}

// logPushErrorLocked logs the failed push of the RT2 key, through
// logAdvertiseError: a push refused because another producer advertises the
// same route is logged once, until the key is pushed or no longer local. The
// caller holds e.mu.
func (e *EVPNExporter) logPushErrorLocked(st *bdState, key bgp.EVPNMACKey, msg string, err error, fields ...zap.Field) {
	logAdvertiseError(e.logger, st.refused, key, msg, err, fields...)
}

// withdrawMACLocked withdraws an advertised RT2. One whose withdraw fails
// stays recorded, for the next reconcile. The caller holds e.mu.
func (e *EVPNExporter) withdrawMACLocked(bdID uint16, st *bdState, key bgp.EVPNMACKey) error {
	if err := e.evpn.WithdrawEVPNMac(context.Background(), key); err != nil {
		e.logger.Error("withdraw RT2 for local MAC",
			zap.Uint16("bd_id", bdID), zap.String("mac", key.MAC), zap.Error(err))
		return err
	}
	delete(st.advertised, key)
	// Headroom freed: let the cap-reached warning fire again if it refills.
	st.atLimit = false
	return nil
}

func compareMACKeys(a, b bgp.EVPNMACKey) int {
	return cmp.Or(
		strings.Compare(a.RD, b.RD),
		cmp.Compare(a.EthernetTag, b.EthernetTag),
		strings.Compare(a.MAC, b.MAC),
		strings.Compare(a.IPAddr, b.IPAddr),
	)
}

// notIn is the allocation check usable (nil for none) that also refuses a
// function range holding one of sids.
func notIn(usable func(netip.Prefix) error, sids ...netip.Addr) func(netip.Prefix) error {
	return func(fn netip.Prefix) error {
		for _, sid := range sids {
			if fn.Contains(sid) {
				return fmt.Errorf("SID %s is still installed", sid)
			}
		}
		if usable == nil {
			return nil
		}
		return usable(fn)
	}
}

// installL2SID mints a function from locatorName and installs an L2 bridge-domain
// endpoint SID for the given action (End.DT2U for RT2, End.DT2M for RT3) into
// sid_function_map, owned by Vinbero and installed for the bridge domain of
// the VRF object ref. On failure the function is returned to the pool. The SIDs
// of prior, the enablement being replaced (nil for none), are passed over: they
// are still in sid_function_map, and a locator made again since does not know
// them. The caller holds e.mu.
func (e *EVPNExporter) installL2SID(ref sidhold.VRFRef, prior *bdState, locatorName string, bdID uint16, bridgeIfindex uint32, action uint8) (netip.Addr, error) {
	if prior == nil {
		if sid, ok := e.retained.adoptL2(bdID, locatorName, bridgeIfindex, action); ok {
			return sid, nil
		}
	}
	id := sidhold.EVPN(ref, bdID, action)
	usable := usableFor(e.sidOps, bpf.OwnerBuiltin, id)
	if prior != nil {
		usable = notIn(usable, prior.sid, prior.dt2mSID)
	}
	key := serviceSIDKey{bdID: bdID, action: action}
	sid, err := allocatePreferredOrNewUsable(e.locators, e.records, key, locatorName, usable)
	if err != nil {
		return netip.Addr{}, err
	}
	entry := &bpf.SidFunctionEntry{Action: action}
	aux := bpf.NewSidAuxL2(bdID, bridgeIfindex)
	if err := e.sidOps.CreateSidFunctionAs(sid.String()+"/128", entry, aux, bpf.OwnerBuiltin, id); err != nil {
		e.locators.ReleaseSID(sid)
		return netip.Addr{}, err
	}
	return sid, nil
}

// removeL2SID deletes an L2 endpoint SID and returns its function to the pool,
// returning the delete error, which names the SID, so a caller doing a
// rollback can surface a stranded SID. The caller holds e.mu. On a delete failure the SID is NOT released: the
// sid_function_map entry may still be present, and releasing the SID would let a
// later AllocateSID hand out the same SID, whose CreateSidFunction would then hit
// an owner conflict on the stuck entry. Leaking the SID is the safer outcome.
func (e *EVPNExporter) removeL2SID(sid netip.Addr, policy recordPolicy) error {
	if e.retained.giveBack(sid) {
		return nil
	}
	prefix := sid.String() + "/128"
	if err := e.sidOps.DeleteSidFunction(prefix, bpf.OwnerBuiltin); err != nil {
		if !removedDespiteError(e.sidOps, sid) {
			e.logger.Warn("delete L2 endpoint SID; keeping it allocated to avoid reuse",
				zap.String("sid", sid.String()), zap.Error(err))
			return fmt.Errorf("delete SID %s: %w", prefix, err)
		}
		e.logger.Warn("delete L2 endpoint SID failed after the entry was removed; releasing its function",
			zap.String("sid", sid.String()), zap.Error(err))
	}
	if policy == dropPersistedRecords {
		e.records.drop(sid)
	}
	e.locators.ReleaseSID(sid)
	return nil
}
