package bpf

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	vinberov1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/netlinksub"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"
)

// ===== Write notification =====

// SetEncapChangeHook installs fn to receive the outer destinations of every
// map write that can add an encapsulation (headend, MUP session, ECMP path,
// SR policy, L2 headend, BD peer, End.B6 SID, service-return circuit); nil
// removes it. fn must not block. The EncapNeighKeeper uses it to resolve a
// new destination at once. TestEncapMapWritersNotify fails when a writer of
// one of those maps does not call encapWrote.
func (m *MapOperations) SetEncapChangeHook(fn func(dsts []netip.Addr)) {
	if fn == nil {
		m.encapHook.Store(nil)
		return
	}
	m.encapHook.Store(&fn)
}

// encapWrote hands the destinations of a write to the hook. A failed write
// may notify too: a destination the maps do not hold is dropped by the
// keeper's next resweep.
func (m *MapOperations) encapWrote(dsts ...netip.Addr) {
	// A nil receiver is a caller whose write was refused before any map
	// was touched; the deferred notification has nothing to say.
	if m == nil || len(dsts) == 0 {
		return
	}
	if fn := m.encapHook.Load(); fn != nil {
		(*fn)(dsts)
	}
}

// segmentDst is the outer destination a segment becomes, or false for one
// that is never routed (unset, an IPv4-mapped placeholder, multicast).
func segmentDst(seg [IPv6AddrLen]byte) (netip.Addr, bool) {
	a := netip.AddrFrom16(seg)
	if a.IsUnspecified() || a.Is4In6() || a.IsMulticast() {
		return netip.Addr{}, false
	}
	return a, true
}

// headendDst is the outer destination of a headend entry: its first segment.
// A MUP gate (no segments of its own) has none. A policy-steered entry's
// transport SID is the SR policy's own write.
func headendDst(e *HeadendEntry) []netip.Addr {
	if e == nil || e.NumSegments == 0 || e.NumSegments > MaxSegments {
		return nil
	}
	if a, ok := segmentDst(e.Segments[0]); ok {
		return []netip.Addr{a}
	}
	return nil
}

// policyTransports uses the same marker and miss fallback as XDP.
func (m *MapOperations) policyTransports(id uint32, row *BpfSrPolicyValue) ([]BpfSrPolicyValue, error) {
	if row.Segs[MaxSegments-1][0] != 0 {
		var set BpfSrPolicyLists
		err := m.objs.SrPolicyListsMap.Lookup(policyMapKey(id), &set)
		if err == nil {
			return set.Lists[:min(set.Count, uint32(MaxPolicyLists))], nil
		}
		if !errors.Is(err, ebpf.ErrKeyNotExist) {
			return nil, err
		}
	}
	return []BpfSrPolicyValue{*row}, nil
}

// Only a single NEXT container changes the outer destination. An on-link
// route needs a neighbour for that exact address. Mirror fold_service_sid
// for that case, keeping the bare SID too for a policy withdrawal.
func canFoldDst(e *HeadendEntry) bool {
	return e != nil && e.NumSegments == 1 && e.PolicyId != 0 && e.FoldSlots != 0 &&
		(e.FoldCsidLen == 2 || e.FoldCsidLen == 4)
}

type nextContainer struct {
	dst              [IPv6AddrLen]byte
	off, kind, block uint8
}

func singleNext(pol *BpfSrPolicyValue) nextContainer {
	if pol.Len != 1 || pol.FoldKindCsid&FoldReplace != 0 ||
		[8]byte(pol.Segs[MaxSegments-1][4:12]) == [8]byte{} {
		return nextContainer{}
	}
	return nextContainer{pol.Segs[0], pol.FoldOff, pol.FoldKindCsid, pol.FoldBlockLen}
}

func (c nextContainer) foldedDst(e *HeadendEntry) netip.Addr {
	var none netip.Addr
	width, block, off := int(e.FoldCsidLen), int(c.block), int(c.off)
	size := int(e.FoldSlots&15) * width
	if c.kind != e.FoldCsidLen || block == 0 || block != int(e.FoldSlots>>4) ||
		size == 0 || off < block+width || (off-block)%width != 0 || off+size > IPv6AddrLen {
		return none
	}
	dst, sid := c.dst, e.Segments[0]
	var zero [IPv6AddrLen]byte
	if !bytes.Equal(dst[:block], sid[:block]) || !bytes.Equal(dst[off:], zero[off:]) ||
		bytes.Equal(dst[off-width:off], zero[:width]) {
		return none
	}
	copy(dst[off:], sid[block:block+size])
	a, _ := segmentDst(dst)
	return a
}

// The periodic resweep picks up a change to a policy that already has
// members. A policy write itself never enumerates those members.
func (m *MapOperations) headendDsts(e *HeadendEntry) []netip.Addr {
	out := headendDst(e)
	if m == nil || m.encapHook.Load() == nil || !canFoldDst(e) {
		return out
	}
	var pol BpfSrPolicyValue
	if m.objs.SrPolicyMap.Lookup(e.PolicyId, &pol) != nil {
		return out
	}
	lists, _ := m.policyTransports(e.PolicyId, &pol)
	for _, l := range lists {
		if a := singleNext(&l).foldedDst(e); a.IsValid() {
			out = append(out, a)
		}
	}
	return out
}

func (m *MapOperations) ecmpPathDsts(paths []EcmpPath) []netip.Addr {
	var out []netip.Addr
	for _, p := range paths {
		out = append(out, m.headendDsts(p.Entry)...)
	}
	return out
}

func serviceIngressDst(e *ServiceIngressEntry) []netip.Addr {
	if e == nil {
		return nil
	}
	return headendDst(&e.Encap)
}

func isB6Action(action uint8) bool {
	switch vinberov1.Srv6LocalAction(action) {
	case vinberov1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_B6,
		vinberov1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_B6_ENCAPS:
		return true
	}
	return false
}

// sidPolicyDst is the outer destination of an End.B6 / End.B6.Encaps
// policy; other behaviours encapsulate nothing.
func sidPolicyDst(entry *SidFunctionEntry, aux *SidAuxEntry) []netip.Addr {
	if entry == nil || aux == nil || !isB6Action(entry.Action) {
		return nil
	}
	return headendDst(SidAuxB6PolicyData(aux))
}

// ===== Full walk =====

// Reuse the policy walk for every route and ECMP member in this sweep.
// Cache just the single NEXT containers that could change the destination.
func (m *MapOperations) policyDestinations(set map[netip.Addr]struct{}) (map[uint32][]nextContainer, error) {
	if m.objs.SrPolicyMap == nil {
		return nil, nil
	}
	folds := make(map[uint32][]nextContainer)
	var id uint32
	var pol BpfSrPolicyValue
	it := m.objs.SrPolicyMap.Iterate()
	for it.Next(&id, &pol) {
		lists, err := m.policyTransports(id, &pol)
		if err != nil {
			return folds, err
		}
		for _, l := range lists {
			if l.Len == 0 {
				continue
			}
			if a, ok := segmentDst(l.Segs[0]); ok {
				set[a] = struct{}{}
			}
			if c := singleNext(&l); c.off != 0 {
				folds[id] = append(folds[id], c)
			}
		}
	}
	return folds, it.Err()
}

// EncapDestinations returns every outer IPv6 destination an encapsulation
// can be sent to: the first segment of each headend entry (IPv4 and IPv6
// headends, the MUP sessions, the ECMP paths, the L2 headend circuits and the
// BD peers), the first SID of each SR Policy transport, the first segment of
// each End.B6 / End.B6.Encaps policy, the encapsulation of each service-return
// circuit, and the destination of each End.AD cached header. End.AM's next
// destination is not here: it comes from each packet's SRH and is in no map.
// The result is sorted and has no duplicates.
func (m *MapOperations) EncapDestinations() ([]netip.Addr, error) {
	set := map[netip.Addr]struct{}{}
	add := func(dsts []netip.Addr) {
		for _, d := range dsts {
			set[d] = struct{}{}
		}
	}
	var errs []error
	folds, err := m.policyDestinations(set)
	if err != nil {
		errs = append(errs, err)
	}
	for _, mp := range []*ebpf.Map{
		m.objs.HeadendV4Map, m.objs.HeadendV6Map, m.objs.MupUplinkV4Map, m.objs.MupUplinkV6Map,
		m.objs.EcmpPathMap, m.objs.HeadendL2Map, m.objs.BdPeerMap,
	} {
		var e HeadendEntry
		l3 := mp == m.objs.HeadendV4Map || mp == m.objs.HeadendV6Map || mp == m.objs.EcmpPathMap
		if err := iterateValues(mp, &e, func() {
			add(headendDst(&e))
			if !l3 || !canFoldDst(&e) {
				return
			}
			for _, fold := range folds[e.PolicyId] {
				if a := fold.foldedDst(&e); a.IsValid() {
					set[a] = struct{}{}
				}
			}
		}); err != nil {
			errs = append(errs, err)
		}
	}
	var svc ServiceIngressEntry
	if err := iterateValues(m.objs.ServiceIngressMap, &svc, func() { add(serviceIngressDst(&svc)) }); err != nil {
		errs = append(errs, err)
	}
	var ad AdCacheVal
	if err := iterateValues(m.objs.AdCacheMap, &ad, func() {
		// The cached outer IPv6 header, ready to prepend: DA at offset 24.
		if ad.Valid != 0 && ad.HdrLen >= 40 {
			var da [IPv6AddrLen]byte
			copy(da[:], ad.Hdr[24:40])
			if a, ok := segmentDst(da); ok {
				set[a] = struct{}{}
			}
		}
	}); err != nil {
		errs = append(errs, err)
	}
	var sid SidFunctionEntry
	var b6 []uint16
	if err := iterateValues(m.objs.SidFunctionMap, &sid, func() {
		if isB6Action(sid.Action) && sid.AuxIndex != 0 {
			b6 = append(b6, sid.AuxIndex)
		}
	}); err != nil {
		errs = append(errs, err)
	}
	for _, idx := range b6 {
		var aux SidAuxEntry
		if err := m.objs.SidAuxMap.Lookup(uint32(idx), &aux); err != nil {
			errs = append(errs, fmt.Errorf("lookup sid_aux_map[%d]: %w", idx, err))
			continue
		}
		add(headendDst(SidAuxB6PolicyData(&aux)))
	}
	out := make([]netip.Addr, 0, len(set))
	for a := range set {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Less(out[j]) })
	return out, errors.Join(errs...)
}

// iterateValues runs each for every value of mp, decoded into val. Keys are
// read as raw bytes, so one helper serves maps of any key type.
func iterateValues[V any](mp *ebpf.Map, val *V, each func()) error {
	if mp == nil {
		return nil
	}
	key := make([]byte, mp.KeySize())
	it := mp.Iterate()
	for it.Next(key, val) {
		each()
	}
	if err := it.Err(); err != nil {
		return fmt.Errorf("iterate %s: %w", mp.String(), err)
	}
	return nil
}

// ===== Resolution =====

// NeighTarget is one underlay next hop: the device and the address whose
// neighbour entry an encapsulation needs.
type NeighTarget struct {
	Ifindex uint32
	IP      net.IP
}

func (t NeighTarget) key() string { return neighKey(t.Ifindex, t.IP) }

func neighKey(ifindex uint32, ip net.IP) string { return fmt.Sprintf("%d/%s", ifindex, ip) }

const mainTableID = 254 // RT_TABLE_MAIN

// mainTable is an LPM index over the main table's IPv6 routes, built from
// one dump per pass.
type mainTable struct {
	byLen map[int]map[netip.Prefix]netlink.Route // the lowest-metric route per prefix
}

func newMainTable(routes []netlink.Route) *mainTable {
	t := &mainTable{byLen: map[int]map[netip.Prefix]netlink.Route{}}
	for _, r := range routes {
		var p netip.Prefix
		if r.Dst == nil {
			p = netip.PrefixFrom(netip.IPv6Unspecified(), 0)
		} else {
			a, ok := netip.AddrFromSlice(r.Dst.IP)
			if !ok {
				continue
			}
			ones, _ := r.Dst.Mask.Size()
			p = netip.PrefixFrom(a.Unmap(), ones).Masked()
		}
		if !p.Addr().Is6() {
			continue
		}
		bucket := t.byLen[p.Bits()]
		if bucket == nil {
			bucket = map[netip.Prefix]netlink.Route{}
			t.byLen[p.Bits()] = bucket
		}
		if cur, ok := bucket[p]; !ok || r.Priority < cur.Priority {
			bucket[p] = r
		}
	}
	return t
}

// lookup returns the main-table route the direct (BPF_FIB_LOOKUP_TBID)
// lookup selects for dst: the longest prefix, the lowest metric.
func (t *mainTable) lookup(dst netip.Addr) (netlink.Route, bool) {
	for bits := 128; bits >= 0; bits-- {
		bucket := t.byLen[bits]
		if bucket == nil {
			continue
		}
		p, _ := dst.Prefix(bits)
		if r, ok := bucket[p]; ok {
			return r, true
		}
	}
	return netlink.Route{}, false
}

// routeTargets are the next hops of a route: every member of a multipath
// route, the gateway of a gatewayed one, dst itself for an on-link one. A
// blackhole, prohibit or unreachable route has none, and that is not an
// error. nhObject reports a unicast route whose next hops the netlink
// library cannot read (a nexthop object, RTA_NH_ID, with
// net.ipv4.nexthop_compat_mode=0).
func routeTargets(r netlink.Route, dst net.IP) (targets []NeighTarget, nhObject bool) {
	if r.Type != unix.RTN_UNICAST {
		return nil, false
	}
	add := func(ifindex int, gw net.IP) {
		if ifindex <= 1 {
			return
		}
		ip := gw
		if ip == nil {
			ip = dst
		}
		targets = append(targets, NeighTarget{Ifindex: uint32(ifindex), IP: ip})
	}
	if len(r.MultiPath) > 0 {
		for _, nh := range r.MultiPath {
			add(nh.LinkIndex, nh.Gw)
		}
		return targets, false
	}
	if r.LinkIndex == 0 && r.Gw == nil {
		return nil, true
	}
	add(r.LinkIndex, r.Gw)
	return targets, false
}

// isRejectRouteErr reports the errors a route lookup returns for a
// destination with no route or a reject route (blackhole EINVAL, prohibit
// EACCES, unreachable EHOSTUNREACH / ENETUNREACH): none is a failure.
func isRejectRouteErr(err error) bool {
	for _, e := range []error{unix.EINVAL, unix.EACCES, unix.EHOSTUNREACH, unix.ENETUNREACH, unix.ESRCH} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}

// resolver resolves destinations the two ways the data plane looks the outer
// header up: a tenant AC's encapsulation in the main table directly (the
// mainTable index, from one dump per pass), the global VRF's through the ip
// rules (a rule-based route lookup, as a host-originated packet meets them).
// Both results' next hops are kept. Both read routes without their
// encapsulations (netlinksub), which the netlink library may fail to decode
// and which say nothing of a next hop.
type resolver struct {
	dumpMain func() ([]netlink.Route, error)
	ruleGet  func(dst net.IP) ([]netlink.Route, error)
}

func defaultResolver() resolver {
	return resolver{
		dumpMain: func() ([]netlink.Route, error) {
			return netlinksub.ListTableRoutesNoEncap(netlink.FAMILY_V6, mainTableID)
		},
		ruleGet: netlinksub.FIBMatchNoEncap,
	}
}

// resolution is what resolve found: the next hops of each destination, and
// the destinations whose next hops it may not have found in full (partial):
// a route lookup failed (failed), or a route is a nexthop object whose next
// hops cannot be read (nhObject, see routeTargets). Retrying helps only the
// former; the latter lasts as long as net.ipv4.nexthop_compat_mode=0.
type resolution struct {
	targets  map[netip.Addr][]NeighTarget
	partial  map[netip.Addr]struct{}
	failed   map[netip.Addr]struct{}
	nhObject bool
}

// resolve returns the next hops of each destination. When the main table
// cannot be read, the rule lookups still give theirs, and every destination
// is partial. The destinations are looked up in address order, whatever
// order dsts has, so the same failures give the same error text: the
// callers build dsts from map ranges, and warnOnce logs a lasting failure
// once only while its text stays the same.
func (r resolver) resolve(dsts []netip.Addr) (*resolution, error) {
	dsts = slices.Clone(dsts)
	slices.SortFunc(dsts, netip.Addr.Compare)
	res := &resolution{
		targets: make(map[netip.Addr][]NeighTarget, len(dsts)),
		partial: map[netip.Addr]struct{}{}, failed: map[netip.Addr]struct{}{},
	}
	if len(dsts) == 0 {
		return res, nil
	}
	var errs []error
	routes, dumpErr := r.dumpMain()
	if dumpErr != nil {
		errs = append(errs, fmt.Errorf("dump the main table: %w", dumpErr))
	}
	main := newMainTable(routes)
	for _, d := range dsts {
		ip := net.IP(d.AsSlice())
		var targets []NeighTarget
		addAll := func(ts []NeighTarget, nh bool) {
			if nh {
				res.nhObject = true
				res.partial[d] = struct{}{}
			}
			targets = mergeTargets(targets, ts)
		}
		if dumpErr != nil {
			res.partial[d], res.failed[d] = struct{}{}, struct{}{}
		} else if rt, ok := main.lookup(d); ok {
			addAll(routeTargets(rt, ip))
		}
		rs, err := r.ruleGet(ip)
		switch {
		case err == nil:
			for _, rt := range rs {
				addAll(routeTargets(rt, ip))
			}
		case isRejectRouteErr(err):
		default:
			res.partial[d], res.failed[d] = struct{}{}, struct{}{}
			errs = append(errs, fmt.Errorf("route lookup for %s: %w", d, err))
		}
		res.targets[d] = targets
	}
	return res, errors.Join(errs...)
}

// mergeTargets appends to ts the targets of more it does not hold.
func mergeTargets(ts, more []NeighTarget) []NeighTarget {
	if len(more) == 0 {
		return ts
	}
	seen := make(map[string]struct{}, len(ts)+len(more))
	for _, t := range ts {
		seen[t.key()] = struct{}{}
	}
	for _, t := range more {
		if _, dup := seen[t.key()]; !dup {
			seen[t.key()] = struct{}{}
			ts = append(ts, t)
		}
	}
	return ts
}

// ===== Neighbour entries =====

// neighOps is the neighbour-table surface of the keeper; tests replace it.
// setManaged is setNeighManaged.
type neighOps struct {
	list       func(ifindex, family int) ([]netlink.Neigh, error)
	setManaged func(ifindex uint32, ip net.IP, proto uint8) error
}

func kernelNeighOps() neighOps {
	return neighOps{list: netlink.NeighList, setManaged: setNeighManaged}
}

// neighProtocol is the protocol (NDA_PROTOCOL) of the managed neighbour
// entries the encapsulation next-hop keeper makes, and bumNeighProtocol that
// of those the BUM flood slots make (KeepNeighResolved), so that an operator
// can tell them (`ip neigh show proto 240`). vinberod never deletes either:
// an entry a vinberod made stays when no encapsulation uses its next hop any
// more, after a restart included, until its device goes, the kernel flushes
// it (a carrier loss), or an operator deletes it.
const (
	neighProtocol    = 240
	bumNeighProtocol = 241
)

// setNeighManaged makes the neighbour entry of ip on ifindex managed
// (NTF_EXT_MANAGED) and extern_learn, as netlink.NeighSet would, with the
// protocol proto, which the library does not send. proto 0 marks an entry
// that is there again and keeps its protocol; with no entry it fails
// (ENOENT) rather than make one with none. extern_learn keeps neighbour GC
// off it: a managed entry alone that is FAILED while its next hop is down
// would be deleted and never probed again.
func setNeighManaged(ifindex uint32, ip net.IP, proto uint8) error {
	addr := ip.To4()
	if addr == nil {
		addr = ip.To16()
	}
	flags := unix.NLM_F_REPLACE | unix.NLM_F_ACK
	if proto != 0 {
		flags |= unix.NLM_F_CREATE
	}
	req := nl.NewNetlinkRequest(unix.RTM_NEWNEIGH, flags)
	req.AddData(&netlink.Ndmsg{
		Family: uint8(ipFamily(ip)), Index: ifindex, State: netlink.NUD_NONE, Flags: netlink.NTF_EXT_LEARNED,
	})
	req.AddData(nl.NewRtAttr(netlink.NDA_DST, addr))
	req.AddData(nl.NewRtAttr(netlink.NDA_FLAGS_EXT, nl.Uint32Attr(netlink.NTF_EXT_MANAGED)))
	if proto != 0 {
		req.AddData(nl.NewRtAttr(netlink.NDA_PROTOCOL, nl.Uint8Attr(proto)))
	}
	_, err := req.Execute(unix.NETLINK_ROUTE, 0)
	return err
}

func ipFamily(ip net.IP) int {
	if ip.To4() != nil {
		return netlink.FAMILY_V4
	}
	return netlink.FAMILY_V6
}

func neighStatic(n netlink.Neigh) bool {
	return n.State&(netlink.NUD_PERMANENT|netlink.NUD_NOARP) != 0
}

func neighManaged(n netlink.Neigh) bool { return n.FlagsExt&netlink.NTF_EXT_MANAGED != 0 }

// ===== Keeper =====

// EncapNeighKeeper keeps the underlay next hop of every encapsulation
// resolved, so no encapsulation depends on other traffic to resolve it.
//
// An encapsulation whose next hop has no neighbour entry is handed to the
// kernel (XDP_PASS) to resolve it. From a port enslaved to a VRF device the
// kernel looks that packet up in the VRF table, where the unreachable default
// drops it, so the neighbour would never be solicited; the L2 and
// service-return paths drop such a packet outright. The keeper makes each
// next hop a managed neighbour (NTF_EXT_MANAGED with extern_learn): the
// kernel resolves it and keeps it resolved whether or not traffic uses it.
//
// The keeper holds the set of destinations and their next hops:
//
//   - a map write hands it the destinations it wrote (SetEncapChangeHook),
//     and only a destination not yet in the set is resolved;
//   - a nexthop-object or ip-rule change re-resolves the set, and so does a
//     route change whose prefix contains a destination of the set, in a
//     table a resolution reads (routeTables, routeContains);
//   - a deleted neighbour entry of a next hop in the set is made managed
//     again, whoever made it managed first: a device that loses its carrier
//     flushes its neighbours, managed ones included;
//   - when a device with a next hop of the set gets its carrier back, the
//     unresolved managed entries on it are marked managed again, which makes
//     the kernel probe a failed one at once instead of at its next periodic
//     re-probe of managed entries (interval_probe_time_ms, 5 s by default).
//     The mark does not restart an entry that is still probing: it resolves
//     at its next solicitation, within the retransmit interval (1 s by
//     default), or fails then; the first failure on the device within
//     encapNeighCarrierWindow of the carrier coming back asks for one more
//     mark;
//   - at start and every resweep, a full walk of the maps (EncapDestinations)
//     picks up writers that do not notify (a plugin writing a map directly,
//     the data plane's End.AD cache) and drops destinations no entry uses
//     any more, conservatively (see Sweep).
//
// The keeper never deletes a managed entry it made. A next hop no
// destination uses any more keeps its entry until its device goes or an
// operator deletes it: the keeper does not see every lookup that may still
// use it (a BUM flood slot's, an AC's through an iif or VRF rule), and an
// entry deleted while in use drops traffic until it is resolved again, where
// one left over costs a table entry and its probes. Each pass reads the
// neighbour table once per device and family.
type EncapNeighKeeper struct {
	walk    func() ([]netip.Addr, error)
	res     resolver
	neigh   neighOps
	logger  *zap.Logger
	resweep time.Duration

	wake chan struct{}
	// subRoutes subscribes to route, nexthop-object and ip-rule changes
	// (shared with the BUM devmap sync), subNeighs to neighbour changes and
	// subLinks to link changes; linkList lists the devices for the carrier
	// state after the link subscription comes back. Tests replace them.
	subRoutes func() (*routeSub, error)
	// ruleTables lists the tables the IPv6 ip rules name (routeTables).
	ruleTables func() (map[int]struct{}, error)
	subNeighs  func() (*neighSub, error)
	subLinks   func() (*linkSub, error)
	linkList   func() ([]netlink.Link, error)
	// routeSt, neighSt and linkSt follow the three subscriptions and log
	// their state changes.
	routeSt, neighSt, linkSt *netlinksub.State

	// pmu guards what the events ask for; Notify takes only it, so a map
	// writer never waits for a pass.
	pmu     sync.Mutex
	pending map[netip.Addr]struct{} // written, not yet resolved
	reroute bool                    // routes changed: re-resolve the set
	rekeep  bool                    // a kept entry was deleted
	relink  map[uint32]struct{}     // devices whose carrier came back
	// walkNotified collects what is written while a sweep walks the maps
	// (nil when no sweep runs): the sweep keeps it whatever the walk saw.
	walkNotified map[netip.Addr]struct{}
	// watched are the destinations a route change is checked against
	// (routeContains): the set as of the last pass or sweep, and the ones
	// a resolution is reading routes for, added before it reads any.
	watched map[netip.Addr]struct{}

	// mu guards the set and the owned entries, and is held by a pass.
	mu sync.Mutex
	// missed counts, per destination, the complete walks in a row that did
	// not see it; it is dropped at sweepsBeforeDrop.
	missed map[netip.Addr]int
	// dests is the destination set with each one's next hops.
	dests map[netip.Addr][]NeighTarget
	// unresolved are the destinations of the set whose last resolution
	// failed (resolution.failed); the next pass resolves them again.
	unresolved map[netip.Addr]struct{}
	// walkFailed says the last sweep's walk of the maps failed part-way, so
	// a destination it did not reach may be missing from the set; the
	// watch's retry sweeps again.
	walkFailed bool
	// owned are the next hops of the set whose managed entry this keeper
	// made, so that each is logged once. A next hop that leaves the set is
	// forgotten; its entry stays.
	owned map[string]NeighTarget
	// wanted and wantedDevs are the next hops of the set and their
	// devices, as of the last pass; the watch reads them.
	wanted     map[string]struct{}
	wantedDevs map[uint32]struct{}
	// warned holds what was logged, so a lasting condition logs once.
	warned map[string]string
	// retryMin is the watch's first wait before it retries what a pass or
	// sweep could not finish; each failure in a row doubles it, up to
	// encapNeighRetryMax.
	retryMin time.Duration
}

// routeContains reports whether the change u's destination prefix contains
// a destination the keeper holds or is resolving. Only a route whose prefix
// contains a destination takes part in its longest-prefix match, in any
// table, so another cannot change what it resolves to. A change without a
// destination prefix is a default route and contains every destination of
// its family.
func (k *EncapNeighKeeper) routeContains(u netlink.RouteUpdate) bool {
	prefix, ok := routeDstPrefix(u.Route)
	if !ok {
		return true // unreadable: re-resolve rather than miss
	}
	k.pmu.Lock()
	defer k.pmu.Unlock()
	for d := range k.watched {
		if prefix.Contains(d.WithZone("")) { // a zoned address is in no prefix
			return true
		}
	}
	return false
}

// routeDstPrefix is a route's destination prefix; a route without one is
// the default route of its family.
func routeDstPrefix(r netlink.Route) (netip.Prefix, bool) {
	if r.Dst == nil {
		switch r.Family {
		case unix.AF_INET:
			return netip.PrefixFrom(netip.IPv4Unspecified(), 0), true
		case unix.AF_INET6:
			return netip.PrefixFrom(netip.IPv6Unspecified(), 0), true
		}
		return netip.Prefix{}, false
	}
	addr, ok := netip.AddrFromSlice(r.Dst.IP)
	if !ok {
		return netip.Prefix{}, false
	}
	if r.Family == unix.AF_INET {
		addr = addr.Unmap()
	}
	ones, bits := r.Dst.Mask.Size()
	if bits != addr.BitLen() {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(addr, ones), true
}

// watchResolving adds dsts to the watched destinations before a resolution
// reads routes for them, so a route change after that read is checked
// against them even before they are in the set.
func (k *EncapNeighKeeper) watchResolving(dsts []netip.Addr) {
	k.pmu.Lock()
	defer k.pmu.Unlock()
	for _, d := range dsts {
		k.watched[d] = struct{}{}
	}
}

// syncWatchedLocked makes the watched destinations the set, once a pass or
// sweep is done changing it. The caller holds mu.
func (k *EncapNeighKeeper) syncWatchedLocked() {
	w := make(map[netip.Addr]struct{}, len(k.dests))
	for d := range k.dests {
		w[d] = struct{}{}
	}
	k.pmu.Lock()
	k.watched = w
	k.pmu.Unlock()
}

// routeTables tells whether a route change can change what a resolution
// finds. Destinations are IPv6 (the encapsulation's outer header), so an
// IPv4 route change cannot. A resolution reads the IPv6 main table directly
// (dumpMain) and follows the IPv6 ip rules for a lookup with no input or
// output interface (ruleGet), which reaches local, main and default and any
// table a rule names. A VRF's table no rule names is not reached: its
// l3mdev rule needs an interface in the VRF.
type routeTables struct {
	list func() (map[int]struct{}, error)
	// named are the tables the rules named when last read; stale says
	// they are to be read again (after a rule or nexthop message, or a
	// resubscription, which may have missed one).
	named map[int]struct{}
	stale bool
}

// reached reports whether the change u is in a table a resolution reads.
// A failed read of the rules counts as reaching, and the rules stay to be
// read again.
func (r *routeTables) reached(u netlink.RouteUpdate) bool {
	if u.Family != unix.AF_INET6 {
		return false
	}
	switch u.Table {
	case 0, unix.RT_TABLE_LOCAL, unix.RT_TABLE_MAIN, unix.RT_TABLE_DEFAULT:
		return true
	}
	if r.stale {
		named, err := r.list()
		if err != nil {
			return true
		}
		r.named, r.stale = named, false
	}
	_, ok := r.named[u.Table]
	return ok
}

// ipv6RuleTables lists the tables the IPv6 ip rules name.
func ipv6RuleTables() (map[int]struct{}, error) {
	rules, err := netlink.RuleList(netlink.FAMILY_V6)
	if err != nil {
		return nil, err
	}
	out := make(map[int]struct{}, len(rules))
	for _, r := range rules {
		if r.Table > 0 {
			out[r.Table] = struct{}{}
		}
	}
	return out, nil
}

// encapNeighResweep is the interval of the full walk.
const encapNeighResweep = 30 * time.Second

// encapNeighDebounce coalesces a burst of writes or route changes into one
// pass.
const encapNeighDebounce = 200 * time.Millisecond

// encapNeighRetryMin and encapNeighRetryMax bound the wait before the watch
// retries what a failed pass or sweep could not finish.
const (
	encapNeighRetryMin = time.Second
	encapNeighRetryMax = 30 * time.Second
)

// encapNeighCarrierWindow is how long after a carrier came back the first
// failure of a kept entry on the device makes the keeper mark the device's
// unresolved entries once more. An entry whose last solicitation went out
// before the carrier came back fails one retransmit interval after it (1 s
// by default); the mark at the carrier-up found it still probing and did
// nothing.
const encapNeighCarrierWindow = 10 * time.Second

// NewEncapNeighKeeper builds a keeper over mapOps.
func NewEncapNeighKeeper(mapOps *MapOperations, logger *zap.Logger) *EncapNeighKeeper {
	if logger == nil {
		logger = zap.NewNop()
	}
	k := &EncapNeighKeeper{
		walk:    mapOps.EncapDestinations,
		res:     defaultResolver(),
		neigh:   kernelNeighOps(),
		logger:  logger.Named("encap.neigh"),
		resweep: encapNeighResweep,
		wake:    make(chan struct{}, 1),
		pending: map[netip.Addr]struct{}{},
		watched: map[netip.Addr]struct{}{},
		relink:  map[uint32]struct{}{},
		dests:   map[netip.Addr][]NeighTarget{},
		missed:  map[netip.Addr]int{},
		owned:   map[string]NeighTarget{},
		warned:  map[string]string{},

		unresolved: map[netip.Addr]struct{}{},
		retryMin:   encapNeighRetryMin,
	}
	k.routeSt = netlinksub.New(k.logger, "encap next hops: routes")
	k.neighSt = netlinksub.New(k.logger, "encap next hops: neighbours")
	k.linkSt = netlinksub.New(k.logger, "encap next hops: links")
	k.subRoutes = func() (*routeSub, error) { return subscribeRouteEvents(k.routeSt) }
	k.ruleTables = ipv6RuleTables
	k.subNeighs = k.subscribeNeighs
	k.subLinks = k.subscribeLinks
	k.linkList = netlink.LinkList
	return k
}

// Notify queues written destinations. It never blocks.
func (k *EncapNeighKeeper) Notify(dsts []netip.Addr) {
	k.pmu.Lock()
	for _, d := range dsts {
		k.pending[d] = struct{}{}
		if k.walkNotified != nil {
			k.walkNotified[d] = struct{}{}
		}
	}
	k.pmu.Unlock()
	k.poke()
}

// keeperEvents is what the events since the last pass asked for.
type keeperEvents struct {
	pending         map[netip.Addr]struct{}
	reroute, rekeep bool
	relink          map[uint32]struct{}
}

// takeEvents returns and clears what the events since the last pass asked
// for.
func (k *EncapNeighKeeper) takeEvents() keeperEvents {
	k.pmu.Lock()
	defer k.pmu.Unlock()
	ev := keeperEvents{pending: k.pending, reroute: k.reroute, rekeep: k.rekeep, relink: k.relink}
	k.pending = map[netip.Addr]struct{}{}
	k.relink = map[uint32]struct{}{}
	k.reroute, k.rekeep = false, false
	return ev
}

// carrierUp queues a re-probe of the unresolved next hops on ifindex.
func (k *EncapNeighKeeper) carrierUp(ifindex uint32) {
	k.pmu.Lock()
	k.relink[ifindex] = struct{}{}
	k.pmu.Unlock()
}

func (k *EncapNeighKeeper) setFlag(reroute, rekeep bool) {
	k.pmu.Lock()
	k.reroute = k.reroute || reroute
	k.rekeep = k.rekeep || rekeep
	k.pmu.Unlock()
}

func (k *EncapNeighKeeper) poke() {
	select {
	case k.wake <- struct{}{}:
	default:
	}
}

func (k *EncapNeighKeeper) warnOnce(key, msg string, err error, fields ...zap.Field) {
	text := ""
	if err != nil {
		text = err.Error()
	}
	if v, ok := k.warned[key]; ok && v == text {
		return
	}
	k.warned[key] = text
	if err != nil {
		fields = append(fields, zap.Error(err))
	}
	k.logger.Warn(msg, fields...)
}

// sweepsBeforeDrop is how many complete walks in a row must miss a
// destination before it is dropped: a destination that moves between maps
// while a walk runs, or that one walk misses for any other reason, stays in
// the set.
const sweepsBeforeDrop = 2

// Sweep walks the maps, brings the destination set in line with what they
// hold, resolves all of it and brings the neighbour entries in line. It
// returns the next hops kept.
//
// Pruning is conservative. A destination leaves the set only after
// sweepsBeforeDrop complete walks in a row did not see it, and a
// destination written while a walk runs counts as seen by it. A dropped
// destination written after the walk is resolved again by the next pass. A
// walk that failed part-way may add destinations, never remove them. A
// dropped destination's next hops keep their entries.
func (k *EncapNeighKeeper) Sweep() ([]NeighTarget, error) {
	// Events from before the walk are covered by a complete walk, except a
	// carrier that came back; writes during the walk are collected. A walk
	// that fails part-way covers only what it saw, so the writes from before
	// it count as seen and a route change before it re-resolves the set.
	ev := k.takeEvents()
	k.pmu.Lock()
	k.walkNotified = map[netip.Addr]struct{}{}
	k.pmu.Unlock()
	defer func() {
		k.pmu.Lock()
		k.walkNotified = nil
		k.pmu.Unlock()
	}()
	dsts, werr := k.walk()
	k.pmu.Lock()
	notified := make(map[netip.Addr]struct{}, len(k.walkNotified))
	for d := range k.walkNotified {
		notified[d] = struct{}{}
	}
	k.pmu.Unlock()

	k.mu.Lock()
	defer k.mu.Unlock()
	defer k.syncWatchedLocked()
	k.walkFailed = werr != nil
	seen := make(map[netip.Addr]struct{}, len(dsts)+len(notified))
	for _, d := range dsts {
		seen[d] = struct{}{}
	}
	for d := range notified {
		seen[d] = struct{}{}
	}
	if werr != nil {
		for d := range ev.pending {
			seen[d] = struct{}{}
		}
	}
	list := make([]netip.Addr, 0, len(seen))
	for d := range seen {
		list = append(list, d)
		delete(k.missed, d)
	}
	if werr != nil {
		// Incomplete: add and re-resolve what was seen and what is left
		// unresolved, keep the rest (all of it re-resolved after a route
		// change).
		for d := range k.dests {
			_, failed := k.unresolved[d]
			if _, ok := seen[d]; !ok && (ev.reroute || failed) {
				list = append(list, d)
			}
		}
		err := k.resolveLocked(list, false, ev.relink)
		return k.targetsLocked(), errors.Join(werr, err)
	}
	for d := range k.dests {
		if _, ok := seen[d]; ok {
			continue
		}
		k.missed[d]++
		if k.missed[d] < sweepsBeforeDrop {
			list = append(list, d) // missed once: kept for now
			continue
		}
		delete(k.missed, d)
	}
	err := k.resolveLocked(list, true, ev.relink)
	return k.targetsLocked(), err
}

// pass runs what the events since the last pass asked for, and resolves
// again the destinations an earlier resolution left unresolved. What it
// cannot finish stays for the next pass (unresolved, requeueApplyLocked).
func (k *EncapNeighKeeper) pass() error {
	ev := k.takeEvents()
	k.mu.Lock()
	defer k.mu.Unlock()
	defer k.syncWatchedLocked()
	var dsts []netip.Addr
	if ev.reroute {
		for d := range k.dests {
			dsts = append(dsts, d)
		}
	} else {
		for d := range k.unresolved {
			dsts = append(dsts, d)
		}
	}
	for d := range ev.pending {
		delete(k.missed, d) // written again: in use
		if _, known := k.dests[d]; !known {
			dsts = append(dsts, d)
		}
	}
	if len(dsts) == 0 && !ev.rekeep && len(ev.relink) == 0 {
		return nil
	}
	if len(dsts) == 0 {
		return k.applyLocked(ev.relink)
	}
	return k.resolveLocked(dsts, false, ev.relink)
}

// resolveLocked resolves dsts and merges them into the set: replace makes
// dsts the whole set (a destination not in it is dropped), otherwise they
// are added. A destination resolve may not have found every next hop of
// keeps the ones it had besides those found. Then the neighbour entries are
// brought in line (applyLocked, with relink).
func (k *EncapNeighKeeper) resolveLocked(dsts []netip.Addr, replace bool, relink map[uint32]struct{}) error {
	k.watchResolving(dsts)
	res, rerr := k.res.resolve(dsts)
	if rerr != nil {
		k.warnOnce("resolve", "cannot resolve the next hop of some encapsulation destinations", rerr)
	} else {
		delete(k.warned, "resolve")
	}
	if res.nhObject {
		k.warnOnce("nhobject", "an encapsulation destination is routed through a nexthop object whose next hops "+
			"vinberod cannot read; set net.ipv4.nexthop_compat_mode=1 (it covers IPv6 too) so its neighbour is kept resolved", nil)
	}
	resolved := res.targets
	for d := range res.partial {
		resolved[d] = mergeTargets(resolved[d], k.dests[d])
	}
	for _, d := range dsts {
		if _, failed := res.failed[d]; failed {
			k.unresolved[d] = struct{}{}
		} else {
			delete(k.unresolved, d)
		}
	}
	if replace {
		k.dests = resolved
		for d := range k.unresolved {
			if _, ok := k.dests[d]; !ok {
				delete(k.unresolved, d)
			}
		}
	} else {
		for d, ts := range resolved {
			k.dests[d] = ts
		}
	}
	return errors.Join(rerr, k.applyLocked(relink))
}

func (k *EncapNeighKeeper) dumpDeviceNeighbours(byDev map[neighGroup][]NeighTarget) (map[neighGroup]map[string]netlink.Neigh, []error) {
	dumps := map[neighGroup]map[string]netlink.Neigh{}
	var errs []error
	for g := range byDev {
		neighs, err := k.neigh.list(g.ifindex, g.family)
		if err != nil {
			errs = append(errs, fmt.Errorf("list the neighbours of %d: %w", g.ifindex, err))
			continue
		}
		m := make(map[string]netlink.Neigh, len(neighs))
		for _, n := range neighs {
			m[n.IP.String()] = n
		}
		dumps[g] = m
	}
	return dumps, errs
}

func (k *EncapNeighKeeper) ensureGroupNeighboursLocked(
	ts []NeighTarget,
	dump map[string]netlink.Neigh,
	relink map[uint32]struct{},
) []error {
	var errs []error
	for _, t := range ts {
		key := t.key()
		n, exists := dump[t.IP.String()]
		if exists && neighStatic(n) {
			continue
		}
		if exists && neighManaged(n) {
			if _, up := relink[t.Ifindex]; up && remarkAfterCarrier(n) {
				if err := k.neigh.setManaged(t.Ifindex, t.IP, 0); err != nil {
					k.logger.Debug("cannot re-probe an encapsulation next hop after its carrier came back",
						zap.Uint32("ifindex", t.Ifindex), zap.Stringer("nexthop", t.IP), zap.Error(err))
					errs = append(errs, err)
				}
			}
			continue
		}
		if err := k.neigh.setManaged(t.Ifindex, t.IP, neighProtocol); err != nil {
			k.warnOnce("keep "+key, "cannot keep an encapsulation next hop resolved", err,
				zap.Uint32("ifindex", t.Ifindex), zap.Stringer("nexthop", t.IP))
			errs = append(errs, err)
			continue
		}
		delete(k.warned, "keep "+key)
		if _, mine := k.owned[key]; !mine {
			k.logger.Info("keeping an encapsulation next hop resolved",
				zap.Uint32("ifindex", t.Ifindex), zap.Stringer("nexthop", t.IP))
		}
		k.owned[key] = t
	}
	return errs
}

// applyLocked makes every next hop of the set managed, reading each device's
// neighbours once, and forgets the owned ones no destination uses (their
// entries stay). On the devices in relink, whose carrier came back, it marks
// the unresolved managed entries managed again (remarkAfterCarrier). A
// device whose neighbours could not be listed or made managed is queued for
// the next pass (requeueApplyLocked).
func (k *EncapNeighKeeper) applyLocked(relink map[uint32]struct{}) error {
	wanted := map[string]NeighTarget{}
	for _, ts := range k.dests {
		for _, t := range ts {
			wanted[t.key()] = t
		}
	}
	k.wanted = make(map[string]struct{}, len(wanted))
	k.wantedDevs = map[uint32]struct{}{}
	byDev := map[neighGroup][]NeighTarget{}
	for key, t := range wanted {
		k.wanted[key] = struct{}{}
		k.wantedDevs[t.Ifindex] = struct{}{}
		g := neighGroup{int(t.Ifindex), ipFamily(t.IP)}
		byDev[g] = append(byDev[g], t)
	}
	for key := range k.owned {
		if _, ok := wanted[key]; !ok {
			delete(k.owned, key)
		}
	}
	dumps, errs := k.dumpDeviceNeighbours(byDev)
	failed := map[uint32]struct{}{}
	for g, ts := range byDev {
		dump, ok := dumps[g]
		if !ok {
			failed[uint32(g.ifindex)] = struct{}{}
			continue
		}
		if gerrs := k.ensureGroupNeighboursLocked(ts, dump, relink); len(gerrs) > 0 {
			errs = append(errs, gerrs...)
			failed[uint32(g.ifindex)] = struct{}{}
		}
	}
	k.requeueApplyLocked(failed, relink)
	return errors.Join(errs...)
}

// requeueApplyLocked asks the next pass to check the entries again, and to
// re-probe again the devices of failed whose carrier came back (relink).
// Callers hold mu.
func (k *EncapNeighKeeper) requeueApplyLocked(failed, relink map[uint32]struct{}) {
	if len(failed) == 0 {
		return
	}
	k.pmu.Lock()
	defer k.pmu.Unlock()
	k.rekeep = true
	for dev := range failed {
		if _, up := relink[dev]; up {
			k.relink[dev] = struct{}{}
		}
	}
}

// retryPending reports whether a pass or a sweep has something left to
// retry.
func (k *EncapNeighKeeper) retryPending() bool {
	k.mu.Lock()
	unresolved := len(k.unresolved) > 0 || k.walkFailed
	k.mu.Unlock()
	k.pmu.Lock()
	defer k.pmu.Unlock()
	return unresolved || k.rekeep || len(k.relink) > 0
}

// remarkAfterCarrier reports whether a managed entry is marked managed again
// when its device gets its carrier back: one that is not resolved and
// carries the flags the mark sets, so that the mark changes nothing but its
// state. The kernel keeps the state of a managed entry it marks and probes
// it (neigh_event_send): a failed one at once, one still probing at its next
// solicitation as before. A resolved entry needs nothing.
func remarkAfterCarrier(n netlink.Neigh) bool {
	return n.State&nudValid == 0 && n.Flags&netlink.NTF_EXT_LEARNED != 0 && neighManaged(n)
}

// nudValid is the kernel's NUD_VALID: the states with a usable link-layer
// address.
const nudValid = netlink.NUD_PERMANENT | netlink.NUD_NOARP | netlink.NUD_REACHABLE |
	netlink.NUD_PROBE | netlink.NUD_STALE | netlink.NUD_DELAY

// neighGroup is one device and family, the unit of a neighbour list.
type neighGroup struct{ ifindex, family int }

func (k *EncapNeighKeeper) targetsLocked() []NeighTarget {
	seen := map[string]NeighTarget{}
	for _, ts := range k.dests {
		for _, t := range ts {
			seen[t.key()] = t
		}
	}
	out := make([]NeighTarget, 0, len(seen))
	for _, t := range seen {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].key() < out[j].key() })
	return out
}

// keepsNeigh reports whether a deleted entry is to be made again: the next
// hop is in the set, whoever made its entry.
func (k *EncapNeighKeeper) keepsNeigh(ifindex int, ip net.IP) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	_, wanted := k.wanted[neighKey(uint32(ifindex), ip)]
	return wanted
}

// carrierUpAll queues the re-probe of the next hops on every device of the
// set and opens its window in rearm, as a carrier that came back on each
// would. It reports whether one was queued.
func (k *EncapNeighKeeper) carrierUpAll(rearm map[int32]time.Time) bool {
	k.mu.Lock()
	devs := make([]uint32, 0, len(k.wantedDevs))
	for dev := range k.wantedDevs {
		devs = append(devs, dev)
	}
	k.mu.Unlock()
	for _, dev := range devs {
		k.carrierUp(dev)
		rearm[int32(dev)] = time.Now().Add(encapNeighCarrierWindow)
	}
	return len(devs) > 0
}

// hasNexthopsOn reports whether a next hop of the set is on ifindex.
func (k *EncapNeighKeeper) hasNexthopsOn(ifindex int) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	_, ok := k.wantedDevs[uint32(ifindex)]
	return ok
}

// Run sweeps once and then follows writes, route changes, deleted entries,
// carrier changes and the resweep until ctx ends or stop is called. It
// subscribes before the sweep reads anything, so a change while the sweep
// runs reaches the watch, and returns after the sweep; the watch runs in the
// background. stop returns once a pass or sweep in progress is over and the
// watch reads no map any more, so the caller calls it before it closes the
// maps.
func (k *EncapNeighKeeper) Run(ctx context.Context) (stop func(), err error) {
	routes, neighs, links, err := k.subscribe()
	if err != nil {
		return nil, err
	}
	if _, err := k.Sweep(); err != nil {
		k.logger.Warn("initial encapsulation next-hop sweep incomplete", zap.Error(err))
	}
	return runUntilStopped(ctx, func(ctx context.Context) { k.watch(ctx, routes, neighs, links) }), nil
}

// subscribe opens the subscriptions the watch follows.
func (k *EncapNeighKeeper) subscribe() (*routeSub, *neighSub, *linkSub, error) {
	routes, err := k.subRoutes()
	if err != nil {
		return nil, nil, nil, fmt.Errorf("subscribe to route updates: %w", err)
	}
	neighs, err := k.subNeighs()
	if err != nil {
		close(routes.done)
		return nil, nil, nil, err
	}
	links, err := k.subLinks()
	if err != nil {
		close(routes.done)
		close(neighs.done)
		return nil, nil, nil, err
	}
	return routes, neighs, links, nil
}

type neighSub struct {
	updates chan netlink.NeighUpdate
	done    chan struct{}
}

func (k *EncapNeighKeeper) subscribeNeighs() (*neighSub, error) {
	s := &neighSub{updates: make(chan netlink.NeighUpdate, 256), done: make(chan struct{})}
	if err := netlink.NeighSubscribeWithOptions(s.updates, s.done, netlink.NeighSubscribeOptions{
		ErrorCallback: k.neighSt.OnError,
	}); err != nil {
		close(s.done)
		return nil, fmt.Errorf("subscribe to neighbour updates: %w", err)
	}
	return s, nil
}

type linkSub struct {
	updates chan netlink.LinkUpdate
	done    chan struct{}
}

func (k *EncapNeighKeeper) subscribeLinks() (*linkSub, error) {
	s := &linkSub{updates: make(chan netlink.LinkUpdate, 256), done: make(chan struct{})}
	if err := netlink.LinkSubscribeWithOptions(s.updates, s.done, netlink.LinkSubscribeOptions{
		ErrorCallback: k.linkSt.OnError,
	}); err != nil {
		close(s.done)
		return nil, fmt.Errorf("subscribe to link updates: %w", err)
	}
	return s, nil
}

// drain reads ch until it is closed.
func drain[T any](ch <-chan T) {
	for range ch {
	}
}

// carrierState is what the link updates said of each device's carrier.
type carrierState map[int32]bool

// cameUp records u and reports whether its device got its carrier back: it
// is up with a carrier (IFF_UP and IFF_LOWER_UP) and was not, or was not
// seen yet.
func (c carrierState) cameUp(u netlink.LinkUpdate) bool {
	if u.Family == unix.AF_BRIDGE {
		return false // a bridge port's own message
	}
	ifindex := u.Index
	if u.Header.Type == unix.RTM_DELLINK {
		delete(c, ifindex)
		return false
	}
	up := u.Flags&unix.IFF_UP != 0 && u.Flags&unix.IFF_LOWER_UP != 0
	was, seen := c[ifindex]
	c[ifindex] = up
	return up && (!seen || !was)
}

func (k *EncapNeighKeeper) handleNeighUpdate(u netlink.NeighUpdate, rearm map[int32]time.Time, pending func()) {
	switch {
	case u.Type == unix.RTM_DELNEIGH && k.keepsNeigh(u.LinkIndex, u.IP):
		k.setFlag(false, true)
		pending()
	case u.Type == unix.RTM_NEWNEIGH && u.State == netlink.NUD_FAILED:
		dev := int32(u.LinkIndex)
		if until, ok := rearm[dev]; ok && time.Now().Before(until) && k.keepsNeigh(u.LinkIndex, u.IP) {
			delete(rearm, dev)
			k.carrierUp(uint32(dev))
			pending()
		}
	}
}

func (k *EncapNeighKeeper) handleLinkUpdate(u netlink.LinkUpdate, carrier carrierState, rearm map[int32]time.Time, pending func()) {
	if carrier.cameUp(u) && k.hasNexthopsOn(int(u.Index)) {
		k.carrierUp(uint32(u.Index))
		pending()
		rearm[u.Index] = time.Now().Add(encapNeighCarrierWindow)
	} else if !carrier[u.Index] {
		delete(rearm, u.Index) // down again, or gone
	}
}

func watchChannels(routes *routeSub, neighs *neighSub, links *linkSub) (<-chan netlink.RouteUpdate, <-chan struct{}, <-chan netlink.NeighUpdate, <-chan netlink.LinkUpdate) {
	var (
		routesC   <-chan netlink.RouteUpdate
		nexthopsC <-chan struct{}
		neighsC   <-chan netlink.NeighUpdate
		linksC    <-chan netlink.LinkUpdate
	)
	if routes != nil {
		routesC, nexthopsC = routes.routes, routes.nexthops
	}
	if neighs != nil {
		neighsC = neighs.updates
	}
	if links != nil {
		linksC = links.updates
	}
	return routesC, nexthopsC, neighsC, linksC
}

func (k *EncapNeighKeeper) retryRouteSub(reroute func()) (*routeSub, <-chan time.Time) {
	sub, err := k.subRoutes()
	if err != nil {
		return nil, time.After(k.routeSt.Failed(err))
	}
	k.routeSt.Restored()
	reroute()
	return sub, nil
}

func (k *EncapNeighKeeper) retryNeighSub(pending func()) (*neighSub, <-chan time.Time) {
	sub, err := k.subNeighs()
	if err != nil {
		return nil, time.After(k.neighSt.Failed(err))
	}
	k.neighSt.Restored()
	k.setFlag(false, true)
	pending()
	return sub, nil
}

func (k *EncapNeighKeeper) retryLinkSub(rearm map[int32]time.Time, pending func()) (*linkSub, carrierState, <-chan time.Time) {
	sub, err := k.subLinks()
	if err != nil {
		return nil, nil, time.After(k.linkSt.Failed(err))
	}
	k.linkSt.Restored()
	carrier := carrierState{}
	clear(rearm)
	if k.resyncCarrier(carrier, rearm) {
		pending()
	}
	return sub, carrier, nil
}

// watch follows the subscriptions until ctx ends. A subscription that ends
// is subscribed again after a wait that grows with each failed attempt
// (netlinksub), while the rest of the watch, the resweep included, goes on.
// One that comes back resyncs what its events cover: the set is re-resolved
// (routes), every kept entry is checked (neighbours), or every device up
// with its carrier counts as having got it back (links). What a pass or
// sweep could not finish is retried by a pass after a wait (retryBackoff).
func (k *EncapNeighKeeper) watch(ctx context.Context, routes *routeSub, neighs *neighSub, links *linkSub) {
	defer func() {
		if routes != nil {
			close(routes.done)
			go drain(routes.routes)
		}
		if neighs != nil {
			close(neighs.done)
			go drain(neighs.updates)
		}
		if links != nil {
			close(links.done)
			go drain(links.updates)
		}
	}()
	carrier := carrierState{}
	rearm := map[int32]time.Time{}
	resweep := time.NewTicker(k.resweep)
	defer resweep.Stop()
	timer := time.NewTimer(encapNeighDebounce)
	timer.Stop()
	var fire <-chan time.Time
	pending := func() {
		if fire == nil {
			timer.Reset(encapNeighDebounce)
			fire = timer.C
		}
	}
	reroute := func() {
		k.setFlag(true, false)
		pending()
	}
	tables := routeTables{list: k.ruleTables, stale: true}
	rulesChanged := func() {
		tables.stale = true
		reroute()
	}
	var routeRetry, neighRetry, linkRetry <-chan time.Time
	retry := retryBackoff{min: k.retryMin}
	retry.settle(k.retryPending())
	routesDown := func() {
		close(routes.done)
		go drain(routes.routes)
		routes = nil
		routeRetry = time.After(k.routeSt.Ended())
	}
	for {
		routesC, nexthopsC, neighsC, linksC := watchChannels(routes, neighs, links)
		var skipped <-chan struct{}
		if routes != nil {
			skipped = routes.skipped
		}
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case u, ok := <-routesC:
			if !ok {
				routesDown()
				continue
			}
			if tables.reached(u) && k.routeContains(u) {
				reroute()
			}
		case _, ok := <-nexthopsC:
			if !ok {
				routesDown()
				continue
			}
			rulesChanged()
		case <-skipped: // a route message the library could not decode
			reroute()
		case <-routeRetry:
			routes, routeRetry = k.retryRouteSub(rulesChanged)
		case u, ok := <-neighsC:
			if !ok {
				close(neighs.done)
				neighs = nil
				neighRetry = time.After(k.neighSt.Ended())
				continue
			}
			k.handleNeighUpdate(u, rearm, pending)
		case <-neighRetry:
			neighs, neighRetry = k.retryNeighSub(pending)
		case u, ok := <-linksC:
			if !ok {
				close(links.done)
				links = nil
				linkRetry = time.After(k.linkSt.Ended())
				continue
			}
			k.handleLinkUpdate(u, carrier, rearm, pending)
		case <-linkRetry:
			var nextCarrier carrierState
			links, nextCarrier, linkRetry = k.retryLinkSub(rearm, pending)
			if nextCarrier != nil {
				carrier = nextCarrier
			}
		case <-k.wake:
			pending()
		case <-retry.c:
			retry.c = nil
			retry.settle(k.retryNow())
		case <-resweep.C:
			_, err := k.Sweep()
			retry.settle(k.failedLeft("sweep", err))
		case <-fire:
			fire = nil
			retry.settle(k.failedLeft("pass", k.pass()))
		}
	}
}

// retryNow runs the watch's retry: a sweep if the last walk failed part-way
// (a pass does not walk the maps), a pass otherwise. It reports whether
// something is left to retry.
func (k *EncapNeighKeeper) retryNow() bool {
	if k.retrySweep() {
		_, err := k.Sweep()
		return k.failedLeft("sweep", err)
	}
	return k.failedLeft("pass", k.pass())
}

// retrySweep reports whether the retry is to sweep again: the last walk
// failed part-way. A pass does not walk the maps.
func (k *EncapNeighKeeper) retrySweep() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.walkFailed
}

// failedLeft logs a sweep's or pass's error and reports whether something
// is left to retry: what the error left, or a sweep whose walk failed
// before, which a pass that succeeds does not finish.
func (k *EncapNeighKeeper) failedLeft(what string, err error) bool {
	if err != nil {
		k.logger.Debug("encapsulation next-hop "+what+" incomplete", zap.Error(err))
	} else if !k.retrySweep() {
		return false
	}
	return k.retryPending()
}

// retryBackoff times the watch's retries: the first after min, each one
// after a failure in a row after twice the wait before, up to
// encapNeighRetryMax, and the wait back at min once nothing is left.
type retryBackoff struct {
	min, next time.Duration
	c         <-chan time.Time
	after     func(time.Duration) <-chan time.Time // time.After when nil
}

// settle arms the retry if failed and none is armed, and resets the wait
// otherwise.
func (r *retryBackoff) settle(failed bool) {
	if !failed {
		r.next, r.c = 0, nil
		return
	}
	if r.c != nil {
		return
	}
	if r.next == 0 {
		r.next = r.min
	}
	after := r.after
	if after == nil {
		after = time.After
	}
	r.c = after(r.next)
	r.next = min(2*r.next, encapNeighRetryMax)
}

// resyncCarrier records in c the carrier of every device and, as a carrier
// that came back would, queues the re-probe of the next hops on each device
// up with its carrier and opens its window in rearm. It reports whether one
// was queued.
func (k *EncapNeighKeeper) resyncCarrier(c carrierState, rearm map[int32]time.Time) bool {
	links, err := k.linkList()
	if err != nil {
		// Unknown: any device may have got its carrier back.
		k.logger.Debug("list devices for the carrier state; re-probing the next hops on every device", zap.Error(err))
		return k.carrierUpAll(rearm)
	}
	queued := false
	for _, l := range links {
		a := l.Attrs()
		up := a.RawFlags&unix.IFF_UP != 0 && a.RawFlags&unix.IFF_LOWER_UP != 0
		c[int32(a.Index)] = up
		if up && k.hasNexthopsOn(a.Index) {
			k.carrierUp(uint32(a.Index))
			rearm[int32(a.Index)] = time.Now().Add(encapNeighCarrierWindow)
			queued = true
		}
	}
	return queued
}
