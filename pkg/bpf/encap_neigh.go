package bpf

import (
	"context"
	"errors"
	"fmt"
	"maps"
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
// removes it. fn must not block, and is called with no destination to
// wait for a release already running (holdReleases). The EncapNeighKeeper uses it to resolve a
// new destination at once. TestEncapMapWritersNotify fails when a writer of
// one of those maps does not call encapWriting before it writes.
func (m *MapOperations) SetEncapChangeHook(fn func(dsts []netip.Addr)) {
	if fn == nil {
		m.encapHook.Store(nil)
		return
	}
	m.encapHook.Store(&fn)
}

// encapWriting hands the destinations of a write to the hook before the
// write, and returns the same notification for after it; a writer calls
// `defer m.encapWriting(dsts...)()` before it touches a map. The data plane
// may use an entry as soon as it lands, and a release of a next hop decides
// against the destinations notified so far (releaseLocked): notified only
// after, a write could land, select a next hop and still have it given back.
// The notification after resolves the destination again once the write is
// in. A failed write notifies too: a destination the maps do not hold is
// dropped by the keeper's later resweeps.
func (m *MapOperations) encapWriting(dsts ...netip.Addr) func() {
	if m == nil {
		return func() {}
	}
	// Counted before the notification, which a release excludes (pmu), and
	// until after the second one: a write that waits long between the two
	// (on a lifecycle lock) holds the releases back meanwhile, whatever the
	// keeper did with its first notification.
	m.encapWrites.Add(1)
	m.encapWrote(dsts)
	return func() {
		m.encapWrote(dsts)
		m.encapWrites.Add(-1)
	}
}

// holdReleases holds the keeper's releases back until the returned func
// runs, as a write between its two notifications does (encapWriting), and
// waits for a release already running: a call of the hook with no
// destination takes the lock a release holds. A writer whose BUM rebuild
// follows its write takes it before the write and gives it up after the
// rebuild (a bridge-domain peer created or rewritten, a change to the front
// door's classification): a flood slot looks its peer up from the AC, which
// may select a next hop the keeper's own lookups do not, and only the
// rebuild claims that next hop.
func (m *MapOperations) holdReleases() func() {
	if m == nil {
		return func() {}
	}
	m.encapWrites.Add(1)
	if fn := m.encapHook.Load(); fn != nil {
		(*fn)(nil)
	}
	return func() { m.encapWrites.Add(-1) }
}

// encapWritesInFlight reports whether a write is between its two
// notifications (encapWriting).
func (m *MapOperations) encapWritesInFlight() bool {
	return m != nil && m.encapWrites.Load() > 0
}

func (m *MapOperations) encapWrote(dsts []netip.Addr) {
	// A nil receiver is a caller whose write was refused before any map
	// was touched; the notification has nothing to say.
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

func firstAddr(addrs []netip.Addr) []netip.Addr {
	if len(addrs) == 0 || !addrs[0].Is6() {
		return nil
	}
	return addrs[:1]
}

func ecmpPathDsts(paths []EcmpPath) []netip.Addr {
	var out []netip.Addr
	for _, p := range paths {
		out = append(out, headendDst(p.Entry)...)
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

// EncapDestinations returns every outer IPv6 destination an encapsulation
// can be sent to: the first segment of each headend entry (IPv4 and IPv6
// headends, the MUP sessions, the ECMP paths, the L2 headend circuits and the
// BD peers), the first transport SID of each SR policy, the first segment of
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
	for _, mp := range []*ebpf.Map{
		m.objs.HeadendV4Map, m.objs.HeadendV6Map, m.objs.MupUplinkV4Map, m.objs.MupUplinkV6Map,
		m.objs.EcmpPathMap, m.objs.HeadendL2Map, m.objs.BdPeerMap,
	} {
		var e HeadendEntry
		if err := iterateValues(mp, &e, func() { add(headendDst(&e)) }); err != nil {
			errs = append(errs, err)
		}
	}
	var pol BpfSrPolicyValue
	if err := iterateValues(m.objs.SrPolicyMap, &pol, func() {
		if pol.Len > 0 {
			if a, ok := segmentDst(pol.Segs[0]); ok {
				set[a] = struct{}{}
			}
		}
	}); err != nil {
		errs = append(errs, err)
	}
	var svc ServiceIngressEntry
	if err := iterateValues(m.objs.ServiceIngressMap, &svc, func() { add(serviceIngressDst(&svc)) }); err != nil {
		errs = append(errs, err)
	}
	if err := m.adCacheDsts(set); err != nil {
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

// adCacheDsts adds to set the destination of each End.AD cached header. A
// forward packet rewrites a row in place, its sequence counter odd while it
// writes (srv6_endpoint_proxy.h): a row is read again until two reads agree
// on an even counter, as the return path does, and a row that does not
// settle fails the read, since its destination may be either header's.
func (m *MapOperations) adCacheDsts(set map[netip.Addr]struct{}) error {
	mp := m.objs.AdCacheMap
	if mp == nil {
		return nil
	}
	key := make([]byte, mp.KeySize())
	var ad AdCacheVal
	var unsettled int
	it := mp.Iterate()
	for it.Next(key, &ad) {
		if !settleAdCacheRow(mp, key, &ad) {
			unsettled++
			continue
		}
		// The cached outer IPv6 header, ready to prepend: DA at offset 24.
		if ad.Valid != 0 && ad.HdrLen >= 40 {
			var da [IPv6AddrLen]byte
			copy(da[:], ad.Hdr[24:40])
			if a, ok := segmentDst(da); ok {
				set[a] = struct{}{}
			}
		}
	}
	if err := it.Err(); err != nil {
		return fmt.Errorf("iterate %s: %w", mp.String(), err)
	}
	if unsettled > 0 {
		return fmt.Errorf("%s: %d rows kept changing while read", mp.String(), unsettled)
	}
	return nil
}

// settleAdCacheRow reads the End.AD cache row of key again until two reads
// agree on an even sequence counter, starting from ad, and leaves the agreed
// row in ad. A row deleted meanwhile is left invalid. It reports whether the
// row settled.
func settleAdCacheRow(mp *ebpf.Map, key []byte, ad *AdCacheVal) bool {
	for range 4 {
		var again AdCacheVal
		if err := mp.Lookup(key, &again); err != nil {
			ad.Valid = 0
			return errors.Is(err, ebpf.ErrKeyNotExist)
		}
		if ad.Seq%2 == 0 && again.Seq == ad.Seq {
			return true
		}
		*ad = again
	}
	return false
}

// seededEncapDestinations returns the encapsulation destinations the data
// plane writes, with no notification: those of the End.AD cached headers,
// which a forward packet seeds. What it read is returned with an error too.
func (m *MapOperations) seededEncapDestinations() ([]netip.Addr, error) {
	if m == nil {
		return nil, nil
	}
	set := map[netip.Addr]struct{}{}
	err := m.adCacheDsts(set)
	return slices.Collect(maps.Keys(set)), err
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
// Both results' next hops are kept.
type resolver struct {
	dumpMain func() ([]netlink.Route, error)
	ruleGet  func(dst net.IP) ([]netlink.Route, error)
}

func defaultResolver() resolver {
	return resolver{
		dumpMain: func() ([]netlink.Route, error) {
			return netlinksub.ListTableRoutes(netlink.FAMILY_V6, mainTableID)
		},
		ruleGet: func(dst net.IP) ([]netlink.Route, error) {
			return netlinksub.MatchedRoute(dst)
		},
	}
}

// resolution is what one resolution found.
type resolution struct {
	// targets are the next hops of each destination.
	targets map[netip.Addr][]NeighTarget
	// partial are the destinations a failed lookup may have left without
	// some of their next hops: their next hops so far are kept as well
	// (resolveLocked).
	partial map[netip.Addr]struct{}
	// unreadable are the destinations with a route whose next hops cannot
	// be read (see routeTargets).
	unreadable map[netip.Addr]struct{}
	// undecoded is the error of a dump of the main table that came without
	// the routes' encapsulations (netlinksub.RoutesUndecodedError), which a
	// next hop does not need.
	undecoded error
	// leftOut are the destinations of a resolution whose main-table dump left
	// out routes it could not decode even so: one may be a destination's
	// longest match. Like unreadable ones, they keep what they had and hold
	// releases back, with no retry: the route stays as it is.
	leftOut map[netip.Addr]struct{}
}

// resolve returns the next hops of each destination. A failed lookup is in
// the error, and its destination in partial. A failed dump of the main table
// makes every destination partial, and the routes it returned are not used:
// an interrupted dump may lack a destination's longest match, and a shorter
// one would make a next hop no lookup selects managed. The rule lookups
// still run.
func (r resolver) resolve(dsts []netip.Addr) (*resolution, error) {
	res := &resolution{targets: make(map[netip.Addr][]NeighTarget, len(dsts)), partial: map[netip.Addr]struct{}{}, unreadable: map[netip.Addr]struct{}{}}
	if len(dsts) == 0 {
		return res, nil
	}
	var errs []error
	routes, err := r.dumpMain()
	var undecoded *netlinksub.RoutesUndecodedError
	switch {
	case err == nil:
	case errors.As(err, &undecoded) && !errors.Is(err, netlink.ErrDumpInterrupted):
		res.undecoded = err
		if undecoded.LeftOut > 0 {
			res.leftOut = addrSet(dsts)
		}
	default:
		errs = append(errs, fmt.Errorf("dump the main table: %w", err))
		for _, d := range dsts {
			res.partial[d] = struct{}{}
		}
		routes = nil
	}
	main := newMainTable(routes)
	for _, d := range dsts {
		ip := net.IP(d.AsSlice())
		seen := map[string]struct{}{}
		var targets []NeighTarget
		addAll := func(ts []NeighTarget, nh bool) {
			if nh {
				res.unreadable[d] = struct{}{}
			}
			for _, t := range ts {
				if _, dup := seen[t.key()]; !dup {
					seen[t.key()] = struct{}{}
					targets = append(targets, t)
				}
			}
		}
		if rt, ok := main.lookup(d); ok {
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
			res.partial[d] = struct{}{}
			errs = append(errs, fmt.Errorf("route lookup for %s: %w", d, err))
		}
		res.targets[d] = targets
	}
	return res, errors.Join(errs...)
}

// addrSet is the set of addrs.
func addrSet(addrs []netip.Addr) map[netip.Addr]struct{} {
	set := make(map[netip.Addr]struct{}, len(addrs))
	for _, a := range addrs {
		set[a] = struct{}{}
	}
	return set
}

// withKept adds to ts the next hops in kept it does not hold.
func withKept(ts, kept []NeighTarget) []NeighTarget {
	for _, t := range kept {
		if !slices.ContainsFunc(ts, func(o NeighTarget) bool { return o.key() == t.key() }) {
			ts = append(ts, t)
		}
	}
	return ts
}

// ===== Neighbour entries =====

// neighOps is the neighbour-table surface of the keeper; tests replace it.
// list with ifindex 0 lists every device's entries of the family; get reads
// one entry. setManaged marks an entry managed (setNeighManaged);
// makeNeighManaged decides how.
type neighOps struct {
	list       func(ifindex, family int) ([]neighEntry, error)
	get        func(ifindex uint32, ip net.IP) (neighEntry, bool, error)
	setManaged func(ifindex uint32, ip net.IP, how neighMark) error
	del        func(n netlink.Neigh) error
}

// kernelNeighOps are the kernel's neighbour table, whose entries are made
// managed with proto (neighProtocol or bumNeighProtocol).
func kernelNeighOps(proto uint8) neighOps {
	return neighOps{
		list: listNeighbours,
		get:  getNeighbour,
		setManaged: func(ifindex uint32, ip net.IP, how neighMark) error {
			return setNeighManaged(ifindex, ip, how, proto)
		},
		del: func(n netlink.Neigh) error {
			// Only the key: the kernel deletes the entry whatever flags it
			// carries.
			return netlink.NeighDel(&netlink.Neigh{LinkIndex: n.LinkIndex, Family: ipFamily(n.IP), IP: n.IP})
		},
	}
}

// neighProtocol is the protocol (NDA_PROTOCOL) of the managed neighbour
// entries the encapsulation next-hop keeper makes (`ip neigh show proto
// 240`). A vinberod that starts again tells by it the entries an earlier
// keeper made from those of others, and gives back the ones nothing uses any
// more.
const neighProtocol = 240

// bumNeighProtocol is the protocol of the managed neighbour entries the BUM
// flood slots make (KeepNeighResolved). No vinberod deletes those: a lookup
// from an AC, which the keeper does not make, may still use one no slot uses
// any more. They are left for the operator (`ip neigh flush proto 241`).
const bumNeighProtocol = 241

// neighEntry is a neighbour entry with its protocol, which the netlink
// library does not read.
type neighEntry struct {
	netlink.Neigh
	Protocol uint8
}

// ours reports whether the entry is still the managed one the keeper made
// (neighProtocol). NUD_NOARP alone does not say otherwise: an entry on a
// device without ARP starts in it. A permanent one, and one that lost the
// extern_learn vinberod sets, was replaced by someone since: the kernel keeps
// the protocol of an entry when the new one names none.
func (n neighEntry) ours() bool {
	return n.Protocol == neighProtocol && neighManaged(n.Neigh) && n.Flags&netlink.NTF_EXT_LEARNED != 0 &&
		n.State&netlink.NUD_PERMANENT == 0
}

// listNeighbours lists the neighbour entries of family on ifindex (every
// device for 0), with their protocol, as netlink.NeighList does without it.
func listNeighbours(ifindex, family int) ([]neighEntry, error) {
	req := nl.NewNetlinkRequest(unix.RTM_GETNEIGH, unix.NLM_F_DUMP)
	req.AddData(&netlink.Ndmsg{Family: uint8(family), Index: uint32(ifindex)})
	msgs, err := req.Execute(unix.NETLINK_ROUTE, unix.RTM_NEWNEIGH)
	if err != nil {
		return nil, err
	}
	out := make([]neighEntry, 0, len(msgs))
	for _, m := range msgs {
		n, err := decodeNeighbour(m)
		if err != nil || ifindex != 0 && n.LinkIndex != ifindex || family != 0 && n.Family != family {
			continue
		}
		out = append(out, n)
	}
	return out, nil
}

// getNeighbour reads the neighbour entry of ip on ifindex, and reports false
// if there is none (the device being gone included).
func getNeighbour(ifindex uint32, ip net.IP) (neighEntry, bool, error) {
	req := nl.NewNetlinkRequest(unix.RTM_GETNEIGH, 0)
	req.AddData(&netlink.Ndmsg{Family: uint8(ipFamily(ip)), Index: ifindex})
	req.AddData(nl.NewRtAttr(netlink.NDA_DST, ipBytes(ip)))
	msgs, err := req.Execute(unix.NETLINK_ROUTE, unix.RTM_NEWNEIGH)
	switch {
	case errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENODEV):
		return neighEntry{}, false, nil
	case err != nil:
		return neighEntry{}, false, err
	case len(msgs) == 0:
		return neighEntry{}, false, errors.New("no answer to a neighbour read")
	}
	n, err := decodeNeighbour(msgs[0])
	return n, err == nil, err
}

// decodeNeighbour decodes a neighbour message. The address is NDA_DST's: on
// an IPv6 tunnel device the library puts the link-layer address, the tunnel's
// remote, in its place.
func decodeNeighbour(m []byte) (neighEntry, error) {
	n, err := netlink.NeighDeserialize(m)
	if err != nil {
		return neighEntry{}, err
	}
	e := neighEntry{Neigh: *n}
	attrs, err := nl.ParseRouteAttr(m[(&netlink.Ndmsg{}).Len():])
	if err != nil {
		return neighEntry{}, err
	}
	for _, a := range attrs {
		switch {
		case a.Attr.Type == netlink.NDA_DST:
			e.IP = net.IP(a.Value)
		case a.Attr.Type == netlink.NDA_PROTOCOL && len(a.Value) >= 1:
			e.Protocol = a.Value[0]
		}
	}
	return e, nil
}

// neighMark is how setNeighManaged marks an entry.
type neighMark uint8

const (
	// neighAgain marks a managed entry again to re-probe it. It keeps the
	// protocol it has, and a missing one is ENOENT: made here, it would
	// carry no protocol and nothing would give it back.
	neighAgain neighMark = iota
	// neighNew makes an entry of vinberod's (the protocol given). One that
	// exists is EEXIST: it may be someone else's by now.
	neighNew
	// neighTake makes an existing dynamic entry vinberod's. A missing one
	// is ENOENT.
	neighTake
)

// setNeighManaged makes the neighbour entry of ip on ifindex managed
// (NTF_EXT_MANAGED) and extern_learn, with proto unless how is neighAgain.
func setNeighManaged(ifindex uint32, ip net.IP, how neighMark, proto uint8) error {
	flags := unix.NLM_F_REPLACE | unix.NLM_F_ACK
	if how == neighNew {
		flags = unix.NLM_F_CREATE | unix.NLM_F_EXCL | unix.NLM_F_ACK
	}
	req := nl.NewNetlinkRequest(unix.RTM_NEWNEIGH, flags)
	req.AddData(&netlink.Ndmsg{
		Family: uint8(ipFamily(ip)), Index: ifindex, State: netlink.NUD_NONE, Flags: netlink.NTF_EXT_LEARNED,
	})
	req.AddData(nl.NewRtAttr(netlink.NDA_DST, ipBytes(ip)))
	req.AddData(nl.NewRtAttr(netlink.NDA_FLAGS_EXT, nl.Uint32Attr(netlink.NTF_EXT_MANAGED)))
	if how != neighAgain {
		req.AddData(nl.NewRtAttr(netlink.NDA_PROTOCOL, nl.Uint8Attr(proto)))
	}
	_, err := req.Execute(unix.NETLINK_ROUTE, 0)
	return err
}

// makeNeighManaged makes the entry of ip on ifindex a managed one of
// vinberod's, and reports whether it is now the keeper's (ours). A static
// entry, and one someone else made managed, stay as they are. It reads the entry first, as the kernel
// gives whatever entry is there vinberod's protocol; a dynamic entry that
// someone makes managed between the two calls cannot be told.
func makeNeighManaged(ops neighOps, ifindex uint32, ip net.IP) (bool, error) {
	for range 3 {
		n, exists, err := ops.get(ifindex, ip)
		if err != nil {
			return false, fmt.Errorf("read the neighbour %s on %d: %w", ip, ifindex, err)
		}
		if exists && (neighStatic(n.Neigh) || neighManaged(n.Neigh)) {
			return n.ours(), nil
		}
		how, changed := neighNew, unix.EEXIST
		if exists {
			how, changed = neighTake, unix.ENOENT
		}
		if err := ops.setManaged(ifindex, ip, how); !errors.Is(err, changed) {
			return err == nil, err
		}
	}
	return false, fmt.Errorf("the neighbour %s on %d keeps changing", ip, ifindex)
}

// ipBytes is ip in its family's length.
func ipBytes(ip net.IP) []byte {
	if v4 := ip.To4(); v4 != nil {
		return v4
	}
	return ip.To16()
}

func ipFamily(ip net.IP) int {
	if ip.To4() != nil {
		return netlink.FAMILY_V4
	}
	return netlink.FAMILY_V6
}

// bumNeighClaims holds the next hops KeepNeighResolved made managed for the
// BUM flood slots. The keeper never gives those back.
var bumNeighClaims sync.Map

// bumNeighMu makes a claim with the read of its entry (KeepNeighResolved),
// and the keeper's check of the claims with its delete (releaseLocked), one
// step each: otherwise a slot could claim an entry, find it managed, and lose
// it to a delete decided before the claim. The keeper's check of the claims
// with its change of an entry (makeManaged) is one step too. It is taken
// inside the BUM sync's mutex and the keeper's mu, and outside the keeper's
// pmu.
var bumNeighMu sync.Mutex

// ReleaseNeighResolved forgets the claim of a next hop KeepNeighResolved
// kept and no flood slot uses any more. Its managed entry stays: it carries
// bumNeighProtocol (claimNeigh), whoever made it, and no vinberod deletes it.
// A claim whose last KeepNeighResolved failed stays (bumNeighUnsettled).
func ReleaseNeighResolved(ifindex uint32, ip net.IP) {
	key := neighKey(ifindex, ip)
	if _, unsettled := bumNeighUnsettled.Load(key); unsettled {
		return // the entry may still be the keeper's
	}
	bumNeighClaims.Delete(key)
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
//   - a deleted neighbour entry of a next hop in the set, or of one the
//     keeper made, is made managed again, whoever made it managed first: a
//     device that loses its carrier flushes its neighbours, managed ones
//     included;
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
// A next hop no destination has used for encapNeighReleaseGrace is given
// back by the next resolution of the whole set: the managed entry the keeper
// made is deleted. Entries that were static (permanent, noarp),
// made managed by someone else, or kept for the BUM flood slots are left
// alone. Every entry the keeper makes managed carries neighProtocol, so it
// also gives back, unless the BUM flood slots hold them, the entries an
// earlier vinberod's keeper made (adoptEarlierLocked). The BUM flood slots'
// entries carry bumNeighProtocol and are never given back, as an AC's lookup
// may use one. An entry the keeper made again after a flush is its own,
// unless the BUM flood slots hold it. Each pass lists the
// neighbour table once per device and family, and reads an entry alone again
// right before it marks or deletes it.
type EncapNeighKeeper struct {
	walk func() ([]netip.Addr, error)
	// walkSeeded reads the destinations the data plane writes with no
	// notification (seededEncapDestinations), which a resolution of the
	// whole set outside a sweep reads before it gives a next hop back.
	walkSeeded func() ([]netip.Addr, error)
	res        resolver
	neigh      neighOps
	logger     *zap.Logger
	resweep    time.Duration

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
	// linkEncap is a device's encapsulation type (LinkAttrs.EncapType):
	// on an IPv6 tunnel ("tunnel6") the library gives a neighbour update the
	// link-layer address, the tunnel's remote, for its address.
	linkEncap func(ifindex int) (string, error)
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
	// walkNotified collects what is written while a sweep runs, from the
	// start of its walk to the end of its releases (nil when no sweep
	// runs): the sweep keeps it whatever the walk saw.
	walkNotified map[netip.Addr]struct{}
	// watched are the destinations a route change is checked against
	// (routeContains): the set as of the last pass or sweep, and the ones
	// a resolution is reading routes for, added before it reads any.
	watched map[netip.Addr]struct{}

	// mu guards the set and the owned entries, and is held by a pass.
	mu sync.Mutex
	// missed counts, per destination, the complete walks in a row that did
	// not see it; it is dropped at sweepsBeforeRelease.
	missed map[netip.Addr]int
	// dests is the destination set with each one's next hops.
	dests map[netip.Addr][]NeighTarget
	// dropped holds, while a sweep runs, the destinations it drops with
	// their next hops, so that one written before its next hop is given back
	// goes back into the set instead (releaseLocked).
	dropped map[netip.Addr][]NeighTarget
	// beforeReleaseDel, when set (tests), runs right before a released
	// entry is deleted, with pmu held.
	beforeReleaseDel func(NeighTarget)
	// owned are the next hops whose managed entry this keeper made, or an
	// earlier vinberod's keeper made (adoptEarlierLocked).
	owned map[string]NeighTarget
	// idleSince holds when a pass or sweep first found an owned next hop
	// used by no destination, since it was last used or a user was last not
	// known; releaseGrace is how long it stays so before it is given back,
	// and now reads the clock (tests replace both).
	idleSince    map[string]time.Time
	releaseGrace time.Duration
	now          func() time.Time
	// unadopted are the families whose entries of an earlier vinberod are
	// still to be taken over.
	unadopted []int
	// walked says the last walk of the maps was complete, and unresolved
	// holds the destinations of the set whose last resolution was not: true
	// for a failed lookup, which a retry makes again, false for a route
	// whose next hops cannot be read. Until both are in order an owned next
	// hop may have a user the keeper does not know of, and none is given
	// back (usersKnownLocked).
	walked     bool
	unresolved map[netip.Addr]bool
	// seededUnread says the last read of the End.AD cache failed
	// (addSeededLocked), until a read or a complete walk succeeds: like an
	// incomplete walk, it may hide a user.
	seededUnread bool
	// bumKnown says the BUM devmap sync knows every next hop its flood
	// slots use; before that an entry may be one a slot has not claimed yet.
	bumKnown func() bool
	// bumUnknown counts the BUM sync's rebuilds that ended unsure, and
	// bumUnknownSeen is its value when idleLocked last ran: a rebuild that
	// ended unsure between two passes starts the wait before a release
	// again.
	bumUnknown     func() uint64
	bumUnknownSeen uint64
	// bumSettled says the BUM sync's last rebuild that ended knew every
	// next hop; one in progress does not stop a wait.
	bumSettled func() bool
	// writing says a map write is between its two notifications
	// (encapWritesInFlight): a release waits for it, as it may have been
	// notified long before it lands.
	writing func() bool
	// claim makes an entry a BUM flood slot claims the slots' (claimNeigh);
	// tests replace it.
	claim func(ifindex uint32, ip net.IP) error
	// recheck and reprobe are what is left of a check of the neighbour
	// entries that failed: every kept entry is to be checked again, and the
	// unresolved ones on the devices in reprobe marked again.
	recheck bool
	reprobe map[uint32]struct{}
	// relinked are the devices whose carrier re-probe the last pass ran: a
	// destination it rescues afterwards has its next hops there re-probed by
	// the next pass (rescuePLocked).
	relinked map[uint32]struct{}
	// regone are the owned entries that were deleted (deletedNeigh), or may
	// have been while the neighbour subscription was down (regoneAllOwned):
	// the next pass makes again those no destination uses then, so that a
	// route that takes one back within the release grace finds it resolved.
	// The pass makes the set's next hops again anyway.
	regone map[string]struct{}
	// wanted and wantedDevs are the next hops of the set and their
	// devices, as of the last pass; the watch reads them.
	wanted     map[string]struct{}
	wantedDevs map[uint32]struct{}
	// warned holds what was logged, so a lasting condition logs once.
	warned map[string]string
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

// encapNeighReleaseGrace is how long a next hop stays unused, with every
// user known, before the keeper gives it back. A next hop that leaves a
// route for a moment (a member removed from a nexthop group and added back,
// an uplink that goes down and up) keeps its resolved entry: a deleted one
// is made again unresolved, and until the kernel resolves it, a retransmit
// interval later, a hash-threshold multipath route leaves that gateway out,
// so what is looked up meanwhile (the BUM flood slots' uplinks) moves to the
// other gateways. Only a resolution of the whole set gives a next hop back
// (a sweep, a pass after a route change, or a retry after a failed check):
// another pass may hold routes that changed while the route subscription was
// down. A next hop a route change left is given back 15 to 45 s later; one
// only a destination that left the maps used, at least 15 s after
// sweepsBeforeRelease sweeps missed it in a row (60 to 90 s after it left
// with sweeps alone). Half the resweep interval, so that the sweep after the
// one that found it unused is late enough.
const encapNeighReleaseGrace = encapNeighResweep / 2

// encapNeighDebounce coalesces a burst of writes or route changes into one
// pass.
const encapNeighDebounce = 200 * time.Millisecond

// encapNeighRetryMin and encapNeighRetryMax bound the wait before a pass or
// sweep that failed is run again (keeperRetry); it doubles with each failure
// in a row.
const (
	encapNeighRetryMin = time.Second
	encapNeighRetryMax = encapNeighResweep
)

// keeperRetry runs again a pass or sweep that failed. What one could not
// finish waits in the keeper (unresolved, recheck, reprobe) for the retry or
// the next sweep; an event meanwhile does not end the wait. A pass resolves
// the waiting destinations again only for a route change that has it resolve
// the whole set. The retry of a pass is a pass (retryPass),
// and a sweep that only a sweep can finish (errNeedsSweep) is retried as one.
// The wait doubles with each failed retry, from encapNeighRetryMin to
// encapNeighRetryMax, and a sweep or retry that succeeds resets it. Only the
// watch goroutine uses it.
type keeperRetry struct {
	c     <-chan time.Time // fires the retry; nil when none is due
	wait  time.Duration
	sweep bool // the retry is a sweep
}

// done records how a pass or sweep ended. all says it took up everything
// that was left over: a sweep or a retry did, a pass for an event did not.
func (r *keeperRetry) done(err error, all bool) {
	if err == nil {
		if all {
			*r = keeperRetry{}
		}
		return
	}
	r.sweep = r.sweep || errors.Is(err, errNeedsSweep)
	if r.c == nil {
		r.wait = min(max(2*r.wait, encapNeighRetryMin), encapNeighRetryMax)
		r.c = time.After(r.wait)
	}
}

// fired takes the retry that came due and reports whether it is a sweep.
func (r *keeperRetry) fired() bool {
	r.c = nil
	sweep := r.sweep
	r.sweep = false
	return sweep
}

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
		walk:       mapOps.EncapDestinations,
		walkSeeded: mapOps.seededEncapDestinations,
		res:        defaultResolver(),
		neigh:      kernelNeighOps(neighProtocol),
		logger:     logger.Named("encap.neigh"),
		resweep:    encapNeighResweep,
		wake:       make(chan struct{}, 1),
		pending:    map[netip.Addr]struct{}{},
		watched:    map[netip.Addr]struct{}{},
		relink:     map[uint32]struct{}{},
		dests:      map[netip.Addr][]NeighTarget{},
		missed:     map[netip.Addr]int{},
		owned:      map[string]NeighTarget{},
		warned:     map[string]string{},

		idleSince:    map[string]time.Time{},
		releaseGrace: encapNeighReleaseGrace,
		now:          time.Now,

		unresolved: map[netip.Addr]bool{},
		bumKnown:   mapOps.bumNeighsKnown,
		bumUnknown: mapOps.bumNeighsUnknown,
		bumSettled: mapOps.bumNeighsSettled,
		writing:    mapOps.encapWritesInFlight,
		claim: func(ifindex uint32, ip net.IP) error {
			return claimNeigh(kernelNeighOps(bumNeighProtocol), ifindex, ip)
		},
		reprobe: map[uint32]struct{}{},
		linkEncap: func(ifindex int) (string, error) {
			l, err := netlink.LinkByIndex(ifindex)
			var gone netlink.LinkNotFoundError
			switch {
			case errors.As(err, &gone):
				return "", nil // gone, and its entries with it: no tunnel
			case err != nil:
				return "", err
			}
			return l.Attrs().EncapType, nil
		},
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

// sweepsBeforeRelease is how many complete walks in a row must miss a
// destination before it is dropped (and a next hop only it used is given
// back): a destination that moves between maps while a walk runs, or that
// one walk misses for any other reason, keeps its neighbour.
const sweepsBeforeRelease = 2

// Sweep walks the maps, brings the destination set in line with what they
// hold, resolves all of it and brings the neighbour entries in line. It
// returns the next hops kept.
//
// Pruning is conservative. A destination leaves the set only after
// sweepsBeforeRelease complete walks in a row did not see it, and a
// destination written while a walk runs counts as seen by it. A dropped
// destination written after the walk and before its next hop's entry is
// deleted goes back into the set and keeps the entry; one written after the
// delete is resolved again by the next pass (releaseLocked). A walk that failed
// part-way may add destinations, never remove them, and gives nothing back.
func (k *EncapNeighKeeper) Sweep() ([]NeighTarget, error) {
	// Events from before the walk are covered by it if it is complete,
	// except a carrier that came back and a write notified before it that
	// the walk may not see yet; writes from its start to the end of the
	// releases are collected.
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
	relink := k.takeLeftLocked(ev.relink)
	aerr := k.adoptEarlierLocked()
	k.walked = werr == nil
	if werr == nil {
		k.seededUnread = false // the walk read the End.AD cache
	}
	seen := make(map[netip.Addr]struct{}, len(dsts)+len(notified))
	for _, d := range dsts {
		seen[d] = struct{}{}
	}
	for d := range notified {
		seen[d] = struct{}{}
	}
	// What was written before the walk is added even when the walk missed
	// it: a writer notifies before it writes (encapWriting), and an End.B6
	// SID is published after its aux, so the entry may land after the walk.
	// One that stays absent is dropped once later sweeps miss it. An
	// incomplete walk also keeps the rest.
	maps.Copy(seen, ev.pending)
	for d := range ev.pending {
		if _, known := k.dests[d]; !known {
			// Written before the walk and gone by it, it may have used any
			// next hop meanwhile: the waits start again, as for a new
			// destination that a pass resolves (resolveLocked).
			clear(k.idleSince)
			break
		}
	}
	list := make([]netip.Addr, 0, len(seen))
	for d := range seen {
		list = append(list, d)
		delete(k.missed, d)
	}
	for d := range k.dests {
		if _, ok := seen[d]; ok {
			continue
		}
		if werr != nil {
			list = append(list, d) // resolved again all the same
			continue
		}
		k.missed[d]++
		if k.missed[d] < sweepsBeforeRelease {
			list = append(list, d) // missed once: kept for now
			continue
		}
		delete(k.missed, d)
		if k.dropped == nil {
			k.dropped = map[netip.Addr][]NeighTarget{}
		}
		k.dropped[d] = k.dests[d]
	}
	err := k.resolveLocked(list, true, true, relink)
	k.rescueDroppedLocked() // before the next hops are returned
	if werr != nil {
		werr = fmt.Errorf("%w: walk the encapsulation maps: %w", errNeedsSweep, werr)
	}
	return k.targetsLocked(), errors.Join(werr, aerr, err)
}

// errNeedsSweep marks a sweep that only another sweep finishes: its walk of
// the maps, or its takeover of an earlier vinberod's entries, failed.
var errNeedsSweep = errors.New("sweep incomplete")

// takeLeftLocked takes up the checks of the entries an earlier pass or sweep
// left unfinished, and returns the devices to re-probe: those, and relink.
// What fails again is left again (applyLocked).
func (k *EncapNeighKeeper) takeLeftLocked(relink map[uint32]struct{}) map[uint32]struct{} {
	all := k.reprobe
	maps.Copy(all, relink)
	k.reprobe, k.recheck = map[uint32]struct{}{}, false
	return all
}

// pass runs what the events since the last pass asked for. Its error says
// that something is left to a retry.
func (k *EncapNeighKeeper) pass() error { return k.runEvents(false) }

// retryPass is a pass that also takes up what earlier ones could not finish.
func (k *EncapNeighKeeper) retryPass() error { return k.runEvents(true) }

func (k *EncapNeighKeeper) runEvents(retry bool) error {
	ev := k.takeEvents()
	k.mu.Lock()
	defer k.mu.Unlock()
	defer k.syncWatchedLocked()
	want := map[netip.Addr]struct{}{}
	if retry {
		for d, failed := range k.unresolved {
			if failed {
				want[d] = struct{}{}
			}
		}
		// A check that failed may have been a release: only a resolution
		// of the whole set gives one back.
		ev.reroute = ev.reroute || k.recheck
		ev.relink = k.takeLeftLocked(ev.relink)
	}
	whole, serr := ev.reroute, error(nil)
	if ev.reroute {
		for d := range k.dests {
			want[d] = struct{}{}
		}
		whole, serr = k.addSeededLocked(want)
	}
	for d := range ev.pending {
		delete(k.missed, d) // written again: in use
		if _, known := k.dests[d]; !known {
			want[d] = struct{}{}
		}
	}
	dsts := slices.Collect(maps.Keys(want))
	if len(dsts) == 0 && !ev.rekeep && !ev.reroute && len(ev.relink) == 0 {
		return nil
	}
	if len(dsts) == 0 {
		return errors.Join(serr, k.applyLocked(whole, ev.relink))
	}
	return errors.Join(serr, k.resolveLocked(dsts, false, whole, ev.relink))
}

// addSeededLocked adds to want the destinations the data plane wrote with no
// notification (walkSeeded), which only a walk finds: a resolution of the
// whole set that may give next hops back must know their users. It reports
// whether the set is whole; when the destinations cannot all be read, nothing
// is given back and the waits stop until a read succeeds (seededUnread), as a
// user may be among those not read, and the retry checks again (recheck).
func (k *EncapNeighKeeper) addSeededLocked(want map[netip.Addr]struct{}) (bool, error) {
	seeded, err := k.walkSeeded()
	for _, d := range seeded {
		delete(k.missed, d) // in the maps: in use
		want[d] = struct{}{}
	}
	k.seededUnread = err != nil
	if err != nil {
		k.recheck = true
		return false, fmt.Errorf("read the End.AD cache: %w", err)
	}
	return true, nil
}

// resolveLocked resolves dsts and merges them into the set: replace makes
// dsts the whole set (a destination not in it is dropped), otherwise they
// are added. A destination whose lookup failed keeps the next hops it had
// besides those found, so a failed lookup never gives one back. Then the
// neighbour entries are brought in line (applyLocked, with relink); whole
// says dsts are the whole set, so unused next hops may be given back.
func (k *EncapNeighKeeper) resolveLocked(dsts []netip.Addr, replace, whole bool, relink map[uint32]struct{}) error {
	k.watchResolving(dsts)
	if slices.ContainsFunc(dsts, func(d netip.Addr) bool { _, known := k.dests[d]; return !known }) {
		// A new destination may have used any next hop until a route moved
		// it away before this lookup: the waits start again.
		clear(k.idleSince)
	}
	res, rerr := k.res.resolve(dsts)
	if res.undecoded != nil {
		k.warnOnce("undecoded", "the netlink library cannot decode a route of the main table; "+
			"encapsulation next hops are resolved without the routes' encapsulations", res.undecoded)
	} else if len(dsts) > 0 {
		delete(k.warned, "undecoded")
	}
	if rerr != nil {
		k.warnOnce("resolve", "cannot resolve the next hop of some encapsulation destinations", rerr)
	} else {
		delete(k.warned, "resolve")
	}
	if len(res.unreadable) > 0 {
		k.warnOnce("nhobject", "an encapsulation destination is routed through a nexthop object whose next hops "+
			"vinberod cannot read; set net.ipv4.nexthop_compat_mode=1 (it covers IPv6 too) so its neighbour is kept resolved", nil)
	}
	next := k.dests
	if replace {
		next = make(map[netip.Addr][]NeighTarget, len(res.targets))
	}
	for d, ts := range res.targets {
		// A failed lookup, or a route whose next hops cannot be read, may
		// hide a next hop the destination still uses: what it had stays
		// until a complete resolution.
		_, partial := res.partial[d]
		_, unreadable := res.unreadable[d]
		_, leftOut := res.leftOut[d]
		if partial || unreadable || leftOut {
			ts = withKept(ts, k.dests[d])
			k.unresolved[d] = partial
		} else {
			delete(k.unresolved, d)
		}
		next[d] = ts
	}
	k.dests = next
	maps.DeleteFunc(k.unresolved, func(d netip.Addr, _ bool) bool {
		_, in := next[d]
		return !in
	})
	return errors.Join(rerr, k.applyLocked(whole, relink))
}

func (k *EncapNeighKeeper) dumpDeviceNeighbours(byDev map[neighGroup][]NeighTarget) (map[neighGroup]map[string]neighEntry, []error) {
	dumps := map[neighGroup]map[string]neighEntry{}
	var errs []error
	for g := range byDev {
		neighs, err := k.neigh.list(g.ifindex, g.family)
		if err != nil && !errors.Is(err, unix.ENODEV) { // a device gone has none
			errs = append(errs, fmt.Errorf("list the neighbours of %d: %w", g.ifindex, err))
			continue
		}
		m := make(map[string]neighEntry, len(neighs))
		for _, n := range neighs {
			m[n.IP.String()] = n
		}
		dumps[g] = m
	}
	return dumps, errs
}

func (k *EncapNeighKeeper) ensureGroupNeighboursLocked(
	ts []NeighTarget,
	dump map[string]neighEntry,
	relink map[uint32]struct{},
) []error {
	var errs []error
	for _, t := range ts {
		key := t.key()
		n, exists := dump[t.IP.String()]
		if exists && k.adoptable(key, n) {
			k.owned[key] = t // an earlier vinberod's
		}
		if exists && (neighStatic(n.Neigh) || neighManaged(n.Neigh)) && !n.ours() {
			// Someone else's since, if it was the keeper's: made again
			// after a delete only while the set uses it.
			delete(k.owned, key)
		}
		if exists && neighStatic(n.Neigh) {
			continue
		}
		if exists && neighManaged(n.Neigh) {
			if _, up := relink[t.Ifindex]; !up || !remarkAfterCarrier(n.Neigh) {
				continue
			}
			gone, err := k.remark(t)
			if err != nil {
				errs = append(errs, err)
			}
			if !gone {
				continue
			}
			// Flushed or no longer managed since the list: made below.
		}
		if err := k.keepLocked(key, t); err != nil {
			errs = append(errs, err)
		}
	}
	return errs
}

// keepLocked makes the entry of t managed and records whether it is the
// keeper's. A device that went took its entries with it: nothing to keep or
// retry. A next hop the set kept on it (its destination's lookup failed) is
// dropped from the set, as a device made later may take its index.
func (k *EncapNeighKeeper) keepLocked(key string, t NeighTarget) error {
	mine, err := k.makeManaged(t)
	switch {
	case errors.Is(err, unix.ENODEV):
		delete(k.owned, key)
		for d, ts := range k.dests {
			k.dests[d] = slices.DeleteFunc(ts, func(x NeighTarget) bool { return x.key() == key })
		}
		return nil
	case err != nil:
		k.warnOnce("keep "+key, "cannot keep an encapsulation next hop resolved", err,
			zap.Uint32("ifindex", t.Ifindex), zap.Stringer("nexthop", t.IP))
		return err
	}
	delete(k.warned, "keep "+key)
	if !mine {
		delete(k.owned, key) // someone else's since the list
		return nil
	}
	if _, known := k.owned[key]; !known {
		k.logger.Info("keeping an encapsulation next hop resolved",
			zap.Uint32("ifindex", t.Ifindex), zap.Stringer("nexthop", t.IP))
	}
	k.owned[key] = t
	return nil
}

// makeManaged makes the entry of t managed (makeNeighManaged) and reports
// whether it is the keeper's. One a BUM flood slot claims is made the
// slots' (claimNeigh) and is not: made again after a flush with the
// keeper's protocol, it would be deleted once the slot gave it up.
// bumNeighMu keeps a claim from landing between the check and the change.
func (k *EncapNeighKeeper) makeManaged(t NeighTarget) (bool, error) {
	bumNeighMu.Lock()
	defer bumNeighMu.Unlock()
	if _, bum := bumNeighClaims.Load(t.key()); bum {
		return false, k.claim(t.Ifindex, t.IP)
	}
	return makeNeighManaged(k.neigh, t.Ifindex, t.IP)
}

// makeMissing makes the entry of t managed only if it is still missing, and
// reports whether it is the keeper's, as makeManaged does. An entry someone
// made since the read, a dynamic one the kernel learned included, is not the
// keeper's: no destination uses t, so it is not taken over.
func (k *EncapNeighKeeper) makeMissing(t NeighTarget) (bool, error) {
	bumNeighMu.Lock()
	defer bumNeighMu.Unlock()
	if _, bum := bumNeighClaims.Load(t.key()); bum {
		return false, k.claim(t.Ifindex, t.IP)
	}
	err := k.neigh.setManaged(t.Ifindex, t.IP, neighNew)
	if errors.Is(err, unix.EEXIST) {
		return false, nil
	}
	return err == nil, err
}

// applyLocked makes every next hop of the set managed, reading each device's
// neighbours once, and with release gives back the owned ones no destination
// has used for releaseGrace, unless the keeper may not know every user
// (usersKnownLocked). On the devices in
// relink, whose carrier came back, it marks the unresolved managed entries
// managed again (remarkAfterCarrier); a device whose entries could not all be
// listed or kept has them marked again by the retry.
func (k *EncapNeighKeeper) applyLocked(release bool, relink map[uint32]struct{}) error {
	wanted := map[string]NeighTarget{}
	for _, ts := range k.dests {
		for _, t := range ts {
			wanted[t.key()] = t
		}
	}
	k.wanted = make(map[string]struct{}, len(wanted))
	k.wantedDevs = map[uint32]struct{}{}
	k.relinked = relink
	byDev := map[neighGroup][]NeighTarget{}
	for key, t := range wanted {
		k.wanted[key] = struct{}{}
		k.wantedDevs[t.Ifindex] = struct{}{}
		g := neighGroup{int(t.Ifindex), ipFamily(t.IP)}
		byDev[g] = append(byDev[g], t)
	}
	dumps, errs := k.dumpDeviceNeighbours(byDev)
	failedDevs := map[uint32]struct{}{}
	for g, ts := range byDev {
		dump, ok := dumps[g]
		if ok {
			gerrs := k.ensureGroupNeighboursLocked(ts, dump, relink)
			errs = append(errs, gerrs...)
			ok = len(gerrs) == 0
		}
		if !ok {
			failedDevs[uint32(g.ifindex)] = struct{}{}
		}
	}
	if release {
		errs = append(errs, k.forgetReplacedIdleLocked(wanted, relink)...)
	}
	errs = append(errs, k.remarkIdleLocked(wanted, relink, failedDevs)...)
	errs = append(errs, k.releaseUnusedLocked(wanted, release)...)
	if len(errs) > 0 {
		k.recheck = true
	}
	for dev := range relink { // again only where the re-probe may not have run
		if _, failed := failedDevs[dev]; failed {
			k.reprobe[dev] = struct{}{}
		} else {
			delete(k.reprobe, dev)
		}
	}
	return errors.Join(errs...)
}

// remark marks the managed entry of t managed again after its device got
// its carrier back, so that the kernel probes it at once. It reads the entry
// alone right before, and leaves one that someone changed since the list
// (remarkAfterCarrier): a mark would make it look vinberod's again. It
// reports whether the entry is to be made again: gone, or no longer managed
// (flushed and learned again, or replaced by a dynamic or static one), which
// makeManaged handles like any entry that is not managed.
func (k *EncapNeighKeeper) remark(t NeighTarget) (bool, error) {
	n, exists, err := k.neigh.get(t.Ifindex, t.IP)
	switch {
	case err != nil:
		return false, fmt.Errorf("read the neighbour %s on %d: %w", t.IP, t.Ifindex, err)
	case !exists, !neighManaged(n.Neigh):
		return true, nil
	}
	if !n.ours() {
		delete(k.owned, t.key()) // someone else's, if it was the keeper's
	}
	if !remarkAfterCarrier(n.Neigh) {
		return false, nil
	}
	err = k.neigh.setManaged(t.Ifindex, t.IP, neighAgain)
	if errors.Is(err, unix.ENOENT) {
		return true, nil
	}
	if err != nil {
		return false, fmt.Errorf("re-probe %s on %d: %w", t.IP, t.Ifindex, err)
	}
	return false, nil
}

// forgetReplacedIdleLocked reads, on a resolution of the whole set, each
// owned entry no destination uses that the re-probe does not read anyway,
// and forgets one someone replaced: deleted by its new owner during the
// release grace, it would otherwise be made again as the keeper's. A read
// that fails is an error, which the retry reads again.
func (k *EncapNeighKeeper) forgetReplacedIdleLocked(wanted map[string]NeighTarget, relink map[uint32]struct{}) []error {
	var errs []error
	for key, t := range k.owned {
		_, used := wanted[key]
		_, up := relink[t.Ifindex]
		if used || up {
			continue
		}
		n, exists, err := k.neigh.get(t.Ifindex, t.IP)
		switch {
		case err != nil:
			errs = append(errs, fmt.Errorf("read the neighbour %s on %d: %w", t.IP, t.Ifindex, err))
		case exists && !n.ours():
			delete(k.owned, key)
		}
	}
	return errs
}

// remarkIdleLocked runs the carrier re-probe of the devices in relink over the
// owned entries no destination uses now, and makes again those deleted since
// the last pass (regone): a route that takes one back within the release
// grace finds it managed and would not re-probe it, or make it again
// (remarkIdleOneLocked). A device whose re-probe failed goes into
// failedDevs, and a deleted entry not made again, by this or by the pass for
// a next hop of the set, stays in regone for the retry.
func (k *EncapNeighKeeper) remarkIdleLocked(wanted map[string]NeighTarget, relink, failedDevs map[uint32]struct{}) []error {
	var errs []error
	regone := k.regone
	k.regone = nil
	for key, t := range k.owned {
		_, up := relink[t.Ifindex]
		_, deleted := regone[key]
		if !up && !deleted {
			continue
		}
		if _, used := wanted[key]; used {
			if _, failed := failedDevs[t.Ifindex]; failed && deleted {
				k.noteRegoneLocked(key) // the pass could not make it again
			}
			continue
		}
		if err := k.remarkIdleOneLocked(key, t, up); err != nil {
			errs = append(errs, err)
			failedDevs[t.Ifindex] = struct{}{}
			if deleted {
				k.noteRegoneLocked(key)
			}
		}
	}
	return errs
}

// remarkIdleOneLocked marks an owned entry no destination uses managed again
// after its device got its carrier back (up), as remark does, and makes it
// again if it is gone (the carrier loss or a flush removed it), so that it
// is resolved through the grace like the others. Only a missing entry is
// made again: one someone else made since, a dynamic one the kernel learned
// included, is no longer the keeper's, which would otherwise take it over
// and, its wait over, delete it. One whose device went is forgotten.
func (k *EncapNeighKeeper) remarkIdleOneLocked(key string, t NeighTarget, up bool) error {
	n, exists, err := k.neigh.get(t.Ifindex, t.IP)
	switch {
	case err != nil:
		return fmt.Errorf("read the neighbour %s on %d: %w", t.IP, t.Ifindex, err)
	case exists && !n.ours():
		delete(k.owned, key)
		return nil
	case exists && (!up || !remarkAfterCarrier(n.Neigh)):
		return nil
	case exists:
		err = k.neigh.setManaged(t.Ifindex, t.IP, neighAgain)
		if !errors.Is(err, unix.ENOENT) {
			if err != nil {
				return fmt.Errorf("re-probe %s on %d: %w", t.IP, t.Ifindex, err)
			}
			return nil
		} // gone since the read: made again
	}
	mine, err := k.makeMissing(t)
	switch {
	case errors.Is(err, unix.ENODEV):
		delete(k.owned, key) // the device went, and its entries with it
	case err != nil:
		return err
	case !mine:
		delete(k.owned, key)
	}
	return nil
}

func (k *EncapNeighKeeper) noteRegoneLocked(key string) {
	if k.regone == nil {
		k.regone = map[string]struct{}{}
	}
	k.regone[key] = struct{}{}
}

// usersKnownLocked reports whether the keeper knows every user of an owned
// next hop: the last walk, and any later read of the End.AD cache, was
// complete, every destination is resolved, and the BUM flood slots hold what
// they use.
func (k *EncapNeighKeeper) usersKnownLocked() bool {
	return k.walked && !k.seededUnread && len(k.unresolved) == 0 && k.bumKnown()
}

// releaseUnusedLocked records which owned next hops wanted does not hold
// (idleLocked) and, with release, gives back those it has not held for
// releaseGrace, as long as every user is known (a rescue may end that
// part-way). What it leaves is given back by a later sweep or pass.
func (k *EncapNeighKeeper) releaseUnusedLocked(wanted map[string]NeighTarget, release bool) []error {
	idle := k.idleLocked(wanted)
	if !release {
		return nil
	}
	usedBy := map[string][]netip.Addr{}
	for d, ts := range k.dropped {
		for _, t := range ts {
			usedBy[t.key()] = append(usedBy[t.key()], d)
		}
	}
	var errs []error
	for _, t := range idle {
		if !k.usersKnownLocked() {
			// Held back (a BUM rebuild in progress, a rescue): the retry
			// takes the releases up, as nothing else may until the next
			// sweep, which may meet the next BUM rebuild again.
			errs = append(errs, errReleaseHeld)
			break
		}
		if err := k.releaseLocked(t, usedBy[t.key()]); err != nil {
			errs = append(errs, err)
		}
	}
	return errs
}

// errReleaseHeld says that a release waits for the keeper to know every
// user again; the retry takes it up.
var errReleaseHeld = errors.New("a release waits until every user of the next hop is known")

// idleLocked records when each owned next hop not in wanted was first found
// so, forgets the others, and returns those unused for releaseGrace. While a
// user may not be known (the last walk incomplete, a destination unresolved
// or queued and new, the BUM sync's last rebuild unsure), and after a BUM
// rebuild that ended unsure since the last call, nothing counts as unused:
// the wait starts once the keeper knows them all. A BUM rebuild in progress
// only holds the releases back (usersKnownLocked): a sync that rebuilds
// often would otherwise keep every wait from ending.
func (k *EncapNeighKeeper) idleLocked(wanted map[string]NeighTarget) []NeighTarget {
	unknown := k.bumUnknown()
	if !k.walked || k.seededUnread || len(k.unresolved) > 0 || !k.bumSettled() || k.queuedNewLocked() {
		clear(k.idleSince)
		k.bumUnknownSeen = unknown
		return nil
	}
	if unknown != k.bumUnknownSeen { // unsure for a while since the last pass
		clear(k.idleSince)
		k.bumUnknownSeen = unknown
	}
	now := k.now()
	maps.DeleteFunc(k.idleSince, func(key string, _ time.Time) bool {
		_, owned := k.owned[key]
		_, used := wanted[key]
		return !owned || used
	})
	var idle []NeighTarget
	for key, t := range k.owned {
		if _, used := wanted[key]; used {
			continue
		}
		since, ok := k.idleSince[key]
		if !ok {
			since = now
			k.idleSince[key] = now
		}
		if now.Sub(since) >= k.releaseGrace {
			idle = append(idle, t)
		}
	}
	return idle
}

// queuedNewLocked reports whether a destination not in the set is queued:
// it may use any next hop. Callers hold mu.
func (k *EncapNeighKeeper) queuedNewLocked() bool {
	k.pmu.Lock()
	defer k.pmu.Unlock()
	for d := range k.pending {
		if _, known := k.dests[d]; !known {
			return true
		}
	}
	return false
}

// adoptable reports whether the keeper takes the entry n of key over: a
// managed entry the keeper made (neighProtocol) that the BUM flood slots do
// not hold.
func (k *EncapNeighKeeper) adoptable(key string, n neighEntry) bool {
	if !n.ours() {
		return false
	}
	_, bum := bumNeighClaims.Load(key)
	return !bum
}

// adoptEarlierLocked takes over the managed entries an earlier vinberod's
// keeper made (neighProtocol), so that those nothing uses any more are given
// back. A
// family whose list failed stays in unadopted for the next sweep. Callers
// hold mu.
func (k *EncapNeighKeeper) adoptEarlierLocked() error {
	var left []int
	var errs []error
	for _, family := range k.unadopted {
		neighs, err := k.neigh.list(0, family)
		if err != nil {
			left = append(left, family)
			errs = append(errs, fmt.Errorf("%w: list the neighbours an earlier vinberod made: %w", errNeedsSweep, err))
			continue
		}
		for _, n := range neighs {
			t := NeighTarget{Ifindex: uint32(n.LinkIndex), IP: n.IP}
			if k.adoptable(t.key(), n) {
				k.owned[t.key()] = t
			}
		}
	}
	k.unadopted = left
	return errors.Join(errs...)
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

// releaseLocked gives back one owned next hop no destination of the set
// uses; droppedUsers are the destinations this sweep drops that used it.
// The check for a write of one of them and the delete of the entry both run
// under pmu, the lock Notify takes, and a writer notifies before it writes
// (encapWriting), so a write either is notified before the check (the
// destination goes back into the set and the entry stays) or lands after
// the delete (the next pass resolves the destination again, as a new one). A
// release is rare and the delete is one netlink call, so that is as long as
// a writer can wait. bumNeighMu does the same for a claim of the BUM flood
// slots. The entry is read right before the delete, as someone else may have
// replaced it since the pass began; the kernel deletes by address only, so a
// replacement between the two calls cannot be told. Callers hold mu.
func (k *EncapNeighKeeper) releaseLocked(t NeighTarget, droppedUsers []netip.Addr) error {
	bumNeighMu.Lock()
	defer bumNeighMu.Unlock()
	n, exists, err := k.neigh.get(t.Ifindex, t.IP)
	k.pmu.Lock()
	defer k.pmu.Unlock()
	key := t.key()
	if k.rescuePLocked(droppedUsers) {
		return nil // written again since the walk: still in use
	}
	for d := range k.pending {
		if _, known := k.dests[d]; !known {
			clear(k.idleSince) // the wait starts again once it is resolved
			return nil         // a new destination may use it: the next pass decides
		}
	}
	if k.writing() {
		return errReleaseHeld // a write in flight may use it; the retry decides
	}
	if _, bum := bumNeighClaims.Load(key); bum {
		delete(k.owned, key) // the BUM flood slots hold it now, and it stays when they give it up
		return nil
	}
	if k.bumUnknown() != k.bumUnknownSeen {
		clear(k.idleSince) // unsure since the marks were checked
		return nil
	}
	if !k.bumKnown() {
		return errReleaseHeld // given up just now, while another slot may use it
	}
	if err != nil {
		return fmt.Errorf("read the neighbour %s on %d: %w", t.IP, t.Ifindex, err) // still owned: retried later
	}
	if !exists || !n.ours() {
		delete(k.owned, key) // gone, or someone changed it since
		return nil
	}
	if k.beforeReleaseDel != nil {
		k.beforeReleaseDel(t)
	}
	if err := k.neigh.del(n.Neigh); err != nil && !errors.Is(err, unix.ENOENT) {
		k.warnOnce("release "+key, "cannot give back an encapsulation next hop", err,
			zap.Uint32("ifindex", t.Ifindex), zap.Stringer("nexthop", t.IP))
		return err // still owned: retried later
	}
	delete(k.owned, key)
	delete(k.warned, "release "+key)
	k.logger.Info("encapsulation next hop no longer used; managed neighbour removed",
		zap.Uint32("ifindex", t.Ifindex), zap.Stringer("nexthop", t.IP))
	return nil
}

// rescuePLocked puts back into the set, with their next hops, the dropped
// destinations among dsts that were written since the sweep's walk began
// (queued, or collected by the sweep), and reports whether there was one.
// A rescue ends the releases and asks for one more pass, which resolves the
// set again and so makes any next hop of the rescued destinations released
// earlier in this one again. A next hop of theirs the pass did not check nor
// own, on a device whose carrier re-probe the pass ran, is re-probed by that
// one too. Callers hold mu and pmu.
func (k *EncapNeighKeeper) rescuePLocked(dsts []netip.Addr) bool {
	rescued := false
	for _, d := range dsts {
		_, queued := k.pending[d]
		_, collected := k.walkNotified[d]
		if queued || collected {
			k.dests[d] = k.dropped[d]
			k.unresolved[d] = true // its routes were not read this time
			for _, t := range k.dests[d] {
				_, checked := k.wanted[t.key()]
				_, owned := k.owned[t.key()] // re-probed all the same (remarkIdleLocked)
				if _, up := k.relinked[t.Ifindex]; up && !checked && !owned {
					k.relink[t.Ifindex] = struct{}{} // its re-probe ran without it
				}
				k.wanted[t.key()] = struct{}{}
				k.wantedDevs[t.Ifindex] = struct{}{}
			}
			rescued = true
		}
	}
	if rescued {
		clear(k.idleSince) // their next hops were in use: the waits start again
		k.reroute = true
		k.poke() // never blocks
	}
	return rescued
}

// rescueDroppedLocked ends a sweep's drops: the dropped destinations written
// since its walk began go back into the set (rescuePLocked), whether or not a
// release looked at them, as the releases stop once a user is not known.
// Callers hold mu.
func (k *EncapNeighKeeper) rescueDroppedLocked() {
	k.pmu.Lock()
	k.rescuePLocked(slices.Collect(maps.Keys(k.dropped)))
	k.pmu.Unlock()
	k.dropped = nil
}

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
// hop is in the set, whoever made its entry, or the keeper made it.
func (k *EncapNeighKeeper) keepsNeigh(ifindex int, ip net.IP) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	key := neighKey(uint32(ifindex), ip)
	_, wanted := k.wanted[key]
	_, owned := k.owned[key]
	return wanted || owned
}

// deletedNeigh reports whether a deleted entry is to be made again, as
// keepsNeigh does, and notes an owned one (regone): a pass makes only the
// next hops of the set, which a route change coalesced with the delete may
// no longer hold, and remarkIdleLocked the others.
func (k *EncapNeighKeeper) deletedNeigh(ifindex int, ip net.IP) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	key := neighKey(uint32(ifindex), ip)
	_, wanted := k.wanted[key]
	_, owned := k.owned[key]
	if owned {
		k.noteRegoneLocked(key)
	}
	return wanted || owned
}

// deletedOnTunnel reports whether a deleted entry may be one the keeper keeps
// whatever address the update gives: on an IPv6 tunnel it carries the
// tunnel's remote for the address. A device whose type cannot be read counts
// as one. Every owned entry of the device is then noted (regone), and the
// set's next hops are checked by the pass.
func (k *EncapNeighKeeper) deletedOnTunnel(ifindex int) bool {
	if !k.hasNexthopsOn(ifindex) {
		return false
	}
	if encap, err := k.linkEncap(ifindex); err == nil && encap != "tunnel6" {
		return false
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	for key, t := range k.owned {
		if t.Ifindex == uint32(ifindex) {
			k.noteRegoneLocked(key)
		}
	}
	return true
}

// regoneAllOwned notes every owned entry (regone) after the neighbour
// subscription came back: one may have been deleted while it was down.
func (k *EncapNeighKeeper) regoneAllOwned() {
	k.mu.Lock()
	defer k.mu.Unlock()
	for key := range k.owned {
		k.noteRegoneLocked(key)
	}
}

// hasNexthopsOn reports whether a next hop of the set, or an entry the keeper
// owns (one a route left keeps it through the release grace), is on ifindex.
func (k *EncapNeighKeeper) hasNexthopsOn(ifindex int) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	if _, ok := k.wantedDevs[uint32(ifindex)]; ok {
		return true
	}
	for _, t := range k.owned {
		if t.Ifindex == uint32(ifindex) {
			return true
		}
	}
	return false
}

// Run sweeps once and then follows writes, route changes, deleted entries,
// carrier changes and the resweep until ctx ends. It subscribes before the
// sweep reads anything, so a change while the sweep runs reaches the watch,
// and returns after the sweep; the watch runs in the background, and
// retries the sweep if it failed.
func (k *EncapNeighKeeper) Run(ctx context.Context) error {
	routes, neighs, links, err := k.subscribe()
	if err != nil {
		return err
	}
	k.mu.Lock()
	k.unadopted = []int{netlink.FAMILY_V4, netlink.FAMILY_V6}
	k.mu.Unlock()
	_, serr := k.Sweep()
	if serr != nil {
		k.logger.Warn("initial encapsulation next-hop sweep incomplete", zap.Error(serr))
	}
	go k.watchFrom(ctx, routes, neighs, links, serr)
	return nil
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
	case u.Type == unix.RTM_DELNEIGH:
		// Both: on an IPv6 tunnel the address may be the tunnel's remote,
		// which may also be the address of another next hop.
		kept := k.deletedNeigh(u.LinkIndex, u.IP)
		if onTunnel := k.deletedOnTunnel(u.LinkIndex); kept || onTunnel {
			k.setFlag(false, true)
			pending()
		}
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

func watchChannels(routes *routeSub, neighs *neighSub, links *linkSub) (<-chan netlink.RouteUpdate, <-chan struct{}, <-chan struct{}, <-chan netlink.NeighUpdate, <-chan netlink.LinkUpdate) {
	var (
		routesC   <-chan netlink.RouteUpdate
		nexthopsC <-chan struct{}
		skippedC  <-chan struct{}
		neighsC   <-chan netlink.NeighUpdate
		linksC    <-chan netlink.LinkUpdate
	)
	if routes != nil {
		routesC, nexthopsC, skippedC = routes.routes, routes.nexthops, routes.skipped
	}
	if neighs != nil {
		neighsC = neighs.updates
	}
	if links != nil {
		linksC = links.updates
	}
	return routesC, nexthopsC, skippedC, neighsC, linksC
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
	k.regoneAllOwned()
	k.setFlag(false, true)
	pending()
	return sub, nil
}

func (k *EncapNeighKeeper) retryLinkSub(rearm map[int32]time.Time, pending func()) (*linkSub, carrierState, <-chan time.Time) {
	sub, err := k.subLinks()
	if err != nil {
		return nil, nil, time.After(k.linkSt.Failed(err))
	}
	carrier := carrierState{}
	clear(rearm)
	queued, err := k.resyncCarrier(carrier, rearm)
	if err != nil {
		// Without the carrier state, a carrier that came back while the
		// subscription was down would never be re-probed: subscribe again.
		close(sub.done)
		go drain(sub.updates)
		return nil, nil, time.After(k.linkSt.Failed(err))
	}
	k.linkSt.Restored()
	if queued {
		pending()
	}
	return sub, carrier, nil
}

// sweep runs a sweep from the watch and records how it ended.
func (k *EncapNeighKeeper) sweep(retry *keeperRetry) {
	_, err := k.Sweep()
	if err != nil {
		k.logger.Debug("encapsulation next-hop sweep incomplete", zap.Error(err))
	}
	retry.done(err, true)
}

// runPass runs a pass from the watch, the retry of an earlier one if again is
// set, and records how it ended.
func (k *EncapNeighKeeper) runPass(retry *keeperRetry, again bool) {
	run := k.pass
	if again {
		run = k.retryPass
	}
	err := run()
	if err != nil {
		k.logger.Debug("encapsulation next-hop pass incomplete", zap.Error(err))
	}
	retry.done(err, again)
}

// watch is watchFrom after a sweep that succeeded.
func (k *EncapNeighKeeper) watch(ctx context.Context, routes *routeSub, neighs *neighSub, links *linkSub) {
	k.watchFrom(ctx, routes, neighs, links, nil)
}

// watchFrom follows the subscriptions until ctx ends; startErr is how the
// sweep before it ended. A pass or sweep that fails is run again
// (keeperRetry), while the rest of the watch goes on. A subscription that ends
// is subscribed again after a wait that grows with each failed attempt
// (netlinksub), while the rest of the watch, the resweep included, goes on.
// One that comes back resyncs what its events cover: the set is re-resolved
// (routes), every kept entry is checked (neighbours), or every device up
// with its carrier counts as having got it back (links).
func (k *EncapNeighKeeper) watchFrom(ctx context.Context, routes *routeSub, neighs *neighSub, links *linkSub, startErr error) {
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
	var retry keeperRetry
	retry.done(startErr, true)
	routesDown := func() {
		close(routes.done)
		go drain(routes.routes)
		routes = nil
		routeRetry = time.After(k.routeSt.Ended())
	}
	for {
		routesC, nexthopsC, skippedC, neighsC, linksC := watchChannels(routes, neighs, links)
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
		case <-skippedC:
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
		case <-resweep.C:
			k.sweep(&retry)
		case <-retry.c:
			if retry.fired() {
				k.sweep(&retry)
			} else {
				k.runPass(&retry, true)
			}
		case <-fire:
			fire = nil
			k.runPass(&retry, false)
		}
	}
}

// resyncCarrier records in c the carrier of every device and, as a carrier
// that came back would, queues the re-probe of the next hops on each device
// up with its carrier and opens its window in rearm. It reports whether one
// was queued, or why the devices could not be listed.
func (k *EncapNeighKeeper) resyncCarrier(c carrierState, rearm map[int32]time.Time) (bool, error) {
	links, err := k.linkList()
	if err != nil {
		return false, fmt.Errorf("list devices for the carrier state: %w", err)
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
	return queued, nil
}
