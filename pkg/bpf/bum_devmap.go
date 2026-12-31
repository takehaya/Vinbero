package bpf

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/takehaya/vinbero/pkg/netlinksub"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"
)

// BUM replication modes, matching BUM_MODE_* in src/l2vpn/bum_xdp.h.
const (
	BumModeInherit uint8 = 0
	BumModeTC      uint8 = 1
	BumModeXDP     uint8 = 2
	// BumModeTCFallback: an xdp-mode BD on a host that cannot run xdp
	// mode. It takes the tc path and counts BUM_XDP_FALLBACK.
	BumModeTCFallback uint8 = 4
)

// BumSlotKeyBase marks a devmap key as a remote flood slot's. Local ACs are
// keyed by ifindex. Matches BUM_SLOT_KEY_BASE.
const BumSlotKeyBase uint32 = 0x80000000

// bumSlotGenMask matches BUM_SLOT_GEN_MASK: the bits of a build number a
// slot key carries.
const bumSlotGenMask = 0x7fffff

// BumSlotKey is the devmap key of flood slot index in the devmaps of build
// gen (BUM_SLOT_KEY). The data plane probes the slots bum_slots_map lists
// under the gen it lists, so a devmap of another build answers with a miss.
func BumSlotKey(gen uint32, index uint16) uint32 {
	return BumSlotKeyBase | (gen&bumSlotGenMask)<<8 | uint32(index)
}

// BumSlotIndex is the flood slot of a devmap slot key, and false for a
// local AC's key.
func BumSlotIndex(key uint32) (uint16, bool) {
	if key&BumSlotKeyBase == 0 {
		return 0, false
	}
	return uint16(key & 0xff), true
}

// bumDevmapMaxEntries bounds what one BD devmap holds: local AC devices plus
// flood slot entries. Each BD's devmaps are sized to what they hold
// (bumDevmapSize), up to this.
const bumDevmapMaxEntries = 256

// bumDevmapMinEntries is the smallest devmap a BD gets.
const bumDevmapMinEntries = 4

// BumPlanMaxUplinks matches BUM_PLAN_MAX_UPLINKS: the distinct uplinks one
// frame's plan holds.
const BumPlanMaxUplinks = 8

// bumDevmapSize is the size of a devmap holding n entries: n rounded up to
// a power of two, the bucket count of a DEVMAP_HASH, which a broadcast walks
// in full.
func bumDevmapSize(n int) uint32 {
	size := uint32(bumDevmapMinEntries)
	for int(size) < n {
		size <<= 1
	}
	return size
}

// BumUplink is where a remote PE's copies leave: the device, and the next
// hop on it (the gateway, or the PE itself when it is on link).
type BumUplink struct {
	Ifindex uint32
	Nexthop net.IP
}

// UplinkQuery is one uplink lookup: the arguments the data plane's FIB
// lookup uses for a copy to this peer (bum_egress.c).
type UplinkQuery struct {
	AC uint32 // the BD's source AC: the device the lookup runs on
	// VrfID is the AC's ingress VRF, as the front door resolves it
	// (frontDoorVrf). The copy's lookup passes the same id: a non-zero one
	// looks the outer header up in main, as a unicast encapsulation does.
	VrfID uint32
	Src   [IPv6AddrLen]byte
	Dst   [IPv6AddrLen]byte
}

// UplinkResolver returns the uplink a remote PE's copies are routed out of.
// The devmap entry of a flood slot transmits on that device.
type UplinkResolver func(q UplinkQuery) (BumUplink, error)

// KeepNeighResolved makes the neighbour entry of ip on ifindex a managed
// one (NTF_EXT_MANAGED): the kernel resolves it and keeps it resolved
// whether or not traffic uses it. It is marked extern_learn too, because
// neighbour GC spares only those: a managed entry alone that is FAILED
// while its next hop is down would be deleted and never probed again. The devmap egress program cannot hand an
// unresolved next hop to the kernel the way the main program's XDP_PASS
// does, so without this a peer that only gets BUM would wait for other
// traffic to resolve its uplink's next hop. Static entries (permanent,
// noarp) and managed ones are left as they are. The entry carries
// bumNeighProtocol. It reads that one entry (neighEntry), not the device's
// neighbour table: a rebuild calls it for each flood next hop.
func KeepNeighResolved(ifindex uint32, ip net.IP) error {
	n, err := neighEntry(ifindex, ip)
	if err != nil {
		return fmt.Errorf("read neighbour %s on %d: %w", ip, ifindex, err)
	}
	if n != nil && (n.State&(netlink.NUD_PERMANENT|netlink.NUD_NOARP) != 0 || n.FlagsExt&netlink.NTF_EXT_MANAGED != 0) {
		return nil
	}
	if err := setNeighManaged(ifindex, ip, bumNeighProtocol); err != nil {
		return fmt.Errorf("make neighbour %s on %d managed: %w", ip, ifindex, err)
	}
	return nil
}

// neighEntry reads the neighbour entry of ip on ifindex with one
// RTM_GETNEIGH request for that address; nil when there is none.
func neighEntry(ifindex uint32, ip net.IP) (*netlink.Neigh, error) {
	addr := ip.To4()
	if addr == nil {
		addr = ip.To16()
	}
	req := nl.NewNetlinkRequest(unix.RTM_GETNEIGH, 0)
	req.AddData(&netlink.Ndmsg{Family: uint8(ipFamily(ip)), Index: ifindex})
	req.AddData(nl.NewRtAttr(netlink.NDA_DST, addr))
	msgs, err := req.Execute(unix.NETLINK_ROUTE, unix.RTM_NEWNEIGH)
	if errors.Is(err, unix.ENOENT) || (err == nil && len(msgs) == 0) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return netlink.NeighDeserialize(msgs[0])
}

// BumDevmapSync keeps the xdp-mode devmaps (bum_flood_map, bum_local_map) in
// step with the maps they derive from. Every rebuild reads bd_config_map's
// mode, headend_l2_map (local ACs) and bd_peer_map (remote flood slots) and
// swaps a freshly built inner map into the outer one, so the devmap reflects
// whatever those maps hold after a mutation -- including a partially rolled
// back one -- and a restart only needs SyncAll.
type BumDevmapSync struct {
	mu        sync.Mutex // serializes rebuilds: a stale read must not overwrite a newer one
	objs      *BpfObjects
	egress    *ebpf.Program // bum_remote_egress, shared by every entry of both BD devmaps
	innerSpec *ebpf.MapSpec
	modeOf    func(bdID uint16) uint8
	uplink    UplinkResolver
	frontDoor func(bumAC) (uint32, error) // frontDoorVrf; tests replace it
	native    bool                        // native XDP: keep bum_tx_map in step too
	live      bool                        // XDP programs may be running (SetLive)
	logger    *zap.Logger
	// keepNeigh, when set, keeps each flood slot's next hop resolved
	// (KeepNeighResolved): the next hop the probe chose, so per ECMP member.
	keepNeigh func(ifindex uint32, nexthop net.IP) error
	// unserved holds the xdp-mode BDs the sync leaves on the tc path,
	// with the reason (unservable), so the change is logged once.
	unserved map[uint16]string
	// excluded holds the flood slots a failed lookup left out, with the
	// error, so each is logged once and the watch knows to retry them.
	excluded map[bdSlot]string
	// goneACs holds the BDs with an AC whose device is gone: the watch
	// retries them until it is back or its circuit goes, as with a device
	// event that did not reach the sync.
	goneACs map[uint16]struct{}
	// failed holds the BDs whose last build failed (buildFailedLocked):
	// their devmaps are out, so BUM takes the tc path, until the watch's
	// retry builds them. scanFailed says the last SyncAll could not read
	// the maps it builds from.
	failed     map[uint16]struct{}
	scanFailed bool
	// markFailed holds the flood slots' next hops ("ifindex/ip") whose
	// last mark failed, with the SyncAll rounds since one last tried it
	// (ageMarksLocked). On the tc path no copy or counter reports them.
	markFailed map[string]int
	// built holds what each BD's installed devmaps were built from: a
	// rebuild that would produce the same ones leaves them alone.
	// gen numbers the builds; each build's slot keys carry its number.
	gen   uint32
	built map[uint16]builtDevmaps
	// resync and resyncPoll: see uplinkResyncRose.
	resync     uint64
	resyncPoll time.Duration
	retryPoll  time.Duration // see bumExcludedRetry
	// routeSt follows the watch's subscription (WatchRoutes).
	routeSt *netlinksub.State
	// The member devices of the BDs (bum_devmap_members.go): memberBDs
	// indexes the BDs whose last build read a device (an AC or a slot's
	// uplink, down or not, of a BD served or not), with what that build
	// read of it, bdMembers the reverse, round the reads of the
	// rebuild in progress (nil outside one). mtuWarned holds the BDs warned
	// about an MTU, with the finding. linkByIndex reads a device; tests
	// replace it.
	memberBDs   map[uint32]map[uint16]memberState
	bdMembers   map[uint16][]uint32
	round       map[uint32]memberState
	mtuWarned   map[uint16]string
	linkByIndex func(int) (netlink.Link, error)
	// released is set by Release: no rebuild installs a devmap after it.
	released bool
}

// Release empties bum_flood_map (ReleaseBumFlood) for a daemon that stops
// for good, and keeps every later rebuild from installing a devmap again:
// a rebuild after the release, by a mutation or by a route watch that
// starts after it, would close the reference cycle once more.
func (s *BumDevmapSync) Release() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.released = true
	_, err := ReleaseBumFlood(s.objs.BumFloodMap)
	return err
}

// Released reports whether Release ran: no devmap is built any more.
func (s *BumDevmapSync) Released() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.released
}

// NewBumDevmapSync binds the sync to a loaded collection. modeOf returns the
// effective BUM_MODE_* of a BD (config default or override). A nil uplink
// resolver uses the collection's probe program (ProbeUplinkResolver).
func NewBumDevmapSync(objs *BpfObjects, modeOf func(uint16) uint8, uplink UplinkResolver, logger *zap.Logger) *BumDevmapSync {
	if uplink == nil {
		uplink = ProbeUplinkResolver(objs.BumUplinkProbe)
	}
	if logger == nil {
		logger = zap.NewNop()
	}
	s := &BumDevmapSync{
		objs:   objs,
		egress: objs.BumRemoteEgress,
		innerSpec: &ebpf.MapSpec{
			Name:       "bum_devmap",
			Type:       ebpf.DevMapHash,
			KeySize:    4,
			ValueSize:  8, // struct bpf_devmap_val {ifindex, prog fd}
			MaxEntries: bumDevmapMaxEntries,
		},
		modeOf:   modeOf,
		uplink:   uplink,
		logger:   logger,
		unserved: map[uint16]string{},
		excluded: map[bdSlot]string{},
		goneACs:  map[uint16]struct{}{},
		failed:   map[uint16]struct{}{},
		built:    map[uint16]builtDevmaps{},

		markFailed: map[string]int{},

		memberBDs:   map[uint32]map[uint16]memberState{},
		bdMembers:   map[uint16][]uint32{},
		mtuWarned:   map[uint16]string{},
		linkByIndex: netlink.LinkByIndex,

		resyncPoll: bumUplinkResyncPoll,
		retryPoll:  bumExcludedRetry,
		routeSt:    netlinksub.New(logger, "xdp BUM: routes"),
	}
	s.frontDoor = s.frontDoorVrf
	return s
}

// SetNativeXDP tells the sync that the data plane runs in native XDP
// (bum_xdp_native). Native XDP queues redirected frames per CPU and output
// device until the end of the NAPI poll, and runs the devmap program of the
// first frame queued on the whole queue (src/core/xdp_redirect.h). So every
// frame sent to a device the BUM devmaps send to must carry the same
// program, bum_remote_egress:
//
//   - every entry of both BD devmaps carries it, local ACs included, as in
//     generic XDP; it
//     sends the copies without BUM metadata (post-decap flood) unchanged,
//     and tells local copies from remote ones with the plan;
//   - every such device, AC or uplink, has a bum_tx_map entry carrying it,
//     added before the first devmap that sends to the device is installed,
//     and every other redirect of the main program goes through that map.
//
// A device keeps its bum_tx_map entry when no BD uses it any more; that
// only costs its frames one pass through the program.
func (s *BumDevmapSync) SetNativeXDP(native bool) {
	s.mu.Lock()
	s.native = native
	s.mu.Unlock()
}

// SetLive tells the sync that the XDP programs are (about to be) attached,
// so a device that joins bum_tx_map must first wait out the NAPI polls in
// flight. Before that, nothing can be in flight and no rebuild waits.
func (s *BumDevmapSync) SetLive() {
	s.mu.Lock()
	s.live = true
	s.mu.Unlock()
}

// SetNeighKeeper installs the hook that keeps the flood slots' next hops
// resolved (KeepNeighResolved); nil disables it.
func (s *BumDevmapSync) SetNeighKeeper(keep func(ifindex uint32, nexthop net.IP) error) {
	s.mu.Lock()
	s.keepNeigh = keep
	s.mu.Unlock()
}

// devmapVal is struct bpf_devmap_val as written from userspace.
type devmapVal struct {
	Ifindex uint32
	ProgFD  uint32
}

// SyncBD rebuilds the devmaps of one bridge domain. A build that fails takes
// them out (buildFailedLocked).
func (s *BumDevmapSync) SyncBD(bdID uint16) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if bdID == 0 {
		return nil
	}
	return s.syncBDsLocked([]uint16{bdID})
}

// syncBDsLocked rebuilds the devmaps of the BDs bds (none is 0), reading
// the maps they derive from once.
func (s *BumDevmapSync) syncBDsLocked(bds []uint16) error {
	s.round = map[uint32]memberState{}
	defer func() { s.round = nil }()
	var errs []error
	acs, err := s.scanACs()
	if err == nil {
		var irbBDs map[uint16]bool
		if irbBDs, err = s.scanIRBBDs(); err == nil {
			return s.buildBDsLocked(bds, acs, irbBDs)
		}
	}
	for _, bd := range bds {
		errs = append(errs, s.buildFailedLocked(bd, err))
	}
	return errors.Join(errs...)
}

// buildBDsLocked builds the BDs bds from acs and irbBDs and installs the
// builds.
func (s *BumDevmapSync) buildBDsLocked(bds []uint16, acs map[uint16][]bumAC, irbBDs map[uint16]bool) error {
	seen := map[string]struct{}{}
	var (
		errs   []error
		builds []*bdBuild
	)
	for _, bd := range bds {
		b, err := s.buildBDLocked(bd, acs[bd], irbBDs[bd], seen)
		if err != nil {
			errs = append(errs, s.buildFailedLocked(bd, err))
		}
		if b != nil {
			builds = append(builds, b)
		}
	}
	if len(builds) > 0 {
		errs = append(errs, s.installLocked(builds, seen))
	}
	return errors.Join(errs...)
}

// buildFailedLocked takes out the devmaps of a BD whose build failed with
// err, and records it for the route watch's retry (retryPending). The
// devmaps may hold a member the BD no longer has, or miss a new peer; with
// none the BD's BUM takes the tc path, which reads the maps for every frame.
func (s *BumDevmapSync) buildFailedLocked(bdID uint16, err error) error {
	s.failed[bdID] = struct{}{}
	return errors.Join(err, s.dropDevmapsLocked(bdID))
}

// scanFailedLocked takes out every BD's devmaps after a SyncAll that could
// not read the maps it builds from, as buildFailedLocked does for one BD.
// The BDs are those it built, those recorded as failed, and those the outer
// maps list as far as they can be read.
func (s *BumDevmapSync) scanFailedLocked(err error) error {
	s.scanFailed = true
	bds := map[uint16]struct{}{}
	for bd := range s.built {
		bds[bd] = struct{}{}
	}
	for bd := range s.failed {
		bds[bd] = struct{}{}
	}
	for _, outer := range []*ebpf.Map{s.objs.BumFloodMap, s.objs.BumLocalMap} {
		var key uint32
		var id ebpf.MapID
		it := outer.Iterate()
		for it.Next(&key, &id) {
			bds[uint16(key)] = struct{}{}
		}
	}
	errs := []error{err}
	for bd := range bds {
		errs = append(errs, s.buildFailedLocked(bd, nil))
	}
	return errors.Join(errs...)
}

// bumAC is one headend_l2 entry of a BD: a local AC.
type bumAC struct {
	ifindex uint32
	vlanID  uint16
}

// frontDoorVrf returns the ingress VRF the data plane's front door gives a
// frame from ac (ingress_vrf_lookup): 0 with the front door off; the entry of
// {ifindex, vlan}; for a tagged frame without one and default-deny off, the
// port's untagged tenant VRF; 0 otherwise.
func (s *BumDevmapSync) frontDoorVrf(ac bumAC) (uint32, error) {
	var pol IngressPolicy
	if err := s.objs.IngressPolicyMap.Lookup(uint32(0), &pol); err != nil {
		return 0, fmt.Errorf("read ingress_policy: %w", err)
	}
	if pol.Enabled == 0 {
		return 0, nil
	}
	vrf, found, err := s.ingressVrf(ac.ifindex, ac.vlanID)
	if err != nil || found || pol.DefaultDeny != 0 || ac.vlanID == 0 {
		return vrf, err
	}
	vrf, _, err = s.ingressVrf(ac.ifindex, 0)
	return vrf, err
}

func (s *BumDevmapSync) ingressVrf(ifindex uint32, vlan uint16) (uint32, bool, error) {
	var vrf uint32
	err := s.objs.IngressVrfMap.Lookup(&IngressACKey{Ifindex: ifindex, VlanId: vlan}, &vrf)
	switch {
	case errors.Is(err, ebpf.ErrKeyNotExist):
		return 0, false, nil
	case err != nil:
		return 0, false, fmt.Errorf("read ingress_vrf {%d, %d}: %w", ifindex, vlan, err)
	}
	return vrf, true, nil
}

// splitACsReason is why a BD whose ACs resolve a peer differently runs in
// tc mode (resolveUplink, unservable).
const splitACsReason = "its ACs resolve a peer differently (an iif ip rule, a VRF, or an AC with no usable route), " +
	"and its devmap holds one uplink per peer"

// irbGatewayReason is why a BD with an active IRB gateway runs in tc mode
// (unservable): xdp mode broadcasts BUM directly into the BD devmap and skips
// the kernel bridge/SVI, so hosts could never resolve the anycast gateway via ARP/ND.
const irbGatewayReason = "it has an IRB gateway configured, and xdp mode BUM does not deliver ARP/ND to the kernel bridge"

// unservable returns why xdp mode cannot serve a BD with these ACs and
// flood slots, or "". Such a BD gets no devmap, so its BUM takes the tc
// path and the bridge (BUM_XDP_FALLBACK).
func unservable(acs []bumAC, ifindexes []uint32, slots []bumSlot, hasIRB bool) string {
	if hasIRB {
		return irbGatewayReason
	}
	// xdp mode forwards a frame with its VLAN tag unchanged, local copies
	// and known unicast alike. That is what the bridge does too as long as
	// every AC of the BD uses the same VLAN ID, whether its members are the
	// ports themselves or VLAN devices on them. With different VLAN IDs
	// only the bridge setup can say what a frame should look like on the
	// other ACs, and two ACs on one port must reach each other through it.
	for _, ac := range acs[1:] {
		if ac.vlanID != acs[0].vlanID {
			return fmt.Sprintf("its ACs use different VLAN IDs (%d and %d), and xdp mode forwards frames with their VLAN tag unchanged",
				acs[0].vlanID, ac.vlanID)
		}
	}
	if n := len(ifindexes) + len(slots); n > bumDevmapMaxEntries {
		return fmt.Sprintf("its %d AC devices and %d flood slots exceed the %d entries of a BD devmap",
			len(ifindexes), len(slots), bumDevmapMaxEntries)
	}
	uplinks := map[uint32]struct{}{}
	for _, sl := range slots {
		uplinks[sl.uplink] = struct{}{}
	}
	if len(uplinks) > BumPlanMaxUplinks {
		return fmt.Sprintf("its flood peers leave through %d uplinks, and a frame's replication plan holds %d",
			len(uplinks), BumPlanMaxUplinks)
	}
	return ""
}

// resolveUplink returns a peer's uplink. A BD has one devmap, so one uplink
// per peer, but the FIB lookup runs on the frame's own AC with the AC's
// ingress VRF (vrfs, frontDoorVrf; ACs of one device on different VLANs can
// be in different VRFs): the ACs of a BD agree unless an iif ip rule or a VRF
// sends one of them to another table.
// disagree reports such a split, an AC that has no usable route included;
// one devmap cannot serve that, so the BD takes the tc path, where every
// frame's copies are looked up on its own AC (splitACsReason). others are
// the answers of the other ACs that differ from up: their next hops need
// resolving too. An AC whose device is gone is passed over, the same as it
// is in the devmap.
func (s *BumDevmapSync) resolveUplink(acs []bumAC, vrfs []uint32, peer *HeadendEntry) (up BumUplink, others []BumUplink, disagree bool, err error) {
	found := false
	var probeErr error
	type query struct{ ifindex, vrf uint32 }
	asked := map[query]bool{}
	for i, ac := range acs {
		vrf := vrfs[i]
		// The lookup depends on the device and the VRF, not the VLAN: ask
		// once per pair.
		if asked[query{ac.ifindex, vrf}] {
			continue
		}
		asked[query{ac.ifindex, vrf}] = true
		got, e := s.uplink(UplinkQuery{AC: ac.ifindex, VrfID: vrf, Src: peer.SrcAddr, Dst: peer.Segments[0]})
		switch {
		case errors.Is(e, ErrUplinkProbe):
			probeErr = e // the other ACs' answers still need their neighbours
		case errors.Is(e, unix.ENODEV):
			err = e
		case e != nil:
			err, disagree = e, true
		case !found:
			up, found = got, true
		case got.Ifindex != up.Ifindex:
			disagree = true
			others = append(others, got)
		case !got.Nexthop.Equal(up.Nexthop):
			others = append(others, got)
		}
	}
	if probeErr != nil {
		return up, others, false, probeErr
	}
	if !found {
		return BumUplink{}, nil, false, err
	}
	return up, others, disagree, nil
}

// bdBuild is a BD's pair of freshly built devmaps, not installed yet.
type bdBuild struct {
	bd           uint16
	flood, local *ebpf.Map
	devices      []uint32 // every device the devmaps send to
	slots        []bumSlot
	state        builtDevmaps
}

// slotsVal is the BD's bum_slots_map entry for the build: its number, and
// the slots placed in its flood devmap.
func (st builtDevmaps) slotsVal() BpfBumSlots {
	v := BpfBumSlots{Gen: st.gen & bumSlotGenMask}
	for _, sl := range st.placed.slots {
		v.Mask |= 1 << sl.index
	}
	return v
}

type bumSlot struct {
	index   uint16
	uplink  uint32
	nexthop net.IP
	// others are what the BD's other ACs answered where it differs. Their
	// next hops need their neighbour entries too.
	others []BumUplink
}

// bdSlot names a flood slot of a BD.
type bdSlot struct {
	bd, index uint16
}

// devmapSlotKey is the part of a slot the devmaps hold.
type devmapSlotKey struct {
	index  uint16
	uplink uint32
}

// devmapKey is what a BD's devmaps hold: ifindexes sorted, slots in slot
// order.
type devmapKey struct {
	acs   []uint32
	slots []devmapSlotKey
}

func (k devmapKey) equal(o devmapKey) bool {
	return slices.Equal(k.acs, o.acs) && slices.Equal(k.slots, o.slots)
}

// builtDevmaps records a BD's installed devmaps: want is what they were
// built from, placed what could be added (a device that is gone cannot),
// gen the build number their slot keys carry.
type builtDevmaps struct {
	want, placed devmapKey
	gen          uint32
}

func slotKeys(slots []bumSlot) []devmapSlotKey {
	keys := make([]devmapSlotKey, 0, len(slots))
	for _, sl := range slots {
		keys = append(keys, devmapSlotKey{index: sl.index, uplink: sl.uplink})
	}
	return keys
}

func (b *bdBuild) close() {
	_ = b.flood.Close()
	_ = b.local.Close()
}

// frontDoorVrfs returns the ACs whose frontDoorVrf could be read, with
// their VRFs, and the first read that failed. A failed read fails the BD's
// build, since that AC's uplinks are unknown; the other ACs are still
// probed, for the next hops the tc path needs.
func (s *BumDevmapSync) frontDoorVrfs(acs []bumAC) ([]bumAC, []uint32, error) {
	read := make([]bumAC, 0, len(acs))
	vrfs := make([]uint32, 0, len(acs))
	var first error
	for _, ac := range acs {
		vrf, err := s.frontDoor(ac)
		if err != nil {
			first = cmp.Or(first, err)
			continue
		}
		read, vrfs = append(read, ac), append(vrfs, vrf)
	}
	return read, vrfs, first
}

// excludeSlotLocked records a flood slot left out because its peer's uplink
// could not be resolved, warning once per cause.
func (s *BumDevmapSync) excludeSlotLocked(key bdSlot, peer *HeadendEntry, err error) {
	msg := err.Error()
	log := s.logger.Debug
	if s.excluded[key] != msg {
		log = s.logger.Warn
	}
	s.excluded[key] = msg
	log("xdp BUM: cannot resolve the uplink of a flood peer; slot left out",
		zap.Uint16("bd_id", key.bd), zap.Uint16("index", key.index),
		zap.String("segment", net.IP(peer.Segments[0][:]).String()), zap.Error(err))
}

// resolveBDSlotsLocked resolves the uplink of each of the BD's flood peers.
// On an error it returns the slots resolved before it, whose next hops the
// tc path still needs.
func (s *BumDevmapSync) resolveBDSlotsLocked(bdID uint16, acs []bumAC) ([]bumSlot, bool, error) {
	var (
		slots []bumSlot
		split bool
	)
	acs, vrfs, err := s.frontDoorVrfs(acs)
	var probeErr error // the first error that fails the build
	if err != nil {
		probeErr = fmt.Errorf("bd %d: %w", bdID, err)
		if len(acs) == 0 {
			return nil, false, probeErr
		}
	}
	left := map[uint16]struct{}{}
	for i := uint16(0); i < MaxBumNexthops; i++ {
		var peer HeadendEntry
		err := s.objs.BdPeerMap.Lookup(&BdPeerKey{BdId: bdID, Index: i}, &peer)
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			continue
		}
		if err != nil {
			return slots, false, fmt.Errorf("bd %d: read bd_peer %d: %w", bdID, i, err)
		}
		if peer.Flags&HeadendFlagFloodExclude != 0 || peer.NumSegments < 1 {
			continue
		}
		up, others, disagree, err := s.resolveUplink(acs, vrfs, &peer)
		split = split || disagree
		if errors.Is(err, ErrUplinkProbe) {
			// The build fails; the other peers are still resolved, for
			// the next hops the tc path needs.
			if probeErr == nil {
				probeErr = fmt.Errorf("bd %d: peer %d: %w", bdID, i, err)
			}
			if up.Ifindex != 0 {
				slots = append(slots, bumSlot{index: i, uplink: up.Ifindex, nexthop: up.Nexthop, others: others})
			}
			continue
		}
		key := bdSlot{bd: bdID, index: i}
		// Still retried: its route may move to another uplink with no
		// event at all.
		if err == nil && s.refusedLocked(s.memberLocked(bdID, up.Ifindex)) {
			err = errUplinkDown(up.Ifindex)
		}
		if err != nil {
			left[i] = struct{}{}
			s.excludeSlotLocked(key, &peer, err)
			continue
		}
		slots = append(slots, bumSlot{index: i, uplink: up.Ifindex, nexthop: up.Nexthop, others: others})
	}
	if probeErr != nil {
		return slots, false, probeErr
	}
	s.forgetIncludedLocked(bdID, left, slots)
	return slots, split, nil
}

// forgetIncludedLocked drops the record of the BD's slots that were left
// out and are not (left) any more, noting those back in slots.
func (s *BumDevmapSync) forgetIncludedLocked(bdID uint16, left map[uint16]struct{}, slots []bumSlot) {
	for key := range s.excluded {
		if _, still := left[key.index]; key.bd != bdID || still {
			continue
		}
		delete(s.excluded, key)
		if slices.ContainsFunc(slots, func(sl bumSlot) bool { return sl.index == key.index }) {
			s.logger.Info("xdp BUM: flood slot is no longer left out",
				zap.Uint16("bd_id", bdID), zap.Uint16("index", key.index))
		}
	}
}

// populateBDDevmapsLocked fills a build's devmaps. A device that is gone is
// left out, and the build is redone once it is back (devmapsCurrentLocked);
// a device that is there but could not be added fails the build.
func (s *BumDevmapSync) populateBDDevmapsLocked(bdID uint16, ifindexes []uint32, slots []bumSlot, b *bdBuild) error {
	for _, ifindex := range ifindexes {
		// Every entry carries the egress program, which drops the copy back
		// to the source AC: the broadcast includes the ingress device.
		v := devmapVal{Ifindex: ifindex, ProgFD: uint32(s.egress.FD())}
		err := b.local.Put(ifindex, v)
		if err == nil {
			err = b.flood.Put(ifindex, v)
		}
		if err == nil {
			if s.memberBDs[ifindex][bdID].gone {
				// The insertion succeeded despite an inconclusive lookup.
				s.memberBDs[ifindex][bdID] = memberState{up: true}
			}
			b.devices = append(b.devices, ifindex)
			continue
		}
		if !linkGone(ifindex) {
			return fmt.Errorf("bd %d: add local AC %d to the devmap: %w", bdID, ifindex, err)
		}
		b.state.placed.acs = slices.DeleteFunc(slices.Clone(b.state.placed.acs), func(ac uint32) bool { return ac == ifindex })
		_ = b.local.Delete(ifindex)
		if s.memberBDs[ifindex][bdID].gone {
			continue // already reported before the failed lookup
		}
		// The next build must not report this disappearance again.
		s.memberBDs[ifindex][bdID] = memberState{up: true, gone: true}
		s.logger.Warn("xdp BUM: cannot add a local AC to the BD devmap; AC left out",
			zap.Uint16("bd_id", bdID), zap.Uint32("ifindex", ifindex), zap.Error(err))
	}
	for _, sl := range slots {
		v := devmapVal{Ifindex: sl.uplink, ProgFD: uint32(s.egress.FD())}
		err := b.flood.Put(BumSlotKey(b.state.gen, sl.index), v)
		if err == nil {
			if !slices.Contains(b.devices, sl.uplink) {
				b.devices = append(b.devices, sl.uplink)
			}
			continue
		}
		if !linkGone(sl.uplink) {
			return fmt.Errorf("bd %d: add flood slot %d to the devmap: %w", bdID, sl.index, err)
		}
		b.state.placed.slots = slices.DeleteFunc(slices.Clone(b.state.placed.slots), func(k devmapSlotKey) bool { return k.index == sl.index })
		s.logger.Warn("xdp BUM: cannot add a flood slot to the BD devmap; slot left out",
			zap.Uint16("bd_id", bdID), zap.Uint16("index", sl.index), zap.Uint32("uplink", sl.uplink), zap.Error(err))
	}
	return nil
}

// buildBDLocked builds the devmaps of one BD. A BD that gets no devmap is
// cleared right away, and the build is nil. It clears the BD's record of a
// failed build; the caller records a failure again. A BD on the tc path, as
// one whose build fails is, keeps its flood slots' next hops resolved too.
func (s *BumDevmapSync) buildBDLocked(bdID uint16, acs []bumAC, hasIRB bool, seen map[string]struct{}) (*bdBuild, error) {
	delete(s.failed, bdID)
	prev := s.unindexBDLocked(bdID)
	if s.modeOf(bdID) != BumModeXDP || len(acs) == 0 {
		return nil, s.clearBDLocked(bdID, "")
	}
	ifindexes := make([]uint32, 0, len(acs))
	for _, ac := range acs {
		if !slices.Contains(ifindexes, ac.ifindex) {
			ifindexes = append(ifindexes, ac.ifindex)
		}
	}
	slices.Sort(ifindexes)
	// An AC that is down is left out, and back in once it is up
	// (LinksChanged); the frames it cannot take would end the broadcast.
	// Read before anything can fail the build, so the index has the ACs.
	members, gone := s.upACsLocked(bdID, ifindexes, prev)
	if gone {
		s.goneACs[bdID] = struct{}{}
	} else {
		delete(s.goneACs, bdID)
	}
	probed := slices.Clone(acs)
	slices.SortFunc(probed, func(a, b bumAC) int {
		return cmp.Or(cmp.Compare(a.ifindex, b.ifindex), cmp.Compare(a.vlanID, b.vlanID))
	})

	slots, split, err := s.resolveBDSlotsLocked(bdID, probed)
	if err != nil {
		s.keepNeighsLocked(bdID, slots, seen) // it takes the tc path
		return nil, err
	}
	reason := unservable(acs, ifindexes, slots, hasIRB)
	if reason == "" && split {
		reason = splitACsReason
	}
	if reason != "" {
		s.keepNeighsLocked(bdID, slots, seen)
		return nil, s.clearBDLocked(bdID, reason)
	}
	s.checkMTULocked(bdID, members, slots)
	want := devmapKey{acs: members, slots: slotKeys(slots)}
	if s.devmapsCurrentLocked(bdID, want) {
		s.keepNeighsLocked(bdID, slots, seen)
		return nil, nil
	}
	b, err := s.newBDDevmapsLocked(bdID, members, slots, want)
	if err != nil {
		s.keepNeighsLocked(bdID, slots, seen) // it takes the tc path
		return nil, err
	}
	return b, nil
}

// newBDDevmapsLocked creates and fills a BD's devmaps.
func (s *BumDevmapSync) newBDDevmapsLocked(bdID uint16, ifindexes []uint32, slots []bumSlot, want devmapKey) (*bdBuild, error) {
	if s.egress == nil {
		return nil, fmt.Errorf("bd %d: bum_remote_egress is not loaded", bdID)
	}
	floodSpec := s.innerSpec.Copy()
	floodSpec.MaxEntries = bumDevmapSize(len(ifindexes) + len(slots))
	flood, err := ebpf.NewMap(floodSpec)
	if err != nil {
		return nil, fmt.Errorf("bd %d: create flood devmap: %w", bdID, err)
	}
	localSpec := s.innerSpec.Copy()
	localSpec.MaxEntries = bumDevmapSize(len(ifindexes))
	local, err := ebpf.NewMap(localSpec)
	if err != nil {
		_ = flood.Close()
		return nil, fmt.Errorf("bd %d: create local devmap: %w", bdID, err)
	}
	s.gen = (s.gen + 1) & bumSlotGenMask
	b := &bdBuild{bd: bdID, flood: flood, local: local, slots: slots, state: builtDevmaps{want: want, placed: want, gen: s.gen}}
	if err := s.populateBDDevmapsLocked(bdID, ifindexes, slots, b); err != nil {
		b.close()
		return nil, err
	}
	return b, nil
}

// devmapsCurrentLocked reports whether the BD's installed devmaps are still
// what a build from want would produce. Comparing want is not enough: the
// kernel removes a device's entries when it unregisters, which moving it to
// another namespace and back does while its ifindex stays the same.
func (s *BumDevmapSync) devmapsCurrentLocked(bdID uint16, want devmapKey) bool {
	cur, ok := s.built[bdID]
	if !ok || !cur.want.equal(want) {
		return false
	}
	// A device left out because it was gone may be back; a lookup that
	// fails otherwise does not say it is still gone.
	for _, ac := range want.acs {
		if !slices.Contains(cur.placed.acs, ac) && !linkGone(ac) {
			return false
		}
	}
	for _, sl := range want.slots {
		if !slices.Contains(cur.placed.slots, sl) && !linkGone(sl.uplink) {
			return false
		}
	}

	floodWant := make(map[uint32]uint32, len(cur.placed.acs)+len(cur.placed.slots))
	localWant := make(map[uint32]uint32, len(cur.placed.acs))
	for _, ac := range cur.placed.acs {
		floodWant[ac], localWant[ac] = ac, ac
	}
	for _, sl := range cur.placed.slots {
		floodWant[BumSlotKey(cur.gen, sl.index)] = sl.uplink
	}
	if !s.devmapHolds(s.objs.BumFloodMap, bdID, floodWant) || !s.devmapHolds(s.objs.BumLocalMap, bdID, localWant) {
		return false
	}
	var slotsNow BpfBumSlots
	if err := s.objs.BumSlotsMap.Lookup(uint32(bdID), &slotsNow); err != nil || slotsNow != cur.slotsVal() {
		return false
	}
	if s.native {
		for _, dev := range floodWant {
			var v devmapVal
			if err := s.objs.BumTxMap.Lookup(dev, &v); err != nil {
				return false
			}
		}
	}
	return true
}

// devmapHolds reports whether outer[bdID] has every entry of want (key to
// device). Anything unexpected, a read error included, counts as no: the
// caller then rebuilds.
func (s *BumDevmapSync) devmapHolds(outer *ebpf.Map, bdID uint16, want map[uint32]uint32) bool {
	var id ebpf.MapID
	if err := outer.Lookup(uint32(bdID), &id); err != nil {
		return false
	}
	inner, err := ebpf.NewMapFromID(id)
	if err != nil {
		return false
	}
	defer func() { _ = inner.Close() }()
	for key, dev := range want {
		var v devmapVal
		if err := inner.Lookup(key, &v); err != nil || v.Ifindex != dev {
			return false
		}
	}
	return true
}

// linkGone reports whether the kernel says ifindex names no device; a
// lookup that failed otherwise does not say so.
func linkGone(ifindex uint32) bool {
	_, err := netlink.LinkByIndex(int(ifindex))
	return errors.As(err, &netlink.LinkNotFoundError{})
}

// installLocked swaps the builds' devmaps in. In native XDP every device
// they send to gets its bum_tx_map entry first (SetNativeXDP); a BD whose
// device finds no room there runs in tc mode instead. Builds are closed.
func (s *BumDevmapSync) installLocked(builds []*bdBuild, seen map[string]struct{}) error {
	defer func() {
		for _, b := range builds {
			b.close()
		}
	}()
	if s.released {
		return nil
	}
	failed := map[uint16]string{}
	if s.native {
		added := false
		for _, b := range builds {
			for _, ifindex := range b.devices {
				fresh, err := s.ensureBumTx(ifindex)
				if err != nil {
					failed[b.bd] = err.Error()
					break
				}
				added = added || fresh
			}
		}
		// A NAPI poll that redirected to a new device with a plain
		// bpf_redirect just before its entry appeared must be over before
		// a BD's copies can join that poll's queue. Once for all the
		// builds, and only once XDP runs.
		if added && s.live {
			time.Sleep(bumTxGrace)
		}
	}

	var errs []error
	for _, b := range builds {
		if reason, ok := failed[b.bd]; ok {
			s.keepNeighsLocked(b.bd, b.slots, seen) // it takes the tc path
			errs = append(errs, s.clearBDLocked(b.bd, reason))
			s.failed[b.bd] = struct{}{} // retried: the map may have room again
			continue
		}
		delete(s.built, b.bd)                   // until both maps are in
		s.keepNeighsLocked(b.bd, b.slots, seen) // on either path
		if err := s.swapInLocked(b); err != nil {
			errs = append(errs, s.buildFailedLocked(b.bd, err))
			continue
		}
		s.built[b.bd] = b.state
		s.noteServedLocked(b.bd, "")
	}
	return errors.Join(errs...)
}

// swapInLocked writes a build's flood slots and devmaps into the maps.
func (s *BumDevmapSync) swapInLocked(b *bdBuild) error {
	key := uint32(b.bd)
	// The slots first: a frame that finds the new flood devmap then finds
	// its slots too, and one that still holds the old devmap misses the new
	// slot keys and takes the tc path.
	slots := b.state.slotsVal()
	if err := s.objs.BumSlotsMap.Update(key, &slots, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("bd %d: write the flood slots: %w", b.bd, err)
	}
	if err := s.objs.BumLocalMap.Update(key, b.local, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("bd %d: install local devmap: %w", b.bd, err)
	}
	if err := s.objs.BumFloodMap.Update(key, b.flood, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("bd %d: install flood devmap: %w", b.bd, err)
	}
	return nil
}

// keepNeighsLocked keeps the next hops of a BD's flood slots resolved.
// seen dedupes the (device, next hop) pairs of one rebuild: each is a read
// of its neighbour entry, and a write when the entry is not managed yet.
func (s *BumDevmapSync) keepNeighsLocked(bd uint16, slots []bumSlot, seen map[string]struct{}) {
	if s.keepNeigh == nil {
		return
	}
	for _, sl := range slots {
		for _, up := range append([]BumUplink{{Ifindex: sl.uplink, Nexthop: sl.nexthop}}, sl.others...) {
			if up.Nexthop == nil {
				continue
			}
			key := fmt.Sprintf("%d/%s", up.Ifindex, up.Nexthop)
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			if err := s.keepNeigh(up.Ifindex, up.Nexthop); err != nil {
				// The kernel can accept management even for a failed neighbour.
				if _, marked := s.markFailed[key]; !marked {
					s.logger.Warn("xdp BUM: cannot manage the neighbour entry for a flood next hop",
						zap.Uint16("bd_id", bd), zap.Uint16("index", sl.index),
						zap.String("next_hop", key), zap.Error(err))
				}
				s.markFailed[key] = 0
				continue
			}
			if _, marked := s.markFailed[key]; marked {
				s.logger.Info("xdp BUM: can manage the neighbour entry for a flood next hop again",
					zap.Uint16("bd_id", bd), zap.String("next_hop", key))
			}
			delete(s.markFailed, key)
		}
	}
}

// bumMarkRounds is how many SyncAll rounds in a row may pass a failed
// mark's next hop by before it is dropped: a round whose probe failed for
// its peer does not try it, and a next hop no peer uses any more is not
// retried for ever.
const bumMarkRounds = 10

// ageMarksLocked ages the failed marks a SyncAll did not try (seen holds
// what it tried) and drops those passed by bumMarkRounds times.
func (s *BumDevmapSync) ageMarksLocked(seen map[string]struct{}) {
	for key, n := range s.markFailed {
		if _, tried := seen[key]; tried {
			continue
		}
		if n+1 >= bumMarkRounds {
			delete(s.markFailed, key)
			continue
		}
		s.markFailed[key] = n + 1
	}
}

// clearBDLocked removes the BD's devmaps. reason, when set, says why an
// xdp-mode BD cannot run in xdp mode (it then takes the tc path).
func (s *BumDevmapSync) clearBDLocked(bdID uint16, reason string) error {
	err := s.dropDevmapsLocked(bdID)
	s.noteServedLocked(bdID, reason)
	// A BD xdp mode cannot serve keeps the devices its build read indexed,
	// as a change of one may make it servable again, and its MTU finding,
	// which is still true.
	if reason == "" { // no xdp-mode BD left to retry the slots of
		s.unindexBDLocked(bdID)
		delete(s.goneACs, bdID)
		delete(s.mtuWarned, bdID)
		for key := range s.excluded {
			if key.bd == bdID {
				delete(s.excluded, key)
			}
		}
	}
	return err
}

// dropDevmapsLocked removes the BD's devmaps and its flood slots.
func (s *BumDevmapSync) dropDevmapsLocked(bdID uint16) error {
	key := uint32(bdID)
	var errs []error
	for _, m := range []*ebpf.Map{s.objs.BumFloodMap, s.objs.BumLocalMap} {
		if err := m.Delete(key); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			errs = append(errs, err)
		}
	}
	if err := s.objs.BumSlotsMap.Update(key, &BpfBumSlots{}, ebpf.UpdateAny); err != nil {
		errs = append(errs, err)
	}
	delete(s.built, bdID)
	return errors.Join(errs...)
}

// bumTxGrace outlasts any NAPI poll in flight when an uplink joins
// bum_tx_map (a poll handles at most its budget of frames).
const bumTxGrace = 10 * time.Millisecond

// ensureBumTx adds ifindex to bum_tx_map unless it is there, and
// reports whether it added it.
func (s *BumDevmapSync) ensureBumTx(ifindex uint32) (bool, error) {
	var cur devmapVal
	err := s.objs.BumTxMap.Lookup(ifindex, &cur)
	if err == nil {
		return false, nil
	}
	if !errors.Is(err, ebpf.ErrKeyNotExist) {
		return false, fmt.Errorf("read bum_tx_map[%d]: %w", ifindex, err)
	}
	if s.egress == nil {
		return false, errors.New("bum_remote_egress is not loaded")
	}
	v := devmapVal{Ifindex: ifindex, ProgFD: uint32(s.egress.FD())}
	if err := s.objs.BumTxMap.Update(ifindex, v, ebpf.UpdateNoExist); err != nil {
		if errors.Is(err, ebpf.ErrKeyExist) {
			return false, nil
		}
		return false, fmt.Errorf("add device %d to bum_tx_map: %w", ifindex, err)
	}
	return true, nil
}

// noteServedLocked logs when an xdp-mode BD starts or stops falling back
// to the tc path because of its configuration.
func (s *BumDevmapSync) noteServedLocked(bdID uint16, reason string) {
	prev, had := s.unserved[bdID]
	switch {
	case reason != "" && prev != reason:
		s.unserved[bdID] = reason
		s.logger.Warn("xdp BUM: bridge domain replicates BUM in tc mode (counted as BUM_XDP_FALLBACK)",
			zap.Uint16("bd_id", bdID), zap.String("reason", reason))
	case reason == "" && had:
		delete(s.unserved, bdID)
		s.logger.Info("xdp BUM: bridge domain replicates BUM in xdp mode again", zap.Uint16("bd_id", bdID))
	}
}

// scanACs returns the headend_l2 entries of every BD, keyed by BD.
func (s *BumDevmapSync) scanACs() (map[uint16][]bumAC, error) {
	var (
		key   HeadendL2Key
		entry HeadendEntry
	)
	out := map[uint16][]bumAC{}
	iter := s.objs.HeadendL2Map.Iterate()
	for iter.Next(&key, &entry) {
		if entry.BdId == 0 || key.Ifindex == 0 {
			continue
		}
		out[entry.BdId] = append(out[entry.BdId], bumAC{ifindex: key.Ifindex, vlanID: key.VlanId})
	}
	if err := iter.Err(); err != nil {
		return nil, fmt.Errorf("scan headend_l2: %w", err)
	}
	return out, nil
}

// scanIRBBDs returns the set of bridge domains that have an active IRB
// gateway (irb_policy_map[0].enabled != 0 and an entry in bd_irb_gw_map
// with l3_vrf_id != 0).
func (s *BumDevmapSync) scanIRBBDs() (map[uint16]bool, error) {
	if s.objs.IrbPolicyMap == nil || s.objs.BdIrbGwMap == nil {
		return nil, nil
	}
	var pol IrbPolicy
	if err := s.objs.IrbPolicyMap.Lookup(uint32(0), &pol); err != nil {
		return nil, fmt.Errorf("read irb_policy: %w", err)
	}
	if pol.Enabled == 0 {
		return nil, nil
	}
	out := map[uint16]bool{}
	var (
		key BdIrbGwKey
		val BdIrbGwVal
	)
	it := s.objs.BdIrbGwMap.Iterate()
	for it.Next(&key, &val) {
		if key.BdId != 0 && val.L3VrfId != 0 {
			out[key.BdId] = true
		}
	}
	if err := it.Err(); err != nil {
		return nil, fmt.Errorf("scan bd_irb_gw: %w", err)
	}
	return out, nil
}

// SyncAll rebuilds every BD the maps know about, and those whose last build
// failed, and drops devmaps of BDs that no longer exist. One that cannot
// read those maps takes every devmap out (scanFailedLocked).
func (s *BumDevmapSync) SyncAll() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	seen := map[string]struct{}{} // the next hops marked, one read each
	defer s.ageMarksLocked(seen)  // a failed scan is a round too
	s.round = map[uint32]memberState{}
	defer func() { s.round = nil }()

	acs, err := s.scanACs()
	if err != nil {
		return s.scanFailedLocked(err)
	}
	irbBDs, err := s.scanIRBBDs()
	if err != nil {
		return s.scanFailedLocked(err)
	}
	bds := map[uint16]struct{}{}
	for bd := range acs {
		bds[bd] = struct{}{}
	}
	for bd := range s.failed {
		bds[bd] = struct{}{}
	}
	var outerKey uint32
	var innerID ebpf.MapID
	for _, outer := range []*ebpf.Map{s.objs.BumFloodMap, s.objs.BumLocalMap} {
		it := outer.Iterate()
		for it.Next(&outerKey, &innerID) {
			bds[uint16(outerKey)] = struct{}{}
		}
		if err := it.Err(); err != nil {
			return s.scanFailedLocked(fmt.Errorf("scan BUM devmaps: %w", err))
		}
	}
	s.scanFailed = false

	var (
		errs   []error
		builds []*bdBuild
	)
	for bd := range bds {
		b, err := s.buildBDLocked(bd, acs[bd], irbBDs[bd], seen)
		if err != nil {
			errs = append(errs, s.buildFailedLocked(bd, err))
		}
		if b != nil {
			builds = append(builds, b)
		}
	}
	errs = append(errs, s.installLocked(builds, seen))
	return errors.Join(errs...)
}

// WatchRoutes rebuilds every BD (debounced) when the routing table or a
// nexthop object changes, or when the egress program drops copies whose
// uplink no longer matches the devmap, so a flood slot follows its peer's
// uplink and a slot whose route appears late joins. Once subscribed it
// rebuilds every BD before it returns: a change since the devmaps were first
// built sent its event to no one. The watch runs until ctx is done or stop
// is called; stop returns once a rebuild in progress is over and the watch
// rebuilds nothing more, so the caller calls it before it closes the maps.
func (s *BumDevmapSync) WatchRoutes(ctx context.Context, debounce time.Duration) (stop func(), err error) {
	sub, err := s.subscribeRoutes()
	if err != nil {
		return nil, fmt.Errorf("subscribe to route updates: %w", err)
	}
	s.uplinkResyncRose() // the rebuild below covers the copies dropped so far
	if err := s.SyncAll(); err != nil {
		s.logger.Warn("xdp BUM: devmap rebuild at the start of the route watch failed", zap.Error(err))
	}
	return runUntilStopped(ctx, func(ctx context.Context) { s.watchRoutes(ctx, sub, debounce) }), nil
}

// runUntilStopped runs watch on a goroutine of its own until ctx is done or
// the returned stop is called. stop returns once watch has.
func runUntilStopped(ctx context.Context, watch func(context.Context)) (stop func()) {
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		watch(ctx)
	}()
	return func() {
		cancel()
		<-done
	}
}

// routeSub is the route, nexthop-object and ip-rule subscription. nexthops
// carries a value per batch of nexthop and rule messages. Either channel
// closes when its subscription ends; done stops both. skipped, which never
// closes, carries a value when the route subscription reported an error: the
// netlink library passes over a route message it cannot decode (a seg6
// encapsulation with an HMAC TLV), so a route change may have been missed.
// A message from another process than the kernel puts no value (onError).
type routeSub struct {
	routes   chan netlink.RouteUpdate
	nexthops chan struct{}
	skipped  chan struct{}
	done     chan struct{}
}

// onError is the route subscription's ErrorCallback: it records err and
// asks for a resync, unless the message was one another process sent to the
// route group, which changed no route.
func (r *routeSub) onError(st *netlinksub.State, err error) {
	st.OnError(err)
	if netlinksub.FromOtherSender(err) {
		return
	}
	select {
	case r.skipped <- struct{}{}:
	default: // a resync is already on its way
	}
}

func (s *BumDevmapSync) subscribeRoutes() (*routeSub, error) {
	if s.routeSt == nil {
		s.routeSt = netlinksub.New(s.logger, "xdp BUM: routes")
	}
	return subscribeRouteEvents(s.routeSt)
}

// subscribeRouteEvents subscribes to route updates, nexthop-object updates
// and IPv6 rule updates (see routeSub). The BUM devmap sync and the
// encapsulation next-hop keeper share it; st gets the subscriptions' errors.
func subscribeRouteEvents(st *netlinksub.State) (*routeSub, error) {
	r := &routeSub{
		routes:   make(chan netlink.RouteUpdate, 256),
		nexthops: make(chan struct{}, 1),
		skipped:  make(chan struct{}, 1),
		done:     make(chan struct{}),
	}
	err := netlinksub.Subscribe(func(force bool) error {
		return netlink.RouteSubscribeWithOptions(r.routes, r.done, netlink.RouteSubscribeOptions{
			ErrorCallback:          func(err error) { r.onError(st, err) },
			ReceiveBufferSize:      1 << 20, // a full table load must not overflow it
			ReceiveBufferForceSize: force,
		})
	})
	if err != nil {
		close(r.done)
		return nil, err
	}
	// A group change that does not touch routes (nexthop_compat_mode=0, a
	// member removed) only shows up here, and so does an ip rule that sends
	// an AC to another table. vishvananda/netlink has no API for the nexthop
	// group, but a raw subscription is enough: any message means a rebuild.
	nh, err := nl.Subscribe(unix.NETLINK_ROUTE, unix.RTNLGRP_NEXTHOP, unix.RTNLGRP_IPV6_RULE)
	if err != nil {
		close(r.done)
		return nil, fmt.Errorf("subscribe to nexthop updates: %w", err)
	}
	if err := netlinksub.SetReceiveBuffer(nh, 1<<20); err != nil {
		st.OnError(fmt.Errorf("grow the nexthop socket's buffer: %w", err))
	}
	go func() {
		<-r.done
		nh.Close()
	}()
	go func() {
		defer close(r.nexthops)
		for {
			if _, _, err := nh.Receive(); err != nil {
				select {
				case <-r.done:
				default:
					st.OnError(fmt.Errorf("nexthop subscription: %w", err))
				}
				return
			}
			select {
			case r.nexthops <- struct{}{}:
			case <-r.done:
				return
			default: // a rebuild is already on its way
			}
		}
	}()
	return r, nil
}

// routeSyncMaxDelay caps how long a steady stream of route updates can
// postpone the rebuild, in multiples of the debounce.
const routeSyncMaxDelay = 10

// bumUplinkResyncPoll is how often the watch reads bum_uplink_resync.
const bumUplinkResyncPoll = time.Second

// uplinkResyncRose reports whether the egress program counted more copies
// in bum_uplink_resync since the last call (bum_xdp.h). No event announces
// some of what moves a peer to another next hop or leaves it unresolved: a
// sysctl (fib_multipath_hash_policy 3's fields, the hash seed), a gateway's
// neighbour going FAILED or INCOMPLETE in a hash-threshold group, a carrier
// change, a nexthop the kernel flushes when its device goes down. A rebuild
// probes again and makes the new next hop a managed neighbour.
func (s *BumDevmapSync) uplinkResyncRose() bool {
	var perCPU []uint64
	if err := s.objs.BumUplinkResync.Lookup(uint32(0), &perCPU); err != nil {
		s.logger.Debug("xdp BUM: cannot read bum_uplink_resync", zap.Error(err))
		return false
	}
	var sum uint64
	for _, n := range perCPU {
		sum += n
	}
	rose := sum != s.resync
	s.resync = sum
	return rose
}

// bumExcludedRetry is how often the watch rebuilds while something waits
// for a lookup or a build to work again: a slot a failed probe left out, a
// BD on the tc path because its ACs disagree, a BD whose build failed, a
// device left out of a devmap because it was gone, or a flood slot's next
// hop that could not be made managed. Those produce no copy, so
// the resync counter cannot report them, and what fixes them may send no
// event (the AC's forwarding sysctl, a device that comes back). A pass is a probe per peer and AC, plus no map
// swap when the result is unchanged. 30 s bounds how long a peer stays dark
// after such a fix while keeping the rounds rare for as long as the failure
// lasts, which can be indefinitely on a misconfigured AC.
const bumExcludedRetry = 30 * time.Second

// retryPending reports whether a rebuild could bring something back. A BD
// that xdp mode cannot serve for its configuration cannot: its slots stay
// recorded, so they warn once, but only a BD that may return counts.
func (s *BumDevmapSync) retryPending() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.failed) > 0 || s.scanFailed || len(s.markFailed) > 0 {
		return true
	}
	for bd := range s.goneACs {
		if _, unserved := s.unserved[bd]; !unserved {
			return true // its AC may be back
		}
	}
	for _, b := range s.built {
		if len(b.placed.acs) != len(b.want.acs) || len(b.placed.slots) != len(b.want.slots) {
			return true // a device left out because it was gone
		}
	}
	for key := range s.excluded {
		if reason, unserved := s.unserved[key.bd]; !unserved || reason == splitACsReason {
			return true
		}
	}
	for _, reason := range s.unserved {
		if reason == splitACsReason {
			return true
		}
	}
	return false
}

func (s *BumDevmapSync) watchRoutes(ctx context.Context, sub *routeSub, debounce time.Duration) {
	timer := time.NewTimer(debounce)
	timer.Stop()
	resync := time.NewTicker(s.resyncPoll)
	defer resync.Stop()
	retry := time.NewTicker(s.retryPoll)
	defer retry.Stop()
	var (
		fire  <-chan time.Time
		first time.Time // first update since the last rebuild
	)
	schedule := func(d time.Duration) {
		timer.Stop()
		timer.Reset(d)
		fire = timer.C
	}
	pending := func() {
		now := time.Now()
		if first.IsZero() {
			first = now
		}
		wait := debounce
		if left := first.Add(routeSyncMaxDelay * debounce).Sub(now); left < wait {
			wait = max(left, 0)
		}
		schedule(wait)
	}
	// The subscription ended (typically ENOBUFS: the kernel dropped
	// notifications). It is subscribed again after a wait (netlinksub)
	// while the polls go on, and as updates may be lost, everything is
	// rebuilt once it is back.
	var again <-chan time.Time
	ended := func() {
		close(sub.done)
		go drain(sub.routes)
		sub = nil
		again = time.After(s.routeSt.Ended())
	}
	defer func() {
		timer.Stop()
		if sub != nil {
			close(sub.done)
			go drain(sub.routes)
		}
	}()
	for {
		var (
			routesC            <-chan netlink.RouteUpdate
			nexthopsC, skipped <-chan struct{}
		)
		if sub != nil {
			routesC, nexthopsC, skipped = sub.routes, sub.nexthops, sub.skipped
		}
		select {
		case <-ctx.Done():
			return
		case _, ok := <-routesC:
			if !ok {
				ended()
				continue
			}
			pending()
		case _, ok := <-nexthopsC:
			if !ok {
				ended()
				continue
			}
			pending()
		case <-skipped:
			pending()
		case <-again:
			again = nil
			next, err := s.subscribeRoutes()
			if err != nil {
				again = time.After(s.routeSt.Failed(err))
				continue
			}
			sub = next
			s.routeSt.Restored()
			first = time.Time{}
			schedule(0)
		case <-resync.C:
			if s.uplinkResyncRose() {
				pending()
			}
		case <-retry.C:
			if s.retryPending() {
				pending()
			}
		case <-fire:
			fire = nil
			first = time.Time{}
			if err := s.SyncAll(); err != nil {
				s.logger.Warn("xdp BUM: devmap rebuild after a route change failed", zap.Error(err))
			}
		}
	}
}

// SetBdBumMode writes a per-BD override into bd_config_map.
func (m *MapOperations) SetBdBumMode(bdID uint16, mode uint8) error {
	key := uint32(bdID)
	return m.objs.BdConfigMap.Put(key, &BpfBdConfig{BumMode: mode})
}

// SetBumDevmapSync wires the xdp-mode devmap rebuild into the bd_peer and
// headend_l2 mutations. Nil disables it.
func (m *MapOperations) SetBumDevmapSync(s *BumDevmapSync) {
	m.bumMu.Lock()
	m.bum = s
	m.bumMu.Unlock()
}

// resyncBum rebuilds a BD's devmaps after a mutation. Errors are logged by
// the sync, not returned: the authoritative maps are already written, and
// the next mutation of the BD's flood slots or ports, or the route watch's
// retry of a failed build, tries again.
func (m *MapOperations) resyncBum(bdIDs ...uint16) {
	m.bumMu.Lock()
	s := m.bum
	m.bumMu.Unlock()
	if s == nil {
		return
	}
	for _, bd := range bdIDs {
		if err := s.SyncBD(bd); err != nil {
			s.logger.Warn("xdp BUM: devmap rebuild failed", zap.Uint16("bd_id", bd), zap.Error(err))
		}
	}
}

// resyncBumAt is resyncBum for a write of the bd_peer slots indexes of
// bdID. Only the flood slots feed the devmaps (resolveBDSlotsLocked reads no
// other), so a write of the Ethernet Segment or unicast range, which an RT2
// or a segment makes, rebuilds nothing.
func (m *MapOperations) resyncBumAt(bdID uint16, indexes ...uint16) {
	if slices.ContainsFunc(indexes, FloodPeerRange.Contains) {
		m.resyncBum(bdID)
	}
}

// resyncBumIn is resyncBumAt for a write of a slot of range r.
func (m *MapOperations) resyncBumIn(bdID uint16, r BdPeerRange) {
	if r == FloodPeerRange {
		m.resyncBum(bdID)
	}
}

// resyncBumAll rebuilds every BD's devmaps after a global classification or
// IRB gateway change (ingress_vrf_map, ingress_policy_map, bd_irb_gw_map,
// irb_policy_map).
func (m *MapOperations) resyncBumAll() {
	m.bumMu.Lock()
	s := m.bum
	m.bumMu.Unlock()
	if s == nil {
		return
	}
	if err := s.SyncAll(); err != nil {
		s.logger.Warn("xdp BUM: devmap rebuild failed", zap.Error(err))
	}
}

// ReleaseBumFlood empties bum_flood_map and returns how many bridge domains
// it removed. Each inner flood devmap holds bum_remote_egress on every
// entry, and bum_remote_egress uses bum_flood_map: a reference cycle. A
// PROG_ARRAY is emptied by the kernel when its last user reference closes,
// but a devmap and a map of maps have no such hook, so without this the
// collection's flood maps, its egress program and the maps that program uses
// (bum_plan_ring and the others) stay allocated after the process is gone.
// Removing the outer entries breaks the cycle. Call it once no program the
// collection loaded is attached, or when the process stops for good: a
// frame flooded after it takes the tc path.
func ReleaseBumFlood(m *ebpf.Map) (int, error) {
	var (
		key  uint32
		keys []uint32
		val  ebpf.MapID
	)
	it := m.Iterate()
	for it.Next(&key, &val) {
		keys = append(keys, key)
	}
	if err := it.Err(); err != nil {
		return 0, fmt.Errorf("list bum_flood_map: %w", err)
	}
	n := 0
	var errs []error
	for _, k := range keys {
		if err := m.Delete(k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			errs = append(errs, fmt.Errorf("remove bum_flood_map[%d]: %w", k, err))
			continue
		}
		n++
	}
	return n, errors.Join(errs...)
}
