package bpf

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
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
// noarp) and entries someone else made managed are left as they are; an
// entry made managed here, or one the encapsulation next-hop keeper made
// (neighProtocol), is marked the BUM flood slots' (bumNeighProtocol), and no
// vinberod deletes it. ReleaseNeighResolved forgets the claim.
func KeepNeighResolved(ifindex uint32, ip net.IP) error {
	// The encapsulation next-hop keeper never gives back a BUM next hop.
	bumNeighMu.Lock()
	defer bumNeighMu.Unlock()
	key := neighKey(ifindex, ip)
	bumNeighClaims.Store(key, struct{}{})
	if err := claimNeigh(kernelNeighOps(bumNeighProtocol), ifindex, ip); err != nil {
		bumNeighUnsettled.Store(key, struct{}{})
		return fmt.Errorf("make neighbour %s on %d managed: %w", ip, ifindex, err)
	}
	bumNeighUnsettled.Delete(key)
	return nil
}

// bumNeighUnsettled holds the claims whose last KeepNeighResolved failed:
// the entry may still carry the keeper's protocol, so ReleaseNeighResolved
// keeps the claim, and the keeper does not delete the entry, until a later
// KeepNeighResolved succeeds.
var bumNeighUnsettled sync.Map

// claimNeigh makes the entry of ip on ifindex managed with ops' protocol
// (makeNeighManaged), and gives an entry the keeper made (neighProtocol),
// before or while that ran, that protocol too: once a flood slot uses it,
// the keeper must not delete it after the slot gives it up, as the claim is
// gone by then. The kernel keeps the state of a managed entry it marks, so a
// resolved one stays resolved.
func claimNeigh(ops neighOps, ifindex uint32, ip net.IP) error {
	for range 3 {
		if _, err := makeNeighManaged(ops, ifindex, ip); err != nil {
			return err
		}
		n, exists, err := ops.get(ifindex, ip)
		if err != nil {
			return fmt.Errorf("read the neighbour %s on %d: %w", ip, ifindex, err)
		}
		if exists && !n.ours() && (neighStatic(n.Neigh) || neighManaged(n.Neigh)) {
			return nil // ops' own, or someone else's
		}
		if !exists || !n.ours() {
			continue // gone or replaced since: made again
		}
		if err := ops.setManaged(ifindex, ip, neighTake); !errors.Is(err, unix.ENOENT) {
			return err
		}
		// Gone since the read: made again.
	}
	return fmt.Errorf("the neighbour %s on %d keeps changing", ip, ifindex)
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
	egress    *ebpf.Program // bum_remote_egress, shared by every remote slot entry
	innerSpec *ebpf.MapSpec
	modeOf    func(bdID uint16) uint8
	uplink    UplinkResolver
	native    bool // native XDP: keep bum_tx_map in step too
	live      bool // XDP programs may be running (SetLive)
	logger    *zap.Logger
	// keepNeigh, when set, keeps each flood slot's next hop resolved
	// (KeepNeighResolved): the next hop the probe chose, so per ECMP member.
	// releaseNeigh, when set, gives up one no slot uses any more
	// (ReleaseNeighResolved). neighsOf holds the next hops each BD's slots
	// keep, and kept their union as of the last release
	// (releaseUnusedNeighsLocked).
	keepNeigh    func(ifindex uint32, nexthop net.IP) error
	releaseNeigh func(ifindex uint32, nexthop net.IP)
	neighsOf     map[uint16]map[uint16][]BumUplink // BD, slot
	kept         map[string]BumUplink
	// putOff are the BDs whose next hops a rebuild keeps once every devmap
	// of it is in or out (keepPutOffLocked).
	putOff []bdNeighs
	// unserved holds the xdp-mode BDs the sync leaves on the tc path,
	// with the reason (unservable), so the change is logged once.
	unserved map[uint16]string
	// excluded holds the flood slots a failed lookup left out, with the
	// error, so each is logged once and the watch knows to retry them.
	excluded map[bdSlot]string
	// unsure holds the flood slots one of whose lookups failed rather than
	// answer (errNoUsableRoute is an answer): which next hops the peer uses
	// is not known, so the slot's earlier ones are kept (keepNeighsLocked)
	// and the watch looks again.
	unsure map[bdSlot]struct{}
	// unread holds the BDs whose peers or ACs the last build could not read,
	// and neighFailed those with a next hop it could not keep resolved.
	unread, neighFailed map[uint16]struct{}
	// neighsKnown says the slots' claims (KeepNeighResolved) cover every
	// next hop they use: every BD was read, and no lookup is unsure. The
	// next-hop keeper gives nothing back before (bumNeighsKnown).
	neighsKnown atomic.Bool
	// neighsUnknown counts the rebuilds that ended with neighsKnown false:
	// the keeper starts the wait before a release again after one
	// (bumNeighsUnknown), as a slot may have used a next hop meanwhile.
	neighsUnknown atomic.Uint64
	// neighsSettled says the last rebuild that ended knew every next hop
	// (neighsKnown without the rebuild in progress): the keeper counts a
	// next hop's wait while it holds (bumNeighsSettled).
	neighsSettled atomic.Bool
	// failed holds the BDs whose last build failed (failBDLocked), and
	// scanFailed says the last SyncAll could not read the maps it builds
	// from: the watch retries both (retryPending).
	failed     map[uint16]struct{}
	scanFailed bool
	scanned    bool // a SyncAll read every BD since the last failed scan
	// listACs reads the ACs of every BD (scanACs); tests replace it.
	listACs func() (map[uint16][]bumAC, error)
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
	// released is set by Release: no rebuild installs a devmap after it.
	released bool
}

// Release empties bum_flood_map (ReleaseBumFlood) for a daemon that stops
// for good, and keeps every later rebuild from installing a devmap again:
// the route watch is not joined at shutdown, and a rebuild it ran after the
// release would close the reference cycle once more.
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
		failed:   map[uint16]struct{}{},
		unread:   map[uint16]struct{}{},

		neighFailed: map[uint16]struct{}{},

		unsure:   map[bdSlot]struct{}{},
		neighsOf: map[uint16]map[uint16][]BumUplink{},
		kept:     map[string]BumUplink{},
		built:    map[uint16]builtDevmaps{},

		resyncPoll: bumUplinkResyncPoll,
		retryPoll:  bumExcludedRetry,
		routeSt:    netlinksub.New(logger, "xdp BUM: routes"),
	}
	s.listACs = s.scanACs
	return s
}

// SetNativeXDP tells the sync that the data plane runs in native XDP
// (bum_xdp_native). Native XDP queues redirected frames per CPU and output
// device until the end of the NAPI poll, and runs the devmap program of the
// first frame queued on the whole queue (src/core/xdp_redirect.h). So every
// frame sent to a device the BUM devmaps send to must carry the same
// program, bum_remote_egress:
//
//   - every entry of both BD devmaps carries it, local ACs included; it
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

// SetNeighRelease installs the hook that gives up a next hop no flood slot
// keeps resolved any more (ReleaseNeighResolved); nil disables it.
func (s *BumDevmapSync) SetNeighRelease(release func(ifindex uint32, nexthop net.IP)) {
	s.mu.Lock()
	s.releaseNeigh = release
	s.mu.Unlock()
}

// releaseUnusedNeighsLocked gives up the next hops the slots kept resolved
// at the last call and keep no more. A rebuild that cannot read its BD's
// peers leaves what the BD keeps as it was.
func (s *BumDevmapSync) releaseUnusedNeighsLocked() {
	now := map[string]BumUplink{}
	for _, slots := range s.neighsOf {
		for _, ups := range slots {
			for _, up := range ups {
				now[neighKey(up.Ifindex, up.Nexthop)] = up
			}
		}
	}
	// Before any release: the keeper looks at this after it finds no claim,
	// so it does not take a next hop released here for unused while another
	// slot may still use it (releaseLocked).
	known := s.scanned && !s.scanFailed && len(s.unread) == 0 && len(s.unsure) == 0
	// Settled first: a keeper that sees the count go up sees it unsettled
	// too, and does not count the unsure time toward a release.
	s.neighsSettled.Store(known)
	if !known {
		s.neighsUnknown.Add(1)
	}
	s.neighsKnown.Store(known)
	if s.releaseNeigh != nil {
		for key, up := range s.kept {
			if _, still := now[key]; !still {
				s.releaseNeigh(up.Ifindex, up.Nexthop)
			}
		}
	}
	s.kept = now
}

// devmapVal is struct bpf_devmap_val as written from userspace.
type devmapVal struct {
	Ifindex uint32
	ProgFD  uint32
}

// SyncBD rebuilds the devmaps of one bridge domain.
func (s *BumDevmapSync) SyncBD(bdID uint16) error { return s.SyncBDs(bdID) }

// SyncBDs rebuilds the devmaps of the bridge domains in order, each once, as
// one rebuild: the flood slots' next hops count as known (neighsKnown), and those
// no slot uses are given up, only once the last is done. Between two separate
// rebuilds, an AC moved from the first domain to the second would be known in
// neither, and the next hops only its new domain uses taken for unused.
func (s *BumDevmapSync) SyncBDs(bdIDs ...uint16) error {
	// Each BD once, in order: a second build of one would install over, or
	// undo, what the first left (a failure's withdrawal and retry).
	seenBD := map[uint16]bool{0: true}
	bdIDs = slices.DeleteFunc(slices.Clone(bdIDs), func(bd uint16) bool {
		dup := seenBD[bd]
		seenBD[bd] = true
		return dup
	})
	if len(bdIDs) == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rebuildingLocked()
	defer s.releaseUnusedNeighsLocked()
	var errs []error
	acs, err := s.listACs()
	if err != nil {
		for _, bd := range bdIDs {
			s.unread[bd] = struct{}{}
			errs = append(errs, s.failBDLocked(bd, err))
		}
		return errors.Join(errs...)
	}
	// Every BD is built, then all are swapped in together (installLocked)
	// before any next hop is kept, as SyncAll does.
	seen := map[string]error{}
	var builds []*bdBuild
	for _, bd := range bdIDs {
		b, err := s.buildBDLocked(bd, acs[bd])
		errs = append(errs, err)
		if b != nil {
			builds = append(builds, b)
		}
	}
	return errors.Join(append(errs, s.installLocked(builds, seen))...)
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

// tooManyUplinksReason starts the reason of a BD whose flood peers leave
// through more uplinks than a plan holds. Unlike the other reasons of
// unservable, it follows the routes and the gateways' reachability, so the
// retry builds the BD again (mayComeBack).
const tooManyUplinksReason = "its flood peers leave through "

// mayComeBack reports whether a BD that fell back for reason may be served
// again with no change to its configuration.
func mayComeBack(reason string) bool {
	return reason == splitACsReason || strings.HasPrefix(reason, tooManyUplinksReason)
}

// unservable returns why xdp mode cannot serve a BD with these ACs and
// flood slots, or "". Such a BD gets no devmap, so its BUM takes the tc
// path and the bridge (BUM_XDP_FALLBACK).
func unservable(acs []bumAC, ifindexes []uint32, slots []bumSlot) string {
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
		return fmt.Sprintf(tooManyUplinksReason+"%d uplinks, and a frame's replication plan holds %d",
			len(uplinks), BumPlanMaxUplinks)
	}
	return ""
}

// resolveUplink returns a peer's uplink. A BD has one devmap, so one uplink
// per peer, but the FIB lookup runs on the frame's own AC with the AC's
// ingress VRF (frontDoorVrf; ACs of one device on different VLANs can be in
// different VRFs): the ACs of a BD agree unless an iif ip rule or a VRF
// sends one of them to another table.
// disagree reports such a split, an AC that has no usable route included;
// one devmap cannot serve that, so the BD takes the tc path, where every
// frame's copies are looked up on its own AC (splitACsReason). others are
// the answers of the other ACs that differ from up: their next hops need
// resolving too. An AC whose device is gone is passed over, the same as it
// is in the devmap. unsure reports a lookup that failed without an answer.
func (s *BumDevmapSync) resolveUplink(acs []bumAC, peer *HeadendEntry) (up BumUplink, others []BumUplink, disagree, unsure bool, err error) {
	found := false
	type query struct{ ifindex, vrf uint32 }
	asked := map[query]bool{}
	for _, ac := range acs {
		vrf, e := s.frontDoorVrf(ac)
		if e != nil {
			err, disagree, unsure = e, true, true
			continue
		}
		// The lookup depends on the device and the VRF, not the VLAN: ask
		// once per pair.
		if asked[query{ac.ifindex, vrf}] {
			continue
		}
		asked[query{ac.ifindex, vrf}] = true
		got, e := s.uplink(UplinkQuery{AC: ac.ifindex, VrfID: vrf, Src: peer.SrcAddr, Dst: peer.Segments[0]})
		switch {
		case errors.Is(e, unix.ENODEV):
			err = e
		case e != nil:
			err, disagree = e, true
			unsure = unsure || !errors.Is(e, errNoUsableRoute)
		case !found:
			up, found = got, true
		case got.Ifindex != up.Ifindex:
			disagree = true
			others = append(others, got)
		case !got.Nexthop.Equal(up.Nexthop):
			others = append(others, got)
		}
	}
	if !found {
		return BumUplink{}, nil, false, unsure, err
	}
	return up, others, disagree, unsure, nil
}

// errNoUsableRoute marks the resolver's answer that a peer has no uplink, as
// opposed to a lookup that failed.
var errNoUsableRoute = errors.New("no usable route")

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

func (s *BumDevmapSync) resolveBDSlotsLocked(bdID uint16, acs []bumAC) ([]bumSlot, bool, error) {
	var (
		slots []bumSlot
		split bool
	)
	left := map[uint16]struct{}{}
	unsureNow := map[bdSlot]struct{}{}
	for i := uint16(0); i < MaxBumNexthops; i++ {
		var peer HeadendEntry
		err := s.objs.BdPeerMap.Lookup(&BdPeerKey{BdId: bdID, Index: i}, &peer)
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			continue
		}
		if err != nil {
			return nil, false, fmt.Errorf("bd %d: read bd_peer %d: %w", bdID, i, err)
		}
		if peer.FloodExclude != 0 || peer.NumSegments < 1 {
			continue
		}
		up, others, disagree, unsure, err := s.resolveUplink(acs, &peer)
		split = split || disagree
		if unsure {
			unsureNow[bdSlot{bd: bdID, index: i}] = struct{}{}
		}
		if err != nil {
			left[i] = struct{}{}
			key, msg := bdSlot{bd: bdID, index: i}, err.Error()
			log := s.logger.Debug
			if s.excluded[key] != msg {
				log = s.logger.Warn
			}
			s.excluded[key] = msg
			log("xdp BUM: cannot resolve the uplink of a flood peer; slot left out",
				zap.Uint16("bd_id", bdID), zap.Uint16("index", i),
				zap.String("segment", net.IP(peer.Segments[0][:]).String()), zap.Error(err))
			continue
		}
		slots = append(slots, bumSlot{index: i, uplink: up.Ifindex, nexthop: up.Nexthop, others: others})
	}
	maps.DeleteFunc(s.unsure, func(key bdSlot, _ struct{}) bool { return key.bd == bdID })
	maps.Copy(s.unsure, unsureNow)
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
	return slots, split, nil
}

// populateBDDevmapsLocked fills a build's devmaps. A device that is gone is
// left out; any other failure fails the build, as nothing would say that the
// entry is missing.
func (s *BumDevmapSync) populateBDDevmapsLocked(bdID uint16, ifindexes []uint32, slots []bumSlot, b *bdBuild) error {
	uplinks := make(map[uint32]struct{}, len(slots))
	for _, sl := range slots {
		uplinks[sl.uplink] = struct{}{}
	}
	for _, ifindex := range ifindexes {
		v := devmapVal{Ifindex: ifindex}
		if s.native {
			v.ProgFD = uint32(s.egress.FD())
		}
		err := b.local.Put(ifindex, v)
		if err == nil {
			if _, both := uplinks[ifindex]; both {
				v.ProgFD = uint32(s.egress.FD())
			}
			err = b.flood.Put(ifindex, v)
		}
		if err == nil {
			b.devices = append(b.devices, ifindex)
		} else {
			if !deviceGone(err, ifindex) {
				return fmt.Errorf("bd %d: add local AC %d to the devmap: %w", bdID, ifindex, err)
			}
			b.state.placed.acs = slices.DeleteFunc(slices.Clone(b.state.placed.acs), func(ac uint32) bool { return ac == ifindex })
			_ = b.local.Delete(ifindex)
			s.logger.Warn("xdp BUM: cannot add a local AC to the BD devmap; AC left out",
				zap.Uint16("bd_id", bdID), zap.Uint32("ifindex", ifindex), zap.Error(err))
		}
	}
	for _, sl := range slots {
		v := devmapVal{Ifindex: sl.uplink, ProgFD: uint32(s.egress.FD())}
		err := b.flood.Put(BumSlotKey(b.state.gen, sl.index), v)
		if err == nil && !slices.Contains(b.devices, sl.uplink) {
			b.devices = append(b.devices, sl.uplink)
		}
		if err != nil {
			if !deviceGone(err, sl.uplink) {
				return fmt.Errorf("bd %d: add flood slot %d to the devmap: %w", bdID, sl.index, err)
			}
			b.state.placed.slots = slices.DeleteFunc(slices.Clone(b.state.placed.slots), func(k devmapSlotKey) bool { return k.index == sl.index })
			s.logger.Warn("xdp BUM: cannot add a flood slot to the BD devmap; slot left out",
				zap.Uint16("bd_id", bdID), zap.Uint16("index", sl.index), zap.Uint32("uplink", sl.uplink), zap.Error(err))
		}
	}
	return nil
}

// deviceGone reports whether a devmap refused an entry because its device
// does not exist: the kernel says EINVAL for that, among others.
func deviceGone(err error, ifindex uint32) bool {
	return errors.Is(err, unix.EINVAL) && linkGone(ifindex)
}

// buildBDLocked builds the devmaps of one BD. A BD that gets no devmap is
// cleared right away, and the build is nil.
func (s *BumDevmapSync) buildBDLocked(bdID uint16, acs []bumAC) (*bdBuild, error) {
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
	probed := slices.Clone(acs)
	slices.SortFunc(probed, func(a, b bumAC) int {
		return cmp.Or(cmp.Compare(a.ifindex, b.ifindex), cmp.Compare(a.vlanID, b.vlanID))
	})

	slots, split, err := s.resolveBDSlotsLocked(bdID, probed)
	if err != nil {
		s.unread[bdID] = struct{}{}
		return nil, s.failBDLocked(bdID, err)
	}
	delete(s.unread, bdID)
	reason := unservable(acs, ifindexes, slots)
	if reason == "" && split {
		reason = splitACsReason
	}
	// The tc path needs the next hops resolved just the same, once the
	// rebuild's devmaps are in or out (keepPutOffLocked).
	if reason != "" {
		err := s.clearBDLocked(bdID, reason)
		s.putOffKeepLocked(bdID, slots)
		return nil, err
	}
	fail := func(err error) (*bdBuild, error) {
		s.putOffKeepLocked(bdID, slots)
		return nil, s.failBDLocked(bdID, err)
	}
	if (len(slots) > 0 || s.native) && s.egress == nil {
		return fail(fmt.Errorf("bd %d: bum_remote_egress is not loaded", bdID))
	}

	want := devmapKey{acs: ifindexes, slots: slotKeys(slots)}
	if s.devmapsCurrentLocked(bdID, want) {
		delete(s.failed, bdID)
		s.putOffKeepLocked(bdID, slots)
		return nil, nil
	}

	floodSpec := s.innerSpec.Copy()
	floodSpec.MaxEntries = bumDevmapSize(len(ifindexes) + len(slots))
	flood, err := ebpf.NewMap(floodSpec)
	if err != nil {
		return fail(fmt.Errorf("bd %d: create flood devmap: %w", bdID, err))
	}
	localSpec := s.innerSpec.Copy()
	localSpec.MaxEntries = bumDevmapSize(len(ifindexes))
	local, err := ebpf.NewMap(localSpec)
	if err != nil {
		_ = flood.Close()
		return fail(fmt.Errorf("bd %d: create local devmap: %w", bdID, err))
	}
	s.gen = (s.gen + 1) & bumSlotGenMask
	b := &bdBuild{bd: bdID, flood: flood, local: local, slots: slots, state: builtDevmaps{want: want, placed: want, gen: s.gen}}
	if err := s.populateBDDevmapsLocked(bdID, ifindexes, slots, b); err != nil {
		b.close()
		return fail(err)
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
	// A device left out because it was gone may be back.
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

// linkGone reports whether the kernel says there is no such device; a query
// that failed otherwise does not say so.
func linkGone(ifindex uint32) bool {
	_, err := netlink.LinkByIndex(int(ifindex))
	var notFound netlink.LinkNotFoundError
	return errors.As(err, &notFound) || errors.Is(err, unix.ENODEV)
}

// installLocked swaps the builds' devmaps in. In native XDP every device
// they send to gets its bum_tx_map entry first (SetNativeXDP); a BD whose
// device finds no room there runs in tc mode instead. Builds are closed.
// Then it keeps the next hops of the builds and of the BDs whose build put
// them off (keepPutOffLocked).
func (s *BumDevmapSync) installLocked(builds []*bdBuild, seen map[string]error) error {
	defer s.keepPutOffLocked(seen)
	defer func() {
		for _, b := range builds {
			b.close()
		}
	}()
	for _, b := range builds { // the tc path needs them too
		s.putOffKeepLocked(b.bd, b.slots)
	}
	if s.released {
		return nil
	}
	failed := map[uint16]error{}
	if s.native {
		added := false
		for _, b := range builds {
			for _, ifindex := range b.devices {
				fresh, err := s.ensureBumTx(ifindex)
				if err != nil {
					failed[b.bd] = err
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
		err := failed[b.bd]
		if err == nil {
			err = s.installBDLocked(b)
		}
		if err != nil {
			errs = append(errs, s.failBDLocked(b.bd, err))
		}
	}
	return errors.Join(errs...)
}

// installBDLocked swaps one build's devmaps in.
func (s *BumDevmapSync) installBDLocked(b *bdBuild) error {
	key := uint32(b.bd)
	delete(s.built, b.bd) // until both maps are in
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
	s.built[b.bd] = b.state
	delete(s.failed, b.bd)
	s.noteServedLocked(b.bd, "")
	return nil
}

// failBDLocked handles a build of the BD's devmaps that failed with err.
// The installed ones were built from the BD's members and peers as they
// were, so they could send to a port that has left the BD or miss a peer
// that joined: they are removed, and the BD takes the tc path, which reads
// the maps for each frame (BUM_XDP_FALLBACK). The watch builds it again
// (retryPending).
func (s *BumDevmapSync) failBDLocked(bdID uint16, err error) error {
	reason := ""
	if s.modeOf(bdID) == BumModeXDP {
		reason = "its devmaps could not be built: " + err.Error()
	}
	cerr := s.clearBDLocked(bdID, reason)
	s.failed[bdID] = struct{}{}
	return errors.Join(err, cerr)
}

// bdNeighs is a BD's flood slots whose next hops are to be kept.
type bdNeighs struct {
	bd    uint16
	slots []bumSlot
}

// putOffKeepLocked has the rebuild keep the next hops of bd's slots once
// every devmap of it is swapped in, or taken out (keepPutOffLocked): keeping
// one may wait on netlink, and meanwhile the old devmaps of a BD not yet
// swapped would still send to its old members.
func (s *BumDevmapSync) putOffKeepLocked(bd uint16, slots []bumSlot) {
	s.putOff = append(s.putOff, bdNeighs{bd: bd, slots: slots})
}

// keepPutOffLocked keeps the next hops putOffKeepLocked put off.
func (s *BumDevmapSync) keepPutOffLocked(seen map[string]error) {
	putOff := s.putOff
	s.putOff = nil
	for _, k := range putOff {
		s.keepNeighsLocked(k.bd, k.slots, seen)
	}
}

// keepNeighsLocked keeps the next hops of a BD's flood slots resolved. A slot
// one of whose lookups failed (unsure), left out or not, keeps its earlier
// ones as well. seen dedupes the (device, next hop) pairs of one rebuild: each
// is a dump of the device's neighbours.
func (s *BumDevmapSync) keepNeighsLocked(bd uint16, slots []bumSlot, seen map[string]error) {
	delete(s.neighFailed, bd)
	if s.keepNeigh == nil {
		delete(s.neighsOf, bd) // nothing kept: given up (releaseUnusedNeighsLocked)
		return
	}
	now := map[uint16][]BumUplink{}
	for _, sl := range slots {
		now[sl.index] = append([]BumUplink{{Ifindex: sl.uplink, Nexthop: sl.nexthop}}, sl.others...)
	}
	for index, ups := range s.neighsOf[bd] {
		if _, unsure := s.unsure[bdSlot{bd: bd, index: index}]; unsure {
			now[index] = append(now[index], ups...)
		}
	}
	for index, ups := range now {
		keys := map[string]struct{}{}
		now[index] = slices.DeleteFunc(ups, func(up BumUplink) bool {
			key := neighKey(up.Ifindex, up.Nexthop)
			_, dup := keys[key]
			keys[key] = struct{}{}
			return dup || up.Nexthop == nil
		})
		// One whose device went is dropped: kept for an unsure slot, it
		// would be made on a device made later with its index.
		now[index] = slices.DeleteFunc(now[index], func(up BumUplink) bool {
			return !s.keepOneNeigh(bd, index, up, seen)
		})
	}
	s.neighsOf[bd] = now
}

// keepOneNeigh keeps one next hop of a slot resolved, and reports false for
// one whose device went.
func (s *BumDevmapSync) keepOneNeigh(bd, index uint16, up BumUplink, seen map[string]error) bool {
	key := neighKey(up.Ifindex, up.Nexthop)
	err, dup := seen[key]
	if !dup {
		err = s.keepNeigh(up.Ifindex, up.Nexthop)
		seen[key] = err // each BD that uses it records the failure
	}
	if errors.Is(err, unix.ENODEV) {
		return false
	}
	if err != nil {
		s.neighFailed[bd] = struct{}{} // the watch tries again (retryPending)
		s.logger.Debug("xdp BUM: cannot keep a flood slot's next hop resolved",
			zap.Uint16("bd_id", bd), zap.Uint16("index", index), zap.Error(err))
	}
	return true
}

// clearBDLocked removes the BD's devmaps. reason, when set, says why an
// xdp-mode BD cannot run in xdp mode (it then takes the tc path).
func (s *BumDevmapSync) clearBDLocked(bdID uint16, reason string) error {
	errs := s.withdrawDevmapsLocked(bdID)
	s.noteServedLocked(bdID, reason)
	delete(s.built, bdID)
	if reason == "" { // no xdp-mode BD left to retry the slots of
		delete(s.neighsOf, bdID) // nor to keep the next hops of
		delete(s.neighFailed, bdID)
		delete(s.unread, bdID)
		for key := range s.excluded {
			if key.bd == bdID {
				delete(s.excluded, key)
			}
		}
		maps.DeleteFunc(s.unsure, func(key bdSlot, _ struct{}) bool { return key.bd == bdID })
	}
	if err := errors.Join(errs...); err != nil {
		s.failed[bdID] = struct{}{} // the old devmaps may still be in
		return err
	}
	delete(s.failed, bdID)
	return nil
}

// withdrawDevmapsLocked takes the BD's devmaps out of the outer maps and
// empties its slot set, so that its BUM takes the tc path.
func (s *BumDevmapSync) withdrawDevmapsLocked(bdID uint16) []error {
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
	return errs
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

// scanFailedLocked handles a SyncAll that could not read the maps it builds
// from: which BD changed is not known, so every installed devmap may be stale
// and is removed (failBDLocked), and so is any an earlier removal left, and
// the watch tries again (retryPending).
func (s *BumDevmapSync) scanFailedLocked(err error) error {
	s.scanFailed = true
	errs := []error{err}
	bds := slices.Collect(maps.Keys(s.built))
	for bd := range s.failed { // one whose devmaps could not be removed
		bds = append(bds, bd)
	}
	for _, bd := range bds {
		errs = append(errs, s.failBDLocked(bd, err))
	}
	return errors.Join(errs...)
}

// rebuildingLocked says, before a rebuild looks anything up, that the slots'
// claims may not cover what they use: a lookup of the rebuild may fail for a
// next hop no slot claimed yet. The rebuild says what holds once it ends
// (releaseUnusedNeighsLocked). bumNeighMu orders the change with a release
// of the keeper, which checks and deletes under it: the release either ends
// before the rebuild starts or sees it.
func (s *BumDevmapSync) rebuildingLocked() {
	bumNeighMu.Lock()
	s.neighsKnown.Store(false)
	bumNeighMu.Unlock()
}

// SyncAll rebuilds every BD the maps know about, or whose last build
// failed or left something to retry, and drops devmaps of BDs that no longer
// exist. A failed read of
// those maps removes every installed devmap (scanFailedLocked).
func (s *BumDevmapSync) SyncAll() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rebuildingLocked()
	defer s.releaseUnusedNeighsLocked()

	acs, err := s.listACs()
	if err != nil {
		return s.scanFailedLocked(err)
	}
	bds := map[uint16]struct{}{}
	for bd := range acs {
		bds[bd] = struct{}{}
	}
	for bd := range s.failed { // one whose ACs are gone still needs clearing
		bds[bd] = struct{}{}
	}
	for bd := range s.neighsOf { // and one whose next hops are still kept
		bds[bd] = struct{}{}
	}
	for key := range s.unsure { // or that waits for a lookup or a read
		bds[key.bd] = struct{}{}
	}
	for _, m := range []map[uint16]struct{}{s.unread, s.neighFailed} {
		for bd := range m {
			bds[bd] = struct{}{}
		}
	}
	for bd := range s.unserved { // or that the tc path serves for now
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
	s.scanFailed, s.scanned = false, true

	var (
		errs   []error
		builds []*bdBuild
		seen   = map[string]error{}
	)
	for bd := range bds {
		b, err := s.buildBDLocked(bd, acs[bd])
		if err != nil {
			errs = append(errs, err)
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
// rebuilds every BD before it returns: a change since the devmaps were
// first built sent its event to no one. The watch runs until ctx is done.
func (s *BumDevmapSync) WatchRoutes(ctx context.Context, debounce time.Duration) error {
	sub, err := s.subscribeRoutes()
	if err != nil {
		return fmt.Errorf("subscribe to route updates: %w", err)
	}
	s.uplinkResyncRose() // the rebuild below covers the copies dropped so far
	if err := s.SyncAll(); err != nil {
		s.logger.Warn("xdp BUM: devmap rebuild at the start of the route watch failed", zap.Error(err))
	}
	go s.watchRoutes(ctx, sub, debounce)
	return nil
}

// routeSub is the route, nexthop-object and ip-rule subscription. nexthops
// carries a value per batch of nexthop and rule messages. Either channel
// closes when its subscription ends; done stops both. skipped has a value
// after the library passed over a route message, one it cannot decode (a seg6
// encapsulation with an HMAC TLV) among them: some route changed.
type routeSub struct {
	routes   chan netlink.RouteUpdate
	nexthops chan struct{}
	skipped  chan struct{}
	done     chan struct{}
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
	err := netlink.RouteSubscribeWithOptions(r.routes, r.done, netlink.RouteSubscribeOptions{
		ErrorCallback: func(err error) {
			st.OnError(err)
			select {
			case r.skipped <- struct{}{}:
			default: // a resync is already on its way
			}
		},
		ReceiveBufferSize: 1 << 20, // a full table load must not overflow it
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
	if err := nh.SetReceiveBufferSize(1<<20, false); err != nil {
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
// BD on the tc path because its ACs disagree or its build failed. Those
// produce no copy, so the resync counter cannot report them, and what fixes
// them may send no event (the AC's forwarding sysctl). A pass is a probe per peer and AC, plus no map
// swap when the result is unchanged. 30 s bounds how long a peer stays dark
// after such a fix while keeping the rounds rare for as long as the failure
// lasts, which can be indefinitely on a misconfigured AC.
const bumExcludedRetry = 30 * time.Second

// retryPending reports whether a rebuild could bring something back: a
// build, a lookup or a scan of the maps that failed, a next hop that could
// not be kept resolved, a slot left out, a BD whose ACs disagree or whose
// peers take too many uplinks. A BD that xdp mode cannot serve for its
// configuration cannot come back: its slots
// stay recorded, so they warn once, but only a BD that may return counts.
func (s *BumDevmapSync) retryPending() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.scanFailed || len(s.unread) > 0 || len(s.unsure) > 0 || len(s.neighFailed) > 0 {
		return true // the next hops matter on the tc path too
	}
	if s.released {
		return false // nothing is built any more
	}
	if len(s.failed) > 0 {
		return true
	}
	for key := range s.excluded {
		if reason, unserved := s.unserved[key.bd]; !unserved || mayComeBack(reason) {
			return true
		}
	}
	for _, reason := range s.unserved {
		if mayComeBack(reason) {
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
			routesC   <-chan netlink.RouteUpdate
			nexthopsC <-chan struct{}
			skippedC  <-chan struct{}
		)
		if sub != nil {
			routesC, nexthopsC, skippedC = sub.routes, sub.nexthops, sub.skipped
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
		case <-skippedC:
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

// bumNeighsKnown reports whether the BUM devmap sync, if there is one, knows
// every next hop its flood slots use (neighsKnown).
func (m *MapOperations) bumNeighsKnown() bool {
	if m == nil {
		return true
	}
	m.bumMu.Lock()
	s := m.bum
	m.bumMu.Unlock()
	return s == nil || s.neighsKnown.Load()
}

// bumNeighsSettled reports whether the last rebuild of the BUM devmap sync
// that ended, if there is one, knew every next hop (neighsSettled).
func (m *MapOperations) bumNeighsSettled() bool {
	if m == nil {
		return true
	}
	m.bumMu.Lock()
	s := m.bum
	m.bumMu.Unlock()
	return s == nil || s.neighsSettled.Load()
}

// bumNeighsUnknown is how many rebuilds of the BUM devmap sync, if there is
// one, ended not knowing every next hop its flood slots use (neighsUnknown).
func (m *MapOperations) bumNeighsUnknown() uint64 {
	if m == nil {
		return 0
	}
	m.bumMu.Lock()
	s := m.bum
	m.bumMu.Unlock()
	if s == nil {
		return 0
	}
	return s.neighsUnknown.Load()
}

// resyncBum rebuilds the devmaps of the BDs a mutation touched, as one
// rebuild (SyncBDs). Errors are logged by the sync, not returned: the
// authoritative maps are already written. A BD whose build failed takes the tc path until the route watch, or the next
// mutation or route change, builds it again (failBDLocked).
func (m *MapOperations) resyncBum(bdIDs ...uint16) {
	m.bumMu.Lock()
	s := m.bum
	m.bumMu.Unlock()
	if s == nil {
		return
	}
	// One rebuild: an AC that moved between them is never in neither.
	if err := s.SyncBDs(bdIDs...); err != nil {
		s.logger.Warn("xdp BUM: devmap rebuild failed", zap.Uint16s("bd_ids", bdIDs), zap.Error(err))
	}
}

// resyncBumAll rebuilds every BD's devmaps: after a change to the front
// door's classification (ingress_vrf_map, ingress_policy_map), which sets
// the VRF the copies and the probe look an AC's peers up with.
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
// it removed. Each inner flood devmap holds bum_remote_egress on its remote
// slots, and bum_remote_egress uses bum_flood_map: a reference cycle. A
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
