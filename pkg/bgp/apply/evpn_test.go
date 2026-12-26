package apply

import (
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"testing"

	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/vrf"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// evpnApplier builds an Applier with one VRF whose bridge facet carries bd
// 100 and whose binding imports RT "65000:100" under the evpn family, the
// setup an RT2 needs to install (the bd resolves from the facet).
func evpnApplier(t *testing.T) (*Applier, *fakeHeadend) {
	t.Helper()
	return evpnApplierOn(t, testLocatorManager(t))
}

// evpnApplierOn is evpnApplier over a locator manager the test controls.
func evpnApplierOn(t *testing.T, locs *locator.Manager) (*Applier, *fakeHeadend) {
	t.Helper()
	fh := newFakeHeadend()
	vm := vrfbgp.NewManager()
	if _, err := vm.VRF().SetBridge("evi-100", vrf.Bridge{Name: "br100", BdID: 100, Ifindex: 5}); err != nil {
		t.Fatalf("SetBridge: %v", err)
	}
	if err := vm.Bind(vrfbgp.Binding{VRFName: "evi-100", Families: map[bgp.Family]vrfbgp.FamilyPolicy{
		bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:100", Direction: vrfbgp.DirectionImport}}},
	}}); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	a := NewApplier(fh, locs, vm, &fakeFib{}, "LOC1", 65000, zap.NewNop())
	return a, fh
}

func rt2(mac, sid string) *bgp.EVPNRoute {
	return &bgp.EVPNRoute{
		Type:    bgp.EVPNRouteTypeMACIP,
		RD:      "65000:100",
		RTs:     []string{"65000:100"},
		MAC:     mac,
		SRv6SID: sid,
	}
}

func TestApplier_EVPNRT2Install(t *testing.T) {
	a, fh := evpnApplier(t)
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2("aa:bb:cc:00:00:01", "fd00:2:2:d2::")})

	fdb, ok := fh.fdb[fdbKey{100, "aa:bb:cc:00:00:01"}]
	if !ok {
		t.Fatalf("CreateFdb not called; fdb=%v", fh.fdb)
	}
	if fdb.IsRemote != 1 || fdb.BdId != 100 {
		t.Errorf("fdb entry = %+v, want IsRemote=1 BdId=100", fdb)
	}
	peer, ok := fh.bdPeers[bdPeerKey{100, fdb.PeerIndex}]
	if !ok {
		t.Fatalf("bd_peer at index %d not created; peers=%v", fdb.PeerIndex, fh.bdPeers)
	}
	if peer.Mode != uint8(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2) {
		t.Errorf("bd_peer mode = %d, want H.Encaps.L2", peer.Mode)
	}
	if peer.SrcAddr != netip.MustParseAddr("fd00:1:1::").As16() {
		t.Errorf("bd_peer SrcAddr = %v, want local encap source fd00:1:1::", peer.SrcAddr)
	}
	if peer.Segments[0] != netip.MustParseAddr("fd00:2:2:d2::").As16() {
		t.Errorf("bd_peer Segments[0] = %v, want remote DT2U SID", peer.Segments[0])
	}
	if peer.Flags&bpf.HeadendFlagFloodExclude == 0 {
		t.Errorf("RT2 unicast (End.DT2U) peer must be flood-excluded; bpf.HeadendFlagFloodExclude = %d", peer.Flags)
	}
}

// Two MACs from the same remote PE share a single bd_peer; withdrawing one
// keeps the peer until the last MAC is withdrawn.
func TestApplier_EVPNRT2PeerSharedAndRefcounted(t *testing.T) {
	a, fh := evpnApplier(t)
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2("aa:bb:cc:00:00:01", "fd00:2:2:d2::")})
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2("aa:bb:cc:00:00:02", "fd00:2:2:d2::")})

	if len(fh.bdPeers) != 1 {
		t.Fatalf("two MACs from one PE must share one bd_peer; got %d", len(fh.bdPeers))
	}
	if len(fh.fdb) != 2 {
		t.Fatalf("want 2 FDB entries, got %d", len(fh.fdb))
	}

	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: rt2("aa:bb:cc:00:00:01", "fd00:2:2:d2::")})
	if len(fh.bdPeers) != 1 {
		t.Errorf("bd_peer removed while a MAC still references it; peers=%v", fh.bdPeers)
	}
	if len(fh.fdb) != 1 {
		t.Errorf("want 1 FDB entry after one withdraw, got %d", len(fh.fdb))
	}

	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: rt2("aa:bb:cc:00:00:02", "fd00:2:2:d2::")})
	if len(fh.bdPeers) != 0 {
		t.Errorf("bd_peer not freed after last MAC withdrawn; peers=%v", fh.bdPeers)
	}
	if len(fh.fdb) != 0 {
		t.Errorf("FDB not empty after both withdrawn; fdb=%v", fh.fdb)
	}
}

// A re-advertise of the same NLRI must not leak the bd_peer: the peer is
// refcounted, so a single withdraw after any number of re-advertises must
// free it (a missing "already installed" guard would bump refs unmatched).
func TestApplier_EVPNRT2ReadvertiseNoLeak(t *testing.T) {
	a, fh := evpnApplier(t)
	for i := 0; i < 3; i++ {
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2("aa:bb:cc:00:00:01", "fd00:2:2:d2::")})
	}
	if len(fh.bdPeers) != 1 || len(fh.fdb) != 1 {
		t.Fatalf("re-advertise must be idempotent; peers=%d fdb=%d", len(fh.bdPeers), len(fh.fdb))
	}
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: rt2("aa:bb:cc:00:00:01", "fd00:2:2:d2::")})
	if len(fh.bdPeers) != 0 || len(fh.fdb) != 0 {
		t.Errorf("one withdraw must free the peer after re-advertises; peers=%v fdb=%v", fh.bdPeers, fh.fdb)
	}
}

// A MAC moving to a different remote PE (new End.DT2U SID) re-points the FDB
// and releases the old peer's reference.
func TestApplier_EVPNRT2MacMove(t *testing.T) {
	a, fh := evpnApplier(t)
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2("aa:bb:cc:00:00:01", "fd00:2:2:d2::")})
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2("aa:bb:cc:00:00:01", "fd00:3:3:d2::")})

	if len(fh.bdPeers) != 1 {
		t.Fatalf("MAC move must release the old bd_peer; peers=%v", fh.bdPeers)
	}
	if len(fh.fdb) != 1 {
		t.Fatalf("MAC move must keep one FDB entry; fdb=%v", fh.fdb)
	}
	fdb := fh.fdb[fdbKey{100, "aa:bb:cc:00:00:01"}]
	peer := fh.bdPeers[bdPeerKey{100, fdb.PeerIndex}]
	if peer.Segments[0] != netip.MustParseAddr("fd00:3:3:d2::").As16() {
		t.Errorf("FDB must point at the new PE's SID; got Segments[0]=%v", peer.Segments[0])
	}
}

func TestApplier_EVPNRT2NoBindingDropped(t *testing.T) {
	fh := newFakeHeadend()
	// No EVPN binding registered -> no bridge domain to install into.
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2("aa:bb:cc:00:00:01", "fd00:2:2:d2::")})
	if len(fh.fdb) != 0 || len(fh.bdPeers) != 0 {
		t.Errorf("RT2 with no bridge-domain binding must not write; fdb=%v peers=%v", fh.fdb, fh.bdPeers)
	}
}

func TestApplier_EVPNRT2NoSIDSkipped(t *testing.T) {
	a, fh := evpnApplier(t)
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2("aa:bb:cc:00:00:01", "")})
	if len(fh.fdb) != 0 || len(fh.bdPeers) != 0 {
		t.Errorf("RT2 with no SRv6 SID must not write; fdb=%v peers=%v", fh.fdb, fh.bdPeers)
	}
}

// An unspecified (::) or IPv4-mapped SID is not a usable SRv6 SID and must be
// rejected rather than installed as a black-hole bd_peer.
func TestApplier_EVPNRT2InvalidSIDSkipped(t *testing.T) {
	for _, sid := range []string{"::", "::ffff:10.0.0.1"} {
		a, fh := evpnApplier(t)
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2("aa:bb:cc:00:00:01", sid)})
		if len(fh.fdb) != 0 || len(fh.bdPeers) != 0 {
			t.Errorf("SID %q must be rejected; fdb=%v peers=%v", sid, fh.fdb, fh.bdPeers)
		}
	}
}

// Two PEs (distinct End.DT2U SIDs) in one BD must get distinct bd_peer indices.
func TestApplier_EVPNRT2TwoPEsDistinctIndex(t *testing.T) {
	a, fh := evpnApplier(t)
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2("aa:bb:cc:00:00:01", "fd00:2:2:d2::")})
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2("aa:bb:cc:00:00:02", "fd00:3:3:d2::")})
	if len(fh.bdPeers) != 2 {
		t.Fatalf("two PEs must get two bd_peers; got %d", len(fh.bdPeers))
	}
	i1 := fh.fdb[fdbKey{100, "aa:bb:cc:00:00:01"}].PeerIndex
	i2 := fh.fdb[fdbKey{100, "aa:bb:cc:00:00:02"}].PeerIndex
	if i1 == i2 {
		t.Errorf("distinct PEs must get distinct indices; both = %d", i1)
	}
}

// When the bridge domain's unicast range is full (MaxUnicastPeersPerBd RT2
// peers), a further new PE is rejected without writing an FDB entry, and the
// flood slots stay free for RT3.
func TestApplier_EVPNRT2BdFull(t *testing.T) {
	a, fh := evpnApplier(t)
	for i := 0; i < bpf.MaxUnicastPeersPerBd; i++ {
		mac := fmt.Sprintf("aa:bb:cc:00:00:%02x", i)
		sid := fmt.Sprintf("fd00:2:2:%x::", i)
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2(mac, sid)})
	}
	if len(fh.bdPeers) != bpf.MaxUnicastPeersPerBd {
		t.Fatalf("want %d peers, got %d", bpf.MaxUnicastPeersPerBd, len(fh.bdPeers))
	}
	for k := range fh.bdPeers {
		if !bpf.UnicastPeerRange.Contains(k.index) {
			t.Errorf("RT2 peer at index %d, outside the unicast range %s", k.index, bpf.UnicastPeerRange)
		}
	}
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2("aa:bb:cc:00:00:ff", "fd00:2:2:ffff::")})
	if len(fh.bdPeers) != bpf.MaxUnicastPeersPerBd {
		t.Errorf("BD-full must reject a further peer; got %d", len(fh.bdPeers))
	}
	if _, ok := fh.fdb[fdbKey{100, "aa:bb:cc:00:00:ff"}]; ok {
		t.Error("BD-full must not write an FDB entry for the rejected MAC")
	}
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt3("fd00:2:2:d3::")})
	if idx, ok := floodSlot(a, "65000:100"); !ok || !bpf.FloodPeerRange.Contains(idx) {
		t.Errorf("RT3 with the unicast range full: index %d installed=%v, want a flood slot", idx, ok)
	}
}

// A CreateBdPeer failure must not leak the peer slot: a later successful
// install gets the slot, and no orphan bd_peer/FDB is left behind.
func TestApplier_EVPNRT2BdPeerErrorRollback(t *testing.T) {
	a, fh := evpnApplier(t)
	fh.bdPeerErr = errors.New("boom")
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2("aa:bb:cc:00:00:01", "fd00:2:2:d2::")})
	if len(fh.bdPeers) != 0 || len(fh.fdb) != 0 {
		t.Fatalf("failed CreateBdPeer must leave no state; peers=%v fdb=%v", fh.bdPeers, fh.fdb)
	}
	fh.bdPeerErr = nil
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2("aa:bb:cc:00:00:01", "fd00:2:2:d2::")})
	if len(fh.bdPeers) != 1 || len(fh.fdb) != 1 {
		t.Errorf("retry after error must install cleanly; peers=%v fdb=%v", fh.bdPeers, fh.fdb)
	}
}

// A CreateFdb failure must roll back the bd_peer it just created (no orphan).
func TestApplier_EVPNRT2FdbErrorRollback(t *testing.T) {
	a, fh := evpnApplier(t)
	fh.fdbErr = errors.New("boom")
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2("aa:bb:cc:00:00:01", "fd00:2:2:d2::")})
	if len(fh.bdPeers) != 0 || len(fh.fdb) != 0 {
		t.Errorf("failed CreateFdb must roll back the bd_peer; peers=%v fdb=%v", fh.bdPeers, fh.fdb)
	}
}

// Withdrawing an unknown MAC (no prior install) is a no-op.
func TestApplier_EVPNRT2UnknownWithdrawNoop(t *testing.T) {
	a, fh := evpnApplier(t)
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: rt2("aa:bb:cc:00:00:09", "fd00:2:2:d2::")})
	if len(fh.fdb) != 0 || len(fh.bdPeers) != 0 {
		t.Errorf("unknown withdraw must be a no-op; fdb=%v peers=%v", fh.fdb, fh.bdPeers)
	}
}

// A DeleteFdb failure on withdraw must keep the reverse index so a retry can
// still remove the MAC; dropping it would orphan the FDB entry and its peer.
func TestApplier_EVPNRT2WithdrawFdbDeleteErrorKeepsLedger(t *testing.T) {
	a, fh := evpnApplier(t)
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2("aa:bb:cc:00:00:01", "fd00:2:2:d2::")})

	fh.fdbDelErr = errors.New("boom")
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: rt2("aa:bb:cc:00:00:01", "fd00:2:2:d2::")})
	if len(a.evpn.fdb) != 1 || len(fh.bdPeers) != 1 {
		t.Fatalf("failed DeleteFdb must keep ledger and peer; ledger=%d peers=%v", len(a.evpn.fdb), fh.bdPeers)
	}

	// A retry once the map op recovers cleans everything up.
	fh.fdbDelErr = nil
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: rt2("aa:bb:cc:00:00:01", "fd00:2:2:d2::")})
	if len(a.evpn.fdb) != 0 || len(fh.bdPeers) != 0 || len(fh.fdb) != 0 {
		t.Errorf("retry withdraw must clear all state; ledger=%d peers=%v fdb=%v", len(a.evpn.fdb), fh.bdPeers, fh.fdb)
	}
}

// A DeleteBdPeer failure on the last withdraw leaves the bd_peer in the map,
// so the index must be re-pinned: a re-learn of the same PE reuses that
// surviving entry instead of allocating a duplicate and leaking the slot.
func TestApplier_EVPNRT2WithdrawBdPeerDeleteErrorRepinsIndex(t *testing.T) {
	a, fh := evpnApplier(t)
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2("aa:bb:cc:00:00:01", "fd00:2:2:d2::")})
	peer := a.evpn.peers[evpnPeerKey{100, "fd00:2:2:d2::"}]
	if peer == nil {
		t.Fatal("peer state missing after install")
	}
	idx := peer.index

	fh.bdPeerDelErr = errors.New("boom")
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: rt2("aa:bb:cc:00:00:01", "fd00:2:2:d2::")})
	repinned := a.evpn.peers[evpnPeerKey{100, "fd00:2:2:d2::"}]
	if repinned == nil || repinned.index != idx || repinned.refs != 0 {
		t.Fatalf("failed DeleteBdPeer must re-pin index %d at refs 0; got %+v", idx, repinned)
	}

	// Re-learn the PE: it must reuse the surviving index, not allocate anew.
	fh.bdPeerDelErr = nil
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2("aa:bb:cc:00:00:02", "fd00:2:2:d2::")})
	if len(fh.bdPeers) != 1 {
		t.Errorf("re-learn must reuse the surviving bd_peer; peers=%v", fh.bdPeers)
	}
	if got := a.evpn.peers[evpnPeerKey{100, "fd00:2:2:d2::"}]; got == nil || got.index != idx {
		t.Errorf("re-learn must reuse index %d; got %+v", idx, got)
	}
}

// rt3 builds an RT3 Inclusive Multicast route for bd 100 with a given
// End.DT2M flood SID.
func rt3(sid string) *bgp.EVPNRoute {
	return &bgp.EVPNRoute{
		Type:    bgp.EVPNRouteTypeInclusiveMulticast,
		RD:      "65000:100",
		RTs:     []string{"65000:100"},
		SRv6SID: sid,
	}
}

// floodSlot is the index of the flood bd_peer behind the RT3 of rd (Ethernet
// Tag 0, no originating router IP).
func floodSlot(a *Applier, rd string) (uint16, bool) {
	st, ok := a.evpn.mcast[evpnMcastKey{rd: rd}]
	if !ok {
		return 0, false
	}
	return a.evpn.floods[st.peer].index, true
}

// An RT3 installs a BUM flood bd_peer (End.DT2M) without touching the FDB.
func TestApplier_EVPNRT3Install(t *testing.T) {
	a, fh := evpnApplier(t)
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt3("fd00:2:2:24::")})

	if len(fh.bdPeers) != 1 {
		t.Fatalf("RT3 must install one BUM bd_peer; got %d", len(fh.bdPeers))
	}
	if len(fh.fdb) != 0 {
		t.Errorf("RT3 must not write FDB entries; fdb=%v", fh.fdb)
	}
	for _, p := range fh.bdPeers {
		if p.Mode != uint8(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2) {
			t.Errorf("RT3 bd_peer mode = %d, want H.Encaps.L2", p.Mode)
		}
		if p.Segments[0] != netip.MustParseAddr("fd00:2:2:24::").As16() {
			t.Errorf("RT3 bd_peer Segments[0] = %v, want End.DT2M SID", p.Segments[0])
		}
		if p.Flags&bpf.HeadendFlagFloodExclude != 0 {
			t.Errorf("RT3 BUM (End.DT2M) peer must be flooded; bpf.HeadendFlagFloodExclude = %d", p.Flags)
		}
	}
}

// Re-advertising the same RT3 is idempotent; a withdraw removes the peer.
func TestApplier_EVPNRT3ReadvertiseAndWithdraw(t *testing.T) {
	a, fh := evpnApplier(t)
	for i := 0; i < 3; i++ {
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt3("fd00:2:2:24::")})
	}
	if len(fh.bdPeers) != 1 {
		t.Fatalf("re-advertise must be idempotent; peers=%d", len(fh.bdPeers))
	}
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: rt3("fd00:2:2:24::")})
	if len(fh.bdPeers) != 0 {
		t.Errorf("withdraw must remove the BUM bd_peer; peers=%v", fh.bdPeers)
	}
}

// RT2 (unicast, End.DT2U) and RT3 (BUM, End.DT2M) for the same BD coexist as
// two distinct bd_peers. The unicast peer is flood-excluded (HeadendFlagFloodExclude set)
// and owns the reverse-map entry; the BUM peer is flooded and does not write
// the reverse map (it would collide on the index-less {bd_id, remote-src} key).
func TestApplier_EVPNRT2AndRT3Coexist(t *testing.T) {
	a, fh := evpnApplier(t)
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2("aa:bb:cc:00:00:01", "fd00:2:2:d2::")})
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt3("fd00:2:2:24::")})
	if len(fh.bdPeers) != 2 {
		t.Fatalf("RT2 + RT3 must install two distinct bd_peers; got %d", len(fh.bdPeers))
	}
	rt2Idx := fh.fdb[fdbKey{100, "aa:bb:cc:00:00:01"}].PeerIndex
	if !fh.bdPeerReverse[bdPeerKey{100, rt2Idx}] {
		t.Error("RT2 unicast peer must write the reverse map")
	}
	for k, wr := range fh.bdPeerReverse {
		if k.index != rt2Idx && wr {
			t.Errorf("RT3 BUM peer (index %d) must not write the reverse map", k.index)
		}
	}
}

// An RT3 with an unusable SID, or whose RTs match no binding, installs nothing.
func TestApplier_EVPNRT3InvalidSIDOrNoBindingSkipped(t *testing.T) {
	a, fh := evpnApplier(t)
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt3("::")})
	if len(fh.bdPeers) != 0 {
		t.Errorf("unspecified SID must be skipped; peers=%v", fh.bdPeers)
	}
	r := rt3("fd00:2:2:24::")
	r.RTs = []string{"65000:999"}
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: r})
	if len(fh.bdPeers) != 0 {
		t.Errorf("unmatched RT must be dropped; peers=%v", fh.bdPeers)
	}
}

// A DeleteBdPeer failure on RT3 withdraw must keep the peer's record and ask
// for a retry: BGP sends nothing more, and the peer would replicate BUM frames
// to a PE that left for good.
func TestApplier_EVPNRT3WithdrawDeleteErrorIsRetried(t *testing.T) {
	a, fh := evpnApplier(t)
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt3("fd00:2:2:24::")})
	requests := 0
	a.SetTrackedRetry(func() { requests++ })

	fh.bdPeerDelErr = errors.New("boom")
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: rt3("fd00:2:2:24::")})
	if len(a.evpn.floods) != 1 || len(fh.bdPeers) != 1 || requests != 1 {
		t.Fatalf("after a failed DeleteBdPeer: records=%d peers=%v retry requests=%d, want 1 each", len(a.evpn.floods), fh.bdPeers, requests)
	}
	if err := a.ReconcileTracked(); err == nil {
		t.Error("the tracked pass reported success with the peer still installed")
	}

	fh.bdPeerDelErr = nil
	reconcileTracked(t, a)
	if len(a.evpn.floods) != 0 || len(fh.bdPeers) != 0 {
		t.Errorf("the retry must clear all state; records=%d peers=%v", len(a.evpn.floods), fh.bdPeers)
	}
}

// An RT3 whose SID moves (same RD/EthernetTag, new End.DT2M SID) tears the old
// flood peer down and installs the new one, leaving exactly one bd_peer.
func TestApplier_EVPNRT3SidMove(t *testing.T) {
	a, fh := evpnApplier(t)
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt3("fd00:2:2:24::")})
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt3("fd00:3:3:24::")})
	if len(fh.bdPeers) != 1 {
		t.Fatalf("SID move must leave exactly one BUM bd_peer; got %d", len(fh.bdPeers))
	}
	for _, p := range fh.bdPeers {
		if p.Segments[0] != netip.MustParseAddr("fd00:3:3:24::").As16() {
			t.Errorf("BUM bd_peer Segments[0] = %v, want the new End.DT2M SID", p.Segments[0])
		}
	}
}

// When the bridge domain's bd_peer slots are exhausted, an RT3 installs nothing
// and records no mcast ledger entry.
func TestApplier_EVPNRT3BdFull(t *testing.T) {
	a, fh := evpnApplier(t)
	for i := uint16(0); i < bpf.MaxBumNexthops; i++ {
		fh.bdPeers[bdPeerKey{100, i}] = &bpf.HeadendEntry{}
	}
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt3("fd00:2:2:24::")})
	if _, ok := a.evpn.mcast[evpnMcastKey{rd: "65000:100", etag: 0}]; ok {
		t.Error("BD-full must not record an RT3 mcast ledger entry")
	}
}

var testESI = [10]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 1}

// seedLocalEsi marks an ESI as locally attached in the fake esi_map so DF
// election runs for it (the operator-declared `vbctl es create --local-attached`).
func seedLocalEsi(fh *fakeHeadend, esi [10]byte, localPE string) {
	fh.esis[esi] = &bpf.EsiEntry{
		LocalAttached:  1,
		LocalPeSrcAddr: netip.MustParseAddr(localPE).As16(),
	}
}

func rt4(esi [10]byte, pe string) *bgp.EVPNRoute {
	return &bgp.EVPNRoute{
		Type:       bgp.EVPNRouteTypeEthernetSegment,
		RD:         "65000:1",
		ESI:        esi,
		ESImportRT: "aa:bb:cc:dd:ee:ff",
		NextHop:    pe,
	}
}

func dfAddr(fh *fakeHeadend, esi [10]byte) string {
	return netip.AddrFrom16(fh.esis[esi].DfPeSrcAddr).Unmap().String()
}

// DF election picks the numerically lowest PE among {local, RT4 members} for
// ELAN (ETag 0). A higher-addressed remote keeps local as DF; a lower-addressed
// remote wins.
func TestApplier_EVPNRT4DFElection(t *testing.T) {
	a, fh := evpnApplier(t)
	seedLocalEsi(fh, testESI, "fd00:1:1::")

	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt4(testESI, "fd00:2:2::")})
	if got := dfAddr(fh, testESI); got != "fd00:1:1::" {
		t.Errorf("DF = %s, want local fd00:1:1:: (lowest of {local, fd00:2:2::})", got)
	}

	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt4(testESI, "fc00::1")})
	if got := dfAddr(fh, testESI); got != "fc00::1" {
		t.Errorf("DF = %s, want fc00::1 (now the lowest)", got)
	}
}

// Withdrawing a member re-elects the DF over the remaining candidates.
func TestApplier_EVPNRT4WithdrawReelects(t *testing.T) {
	a, fh := evpnApplier(t)
	seedLocalEsi(fh, testESI, "fd00:1:1::")
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt4(testESI, "fc00::1")})
	if got := dfAddr(fh, testESI); got != "fc00::1" {
		t.Fatalf("precondition: DF should be fc00::1, got %s", got)
	}
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: rt4(testESI, "fc00::1")})
	if got := dfAddr(fh, testESI); got != "fd00:1:1::" {
		t.Errorf("after withdraw DF = %s, want local fd00:1:1:: (only candidate left)", got)
	}
}

// An RT4 for an ESI this PE does not yet locally attach records membership (so a
// later local attach can elect from it) but writes no esi_map: only election --
// gated on local attachment -- writes, so a crafted RT4 cannot mint a phantom DF.
func TestApplier_EVPNRT4UnattachedRecordsMembershipNoWrite(t *testing.T) {
	a, fh := evpnApplier(t)
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt4(testESI, "fc00::1")})
	if _, ok := fh.esis[testESI]; ok {
		t.Error("RT4 must not create an esi_map entry for an unattached ESI")
	}
	if _, ok := a.evpn.esMembers[testESI]["fc00::1"]; !ok {
		t.Error("membership should be recorded so a later local attach can elect from it")
	}
}

// Regression for the RT4-before-es-create race. When the RT4 arrives before the
// operator marks the ESI locally attached, receive-time election is skipped (no
// DF). The operator path then calls ReelectDF, which must elect from the
// already-recorded membership rather than wait for another BGP event -- without
// this, the DF stays unset and BUM double-delivers to the multi-homed CE.
func TestApplier_EVPNRT4ReelectAfterLocalAttach(t *testing.T) {
	a, fh := evpnApplier(t)
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt4(testESI, "fc00::1")})
	if _, ok := fh.esis[testESI]; ok {
		t.Fatal("precondition: no esi_map entry before local attach")
	}
	seedLocalEsi(fh, testESI, "fd00:1:1::") // operator: vbctl es create --local-attached
	a.ReelectDF(testESI)
	if got := dfAddr(fh, testESI); got != "fc00::1" {
		t.Errorf("DF = %s, want fc00::1 (lowest of {local fd00:1:1::, member fc00::1})", got)
	}
}

// Membership is bounded: flooding more than maxMembersPerESI distinct PEs for one
// ESI stops recording new members, so a crafted RT4 stream cannot grow it without
// limit.
func TestApplier_EVPNRT4MembershipBounded(t *testing.T) {
	a, _ := evpnApplier(t)
	for i := 0; i < maxMembersPerESI+10; i++ {
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt4(testESI, fmt.Sprintf("fc00::%x", i+1))})
	}
	if n := len(a.evpn.esMembers[testESI]); n > maxMembersPerESI {
		t.Errorf("members = %d, want <= %d (bounded)", n, maxMembersPerESI)
	}
}

// ReelectDF runs on the RPC goroutine while RT4s arrive on the BGP goroutine;
// esMu must serialize the two. Run under -race to catch a regression.
func TestApplier_EVPNRT4ConcurrentReelect(t *testing.T) {
	a, fh := evpnApplier(t)
	seedLocalEsi(fh, testESI, "fd00:1:1::")
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(2)
		go func(n int) {
			defer wg.Done()
			a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt4(testESI, fmt.Sprintf("fc00::%x", n+1))})
		}(i)
		go func() { defer wg.Done(); a.ReelectDF(testESI) }()
	}
	wg.Wait()
}

// A crafted RT4 with an IPv4-mapped next hop must not enter DF election (the
// same guard RT2/RT3 apply to SIDs); the local PE stays DF. Without the guard
// ::ffff:0.0.0.1 sorts before fd00:1:1:: and would steal DF.
func TestApplier_EVPNRT4RejectsMappedMemberAddr(t *testing.T) {
	a, fh := evpnApplier(t)
	seedLocalEsi(fh, testESI, "fd00:1:1::")
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt4(testESI, "::ffff:0.0.0.1")})
	if got := dfAddr(fh, testESI); got != "fd00:1:1::" {
		t.Errorf("IPv4-mapped member must be rejected; DF = %s, want local fd00:1:1::", got)
	}
}

// A locally-attached ES whose local PE source is unspecified must not elect a
// DF -- electing :: would black-hole the segment.
func TestApplier_EVPNRT4ZeroLocalSkipsElection(t *testing.T) {
	a, fh := evpnApplier(t)
	fh.esis[testESI] = &bpf.EsiEntry{LocalAttached: 1} // LocalPeSrcAddr all-zero
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt4(testESI, "fd00:2:2::")})
	var zero [bpf.IPv6AddrLen]byte
	if fh.esis[testESI].DfPeSrcAddr != zero {
		t.Errorf("zero local source must skip election; DF = %v, want unset",
			netip.AddrFrom16(fh.esis[testESI].DfPeSrcAddr))
	}
}

// ReplayEVPN re-applies a rib snapshot through the normal EVPN receive
// path: RT2/RT3 install, withdraw events and non-EVPN events are guarded
// out, and replaying routes that are already installed stays idempotent.
func TestApplier_ReplayEVPN(t *testing.T) {
	a, fh := evpnApplier(t)
	// One RT2 arrived live before the replay (the idempotency half).
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2("aa:bb:cc:00:00:01", "fd00:2:2:d2::")})

	snapshot := func(h bgp.RouteHandler) error {
		h(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2("aa:bb:cc:00:00:01", "fd00:2:2:d2::")})
		h(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2("aa:bb:cc:00:00:02", "fd00:2:2:d2::")})
		h(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt3("fd00:2:2:d3::")})
		// Guarded out: a withdraw must not tear anything down, and a
		// non-EVPN event must be ignored.
		h(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: rt2("aa:bb:cc:00:00:01", "fd00:2:2:d2::")})
		h(bgp.RouteEvent{Family: bgp.FamilyVPNv4})
		return nil
	}
	if err := a.ReplayEVPN(snapshot); err != nil {
		t.Fatalf("ReplayEVPN: %v", err)
	}
	if len(fh.fdb) != 2 {
		t.Errorf("want 2 FDB entries after replay (live + rescued), got %d: %v", len(fh.fdb), fh.fdb)
	}
	// Peers: one unicast peer shared by both MACs plus the RT3 flood peer.
	if len(fh.bdPeers) != 2 {
		t.Errorf("want 2 bd_peers (shared unicast + flood), got %d: %v", len(fh.bdPeers), fh.bdPeers)
	}
	// The replayed duplicate of the live RT2 must not have inflated the
	// refcount: one withdraw must free the MAC.
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: rt2("aa:bb:cc:00:00:01", "fd00:2:2:d2::")})
	if _, ok := fh.fdb[fdbKey{100, "aa:bb:cc:00:00:01"}]; ok {
		t.Error("replay inflated the RT2 state: one withdraw did not free the MAC")
	}
}

// ReplayEVPN surfaces a snapshot error without applying half a replay's
// bookkeeping incorrectly (events delivered before the error still applied,
// which is fine -- they are real rib routes).
func TestApplier_ReplayEVPNSnapshotError(t *testing.T) {
	a, _ := evpnApplier(t)
	boom := errors.New("rib boom")
	if err := a.ReplayEVPN(func(bgp.RouteHandler) error { return boom }); !errors.Is(err, boom) {
		t.Fatalf("ReplayEVPN error = %v, want wrapped %v", err, boom)
	}
}

// The live watch goroutine (Apply) and an RPC-driven replay may run
// concurrently; evpnMu must serialize them. Run with -race.
func TestApplier_ReplayEVPNConcurrentWithApply(t *testing.T) {
	a, _ := evpnApplier(t)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 200; i++ {
			a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2("aa:bb:cc:00:00:01", "fd00:2:2:d2::")})
			a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: rt2("aa:bb:cc:00:00:01", "fd00:2:2:d2::")})
		}
	}()
	for i := 0; i < 200; i++ {
		if err := a.ReplayEVPN(func(h bgp.RouteHandler) error {
			h(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2("aa:bb:cc:00:00:02", "fd00:3:3:d2::")})
			return nil
		}); err != nil {
			t.Fatalf("ReplayEVPN: %v", err)
		}
	}
	<-done
}

// rt2FromES is an RT2 learned over a multi-homed Ethernet Segment from a
// named PE, which is what mass withdraw keys on.
func rt2FromES(mac, sid, pe string, esi [10]byte) *bgp.EVPNRoute {
	r := rt2(mac, sid)
	r.ESI = esi
	r.NextHop = pe
	return r
}

func perESWithdraw(pe string, esi [10]byte) bgp.RouteEvent {
	return bgp.RouteEvent{
		Family:     bgp.FamilyEVPN,
		IsWithdraw: true,
		EVPN: &bgp.EVPNRoute{
			Type:        bgp.EVPNRouteTypeEthernetAD,
			RD:          "65000:100",
			ESI:         esi,
			EthernetTag: bgp.EVPNMaxEthernetTag,
			NextHop:     pe,
		},
	}
}

// A PE withdrawing its per-ES Ethernet A-D route says the whole segment is
// gone from it (RFC 7432 §8.2). Waiting for a withdrawal per MAC would keep
// blackholing traffic for as long as that takes, which on a segment holding
// thousands of MACs is the difference the signal exists to remove.
func TestApplier_EVPNMassWithdraw(t *testing.T) {
	esi := [10]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}
	other := [10]byte{0, 9, 9, 9, 9, 9, 9, 9, 9, 9}

	t.Run("drops every MAC that PE taught on the segment", func(t *testing.T) {
		a, fh := evpnApplier(t)
		for _, mac := range []string{"aa:bb:cc:00:00:01", "aa:bb:cc:00:00:02"} {
			a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN,
				EVPN: rt2FromES(mac, "fd00:2:2:d2::", "fd00::2", esi)})
		}
		if len(fh.fdb) != 2 {
			t.Fatalf("setup installed %d MACs, want 2", len(fh.fdb))
		}
		a.Apply(perESWithdraw("fd00::2", esi))
		if len(fh.fdb) != 0 {
			t.Errorf("mass withdraw left %d MACs installed", len(fh.fdb))
		}
	})

	t.Run("leaves the other PEs on the segment alone", func(t *testing.T) {
		// All-active multi-homing means several PEs advertise the same
		// segment; one going away must not take the survivors' MACs with it.
		a, fh := evpnApplier(t)
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN,
			EVPN: rt2FromES("aa:bb:cc:00:00:01", "fd00:2:2:d2::", "fd00::2", esi)})
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN,
			EVPN: rt2FromES("aa:bb:cc:00:00:02", "fd00:3:3:d2::", "fd00::3", esi)})

		a.Apply(perESWithdraw("fd00::2", esi))
		if len(fh.fdb) != 1 {
			t.Fatalf("after withdraw %d MACs remain, want the other PE's one", len(fh.fdb))
		}
	})

	t.Run("leaves other segments alone", func(t *testing.T) {
		a, fh := evpnApplier(t)
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN,
			EVPN: rt2FromES("aa:bb:cc:00:00:01", "fd00:2:2:d2::", "fd00::2", esi)})
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN,
			EVPN: rt2FromES("aa:bb:cc:00:00:02", "fd00:2:2:d2::", "fd00::2", other)})

		a.Apply(perESWithdraw("fd00::2", esi))
		if len(fh.fdb) != 1 {
			t.Fatalf("after withdraw %d MACs remain, want the other segment's one", len(fh.fdb))
		}
	})

	t.Run("single-homed MACs are untouched", func(t *testing.T) {
		// A MAC with no ESI belongs to no segment, so no per-ES withdrawal
		// can be a statement about it.
		a, fh := evpnApplier(t)
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN,
			EVPN: rt2("aa:bb:cc:00:00:09", "fd00:2:2:d2::")})
		a.Apply(perESWithdraw("fd00::2", esi))
		if len(fh.fdb) != 1 {
			t.Errorf("a single-homed MAC was swept: %d remain", len(fh.fdb))
		}
	})

	t.Run("a per-EVI withdraw is not a mass withdraw", func(t *testing.T) {
		// Only the per-ES form carries the segment-wide meaning; treating a
		// per-EVI withdrawal the same way would tear down MACs still reachable
		// through the other broadcast domains.
		a, fh := evpnApplier(t)
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN,
			EVPN: rt2FromES("aa:bb:cc:00:00:01", "fd00:2:2:d2::", "fd00::2", esi)})
		ev := perESWithdraw("fd00::2", esi)
		ev.EVPN.EthernetTag = 100 // per-EVI
		a.Apply(ev)
		if len(fh.fdb) != 1 {
			t.Errorf("a per-EVI withdraw swept the segment: %d MACs remain", len(fh.fdb))
		}
	})

	t.Run("advertising a per-ES route changes nothing", func(t *testing.T) {
		a, fh := evpnApplier(t)
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN,
			EVPN: rt2FromES("aa:bb:cc:00:00:01", "fd00:2:2:d2::", "fd00::2", esi)})
		ev := perESWithdraw("fd00::2", esi)
		ev.IsWithdraw = false
		a.Apply(ev)
		if len(fh.fdb) != 1 {
			t.Errorf("an advertisement disturbed the FDB: %d MACs remain", len(fh.fdb))
		}
	})
}

// evpnTwoBDApplier is evpnApplier with a second bridge domain, bd 200 under RT
// "65000:200", and the manager that holds the bindings.
func evpnTwoBDApplier(t *testing.T, locs *locator.Manager) (*Applier, *fakeHeadend, *vrfbgp.Manager) {
	t.Helper()
	fh, vm := newFakeHeadend(), vrfbgp.NewManager()
	for i, bd := range []uint16{100, 200} {
		name := fmt.Sprintf("evi-%d", bd)
		if _, err := vm.VRF().SetBridge(name, vrf.Bridge{Name: fmt.Sprintf("br%d", bd), BdID: bd, Ifindex: uint32(5 + i)}); err != nil {
			t.Fatal(err)
		}
		if err := vm.Bind(evpnBinding(name, fmt.Sprintf("65000:%d", bd))); err != nil {
			t.Fatal(err)
		}
	}
	return NewApplier(fh, locs, vm, &fakeFib{}, "LOC1", 65000, zap.NewNop()), fh, vm
}

// evpnBinding imports rts into VRF name under the evpn family.
func evpnBinding(name string, rts ...string) vrfbgp.Binding {
	var targets []vrfbgp.RouteTarget
	for _, rt := range rts {
		targets = append(targets, vrfbgp.RouteTarget{RT: rt, Direction: vrfbgp.DirectionImport})
	}
	return vrfbgp.Binding{VRFName: name, Families: map[bgp.Family]vrfbgp.FamilyPolicy{bgp.FamilyEVPN: {RouteTargets: targets}}}
}
