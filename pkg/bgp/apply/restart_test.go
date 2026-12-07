package apply

import (
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/fib"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// restartHeadend is fakeHeadend with the owner inventory the graceful
// restart reads at boot, and a log of the order removals happen in.
type restartHeadend struct {
	*fakeHeadend
	removals []string
}

// parseFakeKey turns a fakeHeadendKey back into a HeadendID.
func parseFakeKey(k string) bpf.HeadendID {
	rest, ok := strings.CutPrefix(k, "vrf ")
	if !ok {
		return bpf.HeadendID{Prefix: k}
	}
	idStr, prefix, _ := strings.Cut(rest, " ")
	id, err := strconv.ParseUint(idStr, 10, 32)
	if err != nil {
		panic("fake headend key " + k)
	}
	return bpf.HeadendID{VRF: uint32(id), Prefix: prefix}
}

func (r *restartHeadend) inventory(owners map[string]bpf.OwnerTag) map[bpf.HeadendID]bpf.OwnerTag {
	out := map[bpf.HeadendID]bpf.OwnerTag{}
	for k, o := range owners {
		out[parseFakeKey(k)] = o
	}
	return out
}

func (r *restartHeadend) ListHeadendV4OwnerIDs() (map[bpf.HeadendID]bpf.OwnerTag, error) {
	return r.inventory(r.v4owners), nil
}

func (r *restartHeadend) ListHeadendV6OwnerIDs() (map[bpf.HeadendID]bpf.OwnerTag, error) {
	return r.inventory(r.v6owners), nil
}

func (r *restartHeadend) DeleteHeadendV4In(v uint32, p string, requester bpf.OwnerTag) error {
	if err := r.fakeHeadend.DeleteHeadendV4In(v, p, requester); err != nil {
		return err
	}
	r.removals = append(r.removals, "trigger "+fakeHeadendKey(v, p))
	return nil
}

func (r *restartHeadend) DeleteEcmpGroup(id uint32, requester bpf.OwnerTag) error {
	if err := r.fakeHeadend.DeleteEcmpGroup(id, requester); err != nil {
		return err
	}
	r.removals = append(r.removals, "group "+strconv.FormatUint(uint64(id), 10))
	return nil
}

// earlierRun seeds what a previous run's applier of asn 65000 left pinned:
// two VPN triggers with their groups, an operator entry, and a group of
// another owner.
func earlierRun() *restartHeadend {
	fh := newFakeHeadend()
	vpn := bpf.OwnerBGPVPN(65000, "")
	group := bpf.OwnerBGPVPNGroup(65000)
	for p, id := range map[string]uint32{"10.0.0.0/24": 3, "10.9.0.0/24": 7} {
		fh.v4owners[p] = vpn
		fh.v4created[p] = &bpf.HeadendEntry{GroupId: id}
		fh.ecmpGroups[id] = []bpf.EcmpPath{{Weight: 1}}
		fh.ecmpOwners[id] = group
	}
	fh.v4owners["10.5.0.0/24"] = bpf.OwnerRPC
	fh.v4created["10.5.0.0/24"] = &bpf.HeadendEntry{}
	fh.ecmpGroups[9] = []bpf.EcmpPath{{Weight: 1}}
	fh.ecmpOwners[9] = bpf.OwnerRPC
	return &restartHeadend{fakeHeadend: fh}
}

func vpnRoute(prefix, sid string) bgp.RouteEvent {
	return bgp.RouteEvent{
		Family: bgp.FamilyVPNv4,
		Source: bgp.PathSource{Peer: netip.MustParseAddr("2001:db8::1")},
		VPN:    &bgp.VPNRoute{Family: bgp.FamilyVPNv4, Prefix: prefix, RD: "65000:1", SRv6SID: sid},
	}
}

// Under graceful restart the earlier run's triggers and groups stay until the
// sweep; a route delivered again keeps its trigger (rewritten over a new
// group), and the sweep removes only what no route wrote again, triggers
// before groups. Entries of other owners are never touched.
func TestGracefulRestart_KeepsEarlierRunUntilSweep(t *testing.T) {
	fh := earlierRun()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop(), WithGracefulRestart())
	if len(fh.ecmpDeletes) != 0 || len(fh.v4deleted) != 0 {
		t.Fatalf("construction removed groups %v triggers %v, want nothing", fh.ecmpDeletes, fh.v4deleted)
	}

	a.Apply(vpnRoute("10.0.0.0/24", "fd00:2:2:a::"))
	trigger := fh.v4created["10.0.0.0/24"]
	if trigger == nil || trigger.GroupId <= 9 {
		t.Fatalf("delivered route's trigger = %+v, want one over a group above the earlier ids", trigger)
	}
	if fh.v4owners["10.9.0.0/24"] == "" {
		t.Fatal("trigger the new run has not received yet was removed before the sweep")
	}

	got, err := a.SweepRetained()
	if err != nil {
		t.Fatalf("SweepRetained: %v", err)
	}
	if got.Triggers != 1 || got.Groups != 2 || got.Failed != 0 {
		t.Errorf("sweep = %+v, want 1 trigger and 2 groups removed", got)
	}
	want := []string{"trigger 10.9.0.0/24"}
	if len(fh.removals) != 3 || fh.removals[0] != want[0] {
		t.Fatalf("removals = %v, want the trigger first, then groups 3 and 7", fh.removals)
	}
	groups := slices.Sorted(slices.Values(fh.removals[1:]))
	if !slices.Equal(groups, []string{"group 3", "group 7"}) {
		t.Errorf("groups removed = %v, want 3 and 7", groups)
	}
	if fh.v4created["10.0.0.0/24"] != trigger || fh.v4owners["10.5.0.0/24"] != bpf.OwnerRPC {
		t.Error("the sweep touched a delivered trigger or an operator entry")
	}
	if _, ok := fh.ecmpGroups[9]; !ok {
		t.Error("the sweep removed another owner's group")
	}
	if _, ok := fh.ecmpGroups[trigger.GroupId]; !ok {
		t.Error("the sweep removed the delivered route's group")
	}

	fh.removals = nil
	if again, err := a.SweepRetained(); err != nil || again != (RetainedSweep{}) || len(fh.removals) != 0 {
		t.Errorf("second sweep = %+v, %v, removals %v; want a no-op", again, err, fh.removals)
	}
}

// Without the option the applier keeps today's boot: the earlier run's groups
// go at construction, and SweepRetained has nothing to do.
func TestGracefulRestart_DisabledKeepsBootSweep(t *testing.T) {
	fh := earlierRun()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	deleted := slices.Sorted(slices.Values(fh.ecmpDeletes))
	if !slices.Equal(deleted, []uint32{3, 7}) {
		t.Fatalf("construction removed groups %v, want 3 and 7", deleted)
	}
	fh.removals = nil
	if got, err := a.SweepRetained(); err != nil || got != (RetainedSweep{}) || len(fh.removals) != 0 {
		t.Errorf("SweepRetained without graceful restart = %+v, %v, removals %v", got, err, fh.removals)
	}
}

// A trigger the sweep cannot remove keeps the earlier run's groups: it may
// still forward over one of them.
func TestGracefulRestart_FailedTriggerKeepsGroups(t *testing.T) {
	fh := earlierRun()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop(), WithGracefulRestart())
	fh.deleteErr = errors.New("map busy")
	got, err := a.SweepRetained()
	if err == nil || got.Triggers != 0 || got.Groups != 0 {
		t.Fatalf("sweep = %+v, %v; want an error and nothing removed", got, err)
	}
	for _, id := range []uint32{3, 7} {
		if _, ok := fh.ecmpGroups[id]; !ok {
			t.Errorf("group %d removed although its trigger stayed", id)
		}
	}
}

// The kernel routes the earlier run installed stay until the sweep, which
// removes those no unicast route installed again (and not the withdrawn one
// twice).
func TestGracefulRestart_UnicastRoutes(t *testing.T) {
	kept, dropped := netip.MustParsePrefix("2001:db8:1::/48"), netip.MustParsePrefix("2001:db8:2::/48")
	ff := &fakeFib{added: []fib.Route{{Prefix: kept}, {Prefix: dropped}}}
	a := NewApplier(earlierRun(), testLocatorManager(t), vrfbgp.NewManager(), ff, "LOC1", 65000, zap.NewNop(), WithGracefulRestart())
	a.Apply(bgp.RouteEvent{
		Family:  bgp.FamilyIPv6Unicast,
		Source:  bgp.PathSource{Peer: netip.MustParseAddr("2001:db8::1")},
		Unicast: &bgp.UnicastRoute{Prefix: kept.String(), NextHop: "2001:db8::1"},
	})
	if len(ff.deleted) != 0 {
		t.Fatalf("routes removed before the sweep: %v", ff.deleted)
	}
	got, err := a.SweepRetained()
	if err != nil || got.Unicast != 1 {
		t.Fatalf("sweep = %+v, %v; want one route removed", got, err)
	}
	if !slices.Equal(ff.deleted, []netip.Prefix{dropped}) {
		t.Errorf("removed %v, want only %s", ff.deleted, dropped)
	}
}

// Under graceful restart the boot keeps the VPN triggers and still removes
// the MUP entries, which are not kept across a restart.
func TestPurgeBuiltinMUPHeadends(t *testing.T) {
	const asn = 65000
	vpn := bpf.OwnerBGPVPN(asn, "")
	mup := bpf.OwnerBGPMUP(asn, "65000:7")
	m := &purgeMaps{
		v4: map[bpf.HeadendID]bpf.OwnerTag{
			{Prefix: "10.0.0.0/24"}:  vpn,
			{Prefix: "10.2.0.1/32"}:  mup,
			{Prefix: "192.0.2.1/32"}: bpf.OwnerBGPMUPGate(asn),
		},
		v6:      map[bpf.HeadendID]bpf.OwnerTag{{VRF: 9, Prefix: "2001:db8::/64"}: vpn},
		uplinks: map[bpf.MupUplinkV4Key]bpf.OwnerTag{recoveryKey4(0, "192.0.2.1", 7, 32): mup},
	}
	n, err := PurgeBuiltinMUPHeadends(m, asn)
	if err != nil || n != 2 {
		t.Fatalf("removed %d, err %v; want the MUP downlink and uplink", n, err)
	}
	if len(m.uplinks) != 0 || m.v4[bpf.HeadendID{Prefix: "10.2.0.1/32"}] != "" {
		t.Errorf("MUP entries left: uplinks %v v4 %v", m.uplinks, m.v4)
	}
	if m.v4[bpf.HeadendID{Prefix: "10.0.0.0/24"}] != vpn || m.v6[bpf.HeadendID{VRF: 9, Prefix: "2001:db8::/64"}] != vpn {
		t.Error("a VPN trigger was removed")
	}
	if m.v4[bpf.HeadendID{Prefix: "192.0.2.1/32"}] == "" {
		t.Error("the MUP gate was removed")
	}
}
