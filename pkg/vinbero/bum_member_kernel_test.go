package vinbero

import (
	"slices"
	"testing"

	"github.com/cilium/ebpf"
	vinberov1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// bumLocalMembers lists the devices in the local devmap of bd.
func bumLocalMembers(t *testing.T, v *Vinbero, bd uint16) []uint32 {
	t.Helper()
	var id ebpf.MapID
	if err := v.obj.BumLocalMap.Lookup(uint32(bd), &id); err != nil {
		t.Fatalf("bum_local_map[%d]: %v", bd, err)
	}
	inner, err := ebpf.NewMapFromID(id)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = inner.Close() }()
	var (
		key uint32
		val struct{ Ifindex, ProgFD uint32 }
		out []uint32
	)
	it := inner.Iterate()
	for it.Next(&key, &val) {
		out = append(out, key)
	}
	if err := it.Err(); err != nil {
		t.Fatal(err)
	}
	slices.Sort(out)
	return out
}

// The device watch tells the xdp BUM devmaps when an AC goes down or comes
// back, by its link event and by its sweep: an AC that is down would end a
// generic XDP broadcast for the ACs after it. Needs root.
func TestDeviceWatchFollowsBumMembersUpAndDown_Kernel(t *testing.T) {
	withKernelNetns(t)
	addVeth(t, "kbm0", "kbm0p")
	addVeth(t, "kbm1", "kbm1p")
	v := newBumVinbero(t, "", false)
	t.Cleanup(func() { _ = v.Close() })
	// The rule is generic XDP's (native XDP keeps a member that is down);
	// the devmaps are built the same either way without an attached program.
	v.bumSync.SetNativeXDP(false)
	h, err := netlink.NewHandle(unix.NETLINK_ROUTE)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.Close)
	link := func(name string) netlink.Link {
		t.Helper()
		l, err := h.LinkByName(name)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	l0, l1 := link("kbm0"), link("kbm1")
	idx0, idx1 := uint32(l0.Attrs().Index), uint32(l1.Attrs().Index)
	src, _ := bpf.ParseIPv6("fc00::1")
	segs, n, _ := bpf.ParseSegments([]string{"fc00::200"})
	for _, ifindex := range []uint32{idx0, idx1} {
		entry := &bpf.HeadendEntry{
			Mode: uint8(vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2), NumSegments: n,
			SrcAddr: src, Segments: segs, BdId: 100,
		}
		if err := v.mapOps.CreateHeadendL2(ifindex, 0, entry, esi1); err != nil {
			t.Fatal(err)
		}
	}
	both := []uint32{idx0, idx1}
	slices.Sort(both)
	if got := bumLocalMembers(t, v, 100); !slices.Equal(got, both) {
		t.Fatalf("local devmap = %v, want %v", got, both)
	}

	if err := netlink.LinkSetDown(l1); err != nil {
		t.Fatal(err)
	}
	v.handleLinkUpdate(h, netlink.LinkUpdate{Header: unix.NlMsghdr{Type: unix.RTM_NEWLINK}, Link: link("kbm1")})
	if got := bumLocalMembers(t, v, 100); !slices.Equal(got, []uint32{idx0}) {
		t.Errorf("after kbm1 went down: local devmap = %v, want [%d]", got, idx0)
	}

	if err := netlink.LinkSetUp(l1); err != nil {
		t.Fatal(err)
	}
	v.sweepLinks(h) // the event was missed
	if got := bumLocalMembers(t, v, 100); !slices.Equal(got, both) {
		t.Errorf("after kbm1 came up: local devmap = %v, want %v", got, both)
	}

	// A poll alone must repair the devmap even if no link notification
	// or full dump reaches the watcher.
	v.l2 = NewL2Circuits(v.mapOps, nil, v.logger)
	if err := v.l2.SetCircuitSink(&bootCircuitSink{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = v.l2.SetCircuitSink(nil) })
	if err := netlink.LinkSetDown(l1); err != nil {
		t.Fatal(err)
	}
	v.pollDFPorts(h)
	if got := bumLocalMembers(t, v, 100); !slices.Equal(got, []uint32{idx0}) {
		t.Errorf("after poll: local devmap = %v, want [%d]", got, idx0)
	}
}
