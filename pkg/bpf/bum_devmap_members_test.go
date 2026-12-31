package bpf

import (
	"slices"
	"sync/atomic"
	"testing"

	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
	"golang.org/x/sys/unix"
)

// setLink sets a device up or down and to mtu (0: unchanged), and returns
// what a link event would report of it.
func setLink(t *testing.T, ifindex uint32, up bool, mtu int) MemberLink {
	t.Helper()
	l, err := netlink.LinkByIndex(int(ifindex))
	if err != nil {
		t.Fatal(err)
	}
	set := netlink.LinkSetDown
	if up {
		set = netlink.LinkSetUp
	}
	if err := set(l); err != nil {
		t.Fatal(err)
	}
	if mtu != 0 {
		if err := netlink.LinkSetMTU(l, mtu); err != nil {
			t.Fatal(err)
		}
	}
	if l, err = netlink.LinkByIndex(int(ifindex)); err != nil {
		t.Fatal(err)
	}
	return MemberLink{Ifindex: ifindex, Up: l.Attrs().RawFlags&unix.IFF_UP != 0, MTU: l.Attrs().MTU}
}

// A broadcast in generic XDP stops at the first member that is down, so a
// device that is down is left out of the BD's devmaps, AC or uplink, and is
// back once a link event says it is up. Only the BDs of the device rebuild.
func TestBumDevmapLeavesDownMembersOut(t *testing.T) {
	h := newXDPBumHelper(t)
	ifA, ifB, ifC := dummyIfindex(t, "bummb-a"), dummyIfindex(t, "bummb-b"), dummyIfindex(t, "bummb-c")
	ifUp, ifOther := dummyIfindex(t, "bummb-up"), dummyIfindex(t, "bummb-o")
	var probes atomic.Int32 // a rebuild of bumTestBD, which has the only peer, probes
	core, logs := observer.New(zap.InfoLevel)
	s := NewBumDevmapSync(h.objs, func(uint16) uint8 { return BumModeXDP }, func(UplinkQuery) (BumUplink, error) {
		probes.Add(1)
		return BumUplink{Ifindex: ifUp}, nil
	}, zap.New(core))
	h.mapOps.SetBumDevmapSync(s)
	t.Cleanup(func() { h.mapOps.SetBumDevmapSync(nil) })

	setLink(t, ifB, false, 0) // shut before its circuit is made
	for _, ac := range []uint32{ifA, ifB, ifC} {
		h.bumAC(ac)
	}
	createFloodPeer(t, h, 0)
	src, _ := ParseIPv6("fc00::1")
	segs, n, _ := ParseSegments([]string{"fc00::200"})
	h.createHeadendL2Entry(ifOther, 100, src, segs, n, 999)

	keys := func(what string, wantLocal []uint32, slot bool) {
		t.Helper()
		slices.Sort(wantLocal)
		if got := sortedKeys(devmapEntries(t, h.objs.BumLocalMap, bumTestBD)); !slices.Equal(got, wantLocal) {
			t.Errorf("%s: local devmap keys = %v, want %v", what, got, wantLocal)
		}
		wantFlood := slices.Clone(wantLocal)
		if slot {
			wantFlood = append(wantFlood, BumSlotKeyBase)
		}
		if got := sortedKeys(devmapEntries(t, h.objs.BumFloodMap, bumTestBD)); !slices.Equal(got, wantFlood) {
			t.Errorf("%s: flood devmap keys = %#x, want %#x", what, got, wantFlood)
		}
	}
	keys("AC b down", []uint32{ifA, ifC}, true)
	if n := logs.FilterMessageSnippet("an AC is down").FilterField(zap.Uint32("ifindex", ifB)).Len(); n != 1 {
		t.Errorf("%d notes that AC b is down, want 1", n)
	}

	if _, there := devmapEntries(t, h.objs.BumLocalMap, 999)[ifOther]; !there {
		t.Fatal("BD 999 does not hold its AC: the check below proves nothing")
	}
	before := probes.Load()
	s.LinksChanged(setLink(t, ifOther, false, 0)) // another BD's device
	if probes.Load() != before {
		t.Error("a link change of another BD's device rebuilt the BD")
	}
	if _, there := devmapEntries(t, h.objs.BumLocalMap, 999)[ifOther]; there {
		t.Error("the BD of the device that went down was not rebuilt")
	}

	s.LinksChanged(setLink(t, ifB, true, 0))
	keys("AC b up again", []uint32{ifA, ifB, ifC}, true)
	if n := logs.FilterMessageSnippet("an AC is down").FilterField(zap.Uint32("ifindex", ifB)).Len(); n != 1 {
		t.Errorf("%d notes that AC b is down after the rebuilds, want 1", n)
	}
	if n := logs.FilterMessageSnippet("up again").FilterField(zap.Uint32("ifindex", ifB)).Len(); n != 1 {
		t.Errorf("%d notes that AC b is up again, want 1", n)
	}
	before = probes.Load()
	s.LinksChanged(MemberLink{Ifindex: ifB, Up: true, MTU: 1500}) // nothing new
	if probes.Load() != before {
		t.Error("a link event that changes nothing rebuilt the BD")
	}

	s.LinksChanged(setLink(t, ifA, false, 0))
	keys("AC a down", []uint32{ifB, ifC}, true)
	s.LinksChanged(setLink(t, ifA, true, 0))

	s.LinksChanged(setLink(t, ifUp, false, 0))
	keys("uplink down", []uint32{ifA, ifB, ifC}, false)
	if _, ok := s.excluded[bdSlot{bd: bumTestBD, index: 0}]; !ok {
		t.Error("the slot of the uplink that is down is not recorded as left out")
	}
	if !s.retryPending() {
		t.Error("the slot of the uplink that is down is not retried; its route may move without an event")
	}
	s.LinksChanged(setLink(t, ifUp, true, 0))
	keys("uplink up again", []uint32{ifA, ifB, ifC}, true)

	// An AC deleted while down is gone, not up again.
	s.LinksChanged(setLink(t, ifC, false, 0))
	l, err := netlink.LinkByIndex(int(ifC))
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkDel(l); err != nil {
		t.Fatal(err)
	}
	if err := s.SyncBD(bumTestBD); err != nil {
		t.Fatal(err)
	}
	if n := logs.FilterMessageSnippet("up again").FilterField(zap.Uint32("ifindex", ifC)).Len(); n != 0 {
		t.Errorf("an AC deleted while down was noted as up again (%d times)", n)
	}

	// An AC that is up is deleted: the kernel's link event that clears
	// IFF_UP comes before the deletion, so the BD rebuilds while the
	// circuit is still there. Warn once for each gone AC, even as the
	// BD is rebuilt until the circuits go.
	if l, err = netlink.LinkByIndex(int(ifB)); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkDel(l); err != nil {
		t.Fatal(err)
	}
	s.LinksChanged(MemberLink{Ifindex: ifB, Up: false, MTU: 1500})
	keys("AC b deleted", []uint32{ifA}, true)

	// An inconclusive lookup still tries the insertion. Its failure
	// confirms the same disappearance, as does the next lookup.
	s.linkByIndex = func(i int) (netlink.Link, error) {
		if i == int(ifB) {
			return nil, unix.EINTR
		}
		return netlink.LinkByIndex(i)
	}
	if err := s.SyncBD(bumTestBD); err != nil {
		t.Fatal(err)
	}
	s.linkByIndex = netlink.LinkByIndex
	if err := s.SyncBD(bumTestBD); err != nil {
		t.Fatal(err)
	}
	for _, ac := range []uint32{ifB, ifC} {
		if n := logs.FilterLevelExact(zap.WarnLevel).FilterField(zap.Uint32("ifindex", ac)).Len(); n != 1 {
			t.Errorf("AC %d: %d warnings, want one", ac, n)
		}
	}
	if !s.retryPending() {
		t.Error("an AC whose device is gone is not retried")
	}
	for _, ac := range []uint32{ifB, ifC} {
		if err := h.mapOps.DeleteHeadendL2(ac, 100); err != nil {
			t.Fatal(err)
		}
	}
	if s.retryPending() {
		t.Error("the retry goes on after the circuits of the gone ACs went")
	}
}

// Native XDP passes over a member that is down, so the devmaps keep it: it
// gets its copies as soon as it is up, with no rebuild.
func TestBumDevmapNativeKeepsDownMembers(t *testing.T) {
	h := newXDPBumHelper(t)
	ifA, ifB := dummyIfindex(t, "bumnd-a"), dummyIfindex(t, "bumnd-b")
	s := NewBumDevmapSync(h.objs, func(uint16) uint8 { return BumModeXDP }, nil, zap.NewNop())
	s.SetNativeXDP(true)
	h.mapOps.SetBumDevmapSync(s)
	t.Cleanup(func() { h.mapOps.SetBumDevmapSync(nil) })
	setLink(t, ifB, false, 0)
	h.bumAC(ifA)
	h.bumAC(ifB)
	want := []uint32{ifA, ifB}
	slices.Sort(want)
	if got := sortedKeys(devmapEntries(t, h.objs.BumLocalMap, bumTestBD)); !slices.Equal(got, want) {
		t.Errorf("native XDP: local devmap keys = %v, want %v with the AC that is down", got, want)
	}
}

// A member with a smaller MTU than an AC stops a generic XDP broadcast of a
// longer frame, which no devmap can avoid: the sync warns once, naming both.
func TestBumDevmapWarnsAboutASmallerMemberMTU(t *testing.T) {
	h := newXDPBumHelper(t)
	ifA, ifB := dummyIfindex(t, "bummt-a"), dummyIfindex(t, "bummt-b")
	core, logs := observer.New(zap.InfoLevel)
	s := NewBumDevmapSync(h.objs, func(uint16) uint8 { return BumModeXDP }, nil, zap.New(core))
	h.mapOps.SetBumDevmapSync(s)
	t.Cleanup(func() { h.mapOps.SetBumDevmapSync(nil) })
	h.bumAC(ifA)
	h.bumAC(ifB)
	warnings := func() []observer.LoggedEntry {
		return logs.FilterMessageSnippet("smaller MTU").FilterLevelExact(zap.WarnLevel).All()
	}
	if n := len(warnings()); n != 0 {
		t.Fatalf("%d MTU warnings with equal MTUs", n)
	}

	s.LinksChanged(setLink(t, ifB, true, 1000))
	got := warnings()
	if len(got) != 1 {
		t.Fatalf("%d MTU warnings after b's MTU went to 1000, want 1", len(got))
	}
	f := got[0].ContextMap()
	if f["ifindex"] != uint32(ifB) || f["mtu"] != int64(1000) || f["ac_ifindex"] != uint32(ifA) || f["ac_mtu"] != int64(1500) {
		t.Errorf("warning fields = %v, want b at 1000 and a at 1500", f)
	}
	if err := s.SyncAll(); err != nil {
		t.Fatal(err)
	}
	if n := len(warnings()); n != 1 {
		t.Errorf("%d MTU warnings after a rebuild that changed nothing, want still 1", n)
	}
	if got := sortedKeys(devmapEntries(t, h.objs.BumLocalMap, bumTestBD)); !slices.Contains(got, ifB) {
		t.Errorf("local devmap keys = %v: the AC with the smaller MTU was left out", got)
	}

	s.LinksChanged(setLink(t, ifB, true, 1500))
	if n := logs.FilterMessageSnippet("no longer differ").Len(); n != 1 {
		t.Errorf("%d notes that the MTUs agree again, want 1", n)
	}
}

func TestBumWarnsOncePerMissingAC(t *testing.T) {
	for _, native := range []bool{false, true} {
		core, logs := observer.New(zap.WarnLevel)
		s := NewBumDevmapSync(&BpfObjects{}, nil, nil, zap.New(core))
		s.native = native
		gone := true
		s.linkByIndex = func(int) (netlink.Link, error) {
			if gone {
				return nil, netlink.LinkNotFoundError{}
			}
			return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{RawFlags: unix.IFF_UP}}, nil
		}
		for i, want := range []int{1, 1, 1, 2} {
			gone = i != 2
			up, missing := s.upACsLocked(7, []uint32{11, 12}, s.unindexBDLocked(7))
			if missing != gone || (len(up) == 0) != gone {
				t.Fatalf("gone=%t: members=%v missing=%t", gone, up, missing)
			}
			for _, index := range []uint32{11, 12} {
				n := logs.FilterField(zap.Uint16("bd_id", 7)).FilterField(zap.Uint32("ifindex", index)).Len()
				if n != want {
					t.Errorf("native=%t rebuild %d AC %d: %d warnings, want %d", native, i, index, n, want)
				}
			}
		}
	}
}
