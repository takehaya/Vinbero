package vinbero

import (
	"net"
	"testing"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/netresource"
	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"
)

type countingLinkLookup struct {
	byName  map[string]netlink.Link
	byIndex map[int]netlink.Link

	nameCalls  int
	indexCalls int
	listCalls  int
}

func (c *countingLinkLookup) LinkByName(name string) (netlink.Link, error) {
	c.nameCalls++
	if l, ok := c.byName[name]; ok {
		return l, nil
	}
	return nil, netlink.LinkNotFoundError{}
}

func (c *countingLinkLookup) LinkByIndex(index int) (netlink.Link, error) {
	c.indexCalls++
	if l, ok := c.byIndex[index]; ok {
		return l, nil
	}
	return nil, netlink.LinkNotFoundError{}
}

func (c *countingLinkLookup) LinkList() ([]netlink.Link, error) {
	c.listCalls++
	out := make([]netlink.Link, 0, len(c.byIndex))
	for _, l := range c.byIndex {
		out = append(out, l)
	}
	return out, nil
}

func newWatchTestVinbero(l2Maps *fakeL2Maps, l2Store *fakeL2Store) *Vinbero {
	v := &Vinbero{
		logger:   zap.NewNop(),
		attached: map[string]*deviceAttachment{},
	}
	if l2Maps != nil || l2Store != nil {
		v.l2 = NewL2Circuits(l2Maps, l2Store, zap.NewNop())
	}
	return v
}

// The periodic sweep hands every interface to the circuits, so a rename the
// link subscription missed is recorded rather than dropped at the next start.
func TestSweepLinksFollowsAHeadendL2Rename(t *testing.T) {
	mac := net.HardwareAddr{0x02, 0, 0, 0, 0, 0x0a}
	l2Maps := &fakeL2Maps{entries: map[circuitKey]bpf.HeadendEntry{}, esi: map[circuitKey][bpf.ESILen]byte{}}
	l2Store := &fakeL2Store{}
	v := newWatchTestVinbero(l2Maps, l2Store)
	// The circuit was made under the name the interface had then.
	v.l2.linkByIndex = func(ifindex uint32) (LinkID, bool, error) {
		return LinkID{Name: "veth0", Ifindex: 7, MAC: mac}, ifindex == 7, nil
	}
	if err := v.l2.Create(circuitOn(LinkID{Name: "veth0", Ifindex: 7, MAC: mac}, 0, 100, [bpf.ESILen]byte{})); err != nil {
		t.Fatal(err)
	}
	// The interface is named ac7 now, with the same ifindex and address.
	link := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "ac7", Index: 7, HardwareAddr: mac}}
	h := &countingLinkLookup{
		byName:  map[string]netlink.Link{"ac7": link},
		byIndex: map[int]netlink.Link{7: link},
	}
	v.sweepLinks(h)
	if len(l2Store.file) != 1 || l2Store.file[0].Interface != "ac7" {
		t.Errorf("saved circuits after the sweep = %+v, want the interface under ac7", l2Store.file)
	}
}

// TestHandleLinkUpdateSkipsRTNLForUntrackedInterfaces verifies that RTM_DELLINK
// for an interface vinberod never attached (e.g. a peer veth) or already
// detached makes zero RTNL calls, while an out-of-band deletion of a live
// attached L3 interface still confirms via LinkByName only and forgets it.
func TestHandleLinkUpdateSkipsRTNLForUntrackedInterfaces(t *testing.T) {
	l2Maps := &fakeL2Maps{entries: map[circuitKey]bpf.HeadendEntry{}, esi: map[circuitKey][bpf.ESILen]byte{}}
	l2Store := &fakeL2Store{}
	v := newWatchTestVinbero(l2Maps, l2Store)
	ops := newFakeLinkOps()
	ops.open["xdp:42"] = 1
	ops.open["tc:42"] = 1
	v.putAttachedLocked(&deviceAttachment{
		Device: Device{Name: "vb-live", Ifindex: 42},
		xdp:    &fakeLink{ops: ops, name: "xdp:42"},
		tc:     &fakeLink{ops: ops, name: "tc:42"},
	})

	h := &countingLinkLookup{
		byName:  map[string]netlink.Link{},
		byIndex: map[int]netlink.Link{},
	}

	// 1. Unrelated host veth deletion (never attached, no headend_l2).
	v.handleLinkUpdate(h, linkUpdate(unix.AF_UNSPEC, unix.RTM_DELLINK, "veth-other", 99))
	if h.nameCalls != 0 || h.indexCalls != 0 {
		t.Fatalf("unrelated RTM_DELLINK made RTNL calls: name=%d index=%d, want 0/0", h.nameCalls, h.indexCalls)
	}

	// 2. Already-detached pod veth deletion (DetachDevice removed it from v.attached).
	v.handleLinkUpdate(h, linkUpdate(unix.AF_UNSPEC, unix.RTM_DELLINK, "vb-detached", 41))
	if h.nameCalls != 0 || h.indexCalls != 0 {
		t.Fatalf("already-detached RTM_DELLINK made RTNL calls: name=%d index=%d, want 0/0", h.nameCalls, h.indexCalls)
	}

	// 3. Same name as an attached device, but an older ifindex: still 0 RTNL calls.
	v.handleLinkUpdate(h, linkUpdate(unix.AF_UNSPEC, unix.RTM_DELLINK, "vb-live", 40))
	if h.nameCalls != 0 || h.indexCalls != 0 {
		t.Fatalf("mismatched-ifindex RTM_DELLINK made RTNL calls: name=%d index=%d, want 0/0", h.nameCalls, h.indexCalls)
	}
	if _, ok := v.attached["vb-live"]; !ok {
		t.Fatal("mismatched-ifindex RTM_DELLINK dropped the newer attachment")
	}

	// 4. Out-of-band deletion of attached L3 device (no headend_l2): confirms
	// with LinkByIndex only (the ifindex, whatever its name) and forgets the
	// attachment.
	v.handleLinkUpdate(h, linkUpdate(unix.AF_UNSPEC, unix.RTM_DELLINK, "vb-live", 42))
	if h.nameCalls != 0 || h.indexCalls != 1 {
		t.Fatalf("attached L3 RTM_DELLINK RTNL calls: name=%d index=%d, want 0/1", h.nameCalls, h.indexCalls)
	}
	if _, ok := v.attached["vb-live"]; ok {
		t.Fatal("out-of-band deleted attachment was not forgotten")
	}
	if ops.open["xdp:42"] != 0 || ops.open["tc:42"] != 0 {
		t.Errorf("links not closed on out-of-band delete: open=%v", ops.open)
	}
}

// TestHandleLinkUpdateCleansHeadendL2WithoutLinkByName verifies that an
// unattached interface carrying a headend_l2 BPF entry or saved circuit record
// still gets cleaned up on RTM_DELLINK via LinkByIndex alone (0 LinkByName).
func TestHandleLinkUpdateCleansHeadendL2WithoutLinkByName(t *testing.T) {
	t.Run("bpf_entry", func(t *testing.T) {
		l2Maps := &fakeL2Maps{
			entries: map[circuitKey]bpf.HeadendEntry{
				{ifindex: 77, vlan: 10}: {BdId: 100},
			},
			esi: map[circuitKey][bpf.ESILen]byte{},
		}
		l2Store := &fakeL2Store{
			mem: []netresource.ManagedL2Circuit{{Interface: "ac0", Ifindex: 77, VLAN: 10, BdID: 100}},
		}
		v := newWatchTestVinbero(l2Maps, l2Store)
		h := &countingLinkLookup{byName: map[string]netlink.Link{}, byIndex: map[int]netlink.Link{}}

		v.handleLinkUpdate(h, linkUpdate(unix.AF_UNSPEC, unix.RTM_DELLINK, "ac0", 77))
		if h.nameCalls != 0 || h.indexCalls != 1 {
			t.Fatalf("headend_l2-only RTM_DELLINK calls: name=%d index=%d, want 0/1", h.nameCalls, h.indexCalls)
		}
		if len(l2Maps.entries) != 0 {
			t.Errorf("headend_l2 entries left behind: %+v", l2Maps.entries)
		}
		if len(l2Store.mem) != 0 {
			t.Errorf("saved L2 circuits left behind: %+v", l2Store.mem)
		}
	})

	t.Run("saved_record_only", func(t *testing.T) {
		l2Maps := &fakeL2Maps{entries: map[circuitKey]bpf.HeadendEntry{}, esi: map[circuitKey][bpf.ESILen]byte{}}
		l2Store := &fakeL2Store{
			mem: []netresource.ManagedL2Circuit{{Interface: "ac1", Ifindex: 78, VLAN: 20, BdID: 100}},
		}
		v := newWatchTestVinbero(l2Maps, l2Store)
		h := &countingLinkLookup{byName: map[string]netlink.Link{}, byIndex: map[int]netlink.Link{}}

		v.handleLinkUpdate(h, linkUpdate(unix.AF_UNSPEC, unix.RTM_DELLINK, "ac1", 78))
		if h.nameCalls != 0 || h.indexCalls != 1 {
			t.Fatalf("saved-record-only RTM_DELLINK calls: name=%d index=%d, want 0/1", h.nameCalls, h.indexCalls)
		}
		if len(l2Store.mem) != 0 {
			t.Errorf("saved L2 circuit was not dropped: %+v", l2Store.mem)
		}
	})

	t.Run("bpf_lookup_error_fails_open", func(t *testing.T) {
		l2Maps := &fakeL2Maps{
			entries:   map[circuitKey]bpf.HeadendEntry{},
			esi:       map[circuitKey][bpf.ESILen]byte{},
			failWhere: true,
		}
		v := newWatchTestVinbero(l2Maps, &fakeL2Store{})
		h := &countingLinkLookup{byName: map[string]netlink.Link{}, byIndex: map[int]netlink.Link{}}

		v.handleLinkUpdate(h, linkUpdate(unix.AF_UNSPEC, unix.RTM_DELLINK, "ac2", 79))
		if h.indexCalls != 1 {
			t.Fatalf("failed HasHeadendL2 must fail open to LinkByIndex; got indexCalls=%d", h.indexCalls)
		}
	})
}

// TestHandleLinkUpdateStaleLiveInterfacePreservesState verifies that a stale
// RTM_DELLINK for an interface that still exists at (name, ifindex) drops
// neither its attachment nor its headend_l2 entries.
func TestHandleLinkUpdateStaleLiveInterfacePreservesState(t *testing.T) {
	l2Maps := &fakeL2Maps{
		entries: map[circuitKey]bpf.HeadendEntry{
			{ifindex: 55, vlan: 0}: {BdId: 100},
		},
		esi: map[circuitKey][bpf.ESILen]byte{},
	}
	v := newWatchTestVinbero(l2Maps, &fakeL2Store{})
	v.putAttachedLocked(&deviceAttachment{Device: Device{Name: "eth55", Ifindex: 55}})
	live := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "eth55", Index: 55}}
	h := &countingLinkLookup{
		byName:  map[string]netlink.Link{"eth55": live},
		byIndex: map[int]netlink.Link{55: live},
	}

	v.handleLinkUpdate(h, linkUpdate(unix.AF_UNSPEC, unix.RTM_DELLINK, "eth55", 55))
	if h.nameCalls != 0 || h.indexCalls != 1 {
		t.Fatalf("live stale RTM_DELLINK calls: name=%d index=%d, want 0/1", h.nameCalls, h.indexCalls)
	}
	if _, ok := v.attached["eth55"]; !ok {
		t.Fatal("stale RTM_DELLINK dropped live attachment")
	}
	if len(l2Maps.entries) != 1 {
		t.Fatalf("stale RTM_DELLINK dropped live headend_l2 entries: %+v", l2Maps.entries)
	}
}
