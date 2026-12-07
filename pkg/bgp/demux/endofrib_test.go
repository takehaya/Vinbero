package demux

import (
	"net/netip"
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
)

type endOfRIBMark struct {
	peer   netip.Addr
	family bgp.Family
	// routesBefore is how many routes the consumer held when the marker ran.
	routesBefore int
}

// TestEndOfRIBReachesHandlerAfterRoutesAndNoConsumer: the marker goes to the
// handler only, in stream order, so the routes it ends are already applied.
func TestEndOfRIBReachesHandlerAfterRoutesAndNoConsumer(t *testing.T) {
	src := &fakeSource{}
	d := New(src, src, nil)
	var builtin, plugin collector
	if _, err := d.RegisterBuiltin("applier", nil, builtin.handle); err != nil {
		t.Fatalf("register builtin: %v", err)
	}
	if _, err := d.Register("plugin", nil, plugin.handle); err != nil {
		t.Fatalf("register plugin: %v", err)
	}
	var marks []endOfRIBMark
	d.SetEndOfRIBHandler(func(peer netip.Addr, fam bgp.Family) {
		marks = append(marks, endOfRIBMark{peer: peer, family: fam, routesBefore: builtin.len()})
	})
	if err := d.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}

	peer := "2001:db8::1"
	src.emit(peerEvent(bgp.FamilyVPNv4, peer))
	src.emit(peerEvent(bgp.FamilyVPNv4, peer))
	eor := peerEvent(bgp.FamilyVPNv4, peer)
	eor.EndOfRIB = true
	src.emit(eor)

	if len(marks) != 1 {
		t.Fatalf("handler got %d markers, want 1", len(marks))
	}
	m := marks[0]
	if m.peer != netip.MustParseAddr(peer) || m.family != bgp.FamilyVPNv4 {
		t.Errorf("marker = %v %s, want %s vpnv4", m.peer, m.family, peer)
	}
	if m.routesBefore != 2 {
		t.Errorf("marker ran with %d routes applied, want 2", m.routesBefore)
	}
	if builtin.len() != 2 || plugin.len() != 2 {
		t.Errorf("consumers got builtin=%d plugin=%d events, want 2 each (no marker)", builtin.len(), plugin.len())
	}
}

// TestEndOfRIBWithoutHandlerIsDropped: a demux nobody asked for markers
// drops them instead of handing consumers an event with no route.
func TestEndOfRIBWithoutHandlerIsDropped(t *testing.T) {
	src := &fakeSource{}
	d := New(src, src, nil)
	var c collector
	if _, err := d.RegisterBuiltin("applier", nil, c.handle); err != nil {
		t.Fatalf("register: %v", err)
	}
	if err := d.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	eor := peerEvent(bgp.FamilyVPNv6, "2001:db8::2")
	eor.EndOfRIB = true
	src.emit(eor)
	if c.len() != 0 {
		t.Fatalf("consumer got %d events, want 0", c.len())
	}
}
