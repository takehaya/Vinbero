package cplane

import (
	"fmt"
	"net"
	"strings"
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
)

// evpnMACSet is a composition of n remote MACs in BD 100 behind one peer.
func evpnMACSet(revision uint64, n int) *v1.PluginApplyChunk {
	c := &v1.PluginApplyChunk{DesiredRevision: revision}
	for i := range n {
		c.EvpnForwards = append(c.EvpnForwards, &v1.PluginEvpnForward{
			Context: "mobile", Mac: evpnMAC(i),
			Segments: []string{"fd00:c::1"}, SrcAddr: "fd00:feed::1", RemoteSrc: "fd00:c::2",
		})
	}
	return c
}

func evpnMAC(i int) string { return fmt.Sprintf("02:00:00:00:%02x:%02x", i>>8, i&0xff) }

func TestCompositionWritesOnlyTheMACsThatChanged(t *testing.T) {
	const n = 300
	p, maps := evpnUpdateFixture(t)
	if err := putComposition(p, evpnMACSet(1, n)); err != nil {
		t.Fatal(err)
	}
	writes := map[string]int{}
	maps.after = func(op string) { writes[op]++ }
	if err := putComposition(p, evpnMACSet(2, n+1)); err != nil {
		t.Fatal(err)
	}
	if writes["write MAC"] != 1 {
		t.Fatalf("adding one MAC to %d wrote %d MAC entries, want 1 (%v)", n, writes["write MAC"], writes)
	}
	if len(maps.entries) != n+1 {
		t.Fatalf("FDB holds %d entries, want %d", len(maps.entries), n+1)
	}
}

// A MAC whose entry was changed or removed in the map behind the owner's
// back is written again by the next apply; the others are not.
func TestCompositionRewritesMACsChangedBehindTheOwner(t *testing.T) {
	p, maps := evpnUpdateFixture(t)
	if err := putComposition(p, evpnMACSet(1, 3)); err != nil {
		t.Fatal(err)
	}
	moved := fk(100, mustMAC(t, evpnMAC(0)))
	gone := fk(100, mustMAC(t, evpnMAC(1)))
	want := *maps.entries[moved]
	changed := want
	changed.PeerIndex++
	maps.entries[moved] = &changed
	delete(maps.entries, gone) // the owner record stays
	writes := map[string]int{}
	maps.after = func(op string) { writes[op]++ }
	if err := putComposition(p, evpnMACSet(2, 4)); err != nil {
		t.Fatal(err)
	}
	if writes["write MAC"] != 3 {
		t.Fatalf("wrote %d MAC entries, want 3: the changed, the removed and the new one (%v)", writes["write MAC"], writes)
	}
	for _, k := range []bpf.FdbKey{moved, gone} {
		if got := maps.entries[k]; got == nil || *got != want {
			t.Fatalf("FDB entry %v = %+v, want %+v", k, got, want)
		}
	}
}

// A MAC that moves to another peer is written at the new peer's slot.
func TestCompositionRewritesMACsOfAMovedPeer(t *testing.T) {
	p, maps := evpnUpdateFixture(t)
	if err := putComposition(p, evpnMACSet(1, 2)); err != nil {
		t.Fatal(err)
	}
	next := evpnMACSet(2, 2)
	next.EvpnForwards[1].RemoteSrc = "fd00:c::3"
	next.EvpnForwards[1].Segments = []string{"fd00:c::7"}
	if err := putComposition(p, next); err != nil {
		t.Fatal(err)
	}
	a, b := maps.entries[fk(100, mustMAC(t, evpnMAC(0)))], maps.entries[fk(100, mustMAC(t, evpnMAC(1)))]
	if a == nil || b == nil || a.PeerIndex == b.PeerIndex {
		t.Fatalf("MACs at %+v and %+v, want two peers", a, b)
	}
	if got := maps.peerEntries[bpf.BdPeerKey{BdId: 100, Index: b.PeerIndex}]; got == nil || got.Segments[0] != [16]byte{0xfd, 0, 0, 0xc, 15: 7} {
		t.Fatalf("moved MAC points at %+v, want the peer of fd00:c::7", got)
	}
}

func mustMAC(t *testing.T, s string) net.HardwareAddr {
	t.Helper()
	m, err := net.ParseMAC(s)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// Uplinks behind one endpoint share its gate: an apply writes the gate
// once, however many uplinks it fronts.
func TestCompositionHoldsAGateOncePerApply(t *testing.T) {
	const n = 50
	p, maps := compositionOps(t)
	set := &v1.PluginApplyChunk{DesiredRevision: 1}
	for i := range n {
		set.MupUplinks = append(set.MupUplinks, &v1.PluginMupUplink{
			Context: "mobile", Endpoint: "192.0.2.1", Teid: uint32(256 + i), TeidBits: 32,
			Segments: []string{"fd00:b::1"}, SrcAddr: "fd00:feed::1",
		})
	}
	before := len(maps.writes)
	if err := putComposition(p, set); err != nil {
		t.Fatal(err)
	}
	gate := 0
	for _, w := range maps.writes[before:] {
		if strings.Contains(w, "192.0.2.1/32") {
			gate++
		}
	}
	if gate != 1 || len(maps.uplinks) != n {
		t.Fatalf("%d uplinks behind one endpoint: gate written %d times, %d uplinks, want 1 and %d (%v)", n, gate, len(maps.uplinks), n, maps.writes[before:])
	}
}
