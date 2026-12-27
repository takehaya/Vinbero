package cplane

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"syscall"
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/headend"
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

// Two peers go and one MAC of theirs moves to a new peer: each MAC the
// declaration drops is removed once, and the moved one once at its old
// peer, however many stale peers the BD has.
func TestCompositionRemovesEachMACOfStalePeersOnce(t *testing.T) {
	p, maps := evpnUpdateFixture(t)
	first := evpnMACSet(1, 20)
	for _, f := range first.EvpnForwards[10:] {
		f.RemoteSrc, f.Segments = "fd00:c::3", []string{"fd00:c::7"}
	}
	if err := putComposition(p, first); err != nil {
		t.Fatal(err)
	}
	if len(maps.peers) != 2 {
		t.Fatalf("%d peers, want 2", len(maps.peers))
	}
	next := evpnMACSet(2, 1)
	next.EvpnForwards[0].RemoteSrc, next.EvpnForwards[0].Segments = "fd00:c::4", []string{"fd00:c::9"}
	ops := map[string]int{}
	maps.after = func(op string) { ops[op]++ }
	if err := putComposition(p, next); err != nil {
		t.Fatal(err)
	}
	if ops["delete MAC"] != 20 || ops["delete peer"] != 2 {
		t.Fatalf("removed %d MAC entries and %d peers, want 20 and 2 (%v)", ops["delete MAC"], ops["delete peer"], ops)
	}
	moved := maps.entries[fk(100, mustMAC(t, evpnMAC(0)))]
	if len(maps.entries) != 1 || moved == nil || len(maps.peers) != 1 {
		t.Fatalf("FDB %v, peers %v: want the moved MAC at the one new peer", maps.entries, maps.peers)
	}
	if o := maps.peers[bpf.BdPeerKey{BdId: 100, Index: moved.PeerIndex}]; o != p.owner {
		t.Fatalf("moved MAC points at a slot owned by %q", o)
	}
}

// An entry that has the declared value under another owner's record is
// written as before, and the write is refused.
func TestCompositionWritesAnEqualMACOfAnotherOwner(t *testing.T) {
	p, maps := evpnUpdateFixture(t)
	if err := putComposition(p, evpnMACSet(1, 2)); err != nil {
		t.Fatal(err)
	}
	k := fk(100, mustMAC(t, evpnMAC(0)))
	maps.fdb[k] = "plugin:other"
	writes := map[string]int{}
	maps.after = func(op string) { writes[op]++ }
	if err := putComposition(p, evpnMACSet(2, 3)); !errors.Is(err, bpf.ErrEntryOwnerMismatch) {
		t.Fatalf("apply = %v, want %v", err, bpf.ErrEntryOwnerMismatch)
	}
	if writes["write MAC"] != 2 {
		t.Fatalf("wrote %d MAC entries, want 2: the other owner's and the new one (%v)", writes["write MAC"], writes)
	}
}

// A MAC whose entry is gone while its owner record stays, in the BD of the
// peers that go, is removed once with the first of them and written at
// its new peer, as the MACs that point at the peers are.
func TestCompositionRemovesAnOrphanMACOnceWithStalePeers(t *testing.T) {
	p, maps := evpnUpdateFixture(t)
	first := evpnMACSet(1, 3)
	first.EvpnForwards[2].RemoteSrc, first.EvpnForwards[2].Segments = "fd00:c::3", []string{"fd00:c::7"}
	if err := putComposition(p, first); err != nil {
		t.Fatal(err)
	}
	if len(maps.peers) != 2 {
		t.Fatalf("%d peers, want 2", len(maps.peers))
	}
	orphan := fk(100, mustMAC(t, evpnMAC(1)))
	delete(maps.entries, orphan) // the owner record stays
	next := evpnMACSet(2, 3)
	for _, f := range next.EvpnForwards {
		f.RemoteSrc, f.Segments = "fd00:c::4", []string{"fd00:c::9"}
	}
	ops := map[string]int{}
	maps.after = func(op string) { ops[op]++ }
	if err := putComposition(p, next); err != nil {
		t.Fatal(err)
	}
	if ops["delete MAC"] != 3 || ops["delete peer"] != 2 || ops["write MAC"] != 3 {
		t.Fatalf("ops %v, want each of 3 MACs removed once with the 2 stale peers and written again", ops)
	}
	at := maps.entries[fk(100, mustMAC(t, evpnMAC(0)))]
	for i := range 3 {
		k := fk(100, mustMAC(t, evpnMAC(i)))
		if e := maps.entries[k]; e == nil || at == nil || e.PeerIndex != at.PeerIndex || maps.fdb[k] != p.owner {
			t.Fatalf("MAC %d at %+v, owner %q: want all at the new peer", i, e, maps.fdb[k])
		}
	}
}

func TestCompositionWritesIndependentUplinksAfterRefusal(t *testing.T) {
	for _, failure := range []string{"gate", "uplink"} {
		t.Run(failure, func(t *testing.T) {
			p, f := compositionOps(t)
			c := desiredComposition(1)
			for _, endpoint := range []string{"192.0.2.1", "192.0.2.2"} {
				c.MupUplinks = append(c.MupUplinks, &v1.PluginMupUplink{
					Context: "mobile", Endpoint: endpoint, Teid: 512, TeidBits: 32,
					Segments: []string{"fd00:b::2"}, SrcAddr: "fd00:feed::1",
				})
			}
			first := serviceKey(7, "192.0.2.1", 256, 32)
			if failure == "gate" {
				f.failOn = "vrf 7 192.0.2.1/32"
			} else {
				f.uplinks[first] = bpf.OwnerRPC
			}
			if err := putComposition(p, c); err == nil {
				t.Fatal("refusal was not reported")
			}
			if f.uplinks[serviceKey(7, "192.0.2.2", 512, 32)] != p.owner ||
				(f.uplinks[serviceKey(7, "192.0.2.1", 512, 32)] == p.owner) != (failure == "uplink") {
				t.Fatalf("independent uplinks missing or failed gate used: %v", f.uplinks)
			}
			if f.v4[serviceVRFKey(7, "192.0.2.2/32")] == nil ||
				(f.v4[serviceVRFKey(7, "192.0.2.1/32")] != nil) != (failure == "uplink") {
				t.Fatalf("wrong gates after partial apply: %v", f.owner4)
			}
			f.failOn = ""
			delete(f.uplinks, first)
			p.RetryPending()
			if len(f.entries) != 3 {
				t.Fatalf("retry wrote %d uplinks, want 3", len(f.entries))
			}
		})
	}
}

type limitedGateMap struct {
	*serviceFake
	slots, attempts int
}

func (m *limitedGateMap) CreateHeadendV4In(v uint32, key string, e *bpf.HeadendEntry, o bpf.OwnerTag) error {
	m.attempts++
	if len(m.v4) >= m.slots && m.v4[serviceVRFKey(v, key)] == nil {
		return syscall.ENOSPC
	}
	return m.serviceFake.CreateHeadendV4In(v, key, e, o)
}

type refusedUplinks struct {
	*serviceFake
	err error
}

func (m refusedUplinks) CreateMupUplinkV4Owned(uint32, string, uint32, uint8, *bpf.HeadendEntry, bpf.OwnerTag) error {
	return m.err
}

func TestCompositionStopsAtFullMapAndReleasesEmptyGates(t *testing.T) {
	for _, tc := range []struct {
		name            string
		slots, attempts int
		failOn          string
		full            error
	}{
		{"full headend map", 0, 1, "", syscall.ENOSPC},
		{"full uplink map", 2, 1, "", syscall.ENOSPC},
		{"full uplink owner map", 2, 1, "", syscall.E2BIG},
		{"first gate refused then full uplink map", 1, 2, "vrf 7 192.0.2.1/32", syscall.ENOSPC},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, f := compositionOps(t)
			m := &limitedGateMap{serviceFake: f, slots: tc.slots}
			h, err := headend.NewReconciler(m, nil)
			if err != nil {
				t.Fatal(err)
			}
			p.headend, p.services.headend = h, h
			p.services.maps = refusedUplinks{f, fmt.Errorf("uplink: %w", tc.full)}
			f.failOn = tc.failOn
			c := &v1.PluginApplyChunk{DesiredRevision: 1}
			for _, ep := range []string{"192.0.2.1", "192.0.2.2"} {
				u := desiredComposition(1).MupUplinks[0]
				u.Endpoint = ep
				c.MupUplinks = append(c.MupUplinks, u)
			}
			if err := putComposition(p, c); !errors.Is(err, tc.full) {
				t.Fatalf("apply = %v, want %v", err, tc.full)
			}
			if len(f.v4) != 0 {
				t.Errorf("empty gates after apply: %v", f.owner4)
			}
			p.RetryPending()
			if m.attempts != 2*tc.attempts || len(f.v4) != 0 {
				t.Errorf("after retry: %d gate attempts, gates %v, want %d attempts and no gates", m.attempts, f.owner4, 2*tc.attempts)
			}
			if tc.slots > 0 {
				if err := h.CreateHeadendV4In(7, "10.1.0.0/16", &bpf.HeadendEntry{}, bpf.OwnerRPC); err != nil {
					t.Fatalf("unrelated headend blocked: %v", err)
				}
			}
		})
	}
}

func TestCompositionFailedUpdateKeepsRestoredGate(t *testing.T) {
	p, f := compositionOps(t)
	c := &v1.PluginApplyChunk{DesiredRevision: 1, MupUplinks: desiredComposition(1).MupUplinks}
	if err := putComposition(p, c); err != nil {
		t.Fatal(err)
	}
	key := serviceKey(7, "192.0.2.1", 256, 32)
	old := f.entries[key]
	next := compositionOpsOn(t, f)
	publishComposition(t, next)
	next.services.maps = refusedUplinks{f, syscall.EIO}
	c.DesiredRevision++
	c.MupUplinks[0].Segments = []string{"fd00:b::2"}
	u := desiredComposition(1).MupUplinks[0]
	u.Endpoint = "192.0.2.2"
	c.MupUplinks = append(c.MupUplinks, u)
	if err := putComposition(next, c); !errors.Is(err, syscall.EIO) {
		t.Fatalf("update = %v, want EIO", err)
	}
	if len(f.entries) != 1 || f.entries[key] != old || len(f.v4) != 1 || f.v4[serviceVRFKey(7, "192.0.2.1/32")] == nil {
		t.Fatalf("want only the restored uplink and its gate, got %v, %v", f.uplinks, f.owner4)
	}
}

func TestCompositionRetriesEmptyGateRemoval(t *testing.T) {
	p, f := compositionOps(t)
	p.services.maps = refusedUplinks{f, syscall.EIO}
	f.failDelete(serviceVRFKey(7, "192.0.2.1/32"))
	c := &v1.PluginApplyChunk{DesiredRevision: 1, MupUplinks: desiredComposition(1).MupUplinks}
	if err := putComposition(p, c); !errors.Is(err, syscall.EIO) || !strings.Contains(err.Error(), "simulated delete failure") {
		t.Fatalf("want both write and cleanup errors, got %v", err)
	}
	f.failDelete("")
	p.RetryPending()
	if len(f.v4) != 0 || len(p.services.gates[p.owner]) != 0 {
		t.Fatalf("empty gate after retry: %v, %v", f.owner4, p.services.gates)
	}
}
