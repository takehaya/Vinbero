package cplane

import (
	"net"
	"os"
	"testing"

	"github.com/takehaya/vinbero/pkg/bpf"
)

// countingFdbWrites counts the FDB writes made through real MapOperations.
type countingFdbWrites struct {
	*bpf.MapOperations
	writes int
}

func (c *countingFdbWrites) CreateFdbOwned(bd uint16, mac net.HardwareAddr, e *bpf.FdbEntry, o bpf.OwnerTag) error {
	c.writes++
	return c.MapOperations.CreateFdbOwned(bd, mac, e, o)
}

// On real maps, the FDB entry CreateFdbOwned wrote for a composition MAC
// is the static remote entry at its peer and reads back equal to the
// declared one, so the next apply does not write it again; one changed in
// the map behind the owner's back is written again and put right.
func TestCompositionSkipsOnlyEqualMACsBPF(t *testing.T) {
	if os.Getenv("VINBERO_CPLANE_EVPN_BPF") != "1" {
		t.Skip("set VINBERO_CPLANE_EVPN_BPF=1 with BPF map privileges")
	}
	ops, objects := evpnBPFMaps(t)
	maps := &countingFdbWrites{MapOperations: ops}
	p, _ := compositionOps(t)
	p.services.maps = maps
	if err := putComposition(p, evpnMACSet(1, 2)); err != nil {
		t.Fatal(err)
	}
	peers, err := ops.ListBdPeerOwners()
	if err != nil || len(peers) != 1 {
		t.Fatalf("peers %v (%v), want one", peers, err)
	}
	var peer bpf.BdPeerKey
	for k := range peers {
		peer = k
	}
	want := bpf.FdbEntry{BdId: 100, PeerIndex: peer.Index, IsRemote: 1, IsStatic: 1}
	same, changed := fk(100, mustMAC(t, evpnMAC(0))), fk(100, mustMAC(t, evpnMAC(1)))
	for _, k := range []bpf.FdbKey{same, changed} {
		var got bpf.FdbEntry
		if err := objects.FdbMap.Lookup(&k, &got); err != nil || got != want {
			t.Fatalf("FDB entry %v = %+v (%v), want %+v", k, got, err, want)
		}
	}
	moved := want
	moved.PeerIndex++
	if err := objects.FdbMap.Put(&changed, &moved); err != nil {
		t.Fatal(err)
	}
	maps.writes = 0
	if err := putComposition(p, evpnMACSet(2, 3)); err != nil {
		t.Fatal(err)
	}
	if maps.writes != 2 {
		t.Fatalf("wrote %d MAC entries, want 2: the changed one and the new one", maps.writes)
	}
	var got bpf.FdbEntry
	if err := objects.FdbMap.Lookup(&changed, &got); err != nil || got != want {
		t.Fatalf("changed entry = %+v (%v), want %+v", got, err, want)
	}
}
