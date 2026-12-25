package cplane

import (
	"os"
	"testing"

	"github.com/takehaya/vinbero/pkg/bpf"
)

// On real maps, an FDB entry CreateFdbOwned wrote for the composition
// reads back equal to the declared one, so the next apply leaves it; one
// changed in the map behind the owner's back reads unequal and is put
// right.
func TestCompositionSkipsOnlyEqualMACsBPF(t *testing.T) {
	if os.Getenv("VINBERO_CPLANE_EVPN_BPF") != "1" {
		t.Skip("set VINBERO_CPLANE_EVPN_BPF=1 with BPF map privileges")
	}
	maps, objects := evpnBPFMaps(t)
	p, _ := compositionOps(t)
	p.services.maps = maps
	if err := putComposition(p, evpnMACSet(1, 2)); err != nil {
		t.Fatal(err)
	}
	owners, err := maps.ListFdbOwners()
	if err != nil {
		t.Fatal(err)
	}
	same, changed := fk(100, mustMAC(t, evpnMAC(0))), fk(100, mustMAC(t, evpnMAC(1)))
	want, err := maps.GetFdb(same.BdId, same.Mac[:])
	if err != nil {
		t.Fatal(err)
	}
	if !p.services.fdbHolds(p.owner, same.BdId, same.Mac[:], want, owners) {
		t.Fatalf("the written entry %+v does not read back equal", want)
	}
	moved := *want
	moved.PeerIndex++
	if err := objects.FdbMap.Put(&changed, &moved); err != nil {
		t.Fatal(err)
	}
	if p.services.fdbHolds(p.owner, changed.BdId, changed.Mac[:], want, owners) {
		t.Fatal("an entry changed in the map reads equal")
	}
	if err := putComposition(p, evpnMACSet(2, 3)); err != nil {
		t.Fatal(err)
	}
	var got bpf.FdbEntry
	if err := objects.FdbMap.Lookup(&changed, &got); err != nil || got != *want {
		t.Fatalf("changed entry = %+v (%v), want %+v", got, err, *want)
	}
}
