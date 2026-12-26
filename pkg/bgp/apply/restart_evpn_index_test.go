package apply

import (
	"slices"
	"testing"

	"github.com/takehaya/vinbero/pkg/bpf"
)

// The earlier run's FDB entries are found by the peer they point at, and the
// index follows every change of the record: a peer going during the restart
// window reads its own entries, not all of them.
func TestRetainedEVPNFDBIndexedByPeer(t *testing.T) {
	re := newRetainedEVPNState()
	key := func(bd uint16, last byte) bpf.FdbKey {
		return bpf.FdbKey{BdId: bd, Mac: [6]byte{0xaa, 0, 0, 0, 0, last}}
	}
	for i := range byte(30) {
		re.putFDB(key(100, i), 64+uint16(i%3))
	}
	re.putFDB(key(200, 0), 64)
	re.putFDB(key(100, 0), 66) // moved: 64 no longer holds it
	re.dropFDB(key(100, 3))
	re.dropFDB(key(100, 99)) // never recorded

	a := &Applier{evpn: newEVPNTable()}
	a.evpn.retained = re
	for idx := uint16(64); idx < 67; idx++ {
		got := a.retainedFDBBehindLocked(100, idx)
		var want []bpf.FdbKey
		for k, at := range re.fdb {
			if k.BdId == 100 && at == idx {
				want = append(want, k)
			}
		}
		cmpKey := func(x, y bpf.FdbKey) int { return int(x.Mac[5]) - int(y.Mac[5]) }
		slices.SortFunc(got, cmpKey)
		slices.SortFunc(want, cmpKey)
		if !slices.Equal(got, want) {
			t.Errorf("entries behind %d = %v, want %v", idx, got, want)
		}
	}
	n := 0
	for _, set := range re.fdbAt {
		n += len(set)
	}
	if n != len(re.fdb) {
		t.Errorf("the index holds %d entries, the record %d", n, len(re.fdb))
	}
	re.clearFDB()
	if len(re.fdbAt) != 0 || len(a.retainedFDBBehindLocked(100, 64)) != 0 {
		t.Error("cleared record still finds entries")
	}
}
