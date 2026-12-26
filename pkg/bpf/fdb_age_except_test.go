package bpf

import (
	"net"
	"testing"
)

// keep leaves only the locally learned entries it selects, by key and port;
// a remote entry ages even when its MAC is kept.
func TestAgeFdbEntriesKeep(t *testing.T) {
	h := newXDPTestHelper(t)
	const bd = uint16(100)
	stale := net.HardwareAddr{0, 0, 0, 0, 0, 1}
	held := net.HardwareAddr{0, 0, 0, 0, 0, 2}
	remote := net.HardwareAddr{0, 0, 0, 0, 0, 3}
	moved := net.HardwareAddr{0, 0, 0, 0, 0, 4} // kept on port 1, its entry is on port 2
	if err := h.mapOps.CreateFdb(bd, stale, &FdbEntry{Oif: 1, LastSeen: 1}); err != nil {
		t.Fatal(err)
	}
	if err := h.mapOps.CreateFdb(bd, held, &FdbEntry{Oif: 1, LastSeen: 1}); err != nil {
		t.Fatal(err)
	}
	if err := h.mapOps.CreateFdb(bd, remote, &FdbEntry{IsRemote: 1, LastSeen: 1}); err != nil {
		t.Fatal(err)
	}
	if err := h.mapOps.CreateFdb(bd, moved, &FdbEntry{Oif: 2, LastSeen: 1}); err != nil {
		t.Fatal(err)
	}

	aged, err := h.mapOps.AgeFdbEntries(1e9, func(k FdbKey, oif uint32) bool {
		m := net.HardwareAddr(k.Mac[:]).String()
		return oif == 1 && (m == held.String() || m == remote.String() || m == moved.String())
	})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, a := range aged {
		got[a.MAC.String()] = true
	}
	if !got[stale.String()] || !got[remote.String()] || !got[moved.String()] || got[held.String()] || len(aged) != 3 {
		t.Errorf("aged = %+v, want %s, %s and %s", aged, stale, remote, moved)
	}
	if _, err := h.mapOps.GetFdb(bd, held); err != nil {
		t.Errorf("the kept entry was aged: %v", err)
	}
}
