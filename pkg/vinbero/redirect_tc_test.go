package vinbero

import (
	"encoding/binary"
	"testing"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/vishvananda/netlink/nl"
	"go.uber.org/zap"
)

// The set writes only the words that change, and its first full set writes
// every word, clearing what an earlier process left in a pinned map.
func TestRedirectTargets_WritesChangedWords(t *testing.T) {
	writes := map[uint32]uint64{}
	n := 0
	r := newRedirectTargets(zap.NewNop(), func(w uint32, bits uint64) error {
		writes[w] = bits
		n++
		return nil
	})
	if err := r.update(5, true); err != nil || n != 0 {
		t.Fatalf("update before the first full set: %v, %d writes", err, n)
	}
	if err := r.replace(map[int]bool{3: true, 4: false, 70: true}); err != nil {
		t.Fatal(err)
	}
	if n != bpf.RedirectTCWords || writes[0] != 1<<3 || writes[1] != 1<<6 {
		t.Fatalf("first full set: %d writes, word 0 %#x, word 1 %#x", n, writes[0], writes[1])
	}
	n = 0
	if err := r.update(4, true); err != nil || n != 1 || writes[0] != 1<<3|1<<4 {
		t.Fatalf("update: %v, %d writes, word 0 %#x", err, n, writes[0])
	}
	if err := r.update(4, true); err != nil || n != 1 {
		t.Fatalf("unchanged update wrote: %v, %d writes", err, n)
	}
	if err := r.replace(map[int]bool{3: true, 4: true}); err != nil || n != 2 || writes[1] != 0 {
		t.Fatalf("full set without 70: %v, %d writes, word 1 %#x", err, n, writes[1])
	}
	if err := r.update(bpf.RedirectTCMaxIfindex, true); err != nil || n != 2 {
		t.Fatalf("ifindex beyond the map: %v, %d writes", err, n)
	}
}

func TestParseNetdevMsg(t *testing.T) {
	g := &nl.Genlmsg{Command: netdevCmdDevChangeNtf, Version: 1}
	b := g.Serialize()
	idx := make([]byte, 4)
	binary.NativeEndian.PutUint32(idx, 42)
	feat := make([]byte, 8)
	binary.NativeEndian.PutUint64(feat, 0x3)
	b = append(b, nl.NewRtAttr(netdevADevIfindex, idx).Serialize()...)
	b = append(b, nl.NewRtAttr(netdevADevXDPFeatures, feat).Serialize()...)
	m, err := parseNetdevMsg(b)
	if err != nil {
		t.Fatal(err)
	}
	if m.cmd != netdevCmdDevChangeNtf || m.ifindex != 42 || m.features != 3 || !needsTC(m.features) {
		t.Fatalf("parsed %+v", m)
	}
	if needsTC(netdevXDPActNDOXmit) {
		t.Fatal("a device with ndo_xdp_xmit needs tc")
	}
}
