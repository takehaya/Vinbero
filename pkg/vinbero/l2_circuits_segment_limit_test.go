package vinbero

import (
	"testing"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/netresource"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

// A circuit saved with 10 segments, which H.Encaps.L2 cannot put in front
// of a frame and a create now refuses, is restored with a warning: the
// start does not fail over it.
func TestL2CircuitsRestoreKeepsOverlongCircuitWithWarning(t *testing.T) {
	l := LinkID{Name: "veth0", Ifindex: 7, MAC: macA}
	ckt := circuitOn(l, 0, 0, [bpf.ESILen]byte{})
	segs, n, err := bpf.ParseSegments([]string{"fc00::1", "fc00::2", "fc00::3", "fc00::4", "fc00::5",
		"fc00::6", "fc00::7", "fc00::8", "fc00::9", "fc00::a"})
	if err != nil {
		t.Fatal(err)
	}
	ckt.Entry.Segments, ckt.Entry.NumSegments = segs, n
	c, m, s := newTestCircuits(map[uint32]LinkID{7: l})
	core, logs := observer.New(zap.WarnLevel)
	c.logger = zap.New(core)
	s.mem = []netresource.ManagedL2Circuit{circuitRecord(ckt)}
	if err := c.restore(); err != nil {
		t.Fatalf("restore: %v", err)
	}
	if e, ok := m.entries[circuitKey{7, 0}]; !ok || e.NumSegments != 10 {
		t.Fatalf("circuit not restored as saved: %+v", m.entries)
	}
	if logs.FilterField(zap.Int("limit", 9)).Len() != 1 {
		t.Errorf("want one warning naming the limit, got %v", logs.All())
	}
}
