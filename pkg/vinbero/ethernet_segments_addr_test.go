package vinbero

import (
	"path/filepath"
	"testing"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/netresource"
	"go.uber.org/zap"
)

// es create and es df-set refuse an address no remote PE can name, but a
// segment saved with one before they did still restores, so the start goes
// on; it can be deleted or created again.
func TestEthernetSegmentsRestoreKeepsAddressTheRPCRefuses(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	res, err := netresource.NewResourceManager(path, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	if err := res.SaveEthernetSegments([]netresource.ManagedEthernetSegment{
		{ESI: bpf.FormatESI(esi1), LocalAttached: true, LocalPeSrcAddr: "::ffff:10.0.0.1", DfPeSrcAddr: "fe80::1",
			RedundancyMode: "ESI_REDUNDANCY_MODE_ALL_ACTIVE"},
	}); err != nil {
		t.Fatal(err)
	}
	_, m, _ := bootSegments(t, path)
	if want := *esEntry(true, 2, "::ffff:10.0.0.1", "fe80::1"); m[esi1] != want {
		t.Errorf("restored %+v, want %+v", m[esi1], want)
	}
}
