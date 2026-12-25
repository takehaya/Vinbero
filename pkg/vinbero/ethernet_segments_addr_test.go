package vinbero

import (
	"path/filepath"
	"slices"
	"testing"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/netresource"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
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

// A daemon whose BGP speaker is on finds a segment saved while it was off
// with an address DF election cannot use: it warns once per segment and
// field at start, and leaves the segment as it is.
func TestEthernetSegmentsWarnAddressElectionCannotUseWithBGP(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	res, err := netresource.NewResourceManager(path, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	if err := res.SaveEthernetSegments([]netresource.ManagedEthernetSegment{
		{ESI: bpf.FormatESI(esi1), LocalAttached: true, LocalPeSrcAddr: "::ffff:10.0.0.1", DfPeSrcAddr: "fe80::1",
			RedundancyMode: "ESI_REDUNDANCY_MODE_ALL_ACTIVE"},
		{ESI: bpf.FormatESI(esi2), LocalAttached: true, LocalPeSrcAddr: "2001:db8::1", DfPeSrcAddr: "2001:db8::2",
			RedundancyMode: "ESI_REDUNDANCY_MODE_ALL_ACTIVE"},
	}); err != nil {
		t.Fatal(err)
	}
	core, logs := observer.New(zap.WarnLevel)
	s := NewEthernetSegments(fakeEsiMap{}, res, zap.New(core))
	if err := s.restore(); err != nil {
		t.Fatal(err)
	}
	s.SetRT4AutoAdvertise(false)
	var got []string
	for _, e := range logs.FilterMessageSnippet("DF election cannot use").All() {
		got = append(got, e.ContextMap()["esi"].(string)+" "+e.ContextMap()["field"].(string))
	}
	want := []string{bpf.FormatESI(esi1) + " local_pe_src_addr", bpf.FormatESI(esi1) + " df_pe_src_addr"}
	if !slices.Equal(got, want) {
		t.Errorf("warnings %v, want %v", got, want)
	}
}
