package demux

import (
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
)

func TestLSNeedsExplicitSubscription(t *testing.T) {
	ev := peerEvent(bgp.FamilyLS, "192.0.2.1")
	src := &fakeSource{rib: map[bgp.Family][]bgp.RouteEvent{bgp.FamilyLS: {ev}}}
	d := New(src, src, nil)
	if err := d.Start(); err != nil {
		t.Fatal(err)
	}
	defer d.Stop()
	var all, ls, builtin collector
	if _, err := d.Register("all", nil, all.handle); err != nil {
		t.Fatal(err)
	}
	if _, err := d.RegisterBuiltin("builtin", nil, builtin.handle); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Register("ls", []bgp.Family{bgp.FamilyLS}, ls.handle); err != nil {
		t.Fatal(err)
	}
	src.emit(ev)
	if all.len() != 0 || builtin.len() != 0 || ls.len() != 2 {
		t.Fatalf("replay and live totals: all %d, builtin %d, ls %d", all.len(), builtin.len(), ls.len())
	}
}
