package cplane

import (
	"net/netip"
	"testing"
)

// A plugin moves a route off a SID before it gives the SID up: an ADVERTISE
// naming the route on another SID, then a local SID set without the first.
// Staged together, the publication applies them in that order, so the route
// is updated in place and never withdrawn.
func TestAPublicationMovesARouteBeforeItsSIDIsGivenUp(t *testing.T) {
	w := newModelWorld(t, true)
	if err := w.commit(advertiseDecl(mRoute{mP1, mVRFA, "s1"})); err != nil {
		t.Fatal(err)
	}
	w.log.take()
	w.p.beginInputReplay()
	_ = w.commit(advertiseDecl(mRoute{mP1, mVRFA, "s2"}))
	_ = w.commit(localSIDDecl([]LocalSID{{Name: "s2", Locator: "main", Slot: 34}}))
	w.m.publish(w.pl, nil)
	calls := w.log.take()
	for _, c := range calls {
		if c.op == "withdraw" && c.key == wireKey(mRDA, mP1) {
			t.Fatalf("%s was withdrawn at the publication though the restated declaration keeps it on s2: %+v", c.key, calls)
		}
	}
	if got := w.wireOf()[wireKey(mRDA, mP1)]; got != w.addr["s2"].String() {
		t.Fatalf("after the publication %s is on %q, want s2", wireKey(mRDA, mP1), got)
	}
}

// A route waiting for a SID the plugin is about to be given does not go
// out from the declaration a staged composition replaces.
func TestAPublicationDoesNotAdvertiseFromADeclarationAStagedCompositionReplaces(t *testing.T) {
	w := newModelWorld(t, true)
	w.addr["s3"] = netip.MustParseAddr("fd00:1:1:3::")
	_ = w.commit(advertiseDecl(mRoute{mP1, mVRFA, "s1"}, mRoute{mP2, mVRFA, "s3"}))
	w.log.take()
	w.p.beginInputReplay()
	_ = w.commit(declC2)
	_ = w.commit(localSIDDecl([]LocalSID{{Name: "s1", Locator: "main", Slot: 33}, {Name: "s2", Locator: "main", Slot: 34}, {Name: "s3", Locator: "main", Slot: 35}}))
	w.m.publish(w.pl, nil)
	calls := w.log.take()
	for _, c := range calls {
		if c.op == "advertise" && c.key == wireKey(mRDA, mP2) {
			t.Fatalf("%s went out at the publication though neither the declaration before (waiting) nor the staged composition has it on the wire: %+v", c.key, calls)
		}
	}
}
