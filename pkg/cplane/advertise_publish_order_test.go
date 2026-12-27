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

// Two VRFs share an RD and declare one prefix; vpn-a's route (on s1) holds
// the key. While a newer ADVERTISE is held for retry, a local SID set
// without s1 withdraws vpn-a's route, and the kept declaration does not
// advertise vpn-b's in its place: it only loses routes until the held one
// applies.
func TestALeavingSIDDoesNotAdvertiseFromADeclarationANewerHeldOneReplaces(t *testing.T) {
	w := newModelWorld(t, true)
	w.setRD(mVRFB, mRDA)
	_ = w.commit(declA2)
	w.p.beginInputReplay()
	_ = w.commit(declAOut) // refused at the publication (vpn-z is out of scope) and held
	w.m.publish(w.pl, nil)
	w.p.mu.Lock()
	held := w.p.pending[declAOut.kind] != nil
	w.p.mu.Unlock()
	if !held {
		t.Fatal("the refused ADVERTISE is not held for retry")
	}
	w.log.take()
	_ = w.commit(localSIDDecl([]LocalSID{{Name: "s2", Locator: "main", Slot: 34}}))
	calls := w.log.take()
	for _, c := range calls {
		if c.op == "advertise" {
			t.Fatalf("%s %s went out from the kept declaration while a newer ADVERTISE is held: %+v", c.key, c.sid, calls)
		}
	}
}

// Refusing the last route statement must not move the previous one past
// a SID release committed between them.
func TestRefusedStatementKeepsTheMoveBeforeSIDRelease(t *testing.T) {
	move := mRoute{mP1, mVRFA, "s2"}
	for _, tc := range []struct {
		name           string
		first, refused mDecl
	}{
		{"advertise", advertiseDecl(move), declCOut},
		{"composition", compositionDecl([]string{"10.0.0.1/32"}, move), declAOut},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newModelWorld(t, true)
			if err := w.commit(advertiseDecl(mRoute{mP1, mVRFA, "s1"})); err != nil {
				t.Fatal(err)
			}
			w.log.take()
			w.p.beginInputReplay()
			for _, d := range []mDecl{tc.first, localSIDDecl(mSIDsBoth[1:]), tc.refused} {
				if err := w.commit(d); err != nil {
					t.Fatal(err)
				}
			}
			w.m.publish(w.pl, nil)
			if w.p.pending[tc.refused.kind] == nil || w.fix.set.OwnsSID(w.owner(), w.addr["s1"]) {
				t.Fatal("expected a held route statement and a released SID")
			}
			key := wireKey(mRDA, mP1)
			calls := w.log.take()
			for _, c := range calls {
				if c.op == "withdraw" && c.key == key {
					t.Fatalf("route withdrawn during the move to s2: %+v", calls)
				}
			}
			if got := w.wireOf()[key]; got != w.addr["s2"].String() {
				t.Fatalf("after publication %s is on %q, want s2", key, got)
			}
		})
	}
}
