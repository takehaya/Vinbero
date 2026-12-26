package demux

import (
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// RefreshBuiltinClaims restores the built-in view once a tentative claim has
// been rolled back, using the paths it retained. A path withdrawn while the
// claim was held must not come back.
func TestRefreshBuiltinClaimsAfterRollback(t *testing.T) {
	route := vpnEvent("65000:1", "10.0.0.0/24", 0x8001)
	for _, tc := range []struct {
		name                 string
		withdrawWhileClaimed bool
		want                 int
	}{
		{"restores the retained path", false, 1},
		{"does not reintroduce a withdrawn path", true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := &fakeSource{}
			d := claimedDemux(t, src)
			var got collector
			if _, err := d.RegisterBuiltin("applier", nil, got.handle); err != nil {
				t.Fatal(err)
			}
			if err := d.Start(); err != nil {
				t.Fatal(err)
			}
			defer d.Stop()

			src.emit(route)
			// The claimed advertise is withheld; the applier only learns to
			// let go of anything an independent replay installed there.
			if got.len() != 1 || !got.got[0].IsWithdraw {
				t.Fatalf("claimed path: got %+v, want only a cleanup withdrawal", got.got)
			}
			if tc.withdrawWhileClaimed {
				src.emit(vpnWithdraw("65000:1", "10.0.0.0/24"))
				if got.len() != 1 {
					t.Fatalf("claimed withdraw reached the applier: %+v", got.got[1:])
				}
			}
			before := got.len()

			d.claims.Release("acl-prefix")
			d.RefreshBuiltinClaims()

			if got.len() != before+tc.want {
				t.Fatalf("refresh delivered %d events, want %d: %+v", got.len()-before, tc.want, got.got[before:])
			}
			if tc.want == 1 {
				ev := got.got[got.len()-1]
				if ev.IsWithdraw || ev.VPN == nil || ev.VPN.Prefix != "10.0.0.0/24" {
					t.Fatalf("refresh delivered %+v, want the retained advertise", ev)
				}
			}
		})
	}
}

// ReleaseBuiltinClaims, after the claim on a codepoint is released, hands
// the applier the path of the same prefix that the claimed path kept out of
// its VRF, keeps the path carrying the released codepoint away, and sends
// nothing for a prefix the claim did not touch.
func TestReleaseBuiltinClaimsHandsOverOnlyTheOtherPaths(t *testing.T) {
	src := &fakeSource{}
	d := claimedDemux(t, src)
	d.SetVPNImportResolver(func(*bgp.VPNRoute) []uint32 { return []uint32{1} })
	var got collector
	if _, err := d.RegisterBuiltin("applier", nil, got.handle); err != nil {
		t.Fatal(err)
	}
	if err := d.Start(); err != nil {
		t.Fatal(err)
	}
	defer d.Stop()

	src.emit(vpnEventFrom("192.0.2.9", "65000:9", "10.9.0.0/24", 0x0013))
	src.emit(vpnEventFrom("192.0.2.1", "65000:1", "10.0.0.0/24", 0x8001))
	src.emit(vpnEventFrom("192.0.2.2", "65000:2", "10.0.0.0/24", 0x0013))
	before := got.len()

	d.claims.Release("acl-prefix")
	d.ReleaseBuiltinClaims([]uint16{0x8001})

	if got.len() != before+1 {
		t.Fatalf("the release delivered %d events, want 1: %+v", got.len()-before, got.got[before:])
	}
	ev := got.got[before]
	if ev.IsWithdraw || ev.Source.Peer.String() != "192.0.2.2" || len(ev.ExcludedVRFs) != 0 {
		t.Fatalf("the release delivered %+v, want PE2's path with no VRF excluded", ev)
	}
}

// A path carrying the released codepoint that changes after the claim went
// but before ReleaseBuiltinClaims runs is delivered as an unclaimed path.
// The release leaves it with the applier: it withdrew it before, and the VRF
// then had no entry for the prefix until the path changed again. A path the
// claim took from the applier when it began stays away.
func TestReleaseBuiltinClaimsKeepsAPathDeliveredAfterTheClaimWent(t *testing.T) {
	pe1 := vpnEventFrom("192.0.2.1", "65000:1", "10.0.0.0/24", 0x8001)
	for _, tc := range []struct {
		name string
		// changes is how often PE1's path is advertised between the release
		// of the claim and ReleaseBuiltinClaims.
		changes int
		// claimedLater advertises PE1's path before the claim exists.
		claimedLater bool
		wantPE1      bool
	}{
		{name: "delivered after the claim went", changes: 1, wantPE1: true},
		{name: "changed twice after the claim went", changes: 2, wantPE1: true},
		{name: "delivered before the claim and withheld since", claimedLater: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := &fakeSource{}
			d := claimedDemux(t, src)
			d.SetVPNImportResolver(func(*bgp.VPNRoute) []uint32 { return []uint32{1} })
			installed := map[string]bool{}
			var got collector
			if _, err := d.RegisterBuiltin("applier", nil, func(ev bgp.RouteEvent) {
				got.handle(ev)
				installed[ev.Source.Peer.String()] = !ev.IsWithdraw
			}); err != nil {
				t.Fatal(err)
			}
			if err := d.Start(); err != nil {
				t.Fatal(err)
			}
			defer d.Stop()

			if tc.claimedLater {
				d.claims.Release("acl-prefix")
			}
			src.emit(pe1)
			src.emit(vpnEventFrom("192.0.2.2", "65000:2", "10.0.0.0/24", 0x0013))
			if tc.claimedLater {
				if !installed["192.0.2.1"] {
					t.Fatal("PE1's path was not delivered before the claim")
				}
				if err := d.claims.Claim("acl-prefix", []uint16{0x8001}); err != nil {
					t.Fatal(err)
				}
				src.rib = map[bgp.Family][]bgp.RouteEvent{bgp.FamilyVPNv4: {pe1}}
				d.RetractClaimedFromBuiltins()
			}
			if installed["192.0.2.1"] || installed["192.0.2.2"] {
				t.Fatalf("while claimed the applier holds %v", installed)
			}

			d.claims.Release("acl-prefix")
			for range tc.changes {
				src.emit(pe1)
			}
			before := got.len()
			d.ReleaseBuiltinClaims([]uint16{0x8001})

			if installed["192.0.2.1"] != tc.wantPE1 || !installed["192.0.2.2"] {
				t.Fatalf("after the release the applier holds %v, want PE1 %v and PE2; the release sent %+v",
					installed, tc.wantPE1, got.got[before:])
			}
			for _, ev := range got.got[before:] {
				if ev.Source.Peer.String() == "192.0.2.1" {
					t.Fatalf("the release sent %+v for PE1's path", ev)
				}
			}
		})
	}
}
