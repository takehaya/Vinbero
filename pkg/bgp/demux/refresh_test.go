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
