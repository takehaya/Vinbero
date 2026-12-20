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

// A refresh sends the applier only what a released claim changed. The unicast
// applier keeps the last advertisement of a prefix, so sending an earlier one
// again would move the prefix to another next hop.
func TestRefreshBuiltinClaimsLeavesOtherPathsAlone(t *testing.T) {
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

	for _, peer := range []string{"2001:db8::1", "2001:db8::2"} {
		ev := peerEvent(bgp.FamilyIPv6Unicast, peer)
		ev.Unicast = &bgp.UnicastRoute{Prefix: "2001:db8:1::/48", NextHop: peer}
		src.emit(ev)
	}
	src.emit(vpnEvent("65000:1", "10.0.0.0/24", 0x8001))
	before := got.len()
	d.RefreshBuiltinClaims()
	if got.len() != before {
		t.Fatalf("a refresh that changes nothing delivered %+v", got.got[before:])
	}
	d.claims.Release("acl-prefix")
	d.RefreshBuiltinClaims()
	if got.len() != before+1 || got.got[before].VPN == nil {
		t.Fatalf("refresh delivered %+v, want only the path whose claim ended", got.got[before:])
	}
}
