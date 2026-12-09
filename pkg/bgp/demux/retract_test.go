package demux

import (
	"errors"
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// Retracting claimed routes is a no-op when there is nothing it could
// retract from: no loc-rib to read, no subscription yet, or no built-in
// consumer. A plugin consumer must never receive the retraction.
func TestRetractClaimedFromBuiltinsNoOpCases(t *testing.T) {
	claimed := vpnEvent("65000:1", "10.0.0.0/24", 0x8001)
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, got *collector) *Demux
	}{
		{
			// The lister is what RetractClaimedFromBuiltins reads; without it
			// there is nothing to walk.
			name: "no lister",
			setup: func(t *testing.T, got *collector) *Demux {
				src := &fakeSource{}
				d := New(src, nil, nil)
				if _, err := d.RegisterBuiltin("applier", nil, got.handle); err != nil {
					t.Fatal(err)
				}
				return d
			},
		},
		{
			// Before Start the built-in view has not seen live traffic and the
			// daemon has not finished coming up.
			name: "not started",
			setup: func(t *testing.T, got *collector) *Demux {
				src := &fakeSource{rib: map[bgp.Family][]bgp.RouteEvent{bgp.FamilyVPNv4: {claimed}}}
				d := claimedDemux(t, src)
				if _, err := d.RegisterBuiltin("applier", nil, got.handle); err != nil {
					t.Fatal(err)
				}
				return d
			},
		},
		{
			// Only a plugin is registered; a retraction concerns the built-in
			// appliers alone.
			name: "no builtin consumer",
			setup: func(t *testing.T, got *collector) *Demux {
				src := &fakeSource{rib: map[bgp.Family][]bgp.RouteEvent{bgp.FamilyVPNv4: {claimed}}}
				d := claimedDemux(t, src)
				if _, err := d.Register("plugin", nil, got.handle); err != nil {
					t.Fatal(err)
				}
				if err := d.Start(); err != nil {
					t.Fatal(err)
				}
				return d
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got collector
			d := tc.setup(t, &got)
			defer d.Stop()
			d.RetractClaimedFromBuiltins()
			if got.len() != 0 {
				t.Fatalf("retraction delivered %d events, want none", got.len())
			}
		})
	}
}

// A built-in consumer that declared other families never accepted the
// claimed path, so it is not told to retract it. The excluded consumer is
// registered first: the walk must skip it and still reach the next one.
func TestRetractClaimedRespectsDeclaredFamilies(t *testing.T) {
	claimed := vpnEvent("65000:1", "10.0.0.0/24", 0x8001)
	src := &fakeSource{rib: map[bgp.Family][]bgp.RouteEvent{bgp.FamilyVPNv4: {claimed}}}
	d := claimedDemux(t, src)
	var vpnBuiltin, evpnBuiltin collector
	if _, err := d.RegisterBuiltin("evpn", []bgp.Family{bgp.FamilyEVPN}, evpnBuiltin.handle); err != nil {
		t.Fatal(err)
	}
	if _, err := d.RegisterBuiltin("vpn", []bgp.Family{bgp.FamilyVPNv4}, vpnBuiltin.handle); err != nil {
		t.Fatal(err)
	}
	if err := d.Start(); err != nil {
		t.Fatal(err)
	}
	defer d.Stop()

	d.RetractClaimedFromBuiltins()

	if vpnBuiltin.len() != 1 || !vpnBuiltin.got[0].IsWithdraw {
		t.Fatalf("VPN built-in got %+v, want one cleanup withdrawal", vpnBuiltin.got)
	}
	if evpnBuiltin.len() != 0 {
		t.Fatalf("EVPN built-in was told to retract a VPN path: %+v", evpnBuiltin.got)
	}
}

// A loc-rib listing failure is logged, not fatal: retraction is best effort
// and the routes not reached keep their existing state.
func TestRetractClaimedSurvivesListerFailure(t *testing.T) {
	src := &fakeSource{listErr: errors.New("loc-rib unavailable")}
	d := New(src, src, nil)
	claims := NewClaimRegistry(nil)
	if err := claims.Claim("plugin", []uint16{0x8001}); err != nil {
		t.Fatal(err)
	}
	d.SetClaimRegistry(claims)
	var got collector
	if _, err := d.RegisterBuiltin("applier", nil, got.handle); err != nil {
		t.Fatal(err)
	}
	if err := d.Start(); err != nil {
		t.Fatal(err)
	}
	defer d.Stop()

	d.RetractClaimedFromBuiltins() // must not panic or return an error
	if got.len() != 0 {
		t.Fatalf("retraction with an unreadable loc-rib delivered %d events", got.len())
	}
}
