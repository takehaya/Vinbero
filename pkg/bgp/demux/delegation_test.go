package demux

import (
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// An operator-approved delegation matcher diverts a path exactly as a plugin
// claim does: the built-in applier must not act on it, the plugin still sees
// it, and removing the matcher hands it back. A withdrawal carries no
// attributes, so the ledger keeps the decision its advertise made.
func TestSetDelegationWithholdsMatchedRoutesFromBuiltin(t *testing.T) {
	src := &fakeSource{}
	d := New(src, src, nil)
	d.SetDelegation("operator", func(ev bgp.RouteEvent) bool {
		return ev.EndpointBehavior == 0x8001
	})
	var builtin, plugin collector
	if _, err := d.RegisterBuiltin("applier", nil, builtin.handle); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Register("plugin", nil, plugin.handle); err != nil {
		t.Fatal(err)
	}
	if err := d.Start(); err != nil {
		t.Fatal(err)
	}
	defer d.Stop()

	// The matched path is never delivered; the applier only learns it must
	// let go of anything an independent replay installed under that prefix.
	src.emit(vpnEvent("65000:1", "10.0.0.0/24", 0x8001))
	if builtin.len() != 1 || !builtin.got[0].IsWithdraw {
		t.Fatalf("built-in received %+v, want only a cleanup withdrawal", builtin.got)
	}
	if plugin.len() != 1 {
		t.Fatalf("plugin saw %d events, want the matched advertise", plugin.len())
	}

	// An ordinary path is untouched.
	src.emit(vpnEvent("65000:2", "10.1.0.0/24", 0x0013))
	if builtin.len() != 2 || builtin.got[1].IsWithdraw {
		t.Fatalf("ordinary path was not delivered: %+v", builtin.got[1:])
	}

	// The wire withdrawal decodes as behavior 0; it must still follow the
	// delegation the advertise carried.
	src.emit(vpnWithdraw("65000:1", "10.0.0.0/24"))
	if builtin.len() != 2 {
		t.Fatalf("delegated withdrawal reached the built-in applier: %+v", builtin.got[2:])
	}
	if plugin.len() != 3 {
		t.Fatalf("plugin saw %d events, want advertise, ordinary and withdraw", plugin.len())
	}

	// Clearing the matcher gives the behavior back to the applier.
	d.SetDelegation("operator", nil)
	src.emit(vpnEvent("65000:3", "10.2.0.0/24", 0x8001))
	if builtin.len() != 3 || builtin.got[2].IsWithdraw {
		t.Fatalf("behavior still withheld after the matcher was removed: %+v", builtin.got[2:])
	}
	d.mu.RLock()
	remaining := len(d.delegations)
	d.mu.RUnlock()
	if remaining != 0 {
		t.Fatalf("%d delegations remain after removal", remaining)
	}
}

// With an import resolver, a claimed VPN path withholds its prefix only from
// the VRFs that import it. Siblings placed elsewhere still reach the applier,
// and they are told which VRFs to skip.
func TestSetVPNImportResolverExcludesClaimedVRFs(t *testing.T) {
	placement := map[string][]uint32{"65000:1": {7}, "65000:2": {7, 9}}
	src := &fakeSource{}
	d := New(src, src, nil)
	claims := NewClaimRegistry(nil)
	if err := claims.Claim("plugin", []uint16{0x8001}); err != nil {
		t.Fatal(err)
	}
	d.SetClaimRegistry(claims)
	d.SetVPNImportResolver(func(r *bgp.VPNRoute) []uint32 {
		return placement[r.RD]
	})
	var builtin collector
	if _, err := d.RegisterBuiltin("applier", nil, builtin.handle); err != nil {
		t.Fatal(err)
	}
	if err := d.Start(); err != nil {
		t.Fatal(err)
	}
	defer d.Stop()

	shared := vpnEventFrom("192.0.2.2", "65000:2", "10.0.0.0/24", 0x0013)
	private := vpnEventFrom("192.0.2.1", "65000:1", "10.0.0.0/24", 0x8001)

	src.emit(shared)
	if builtin.len() != 1 || builtin.got[0].IsWithdraw || len(builtin.got[0].ExcludedVRFs) != 0 {
		t.Fatalf("ordinary VPN path: got %+v, want a plain advertise", builtin.got)
	}

	src.emit(private)
	cleanup := builtin.got[builtin.len()-2]
	if !cleanup.IsWithdraw || cleanup.EndpointBehavior != 0x8001 {
		t.Fatalf("claimed path: got %+v, want a cleanup withdrawal", cleanup)
	}
	// The sibling is re-delivered, kept out of the claimed path's VRF.
	sibling := builtin.got[builtin.len()-1]
	if sibling.IsWithdraw || sibling.VPN == nil || sibling.VPN.RD != "65000:2" {
		t.Fatalf("sibling: got %+v, want its re-delivery", sibling)
	}
	if len(sibling.ExcludedVRFs) != 1 || sibling.ExcludedVRFs[0] != 7 {
		t.Fatalf("sibling excluded VRFs = %v, want [7]", sibling.ExcludedVRFs)
	}

	// With the claimed path gone, the sibling is placed in every VRF again.
	src.emit(vpnWithdraw("65000:1", "10.0.0.0/24"))
	restored := builtin.got[builtin.len()-1]
	if restored.IsWithdraw || restored.VPN == nil || restored.VPN.RD != "65000:2" {
		t.Fatalf("after the claimed withdraw: got %+v, want the sibling restored", restored)
	}
	if len(restored.ExcludedVRFs) != 0 {
		t.Fatalf("restored sibling excluded VRFs = %v, want none", restored.ExcludedVRFs)
	}
}
