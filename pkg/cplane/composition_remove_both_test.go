package cplane

import (
	"net"
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/headend"
)

// An uplink whose removal keeps failing does not keep the EVPN entries
// forwarding: the cleanup after a lost input and the prune of a
// declaration that names neither remove the FDB entries and BD peers
// anyway, and the uplink stays for the retry.
func TestUplinkRemovalFailureStillRemovesEVPN(t *testing.T) {
	for _, tc := range []struct {
		name   string
		remove func(t *testing.T, p *PluginOps)
	}{
		{"input loss", func(t *testing.T, p *PluginOps) {
			p.noteInputLoss()
			p.RetryPending()
		}},
		{"empty declaration", func(t *testing.T, p *PluginOps) {
			if err := putComposition(p, &v1.PluginApplyChunk{DesiredRevision: 2}); err == nil {
				t.Fatal("the failed uplink removal was not reported")
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, f := compositionOps(t)
			if err := putComposition(p, desiredComposition(1)); err != nil {
				t.Fatal(err)
			}
			if len(f.uplinks) != 1 || len(f.fdb) != 1 || len(f.peers) != 1 {
				t.Fatalf("outputs before: %d uplinks, %d FDB entries, %d BD peers", len(f.uplinks), len(f.fdb), len(f.peers))
			}
			f.failFTDelete = true
			tc.remove(t, p)
			if len(f.fdb) != 0 || len(f.peers) != 0 {
				t.Errorf("after a failed uplink removal: %d FDB entries, %d BD peers left", len(f.fdb), len(f.peers))
			}
			if len(f.uplinks) != 1 {
				t.Errorf("%d uplinks, want the one whose removal failed", len(f.uplinks))
			}
			f.failFTDelete = false
			p.RetryPending()
			if len(f.uplinks) != 0 {
				t.Errorf("the retry left %d uplinks", len(f.uplinks))
			}
		})
	}
}

// planUplink puts an uplink of owner in f, as an earlier composition left
// it.
func planUplink(f *serviceFake, owner bpf.OwnerTag) {
	f.uplinks[serviceKey(7, "192.0.2.1", 256, 32)] = owner
}

// A flush whose uplink removal fails still removes the restored FDB
// entries, and asks for the bridge FDB once they are gone, not only once
// the uplink is.
func TestFlushOfRestoredEVPNAsksForTheBridgeFDBDespiteAnUplink(t *testing.T) {
	f := earlierEVPNComposition(t)
	p := restartedEVPNOps(t, f, true)
	removals := 0
	p.services.fdbRemoved = func() { removals++ }
	planUplink(f, p.owner)
	f.failFTDelete = true
	if err := p.Flush(); err == nil {
		t.Fatal("the failed uplink removal was not reported")
	}
	if len(f.fdb) != 0 || len(f.peers) != 0 || len(f.uplinks) != 1 {
		t.Fatalf("flush left %d FDB entries, %d peers and %d uplinks, want 0, 0 and 1", len(f.fdb), len(f.peers), len(f.uplinks))
	}
	if removals != 1 {
		t.Errorf("removing the restored entries asked for the bridge FDB %d times, want once", removals)
	}
	f.failFTDelete = false
	if err := p.Flush(); err != nil || removals != 1 || len(f.uplinks) != 0 {
		t.Errorf("retry: err=%v, asked %d times in all, %d uplinks", err, removals, len(f.uplinks))
	}
}

// The flush of a first start under graceful restart keeps the delegated
// EVPN entries as restored and removes the rest even when an uplink
// cannot be removed.
func TestRestoredEVPNHeldDespiteAnUplink(t *testing.T) {
	f := earlierEVPNComposition(t)
	owner := bpf.OwnerPluginBundle("compose")
	other, _ := net.ParseMAC("02:00:00:00:00:0d")
	idx, err := f.CreateBdPeerAtFreeIndexOwned(200, &bpf.HeadendEntry{NumSegments: 1, FloodExclude: 1}, [bpf.ESILen]byte{}, [16]byte{}, false, owner)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.CreateFdbOwned(200, other, &bpf.FdbEntry{BdId: 200, PeerIndex: idx, IsRemote: 1}, owner); err != nil {
		t.Fatal(err)
	}
	planUplink(f, owner)
	p := compositionOpsOn(t, f)
	removals := 0
	p.services.fdbRemoved = func() { removals++ }
	p.keepRestoredEVPN(true)
	f.failFTDelete = true
	if err := p.Flush(); err == nil {
		t.Fatal("the failed uplink removal was not reported")
	}
	if _, ok := f.fdb[fk(200, other)]; ok {
		t.Error("the FDB entry of a bridge domain no longer delegated is left")
	}
	if len(f.fdb) != 3 || len(f.peers) != 2 || !p.services.holdsRestoredEVPN(owner) {
		t.Errorf("%d FDB entries and %d peers left, restored %t, want 3 and 2 restored", len(f.fdb), len(f.peers), p.services.holdsRestoredEVPN(owner))
	}
	if removals != 1 {
		t.Errorf("asked for the bridge FDB %d times, want once", removals)
	}
}

// An unregistration's flush whose service entries cannot all be removed
// still removes the plugin's headends, which no group describes any more.
func TestFlushRemovesHeadendsDespiteAnUplink(t *testing.T) {
	p, f := compositionOps(t)
	if err := putComposition(p, desiredComposition(1)); err != nil {
		t.Fatal(err)
	}
	f.failFTDelete = true
	if err := p.Flush(); err == nil {
		t.Fatal("the failed uplink removal was not reported")
	}
	if got := owned(p, f); len(got) != 0 {
		t.Errorf("the plugin still owns headends %v", got)
	}
	if len(f.fdb) != 0 || len(f.peers) != 0 {
		t.Errorf("%d FDB entries and %d peers left", len(f.fdb), len(f.peers))
	}
}

// A scope narrowing whose service flush fails still prunes the headends
// the scope no longer covers.
func TestScopePruneRemovesHeadendsDespiteAnUplink(t *testing.T) {
	p, f := compositionOps(t)
	if err := putComposition(p, desiredComposition(1)); err != nil {
		t.Fatal(err)
	}
	r, err := headend.NewReconciler(f, nil)
	if err != nil {
		t.Fatal(err)
	}
	s, err := newCompositionMaps(f, r)
	if err != nil {
		t.Fatal(err)
	}
	narrowed, err := ParseScope(ScopeSpec{HeadendPrefixes: []string{"192.0.2.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	q, err := NewPluginOps(PluginOpsConfig{Owner: p.owner, HeadendReconciler: r, Services: s, Capabilities: p.caps, Guard: NewGuard(narrowed, nil, nil)})
	if err != nil {
		t.Fatal(err)
	}
	f.failFTDelete = true
	if _, err := q.PruneOutOfScope(t.Context()); err == nil {
		t.Fatal("the failed uplink removal was not reported")
	}
	if got := owned(q, f); len(got) != 0 {
		t.Errorf("the plugin still owns headends out of scope: %v", got)
	}
}

// A composition whose uplink cannot be written still writes its EVPN
// entries.
func TestCompositionWritesEVPNDespiteAnUplink(t *testing.T) {
	p, f := compositionOps(t)
	f.uplinks[serviceKey(7, "192.0.2.1", 256, 32)] = bpf.OwnerRPC
	if err := putComposition(p, desiredComposition(1)); err == nil {
		t.Fatal("the refused uplink was not reported")
	}
	if len(f.fdb) != 1 || len(f.peers) != 1 {
		t.Errorf("%d FDB entries and %d peers written, want 1 and 1", len(f.fdb), len(f.peers))
	}
}
