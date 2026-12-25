package headend

import (
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
)

// A recovered uplink's reference is kept even when another owner holds the
// gate's prefix and the write is refused. Releasing it must still succeed and
// leave that owner's entry alone: the gate was never ours to remove.
func TestReleaseKeptGateReferenceOfForeignEntry(t *testing.T) {
	maps := newVRFMaps()
	r, err := NewReconciler(maps, nil)
	if err != nil {
		t.Fatal(err)
	}
	const (
		vrf    = 7
		prefix = "192.0.2.1/32"
		other  = bpf.OwnerTag("plugin:other")
		owner  = bpf.OwnerTag("bgp:65000:mup-gate:recovery")
	)
	mode := uint8(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_M_GTP4_D_TEID)
	if err := maps.CreateHeadendV4In(vrf, prefix, &bpf.HeadendEntry{Mode: 1}, other); err != nil {
		t.Fatal(err)
	}
	if err := r.KeepGateReferences(AFv4, vrf, prefix, mode, owner, 1); err == nil {
		t.Fatal("gate written over another owner's entry")
	}
	if err := r.SetGateReferences(AFv4, vrf, prefix, mode, owner, 0); err != nil {
		t.Fatalf("release: %v", err)
	}
	if len(r.gateRefs) != 0 {
		t.Errorf("references left: %v", r.gateRefs)
	}
	if o, ok, _ := maps.GetHeadendV4OwnerIn(vrf, prefix); !ok || o != other {
		t.Errorf("owner = %q, %v; want %q", o, ok, other)
	}
}

// Two kept references on a prefix another owner holds release one after the
// other: the first release, with the other still held, is not refused for the
// write it cannot make.
func TestReleaseTwoKeptGateReferencesOfForeignEntry(t *testing.T) {
	maps := newVRFMaps()
	r, err := NewReconciler(maps, nil)
	if err != nil {
		t.Fatal(err)
	}
	const (
		vrf      = 7
		prefix   = "192.0.2.1/32"
		other    = bpf.OwnerTag("plugin:other")
		retained = bpf.OwnerTag("bgp:65000:mup-gate:retained")
		recovery = bpf.OwnerTag("bgp:65000:mup-gate:recovery")
	)
	mode := uint8(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_M_GTP4_D_TEID)
	if err := maps.CreateHeadendV4In(vrf, prefix, &bpf.HeadendEntry{Mode: 1}, other); err != nil {
		t.Fatal(err)
	}
	for _, o := range []bpf.OwnerTag{retained, recovery} {
		_ = r.KeepGateReferences(AFv4, vrf, prefix, mode, o, 1)
	}
	for _, o := range []bpf.OwnerTag{retained, recovery} {
		if err := r.SetGateReferences(AFv4, vrf, prefix, mode, o, 0); err != nil {
			t.Fatalf("release %s: %v", o, err)
		}
	}
	if len(r.gateRefs) != 0 {
		t.Errorf("references left: %v", r.gateRefs)
	}
	if o, ok, _ := maps.GetHeadendV4OwnerIn(vrf, prefix); !ok || o != other {
		t.Errorf("owner = %q, %v; want %q", o, ok, other)
	}
}

// A gate still under the built-in applier's owner from before gates were
// shared goes when its last reference does.
func TestReleaseLastReferenceRemovesLegacyGate(t *testing.T) {
	maps := newVRFMaps()
	r, err := NewReconciler(maps, nil)
	if err != nil {
		t.Fatal(err)
	}
	const (
		vrf    = 7
		prefix = "192.0.2.1/32"
		legacy = bpf.OwnerTag("bgp:65000:mup-gate")
		owner  = bpf.OwnerTag("bgp:65000:mup-gate:recovery")
	)
	mode := uint8(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_M_GTP4_D_TEID)
	if err := maps.CreateHeadendV4In(vrf, prefix, &bpf.HeadendEntry{Mode: mode}, legacy); err != nil {
		t.Fatal(err)
	}
	// The reference was recorded while the takeover of the legacy entry failed.
	r.gateRefs = map[string]map[bpf.OwnerTag]int{gateID(AFv4, vrf, prefix): {owner: 1}}
	if err := r.SetGateReferences(AFv4, vrf, prefix, mode, owner, 0); err != nil {
		t.Fatalf("release: %v", err)
	}
	if o, ok, _ := maps.GetHeadendV4OwnerIn(vrf, prefix); ok {
		t.Errorf("legacy gate left, owner %q", o)
	}
}
