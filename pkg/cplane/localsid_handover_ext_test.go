package cplane

import (
	"context"
	"errors"
	"slices"
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
)

type transientReadFailSIDOps struct {
	*pinnedFakeSIDOps
	failNext int
	reads    int
}

func (t *transientReadFailSIDOps) GetSidFunctionOwner(prefix string) (bpf.OwnerTag, bool, error) {
	t.reads++
	if t.failNext > 0 {
		t.failNext--
		return "", false, errors.New("transient map read failure")
	}
	return t.pinnedFakeSIDOps.GetSidFunctionOwner(prefix)
}

func (t *transientReadFailSIDOps) GetSidFunctionExact(prefix string) (*bpf.SidFunctionEntry, bool, error) {
	t.reads++
	if t.failNext > 0 {
		t.failNext--
		return nil, false, errors.New("transient map read failure")
	}
	return t.pinnedFakeSIDOps.GetSidFunctionExact(prefix)
}

// R3 High: a transient map read error during unchangedAddresses must refuse the
// declaration before withdrawing any route or replacing any SID, so a later
// read inside Apply cannot replace a SID whose routes were kept.
func TestHandoverRefusesOnTransientMapReadError(t *testing.T) {
	f := newHandoverFixture(t)
	ops, advertisements := handoverOps(t, f)
	applySIDs(t, ops, 1, selfDecl("main", 33, 0))
	before := f.set.live[ownerA]["self"]
	applyRoutes(t, ops, 2, vpnRoute("10.7.0.0/24", before.SID.String()))

	ops.quotas.MaxLocalSIDs = unlimited
	wrapped := &transientReadFailSIDOps{pinnedFakeSIDOps: f.maps, failNext: 1}
	f.set.sids = wrapped

	err := ops.applyTransaction(&applyTxn{
		kind: v1.PluginApplyKind_PLUGIN_APPLY_KIND_LOCAL_SID,
		sids: []LocalSID{selfDecl("second", 33, 0)},
		seq:  3,
	})
	if err == nil {
		t.Fatal("applyTransaction succeeded despite map read error in unchangedAddresses")
	}
	if wrapped.reads != 1 {
		t.Fatalf("reads = %d, want 1 (must refuse before Apply runs)", wrapped.reads)
	}
	if got := f.set.live[ownerA]["self"]; got.SID != before.SID {
		t.Fatalf("live SID changed to %s after read failure, want %s", got.SID, before.SID)
	}
	if routes := advertisements.LiveRoutes(ownerA); len(routes) != 1 || routes[0].SRv6SID != before.SID.String() {
		t.Fatalf("routes %+v after read failure, want original route kept", routes)
	}
}

// H-2: changing DecapVRF on a persistent serving SID allocates a fresh address
// under a new generation, keeps the old SID and its VRF grant draining, moves
// DecapSID to the new VRF, and notifies the change hook for both VRFs.
func TestHandoverDecapVRFChange(t *testing.T) {
	f := newHandoverFixture(t)
	var notified []string
	f.set.SetChangeHook(func(vrf string, _ []uint16) error {
		notified = append(notified, vrf)
		return nil
	})
	first, err := f.tryApply(LocalSID{Name: "self", Locator: "main", Slot: 33, DecapVRF: "tenant-a"})
	if err != nil {
		t.Fatal(err)
	}
	oldSID := first[0].SID
	oldAux := first[0].auxIndex
	oldVRFIf, ok := f.grants.grants[oldAux]
	if !ok || oldVRFIf == 0 {
		t.Fatalf("initial VRF grant missing for aux %d", oldAux)
	}

	notified = nil
	second, err := f.tryApply(LocalSID{Name: "self", Locator: "main", Slot: 33, DecapVRF: "tenant-b"})
	if err != nil {
		t.Fatalf("DecapVRF handover failed: %v", err)
	}
	newSID := second[0].SID
	if newSID == oldSID {
		t.Fatalf("DecapVRF handover reused old address %s", oldSID)
	}
	if !f.set.OwnsSID(ownerA, oldSID) || !f.set.OwnsSID(ownerA, newSID) {
		t.Fatalf("both old (%s) and new (%s) SIDs must stay owned during drain", oldSID, newSID)
	}
	if got, _, ok := f.set.DecapSID(ownerA, "tenant-b"); !ok || got != newSID {
		t.Fatalf("DecapSID(tenant-b) = %s %v, want %s", got, ok, newSID)
	}
	if _, _, ok := f.set.DecapSID(ownerA, "tenant-a"); ok {
		t.Fatal("DecapSID(tenant-a) still points to old draining SID")
	}
	if !slices.Contains(notified, "tenant-b") || !slices.Contains(notified, "tenant-a") {
		t.Fatalf("change hook notified %v, want both tenant-a and tenant-b", notified)
	}
	// Old SID dispatch entry and its EndtVRFGrant for tenant-a stay intact,
	// while the new SID gets tenant-b's distinct VRF grant.
	if _, exists := f.maps.entries[formatSIDPrefix(oldSID, 128)]; !exists {
		t.Fatalf("old SID entry %s was removed prematurely", oldSID)
	}
	if gotIf, ok := f.grants.grants[oldAux]; !ok || gotIf != oldVRFIf {
		t.Fatalf("old SID VRF grant = (%d, %v), want (%d, true)", gotIf, ok, oldVRFIf)
	}
	if gotIf, ok := f.grants.grants[second[0].auxIndex]; !ok || gotIf == 0 || gotIf == oldVRFIf {
		t.Fatalf("new SID VRF grant = (%d, %v), want distinct non-zero ifindex from %d", gotIf, ok, oldVRFIf)
	}
	// Hand back to tenant-a allocates generation 2 without touching earlier drains.
	third, err := f.tryApply(LocalSID{Name: "self", Locator: "main", Slot: 33, DecapVRF: "tenant-a"})
	if err != nil {
		t.Fatalf("return DecapVRF handover failed: %v", err)
	}
	if third[0].SID == oldSID || third[0].SID == newSID {
		t.Fatalf("third SID %s collided with earlier generations (%s, %s)", third[0].SID, oldSID, newSID)
	}
}

// C1 & C1-rot: under strictInputs, PruneOutOfScope (called on live --config
// replacement) flushes headends/advertisements while preserving in-scope
// persistent local SIDs so same-locator config updates keep the SID address
// and locator rotations hand over make-before-break; narrowed scope still
// prunes out-of-scope SIDs immediately.
func TestStrictInputConfigReplacementPreservesInScopeLocalSIDAndPrunesOutOfScope(t *testing.T) {
	f := newHandoverFixture(t)
	ops, advertisements := handoverOps(t, f)
	ops.strictInputs = true
	ops.inputReady = true
	ops.published = true

	applySIDs(t, ops, 1, selfDecl("main", 33, 0))
	before := f.set.live[ownerA]["self"]
	applyRoutes(t, ops, 2, vpnRoute("10.7.0.0/24", before.SID.String()))

	// Same-scope replacement (C1): PruneOutOfScope withdraws routes but keeps
	// the in-scope persistent local SID installed.
	if _, err := ops.PruneOutOfScope(context.Background()); err != nil {
		t.Fatalf("PruneOutOfScope (same scope): %v", err)
	}
	if len(advertisements.LiveRoutes(ownerA)) != 0 {
		t.Fatal("PruneOutOfScope did not withdraw advertisements under strictInputs")
	}
	if !f.set.OwnsSID(ownerA, before.SID) {
		t.Fatalf("PruneOutOfScope released in-scope persistent local SID %s", before.SID)
	}
	if _, exists := f.maps.entries[before.dispatchPrefix()]; !exists {
		t.Fatalf("PruneOutOfScope deleted dispatch entry for in-scope SID %s", before.SID)
	}

	// Redeclaring the same locator keeps the exact same SID address (C1 zero loss).
	reapplied, res, err := f.set.Apply(ownerA, []LocalSID{selfDecl("main", 33, 0)}, unlimited)
	if err != nil {
		t.Fatalf("reapply same locator: %v", err)
	}
	if reapplied[0].SID != before.SID || res.Created != 0 || res.Updated != 1 {
		t.Fatalf("reapply = %s (created=%d updated=%d), want %s kept", reapplied[0].SID, res.Created, res.Updated, before.SID)
	}

	// Rotating locator after PruneOutOfScope (C1-rot) hands over make-before-break.
	if _, err := ops.PruneOutOfScope(context.Background()); err != nil {
		t.Fatalf("PruneOutOfScope (before rotate): %v", err)
	}
	rotated, _, err := f.set.Apply(ownerA, []LocalSID{selfDecl("second", 33, 0)}, unlimited)
	if err != nil {
		t.Fatalf("rotate locator: %v", err)
	}
	if rotated[0].SID == before.SID {
		t.Fatal("locator rotation did not allocate a new SID")
	}
	if !f.set.OwnsSID(ownerA, before.SID) || !f.set.HoldsDraining(ownerA) {
		t.Fatalf("old SID %s is not draining after C1-rot handover", before.SID)
	}

	// Narrowing scope to drop "main" and "second" (or revoking CapLocalSID)
	// MUST still prune both live and draining out-of-scope SIDs immediately.
	ops.caps = wasm.Capabilities{}
	if _, err := ops.PruneOutOfScope(context.Background()); err != nil {
		t.Fatalf("PruneOutOfScope (revoked CapLocalSID): %v", err)
	}
	if f.set.LiveCount(ownerA) != 0 || f.set.HoldsDraining(ownerA) {
		t.Fatalf("revoked CapLocalSID left live=%d draining=%v", f.set.LiveCount(ownerA), f.set.HoldsDraining(ownerA))
	}
}
