package bpf

import (
	"maps"
	"net/netip"
	"slices"
	"testing"

	vinberov1 "github.com/takehaya/vinbero/api/vinbero/v1"
)

// TestReferencedSRPolicyIDs covers what decides which sr_policy_map entries
// of an earlier run are still in use: the policy ids of the triggers in both
// headend maps and of the ECMP paths, and not policy id 0 (not steered) or
// an id only sr_policy_map holds.
func TestReferencedSRPolicyIDs(t *testing.T) {
	const hEncaps = uint8(vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS)
	srcAddr, _ := ParseIPv6("fc00::1")
	serviceSID, _ := ParseIPv6("fd00:5fc::1")
	entryWith := func(policyID uint32) *HeadendEntry {
		var segs [MaxSegments][IPv6AddrLen]uint8
		segs[0] = serviceSID
		return &HeadendEntry{Mode: hEncaps, NumSegments: 1, PolicyId: policyID, SrcAddr: srcAddr, Segments: segs}
	}

	h := newXDPTestHelper(t)
	if err := h.mapOps.UpsertSRPolicy(40, []netip.Addr{netip.MustParseAddr("fd00:7::1")}); err != nil {
		t.Fatalf("UpsertSRPolicy: %v", err)
	}
	if err := h.mapOps.CreateHeadendV4("192.0.2.0/24", entryWith(11), OwnerRPC); err != nil {
		t.Fatalf("CreateHeadendV4: %v", err)
	}
	if err := h.mapOps.CreateHeadendV4("198.51.100.0/24", entryWith(0), OwnerRPC); err != nil {
		t.Fatalf("CreateHeadendV4: %v", err)
	}
	if err := h.mapOps.CreateHeadendV6("2001:db8::/32", entryWith(23), OwnerRPC); err != nil {
		t.Fatalf("CreateHeadendV6: %v", err)
	}
	path := ecmpPutPath(1, 1)
	path.Entry.PolicyId = 31
	if err := h.mapOps.PutEcmpGroup(5, []EcmpPath{path, ecmpPutPath(2, 1)}, OwnerRPC); err != nil {
		t.Fatalf("PutEcmpGroup: %v", err)
	}

	refs, err := h.mapOps.ReferencedSRPolicyIDs()
	if err != nil {
		t.Fatalf("ReferencedSRPolicyIDs: %v", err)
	}
	got := slices.Sorted(maps.Keys(refs))
	if want := []uint32{11, 23, 31}; !slices.Equal(got, want) {
		t.Fatalf("referenced ids = %v, want %v", got, want)
	}
}

// TestHighestSRPolicyIDInUseCountsECMPPaths: an ECMP path that names a policy
// id with no sr_policy_map entry keeps the allocator above it, as a trigger
// does.
func TestHighestSRPolicyIDInUseCountsECMPPaths(t *testing.T) {
	h := newXDPTestHelper(t)
	path := ecmpPutPath(1, 1)
	path.Entry.PolicyId = 44
	if err := h.mapOps.PutEcmpGroup(5, []EcmpPath{path}, OwnerRPC); err != nil {
		t.Fatalf("PutEcmpGroup: %v", err)
	}
	got, err := h.mapOps.HighestSRPolicyIDInUse()
	if err != nil {
		t.Fatalf("HighestSRPolicyIDInUse: %v", err)
	}
	if got != 44 {
		t.Fatalf("got %d, want 44 from the ECMP path", got)
	}
}

func TestHighestSRPolicyIDInUseAfterTrieError(t *testing.T) {
	h := newXDPTestHelper(t)
	if err := h.mapOps.UpsertSRPolicyLists(5, weightedLists()); err != nil {
		t.Fatal(err)
	}
	path := ecmpPutPath(1, 1)
	path.Entry.PolicyId = 44
	if err := h.mapOps.PutEcmpGroup(5, []EcmpPath{path}, OwnerRPC); err != nil {
		t.Fatal(err)
	}
	o := *h.objs
	bad, err := o.SrPolicyListsMap.Clone()
	if err != nil {
		t.Fatal(err)
	}
	if err := bad.Close(); err != nil {
		t.Fatal(err)
	}
	o.SrPolicyListsMap = bad
	ops := &MapOperations{objs: &o}
	if id, err := ops.HighestSRPolicyIDInUse(); err == nil || id != 44 {
		t.Errorf("want live reference 44 and trie error, got %d, %v", id, err)
	}
	if ids, err := ops.ListSRPolicyIDs(); err == nil || !slices.Equal(ids, []uint32{5}) {
		t.Errorf("want hash ID 5 and trie error, got %v, %v", ids, err)
	}
}
