package bpf

import (
	"cmp"
	"errors"
	"slices"
	"testing"

	"github.com/cilium/ebpf"
)

// GetHeadendL2Esi reports a lookup that failed instead of passing it off as a
// missing entry: only ebpf.ErrKeyNotExist means single-homing.
func TestGetHeadendL2Esi(t *testing.T) {
	h := newXDPTestHelper(t)
	esi := [ESILen]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}
	if err := h.mapOps.CreateHeadendL2(4, 200, headendL2TestEntry(100), esi); err != nil {
		t.Fatalf("CreateHeadendL2: %v", err)
	}
	t.Cleanup(func() { _ = h.mapOps.DeleteHeadendL2(4, 200) })

	cases := []struct {
		name    string
		ops     *MapOperations
		ifindex uint32
		vlan    uint16
		wantESI [ESILen]byte
		wantErr bool
	}{
		{
			name:    "missing entry is single-homing",
			ops:     h.mapOps,
			ifindex: 3,
			vlan:    100,
		},
		{
			name:    "stored entry returns its ESI",
			ops:     h.mapOps,
			ifindex: 4,
			vlan:    200,
			wantESI: esi,
		},
		{
			name:    "failed lookup is not a missing entry",
			ops:     &MapOperations{objs: closedHeadendL2Ext(t, h.objs)},
			ifindex: 4,
			vlan:    200,
			wantErr: true,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := c.ops.GetHeadendL2Esi(c.ifindex, c.vlan)
			if c.wantErr {
				if err == nil {
					t.Fatalf("GetHeadendL2Esi = %x, nil; want an error", got)
				}
				if errors.Is(err, ebpf.ErrKeyNotExist) {
					t.Fatalf("GetHeadendL2Esi error %v is ErrKeyNotExist", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("GetHeadendL2Esi: %v", err)
			}
			if got != c.wantESI {
				t.Errorf("GetHeadendL2Esi = %x, want %x", got, c.wantESI)
			}
		})
	}
}

// closedHeadendL2Ext returns a copy of objs whose headend_l2 ext handle is
// closed, so a lookup through it fails. The handle is cloned first so the
// shared collection's map stays open for the other tests.
func closedHeadendL2Ext(t *testing.T, objs *BpfObjects) *BpfObjects {
	t.Helper()
	closed, err := objs.HeadendL2ExtMap.Clone()
	if err != nil {
		t.Fatalf("clone headend_l2 ext map: %v", err)
	}
	if err := closed.Close(); err != nil {
		t.Fatal(err)
	}
	broken := *objs
	broken.HeadendL2ExtMap = closed
	return &broken
}

// HeadendL2OnEsi finds the circuits on one segment, with their bridge
// domains, and no others.
func TestHeadendL2OnEsi(t *testing.T) {
	h := newXDPTestHelper(t)
	esi := [ESILen]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}
	other := [ESILen]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 11}
	for _, c := range []struct {
		ifindex uint32
		vlan    uint16
		esi     [ESILen]byte
	}{{4, 200, esi}, {5, 0, esi}, {6, 300, other}, {7, 400, [ESILen]byte{}}} {
		if err := h.mapOps.CreateHeadendL2(c.ifindex, c.vlan, headendL2TestEntry(100), c.esi); err != nil {
			t.Fatalf("CreateHeadendL2: %v", err)
		}
		t.Cleanup(func() { _ = h.mapOps.DeleteHeadendL2(c.ifindex, c.vlan) })
	}
	got, err := h.mapOps.HeadendL2OnEsi(esi)
	if err != nil {
		t.Fatal(err)
	}
	slices.SortFunc(got, func(a, b EsiCircuit) int { return cmp.Compare(a.Ifindex, b.Ifindex) })
	want := []EsiCircuit{{Ifindex: 4, VlanID: 200, BdID: 100}, {Ifindex: 5, VlanID: 0, BdID: 100}}
	if !slices.Equal(got, want) {
		t.Errorf("HeadendL2OnEsi = %+v, want %+v", got, want)
	}
	if got, err := h.mapOps.HeadendL2OnEsi([ESILen]byte{9}); err != nil || len(got) != 0 {
		t.Errorf("HeadendL2OnEsi of an unused ESI = %+v, %v", got, err)
	}
}
