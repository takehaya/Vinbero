package bpf

import (
	"errors"
	"fmt"
	"math/rand"
	"net/netip"
	"reflect"
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
)

func TestSIDIndexAgainstMap(t *testing.T) {
	m := auxTestOps(t)
	tag := AuxOwnerPluginTag(MapTypeEndpoint, EndpointPluginBase)
	slots := []uint32{boundPluginAux(t, m, tag, "", 1), boundPluginAux(t, m, tag, "", 2)}
	rng := rand.New(rand.NewSource(243))
	owners := []OwnerTag{OwnerRPC, OwnerBuiltin, OwnerPluginBundle("test")}
	var prefixes []string
	for i := 1; i <= 12; i++ {
		prefixes = append(prefixes, fmt.Sprintf("fd00:1:1:%x::/64", i), fmt.Sprintf("fd00:1:1:%x::/128", i))
	}
	fault := errors.New("failed SID put")
	for step := range 400 {
		i := rng.Intn(len(prefixes))
		p, owner := prefixes[i], owners[i%len(owners)]
		entry := &SidFunctionEntry{Action: EndpointPluginBase, AuxIndex: uint16(slots[rng.Intn(len(slots))])}
		var err error
		switch rng.Intn(8) {
		case 0:
			m = NewMapOperations(m.objs)
			err = m.RecoverAuxIndices()
		case 1:
			m.sidPutFault = func(*SidFunctionEntry) error { return fault }
			err = m.CreateSidFunctionWithAuxIndex(p, entry, tag, owner)
			m.sidPutFault = nil
			if !errors.Is(err, fault) {
				t.Fatalf("step %d: expected write failure, got %v", step, err)
			}
			err = nil
		case 2, 3:
			err = m.DeleteSidFunction(p, owner)
		case 4:
			err = m.CreateSidFunction(p, &SidFunctionEntry{Action: actionEnd}, nil, owner)
		case 5:
			ua := &SidFunctionEntry{Action: uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UA)}
			err = m.CreateSidFunction(p, ua, NewSidAuxNexthop(nexthopBytes(t, "fc00::1")), owner)
		default:
			err = m.CreateSidFunctionWithAuxIndex(p, entry, tag, owner)
		}
		if err != nil {
			t.Fatalf("step %d %s: %v", step, p, err)
		}
		checkSIDIndex(t, m, prefixes)
	}
	for _, p := range prefixes {
		if err := m.ForceDeleteSidFunction(p); err != nil {
			t.Fatal(err)
		}
		checkSIDIndex(t, m, prefixes)
	}
	for _, slot := range slots {
		if err := m.FreePluginAux(slot, tag); err != nil {
			t.Fatal(err)
		}
	}
}

func checkSIDIndex(t *testing.T, m *MapOperations, prefixes []string) {
	t.Helper()
	m.sidLifecycle.Lock()
	defer m.sidLifecycle.Unlock()
	idx, err := m.sidKeysLocked()
	if err != nil {
		t.Fatal(err)
	}
	want := make(map[uint32]map[LpmKeyV6]struct{})
	live, csid := map[netip.Addr]bool{}, map[netip.Addr]bool{}
	var key LpmKeyV6
	var e SidFunctionEntry
	it := m.objs.SidFunctionMap.Iterate()
	for it.Next(&key, &e) {
		addr := sidKeyPrefix(&key).Addr()
		live[addr] = true
		csid[addr] = csid[addr] || SidActionClaimsCSID(e.Action)
		if n := uint32(e.AuxIndex); n != 0 {
			if want[n] == nil {
				want[n] = make(map[LpmKeyV6]struct{})
			}
			want[n][key] = struct{}{}
		}
	}
	if err := it.Err(); err != nil {
		t.Fatal(err)
	}
	if len(want) != len(idx.byAux) || len(want) > 0 && !reflect.DeepEqual(want, idx.byAux) {
		t.Fatalf("aux references %v, walk %v", idx.byAux, want)
	}
	for _, p := range prefixes {
		addr := netip.MustParsePrefix(p).Addr()
		if l, h, c := idx.atAddress(addr); l != live[addr] || h || c != csid[addr] {
			t.Fatalf("%s: live=%t held=%t csid=%t, walk live=%t csid=%t", addr, l, h, c, live[addr], csid[addr])
		}
	}
}
