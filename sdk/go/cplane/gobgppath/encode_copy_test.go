package gobgppath

import (
	"net/netip"
	"reflect"
	"testing"
)

type copyFixtureLeaf struct{ N int }

// copyFixture has one exported field per reflect kind copyPacketValue
// handles, plus an unexported pointer it copies by value.
type copyFixture struct {
	Ptr      *copyFixtureLeaf
	NilPtr   *copyFixtureLeaf
	IfacePtr any
	IfaceVal any
	NilIface any
	Slice    []*copyFixtureLeaf
	NilSlice []byte
	Empty    []byte
	Map      map[string]*copyFixtureLeaf
	NilMap   map[string]int
	EmptyMap map[string]int
	Array    [2]*copyFixtureLeaf
	Addr     netip.Addr
	hidden   *copyFixtureLeaf
}

func newCopyFixture() *copyFixture {
	return &copyFixture{
		Ptr:      &copyFixtureLeaf{N: 1},
		IfacePtr: &copyFixtureLeaf{N: 2},
		IfaceVal: copyFixtureLeaf{N: 3},
		Slice:    []*copyFixtureLeaf{{N: 4}, nil},
		Empty:    []byte{},
		Map:      map[string]*copyFixtureLeaf{"a": {N: 5}, "nil": nil},
		EmptyMap: map[string]int{},
		Array:    [2]*copyFixtureLeaf{{N: 6}, nil},
		Addr:     netip.MustParseAddr("2001:db8::1"),
		hidden:   &copyFixtureLeaf{N: 7},
	}
}

// TestCopyPacketValueCopiesExportedGraph pins what copyPacketValue copies:
// every pointer, slice and map reachable through exported fields, array
// elements and interfaces is fresh, nil and empty stay distinct, and
// unexported fields are copied by value, so a pointer in one is shared.
func TestCopyPacketValueCopiesExportedGraph(t *testing.T) {
	src := newCopyFixture()
	dst := copyPacketValue(reflect.ValueOf(src)).Interface().(*copyFixture)
	if !reflect.DeepEqual(src, dst) {
		t.Fatalf("copy differs from source:\n got %+v\nwant %+v", dst, src)
	}
	if dst == src || dst.Ptr == src.Ptr || dst.IfacePtr.(*copyFixtureLeaf) == src.IfacePtr.(*copyFixtureLeaf) {
		t.Fatal("pointer shared with the source")
	}
	if &dst.Slice[0] == &src.Slice[0] || dst.Slice[0] == src.Slice[0] || dst.Slice[1] != nil {
		t.Fatalf("slice not copied element by element: %+v", dst.Slice)
	}
	if dst.Map["a"] == src.Map["a"] || dst.Map["nil"] != nil || len(dst.Map) != 2 {
		t.Fatalf("map not copied value by value: %+v", dst.Map)
	}
	if dst.Array[0] == src.Array[0] || dst.Array[1] != nil {
		t.Fatalf("array not copied element by element: %+v", dst.Array)
	}
	if dst.NilPtr != nil || dst.NilIface != nil || dst.NilSlice != nil || dst.NilMap != nil {
		t.Fatal("nil value became non-nil")
	}
	if dst.Empty == nil || len(dst.Empty) != 0 || dst.EmptyMap == nil || len(dst.EmptyMap) != 0 {
		t.Fatal("empty slice or map became nil")
	}
	if dst.hidden != src.hidden {
		t.Fatal("unexported field was deep-copied")
	}

	dst.Ptr.N, dst.Slice[0].N, dst.Map["a"].N, dst.Array[0].N = 0, 0, 0, 0
	dst.IfacePtr.(*copyFixtureLeaf).N = 0
	if !reflect.DeepEqual(src, newCopyFixture()) {
		t.Fatalf("mutating the copy changed the source: %+v", src)
	}
}

// TestCopyPacketValuePassesThroughLeaves pins the values returned unchanged:
// scalars, nil references of each kind (as typed zeros) and the zero Value.
func TestCopyPacketValuePassesThroughLeaves(t *testing.T) {
	for _, v := range []any{7, "s", (*copyFixtureLeaf)(nil), []int(nil), map[string]int(nil)} {
		got := copyPacketValue(reflect.ValueOf(v))
		if got.Type() != reflect.TypeOf(v) || !reflect.DeepEqual(got.Interface(), v) {
			t.Fatalf("copy of %#v = %#v", v, got.Interface())
		}
	}
	if got := copyPacketValue(reflect.Value{}); got.IsValid() {
		t.Fatalf("copy of the zero Value = %v", got)
	}
}
