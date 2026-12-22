package locator

import (
	"errors"
	"testing"
)

func TestAllocator_AutoIncremental(t *testing.T) {
	loc := makeClassic48(t)
	a := NewBitmapAllocator(&loc)
	want := []uint32{0x10, 0x11, 0x12}
	for _, w := range want {
		got, err := a.Allocate(nil)
		if err != nil {
			t.Fatalf("Allocate: %v", err)
		}
		if got != w {
			t.Errorf("auto: got %#x want %#x", got, w)
		}
	}
}

func TestAllocator_ManualThenAutoSkips(t *testing.T) {
	loc := makeClassic48(t)
	a := NewBitmapAllocator(&loc)

	manual := uint32(0x20)
	got, err := a.Allocate(&manual)
	if err != nil {
		t.Fatalf("manual: %v", err)
	}
	if got != manual {
		t.Errorf("manual: got %#x want %#x", got, manual)
	}

	// Auto picks the next available value -- not the one we just pinned.
	got, err = a.Allocate(nil)
	if err != nil {
		t.Fatalf("auto: %v", err)
	}
	if got == manual {
		t.Errorf("auto reused manual value %#x", manual)
	}
}

func TestAllocator_ConflictRejected(t *testing.T) {
	loc := makeClassic48(t)
	a := NewBitmapAllocator(&loc)
	v := uint32(0x42)
	if _, err := a.Allocate(&v); err != nil {
		t.Fatalf("first manual: %v", err)
	}
	if _, err := a.Allocate(&v); !errors.Is(err, ErrFunctionInUse) {
		t.Errorf("second manual: got %v, want ErrFunctionInUse", err)
	}
}

func TestAllocator_ReleaseLetsReuse(t *testing.T) {
	loc := makeClassic48(t)
	a := NewBitmapAllocator(&loc)
	v := uint32(0x123)
	if _, err := a.Allocate(&v); err != nil {
		t.Fatalf("alloc: %v", err)
	}
	a.Release(v)
	if a.InUse(v) {
		t.Errorf("InUse after Release")
	}
	got, err := a.Allocate(&v)
	if err != nil || got != v {
		t.Errorf("reuse after release: got %#x err=%v", got, err)
	}
}

func TestAllocator_AutoExhaustion(t *testing.T) {
	loc := makeClassic48(t)
	loc.FunctionAutoStart = 0
	loc.FunctionAutoEnd = 1
	a := NewBitmapAllocator(&loc)
	if _, err := a.Allocate(nil); err != nil {
		t.Fatalf("alloc 1: %v", err)
	}
	if _, err := a.Allocate(nil); err != nil {
		t.Fatalf("alloc 2: %v", err)
	}
	if _, err := a.Allocate(nil); !errors.Is(err, ErrPoolExhausted) {
		t.Errorf("alloc 3: got %v, want ErrPoolExhausted", err)
	}
}

func TestAllocator_USIDZeroReserved(t *testing.T) {
	loc := makeUSID48(t)
	loc.FunctionAutoStart = 0
	loc.FunctionAutoEnd = 1
	a := NewBitmapAllocator(&loc)

	zero := uint32(0)
	if _, err := a.Allocate(&zero); !errors.Is(err, ErrFunctionReserved) {
		t.Errorf("manual zero: got %v, want ErrFunctionReserved", err)
	}
	got, err := a.Allocate(nil)
	if err != nil || got != 1 {
		t.Errorf("auto: got (%d, %v), want (1, nil)", got, err)
	}
	if _, err := a.Allocate(nil); !errors.Is(err, ErrPoolExhausted) {
		t.Errorf("auto exhausted: got %v, want ErrPoolExhausted", err)
	}
}

func TestAllocator_ClassicZeroUnchanged(t *testing.T) {
	loc := makeClassic48(t)
	loc.FunctionAutoStart = 0
	loc.FunctionAutoEnd = 0
	a := NewBitmapAllocator(&loc)
	if got, err := a.Allocate(nil); err != nil || got != 0 {
		t.Errorf("classic auto zero: got (%d, %v), want (0, nil)", got, err)
	}
}

func TestAllocator_ReleaseUnallocatedIsNoOp(t *testing.T) {
	loc := makeClassic48(t)
	a := NewBitmapAllocator(&loc)
	a.Release(0x55) // never allocated; must not panic
	if a.InUse(0x55) {
		t.Errorf("InUse after spurious release")
	}
}

func TestAllocator_ManualOutsideFunctionLenRejected(t *testing.T) {
	loc := makeClassic48(t)
	a := NewBitmapAllocator(&loc)
	tooBig := uint32(0x10000) // function_len=16
	if _, err := a.Allocate(&tooBig); !errors.Is(err, ErrFunctionOutsideAutoRange) {
		t.Errorf("oversize manual: got %v, want ErrFunctionOutsideAutoRange", err)
	}
}

// TestAllocator_SingleSlotExhaustion pins the edge case where the auto
// range has exactly one slot. The word-scan path must succeed once and
// fail the second time without an infinite loop.
func TestAllocator_SingleSlotExhaustion(t *testing.T) {
	loc := makeClassic48(t)
	loc.FunctionAutoStart = 0x80
	loc.FunctionAutoEnd = 0x80
	a := NewBitmapAllocator(&loc)
	got, err := a.Allocate(nil)
	if err != nil {
		t.Fatalf("first alloc: %v", err)
	}
	if got != 0x80 {
		t.Errorf("first alloc: got %#x, want 0x80", got)
	}
	if _, err := a.Allocate(nil); !errors.Is(err, ErrPoolExhausted) {
		t.Errorf("second alloc: got %v, want ErrPoolExhausted", err)
	}
}

// TestAllocator_WordBoundaryWalk verifies the word-scan optimization walks
// across uint64 word boundaries correctly: fill the entire first word,
// then auto-allocate -- the result must land in the next word, not loop
// forever on the busy one.
func TestAllocator_WordBoundaryWalk(t *testing.T) {
	loc := makeClassic48(t)
	loc.FunctionAutoStart = 0
	loc.FunctionAutoEnd = 200
	a := NewBitmapAllocator(&loc)
	// Pre-allocate manually so positions 0..63 are taken.
	for i := range uint32(64) {
		v := i
		if _, err := a.Allocate(&v); err != nil {
			t.Fatalf("pre-alloc %d: %v", i, err)
		}
	}
	got, err := a.Allocate(nil)
	if err != nil {
		t.Fatalf("auto after word fill: %v", err)
	}
	if got != 64 {
		t.Errorf("auto after word fill: got %d, want 64", got)
	}
}

// A release does not move the cursor back: the next auto allocation is the
// next free function above the cursor, not the one just freed. Routes peers
// have not withdrawn yet may still name the freed SID.
func TestAllocator_ReleaseDoesNotRewind(t *testing.T) {
	loc := makeClassic48(t)
	a := NewBitmapAllocator(&loc)
	first, _ := a.Allocate(nil)
	second, _ := a.Allocate(nil)
	a.Release(first)
	got, err := a.Allocate(nil)
	if err != nil || got == first || got != second+1 {
		t.Fatalf("after releasing %#x: got %#x err=%v, want %#x", first, got, err, second+1)
	}
}

// Past the end of the auto range the cursor wraps, and a function released
// earlier is handed out again only once every other free function has been.
// The release happens with the cursor above it, so a rewinding allocator
// would hand it out next.
func TestAllocator_ReleasedComesBackAfterWrap(t *testing.T) {
	loc := makeClassic48(t)
	loc.FunctionAutoStart, loc.FunctionAutoEnd = 0x10, 0x13
	a := NewBitmapAllocator(&loc)
	for i := 0; i < 3; i++ { // 0x10-0x12; the cursor is at 0x13
		if _, err := a.Allocate(nil); err != nil {
			t.Fatalf("fill %d: %v", i, err)
		}
	}
	a.Release(0x11)
	for _, want := range []uint32{0x13, 0x11} {
		if got, err := a.Allocate(nil); err != nil || got != want {
			t.Fatalf("got %#x err=%v, want %#x", got, err, want)
		}
	}
}

// A function taken explicitly (as the start-time marking of installed SIDs
// does) is not passed by the cursor; when it is released, the cursor moves
// past it, so it is not the next auto allocation either.
func TestAllocator_ReleasedAheadOfTheCursorIsPassed(t *testing.T) {
	loc := makeClassic48(t)
	a := NewBitmapAllocator(&loc)
	fn := loc.FunctionAutoStart
	if _, err := a.Allocate(&fn); err != nil {
		t.Fatal(err)
	}
	a.Release(fn)
	if got, err := a.Allocate(nil); err != nil || got == fn {
		t.Fatalf("after releasing %#x taken explicitly: got %#x err=%v", fn, got, err)
	}
}

func TestNewFunctionAllocator_SelectsSparseForWideFunction(t *testing.T) {
	f3216 := makeUSID48(t)
	if _, ok := NewFunctionAllocator(&f3216).(*bitmapAllocator); !ok {
		t.Errorf("F3216 (16-bit) should select bitmapAllocator")
	}
	f3232 := makeUSIDF3232(t)
	if _, ok := NewFunctionAllocator(&f3232).(*sparseAllocator); !ok {
		t.Errorf("F3232 (32-bit) should select sparseAllocator")
	}
}

func TestSparseAllocator_LifecycleAndBounds(t *testing.T) {
	loc := makeUSIDF3232(t)
	loc.FunctionAutoStart = 0
	loc.FunctionAutoEnd = 3
	a := NewSparseAllocator(&loc)

	// CSID 0 is reserved for NEXT-C-SID.
	zero := uint32(0)
	if _, err := a.Allocate(&zero); !errors.Is(err, ErrFunctionReserved) {
		t.Fatalf("manual zero: got %v, want ErrFunctionReserved", err)
	}
	for _, want := range []uint32{1, 2, 3} {
		got, err := a.Allocate(nil)
		if err != nil || got != want {
			t.Fatalf("auto: got (%d, %v), want (%d, nil)", got, err, want)
		}
	}
	if _, err := a.Allocate(nil); !errors.Is(err, ErrPoolExhausted) {
		t.Fatalf("exhausted: got %v, want ErrPoolExhausted", err)
	}

	// Release does not rewind until wrap; high 32-bit manual pin works.
	a.Release(2)
	if a.InUse(2) {
		t.Fatal("InUse(2) should be false after Release")
	}
	if got, err := a.Allocate(nil); err != nil || got != 2 {
		t.Fatalf("wrap reuse: got (%d, %v), want (2, nil)", got, err)
	}
	high := uint32(0xFFFF_FFFF)
	if got, err := a.Allocate(&high); err != nil || got != high {
		t.Fatalf("high manual pin: got (%#x, %v), want (%#x, nil)", got, err, high)
	}
	if _, err := a.Allocate(&high); !errors.Is(err, ErrFunctionInUse) {
		t.Fatalf("duplicate manual pin: got %v, want ErrFunctionInUse", err)
	}
	a.Release(high)
	if a.InUse(high) {
		t.Fatal("InUse(high) should be false after Release")
	}
}

func TestSparseAllocator_MaxUint32AutoEndNoOverflow(t *testing.T) {
	loc := makeUSIDF3232(t)
	loc.FunctionAutoStart = 0xFFFF_FFFE
	loc.FunctionAutoEnd = 0xFFFF_FFFF
	a := NewSparseAllocator(&loc)

	for _, want := range []uint32{0xFFFF_FFFE, 0xFFFF_FFFF} {
		got, err := a.Allocate(nil)
		if err != nil || got != want {
			t.Fatalf("auto at uint32 ceiling: got (%#x, %v), want (%#x, nil)", got, err, want)
		}
	}
	if _, err := a.Allocate(nil); !errors.Is(err, ErrPoolExhausted) {
		t.Fatalf("exhausted at uint32 ceiling: got %v, want ErrPoolExhausted", err)
	}
}

func TestSparseAllocator_ReleaseDoesNotRewind(t *testing.T) {
	loc := makeUSIDF3232(t)
	loc.FunctionAutoStart = 0x100
	loc.FunctionAutoEnd = 0x103
	a := NewSparseAllocator(&loc)
	first, _ := a.Allocate(nil)
	second, _ := a.Allocate(nil)
	a.Release(first)
	got, err := a.Allocate(nil)
	if err != nil || got != second+1 {
		t.Fatalf("after releasing %#x: got %#x err=%v, want %#x", first, got, err, second+1)
	}
}

func TestManager_F3232UsesSparseAllocator(t *testing.T) {
	mgr := NewManager()
	loc := makeUSIDF3232(t)
	if err := mgr.Add(&loc); err != nil {
		t.Fatalf("Add F3232: %v", err)
	}
	sid, b, err := mgr.AllocateSID(loc.Name, nil)
	if err != nil {
		t.Fatalf("AllocateSID: %v", err)
	}
	if b.Function != 1 || sid.String() != "fc00:0:1:1:0:1::" {
		t.Fatalf("got sid=%s fn=%d, want fc00:0:1:1:0:1:: fn=1", sid, b.Function)
	}
	mgr.ReleaseSID(sid)
}

func BenchmarkSparseAllocator10k(b *testing.B) {
	loc := Locator{
		Name:     "BENCH_F3232",
		BlockLen: 32, NodeLen: 32, FunctionLen: 32, ArgumentLen: 0,
		Behavior:          BehaviorNextCSID,
		FunctionAutoStart: 1,
		FunctionAutoEnd:   0xFFFF_FFFE,
	}
	b.ReportAllocs()
	for b.Loop() {
		a := NewSparseAllocator(&loc)
		for range 10_000 {
			if _, err := a.Allocate(nil); err != nil {
				b.Fatalf("Allocate: %v", err)
			}
		}
	}
}
