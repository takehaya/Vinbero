package locator

import (
	"errors"
	"fmt"
	"math/bits"
	"sync"
)

// ErrFunctionInUse is returned when the caller manually requests a
// function value that another binding already holds.
var ErrFunctionInUse = errors.New("locator: function value already in use")

// ErrPoolExhausted is returned when auto-allocation cannot find a free
// slot inside [FunctionAutoStart, FunctionAutoEnd].
var ErrPoolExhausted = errors.New("locator: auto-allocation pool exhausted")

// ErrFunctionOutsideAutoRange is returned when a manual function value
// falls outside the locator's function bit width. Within-range values
// outside [FunctionAutoStart, FunctionAutoEnd] are permitted -- the
// auto-range only bounds auto-allocation.
var ErrFunctionOutsideAutoRange = errors.New("locator: function value outside function_len range")

// FunctionAllocator hands out unique function values for a single
// locator. Implementations must be safe for concurrent use.
type FunctionAllocator interface {
	// Allocate returns a free function. When requested is non-nil the
	// allocator validates that specific value is free and reserves it
	// (manual mode). When requested is nil it auto-picks the lowest
	// free value inside [FunctionAutoStart, FunctionAutoEnd].
	Allocate(requested *uint32) (uint32, error)

	// Release returns function to the free pool. Releasing a value that
	// was never allocated is a silent no-op so callers can use Release
	// to roll back a partial Create without first checking state.
	Release(function uint32)

	// InUse reports whether function is currently allocated.
	InUse(function uint32) bool
}

var (
	_ FunctionAllocator = (*bitmapAllocator)(nil)
	_ FunctionAllocator = (*sparseAllocator)(nil)
)

// NewFunctionAllocator selects bitmapAllocator for FunctionLen <= 24 and
// sparseAllocator for 24 < FunctionLen <= 32 (e.g. F3232) so wide function
// fields avoid multi-hundred-MiB bitmap allocations.
func NewFunctionAllocator(loc *Locator) FunctionAllocator {
	if loc.FunctionLen > maxBitmapFunctionLenBits {
		return NewSparseAllocator(loc)
	}
	return NewBitmapAllocator(loc)
}

// bitmapAllocator is the default FunctionAllocator: an in-memory bitmap
// sized by the locator's FunctionLen (clamped at 32 bits to keep memory
// usage finite -- a 16-bit function fits 8 KiB, a 24-bit function 2 MiB,
// a 32-bit function 512 MiB).
type bitmapAllocator struct {
	mu          sync.Mutex
	bits        []uint64 // bit i set => function i in use
	max         uint32   // inclusive upper bound on storable function
	autoStart   uint32
	autoEnd     uint32
	autoNext    uint32 // hint for the next auto search; rolls forward to avoid scanning from 0 every time
	reserveZero bool   // uSID reserves CSID 0 as the container terminator
}

// NewBitmapAllocator returns an allocator preconfigured for loc. The
// caller must have already passed loc through Locator.Validate (Manager.Add
// does so before reaching here); the constructor itself does not
// re-validate to avoid double-running the same checks on every Add.
func NewBitmapAllocator(loc *Locator) FunctionAllocator {
	max := loc.MaxFunction()
	words := (uint64(max) + 64) / 64 // round up so the highest bit fits
	return &bitmapAllocator{
		bits:        make([]uint64, words),
		max:         max,
		autoStart:   loc.FunctionAutoStart,
		autoEnd:     loc.FunctionAutoEnd,
		autoNext:    loc.FunctionAutoStart,
		reserveZero: loc.Behavior == BehaviorUSID,
	}
}

func (a *bitmapAllocator) Allocate(requested *uint32) (uint32, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if requested != nil {
		f := *requested
		if a.reserveZero && f == 0 {
			return 0, fmt.Errorf("%w: uSID CSID 0 is the container terminator", ErrFunctionReserved)
		}
		if f > a.max {
			return 0, fmt.Errorf("%w: %d > %d", ErrFunctionOutsideAutoRange, f, a.max)
		}
		if a.isSetLocked(f) {
			return 0, fmt.Errorf("%w: function=%d", ErrFunctionInUse, f)
		}
		a.setLocked(f)
		return f, nil
	}
	// Auto: scan [autoNext, autoEnd] then [autoStart, autoNext-1] using
	// bits.TrailingZeros64 to skip 64 slots per word. A near-full pool
	// (FunctionLen=24, 99% occupied) walks ~256K words instead of ~16M
	// bits.
	if cand, ok := a.autoFindLocked(a.autoNext, a.autoEnd); ok {
		a.setLocked(cand)
		a.advanceAutoNextLocked(cand)
		return cand, nil
	}
	if a.autoNext > a.autoStart {
		if cand, ok := a.autoFindLocked(a.autoStart, a.autoNext-1); ok {
			a.setLocked(cand)
			a.advanceAutoNextLocked(cand)
			return cand, nil
		}
	}
	return 0, ErrPoolExhausted
}

// autoFindLocked returns the lowest free function in [from, to] (inclusive),
// or ok=false if every slot in the range is allocated. Word-aligned for
// O(slots/64) on the worst case.
func (a *bitmapAllocator) autoFindLocked(from, to uint32) (uint32, bool) {
	if from > to {
		return 0, false
	}
	fromWord := from / 64
	fromBit := from % 64
	toWord := to / 64
	toBit := to % 64
	for w := fromWord; w <= toWord; w++ {
		free := ^a.bits[w]
		if a.reserveZero && w == 0 {
			free &^= 1
		}
		if w == fromWord && fromBit > 0 {
			free &^= (uint64(1) << fromBit) - 1
		}
		if w == toWord && toBit < 63 {
			free &= (uint64(1) << (toBit + 1)) - 1
		}
		if free == 0 {
			continue
		}
		bitOffset := uint32(bits.TrailingZeros64(free))
		return w*64 + bitOffset, true
	}
	return 0, false
}

func (a *bitmapAllocator) advanceAutoNextLocked(cand uint32) {
	if cand == a.autoEnd {
		a.autoNext = a.autoStart
	} else {
		a.autoNext = cand + 1
	}
}

func (a *bitmapAllocator) Release(function uint32) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if function > a.max {
		return
	}
	if !a.isSetLocked(function) {
		return
	}
	a.clearLocked(function)
	// A released SID can still be named by routes peers have not withdrawn
	// yet; handing it to the next allocation would deliver that traffic to
	// whatever SID gets it. So it comes back only after the cursor has
	// passed every other free function of the auto range: the cursor never
	// moves back to it, and when the cursor has not reached it yet (it was
	// taken explicitly, which does not move the cursor), the cursor moves
	// past it.
	if function >= a.autoNext && function <= a.autoEnd {
		a.advanceAutoNextLocked(function)
	}
}

func (a *bitmapAllocator) InUse(function uint32) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if function > a.max {
		return false
	}
	return a.isSetLocked(function)
}

func (a *bitmapAllocator) isSetLocked(function uint32) bool {
	word := function / 64
	bit := function % 64
	return a.bits[word]&(uint64(1)<<bit) != 0
}

func (a *bitmapAllocator) setLocked(function uint32) {
	word := function / 64
	bit := function % 64
	a.bits[word] |= uint64(1) << bit
}

func (a *bitmapAllocator) clearLocked(function uint32) {
	word := function / 64
	bit := function % 64
	a.bits[word] &^= uint64(1) << bit
}

type sparseAllocator struct {
	mu          sync.Mutex
	used        map[uint32]struct{}
	max         uint32
	autoStart   uint32
	autoEnd     uint32
	autoNext    uint32
	reserveZero bool
}

// NewSparseAllocator returns a map-backed FunctionAllocator configured for loc.
func NewSparseAllocator(loc *Locator) FunctionAllocator {
	return &sparseAllocator{
		used:        make(map[uint32]struct{}),
		max:         loc.MaxFunction(),
		autoStart:   loc.FunctionAutoStart,
		autoEnd:     loc.FunctionAutoEnd,
		autoNext:    loc.FunctionAutoStart,
		reserveZero: loc.Behavior == BehaviorNextCSID,
	}
}

func (a *sparseAllocator) Allocate(requested *uint32) (uint32, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if requested != nil {
		return a.allocateExplicitLocked(*requested)
	}
	if cand, ok := a.autoFindLocked(a.autoNext, a.autoEnd); ok {
		a.used[cand] = struct{}{}
		a.advanceAutoNextLocked(cand)
		return cand, nil
	}
	if a.autoNext > a.autoStart {
		if cand, ok := a.autoFindLocked(a.autoStart, a.autoNext-1); ok {
			a.used[cand] = struct{}{}
			a.advanceAutoNextLocked(cand)
			return cand, nil
		}
	}
	return 0, ErrPoolExhausted
}

func (a *sparseAllocator) allocateExplicitLocked(f uint32) (uint32, error) {
	if a.reserveZero && f == 0 {
		return 0, fmt.Errorf("%w: uSID CSID 0 is the container terminator", ErrFunctionReserved)
	}
	if f > a.max {
		return 0, fmt.Errorf("%w: %d > %d", ErrFunctionOutsideAutoRange, f, a.max)
	}
	if _, ok := a.used[f]; ok {
		return 0, fmt.Errorf("%w: function=%d", ErrFunctionInUse, f)
	}
	a.used[f] = struct{}{}
	return f, nil
}

func (a *sparseAllocator) autoFindLocked(from, to uint32) (uint32, bool) {
	if from > to {
		return 0, false
	}
	start := uint64(from)
	if a.reserveZero && start == 0 {
		start = 1
	}
	end := uint64(to)
	for cand := start; cand <= end; cand++ {
		v := uint32(cand)
		if _, ok := a.used[v]; !ok {
			return v, true
		}
	}
	return 0, false
}

func (a *sparseAllocator) advanceAutoNextLocked(cand uint32) {
	if cand == a.autoEnd {
		a.autoNext = a.autoStart
	} else {
		a.autoNext = cand + 1
	}
}

func (a *sparseAllocator) Release(function uint32) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if function > a.max {
		return
	}
	if _, ok := a.used[function]; !ok {
		return
	}
	delete(a.used, function)
	if function >= a.autoNext && function <= a.autoEnd {
		a.advanceAutoNextLocked(function)
	}
}

func (a *sparseAllocator) InUse(function uint32) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if function > a.max {
		return false
	}
	_, ok := a.used[function]
	return ok
}
