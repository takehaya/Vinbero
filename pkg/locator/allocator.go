package locator

import (
	"container/list"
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
	// (manual mode), also when it was freed a moment ago. When requested
	// is nil it auto-picks a free value inside [FunctionAutoStart,
	// FunctionAutoEnd] in the order described at recentFreedCap.
	Allocate(requested *uint32) (uint32, error)

	// Release returns function to the free pool. Releasing a value that
	// was never allocated is a silent no-op so callers can use Release
	// to roll back a partial Create without first checking state. The
	// cursor of automatic allocation does not move.
	Release(function uint32)

	// InUse reports whether function is currently allocated.
	InUse(function uint32) bool
}

var (
	_ FunctionAllocator = (*bitmapAllocator)(nil)
	_ FunctionAllocator = (*sparseAllocator)(nil)
)

// recentFreedCap is how many of the latest releases of the auto range an
// allocator remembers in order.
//
// A released SID can still be named by routes peers have not withdrawn yet;
// handing its function to the next automatic allocation would deliver that
// traffic to whatever SID gets it. So automatic allocation goes round the
// auto range in laps of a cursor, and a release does not move the cursor:
//
//   - A function freed in the current lap is skipped until the cursor wraps
//     past FunctionAutoEnd. A function freed behind the cursor is skipped
//     because the cursor does not go back before the wrap; one freed ahead of
//     it is kept in a set the scan skips, and leaves the set when the cursor
//     passes it.
//   - A function among the latest recentFreedCap freed is skipped in every
//     lap, so one freed just before a wrap is not handed out right after it.
//   - When the scan finds nothing up to FunctionAutoEnd, the lap ends there:
//     the cursor wraps and the scan goes on from FunctionAutoStart. If every
//     free function is among the latest freed, the allocation takes the one
//     of them freed longest ago instead of failing.
//
// The memory this takes is bounded by recentFreedCap and by the functions
// in use ahead of the cursor, not by how many SIDs come and go.
const recentFreedCap = 4096

// recentFreed holds the latest released functions of the auto range that
// are still free, freed longest ago first, at most recentFreedCap of them.
// When bits is not nil, it mirrors the set as a bitmap so a word-wise scan
// can skip its members.
type recentFreed struct {
	order *list.List // of uint32
	elems map[uint32]*list.Element
	bits  []uint64
}

func newRecentFreed(bitmapWords int) recentFreed {
	r := recentFreed{order: list.New(), elems: make(map[uint32]*list.Element)}
	if bitmapWords > 0 {
		r.bits = make([]uint64, bitmapWords)
	}
	return r
}

func (r *recentFreed) contains(f uint32) bool {
	_, ok := r.elems[f]
	return ok
}

// add records f as the latest release, dropping the oldest one when full.
func (r *recentFreed) add(f uint32) {
	r.remove(f)
	if r.order.Len() >= recentFreedCap {
		r.remove(r.order.Front().Value.(uint32))
	}
	r.elems[f] = r.order.PushBack(f)
	if r.bits != nil {
		r.bits[f/64] |= uint64(1) << (f % 64)
	}
}

func (r *recentFreed) remove(f uint32) {
	e, ok := r.elems[f]
	if !ok {
		return
	}
	r.order.Remove(e)
	delete(r.elems, f)
	if r.bits != nil {
		r.bits[f/64] &^= uint64(1) << (f % 64)
	}
}

// takeOldest removes and returns the function freed longest ago.
func (r *recentFreed) takeOldest() (uint32, bool) {
	if r.order == nil {
		return 0, false
	}
	e := r.order.Front()
	if e == nil {
		return 0, false
	}
	f := e.Value.(uint32)
	r.remove(f)
	return f, true
}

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
	skipBusy    func(uint32) uint64
	mu          sync.Mutex
	bits        []uint64 // bit i set => function i in use
	max         uint32   // inclusive upper bound on storable function
	autoStart   uint32
	autoEnd     uint32
	autoNext    uint32 // the cursor: the next auto search starts here; only an automatic allocation moves it
	reserveZero bool   // uSID reserves CSID 0 as the container terminator
	// ahead: bit i set => function i was freed in this lap ahead of the
	// cursor, which has not passed it yet. recent: see recentFreedCap. Both
	// are made at the first release in the auto range.
	ahead  []uint64
	recent recentFreed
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
		reserveZero: loc.reservesZeroFunction(),
	}
}

func (a *bitmapAllocator) Allocate(requested *uint32) (uint32, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if requested != nil {
		f := *requested
		if a.reserveZero && f == 0 {
			return 0, fmt.Errorf("%w: C-SID 0 is the container terminator", ErrFunctionReserved)
		}
		if f > a.max {
			return 0, fmt.Errorf("%w: %d > %d", ErrFunctionOutsideAutoRange, f, a.max)
		}
		if a.isSetLocked(f) {
			return 0, fmt.Errorf("%w: function=%d", ErrFunctionInUse, f)
		}
		a.forgetFreedLocked(f)
		a.setLocked(f)
		return f, nil
	}
	// Auto: scan [autoNext, autoEnd] using bits.TrailingZeros64 to skip 64
	// slots per word. A near-full pool (FunctionLen=24, 99% occupied) walks
	// ~256K words instead of ~16M bits.
	if cand, ok := findAvailable(a.autoFindLocked, a.skipBusy, a.autoNext, a.autoEnd); ok {
		a.takeAutoLocked(cand)
		return cand, nil
	}
	// The lap ends here: what was freed ahead of the cursor is no longer
	// skipped, and the scan goes on from the start.
	if a.ahead != nil {
		clearBitRange(a.ahead, a.autoNext, a.autoEnd)
	}
	a.autoNext = a.autoStart
	if cand, ok := findAvailable(a.autoFindLocked, a.skipBusy, a.autoStart, a.autoEnd); ok {
		a.takeAutoLocked(cand)
		return cand, nil
	}
	if cand, ok := a.recent.takeOldest(); ok {
		a.setLocked(cand)
		return cand, nil
	}
	return 0, ErrPoolExhausted
}

// findAvailable intersects the allocator cursor's free slots with the
// installed prefix index. skipBusy advances past a whole occupied range.
func findAvailable(find func(uint32, uint32) (uint32, bool), skipBusy func(uint32) uint64, from, to uint32) (uint32, bool) {
	for {
		if skipBusy != nil {
			next := skipBusy(from)
			if next > uint64(to) {
				return 0, false
			}
			if next > uint64(from) {
				from = uint32(next)
				continue
			}
		}
		fn, ok := find(from, to)
		if !ok || skipBusy == nil || fn == from {
			return fn, ok
		}
		next := skipBusy(fn)
		if next == uint64(fn) {
			return fn, true
		}
		if next > uint64(to) {
			return 0, false
		}
		from = uint32(next)
	}
}

// autoFindLocked returns the lowest function in [from, to] (inclusive) that
// is free, was not freed ahead of the cursor in this lap and is not among
// the latest freed, or ok=false if there is none. Word-aligned for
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
		if a.ahead != nil {
			free &^= a.ahead[w] | a.recent.bits[w]
		}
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

// takeAutoLocked takes cand, found by a scan from the cursor, and moves the
// cursor past it. The functions the scan passed are behind the cursor now,
// so they leave the ahead set. Past autoEnd the cursor wraps, which ends
// the lap.
func (a *bitmapAllocator) takeAutoLocked(cand uint32) {
	a.setLocked(cand)
	if a.ahead != nil && cand > a.autoNext {
		clearBitRange(a.ahead, a.autoNext, cand-1)
	}
	if cand == a.autoEnd {
		a.autoNext = a.autoStart
	} else {
		a.autoNext = cand + 1
	}
}

// clearBitRange clears bits [from, to] (inclusive) of b.
func clearBitRange(b []uint64, from, to uint32) {
	for w := from / 64; w <= to/64; w++ {
		mask := ^uint64(0)
		if w == from/64 {
			mask &^= (uint64(1) << (from % 64)) - 1
		}
		if w == to/64 && to%64 < 63 {
			mask &= (uint64(1) << (to%64 + 1)) - 1
		}
		b[w] &^= mask
	}
}

func (a *bitmapAllocator) forgetFreedLocked(function uint32) {
	if a.ahead == nil {
		return
	}
	a.ahead[function/64] &^= uint64(1) << (function % 64)
	a.recent.remove(function)
}

func (a *bitmapAllocator) Release(function uint32) {
	a.release(function, true)
}

func (a *bitmapAllocator) release(function uint32, remember bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if function > a.max {
		return
	}
	if !a.isSetLocked(function) {
		return
	}
	a.clearLocked(function)
	if !remember || function < a.autoStart || function > a.autoEnd {
		return
	}
	if a.ahead == nil {
		a.ahead = make([]uint64, len(a.bits))
		a.recent = newRecentFreed(len(a.bits))
	}
	if function >= a.autoNext {
		a.ahead[function/64] |= uint64(1) << (function % 64)
	}
	a.recent.add(function)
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
	skipBusy    func(uint32) uint64
	mu          sync.Mutex
	used        map[uint32]struct{}
	max         uint32
	autoStart   uint32
	autoEnd     uint32
	autoNext    uint32
	reserveZero bool
	ahead       map[uint32]struct{} // freed in this lap ahead of the cursor, which has not passed it yet
	recent      recentFreed
}

// NewSparseAllocator returns a map-backed FunctionAllocator configured for loc.
func NewSparseAllocator(loc *Locator) FunctionAllocator {
	return &sparseAllocator{
		used:        make(map[uint32]struct{}),
		max:         loc.MaxFunction(),
		autoStart:   loc.FunctionAutoStart,
		autoEnd:     loc.FunctionAutoEnd,
		autoNext:    loc.FunctionAutoStart,
		reserveZero: loc.reservesZeroFunction(),
		ahead:       make(map[uint32]struct{}),
		recent:      newRecentFreed(0),
	}
}

func (a *sparseAllocator) Allocate(requested *uint32) (uint32, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if requested != nil {
		return a.allocateExplicitLocked(*requested)
	}
	// As in bitmapAllocator.Allocate.
	if cand, ok := findAvailable(a.autoFindLocked, a.skipBusy, a.autoNext, a.autoEnd); ok {
		a.takeAutoLocked(cand)
		return cand, nil
	}
	clear(a.ahead)
	a.autoNext = a.autoStart
	if cand, ok := findAvailable(a.autoFindLocked, a.skipBusy, a.autoStart, a.autoEnd); ok {
		a.takeAutoLocked(cand)
		return cand, nil
	}
	if cand, ok := a.recent.takeOldest(); ok {
		a.used[cand] = struct{}{}
		return cand, nil
	}
	return 0, ErrPoolExhausted
}

func (a *sparseAllocator) allocateExplicitLocked(f uint32) (uint32, error) {
	if a.reserveZero && f == 0 {
		return 0, fmt.Errorf("%w: C-SID 0 is the container terminator", ErrFunctionReserved)
	}
	if f > a.max {
		return 0, fmt.Errorf("%w: %d > %d", ErrFunctionOutsideAutoRange, f, a.max)
	}
	if _, ok := a.used[f]; ok {
		return 0, fmt.Errorf("%w: function=%d", ErrFunctionInUse, f)
	}
	delete(a.ahead, f)
	a.recent.remove(f)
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
		if a.skippedLocked(v) {
			continue
		}
		return v, true
	}
	return 0, false
}

func (a *sparseAllocator) skippedLocked(f uint32) bool {
	if _, ok := a.used[f]; ok {
		return true
	}
	if _, ok := a.ahead[f]; ok {
		return true
	}
	return a.recent.contains(f)
}

// takeAutoLocked is bitmapAllocator.takeAutoLocked. The ahead set is
// walked by member or by function, whichever is fewer, so the walk costs
// no more than the scan that found cand.
func (a *sparseAllocator) takeAutoLocked(cand uint32) {
	a.used[cand] = struct{}{}
	if n := cand - a.autoNext; n > 0 && len(a.ahead) > 0 {
		if uint64(len(a.ahead)) < uint64(n) {
			for f := range a.ahead {
				if f >= a.autoNext && f < cand {
					delete(a.ahead, f)
				}
			}
		} else {
			for f := a.autoNext; f < cand; f++ {
				delete(a.ahead, f)
			}
		}
	}
	if cand == a.autoEnd {
		a.autoNext = a.autoStart
	} else {
		a.autoNext = cand + 1
	}
}

func (a *sparseAllocator) Release(function uint32) {
	a.release(function, true)
}

func (a *sparseAllocator) release(function uint32, remember bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if function > a.max {
		return
	}
	if _, ok := a.used[function]; !ok {
		return
	}
	delete(a.used, function)
	if !remember || function < a.autoStart || function > a.autoEnd {
		return
	}
	if function >= a.autoNext {
		a.ahead[function] = struct{}{}
	}
	a.recent.add(function)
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
