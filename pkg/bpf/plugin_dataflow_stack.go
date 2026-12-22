package bpf

import (
	"cmp"
	"encoding/binary"
	"slices"
)

// stackPlace is a place in the stack frame of a function: off is relative to
// the frame's R10. The function has one frame at a time as far as pointers into
// it go (passFrames).
type stackPlace struct {
	frame, off int
}

// slot returns the stack slot that the byte at the place plus off is in, and
// whether that byte is its first. ok is false when it is not in the frame.
func (p stackPlace) slot(off int16) (slot int, aligned, ok bool) {
	at := p.off + int(off) + 8*flowStackSlots
	if at < 0 || at >= 8*flowStackSlots {
		return 0, false, false
	}
	return at / 8, at%8 == 0, true
}

// stackSet is a set of places a pointer may point to. Equal sets have equal
// numbers within one analysis, so that origins can be compared.
type stackSet int32

const (
	noStack  stackSet = iota // not a stack pointer
	anyStack                 // anywhere in any frame
)

const (
	// maxStackPlaces is how many places a set tells apart. A pointer that
	// may point to more, such as one a loop moves, becomes anyStack.
	maxStackPlaces = 16
	// maxStackSets bounds the memory a crafted program can make the
	// analysis spend on sets.
	maxStackSets = 1 << 14
	// stackSetWork is what numbering a set costs, in steps.
	stackSetWork = 64
)

// stackSets numbers the sets of one analysis.
type stackSets struct {
	sets [][]stackPlace // sorted, without duplicates
	ids  map[string]stackSet
	work int // counts towards maxFlowSteps
}

func newStackSets() *stackSets {
	return &stackSets{sets: make([][]stackPlace, anyStack+1), ids: make(map[string]stackSet)}
}

// of returns the number of the set of places, which it takes over.
func (s *stackSets) of(places []stackPlace) stackSet {
	s.work += stackSetWork
	slices.SortFunc(places, func(a, b stackPlace) int {
		return cmp.Or(cmp.Compare(a.frame, b.frame), cmp.Compare(a.off, b.off))
	})
	places = slices.Compact(places)
	switch {
	case len(places) == 0:
		return noStack
	case len(places) > maxStackPlaces:
		return anyStack
	}
	var key []byte
	for _, p := range places {
		key = binary.AppendVarint(key, int64(p.frame))
		key = binary.AppendVarint(key, int64(p.off))
	}
	if id, ok := s.ids[string(key)]; ok {
		return id
	}
	if len(s.sets) == maxStackSets {
		return anyStack
	}
	id := stackSet(len(s.sets))
	s.sets = append(s.sets, places)
	s.ids[string(key)] = id
	return id
}

// places lists the set. known is false when it can be any place.
func (s *stackSets) places(set stackSet) (places []stackPlace, known bool) {
	return s.sets[set], set != anyStack
}

func (s *stackSets) union(a, b stackSet) stackSet {
	switch {
	case a == b || b == noStack:
		return a
	case a == noStack:
		return b
	case a == anyStack || b == anyStack:
		return anyStack
	}
	return s.of(slices.Concat(s.sets[a], s.sets[b]))
}

// shift moves every place of the set by delta bytes. A pointer that leaves its
// frame can come back, but is no longer followed.
func (s *stackSets) shift(set stackSet, delta int64) stackSet {
	if set == noStack || set == anyStack || delta == 0 {
		return set
	}
	moved := slices.Clone(s.sets[set])
	for i := range moved {
		at := int64(moved[i].off) + delta
		if at > 0 || at < -8*flowStackSlots {
			return anyStack
		}
		moved[i].off = int(at)
	}
	return s.of(moved)
}

// blur is shift by an amount that is not known.
func (s *stackSets) blur(set stackSet) stackSet {
	if set == noStack {
		return noStack
	}
	return anyStack
}
