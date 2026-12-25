package cplane

import (
	"fmt"
	"reflect"
	"sort"
	"sync"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
)

const (
	// costMaxDepth bounds how deep the walk follows nested messages.
	costMaxDepth = 32
	// countedFields is how many field numbers a message's repeated fields
	// are counted for. No message a chunk carries has a field above it;
	// a list above it is charged as the largest growth of each element.
	countedFields = 32
	// maxGrowth is the most a slice grown one append at a time allocates
	// over its life, per element of its final length.
	maxGrowth = 6
)

// chunkCost is what decoding the chunk allocates: its wire bytes, plus the
// struct of every message in it at any depth, the allocation of every
// string and bytes value, and the arrays every repeated field allocates as
// it grows to its length. It reads the wire format without decoding, so a
// chunk is measured before the host allocates anything for it.
//
// The wire bytes alone bound nothing: an empty element is two bytes on the
// wire and a struct of a hundred bytes or more once decoded, so a chunk of
// empty entries the buffer limit admits makes the host allocate for
// millions of them.
func chunkCost(raw []byte) (int, error) {
	md := (&v1.PluginApplyChunk{}).ProtoReflect().Descriptor()
	cost, err := messageCost(raw, md, 0)
	if err != nil {
		return 0, fmt.Errorf("decode chunk: %w", err)
	}
	return cost, nil
}

func messageCost(raw []byte, md protoreflect.MessageDescriptor, depth int) (int, error) {
	if depth > costMaxDepth {
		return 0, fmt.Errorf("message nested deeper than %d", costMaxDepth)
	}
	cost := structSize(md)
	if depth == 0 {
		// The wire bytes once, which stand for the string and bytes
		// values the decoder copies out of them.
		cost += len(raw)
	}
	// lists holds the length and capacity of each repeated field's slice
	// as the decoder grows it, and unknown the unknown fields it keeps.
	var lists [countedFields]struct{ n, c int }
	unknown := 0
	for len(raw) > 0 {
		num, typ, n := protowire.ConsumeTag(raw)
		if n < 0 {
			return 0, protowire.ParseError(n)
		}
		m := protowire.ConsumeFieldValue(num, typ, raw[n:])
		if m < 0 {
			return 0, protowire.ParseError(m)
		}
		value := raw[n : n+m]
		raw = raw[n+m:]
		fd := md.Fields().ByNumber(num)
		if fd == nil {
			// Appended to the message's unknown bytes, which grow as a
			// slice does.
			unknown += n + m
			continue
		}
		c, elements, err := fieldCost(fd, typ, value, depth)
		if err != nil {
			return 0, err
		}
		cost += c
		if !fd.IsList() {
			continue
		}
		size, scan := elementSize(fd)
		if int(num) >= countedFields {
			cost += elements * maxGrowth * size
			continue
		}
		l := &lists[num]
		if isPacked(fd, typ) {
			// Each packed record reallocates the slice to exactly its new
			// length (make, not append), copying what it held: records of
			// one value each cost the square of their number.
			alloc, _ := allocSize((l.n+elements)*size, scan)
			cost += alloc
			l.n += elements
			l.c = l.n
			continue
		}
		if l.n+1 > l.c {
			alloc, usable := allocSize(nextCap(l.n+1, l.c)*size, scan)
			cost += alloc
			l.c = usable / size
		}
		l.n++
	}
	if unknown > 0 {
		cost += growthCost(unknown, 1, false)
	}
	return cost, nil
}

// isPacked reports whether a field occurrence is a packed record of
// scalars.
func isPacked(fd protoreflect.FieldDescriptor, typ protowire.Type) bool {
	switch fd.Kind() {
	case protoreflect.MessageKind, protoreflect.GroupKind, protoreflect.StringKind, protoreflect.BytesKind:
		return false
	}
	return typ == protowire.BytesType
}

// fieldCost is what one occurrence of field fd on the wire costs beyond
// its wire bytes and the slice of a repeated field, and how many elements
// it adds to that slice.
func fieldCost(fd protoreflect.FieldDescriptor, typ protowire.Type, value []byte, depth int) (int, int, error) {
	kind := fd.Kind()
	if typ != protowire.BytesType {
		return 0, 1, nil // a scalar, or a wire type the decoder refuses
	}
	inner, n := protowire.ConsumeBytes(value)
	if n < 0 {
		return 0, 0, protowire.ParseError(n)
	}
	switch kind {
	case protoreflect.MessageKind, protoreflect.GroupKind:
		c, err := messageCost(inner, fd.Message(), depth+1)
		return c, 1, err
	case protoreflect.StringKind, protoreflect.BytesKind:
		// The value's own allocation, past the wire bytes counted already.
		alloc, _ := allocSize(len(inner), false)
		return alloc - len(inner), 1, nil
	}
	return 0, packedCount(kind, inner), nil
}

// elementSize is the size of one element of the slice of repeated field
// fd, and whether the slice holds pointers: a pointer for a message, a
// header for a string or bytes, at most a word for a scalar.
func elementSize(fd protoreflect.FieldDescriptor) (int, bool) {
	switch fd.Kind() {
	case protoreflect.MessageKind, protoreflect.GroupKind:
		return 8, true
	case protoreflect.StringKind:
		return 16, true
	case protoreflect.BytesKind:
		return 24, true
	}
	return 8, false
}

// growthCost is what a slice of k elements of size bytes allocates when
// it is grown one append at a time: every array it outgrows and the last,
// as the runtime grows and rounds it.
func growthCost(k, size int, scan bool) int {
	total := 0
	for c := 0; c < k; {
		alloc, usable := allocSize(nextCap(c+1, c)*size, scan)
		total += alloc
		c = usable / size
	}
	return total
}

// nextCap is the capacity append grows a slice of capacity old to when it
// needs newLen (runtime.nextslicecap).
func nextCap(newLen, old int) int {
	if newLen > 2*old {
		return newLen
	}
	if old < 256 {
		return 2 * old
	}
	c := old
	for c < newLen {
		c += (c + 3*256) >> 2
	}
	return c
}

// sizeClasses are the allocator's small object sizes (runtime.class_to_size).
var sizeClasses = [...]int{8, 16, 24, 32, 48, 64, 80, 96, 112, 128, 144, 160, 176, 192, 208, 224, 240, 256,
	288, 320, 352, 384, 416, 448, 480, 512, 576, 640, 704, 768, 896, 1024, 1152, 1280, 1408, 1536, 1792,
	2048, 2304, 2688, 3072, 3200, 3456, 4096, 4864, 5376, 6144, 6528, 6784, 6912, 8192, 9472, 9728, 10240,
	10880, 12288, 13568, 14336, 16384, 18432, 19072, 20480, 21760, 24576, 27264, 28672, 32768}

// allocSize is what the allocator takes for an object of n bytes, and how
// many of them the object may use (runtime.roundupsize): a small object is
// rounded up to its size class, after a header of 8 bytes when it holds
// pointers and is larger than 512 bytes; a large one to whole pages.
func allocSize(n int, scan bool) (alloc, usable int) {
	if n <= 0 {
		return 0, 0
	}
	req := n
	if scan && n > 512 {
		req += 8
	}
	if req <= sizeClasses[len(sizeClasses)-1] {
		class := sizeClasses[sort.SearchInts(sizeClasses[:], req)]
		return class, class - (req - n)
	}
	pages := (n + 8191) &^ 8191
	return pages, pages
}

// packedCount is how many values a packed repeated scalar holds: one per
// byte that ends a varint, or the bytes over the fixed width.
func packedCount(kind protoreflect.Kind, packed []byte) int {
	switch kind {
	case protoreflect.Fixed32Kind, protoreflect.Sfixed32Kind, protoreflect.FloatKind:
		return len(packed) / 4
	case protoreflect.Fixed64Kind, protoreflect.Sfixed64Kind, protoreflect.DoubleKind:
		return len(packed) / 8
	}
	n := 0
	for _, b := range packed {
		if b < 0x80 {
			n++
		}
	}
	return n
}

var structSizes sync.Map // protoreflect.FullName -> int

// structSize is the allocation of the generated struct of md.
func structSize(md protoreflect.MessageDescriptor) int {
	if v, ok := structSizes.Load(md.FullName()); ok {
		return v.(int)
	}
	size := 256
	if mt, err := protoregistry.GlobalTypes.FindMessageByName(md.FullName()); err == nil {
		if t := reflect.TypeOf(mt.Zero().Interface()); t.Kind() == reflect.Pointer {
			size, _ = allocSize(int(t.Elem().Size()), true)
		}
	}
	structSizes.Store(md.FullName(), size)
	return size
}
