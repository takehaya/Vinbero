package cplane

import (
	"fmt"
	"reflect"
	"sync"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
)

const (
	// costStringSlack is what a decoded string or bytes value costs beyond
	// its wire bytes: its allocation rounded up to a size class.
	costStringSlack = 16
	// costMaxDepth bounds how deep the walk follows nested messages.
	costMaxDepth = 32
	// countedFields is how many field numbers a message's repeated fields
	// are counted for; a list above it is charged as the largest growth.
	countedFields = 32
	// maxGrowth is the most a slice grown one append at a time allocates
	// over its life, per element of its final length.
	maxGrowth = 5
)

// chunkCost is what decoding the chunk allocates: its wire bytes, plus the
// struct of every message in it at any depth, the slack of every string
// and bytes value, and the arrays every repeated field allocates as it
// grows to its length. It reads the wire format without decoding, so a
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
	cost := len(raw) + structSize(md)
	var lists [countedFields]int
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
			continue // kept as unknown bytes, counted as wire bytes
		}
		c, elements, err := fieldCost(fd, typ, value, depth)
		if err != nil {
			return 0, err
		}
		cost += c
		if !fd.IsList() {
			continue
		}
		if typ == protowire.BytesType && fd.Kind() != protoreflect.MessageKind && fd.Kind() != protoreflect.GroupKind &&
			fd.Kind() != protoreflect.StringKind && fd.Kind() != protoreflect.BytesKind {
			// Packed scalars are counted first and allocated once.
			cost += roundClass(elements * elementSize(fd))
			continue
		}
		if int(num) < countedFields {
			lists[num] += elements
		} else {
			cost += elements * maxGrowth * elementSize(fd)
		}
	}
	for num, k := range lists {
		if k > 0 {
			cost += growthCost(k, elementSize(md.Fields().ByNumber(protowire.Number(num))))
		}
	}
	return cost, nil
}

// fieldCost is what one occurrence of field fd on the wire costs beyond
// its wire bytes and the slice of a repeated field, and how many elements
// it adds to that slice.
func fieldCost(fd protoreflect.FieldDescriptor, typ protowire.Type, value []byte, depth int) (int, int, error) {
	switch fd.Kind() {
	case protoreflect.MessageKind, protoreflect.GroupKind:
		if typ != protowire.BytesType {
			return 0, 1, nil // refused by the decoder
		}
		inner, n := protowire.ConsumeBytes(value)
		if n < 0 {
			return 0, 0, protowire.ParseError(n)
		}
		c, err := messageCost(inner, fd.Message(), depth+1)
		return c, 1, err
	case protoreflect.StringKind, protoreflect.BytesKind:
		return costStringSlack, 1, nil
	}
	if fd.IsList() && typ == protowire.BytesType {
		inner, n := protowire.ConsumeBytes(value)
		if n < 0 {
			return 0, 0, protowire.ParseError(n)
		}
		return 0, packedCount(fd.Kind(), inner), nil
	}
	return 0, 1, nil
}

// elementSize is the size of one element of the slice of repeated field
// fd: a pointer for a message, a header for a string, at most a word for a
// scalar.
func elementSize(fd protoreflect.FieldDescriptor) int {
	switch fd.Kind() {
	case protoreflect.MessageKind, protoreflect.GroupKind:
		return 8
	case protoreflect.StringKind, protoreflect.BytesKind:
		return 16
	}
	return 8
}

// growthCost is what a slice of k elements of size bytes allocates when
// it is grown one append at a time: every array it outgrows and the last.
func growthCost(k, size int) int {
	total := 0
	for c := 0; c < k; {
		switch {
		case c == 0:
			c = 1
		case c < 256:
			c *= 2
		default:
			c += (c + 3*256) / 4
		}
		total += roundClass(c * size)
	}
	return total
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

// roundClass rounds an allocation up to at least the allocator's size
// class: 16 bytes up to 256, 64 above it, 8 KiB pages above 32 KiB.
func roundClass(n int) int {
	switch {
	case n <= 256:
		return (n + 15) &^ 15
	case n <= 32<<10:
		return (n + 63) &^ 63
	}
	return (n + 8191) &^ 8191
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
			size = roundClass(int(t.Elem().Size()))
		}
	}
	structSizes.Store(md.FullName(), size)
	return size
}
