package plugin

import (
	"encoding/binary"
	"fmt"
	"reflect"
	"strings"
)

// Packed marks the Go mirror of a C struct declared __attribute__((packed)).
// Declare it as a blank field, `_ plugin.Packed`, or embed it, anywhere in
// the struct (or in a struct it embeds and encoding/json flattens into it): it
// takes no bytes of the C struct and is invisible to encoding/json (a named
// field of this type would be sent as JSON and does not mark the struct).
// Get then expects the fields of that struct to follow each other with no
// padding, as the daemon writes a packed struct, instead of at their natural
// C alignment.
type Packed struct{}

var packedType = reflect.TypeOf(Packed{})

// decodeLayout returns the size of the C struct t mirrors and why
// encoding/binary would not read t from the bytes the daemon writes; when it
// would not, the size is Go's own size of t.
//
// The daemon puts every member at its BTF offset, which for a C struct that
// is not packed follows natural alignment: a member of n bytes (n up to 8)
// at a multiple of n, a struct aligned as its most aligned member and sized
// to a multiple of that. encoding/binary reads the fields packed, so each
// named field must be read at its C offset: every C padding byte before it
// must be a blank (_) field of t. A blank field stands for a C member nobody
// reads, placed as a member is, except where C already has padding that t
// does not declare (at the end of a nested struct, or where a zero-size
// field aligns): there it must be exactly that padding. An
// embedded struct without a json name is flattened, as encoding/json sends
// its fields. The model is the BPF target's, so it holds on every host,
// including those where Go aligns uint64 to 4 bytes. A named unexported
// field that holds data would make binary.Read panic.
func decodeLayout(t reflect.Type) (int, error) {
	if t.Kind() == reflect.Slice || binary.Size(reflect.Zero(t).Interface()) < 0 {
		return int(t.Size()), fmt.Errorf("aux type %s is not fixed size: int, uint, uintptr, "+
			"slices, maps, strings and pointers cannot be decoded", t)
	}
	ct, err := cLayout(t, t.String(), true)
	if err != nil {
		return int(t.Size()), err
	}
	return ct.size, nil
}

// cType is what the model knows of a C type: its size and alignment, and
// tail, how many bytes at its end are padding encoding/binary does not read
// while it reads every other byte where C has it; tail is -1 when some of
// the bytes it does not read lie elsewhere.
type cType struct {
	size, align, tail int
}

// cLayout returns the C layout of t and, when strict, the first field, at
// any depth, that encoding/binary would read from another offset than C
// puts it at or could not set. path names t in the message.
func cLayout(t reflect.Type, path string, strict bool) (cType, error) {
	switch t.Kind() {
	case reflect.Struct:
		w := layoutWalk{strict: strict, packed: isPacked(t), align: 1}
		if err := w.fields(t, path); err != nil {
			return cType{}, err
		}
		size := roundUp(w.cOffset, w.align)
		tail := -1
		if w.pending >= 0 {
			tail = w.pending + size - w.cOffset
		}
		return cType{size: size, align: w.align, tail: tail}, nil
	case reflect.Array:
		return arrayLayout(t, path, strict)
	case reflect.Complex64, reflect.Complex128:
		return cType{size: int(t.Size()), align: int(t.Size()) / 2}, nil
	default:
		return cType{size: int(t.Size()), align: int(t.Size())}, nil
	}
}

func arrayLayout(t reflect.Type, path string, strict bool) (cType, error) {
	// binary.Read reads nothing of an array with no elements.
	elem, err := cLayout(t.Elem(), path+"[]", strict && t.Len() > 0)
	if err != nil {
		return cType{}, err
	}
	out := cType{size: t.Len() * elem.size, align: elem.align}
	switch packed := packedSize(t.Elem()); {
	case t.Len() == 0:
	case t.Len() == 1:
		out.tail = elem.tail
	case elem.size == packed:
	case strict:
		return cType{}, fmt.Errorf("aux type: the elements of %s (%s) end in %d bytes of padding, "+
			"which encoding/binary does not skip between elements; declare them as a _ field "+
			"at the end of %s", path, t.Elem(), elem.size-packed, t.Elem())
	default:
		out.tail = -1
	}
	return out, nil
}

// layoutWalk follows one C struct through its fields: cOffset is where its
// next member may start in C, readOffset where encoding/binary reads next.
// pending is how many of the bytes in between are padding at the end of
// what came before (a nested struct, or a zero-size field C aligns), or -1
// when some are not, as after a _ field whose type has padding inside.
type layoutWalk struct {
	strict              bool // refuse what encoding/binary would misread
	packed              bool
	cOffset, readOffset int
	pending             int
	align               int
}

func (w *layoutWalk) fields(t reflect.Type, path string) error {
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		name := path + "." + f.Name
		var err error
		switch {
		case f.Name == "_":
			err = w.blank(f.Type, name)
		case flattened(f):
			err = w.fields(f.Type, name)
		case w.strict && !settable(f):
			return fmt.Errorf("aux type: field %s is unexported, which binary.Read "+
				"cannot set; name a padding field _", name)
		default:
			err = w.member(f.Type, name)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// flattened reports whether encoding/json sends the fields of f as fields of
// the struct that embeds it, as it does for an embedded struct whose tag
// gives no name, even when the struct's type is unexported.
func flattened(f reflect.StructField) bool {
	name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
	return f.Anonymous && f.Type.Kind() == reflect.Struct && name == ""
}

// settable reports whether binary.Read can set f: an exported field, an
// embedded struct (its exported fields can be set), or a field with nothing
// for it to set.
func settable(f reflect.StructField) bool {
	return f.IsExported() || (f.Anonymous && f.Type.Kind() == reflect.Struct) || !hasData(f.Type)
}

// hasData reports whether binary.Read sets anything in a value of type t:
// it skips _ fields and reads nothing of an array with no elements.
func hasData(t reflect.Type) bool {
	switch t.Kind() {
	case reflect.Struct:
		for i := 0; i < t.NumField(); i++ {
			if f := t.Field(i); f.Name != "_" && hasData(f.Type) {
				return true
			}
		}
		return false
	case reflect.Array:
		return t.Len() > 0 && hasData(t.Elem())
	default:
		return true
	}
}

// blank places a _ field. binary.Read skips it without looking inside, so
// its type is not checked, only measured. Where C has padding that T does
// not declare, a _ field exactly that long is that padding.
func (w *layoutWalk) blank(t reflect.Type, name string) error {
	ct, _ := cLayout(t, name, false)
	gap, read := w.cOffset-w.readOffset, packedSize(t)
	switch {
	case gap == 0 || read == 0:
		return w.place(ct, read, name)
	case gap == w.pending && read == gap:
		w.readOffset, w.pending = w.cOffset, 0
		return nil
	case !w.strict:
		return w.place(ct, read, name)
	case gap == w.pending:
		return fmt.Errorf("aux type: field %s follows %d bytes of padding that T does not "+
			"declare, and is not exactly that padding; declare the padding at the end of the "+
			"nested struct's type", name, gap)
	default:
		return fmt.Errorf("aux type: field %s follows %s", name, innerPaddingError(gap))
	}
}

func innerPaddingError(gap int) string {
	return fmt.Sprintf("a _ field whose type has padding inside, which leaves encoding/binary "+
		"%d bytes behind; declare that padding in the type, or make the _ field a byte array", gap)
}

func (w *layoutWalk) member(t reflect.Type, name string) error {
	ct, err := cLayout(t, name, w.strict)
	if err != nil {
		return err
	}
	return w.place(ct, packedSize(t), name)
}

// place puts a member of type ct, of which encoding/binary reads readSize
// bytes, at the next offset its alignment allows.
func (w *layoutWalk) place(ct cType, readSize int, name string) error {
	align := ct.align
	if w.packed {
		align = 1
	}
	aligned := roundUp(w.cOffset, align)
	if w.pending >= 0 {
		w.pending += aligned - w.cOffset
	}
	w.cOffset = aligned
	w.align = max(w.align, align)
	if readSize == 0 {
		// A member with no data reads nothing, so only its alignment matters.
		w.cOffset += ct.size
		return nil
	}
	if w.cOffset != w.readOffset {
		if w.strict && w.pending < 0 {
			return fmt.Errorf("aux type: field %s follows %s", name, innerPaddingError(w.cOffset-w.readOffset))
		}
		if w.strict {
			return fmt.Errorf("aux type: field %s starts at byte %d in C, but encoding/binary "+
				"would read it from byte %d; declare the padding before it as a _ field",
				name, w.cOffset, w.readOffset)
		}
		w.pending = -1
	} else {
		w.pending = ct.tail
	}
	w.cOffset += ct.size
	w.readOffset += readSize
	return nil
}

func isPacked(t reflect.Type) bool {
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if f.Type == packedType && (f.Name == "_" || flattened(f)) || flattened(f) && isPacked(f.Type) {
			return true
		}
	}
	return false
}

func roundUp(n, align int) int {
	if align <= 1 {
		return n
	}
	return (n + align - 1) / align * align
}

func packedSize(t reflect.Type) int {
	return binary.Size(reflect.Zero(t).Interface())
}
