package plugin

import (
	"encoding/binary"
	"fmt"
	"reflect"
)

// Packed marks the Go mirror of a C struct declared __attribute__((packed)).
// Declare it as a blank field of T, `_ plugin.Packed`: the fields of T then
// follow each other in C with no padding between them, as encoding/binary
// reads them. The structs nested in T keep their own C layout.
type Packed struct{}

var packedType = reflect.TypeOf(Packed{})

// decodeLayout returns the size of the C struct t mirrors and why Get cannot
// decode t from the bytes the daemon writes, or nil when it can.
//
// The daemon writes each member at its C offset, while encoding/binary reads
// the fields packed. On the 64-bit hosts controllers run on, Go lays out a
// struct as C does, so a field's reflect offset is its C offset (in a packed
// T, the sum of the sizes of the fields before it); a field with data that
// encoding/binary would read from another offset is refused.
func decodeLayout(t reflect.Type) (int, error) {
	if binarySize(t) < 0 || t.Kind() == reflect.Slice {
		return int(t.Size()), fmt.Errorf("aux type %s is not fixed size: int, uint, uintptr, "+
			"slices, maps, strings and pointers cannot be decoded", t)
	}
	if t.Kind() == reflect.Struct && hasPackedField(t) {
		size := 0
		for i := range t.NumField() {
			size += int(t.Field(i).Type.Size())
		}
		return size, checkStruct(t, t.String(), 0, 0, true)
	}
	return int(t.Size()), checkLayout(t, t.String(), 0, 0)
}

func hasPackedField(t reflect.Type) bool {
	for i := range t.NumField() {
		if f := t.Field(i); f.Name == "_" && f.Type == packedType {
			return true
		}
	}
	return false
}

// checkLayout walks a value of type t that C puts at cOff and encoding/binary
// reads from binOff, and returns an error for the first field binary.Read
// cannot set or would read from another offset than C puts it at. Only the
// first two elements of an array are walked: when the second is read where C
// puts it, so is every later one.
func checkLayout(t reflect.Type, name string, cOff, binOff int) error {
	switch t.Kind() {
	case reflect.Struct:
		return checkStruct(t, name, cOff, binOff, false)
	case reflect.Array:
		for i := range min(t.Len(), 2) {
			elemName := fmt.Sprintf("%s[%d]", name, i)
			err := checkLayout(t.Elem(), elemName, cOff+i*int(t.Elem().Size()), binOff+i*binarySize(t.Elem()))
			if err != nil {
				return err
			}
		}
	}
	return nil
}

// checkStruct checks the fields of a struct C puts at base. In a packed
// struct each field follows the one before it.
func checkStruct(t reflect.Type, name string, base, binOff int, packed bool) error {
	cOff := base
	for i := range t.NumField() {
		f := t.Field(i)
		if !packed {
			cOff = base + int(f.Offset)
		}
		if err := checkField(f, name+"."+f.Name, cOff, binOff); err != nil {
			return err
		}
		cOff += int(f.Type.Size())
		binOff += binarySize(f.Type)
	}
	return nil
}

func checkField(f reflect.StructField, name string, cOff, binOff int) error {
	switch {
	case f.Name == "_": // binary.Read skips it
		return nil
	case !f.IsExported() && !(f.Anonymous && f.Type.Kind() == reflect.Struct):
		return fmt.Errorf("aux type: field %s is unexported, which binary.Read cannot set; "+
			"name a padding field _", name)
	case cOff != binOff && binarySize(f.Type) > 0:
		return fmt.Errorf("aux type: field %s is at byte %d in C, but encoding/binary would "+
			"read it from byte %d; declare the %d bytes of padding before it as a _ field, "+
			"at the end of the type of a nested struct or array element when they end it, "+
			"or declare _ plugin.Packed in T if the C struct is packed",
			name, cOff, binOff, cOff-binOff)
	}
	return checkLayout(f.Type, name, cOff, binOff)
}

func binarySize(t reflect.Type) int {
	return binary.Size(reflect.Zero(t).Interface())
}
