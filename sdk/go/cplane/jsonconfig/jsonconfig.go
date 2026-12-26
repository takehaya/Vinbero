// Package jsonconfig decodes a plugin's JSON configuration strictly.
//
// The host hands configuration bytes to the plugin unchanged, so the plugin
// is the only place a misspelled key or a wrong type can be caught. Decode
// therefore refuses anything it would otherwise have to guess about:
//
//   - the input must be exactly one JSON object;
//   - "schema_version" must be present and equal to the version the plugin
//     implements;
//   - every key must match a json field name of the target exactly, at every
//     nesting level, inside arrays and map values too (encoding/json alone
//     would match case-insensitively);
//   - a key may appear only once per object (encoding/json alone would let
//     the later one win, merging nested objects);
//   - null is rejected anywhere, because encoding/json would otherwise give
//     the field its zero value silently;
//   - a fixed-length Go array takes at most its length of elements
//     (encoding/json alone would drop the rest); fewer leave the remaining
//     elements zero, as a missing key does.
//
// A type with its own UnmarshalJSON method is left to check its own keys and
// length; null and repeated keys are refused inside it too.
//
// It uses only encoding/json and reflect, which work under standard Go and
// TinyGo. It lives outside the base cplane package, which avoids reflection.
package jsonconfig

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
)

// Version can be embedded in a configuration struct to declare the
// "schema_version" key that Decode requires.
type Version struct {
	SchemaVersion int `json:"schema_version"`
}

// Decode parses data into v, which must point to a struct that declares a
// "schema_version" field (embed Version for convenience). Errors name the
// offending key or value and begin with "configuration". The key check uses
// declared field types. It rejects values whose declared pointer types form
// a cycle. It does not inspect a value already stored in an interface.
func Decode(data []byte, version int, v any) error {
	if err := checkKeys(data, reflect.TypeOf(v)); err != nil {
		return err
	}
	var header struct {
		SchemaVersion *int `json:"schema_version"`
	}
	if err := json.Unmarshal(data, &header); err != nil {
		return fmt.Errorf("configuration: %w", err)
	}
	if header.SchemaVersion == nil {
		return fmt.Errorf("configuration: schema_version is required")
	}
	if *header.SchemaVersion != version {
		return fmt.Errorf("configuration: schema_version must be %d (got %d)", version, *header.SchemaVersion)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(v); err != nil {
		return fmt.Errorf("configuration: %w", err)
	}
	return nil
}

// frame is one open object or array in the token scan. typ is the struct
// type an object's keys must name, or an array's element type; nil leaves
// keys unchecked, as for a map or an interface value.
type frame struct {
	object  bool
	wantKey bool
	keys    map[string]bool
	typ     reflect.Type
	elem    reflect.Type // a map object's value type, whatever the key
	limit   int          // the most elements an array may hold; -1 for any number
	count   int          // elements of an array seen so far
	key     string       // the object key whose value comes next
	value   reflect.Type // type of the value after key
	path    string       // where this object or array sits, for messages
}

func join(path, key string) string {
	if path == "" {
		return key
	}
	return path + "." + key
}

// checkKeys accepts exactly one JSON object containing no null, no repeated
// key and no key that differs from target's json names.
func checkKeys(data []byte, target reflect.Type) error {
	tokens := json.NewDecoder(bytes.NewReader(data))
	first, err := tokens.Token()
	if err == io.EOF {
		return errors.New("configuration must be a JSON object (got no data)")
	}
	if err != nil || first != json.Delim('{') {
		return errors.New("configuration must be a JSON object")
	}
	target, err = deref(target)
	if err != nil {
		return err
	}
	stack := []frame{{object: true, wantKey: true, keys: map[string]bool{}, typ: structType(target)}}
	for len(stack) > 0 {
		token, err := tokens.Token()
		if err != nil {
			return fmt.Errorf("configuration: %w", err)
		}
		if top := &stack[len(stack)-1]; top.object && top.wantKey {
			stack, err = scanKey(stack, token)
		} else {
			stack, err = scanValue(stack, token)
		}
		if err != nil {
			return err
		}
	}
	if _, err := tokens.Token(); err != io.EOF {
		return errors.New("configuration: expected one JSON object")
	}
	return nil
}

// scanKey consumes token in key position. A closing brace ends the object;
// otherwise token is the key, which must be new and, when top.typ is not nil,
// name a field of top.typ. In a map object, every key's value has the map's
// value type. It returns the stack with the closed frame removed.
func scanKey(stack []frame, token json.Token) ([]frame, error) {
	top := &stack[len(stack)-1]
	if token == json.Delim('}') {
		return valueDone(stack[:len(stack)-1]), nil
	}
	key, _ := token.(string)
	path := join(top.path, key)
	if top.keys[key] {
		return nil, fmt.Errorf("configuration: duplicate key %q", path)
	}
	top.keys[key] = true
	top.key, top.value = key, top.elem
	if top.typ != nil {
		field, ok := fieldType(top.typ, key, false)
		if !ok {
			return nil, fmt.Errorf("configuration: unknown key %q", path)
		}
		top.value = field
	}
	top.wantKey = false
	return stack, nil
}

// scanValue consumes token in value position, after the key (in an object) or
// element (in an array) that owns it. It returns the stack with the frame for
// a nested object or array pushed, or the owning frame marked value-done for a
// scalar or closing bracket.
func scanValue(stack []frame, token json.Token) ([]frame, error) {
	top := &stack[len(stack)-1]
	valueType, path := top.typ, top.path+"[]"
	if top.object {
		valueType, path = top.value, join(top.path, top.key)
	} else if token != json.Delim(']') {
		if top.count++; top.limit >= 0 && top.count > top.limit {
			return nil, fmt.Errorf("configuration: %q takes at most %d elements", top.path, top.limit)
		}
	}
	switch token {
	case nil:
		return nil, errors.New("configuration: null values are not supported")
	case json.Delim(']'):
		return valueDone(stack[:len(stack)-1]), nil
	}
	valueType, err := deref(valueType)
	if err != nil {
		return nil, fmt.Errorf("%w at %q", err, path)
	}
	switch token {
	case json.Delim('{'):
		return append(stack, frame{object: true, wantKey: true, keys: map[string]bool{},
			typ: structType(valueType), elem: mapElem(valueType), path: path}), nil
	case json.Delim('['):
		return append(stack, frame{typ: elemType(valueType), limit: arrayLen(valueType), path: path}), nil
	default:
		return valueDone(stack), nil
	}
}

// valueDone records that the innermost object's pending value is complete.
func valueDone(stack []frame) []frame {
	if len(stack) > 0 && stack[len(stack)-1].object {
		stack[len(stack)-1].wantKey = true
	}
	return stack
}

var unmarshalerType = reflect.TypeOf((*json.Unmarshaler)(nil)).Elem()

// deref returns the type encoding/json decodes a value of type t into, or
// nil when that type decodes itself with UnmarshalJSON: its JSON is then its
// own to check.
func deref(t reflect.Type) (reflect.Type, error) {
	if t == nil {
		return nil, nil
	}
	t = derefPointer(t)
	if t == nil {
		// encoding/json would keep allocating pointers for a non-null value.
		return nil, errors.New("configuration: pointer cycle in target type")
	}
	if reflect.PointerTo(t).Implements(unmarshalerType) {
		return nil, nil
	}
	return t, nil
}

// A named pointer can point back to itself, even through other pointers.
// Stop at the first repeated type. A recursive struct ends this walk normally.
func derefPointer(t reflect.Type) reflect.Type {
	seen := make(map[reflect.Type]bool)
	for t != nil && t.Kind() == reflect.Pointer {
		if seen[t] {
			return nil
		}
		seen[t] = true
		t = t.Elem()
	}
	return t
}

func structType(t reflect.Type) reflect.Type {
	if t != nil && t.Kind() == reflect.Struct {
		return t
	}
	return nil
}

// embeddedStruct returns the struct an embedded field of type t contributes
// fields from. Its UnmarshalJSON, if any, does not matter here: had the outer
// struct gained it, the outer struct would decode itself and not be checked.
func embeddedStruct(t reflect.Type) reflect.Type {
	return structType(derefPointer(t))
}

func elemType(t reflect.Type) reflect.Type {
	if t != nil && (t.Kind() == reflect.Slice || t.Kind() == reflect.Array) {
		return t.Elem()
	}
	return nil
}

func mapElem(t reflect.Type) reflect.Type {
	if t != nil && t.Kind() == reflect.Map {
		return t.Elem()
	}
	return nil
}

func arrayLen(t reflect.Type) int {
	if t != nil && t.Kind() == reflect.Array {
		return t.Len()
	}
	return -1
}

// jsonField returns the field's JSON name or the embedded struct whose
// fields it promotes. An ignored field has neither.
func jsonField(f reflect.StructField) (name string, tagged bool, embedded reflect.Type) {
	tag := f.Tag.Get("json")
	if tag == "-" {
		return "", false, nil
	}
	name, _, _ = strings.Cut(tag, ",")
	if f.Anonymous && name == "" {
		if inner := embeddedStruct(f.Type); inner != nil {
			return "", false, inner
		}
	}
	if !f.IsExported() {
		return "", false, nil
	}
	if name == "" {
		return f.Name, false, nil
	}
	return name, true, nil
}

// Search embedded structs breadth first so shallower fields win. Visit a
// type once per key, even when a struct embeds a pointer to itself. At the
// same depth a tagged name takes precedence over an untagged field name.
func fieldType(t reflect.Type, key string, fold bool) (reflect.Type, bool) {
	queue := []reflect.Type{t}
	seen := map[reflect.Type]bool{t: true}
	for len(queue) > 0 {
		level := queue
		queue = nil
		var match reflect.Type
		for _, parent := range level {
			for i := range parent.NumField() {
				f := parent.Field(i)
				name, tagged, inner := jsonField(f)
				if inner != nil && !seen[inner] {
					seen[inner] = true
					queue = append(queue, inner)
				}
				if name == "" {
					continue
				}
				if tagged && name == key {
					return f.Type, true
				}
				if match == nil && (name == key || (fold && strings.EqualFold(name, key))) {
					match = f.Type
				}
			}
		}
		if match != nil {
			return match, true
		}
	}
	return nil, false
}
