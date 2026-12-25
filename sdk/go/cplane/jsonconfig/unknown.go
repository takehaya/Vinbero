package jsonconfig

import (
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"
)

// UnknownKeys lists the keys of the JSON configuration data that
// encoding/json ignores when it decodes data into v: keys that no json field
// name of the target matches, even without regard to case, at any nesting
// level and inside arrays. A key inside an array element is named with its
// index, as in "sessions[1].prefx", and a key inside a map value with the
// map key, as in `peers["a"].addr`. The list is sorted. A value of a type
// with its own UnmarshalJSON method is not looked into. Field names follow
// encoding/json's matching, a direct field before an embedded one, but not
// its rule for a name two embedded fields claim at the same depth, which
// encoding/json drops: such a key counts as known.
//
// It is for a plugin that decoded its configuration leniently before Decode
// existed: such a plugin keeps accepting what it accepted, and warns about a
// misspelled key it would otherwise drop without a word. Data that is not
// valid JSON yields no keys; the decoder reports it.
func UnknownKeys(data []byte, v any) []string {
	var keys []string
	unknownIn(data, reflect.TypeOf(v), "", &keys)
	sort.Strings(keys)
	return keys
}

func unknownIn(data []byte, t reflect.Type, path string, keys *[]string) {
	for t != nil && t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	// A type with its own UnmarshalJSON decides which keys it reads.
	if t == nil || reflect.PointerTo(t).Implements(unmarshalerType) {
		return
	}
	switch t.Kind() {
	case reflect.Struct:
		var object map[string]json.RawMessage
		if json.Unmarshal(data, &object) != nil {
			return
		}
		for key, value := range object {
			name := key
			if path != "" {
				name = path + "." + key
			}
			field, ok := fieldNamed(t, key)
			if !ok {
				*keys = append(*keys, name)
				continue
			}
			unknownIn(value, field, name, keys)
		}
	case reflect.Slice, reflect.Array:
		var items []json.RawMessage
		if json.Unmarshal(data, &items) != nil {
			return
		}
		for i, item := range items {
			unknownIn(item, t.Elem(), fmt.Sprintf("%s[%d]", path, i), keys)
		}
	case reflect.Map:
		var values map[string]json.RawMessage
		if json.Unmarshal(data, &values) != nil {
			return
		}
		for key, value := range values {
			unknownIn(value, t.Elem(), fmt.Sprintf("%s[%q]", path, key), keys)
		}
	}
}

// fieldNamed returns the type of t's field that encoding/json fills from
// key, matching names without regard to case as encoding/json does. The
// fields of an embedded struct without a json name count as t's own, below
// t's direct fields: encoding/json fills the shallower one.
func fieldNamed(t reflect.Type, key string) (reflect.Type, bool) {
	var embedded []reflect.Type
	for i := range t.NumField() {
		f := t.Field(i)
		tag := f.Tag.Get("json")
		if tag == "-" {
			continue
		}
		name, _, _ := strings.Cut(tag, ",")
		if inner := promoted(f, name); inner != nil {
			embedded = append(embedded, inner)
			continue
		}
		if !f.IsExported() {
			continue
		}
		if name == "" {
			name = f.Name
		}
		if strings.EqualFold(name, key) {
			return f.Type, true
		}
	}
	for _, inner := range embedded {
		if ft, ok := fieldNamed(inner, key); ok {
			return ft, true
		}
	}
	return nil, false
}

// promoted returns the struct type whose fields encoding/json
// promotes from f: an embedded struct, or pointer to one, without a json
// name.
func promoted(f reflect.StructField, name string) reflect.Type {
	if !f.Anonymous || name != "" {
		return nil
	}
	return embeddedStruct(f.Type)
}
