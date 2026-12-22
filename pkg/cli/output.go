package cli

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strings"
	"text/tabwriter"

	"github.com/urfave/cli/v2"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

func useJSON(c *cli.Context) bool {
	return c.Bool("json")
}

func printTable(headers []string, rows [][]string) {
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, strings.Join(headers, "\t"))
	for _, row := range rows {
		_, _ = fmt.Fprintln(w, strings.Join(row, "\t"))
	}
	_ = w.Flush()
}

// printJSON prints v, a proto message or a slice of them, as JSON.
//
// Every field without presence is printed, false, 0, "" and empty lists
// included: encoding/json on the generated structs leaves those out, and a
// script cannot tell a path that is down from one the daemon said nothing
// about. A field with presence (a message or an optional field) the daemon
// left unset is absent. Names are those of the .proto file, and enums and
// 64-bit integers are numbers; protojson would print both as strings.
func printJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if m, ok := v.(proto.Message); ok {
		return enc.Encode(messageJSON(m.ProtoReflect()))
	}
	list := reflect.ValueOf(v)
	if list.Kind() != reflect.Slice {
		return fmt.Errorf("cannot print %T as JSON", v)
	}
	out := make([]any, list.Len())
	for i := range out {
		m, ok := list.Index(i).Interface().(proto.Message)
		if !ok {
			return fmt.Errorf("cannot print %T as JSON", v)
		}
		out[i] = messageJSON(m.ProtoReflect())
	}
	return enc.Encode(out)
}

// jsonObject is a JSON object that keeps the order of its fields.
type jsonObject []jsonField

type jsonField struct {
	name  string
	value any
}

func (o jsonObject) MarshalJSON() ([]byte, error) {
	buf := []byte{'{'}
	for i, f := range o {
		if i > 0 {
			buf = append(buf, ',')
		}
		name, err := json.Marshal(f.name)
		if err != nil {
			return nil, err
		}
		value, err := json.Marshal(f.value)
		if err != nil {
			return nil, err
		}
		buf = append(append(append(buf, name...), ':'), value...)
	}
	return append(buf, '}'), nil
}

// messageJSON converts m for printJSON; a nil message is null.
func messageJSON(m protoreflect.Message) any {
	if !m.IsValid() {
		return nil
	}
	out := jsonObject{}
	fields := m.Descriptor().Fields()
	for i := range fields.Len() {
		fd := fields.Get(i)
		if fd.HasPresence() && !m.Has(fd) {
			continue
		}
		out = append(out, jsonField{string(fd.Name()), fieldJSON(fd, m.Get(fd))})
	}
	return out
}

func fieldJSON(fd protoreflect.FieldDescriptor, v protoreflect.Value) any {
	switch {
	case fd.IsList():
		list := v.List()
		out := make([]any, list.Len())
		for i := range out {
			out[i] = singularJSON(list.Get(i))
		}
		return out
	case fd.IsMap():
		out := map[string]any{}
		v.Map().Range(func(k protoreflect.MapKey, v protoreflect.Value) bool {
			out[k.String()] = singularJSON(v)
			return true
		})
		return out
	default:
		return singularJSON(v)
	}
}

// singularJSON converts one value. An EnumNumber encodes as a number. Bytes
// are base64, as encoding/json prints them, except that it has null for the
// nil slice an unset field holds.
func singularJSON(v protoreflect.Value) any {
	switch x := v.Interface().(type) {
	case protoreflect.Message:
		return messageJSON(x)
	case []byte:
		return base64.StdEncoding.EncodeToString(x)
	default:
		return x
	}
}
