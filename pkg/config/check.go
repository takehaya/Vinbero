package config

import (
	"errors"
	"fmt"
	"io"
	"math"
	"reflect"
	"strings"

	"gopkg.in/yaml.v3"
)

// ExtensionKeyPrefix marks a top-level key Load leaves alone, so a file can
// hold YAML anchors under it (x-anchors: {...}) and refer to them below.
const ExtensionKeyPrefix = "x-"

var (
	configType = reflect.TypeFor[Config]()
	nodeType   = reflect.TypeFor[yaml.Node]()
)

// parseDocument parses the one YAML document s holds. An input without one
// is an empty document. Another document that holds something is refused, as
// it would not be read; one without content, as after a closing "---", is not.
func parseDocument(s string) (*yaml.Node, error) {
	var first yaml.Node
	dec := yaml.NewDecoder(strings.NewReader(s))
	if err := dec.Decode(&first); err != nil {
		if errors.Is(err, io.EOF) {
			return &first, nil
		}
		return nil, err
	}
	for {
		var next yaml.Node
		if err := dec.Decode(&next); err != nil {
			if errors.Is(err, io.EOF) {
				return &first, nil
			}
			return nil, err
		}
		for _, root := range next.Content {
			if !isNull(root) {
				return nil, fmt.Errorf("line %d: the file holds another YAML document; only the first would be read", root.Line)
			}
		}
	}
}

// checkDocument refuses what yaml.v3 would leave out of a Config without an
// error. It reports everything it finds, each with its line and its path in
// the file. It runs apart from decoding rather than through
// Decoder.KnownFields, which does not reach below a type with an
// UnmarshalYAML of its own, has no room for ExtensionKeyPrefix and passes
// over null keys.
func checkDocument(doc *yaml.Node) error {
	c := checker{seen: map[visit]bool{}}
	for _, root := range doc.Content {
		c.value(root, configType, "")
	}
	if len(c.errs) == 0 {
		return nil
	}
	return errors.New("invalid config:\n  " + strings.Join(c.errs, "\n  "))
}

// visit is one node read as one type. Aliases can bring the walk to the same
// one any number of times; it is checked once.
type visit struct {
	n *yaml.Node
	t reflect.Type
}

type checker struct {
	seen map[visit]bool
	errs []string
}

func (c *checker) report(n *yaml.Node, format string, args ...any) {
	c.errs = append(c.errs, fmt.Sprintf("line %d: ", n.Line)+fmt.Sprintf(format, args...))
}

// value checks n, found at path, against the type t it decodes into. A node
// of another kind than t takes is left to the decoder, which reports it.
func (c *checker) value(n *yaml.Node, t reflect.Type, path string) {
	n = resolveAlias(n)
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t == nodeType || c.seen[visit{n, t}] {
		return
	}
	c.seen[visit{n, t}] = true
	switch {
	case n.Kind == yaml.MappingNode && (t.Kind() == reflect.Struct || t.Kind() == reflect.Map):
		c.mapping(n, t, path)
	case n.Kind == yaml.SequenceNode && t.Kind() == reflect.Slice:
		for i, item := range n.Content {
			at := fmt.Sprintf("%s[%d]", path, i)
			if isNull(resolveAlias(item)) {
				c.report(item, "%s has no value", at)
				continue
			}
			c.value(item, t.Elem(), at)
		}
	case isInteger(t.Kind()) && isFraction(n):
		c.report(n, "%s: %s is not an integer", path, n.Value)
	}
}

func isInteger(k reflect.Kind) bool {
	return k >= reflect.Int && k <= reflect.Uint64
}

// isFraction reports whether n is a number with a fractional part, which the
// decoder cuts off for an integer field: hold_time_sec: 0.5 would be 0, the
// default. A float that is whole, such as 1e3, loses nothing.
func isFraction(n *yaml.Node) bool {
	var f float64
	return n.Kind == yaml.ScalarNode && n.ShortTag() == "!!float" && n.Decode(&f) == nil && f != math.Trunc(f)
}

func (c *checker) mapping(n *yaml.Node, t reflect.Type, path string) {
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], n.Content[i+1]
		if isMergeKey(k) {
			c.merge(v, t, path)
			continue
		}
		key := resolveAlias(k)
		var name string
		if isNull(key) || key.Kind != yaml.ScalarNode || key.Decode(&name) != nil {
			c.report(k, "a key under %s is not a string", orTopLevel(path))
			continue
		}
		if t == configType && strings.HasPrefix(name, ExtensionKeyPrefix) {
			continue
		}
		below := strings.TrimPrefix(path+"."+name, ".")
		vt, ok := keyType(t, name)
		if !ok {
			c.report(k, "unknown key %s", below)
			continue
		}
		c.value(v, vt, below)
	}
}

// merge checks the mapping, or the list of them, a merge key brings into a
// mapping that decodes into t.
func (c *checker) merge(v *yaml.Node, t reflect.Type, path string) {
	if v.Kind != yaml.SequenceNode {
		c.value(v, t, path)
		return
	}
	for _, m := range v.Content {
		c.value(m, t, path)
	}
}

// keyType is the type the value under key name decodes into in a t, a struct
// or a map. It names fields as yaml.v3 does.
func keyType(t reflect.Type, name string) (reflect.Type, bool) {
	if t.Kind() == reflect.Map {
		return t.Elem(), true
	}
	for i := range t.NumField() {
		f := t.Field(i)
		tag := f.Tag.Get("yaml")
		if !f.IsExported() || tag == "-" {
			continue
		}
		key, _, _ := strings.Cut(tag, ",")
		if key == "" {
			key = strings.ToLower(f.Name)
		}
		if key == name {
			return f.Type, true
		}
	}
	return nil, false
}

// isMergeKey reports whether k is YAML's merge key rather than a quoted "<<".
func isMergeKey(k *yaml.Node) bool {
	return k.Kind == yaml.ScalarNode && k.Value == "<<" && k.ShortTag() == "!!merge"
}

func isNull(n *yaml.Node) bool {
	return n.Kind == yaml.ScalarNode && n.ShortTag() == "!!null"
}

func resolveAlias(n *yaml.Node) *yaml.Node {
	for n.Kind == yaml.AliasNode && n.Alias != nil {
		n = n.Alias
	}
	return n
}

func orTopLevel(path string) string {
	if path == "" {
		return "the top level"
	}
	return path
}
