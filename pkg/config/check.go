package config

import (
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"reflect"
	"strconv"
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
// error. It reports each problem it finds with its line and its path in
// the file. It runs apart from decoding rather than through
// Decoder.KnownFields, which does not reach below a type with an
// UnmarshalYAML of its own, has no room for ExtensionKeyPrefix and passes
// over null keys. It names at most maxReported of them and counts the rest,
// so the error stays small however many a file holds.
func checkDocument(doc *yaml.Node) error {
	return checkValues(doc.Content, configType)
}

func checkValues(nodes []*yaml.Node, t reflect.Type) error {
	c := checker{seen: map[visit]bool{}, reported: map[*yaml.Node]bool{}}
	for _, root := range nodes {
		c.value(root, t, nil)
	}
	if len(c.errs) == 0 {
		return nil
	}
	if c.omitted > 0 {
		c.errs = append(c.errs, fmt.Sprintf("and %d more", c.omitted))
	}
	return errors.New("invalid config:\n  " + strings.Join(c.errs, "\n  "))
}

// EmptyPluginSlot is one startup policy. Validate before decoding so that
// null keys and duplicate keys written through aliases cannot disappear.
type EmptyPluginSlot struct {
	MapType string `yaml:"map_type"`
	Slot    uint32 `yaml:"slot"`
	Action  string `yaml:"action"`
}

func (s *EmptyPluginSlot) UnmarshalYAML(n *yaml.Node) error {
	type record EmptyPluginSlot
	if err := checkValues([]*yaml.Node{n}, reflect.TypeFor[record]()); err != nil {
		return err
	}
	return n.Decode((*record)(s))
}

// maxReported is the number of problems checkDocument names in its error.
const maxReported = 20

// visit is one node read as one type. Aliases can bring the walk to the same
// one any number of times; it is checked once.
type visit struct {
	n *yaml.Node
	t reflect.Type
}

type checker struct {
	seen map[visit]bool
	// reported has the nodes errs has an entry for: one that many mappings
	// merge in is named once.
	reported map[*yaml.Node]bool
	errs     []string
	// omitted counts the problems found after errs held maxReported.
	omitted int
}

func (c *checker) report(n *yaml.Node, format string, args ...any) {
	if c.reported[n] {
		return
	}
	c.reported[n] = true
	if len(c.errs) == maxReported {
		c.omitted++
		return
	}
	c.errs = append(c.errs, fmt.Sprintf("line %d: ", n.Line)+fmt.Sprintf(format, args...))
}

// value checks n, found at path, against the type t it decodes into. A node
// of another kind than t takes is left to the decoder, which reports it.
func (c *checker) value(n *yaml.Node, t reflect.Type, path *nodePath) {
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
		c.mapping(&target{t: t, path: path, given: map[string]*yaml.Node{}, untyped: map[string]bool{}, merged: map[*yaml.Node]bool{}}, n)
	case n.Kind == yaml.SequenceNode && t.Kind() == reflect.Slice:
		for i, item := range n.Content {
			at := &nodePath{parent: path, index: i}
			if isNull(resolveAlias(item)) {
				c.report(item, "%s has no value", at)
				continue
			}
			c.value(item, t.Elem(), at)
		}
	case isInteger(t.Kind()) && losesValue(n, t):
		c.report(n, "%s: %s is not an integer it can hold", path, n.Value)
	}
}

func isInteger(k reflect.Kind) bool {
	return k >= reflect.Int && k <= reflect.Uint64
}

// losesValue reports whether n is a float the decoder would not turn into
// the integer written, for a field of integer type t. The decoder converts the
// float64 it parses: it cuts a fraction off, so hold_time_sec: 0.5 would be
// 0, the default; it rounds a number float64 does not hold, such as
// -9223372036854775809, which YAML reads as a float once it is beyond
// int64, or 1e-1000001, which becomes 0; and it wraps one beyond the range
// of int64 or uint64, and refuses one beyond a narrower type with no path
// in its error. A whole float such as 1e3 loses nothing.
func losesValue(n *yaml.Node, t reflect.Type) bool {
	var f float64
	if n.Kind != yaml.ScalarNode || n.ShortTag() != "!!float" || n.Decode(&f) != nil {
		return false
	}
	if math.IsInf(f, 0) || math.IsNaN(f) || underflows(n.Value, f) {
		return true
	}
	written, ok := writtenNumber(n.Value)
	if !ok || written.Cmp(new(big.Rat).SetFloat64(f)) != 0 || !written.IsInt() {
		return true
	}
	return !fits(written.Num(), t)
}

// underflows reports whether s, the text of a float, is a number other than
// zero that float64 reads as f == 0, such as 1e-1000000. Such a number is
// refused without reading it exactly, which for a large exponent takes
// time and memory in proportion to the exponent, not to the text.
func underflows(s string, f float64) bool {
	if f != 0 {
		return false
	}
	mantissa, _, _ := strings.Cut(strings.ToLower(s), "e")
	return strings.ContainsAny(mantissa, "123456789")
}

// fits reports whether v is within the range of integer type t.
func fits(v *big.Int, t reflect.Type) bool {
	lo, hi := big.NewInt(0), new(big.Int).Lsh(big.NewInt(1), uint(t.Bits()))
	if t.Kind() < reflect.Uint {
		hi.Rsh(hi, 1)
		lo.Neg(hi)
	}
	return v.Cmp(lo) >= 0 && v.Cmp(hi) < 0
}

// writtenNumber is the exact number YAML reads in s, the text of a float: an
// integer in any base YAML takes (!!float 010 is 8, !!float 0o+10 too), or a
// decimal. It is false for a number too large to hold exactly.
func writtenNumber(s string) (*big.Rat, bool) {
	plain := strings.ReplaceAll(s, "_", "")
	if i, err := strconv.ParseInt(plain, 0, 64); err == nil {
		return new(big.Rat).SetInt64(i), true
	}
	if u, err := strconv.ParseUint(plain, 0, 64); err == nil {
		return new(big.Rat).SetUint64(u), true
	}
	if r, ok := prefixedInteger(plain); ok {
		return r, true
	}
	return new(big.Rat).SetString(plain)
}

// prefixedInteger reads a binary or octal integer as yaml.v3 resolves one
// strconv does not take with base 0: the digits after 0b or 0o may carry a
// sign of their own (0o+10 is 8, 0o-10 is -8), and -0b or -0o negates digits
// without one.
func prefixedInteger(plain string) (*big.Rat, bool) {
	for _, p := range []struct {
		prefix string
		base   int
	}{{"0b", 2}, {"0o", 8}} {
		if digits, ok := strings.CutPrefix(plain, p.prefix); ok {
			if i, err := strconv.ParseInt(digits, p.base, 64); err == nil {
				return new(big.Rat).SetInt64(i), true
			}
			if u, err := strconv.ParseUint(digits, p.base, 64); err == nil {
				return new(big.Rat).SetUint64(u), true
			}
			return nil, false
		}
		if digits, ok := strings.CutPrefix(plain, "-"+p.prefix); ok {
			if i, err := strconv.ParseInt("-"+digits, p.base, 64); err == nil {
				return new(big.Rat).SetInt64(i), true
			}
			return nil, false
		}
	}
	return nil, false
}

// target is a struct or a map being filled, by its own mapping and by those
// merged into it.
type target struct {
	t    reflect.Type
	path *nodePath
	// given has the key node that gave each key first. That one wins: a
	// merged mapping does not replace it, so its value is not checked.
	given map[string]*yaml.Node
	// untyped has the keys of the target's own mapping that YAML reads as
	// something other than a string, such as 220. Decoding into a map with
	// string keys converts them, but a merge compares the merged keys with
	// them unconverted, so a merged key of the same name replaces them,
	// unless its value is a null the value type keeps.
	untyped map[string]bool
	// merged has the mappings already merged, so that a merge that comes
	// back to one, itself included, ends.
	merged map[*yaml.Node]bool
}

// mapping checks the keys n gives to, and then those n merges in.
func (c *checker) mapping(to *target, n *yaml.Node) {
	outermost := len(to.merged) == 0
	to.merged[n] = true
	own := map[string]*yaml.Node{}
	var merges, mergeKeys []*yaml.Node
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], n.Content[i+1]
		if isMergeKey(k) {
			merges = append(merges, v)
			mergeKeys = append(mergeKeys, k)
			continue
		}
		key := resolveAlias(k)
		var name string
		if isNull(key) || key.Kind != yaml.ScalarNode || key.Decode(&name) != nil {
			c.report(k, "a key under %s is not a string", orTopLevel{to.path})
			continue
		}
		c.entry(to, k, v, name, own[name])
		if own[name] == nil {
			own[name] = k
		}
		if outermost && !decodesToString(key) {
			to.untyped[name] = true
		}
	}
	if outermost {
		hideMergedName(to, mergeKeys)
	}
	for _, v := range merges {
		c.merge(to, v)
	}
}

// hideMergedName records the first of the merge keys of the target's own
// mapping as a key named "<<", once the mapping's own keys are checked. The
// decoder counts it among the keys a merge must not replace, so a key "<<"
// a merged mapping gives is never read; one the mapping gives itself
// through an alias is.
func hideMergedName(to *target, mergeKeys []*yaml.Node) {
	if len(mergeKeys) > 0 && to.given["<<"] == nil {
		to.given["<<"] = mergeKeys[0]
	}
}

// entry checks key k, called name, and its value v. earlier is the key of
// that name the same mapping has already, if any.
func (c *checker) entry(to *target, k, v *yaml.Node, name string, earlier *yaml.Node) {
	if to.t == configType && strings.HasPrefix(name, ExtensionKeyPrefix) {
		return
	}
	path := &nodePath{parent: to.path, key: name, isKey: true}
	if c.givenBefore(to, k, v, name, path, earlier) {
		return
	}
	to.given[name] = k
	vt, ok := keyType(to.t, name)
	if !ok {
		c.report(k, "unknown key %s", path)
		return
	}
	c.value(v, vt, path)
}

// givenBefore reports whether key k, called name, is given already and so
// not read, and reports any value the decoder would lose for it. earlier is
// as for entry.
func (c *checker) givenBefore(to *target, k, v *yaml.Node, name string, path *nodePath, earlier *yaml.Node) bool {
	first := to.given[name]
	switch {
	case earlier != nil:
		c.report(k, "key %s is already defined at line %d", path, earlier.Line)
	case first == nil:
		return false
	case isMergeKey(first):
		c.report(k, "key %s is not read: the merge key at line %d hides it", path, first.Line)
	case !to.untyped[name]:
	case isNull(resolveAlias(v)) && !nullReplaces(to.t, name):
		// It leaves the value in place but takes the name, so that a
		// later merge of it is skipped.
		delete(to.untyped, name)
	default:
		c.report(first, "key %s would be replaced by the merged one at line %d; write it as a quoted string without a tag", path, k.Line)
	}
	return true
}

// nullReplaces reports whether the decoder sets a null given for key name
// of a t, which it does only for the kinds that have nil.
func nullReplaces(t reflect.Type, name string) bool {
	vt, ok := keyType(t, name)
	if !ok {
		return true
	}
	switch vt.Kind() {
	case reflect.Interface, reflect.Pointer, reflect.Map, reflect.Slice:
		return true
	}
	return false
}

// decodesToString reports whether key k decodes into an interface as a
// string, which is how the decoder records the keys a merge must not
// replace.
func decodesToString(k *yaml.Node) bool {
	var v any
	if k.Decode(&v) != nil {
		return false
	}
	_, ok := v.(string)
	return ok
}

// merge checks the mapping, or the list of them, that a merge key brings in.
func (c *checker) merge(to *target, v *yaml.Node) {
	from := []*yaml.Node{v}
	if v.Kind == yaml.SequenceNode {
		from = v.Content
	}
	for _, item := range from {
		m := resolveAlias(item)
		if m.Kind != yaml.MappingNode {
			c.report(item, "a merge under %s takes a mapping or a list of them", orTopLevel{to.path})
			continue
		}
		if !to.merged[m] {
			c.mapping(to, m)
		}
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

// orTopLevel writes path, or "the top level" for nil, only when the error
// that holds it is written.
type orTopLevel struct{ path *nodePath }

func (o orTopLevel) String() string {
	if o.path == nil {
		return "the top level"
	}
	return o.path.String()
}

// nodePath is where a node sits in the file: a key of the mapping or an
// item of the list at parent, which is nil at the top level. It is written
// out only for an error, so that the walk does not build a string for
// every node it passes.
type nodePath struct {
	parent *nodePath
	key    string
	index  int
	isKey  bool
}

// String writes the path as bgp.peers[0].hold_time_sec. A key name with
// . [ ] or a space, or anything strconv.Quote escapes, is quoted.
func (p *nodePath) String() string {
	var steps []*nodePath
	for q := p; q != nil; q = q.parent {
		steps = append(steps, q)
	}
	var b strings.Builder
	for i := len(steps) - 1; i >= 0; i-- {
		step := steps[i]
		if !step.isKey {
			fmt.Fprintf(&b, "[%d]", step.index)
			continue
		}
		if b.Len() > 0 {
			b.WriteByte('.')
		}
		b.WriteString(keyLabel(step.key))
	}
	return b.String()
}

func keyLabel(name string) string {
	quoted := strconv.Quote(name)
	if name == "" || strings.ContainsAny(name, ".[] ") || quoted[1:len(quoted)-1] != name {
		return quoted
	}
	return name
}
