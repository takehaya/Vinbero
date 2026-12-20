package bpf

import (
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
)

func auxMember(name string, t btf.Type, offset uint32) btf.Member {
	return btf.Member{Name: name, Type: t, Offset: btf.Bits(offset * 8)}
}

// validateAux runs the registration check on a plugin whose foo_aux is s,
// through the wire format the ELF carries.
func validateAux(t *testing.T, s *btf.Struct) error {
	t.Helper()
	s.Name = "foo_aux"
	return validatePluginAuxType(&ebpf.CollectionSpec{Types: buildBTFSpec(t, []btf.Type{s})}, "foo")
}

func checkAuxError(t *testing.T, err error, want string) {
	t.Helper()
	if want == "" {
		if err != nil {
			t.Errorf("refused: %v", err)
		}
		return
	}
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("got error %v, want one containing %q", err, want)
	}
}

func TestValidatePluginAuxType_Nesting(t *testing.T) {
	u32 := &btf.Int{Name: "u32", Size: 4}
	wrapped := func(levels int) btf.Type {
		var inner btf.Type = u32
		for range levels {
			inner = &btf.Typedef{Name: "t", Type: inner}
		}
		return inner
	}
	self := &btf.Typedef{Name: "self"}
	self.Type = self
	constLoop := &btf.Const{}
	constLoop.Type = &btf.Volatile{Type: constLoop}
	arrayLoop := &btf.Array{Index: u32, Nelems: 1}
	arrayLoop.Type = arrayLoop
	structLoop := &btf.Struct{Name: "loop", Size: 4}
	structLoop.Members = []btf.Member{auxMember("again", structLoop, 0)}
	viaPointer := &btf.Struct{Name: "node", Size: 8}
	viaPointer.Members = []btf.Member{auxMember("next", &btf.Pointer{Target: viaPointer}, 0)}
	// Each level holds the next one twice: 2^30 paths, 31 structs.
	shared := &btf.Struct{Name: "leaf"}
	for range 30 {
		shared = &btf.Struct{Name: "level", Members: []btf.Member{auxMember("a", shared, 0), auxMember("b", shared, 0)}}
	}

	const tooDeep = "refer to themselves"
	for _, c := range []struct {
		name string
		t    btf.Type
		want string
	}{
		{"typedef of itself", self, tooDeep},
		{"qualifiers of each other", constLoop, tooDeep},
		{"array of itself", arrayLoop, tooDeep},
		{"struct in itself", structLoop, tooDeep},
		{"too many levels", wrapped(maxPluginAuxDepth), tooDeep},
		{"as many levels as allowed", wrapped(maxPluginAuxDepth - 1), ""},
		{"struct pointing to itself", viaPointer, ""},
		{"struct reached by many paths", shared, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			checkAuxError(t, validateAux(t, &btf.Struct{Size: 8, Members: []btf.Member{auxMember("f", c.t, 0)}}), c.want)
		})
	}
}

// A struct checked near the top is measured again where it sits deeper.
func TestValidatePluginAuxType_SharedStructDeeper(t *testing.T) {
	u32 := &btf.Int{Name: "u32", Size: 4}
	var deep btf.Type = u32
	for range maxPluginAuxDepth / 2 {
		deep = &btf.Typedef{Name: "t", Type: deep}
	}
	shared := &btf.Struct{Name: "shared", Size: 4, Members: []btf.Member{auxMember("v", deep, 0)}}
	var below btf.Type = shared
	for range maxPluginAuxDepth / 2 {
		below = &btf.Typedef{Name: "u", Type: below}
	}
	checkAuxError(t, validateAux(t, &btf.Struct{Size: 8, Members: []btf.Member{
		auxMember("top", shared, 0), auxMember("below", below, 4),
	}}), "refer to themselves")
}

func TestValidatePluginAuxType_MemberBounds(t *testing.T) {
	u32 := &btf.Int{Name: "u32", Size: 4}
	u8 := &btf.Int{Name: "u8", Size: 1}
	array := func(elem btf.Type, n uint32) btf.Type { return &btf.Array{Index: u32, Type: elem, Nelems: n} }
	lying := &btf.Struct{Name: "lying", Size: 4, Members: []btf.Member{auxMember("v", u32, 4)}}
	for _, c := range []struct {
		name string
		m    btf.Member
		want string
	}{
		{"last bytes", auxMember("f", u32, 4), ""},
		{"flexible array at the end", auxMember("f", array(u8, 0), 8), ""},
		{"union", auxMember("f", &btf.Union{Name: "u", Size: 8}, 0), ""},
		{"last bit", btf.Member{Name: "f", Type: u32, Offset: 63, BitfieldSize: 1}, ""},
		{"one byte past the end", auxMember("f", u32, 5), "ends past"},
		{"one bit past the end", btf.Member{Name: "f", Type: u32, Offset: 63, BitfieldSize: 2}, "ends past"},
		{"offset far outside", auxMember("f", u32, 1<<20), "ends past"},
		{"array larger than the struct", auxMember("f", array(u32, 3), 0), "do not fit"},
		{"size that wraps in bits", auxMember("f", array(array(u32, 1<<29), 1<<30), 0), "do not fit"},
		{"inside a nested struct", auxMember("f", lying, 0), "ends past"},
		{"inside an array element", auxMember("f", array(lying, 1), 0), "ends past"},
		{"type without a size", auxMember("f", &btf.Fwd{Name: "x"}, 0), "unsized"},
	} {
		t.Run(c.name, func(t *testing.T) {
			checkAuxError(t, validateAux(t, &btf.Struct{Size: 8, Members: []btf.Member{c.m}}), c.want)
		})
	}
}

// A type named like one of the SDK's must have its shape, because the encoder
// writes whole addresses into it.
func TestValidatePluginAuxType_SDKTypes(t *testing.T) {
	u32 := &btf.Int{Name: "u32", Size: 4}
	uchar := &btf.Int{Name: "unsigned char", Size: 1}
	u8 := &btf.Typedef{Name: "__u8", Type: uchar}
	s8 := &btf.Int{Name: "signed char", Size: 1, Encoding: btf.Signed}
	bytesOf := func(n uint32) btf.Type { return &btf.Array{Index: u32, Type: u8, Nelems: n} }
	typedef := func(name string, n uint32) btf.Type { return &btf.Typedef{Name: name, Type: bytesOf(n)} }
	prefix := func(name string, plen, addr btf.Type) btf.Type {
		return &btf.Struct{Name: name, Size: 24, Members: []btf.Member{
			auxMember("prefix_len", plen, 0), auxMember("addr", addr, 8)}}
	}
	// withMember is a sound IPv6 prefix with one more member.
	withMember := func(m btf.Member) btf.Type {
		return &btf.Struct{Name: "vinbero_ipv6_prefix_t", Size: 24, Members: []btf.Member{
			auxMember("prefix_len", u8, 0), auxMember("addr", bytesOf(16), 4), m}}
	}
	for _, c := range []struct {
		name string
		t    btf.Type
		want string
	}{
		{"mac", typedef("vinbero_mac_t", 6), ""},
		{"ipv4", typedef("vinbero_ipv4_t", 4), ""},
		{"ipv6", typedef("vinbero_ipv6_t", 16), ""},
		{"ipv4 prefix", prefix("vinbero_ipv4_prefix_t", u8, typedef("vinbero_ipv4_t", 4)), ""},
		{"ipv6 prefix", prefix("vinbero_ipv6_prefix_t", u8, typedef("vinbero_ipv6_t", 16)), ""},
		{"ipv6 prefix with a plain array", prefix("vinbero_ipv6_prefix_t", u8, bytesOf(16)), ""},
		{"the plugin's own prefix type", prefix("my_prefix", u32, bytesOf(8)), ""},
		{"mac of 8 bytes", typedef("vinbero_mac_t", 8), "must be __u8[6]"},
		{"ipv4 as a number", &btf.Typedef{Name: "vinbero_ipv4_t", Type: u32}, "must be __u8[4]"},
		{"ipv6 of 8 bytes", typedef("vinbero_ipv6_t", 8), "must be __u8[16]"},
		{"ipv6 prefix with half an address", prefix("vinbero_ipv6_prefix_t", u8, bytesOf(8)), "addr[16]"},
		{"ipv4 prefix with an ipv6 address", prefix("vinbero_ipv4_prefix_t", u8, bytesOf(16)), "addr[4]"},
		{"prefix_len of 4 bytes", prefix("vinbero_ipv6_prefix_t", u32, bytesOf(16)), "one __u8 prefix_len"},
		{"signed prefix_len", prefix("vinbero_ipv6_prefix_t", s8, bytesOf(16)), "one __u8 prefix_len"},
		{"two addr members", withMember(btf.Member{Name: "addr", Type: u32, Offset: 20 * 8}), "one __u8 addr[16]"},
		{"two prefix_len members", withMember(btf.Member{Name: "prefix_len", Type: &btf.Struct{Name: "empty"}, Offset: 24 * 8}), "one __u8 prefix_len"},
		{"addr as a bitfield", &btf.Struct{Name: "vinbero_ipv6_prefix_t", Size: 24, Members: []btf.Member{
			auxMember("prefix_len", u8, 0), {Name: "addr", Type: bytesOf(16), Offset: 23 * 8, BitfieldSize: 1}}}, "one __u8 addr[16]"},
		{"prefix_len as a bitfield", &btf.Struct{Name: "vinbero_ipv6_prefix_t", Size: 24, Members: []btf.Member{
			{Name: "prefix_len", Type: u8, BitfieldSize: 4}, auxMember("addr", bytesOf(16), 8)}}, "one __u8 prefix_len"},
		{"prefix without members", &btf.Struct{Name: "vinbero_ipv6_prefix_t", Size: 24}, "one __u8 prefix_len"},
		{"addr inside a byte", &btf.Struct{Name: "vinbero_ipv4_prefix_t", Size: 8, Members: []btf.Member{
			auxMember("prefix_len", u8, 0), {Name: "addr", Type: bytesOf(4), Offset: 4}}}, "one __u8 addr[4]"},
		{"prefix_len inside a byte", &btf.Struct{Name: "vinbero_ipv4_prefix_t", Size: 8, Members: []btf.Member{
			{Name: "prefix_len", Type: u8, Offset: 4}, auxMember("addr", bytesOf(4), 4)}}, "one __u8 prefix_len"},
	} {
		t.Run(c.name, func(t *testing.T) {
			checkAuxError(t, validateAux(t, &btf.Struct{Size: 24, Members: []btf.Member{auxMember("f", c.t, 0)}}), c.want)
		})
	}
}
