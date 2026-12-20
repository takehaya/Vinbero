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
