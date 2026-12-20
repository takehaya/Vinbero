package bpf

import (
	"fmt"

	"github.com/cilium/ebpf/btf"
)

// maxPluginAuxDepth bounds how deeply the types of an aux struct nest, each
// struct, array, typedef and qualifier being one level.
const maxPluginAuxDepth = 32

// ValidatePluginAuxLayout checks the types below a plugin's aux struct, so
// that a JSON payload can be encoded against it: the BTF comes from the
// plugin's ELF, and only a compiler keeps its types from referring to
// themselves. Types the encoder refuses (unions, enums, pointers) are not
// descended into, because the plugin can still use its other fields.
func ValidatePluginAuxLayout(t *btf.Struct) error {
	_, err := auxLayout{}.height(t, 0)
	return err
}

// auxLayout holds the height of each struct already checked, so that a struct
// reached by many paths is walked once.
type auxLayout map[*btf.Struct]int

// height returns the number of levels below t, which is itself depth levels
// below the aux struct.
func (l auxLayout) height(t btf.Type, depth int) (int, error) {
	if depth > maxPluginAuxDepth {
		return 0, errPluginAuxTooDeep
	}
	var inner btf.Type
	switch tt := t.(type) {
	case *btf.Struct:
		return l.structHeight(tt, depth)
	case *btf.Typedef:
		inner = tt.Type
	case *btf.Volatile:
		inner = tt.Type
	case *btf.Const:
		inner = tt.Type
	case *btf.Array:
		inner = tt.Type
	default:
		return 0, nil
	}
	h, err := l.height(inner, depth+1)
	return h + 1, err
}

func (l auxLayout) structHeight(s *btf.Struct, depth int) (int, error) {
	if h, ok := l[s]; ok {
		if depth+h > maxPluginAuxDepth {
			return 0, errPluginAuxTooDeep
		}
		return h, nil
	}
	height := 0
	for _, m := range s.Members {
		h, err := l.height(m.Type, depth+1)
		if err != nil {
			return 0, fmt.Errorf("field %q: %w", m.Name, err)
		}
		height = max(height, h+1)
	}
	l[s] = height
	return height, nil
}

var errPluginAuxTooDeep = fmt.Errorf("types nest more than %d levels deep or refer to themselves", maxPluginAuxDepth)
