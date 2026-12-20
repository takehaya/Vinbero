package bpf

import (
	"fmt"

	"github.com/cilium/ebpf/btf"
)

// maxPluginAuxDepth bounds how deeply the types of an aux struct nest, each
// struct, array, typedef and qualifier being one level.
const maxPluginAuxDepth = 32

// ValidatePluginAuxLayout checks the types below a plugin's aux struct, so
// that a JSON payload can be encoded against it: every member lies inside its
// struct, the types named like the SDK's have the SDK's shape, and the nesting
// ends. The BTF comes from the plugin's ELF, and nothing but the compiler that
// wrote it keeps these true. Types the encoder refuses (unions, enums, pointers) are not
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
		if err := checkSDKArray(tt); err != nil {
			return 0, err
		}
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
	if err := checkSDKPrefix(s); err != nil {
		return 0, err
	}
	height := 0
	for _, m := range s.Members {
		h, err := l.height(m.Type, depth+1)
		if err != nil {
			return 0, fmt.Errorf("field %q: %w", m.Name, err)
		}
		if err := checkMemberFits(s, m); err != nil {
			return 0, fmt.Errorf("field %q: %w", m.Name, err)
		}
		height = max(height, h+1)
	}
	l[s] = height
	return height, nil
}

var errPluginAuxTooDeep = fmt.Errorf("types nest more than %d levels deep or refer to themselves", maxPluginAuxDepth)

// sdkAuxArrays and sdkAuxPrefixes hold the address length, in bytes, of the
// types of sdk/c/include/vinbero/types.h that the encoder recognises by name.
var (
	sdkAuxArrays   = map[string]uint32{"vinbero_mac_t": 6, "vinbero_ipv4_t": 4, "vinbero_ipv6_t": 16}
	sdkAuxPrefixes = map[string]uint32{"vinbero_ipv4_prefix_t": 4, "vinbero_ipv6_prefix_t": 16}
)

// checkSDKArray checks a typedef the encoder fills from a MAC or IP address
// string.
func checkSDKArray(td *btf.Typedef) error {
	if n, ok := sdkAuxArrays[td.Name]; ok && !isU8Array(td.Type, n) {
		return fmt.Errorf("%s must be __u8[%d] as in the SDK", td.Name, n)
	}
	return nil
}

// checkSDKPrefix checks a struct the encoder fills from a CIDR string: it
// writes one byte to prefix_len and a whole address to addr, each from the
// byte its member starts at. The padding is free.
func checkSDKPrefix(s *btf.Struct) error {
	n, ok := sdkAuxPrefixes[s.Name]
	if !ok {
		return nil
	}
	var lens, addrs int
	shaped := true
	for _, m := range s.Members {
		switch m.Name {
		case "prefix_len":
			lens++
			shaped = shaped && wholeBytes(m) && isU8(m.Type)
		case "addr":
			addrs++
			shaped = shaped && wholeBytes(m) && isU8Array(m.Type, n)
		}
	}
	if !shaped || lens != 1 || addrs != 1 {
		return fmt.Errorf("struct %s must have one __u8 prefix_len and one __u8 addr[%d], each starting at a byte, as in the SDK", s.Name, n)
	}
	return nil
}

// wholeBytes reports whether m is not a bitfield and starts at a byte.
func wholeBytes(m btf.Member) bool {
	return m.BitfieldSize == 0 && m.Offset%8 == 0
}

func isU8(t btf.Type) bool {
	i, ok := btf.UnderlyingType(t).(*btf.Int)
	return ok && i.Size == 1 && i.Encoding != btf.Signed
}

func isU8Array(t btf.Type, n uint32) bool {
	a, ok := btf.UnderlyingType(t).(*btf.Array)
	return ok && a.Nelems == n && isU8(a.Type)
}

// checkMemberFits checks that m lies inside s.
func checkMemberFits(s *btf.Struct, m btf.Member) error {
	bits := uint64(m.BitfieldSize)
	if bits == 0 {
		size, err := btf.Sizeof(m.Type)
		if err != nil {
			return err
		}
		// Compared before the multiplication, which could wrap.
		if uint64(size) > uint64(s.Size) {
			return fmt.Errorf("%d bytes do not fit in the %d bytes of struct %q", size, s.Size, s.Name)
		}
		bits = uint64(size) * 8
	}
	if uint64(m.Offset)+bits > uint64(s.Size)*8 {
		return fmt.Errorf("ends past the %d bytes of struct %q", s.Size, s.Name)
	}
	return nil
}
