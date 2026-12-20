package bpf

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
)

// Limits on a plugin ELF. The parser allocates what the headers and the BTF
// declare before anything else looks at the plugin, and a refused allocation
// ends the process, so the declared sizes are checked first. The sample
// plugins are below 100 KiB with 18 KiB of BTF; the whole vinbero data plane
// is 3 MiB with 90 KiB of BTF.
const (
	// MaxPluginELFSize bounds the ELF file itself.
	MaxPluginELFSize = 4 << 20
	// maxPluginDeclaredSize bounds the sum of the sizes the section headers
	// declare (for .bss, memory the file does not hold), and the size of
	// .kconfig.
	maxPluginDeclaredSize = 16 << 20
	// maxPluginBTFSize bounds .BTF. The BTF decoder recurses once per nested
	// type, and a chain of a few MiB overflows the goroutine stack.
	maxPluginBTFSize = 512 << 10
	// maxPluginMapsSize bounds .maps. The parser allocates 32 bytes for each
	// aligned slot of a .values array.
	maxPluginMapsSize = 1 << 20
)

// LoadPluginCollectionSpec parses a plugin ELF the caller does not trust. An
// ELF whose declared sizes are out of proportion is refused before
// cilium/ebpf allocates them, and a panic of the parser is returned as an
// error.
func LoadPluginCollectionSpec(raw []byte) (spec *ebpf.CollectionSpec, err error) {
	defer func() {
		if r := recover(); r != nil {
			spec, err = nil, fmt.Errorf("malformed ELF: parser panicked: %v", r)
		}
	}()
	if err := checkPluginELF(raw); err != nil {
		return nil, err
	}
	return ebpf.LoadCollectionSpecFromReader(bytes.NewReader(raw))
}

func checkPluginELF(raw []byte) error {
	if len(raw) > MaxPluginELFSize {
		return fmt.Errorf("ELF is %d bytes, the limit is %d", len(raw), MaxPluginELFSize)
	}
	f, err := elf.NewFile(bytes.NewReader(raw))
	if err != nil {
		return err
	}
	if err := checkPluginSections(f); err != nil {
		return err
	}
	if err := checkPluginLineInfo(f); err != nil {
		return err
	}
	types, err := btf.LoadSpecFromReader(bytes.NewReader(raw))
	if errors.Is(err, btf.ErrNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("load BTF: %w", err)
	}
	if err := checkPluginMapDefs(f, types); err != nil {
		return err
	}
	return checkPluginKconfig(types)
}

// checkPluginSections bounds the sizes the section headers declare.
func checkPluginSections(f *elf.File) error {
	var total uint64
	for _, sec := range f.Sections {
		// The total never exceeds the limit, so the subtraction cannot wrap.
		if sec.Size > maxPluginDeclaredSize-total {
			return fmt.Errorf("section %q declares %d bytes; all sections together may declare at most %d",
				sec.Name, sec.Size, maxPluginDeclaredSize)
		}
		total += sec.Size
		if sec.Name == ".BTF" && sec.Size > maxPluginBTFSize {
			return fmt.Errorf("section .BTF is %d bytes, the limit is %d", sec.Size, maxPluginBTFSize)
		}
		if sec.Name == ".maps" && sec.Size > maxPluginMapsSize {
			return fmt.Errorf("section .maps is %d bytes, the limit is %d", sec.Size, maxPluginMapsSize)
		}
		// The size of these is not the one counted above: code is
		// decompressed to the end of the stream whatever size is declared,
		// and the size of a .zdebug section is only read when it is opened.
		compressedCode := sec.Flags&elf.SHF_COMPRESSED != 0 && sec.Flags&elf.SHF_EXECINSTR != 0
		if compressedCode || strings.HasPrefix(sec.Name, ".zdebug") {
			return fmt.Errorf("section %q is compressed, which is not supported", sec.Name)
		}
	}
	return nil
}

// checkPluginLineInfo checks the record counts in the line_info part of
// .BTF.ext against the bytes that follow them: the parser allocates the
// records before it reads them. The other parts are read record by record. A
// truncated header is left for the parser to report.
func checkPluginLineInfo(f *elf.File) error {
	sec := f.Section(".BTF.ext")
	if sec == nil || sec.ReaderAt == nil {
		return nil
	}
	// The parser reads through ReaderAt, which ignores the section type.
	ext, err := io.ReadAll(io.NewSectionReader(sec.ReaderAt, 0, int64(sec.Size)))
	if err != nil {
		return fmt.Errorf("read .BTF.ext: %w", err)
	}
	var hdr struct {
		Magic                    uint16
		Version, Flags           uint8
		HdrLen                   uint32
		FuncInfoOff, FuncInfoLen uint32
		LineInfoOff, LineInfoLen uint32
	}
	if _, err := binary.Decode(ext, f.ByteOrder, &hdr); err != nil {
		return nil
	}
	// The parser adds these as uint32 too, so a wrapped sum is the same here.
	start := min(uint64(hdr.HdrLen+hdr.LineInfoOff), uint64(len(ext)))
	info := ext[start:]
	info = info[:min(uint64(hdr.LineInfoLen), uint64(len(info)))]
	if len(info) < 4 {
		return nil
	}
	recordSize := uint64(f.ByteOrder.Uint32(info))
	info = info[4:]
	for len(info) >= 8 {
		count := f.ByteOrder.Uint32(info[4:])
		info = info[8:]
		size := uint64(count) * recordSize
		if size > uint64(len(info)) {
			return fmt.Errorf(".BTF.ext declares %d line info records, more than it holds", count)
		}
		info = info[size:]
	}
	return nil
}

// checkPluginMapDefs checks that the map definitions fit in .maps: the parser
// sizes a .values array from the BTF alone.
func checkPluginMapDefs(f *elf.File, types *btf.Spec) error {
	sec := f.Section(".maps")
	if sec == nil {
		return nil
	}
	if uint32(sec.Addralign) == 0 {
		return fmt.Errorf("section .maps has alignment %d", sec.Addralign)
	}
	var defs *btf.Datasec
	if err := types.TypeByName(".maps", &defs); err != nil {
		return fmt.Errorf("find .maps in BTF: %w", err)
	}
	left := sec.Size
	for _, v := range defs.Vars {
		if uint64(v.Size) > left {
			return fmt.Errorf("the map definitions in BTF are larger than section .maps (%d bytes)", sec.Size)
		}
		left -= uint64(v.Size)
		va, ok := v.Type.(*btf.Var)
		if !ok {
			continue
		}
		def, ok := btf.UnderlyingType(va.Type).(*btf.Struct)
		if !ok {
			continue
		}
		if err := checkValuesOffset(def, v.Size, true); err != nil {
			return fmt.Errorf("map %s: %w", va.Name, err)
		}
	}
	return nil
}

// checkValuesOffset checks that the .values array of a map definition starts
// inside the definition; the parser takes what lies between that start and
// the end of the definition as its length, which would wrap otherwise. The
// definition of an inner map is measured against the same variable.
func checkValuesOffset(def *btf.Struct, size uint32, outer bool) error {
	for _, m := range def.Members {
		if m.Name != "values" {
			continue
		}
		if m.Offset.Bytes() > size {
			return fmt.Errorf("values start at byte %d of a %d byte definition", m.Offset.Bytes(), size)
		}
		if inner := valuesMapDef(m.Type); outer && inner != nil {
			return checkValuesOffset(inner, size, false)
		}
	}
	return nil
}

// valuesMapDef returns the inner map definition a .values member points to,
// or nil when it holds something else.
func valuesMapDef(t btf.Type) *btf.Struct {
	arr, ok := t.(*btf.Array)
	if !ok {
		return nil
	}
	ptr, ok := arr.Type.(*btf.Pointer)
	if !ok {
		return nil
	}
	def, _ := ptr.Target.(*btf.Struct)
	return def
}

// checkPluginKconfig bounds .kconfig. It has no section: the BTF library lays
// the variables out from their types, and the loader allocates the result. The
// layout is computed in 32 bits, so each variable must also end inside it.
func checkPluginKconfig(types *btf.Spec) error {
	var kconfig *btf.Datasec
	err := types.TypeByName(".kconfig", &kconfig)
	if errors.Is(err, btf.ErrNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("find .kconfig in BTF: %w", err)
	}
	if kconfig.Size > maxPluginDeclaredSize {
		return fmt.Errorf(".kconfig variables declare %d bytes, the limit is %d", kconfig.Size, maxPluginDeclaredSize)
	}
	for _, v := range kconfig.Vars {
		size, err := btf.Sizeof(v.Type.(*btf.Var).Type)
		if err != nil {
			return fmt.Errorf("size of a .kconfig variable: %w", err)
		}
		if size > int(kconfig.Size) || uint64(v.Offset)+uint64(size) > uint64(kconfig.Size) {
			return fmt.Errorf(".kconfig variable %s does not fit in the %d bytes of .kconfig", v.Type.TypeName(), kconfig.Size)
		}
	}
	return nil
}
