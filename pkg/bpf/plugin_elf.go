package bpf

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
)

// Limits on a plugin ELF. The parser allocates what the headers and the BTF
// declare before anything else looks at the plugin, and a refused allocation
// ends the process, so the declared sizes are checked first. The sample
// plugins are below 100 KiB with 18 KiB of BTF; the whole vinbero data plane
// is 3 MiB with 90 KiB of BTF (it is no plugin, and its 47 programs are over
// maxPluginCopiedSize). Within the limits, the ELFs built to cost the most
// each took up to 250 MB to parse (a deep type chain, mostly stack; 16 MiB of
// relocations, in tables of about 13 bytes per byte), plus the copies, which
// the budget bounds at 128 MiB. One ELF that combines them has not been
// measured.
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
	// maxPluginSections bounds the number of sections.
	maxPluginSections = 512
	// maxPluginKconfigVars bounds the variables in .kconfig. The parser walks
	// them for each instruction that refers to one.
	maxPluginKconfigVars = 1024
	// maxPluginKconfigName bounds the name of each variable in .kconfig, as
	// the kernel bounds a symbol name (KSYM_NAME_LEN). For each instruction
	// that loads an undefined global symbol, the parser compares its name
	// with the name of every variable there.
	maxPluginKconfigName = 512
	// maxPluginCopiedSize bounds, in bytes of memory, what the parser copies
	// once per reference: a name for each section, symbol, type or .BTF.ext
	// header that points to it, the called functions for each program, the types of a variable
	// for each variable. Without it an ELF within the other limits costs the
	// square of its size. The samples need less than 2 MiB.
	maxPluginCopiedSize = 128 << 20
	// maxPluginRelocatedNames bounds the bytes of names the parser hashes or
	// compares as it links: for each relocation, and for each call within a
	// section (which names its target without a relocation), it looks up the
	// name of the symbol, and for each load of an undefined symbol it compares
	// that name with the name of every .kconfig variable. 4 GiB of them take about
	// a tenth of a second; the samples take less than 1 MiB.
	maxPluginRelocatedNames = 4 << 30
	// maxPluginSharedTypeName bounds the types in .BTF that share a name
	// the parser, the validator or the server looks up (lookedUpTypeNames),
	// flavours (a suffix from the last "___" on) aside. The BTF library looks
	// a type up among every type of its name and drops the other flavours one
	// at a time, so a lookup costs the square of their number, and the parser
	// looks up the name of each data section: 40,000 flavours of one name
	// take more than a tenth of a second per lookup. The BTF of a whole Linux
	// 7.0 kernel has at most 272 types of one name (bpf_kfunc declaration
	// tags). Other names are not bounded: clang names the static variable of
	// each bpf_printk in a function f "f.____fmt.N", all "f._" up to the last
	// "___".
	maxPluginSharedTypeName = 512
)

// How the parser's copies relate to what the file holds.
const (
	// The ELF is opened, and its symbols are read, twice by the checks here
	// and twice by the parser.
	elfNameCopies = 4
	// A CO-RE access string such as "0:1:2" is copied, split, and parsed
	// into an int per index: up to 13 bytes for each byte of it, rounded up
	// by the allocator.
	accessStringFactor = 20
	// The types are decoded once by the checks and once by the parser.
	btfDecodes = 2
	// An 8 byte instruction takes 24 bytes.
	parsedCodeFactor = 3
	// A decoded type, one of its members, and the slot for the tags of one
	// function parameter.
	parsedTypeSize, parsedMemberSize, parsedParamTagsSize = 96, 64, 24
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
	copies := copyBudget{left: maxPluginCopiedSize}
	if err := checkPluginSectionNames(raw, &copies); err != nil {
		return err
	}
	f, err := elf.NewFile(bytes.NewReader(raw))
	if err != nil {
		return err
	}
	if err := checkPluginSections(f); err != nil {
		return err
	}
	relocations := pluginRelocations(f)
	variableNames, programs, err := checkPluginSymbols(f, &copies, relocations+pluginInstructions(f))
	if err != nil {
		return err
	}
	typesSize, err := checkPluginTypes(f, &copies, lookedUpTypeNames(f, programs))
	if err != nil {
		return err
	}
	if err := checkPluginLineInfo(f); err != nil {
		return err
	}
	// The BTF library only decodes the types that are looked up, so nothing
	// above has cost more than the size of the file.
	types, err := btf.LoadSpecFromReader(bytes.NewReader(raw))
	if errors.Is(err, btf.ErrNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("load BTF: %w", err)
	}
	if err := checkPluginVariables(f, types, variableNames, typesSize, &copies); err != nil {
		return err
	}
	if err := checkPluginMapDefs(f, types); err != nil {
		return err
	}
	return checkPluginKconfig(types, relocations)
}

// copyBudget is what is left of maxPluginCopiedSize.
type copyBudget struct{ left int }

// take accounts for count copies of size bytes of what.
func (b *copyBudget) take(what string, count, size int) error {
	if size != 0 && count > b.left/size {
		return fmt.Errorf("%s: %d copies of %d bytes exceed the %d bytes the parser may copy in all",
			what, count, size, maxPluginCopiedSize)
	}
	b.left -= count * size
	return nil
}

// longestString returns the length of the longest string in a table of
// NUL-terminated strings.
func longestString(table []byte) int {
	longest := 0
	for s := range bytes.SplitSeq(table, []byte{0}) {
		longest = max(longest, len(s))
	}
	return longest
}

// checkPluginSectionNames bounds the section names. debug/elf copies one per
// section when it opens the file, so the headers are read by hand here. What
// is out of range is left for debug/elf to report.
func checkPluginSectionNames(raw []byte, copies *copyBudget) error {
	if !bytes.HasPrefix(raw, []byte(elf.ELFMAG)) || len(raw) < elf.EI_NIDENT {
		return nil
	}
	if elf.Class(raw[elf.EI_CLASS]) != elf.ELFCLASS64 {
		return fmt.Errorf("not a 64-bit ELF")
	}
	var order binary.ByteOrder = binary.LittleEndian
	if elf.Data(raw[elf.EI_DATA]) == elf.ELFDATA2MSB {
		order = binary.BigEndian
	}
	var hdr elf.Header64
	if _, err := binary.Decode(raw, order, &hdr); err != nil {
		return nil
	}
	// 0 means that the count is kept elsewhere because it is above 65279.
	if hdr.Shoff != 0 && hdr.Shnum == 0 || hdr.Shnum > maxPluginSections {
		return fmt.Errorf("more than %d sections", maxPluginSections)
	}
	at := hdr.Shoff + uint64(hdr.Shstrndx)*uint64(hdr.Shentsize)
	var names elf.Section64
	if _, err := binary.Decode(raw[min(at, uint64(len(raw))):], order, &names); err != nil {
		return nil
	}
	if elf.SectionFlag(names.Flags)&elf.SHF_COMPRESSED != 0 {
		return fmt.Errorf("the section names are compressed, which is not supported")
	}
	table := raw[min(names.Off, uint64(len(raw))):]
	table = table[:min(names.Size, uint64(len(table)))]
	return copies.take("section names", elfNameCopies*int(hdr.Shnum), longestString(table))
}

// checkPluginSymbols bounds the symbol names and the code the parser copies
// for each program, and checks that variables lie inside their section: the
// daemon writes its constants to where the symbol says. It returns the names
// the parser may make variables of, and those it may make programs of.
func checkPluginSymbols(f *elf.File, copies *copyBudget, lookups int) (variables map[string]bool, programs []string, err error) {
	symtab := f.SectionByType(elf.SHT_SYMTAB)
	if symtab == nil {
		return nil, nil, nil // the parser refuses the ELF
	}
	if int(symtab.Link) >= len(f.Sections) || f.Sections[symtab.Link].Type != elf.SHT_STRTAB {
		return nil, nil, fmt.Errorf("the symbol table has no string table")
	}
	names, err := f.Sections[symtab.Link].Data()
	if err != nil {
		return nil, nil, fmt.Errorf("read the symbol names: %w", err)
	}
	longest := longestString(names)
	if err := copies.take("symbol names", elfNameCopies*int(symtab.Size/elf.Sym64Size), longest); err != nil {
		return nil, nil, err
	}
	if err := checkRelocatedNames("symbol names", lookups, longest); err != nil {
		return nil, nil, err
	}
	symbols, err := f.Symbols()
	if err != nil {
		return nil, nil, fmt.Errorf("read the symbols: %w", err)
	}
	variables = map[string]bool{}
	for _, sym := range symbols {
		if int(sym.Section) >= len(f.Sections) {
			continue // not in a section, such as SHN_ABS
		}
		sec := f.Sections[sym.Section]
		if isProgramSymbol(sec, sym) {
			programs = append(programs, sym.Name)
		}
		if !isPluginDataSection(sec.Name) {
			continue
		}
		if sym.Value > sec.Size || sym.Size > sec.Size-sym.Value {
			return nil, nil, fmt.Errorf("symbol %q does not fit in section %q", sym.Name, sec.Name)
		}
		if isVariableSymbol(sym) {
			variables[sym.Name] = true
		}
	}
	code := 0
	for _, sec := range f.Sections {
		if sec.Flags&elf.SHF_EXECINSTR != 0 {
			code += int(sec.Size)
		}
	}
	return variables, programs, copies.take("programs", len(programs), code*parsedCodeFactor)
}

// isVariableSymbol reports whether the parser makes a variable of sym, a
// symbol in a data section: it skips static, hidden and compiler-internal
// ones.
func isVariableSymbol(sym elf.Symbol) bool {
	bind, visibility := elf.ST_BIND(sym.Info), elf.ST_VISIBILITY(sym.Other)
	return (bind == elf.STB_GLOBAL || bind == elf.STB_WEAK) &&
		visibility != elf.STV_HIDDEN && visibility != elf.STV_INTERNAL &&
		!strings.HasPrefix(sym.Name, ".")
}

// isProgramSymbol reports whether the parser may make a program of sym.
// Functions in .text are only called, and clang leaves LBB labels at basic
// blocks.
func isProgramSymbol(sec *elf.Section, sym elf.Symbol) bool {
	if sec.Flags&elf.SHF_EXECINSTR == 0 || sec.Name == ".text" {
		return false
	}
	switch elf.ST_TYPE(sym.Info) {
	case elf.STT_FUNC:
		return true
	case elf.STT_NOTYPE:
		return elf.ST_BIND(sym.Info) != elf.STB_LOCAL || !strings.HasPrefix(sym.Name, "LBB")
	}
	return false
}

// isPluginDataSection matches the sections the parser makes variables from.
func isPluginDataSection(name string) bool {
	return name == ".bss" || strings.HasPrefix(name, ".data") || strings.HasPrefix(name, ".rodata")
}

// checkPluginVariables bounds the types the parser copies for each variable
// BTF lists in a data section under the name of a variable symbol (names);
// the parser skips the others. The list is walked again for each section of
// that name. typesSize, the size of all types, stands for those a variable
// refers to. Like the parser, it takes a section whose Datasec cannot be
// looked up as one without BTF, which makes no variables.
func checkPluginVariables(f *elf.File, types *btf.Spec, names map[string]bool, typesSize int, copies *copyBudget) error {
	perSection := map[string]int{}
	variables := 0
	for _, sec := range f.Sections {
		if !isPluginDataSection(sec.Name) {
			continue
		}
		count, seen := perSection[sec.Name]
		if !seen {
			var vars *btf.Datasec
			if types.TypeByName(sec.Name, &vars) == nil {
				count = countVariables(vars, names)
			}
			perSection[sec.Name] = count
		}
		variables += count
	}
	return copies.take("variables", variables, typesSize)
}

// countVariables counts the variables of vars that are named in names.
func countVariables(vars *btf.Datasec, names map[string]bool) int {
	count := 0
	for _, v := range vars.Vars {
		if names[v.Type.TypeName()] {
			count++
		}
	}
	return count
}

// checkPluginTypes bounds the types in .BTF and the strings they and the CO-RE
// relocations in .BTF.ext refer to, and returns the size of the decoded types.
// The strings are counted where they are referred to: the string table also
// holds the source lines of the line info, which the parser copies once each.
func checkPluginTypes(f *elf.File, copies *copyBudget, lookedUp map[string]bool) (int, error) {
	sec := f.Section(".BTF")
	if sec == nil {
		return 0, nil
	}
	raw, err := sec.Data()
	if err != nil {
		return 0, fmt.Errorf("read .BTF: %w", err)
	}
	decoded, err := decodedTypesSize(raw, f.ByteOrder)
	if err != nil {
		return 0, fmt.Errorf("malformed .BTF: %w", err)
	}
	if err := copies.take("types", btfDecodes, decoded.size); err != nil {
		return 0, err
	}
	if err := copies.take("type names", btfDecodes, decoded.names); err != nil {
		return 0, err
	}
	if err := checkSharedTypeNames(decoded, lookedUp); err != nil {
		return 0, err
	}
	if ext := f.Section(".BTF.ext"); ext != nil {
		if err := copies.take("CO-RE access strings", 1, accessStringsSize(ext, f.ByteOrder, decoded.strings)); err != nil {
			return 0, err
		}
		return decoded.size, copies.take("ext info section names", 1, extInfoNamesSize(ext, f.ByteOrder, decoded.strings))
	}
	return decoded.size, nil
}

// lookedUpTypeNames returns the names, up to the last "___", that the parser,
// the validator and the server look BTF types up by: each section's, those of
// .kconfig, .ksyms and .maps, and <program>_aux for each symbol the parser
// may make a program of. A new lookup by name belongs here. The library cuts
// a name it looks up only at a "___" after its first byte, unlike the names
// it indexes.
func lookedUpTypeNames(f *elf.File, programs []string) map[string]bool {
	names := map[string]bool{}
	add := func(name string) {
		if i := strings.LastIndex(name, "___"); i > 0 {
			name = name[:i]
		}
		if name != "" {
			names[name] = true
		}
	}
	for _, name := range []string{".kconfig", ".ksyms", ".maps"} {
		add(name)
	}
	for _, sec := range f.Sections {
		add(sec.Name)
	}
	for _, program := range programs {
		add(program + "_aux")
	}
	return names
}

// essentialTypeName returns the name of a type up to its last "___", as the
// BTF library's index of names keeps it.
func essentialTypeName(name string) string {
	if i := strings.LastIndex(name, "___"); i != -1 {
		return name[:i]
	}
	return name
}

// checkSharedTypeNames refuses more than maxPluginSharedTypeName types of one
// of the names lookedUp, counted as the BTF library indexes them: up to the
// last "___". Anonymous types are not indexed.
func checkSharedTypeNames(decoded btfTypes, lookedUp map[string]bool) error {
	counts := make(map[string]int)
	for _, off := range decoded.typeNames {
		n := decoded.strings.length(off)
		if n == 0 {
			continue
		}
		name := essentialTypeName(string(decoded.table[off : int(off)+n]))
		if !lookedUp[name] {
			continue
		}
		counts[name]++
		if counts[name] > maxPluginSharedTypeName {
			return fmt.Errorf("more than %d types share the name %.64q in .BTF", maxPluginSharedTypeName, name)
		}
	}
	return nil
}

// extInfoNamesSize returns what the parser's copies of the section names in
// .BTF.ext take. Each of the func_info, line_info and CO-RE relocation parts
// is a list of headers, each naming a section and followed by its records,
// and the parser copies the name of every header, however many name the same
// section. It reads all three parts, as the checks here do, and stops at the
// first header whose records the part does not hold.
func extInfoNamesSize(sec *elf.Section, order binary.ByteOrder, table btfStrings) int {
	if sec.ReaderAt == nil {
		return 0
	}
	ext, err := io.ReadAll(io.NewSectionReader(sec.ReaderAt, 0, int64(sec.Size)))
	if err != nil {
		return 0 // checkPluginLineInfo refuses it
	}
	var hdr struct {
		Magic                    uint16
		Version, Flags           uint8
		HdrLen                   uint32
		FuncInfoOff, FuncInfoLen uint32
		LineInfoOff, LineInfoLen uint32
		COREReloOff, COREReloLen uint32
	}
	if _, err := binary.Decode(ext, order, &hdr); err != nil {
		return 0
	}
	// The parser adds the offsets as uint32 too.
	return extInfoPartNamesSize(ext, hdr.HdrLen+hdr.FuncInfoOff, hdr.FuncInfoLen, order, table) +
		extInfoPartNamesSize(ext, hdr.HdrLen+hdr.LineInfoOff, hdr.LineInfoLen, order, table) +
		extInfoPartNamesSize(ext, hdr.HdrLen+hdr.COREReloOff, hdr.COREReloLen, order, table)
}

func extInfoPartNamesSize(ext []byte, off, length uint32, order binary.ByteOrder, table btfStrings) int {
	part := ext[min(uint64(off), uint64(len(ext))):]
	part = part[:min(uint64(length), uint64(len(part)))]
	if len(part) < 4 {
		return 0
	}
	recordSize := uint64(order.Uint32(part))
	size := 0
	for part = part[4:]; len(part) >= 8; {
		size += table.copied(order.Uint32(part))
		records := uint64(order.Uint32(part[4:])) * recordSize
		part = part[8:]
		if records > uint64(len(part)) {
			break
		}
		part = part[records:]
	}
	return size
}

// btfTypes is what decoding the types of a .BTF section takes, roughly, in
// memory: the types themselves and the names they refer to. strings is the
// string table.
type btfTypes struct {
	size, names int
	strings     btfStrings
	// table is the string table, and typeNames the offset of each type's
	// name in it.
	table     []byte
	typeNames []uint32
}

// btfStrings holds, for each offset into a BTF string table, the length of the
// string that starts there.
type btfStrings []uint32

func newBTFStrings(table []byte) btfStrings {
	lengths := make(btfStrings, len(table)+1)
	for i := len(table) - 1; i >= 0; i-- {
		if table[i] != 0 {
			lengths[i] = lengths[i+1] + 1
		}
	}
	return lengths
}

// length returns the length of the string at off, 0 for an offset out of
// range, which the decoder refuses.
func (s btfStrings) length(off uint32) int {
	if uint64(off) >= uint64(len(s)) {
		return 0
	}
	return int(s[off])
}

// copied returns what a copy of the string at off takes: the allocator rounds
// it up by at most half and 16 bytes. An empty string is not allocated.
func (s btfStrings) copied(off uint32) int {
	n := s.length(off)
	if n == 0 {
		return 0
	}
	return n + n/2 + 16
}

// longest returns the length of the longest string.
func (s btfStrings) longest() int {
	return int(slices.Max(s))
}

// decodedTypesSize returns roughly the memory the types of a .BTF section take
// once they are decoded. It reads the wire format by hand, because the BTF
// library only tells by decoding them: a function with tags gets a slot for
// each parameter of its prototype, which many functions can share, and each
// type, member, parameter and enum value gets a copy of its name.
func decodedTypesSize(raw []byte, order binary.ByteOrder) (btfTypes, error) {
	var hdr struct {
		Magic            uint16
		Version, Flags   uint8
		HdrLen           uint32
		TypeOff, TypeLen uint32
		StrOff, StrLen   uint32
	}
	if _, err := binary.Decode(raw, order, &hdr); err != nil {
		return btfTypes{}, err
	}
	start := uint64(hdr.HdrLen) + uint64(hdr.TypeOff)
	end := start + uint64(hdr.TypeLen)
	strStart := uint64(hdr.HdrLen) + uint64(hdr.StrOff)
	strEnd := strStart + uint64(hdr.StrLen)
	if hdr.Magic != 0xeb9f || end > uint64(len(raw)) || strEnd > uint64(len(raw)) {
		return btfTypes{}, fmt.Errorf("bad header")
	}
	decoded := btfTypes{strings: newBTFStrings(raw[strStart:strEnd]), table: raw[strStart:strEnd]}
	types := raw[start:end]
	params := []int{0}      // by type ID, 0 for what is not a prototype
	var prototypes []uint32 // of each function
	for len(types) > 0 {
		if len(types) < 12 {
			return btfTypes{}, io.ErrUnexpectedEOF
		}
		info, ref := order.Uint32(types[4:]), order.Uint32(types[8:])
		kind, count := info>>24&0x1f, int(info&0xffff)
		fixed, perMember := btfKindData(kind)
		if perMember == 0 {
			count = 0
		}
		length := 12 + fixed + count*perMember
		if length > len(types) {
			return btfTypes{}, io.ErrUnexpectedEOF
		}
		decoded.names += decoded.strings.copied(order.Uint32(types))
		decoded.typeNames = append(decoded.typeNames, order.Uint32(types))
		if kind != btfKindDatasec {
			decoded.names += memberNames(types[12+fixed:length], perMember, order, decoded.strings)
		}
		types = types[length:]
		decoded.size += parsedTypeSize + count*parsedMemberSize
		params = append(params, 0)
		switch kind {
		case btfKindFunc:
			prototypes = append(prototypes, ref)
		case btfKindFuncProto:
			params[len(params)-1] = count
		}
	}
	for _, id := range prototypes {
		if uint64(id) < uint64(len(params)) {
			decoded.size += params[id] * parsedParamTagsSize
		}
	}
	return decoded, nil
}

// memberNames returns what the copies of the names of the members, the
// parameters or the enum values in data take. Each record starts with the
// offset of its name.
func memberNames(data []byte, recordSize int, order binary.ByteOrder, table btfStrings) int {
	names := 0
	for ; recordSize > 0 && len(data) >= recordSize; data = data[recordSize:] {
		names += table.copied(order.Uint32(data))
	}
	return names
}

// accessStringsSize returns what the CO-RE access strings in .BTF.ext take once
// they are parsed. The records are read as the parser reads them: the CO-RE
// header follows the 24 bytes of the first header whatever length that
// declares. When they cannot be read, every 16 bytes of the section count as a
// relocation with the longest string.
func accessStringsSize(sec *elf.Section, order binary.ByteOrder, table btfStrings) int {
	ext, err := io.ReadAll(io.NewSectionReader(sec.ReaderAt, 0, int64(sec.Size)))
	if size, ok := coreAccessStrings(ext, order, table); err == nil && ok {
		return size
	}
	return int(sec.Size/16) * accessStringFactor * (table.longest() + 1)
}

func coreAccessStrings(ext []byte, order binary.ByteOrder, table btfStrings) (int, bool) {
	var hdr struct {
		Magic                    uint16
		Version, Flags           uint8
		HdrLen                   uint32
		FuncInfoOff, FuncInfoLen uint32
		LineInfoOff, LineInfoLen uint32
		COREReloOff, COREReloLen uint32
	}
	if _, err := binary.Decode(ext, order, &hdr); err != nil {
		return 0, false
	}
	// The parser adds these as uint32 too.
	start := uint64(hdr.HdrLen + hdr.COREReloOff)
	if hdr.COREReloLen == 0 {
		return 0, true
	}
	if start > uint64(len(ext)) || uint64(hdr.COREReloLen) > uint64(len(ext))-start {
		return 0, false
	}
	relos := ext[start : start+uint64(hdr.COREReloLen)]
	const recordSize = 16
	if len(relos) < 4 || order.Uint32(relos) != recordSize {
		return 0, false
	}
	size := 0
	for relos = relos[4:]; len(relos) > 0; {
		if len(relos) < 8 {
			return 0, false
		}
		count := uint64(order.Uint32(relos[4:]))
		relos = relos[8:]
		if count*recordSize > uint64(len(relos)) {
			return 0, false
		}
		for range count {
			size += accessStringFactor * (table.length(order.Uint32(relos[8:])) + 1)
			relos = relos[recordSize:]
		}
	}
	return size, true
}

// BTF kinds, from include/uapi/linux/btf.h.
const (
	btfKindInt       = 1
	btfKindArray     = 3
	btfKindStruct    = 4
	btfKindUnion     = 5
	btfKindEnum      = 6
	btfKindFunc      = 12
	btfKindFuncProto = 13
	btfKindVar       = 14
	btfKindDatasec   = 15
	btfKindDeclTag   = 17
	btfKindEnum64    = 19
)

// btfKindData returns how many bytes follow the 12 bytes common to every type:
// a fixed part, and one per member. The kinds not listed have neither.
func btfKindData(kind uint32) (fixed, perMember int) {
	switch kind {
	case btfKindInt, btfKindVar, btfKindDeclTag:
		return 4, 0
	case btfKindArray:
		return 12, 0
	case btfKindStruct, btfKindUnion, btfKindDatasec, btfKindEnum64:
		return 0, 12
	case btfKindEnum, btfKindFuncProto:
		return 0, 8
	}
	return 0, 0
}

// checkPluginSections bounds the sizes the section headers declare, and
// refuses sections the parser would read in another way than the checks.
func checkPluginSections(f *elf.File) error {
	limits := map[string]uint64{".BTF": maxPluginBTFSize, ".maps": maxPluginMapsSize, ".BTF.ext": maxPluginDeclaredSize}
	seen := map[string]bool{}
	var total uint64
	for _, sec := range f.Sections {
		// The total never exceeds the limit, so the subtraction cannot wrap.
		if sec.Size > maxPluginDeclaredSize-total {
			return fmt.Errorf("section %q declares %d bytes; all sections together may declare at most %d",
				sec.Name, sec.Size, maxPluginDeclaredSize)
		}
		total += sec.Size
		if limit, ok := limits[sec.Name]; ok {
			if sec.Size > limit {
				return fmt.Errorf("section %s is %d bytes, the limit is %d", sec.Name, sec.Size, limit)
			}
			// The checks read the first, the parser may read the last.
			if seen[sec.Name] {
				return fmt.Errorf("more than one section %s", sec.Name)
			}
			seen[sec.Name] = true
		}
		if isCompressed(sec) && !isDebugInfo(sec) {
			return fmt.Errorf("section %q is compressed, which is not supported", sec.Name)
		}
	}
	return nil
}

// isCompressed covers SHF_COMPRESSED and the older .zdebug names. The parser
// may read such a section to the end of the stream whatever size it declares.
func isCompressed(sec *elf.Section) bool {
	return sec.Flags&elf.SHF_COMPRESSED != 0 || strings.HasPrefix(sec.Name, ".zdebug")
}

// isDebugInfo reports whether sec is debug information, which the parser never
// opens.
func isDebugInfo(sec *elf.Section) bool {
	named := strings.HasPrefix(sec.Name, ".debug") || strings.HasPrefix(sec.Name, ".zdebug")
	return named && sec.Type == elf.SHT_PROGBITS && sec.Flags&elf.SHF_EXECINSTR == 0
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
		if err := checkValues(def, v.Size, uint32(sec.Addralign), true); err != nil {
			return fmt.Errorf("map %s: %w", va.Name, err)
		}
	}
	return nil
}

// checkValues checks the .values array of a map definition. The parser divides
// its length by the alignment of .maps, which ELF otherwise lets be 0, and it
// takes what lies between the start of the array and the end of the
// definition as that length, which would wrap if the array started outside.
// The definition of an inner map is measured against the same variable.
func checkValues(def *btf.Struct, size, align uint32, outer bool) error {
	for _, m := range def.Members {
		if m.Name != "values" {
			continue
		}
		if align == 0 {
			return fmt.Errorf("values in section .maps, which has alignment 0")
		}
		if m.Offset.Bytes() > size {
			return fmt.Errorf("values start at byte %d of a %d byte definition", m.Offset.Bytes(), size)
		}
		if inner := valuesMapDef(m.Type); outer && inner != nil {
			return checkValues(inner, size, align, false)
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

// pluginRelocations returns how many relocations the parser may apply at
// most: it refuses an entry of less than 16 bytes.
func pluginRelocations(f *elf.File) int {
	n := 0
	for _, sec := range f.Sections {
		if sec.Type == elf.SHT_REL {
			n += int(sec.Size / 16)
		}
	}
	return n
}

// pluginInstructions returns how many instructions the code sections hold,
// counting each section header, as the parser does.
func pluginInstructions(f *elf.File) int {
	n := 0
	for _, sec := range f.Sections {
		if sec.Type == elf.SHT_PROGBITS && sec.Flags&elf.SHF_EXECINSTR != 0 {
			n += int(sec.Size / asm.InstructionSize)
		}
	}
	return n
}

// checkRelocatedNames checks that looking up names bytes of what lookups
// times stays within maxPluginRelocatedNames.
func checkRelocatedNames(what string, lookups, names int) error {
	if names != 0 && lookups > maxPluginRelocatedNames/names {
		return fmt.Errorf("%s: %d lookups of %d bytes each exceed the %d bytes the parser may look up in all",
			what, lookups, names, maxPluginRelocatedNames)
	}
	return nil
}

// checkPluginKconfig bounds .kconfig. It has no section: the BTF library lays
// the variables out from their types, and the loader allocates the result. The
// layout is computed in 32 bits, so each variable must also end inside it.
func checkPluginKconfig(types *btf.Spec, relocations int) error {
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
	if len(kconfig.Vars) > maxPluginKconfigVars {
		return fmt.Errorf(".kconfig has %d variables, the limit is %d", len(kconfig.Vars), maxPluginKconfigVars)
	}
	names := 0
	for _, v := range kconfig.Vars {
		names += len(v.Type.TypeName())
		if name := v.Type.TypeName(); len(name) > maxPluginKconfigName {
			return fmt.Errorf(".kconfig variable %.32s... has a name of %d bytes, the limit is %d", name, len(name), maxPluginKconfigName)
		}
		size, err := btf.Sizeof(v.Type.(*btf.Var).Type)
		if err != nil {
			return fmt.Errorf("size of a .kconfig variable: %w", err)
		}
		if size > int(kconfig.Size) || uint64(v.Offset)+uint64(size) > uint64(kconfig.Size) {
			return fmt.Errorf(".kconfig variable %s does not fit in the %d bytes of .kconfig", v.Type.TypeName(), kconfig.Size)
		}
	}
	return checkRelocatedNames(".kconfig variable names", relocations, names)
}
