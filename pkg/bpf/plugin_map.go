package bpf

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"golang.org/x/sys/unix"
)

// PluginMapShape is the contract between a controller and an XDP program.
type PluginMapShape struct {
	Type                                  ebpf.MapType
	KeySize, ValueSize, MaxEntries, Flags uint32
	KeyType, ValueType                    string
}

// PluginMapCandidate keeps the write diagnostic out of the layout used
// for pin identity and compatibility across program replacements.
type PluginMapCandidate struct {
	PluginMapShape
	ProgramWrites bool
}

// ValidatePluginWithMaps validates a slot and collects controller candidates
// in the same pass, including writes beyond the diagnostic limit.
func ValidatePluginWithMaps(spec *ebpf.CollectionSpec, program, mapType string) (map[string]PluginMapCandidate, error) {
	check := &roCheck{coll: spec, roMaps: SharedReadOnlyMapNamesSet(), candidates: map[string]PluginMapCandidate{}}
	_, err := validatePluginForSlot(spec, program, mapType, check)
	return check.candidates, err
}

func (c *roCheck) controllerMaps() {
	typeName := func(t btf.Type) string {
		if t == nil {
			return ""
		}
		return t.TypeName()
	}
	excluded := sharedMapNamesSet()
	for _, name := range c.flow.names {
		m := c.coll.Maps[name]
		if _, skip := excluded[name]; skip || m == nil || len(m.Contents) > 0 || m.Flags&(unix.BPF_F_RDONLY|unix.BPF_F_WRONLY) != 0 {
			continue
		}
		switch m.Type {
		case ebpf.Hash, ebpf.Array, ebpf.LPMTrie, ebpf.PerCPUHash, ebpf.PerCPUArray:
			layout := PluginMapShape{m.Type, m.KeySize, m.ValueSize, m.MaxEntries, m.Flags, typeName(m.Key), typeName(m.Value)}
			c.candidates[name] = PluginMapCandidate{PluginMapShape: layout}
		}
	}
}

func (s PluginMapShape) array() bool { return s.Type == ebpf.Array || s.Type == ebpf.PerCPUArray }

func (s PluginMapShape) ValidEntry(k, v []byte) bool {
	if len(k) != int(s.KeySize) || len(v) != int(s.ValueSize) {
		return false
	}
	if s.array() {
		return binary.LittleEndian.Uint32(k) < s.MaxEntries
	}
	if s.Type != ebpf.LPMTrie {
		return true
	}
	// Two encodings of the same prefix must never be two declaration keys.
	bits := int(binary.LittleEndian.Uint32(k))
	if bits > 8*(len(k)-4) {
		return false
	}
	for i, b := range k[4:] {
		if b<<min(8, max(0, bits-i*8)) != 0 {
			return false
		}
	}
	return true
}

// ControllerMap retains one FD through program replacements.
type ControllerMap struct {
	*ebpf.Map
	Layout PluginMapShape
}

func (m *ControllerMap) Shape() PluginMapShape { return m.Layout }

// The kernel can return host bits supplied by the XDP program. Compare
// canonical prefixes without modifying the cursor passed to NextKeyBytes.
func (s PluginMapShape) snapshotKey(k []byte) string {
	if s.Type != ebpf.LPMTrie {
		return string(k)
	}
	k = bytes.Clone(k)
	bits := int(binary.LittleEndian.Uint32(k))
	for i := range k[4:] {
		k[4+i] &= byte(0xff) << min(8, max(0, 8*(i+1)-bits))
	}
	return string(k)
}

// A per-CPU array slot needs clearing on withdrawal if any copy is
// nonzero. Ignore the padding between CPU values.
func (s PluginMapShape) emptySlot(raw []byte) bool {
	if !s.array() {
		return false
	}
	n := int(s.ValueSize)
	for cpu := range slices.Chunk(raw, (n+7)&^7) {
		if len(bytes.Trim(cpu[:n], "\x00")) != 0 {
			return false
		}
	}
	return true
}

// Snapshot reads a newly adopted map or recovers after a partial syscall.
// Per-CPU declarations have a single value. Use CPU 0 for comparison,
// ignoring alignment padding and the other CPUs' private updates.
func (m *ControllerMap) Snapshot() (map[string]string, error) {
	out := map[string]string{}
	var key any
	for n := uint32(0); ; n++ {
		k, err := m.NextKeyBytes(key)
		if err != nil || k == nil {
			return out, err
		}
		// Deleting the cursor can restart iteration at the first key.
		if n >= m.MaxEntries() {
			return nil, ebpf.ErrIterationAborted
		}
		raw, err := m.LookupBytes(k)
		if err != nil {
			return nil, err
		}
		if len(raw) < int(m.ValueSize()) {
			return nil, errors.New("map changed during adoption")
		}
		if !m.Layout.emptySlot(raw) {
			out[m.Layout.snapshotKey(k)] = string(raw[:m.ValueSize()])
		}
		key = k
	}
}

// BatchUpdate takes slices of fixed-size records. Their widths come from
// the ELF. Keep batches small even for wide per-CPU values.
func records(data []byte, width int) any {
	row := reflect.ArrayOf(width, reflect.TypeFor[byte]())
	return reflect.SliceAt(row, reflect.ValueOf(data).UnsafePointer(), len(data)/width).Interface()
}

func (m *ControllerMap) Write(add map[string]string, del []string) error {
	keys := del
	if add != nil {
		keys = keys[:0]
		for k := range add {
			keys = append(keys, k)
		}
	}
	cpus := 1
	if m.Type() == ebpf.PerCPUArray || m.Type() == ebpf.PerCPUHash {
		var err error
		cpus, err = ebpf.PossibleCPU()
		if err != nil {
			return err
		}
	}
	width := int(m.KeySize()) + cpus*int(m.ValueSize())
	for batch := range slices.Chunk(keys, max(1, min(512, (1<<20)/width))) {
		if err := m.writeBatch(batch, add, cpus); err != nil {
			return err
		}
	}
	return nil
}

func (m *ControllerMap) writeBatch(keys []string, add map[string]string, cpus int) error {
	values := make([]byte, 0, len(keys)*cpus*int(m.ValueSize()))
	remove := add == nil && !m.Layout.array()
	if !remove {
		for _, k := range keys {
			for range cpus {
				if add == nil {
					values = append(values, make([]byte, m.ValueSize())...)
				} else {
					values = append(values, add[k]...)
				}
			}
		}
	}
	raw := records([]byte(strings.Join(keys, "")), int(m.KeySize()))
	var n int
	var err error
	if remove {
		n, err = m.BatchDelete(raw, nil)
	} else {
		n, err = m.BatchUpdate(raw, records(values, int(m.ValueSize())), nil)
	}
	if err == nil && n == len(keys) {
		return nil
	}
	// Some kernels support batches only for a subset of the map types.
	// Repeating an update is safe even if the batch wrote a prefix.
	for i, k := range keys {
		if remove {
			err = m.Delete([]byte(k))
			if errors.Is(err, ebpf.ErrKeyNotExist) {
				continue
			}
		} else {
			w := int(m.ValueSize())
			v := values[i*w*cpus : (i+1)*w*cpus]
			if m.Type() == ebpf.PerCPUArray || m.Type() == ebpf.PerCPUHash {
				err = m.Put([]byte(k), records(v, w))
			} else {
				err = m.Put([]byte(k), v)
			}
		}
		if err != nil {
			return fmt.Errorf("map %s: %w", m.Type(), err)
		}
	}
	return nil
}
