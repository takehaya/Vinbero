package bpf

import (
	"encoding/binary"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"golang.org/x/sys/unix"
)

// PluginMapShape is the contract between a controller and an XDP program.
type PluginMapShape struct {
	Type                                  ebpf.MapType
	KeySize, ValueSize, MaxEntries, Flags uint32
	KeyType, ValueType                    string
}

// ControllerMaps returns private maps the selected program only reads.
// Reuse the validator's data flow, collecting even writes beyond its log limit.
func ControllerMaps(spec *ebpf.CollectionSpec, program string, owned []string) map[string]PluginMapShape {
	candidates := map[string]struct{}{}
	for _, name := range owned {
		m := spec.Maps[name]
		if m == nil || len(m.Contents) > 0 || m.Flags&(unix.BPF_F_RDONLY|unix.BPF_F_WRONLY) != 0 {
			continue
		}
		switch m.Type {
		case ebpf.Hash, ebpf.Array, ebpf.LPMTrie, ebpf.PerCPUHash, ebpf.PerCPUArray:
			candidates[name] = struct{}{}
		}
	}
	// A write through a map-in-map is attributed to the outer map.
	// Exclude its inner maps even when no write was seen.
	for _, in := range spec.Programs[program].Instructions {
		outer := spec.Maps[in.Reference()]
		if !in.IsLoadFromMap() || outer == nil || outer.Type != ebpf.ArrayOfMaps && outer.Type != ebpf.HashOfMaps {
			continue
		}
		if outer.InnerMap != nil {
			delete(candidates, outer.InnerMap.Name)
		}
		for _, kv := range outer.Contents {
			name, _ := kv.Value.(string)
			delete(candidates, name)
		}
	}
	if len(candidates) == 0 {
		return nil
	}
	flow, err := analyzePluginFlow(spec.Programs[program].Instructions, spec)
	if err != nil {
		return nil
	}
	check := roCheck{flow: flow, coll: spec, roMaps: candidates, removeWritten: true}
	flow.visit(func(i int, in asm.Instruction, st *flowState, entry bool) {
		check.checkStore(i, in, st, entry)
		check.checkCall(i, in, st, entry)
	})
	out := make(map[string]PluginMapShape)
	typeName := func(t btf.Type) string {
		if t == nil {
			return ""
		}
		return t.TypeName()
	}
	for name := range candidates {
		m := spec.Maps[name]
		out[name] = PluginMapShape{m.Type, m.KeySize, m.ValueSize, m.MaxEntries, m.Flags, typeName(m.Key), typeName(m.Value)}
	}
	return out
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

// Snapshot reads a newly adopted map or recovers after a partial syscall.
// The only writer replicates the first value across all CPUs.
func (m *ControllerMap) Snapshot() (map[string]string, error) {
	out := map[string]string{}
	var key any
	for {
		k, err := m.NextKeyBytes(key)
		if err != nil || k == nil {
			return out, err
		}
		raw, err := m.LookupBytes(k)
		if err != nil {
			return nil, err
		}
		if len(raw) < int(m.ValueSize()) {
			return nil, errors.New("map changed during adoption")
		}
		v := string(raw[:m.ValueSize()])
		if !m.Layout.array() || strings.Trim(v, "\x00") != "" {
			out[string(k)] = v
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
