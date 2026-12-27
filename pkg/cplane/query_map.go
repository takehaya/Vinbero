package cplane

import (
	"context"
	"encoding/binary"
	"runtime"
	"unsafe"

	"github.com/cilium/ebpf"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/encoding/protowire"
)

type mapPage struct {
	*ebpf.Map
	id                            uint32
	width, cpus, stride, capacity int
	offset                        uint32
	previous                      []byte
	result                        v1.PluginQueryResult
}

func (ops *PluginOps) readMapPage(ctx context.Context, m *ebpf.Map, r *v1.PluginMapQuery, limit int) (*v1.PluginQueryResult, int64) {
	info, err := m.Info()
	if err != nil {
		return nil, QueryRetry
	}
	id, _ := info.ID()
	p := mapPage{Map: m, id: uint32(id), width: int(m.KeySize()), cpus: 1, stride: int(m.ValueSize())}
	if len(r.Keys) > 0 {
		if r.KeySize != m.KeySize() || len(r.Keys)%p.width != 0 {
			return nil, QueryInvalid
		}
	} else if r.KeySize != 0 {
		return nil, QueryInvalid
	}
	if m.Type() == ebpf.PerCPUHash || m.Type() == ebpf.PerCPUArray {
		p.cpus, err = ebpf.PossibleCPU()
		if err != nil {
			return nil, QueryRetry
		}
		p.stride = (p.stride + 7) &^ 7
	}
	hash := len(r.Keys) == 0 && (m.Type() == ebpf.Hash || m.Type() == ebpf.PerCPUHash)
	cursorSize := 8
	if hash {
		cursorSize = 12
	}
	if len(r.Keys) == 0 && m.Type() == ebpf.LPMTrie {
		cursorSize += p.width
	}
	if status := p.resume(r.Cursor, cursorSize, hash); status != 0 {
		return nil, status
	}
	row := 1 + protowire.SizeBytes(p.width) + p.cpus*(1+protowire.SizeBytes(int(m.ValueSize())))
	p.capacity = min(4096, (limit-1-protowire.SizeBytes(cursorSize))/(1+protowire.SizeBytes(row)))
	if p.capacity < 1 {
		return nil, QueryInvalid
	}
	if ctx.Err() != nil {
		return nil, QueryRetry
	}
	if hash {
		if len(r.Cursor) > 0 && binary.LittleEndian.Uint32(r.Cursor[8:]) != 0 {
			tail := ops.queryTail.Load()
			if tail == nil || tail.id != p.id || tail.token != p.offset {
				return nil, QueryAbsent
			}
			return tail.page(int(binary.LittleEndian.Uint32(r.Cursor[8:])), p.capacity)
		}
		return p.hashPage(ctx, ops)
	}
	return p.lookupPage(ctx, r.Keys)
}

func (p *mapPage) add(key, value []byte) {
	row := &v1.PluginMapRow{Key: key, Values: make([][]byte, p.cpus)}
	for i := range row.Values {
		start := i * p.stride
		row.Values[i] = value[start : start+int(p.ValueSize())]
	}
	p.result.Rows = append(p.result.Rows, row)
}

func (p *mapPage) more() (*v1.PluginQueryResult, int64) {
	c := binary.LittleEndian.AppendUint32(nil, p.id)
	c = binary.LittleEndian.AppendUint32(c, p.offset)
	p.result.Cursor = append(c, p.previous...)
	return &p.result, 0
}

func (p *mapPage) lookupPage(ctx context.Context, keys []byte) (*v1.PluginQueryResult, int64) {
	end := p.MaxEntries()
	if len(keys) > 0 {
		end = uint32(len(keys) / p.width)
	}
	if p.offset >= end {
		return nil, QueryInvalid
	}
	for n := 0; p.offset < end; n++ {
		if ctx.Err() != nil {
			if len(p.result.Rows) == 0 {
				return nil, QueryRetry
			}
			return p.more()
		}
		if n == p.capacity {
			return p.more()
		}
		key, err := p.next(keys)
		if err != nil {
			return nil, QueryRetry
		}
		if key == nil {
			break
		}
		value, err := p.LookupBytes(key)
		if err != nil {
			return nil, QueryRetry
		}
		if value != nil {
			p.add(key, value)
		}
		p.offset++
	}
	return &p.result, 0
}

func (p *mapPage) next(keys []byte) ([]byte, error) {
	if len(keys) > 0 {
		i := int(p.offset) * p.width
		return keys[i : i+p.width], nil
	}
	if p.Type() != ebpf.LPMTrie {
		return binary.NativeEndian.AppendUint32(nil, p.offset), nil
	}
	var prev any
	if p.previous != nil {
		prev = p.previous
	}
	key, err := p.NextKeyBytes(prev)
	p.previous = key
	return key, err
}

// A hash batch resumes at a bucket, even if the last returned key was
// deleted. The library's opaque cursor is tied to a particular open FD.
// Use the Linux hash cursor (u32) so no descriptor survives a call.
func (p *mapPage) hashPage(ctx context.Context, ops *PluginOps) (*v1.PluginQueryResult, int64) {
	count := min(p.capacity, int(p.MaxEntries()))
	for ctx.Err() == nil {
		errno := p.batch(count)
		if errno == unix.ENOSPC {
			// The kernel cannot split a bucket. Bound the temporary batch even
			// when a single value is very large.
			count *= 2
			if count*(p.width+p.stride*p.cpus) > 4<<20 {
				return nil, QueryInvalid
			}
			continue
		}
		if errno != 0 && errno != unix.ENOENT {
			return nil, QueryRetry
		}
		if len(p.result.Rows) == 0 && ctx.Err() != nil {
			return nil, QueryRetry
		}
		if errno == 0 {
			p.previous = make([]byte, 4)
			p.more()
		}
		if len(p.result.Rows) <= p.capacity {
			return &p.result, 0
		}
		tail := &hashTail{id: p.id, rows: p.result.Rows, next: p.result.Cursor}
		for {
			old := ops.queryTail.Load()
			if old != nil {
				tail.token = old.token + 1
			}
			if ops.queryTail.CompareAndSwap(old, tail) {
				break
			}
		}
		return tail.page(0, p.capacity)
	}
	return nil, QueryRetry
}

// At most one overflow batch per instance. Cursor offsets are immutable
// so a guest can repeat a short-buffer call without consuming the page.
type hashTail struct {
	id, token uint32
	rows      []*v1.PluginMapRow
	next      []byte
}

func (h *hashTail) page(start, n int) (*v1.PluginQueryResult, int64) {
	if start >= len(h.rows) {
		return nil, QueryInvalid
	}
	end := min(start+n, len(h.rows))
	r := &v1.PluginQueryResult{Rows: h.rows[start:end], Cursor: h.next}
	if end < len(h.rows) {
		c := binary.LittleEndian.AppendUint32(nil, h.id)
		c = binary.LittleEndian.AppendUint32(c, h.token)
		r.Cursor = binary.LittleEndian.AppendUint32(c, uint32(end))
	}
	return r, 0
}

func (p *mapPage) batch(count int) unix.Errno {
	keys := make([]byte, count*p.width)
	size := p.stride * p.cpus
	values := make([]byte, count*size)
	var next uint32
	var pin runtime.Pinner
	pin.Pin(&next)
	pin.Pin(&p.offset)
	pin.Pin(&keys[0])
	pin.Pin(&values[0])
	defer pin.Unpin()
	attr := struct {
		in, out, keys, values uint64
		count, fd             uint32
		elemFlags, flags      uint64
	}{
		out:    uint64(uintptr(unsafe.Pointer(&next))),
		keys:   uint64(uintptr(unsafe.Pointer(&keys[0]))),
		values: uint64(uintptr(unsafe.Pointer(&values[0]))),
		count:  uint32(count), fd: uint32(p.FD()),
	}
	if p.offset != 0 {
		attr.in = uint64(uintptr(unsafe.Pointer(&p.offset)))
	}
	_, _, errno := unix.Syscall(unix.SYS_BPF, unix.BPF_MAP_LOOKUP_BATCH, uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr))
	runtime.KeepAlive(p)
	if errno != 0 && errno != unix.ENOENT {
		return errno
	}
	if errno == 0 && next <= p.offset {
		return unix.EAGAIN
	}
	p.offset = next
	for i := range int(attr.count) {
		p.add(keys[i*p.width:(i+1)*p.width], values[i*size:(i+1)*size])
	}
	return errno
}

func (p *mapPage) resume(cursor []byte, size int, hash bool) int64 {
	if len(cursor) == 0 {
		return 0
	}
	if len(cursor) != size {
		return QueryInvalid
	}
	if binary.LittleEndian.Uint32(cursor) != p.id {
		return QueryAbsent
	}
	p.offset = binary.LittleEndian.Uint32(cursor[4:])
	if size > 8 && !hash {
		p.previous = cursor[8:]
	}
	return 0
}
