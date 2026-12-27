package cplane

import (
	"bytes"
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
	bucket                        bool
	id                            uint32
	width, cpus, stride, capacity int
	offset                        uint32
	pending                       []byte
	result                        v1.PluginQueryResult
}

func (ops *PluginOps) readMapPage(ctx context.Context, m *ebpf.Map, r *v1.PluginMapQuery, limit int) (*v1.PluginQueryResult, int64) {
	info, err := m.Info()
	if err != nil {
		return nil, QueryRetry
	}
	id, _ := info.ID()
	p := mapPage{Map: m, id: uint32(id), width: int(m.KeySize()), cpus: 1, stride: int(m.ValueSize())}
	// Replacement can change the key width and the cursor format.
	if len(r.Cursor) >= 8 && binary.LittleEndian.Uint32(r.Cursor) != p.id {
		return nil, QueryAbsent
	}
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
	size := 8
	if hash {
		size = 12
		p.bucket = true
	}
	if len(r.Keys) == 0 && (m.Type() == ebpf.LPMTrie || hash && len(r.Cursor) == 12+p.width) {
		size += p.width
		hash = false
	}
	if status := p.resume(r.Cursor, size, hash); status != 0 {
		return nil, status
	}
	if !p.fit(limit, size) {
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
		return p.hashPage(ctx, ops, limit, 4<<20)
	}
	return p.lookupPage(ctx, r.Keys)
}

func (p *mapPage) fit(limit, cursorSize int) bool {
	row := 1 + protowire.SizeBytes(p.width) + p.cpus*(1+protowire.SizeBytes(int(p.ValueSize())))
	p.capacity = min(4096, (limit-1-protowire.SizeBytes(cursorSize))/(1+protowire.SizeBytes(row)))
	return p.capacity > 0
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
	if p.bucket {
		c = binary.LittleEndian.AppendUint32(c, 0)
	}
	p.result.Cursor = append(c, p.pending...)
	return &p.result, 0
}

func (p *mapPage) expired() (*v1.PluginQueryResult, int64) {
	if len(p.result.Rows) == 0 {
		return nil, QueryRetry
	}
	return p.more()
}

func (p *mapPage) lookupPage(ctx context.Context, keys []byte) (*v1.PluginQueryResult, int64) {
	end := p.MaxEntries()
	walk := len(keys) == 0 && (p.Type() == ebpf.LPMTrie || p.bucket)
	if len(keys) > 0 {
		end = uint32(len(keys) / p.width)
	}
	if walk {
		// Carry the next key so deleting the last row cannot restart the walk.
		// If repeated deletions of unread keys keep restarting it, expire the
		// cursor instead of reporting an incomplete traversal as finished.
		end = uint32(min(uint64(end)*8, 1<<32-1))
	}
	if walk && p.pending == nil {
		key, err := p.NextKeyBytes(nil)
		if err != nil || ctx.Err() != nil {
			return nil, QueryRetry
		}
		p.pending = key
	}
	if p.offset >= end {
		return nil, QueryInvalid
	}
	for n := 0; p.offset < end; n++ {
		if walk && p.pending == nil {
			break
		}
		if ctx.Err() != nil {
			return p.expired()
		}
		if n == p.capacity {
			return p.more()
		}
		if err := p.readRow(ctx, keys, walk); err != nil {
			if ctx.Err() != nil {
				return p.expired()
			}
			return nil, QueryRetry
		}
		p.offset++
	}
	if p.pending != nil {
		return nil, QueryAbsent
	}
	return &p.result, 0
}

func (p *mapPage) readRow(ctx context.Context, keys []byte, walk bool) error {
	key := p.key(keys)
	value, err := p.LookupBytes(key)
	if err != nil {
		return err
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if walk {
		next, present, err := p.advance(key)
		if err != nil {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		p.pending = next
		if !present {
			value = nil
		}
	}
	if value != nil {
		p.add(key, value)
	}
	return nil
}

// A deleted trie key can still match a shorter prefix. NextKey restarts
// at the first key in that case. Discard the covering value and resume
// there. Explicit lookups keep the kernel's longest-prefix semantics.
func (p *mapPage) advance(key []byte) ([]byte, bool, error) {
	next, err := p.NextKeyBytes(key)
	if err != nil || next == nil || p.Type() != ebpf.LPMTrie {
		return next, true, err
	}
	first, err := p.NextKeyBytes(nil)
	return next, !bytes.Equal(first, next), err
}

func (p *mapPage) key(keys []byte) []byte {
	if len(keys) > 0 {
		i := int(p.offset) * p.width
		return keys[i : i+p.width]
	}
	if p.pending != nil {
		return p.pending
	}
	return binary.NativeEndian.AppendUint32(nil, p.offset)
}

// A hash batch resumes at a bucket, even if the last returned key was
// deleted. The library's opaque cursor is tied to a particular open FD.
// Use the Linux hash cursor (u32) so no descriptor survives a call.
func (p *mapPage) hashPage(ctx context.Context, ops *PluginOps, limit, batchLimit int) (*v1.PluginQueryResult, int64) {
	count := min(p.capacity, int(p.MaxEntries()))
	for ctx.Err() == nil {
		errno := p.batch(ctx, count)
		if errno == unix.ENOSPC {
			// The kernel cannot split a bucket. Bound the temporary batch even
			// when a single value is very large.
			count *= 2
			if count*(p.width+p.stride*p.cpus) > batchLimit {
				if !p.fit(limit, 12+p.width) {
					return nil, QueryInvalid
				}
				p.offset = 0
				return p.lookupPage(ctx, nil)
			}
			continue
		}
		if errno != 0 && errno != unix.ENOENT {
			return nil, QueryRetry
		}
		if errno == 0 {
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

func (p *mapPage) batch(ctx context.Context, count int) unix.Errno {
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
	if ctx.Err() != nil {
		return unix.EAGAIN
	}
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
	p.offset = binary.LittleEndian.Uint32(cursor[4:])
	if size > 8 && !hash {
		p.pending = cursor[size-p.width:]
	}
	return 0
}
