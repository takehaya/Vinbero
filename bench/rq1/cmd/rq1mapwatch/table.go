//go:build bench

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"

	"github.com/cilium/ebpf"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/bench/rq1/daemonmap"
	"github.com/takehaya/vinbero/pkg/bpf"
)

const (
	tableV4 = "headend_v4"
	tableV6 = "headend_v6"

	mapHeadendV4 = "headend_v4_map"
	mapHeadendV6 = "headend_v6_map"
	mapEcmpGroup = "ecmp_group_map"
	mapEcmpPath  = "ecmp_path_map"

	// headendKeyVRFBits matches HEADEND_KEY_VRF_BITS: the vrf_id field at
	// the front of the matched data of every headend key.
	headendKeyVRFBits = 32
)

// Entry is one headend entry as the data plane holds it. When the entry
// references an ECMP group, Paths lists the members the data plane forwards
// to; the trigger's own segments are then only its fallback.
type Entry struct {
	Table      string   `json:"table"`
	VRF        uint32   `json:"vrf"`
	Prefix     string   `json:"prefix"`
	Mode       string   `json:"mode"`
	Src        string   `json:"src"`
	Dst        string   `json:"dst"`
	Segments   []string `json:"segments"`
	ArgsOffset uint8    `json:"args_offset"`
	PolicyID   uint32   `json:"policy_id,omitempty"`
	GroupID    uint32   `json:"group_id,omitempty"`
	Paths      []Path   `json:"paths,omitempty"`
	// GroupMissing marks a group reference with no group entry: the data
	// plane then forwards with the trigger itself.
	GroupMissing bool `json:"group_missing,omitempty"`
	// GroupIncomplete marks a group whose info names a path slot that is
	// absent from ecmp_path_map.
	GroupIncomplete bool `json:"group_incomplete,omitempty"`
}

// Path is one ECMP group member.
type Path struct {
	Weight   uint16   `json:"weight"`
	Segments []string `json:"segments"`
}

// Key identifies an entry across sweeps.
type Key struct {
	Table  string `json:"table"`
	VRF    uint32 `json:"vrf"`
	Prefix string `json:"prefix"`
}

func (e *Entry) key() Key { return Key{Table: e.Table, VRF: e.VRF, Prefix: e.Prefix} }

// equal reports whether two entries hold the same values.
func (e *Entry) equal(o *Entry) bool {
	if e.Table != o.Table || e.VRF != o.VRF || e.Prefix != o.Prefix || e.Mode != o.Mode || e.Src != o.Src ||
		e.Dst != o.Dst || e.ArgsOffset != o.ArgsOffset || e.PolicyID != o.PolicyID || e.GroupID != o.GroupID ||
		e.GroupMissing != o.GroupMissing || e.GroupIncomplete != o.GroupIncomplete ||
		!slices.Equal(e.Segments, o.Segments) || len(e.Paths) != len(o.Paths) {
		return false
	}
	for i := range e.Paths {
		if e.Paths[i].Weight != o.Paths[i].Weight || !slices.Equal(e.Paths[i].Segments, o.Paths[i].Segments) {
			return false
		}
	}
	return true
}

// forwarding returns the segment lists traffic for the entry may take:
// the group members when the group resolves, otherwise the trigger.
func (e *Entry) forwarding() [][]string {
	if e.GroupID != bpf.EcmpGroupNone && !e.GroupMissing && len(e.Paths) > 0 {
		out := make([][]string, len(e.Paths))
		for i, p := range e.Paths {
			out[i] = p.Segments
		}
		return out
	}
	return [][]string{e.Segments}
}

// reader is the read-only view of the daemon maps one sweep needs.
type reader interface {
	headendsV4(fn func(*bpf.HeadendV4Key, *bpf.HeadendEntry)) error
	headendsV6(fn func(*bpf.HeadendV6Key, *bpf.HeadendEntry)) error
	groups(fn func(*uint32, *bpf.EcmpGroupInfo)) error
	paths(fn func(*bpf.EcmpPathKey, *bpf.HeadendEntry)) error
}

// batchChunk elements are read per batch syscall. Hash maps refuse a batch
// smaller than their longest bucket, which 256 comfortably exceeds here.
const batchChunk = 256

// scanner reads every element of one map. It prefers BPF_MAP_LOOKUP_BATCH
// (LPM tries have it from Linux 5.13, hash maps from 5.6) and falls back to
// GetNextKey + Lookup for good once the kernel refuses the batch command.
// Neither is an atomic snapshot: concurrent writes may be seen or missed,
// and an LPM trie restarts its walk when the previous key was deleted, so
// callers must tolerate repeated keys.
type scanner[K, V any] struct {
	m      *ebpf.Map
	batch  bool
	keys   []K
	values []V
}

func newScanner[K, V any](m *ebpf.Map) *scanner[K, V] {
	return &scanner[K, V]{m: m, batch: true, keys: make([]K, batchChunk), values: make([]V, batchChunk)}
}

func (s *scanner[K, V]) scan(fn func(*K, *V)) error {
	if s.batch {
		err := s.scanBatch(fn)
		if !errors.Is(err, ebpf.ErrNotSupported) {
			return err
		}
		s.batch = false
	}
	var key K
	var value V
	it := s.m.Iterate()
	for it.Next(&key, &value) {
		fn(&key, &value)
	}
	return it.Err()
}

func (s *scanner[K, V]) scanBatch(fn func(*K, *V)) error {
	var cursor ebpf.MapBatchCursor
	for {
		n, err := s.m.BatchLookup(&cursor, s.keys, s.values, nil)
		for i := 0; i < n; i++ {
			fn(&s.keys[i], &s.values[i])
		}
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

type mapReader struct {
	maps daemonmap.Maps
	v4   *scanner[bpf.HeadendV4Key, bpf.HeadendEntry]
	v6   *scanner[bpf.HeadendV6Key, bpf.HeadendEntry]
	grp  *scanner[uint32, bpf.EcmpGroupInfo]
	path *scanner[bpf.EcmpPathKey, bpf.HeadendEntry]
}

func openReader(pid int) (*mapReader, error) {
	maps, err := daemonmap.Open(pid, mapHeadendV4, mapHeadendV6, mapEcmpGroup, mapEcmpPath)
	if err != nil {
		return nil, err
	}
	return &mapReader{
		maps: maps,
		v4:   newScanner[bpf.HeadendV4Key, bpf.HeadendEntry](maps[mapHeadendV4]),
		v6:   newScanner[bpf.HeadendV6Key, bpf.HeadendEntry](maps[mapHeadendV6]),
		grp:  newScanner[uint32, bpf.EcmpGroupInfo](maps[mapEcmpGroup]),
		path: newScanner[bpf.EcmpPathKey, bpf.HeadendEntry](maps[mapEcmpPath]),
	}, nil
}

func (r *mapReader) Close() error { return r.maps.Close() }

// readMethod names how the headend tables were last read.
func (r *mapReader) readMethod() string {
	if r.v4.batch && r.v6.batch {
		return "batch"
	}
	return "iterate"
}

func (r *mapReader) headendsV4(fn func(*bpf.HeadendV4Key, *bpf.HeadendEntry)) error {
	return r.v4.scan(fn)
}

func (r *mapReader) headendsV6(fn func(*bpf.HeadendV6Key, *bpf.HeadendEntry)) error {
	return r.v6.scan(fn)
}

func (r *mapReader) groups(fn func(*uint32, *bpf.EcmpGroupInfo)) error { return r.grp.scan(fn) }

func (r *mapReader) paths(fn func(*bpf.EcmpPathKey, *bpf.HeadendEntry)) error {
	return r.path.scan(fn)
}

// headendPrefix decodes the trigger prefix of a headend key: prefixlen is the
// vrf_id field plus the prefix length of the address.
func headendPrefix(prefixlen uint32, addr netip.Addr) (netip.Prefix, error) {
	if prefixlen < headendKeyVRFBits || prefixlen-headendKeyVRFBits > uint32(addr.BitLen()) {
		return netip.Prefix{}, fmt.Errorf("malformed headend key: prefixlen %d", prefixlen)
	}
	return netip.PrefixFrom(addr, int(prefixlen-headendKeyVRFBits)).Masked(), nil
}

func newEntry(table string, vrf uint32, prefix netip.Prefix, v *bpf.HeadendEntry) Entry {
	return Entry{
		Table: table, VRF: vrf, Prefix: prefix.String(),
		Mode:       v1.Srv6HeadendBehavior(v.Mode).String(),
		Src:        bpf.FormatIPv6(v.SrcAddr),
		Dst:        bpf.FormatIPv6(v.DstAddr),
		Segments:   bpf.FormatSegments(v.Segments, v.NumSegments),
		ArgsOffset: v.ArgsOffset,
		PolicyID:   v.PolicyId,
		GroupID:    v.GroupId,
	}
}

// sweep reads both headend tables of every VRF once and resolves group
// members. Entries are sorted by table, VRF and prefix. The tables are read
// one element at a time, so a sweep is not an atomic snapshot.
func sweep(r reader) ([]Entry, error) {
	var entries []Entry
	var keyErr error
	if err := r.headendsV4(func(k *bpf.HeadendV4Key, v *bpf.HeadendEntry) {
		p, err := headendPrefix(k.Prefixlen, netip.AddrFrom4(k.Addr))
		if err != nil {
			keyErr = errors.Join(keyErr, err)
			return
		}
		entries = append(entries, newEntry(tableV4, binary.BigEndian.Uint32(k.Instance[:]), p, v))
	}); err != nil {
		return nil, fmt.Errorf("iterate %s: %w", mapHeadendV4, err)
	}
	if err := r.headendsV6(func(k *bpf.HeadendV6Key, v *bpf.HeadendEntry) {
		p, err := headendPrefix(k.Prefixlen, netip.AddrFrom16(k.Addr))
		if err != nil {
			keyErr = errors.Join(keyErr, err)
			return
		}
		entries = append(entries, newEntry(tableV6, binary.BigEndian.Uint32(k.Instance[:]), p, v))
	}); err != nil {
		return nil, fmt.Errorf("iterate %s: %w", mapHeadendV6, err)
	}
	if keyErr != nil {
		return nil, keyErr
	}
	entries = dedupe(entries)
	if err := resolveGroups(r, entries); err != nil {
		return nil, err
	}
	sort.Slice(entries, func(i, j int) bool { return lessKey(entries[i].key(), entries[j].key()) })
	return entries, nil
}

// dedupe keeps the last copy of every key; an LPM walk that restarts after
// a concurrent delete returns some keys twice.
func dedupe(entries []Entry) []Entry {
	index := make(map[Key]int, len(entries))
	out := entries[:0]
	for _, e := range entries {
		if i, ok := index[e.key()]; ok {
			out[i] = e
			continue
		}
		index[e.key()] = len(out)
		out = append(out, e)
	}
	return out
}

// resolveGroups attaches the members of every referenced ECMP group. The
// group tables are read after the triggers: the daemon writes paths, then
// group info, then the trigger, so a trigger is never newer than what is
// read for it here. A group rewritten between the two reads can still look
// incomplete for one sweep.
func resolveGroups(r reader, entries []Entry) error {
	referenced := false
	for i := range entries {
		referenced = referenced || entries[i].GroupID != bpf.EcmpGroupNone
	}
	if !referenced {
		return nil
	}
	infos := make(map[uint32]bpf.EcmpGroupInfo)
	if err := r.groups(func(id *uint32, info *bpf.EcmpGroupInfo) { infos[*id] = *info }); err != nil {
		return fmt.Errorf("read %s: %w", mapEcmpGroup, err)
	}
	members := make(map[bpf.EcmpPathKey][]string)
	if err := r.paths(func(k *bpf.EcmpPathKey, v *bpf.HeadendEntry) {
		members[*k] = bpf.FormatSegments(v.Segments, v.NumSegments)
	}); err != nil {
		return fmt.Errorf("read %s: %w", mapEcmpPath, err)
	}
	for i := range entries {
		e := &entries[i]
		if e.GroupID == bpf.EcmpGroupNone {
			continue
		}
		info, ok := infos[e.GroupID]
		if !ok {
			e.GroupMissing = true
			continue
		}
		for j := 0; j < int(info.NumPaths) && j < len(info.Weight); j++ {
			segments, ok := members[bpf.EcmpPathKey{GroupId: e.GroupID, PathIndex: uint32(j)}]
			if !ok {
				e.GroupIncomplete = true
				continue
			}
			e.Paths = append(e.Paths, Path{Weight: info.Weight[j], Segments: segments})
		}
	}
	return nil
}

func lessKey(a, b Key) bool {
	if a.Table != b.Table {
		return a.Table < b.Table
	}
	if a.VRF != b.VRF {
		return a.VRF < b.VRF
	}
	pa, ea := netip.ParsePrefix(a.Prefix)
	pb, eb := netip.ParsePrefix(b.Prefix)
	if ea != nil || eb != nil {
		return a.Prefix < b.Prefix
	}
	if c := pa.Addr().Compare(pb.Addr()); c != 0 {
		return c < 0
	}
	return pa.Bits() < pb.Bits()
}
