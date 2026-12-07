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
	mapEcmpLive  = "ecmp_live_map"

	// headendKeyVRFBits matches HEADEND_KEY_VRF_BITS: the vrf_id field at
	// the front of the matched data of every headend key.
	headendKeyVRFBits = 32
)

// Entry is one headend entry as the data plane holds it. When the entry
// references an ECMP group, Paths lists the group's members as the data
// plane sees them; Forwarding then tells where traffic can go.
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
	// GroupMissing marks a group reference with no usable group info (none,
	// or a path count outside 1..8): the data plane then forwards with the
	// trigger itself.
	GroupMissing bool   `json:"group_missing,omitempty"`
	Paths        []Path `json:"paths,omitempty"`
	// LiveBitmap is the group's ecmp_live_map value; absent means every
	// member is live.
	LiveBitmap *uint64 `json:"live_bitmap,omitempty"`
	// Forwarding lists the distinct segment lists traffic for this entry can
	// take, following the data plane's path selection. Empty means drop.
	Forwarding [][]string `json:"forwarding"`
}

// Path is one ECMP group member slot below the group's path count.
type Path struct {
	Index    uint32   `json:"index"`
	Weight   uint16   `json:"weight"`
	Live     bool     `json:"live"`
	Missing  bool     `json:"missing,omitempty"` // no ecmp_path_map entry
	Segments []string `json:"segments,omitempty"`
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
		e.GroupMissing != o.GroupMissing || !slices.Equal(e.Segments, o.Segments) || len(e.Paths) != len(o.Paths) ||
		(e.LiveBitmap == nil) != (o.LiveBitmap == nil) || e.LiveBitmap != nil && *e.LiveBitmap != *o.LiveBitmap {
		return false
	}
	for i := range e.Paths {
		a, b := e.Paths[i], o.Paths[i]
		if a.Index != b.Index || a.Weight != b.Weight || a.Live != b.Live || a.Missing != b.Missing || !slices.Equal(a.Segments, b.Segments) {
			return false
		}
	}
	return sameForwarding(e.Forwarding, o.Forwarding)
}

func sameForwarding(a, b [][]string) bool {
	return slices.EqualFunc(a, b, func(x, y []string) bool { return slices.Equal(x, y) })
}

// forwarding follows ecmp_resolve_headend: an entry without a group, or
// whose group info is missing or unusable, forwards with its own segments.
// Otherwise traffic is spread over the live members with a nonzero weight,
// or over every member with a nonzero weight when none of them is live
// (fail-open); with no weight at all it falls back to the trigger. A
// selected member missing from ecmp_path_map also falls back to the
// trigger, and a fallback to a trigger without segments drops the packet.
func (e *Entry) forwarding() [][]string {
	trigger := func() [][]string {
		if len(e.Segments) == 0 {
			return nil
		}
		return [][]string{e.Segments}
	}
	if e.GroupID == bpf.EcmpGroupNone || e.GroupMissing {
		return trigger()
	}
	selected := func(liveOnly bool) []Path {
		var out []Path
		for _, p := range e.Paths {
			if p.Weight > 0 && (p.Live || !liveOnly) {
				out = append(out, p)
			}
		}
		return out
	}
	candidates := selected(true)
	if len(candidates) == 0 {
		candidates = selected(false)
	}
	if len(candidates) == 0 {
		return trigger()
	}
	var out [][]string
	add := func(segments []string) {
		for _, have := range out {
			if slices.Equal(have, segments) {
				return
			}
		}
		out = append(out, segments)
	}
	for _, p := range candidates {
		if !p.Missing {
			add(p.Segments)
		} else if fb := trigger(); fb != nil {
			add(fb[0])
		}
	}
	return out
}

// reader is the read-only view of the daemon maps one sweep needs.
type reader interface {
	headendsV4(fn func(*bpf.HeadendV4Key, *bpf.HeadendEntry)) error
	headendsV6(fn func(*bpf.HeadendV6Key, *bpf.HeadendEntry)) error
	groups(fn func(*uint32, *bpf.EcmpGroupInfo)) error
	paths(fn func(*bpf.EcmpPathKey, *bpf.HeadendEntry)) error
	live(fn func(*uint32, *uint64)) error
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
	lv   *scanner[uint32, uint64]
}

func openReader(pid int) (*mapReader, error) {
	maps, err := daemonmap.Open(pid, mapHeadendV4, mapHeadendV6, mapEcmpGroup, mapEcmpPath, mapEcmpLive)
	if err != nil {
		return nil, err
	}
	return &mapReader{
		maps: maps,
		v4:   newScanner[bpf.HeadendV4Key, bpf.HeadendEntry](maps[mapHeadendV4]),
		v6:   newScanner[bpf.HeadendV6Key, bpf.HeadendEntry](maps[mapHeadendV6]),
		grp:  newScanner[uint32, bpf.EcmpGroupInfo](maps[mapEcmpGroup]),
		path: newScanner[bpf.EcmpPathKey, bpf.HeadendEntry](maps[mapEcmpPath]),
		lv:   newScanner[uint32, uint64](maps[mapEcmpLive]),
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

func (r *mapReader) live(fn func(*uint32, *uint64)) error { return r.lv.scan(fn) }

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
	for i := range entries {
		entries[i].Forwarding = entries[i].forwarding()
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
// read for it here. A group rewritten between the reads can look
// inconsistent for one sweep.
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
	bitmaps := make(map[uint32]uint64)
	if err := r.live(func(id *uint32, bitmap *uint64) { bitmaps[*id] = *bitmap }); err != nil {
		return fmt.Errorf("read %s: %w", mapEcmpLive, err)
	}
	for i := range entries {
		attachGroup(&entries[i], infos, members, bitmaps)
	}
	return nil
}

func attachGroup(e *Entry, infos map[uint32]bpf.EcmpGroupInfo, members map[bpf.EcmpPathKey][]string, bitmaps map[uint32]uint64) {
	if e.GroupID == bpf.EcmpGroupNone {
		return
	}
	info, ok := infos[e.GroupID]
	if !ok || info.NumPaths < 1 || int(info.NumPaths) > len(info.Weight) {
		e.GroupMissing = true
		return
	}
	live := ^uint64(0)
	if bitmap, ok := bitmaps[e.GroupID]; ok {
		live = bitmap
		e.LiveBitmap = &bitmap
	}
	for j := uint32(0); j < uint32(info.NumPaths); j++ {
		segments, ok := members[bpf.EcmpPathKey{GroupId: e.GroupID, PathIndex: j}]
		e.Paths = append(e.Paths, Path{Index: j, Weight: info.Weight[j], Live: live>>j&1 == 1, Missing: !ok, Segments: segments})
	}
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
