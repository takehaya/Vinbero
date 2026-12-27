package cplane

import (
	"context"
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"net/netip"
	"os"
	"testing"

	"github.com/cilium/ebpf"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	sdk "github.com/takehaya/vinbero/sdk/go/cplane"
	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"
)

type queryHost struct {
	sdk.Host
	ops *PluginOps
}

func (h queryHost) Query(data []byte) ([]byte, int64) {
	return h.ops.Query(context.Background(), data, 4096)
}

type querySource struct {
	MapRegistry
	SRPolicyWriter
	m *ebpf.Map
}

func (s querySource) OpenQueryMap(string) (*ebpf.Map, error) { return s.m.Clone() }
func (querySource) QuerySlot(string, uint32) (bpf.SlotStatsEntry, error) {
	return bpf.SlotStatsEntry{Packets: 42, Bytes: 901}, nil
}
func (querySource) ActiveSRPolicy(color uint32, ep netip.Addr) (bgp.CandidatePath, error) {
	if color != 10 {
		return bgp.CandidatePath{}, nil
	}
	return bgp.CandidatePath{Origin: bgp.OriginLocal, Preference: 300, Distinguisher: 7, SegmentLists: []bgp.WeightedSegmentList{
		{Segments: []netip.Addr{ep}, Weight: 3},
		{Segments: []netip.Addr{ep.Next(), ep}, Weight: 1},
	}}, nil
}

func TestQueryScope(t *testing.T) {
	if _, err := ParseScope(ScopeSpec{Observe: []string{"map:" + backends}}); err != nil {
		t.Fatal(err)
	}
	s := mapScope([]string{backends})
	s.SRPolicyColors = []string{"10-12"}
	s.SRPolicyEndpoints = []string{"2001:db8::/64"}
	p := &PluginOps{guard: NewGuard(s, nil, nil), mapBook: &mapBook{registry: querySource{}}, policies: &policyBook{writer: querySource{}}}
	c := sdk.Client{Host: queryHost{ops: p}}
	if _, err := c.ReadMap(backends, nil, nil); !errors.Is(err, sdk.ErrQueryDenied) {
		t.Fatal("write grant alone", err)
	}
	s.Observe = []string{"map:" + backends}
	p.guard = NewGuard(s, nil, nil)
	if err := s.CheckObservationGuest(wasm.Limits{}, 0); err != nil {
		t.Fatal(err)
	}
	if host, pub := s.observationSources(); len(host)+len(pub) != 0 {
		t.Fatal(host, pub)
	}
	m := manifestForSave(Registration{Scope: s}, "")
	if m.Version != 10 || validateManifestVersion("q", m) != nil {
		t.Fatal(m.Version)
	}
	m.Version = 9
	if validateManifestVersion("q", m) == nil {
		t.Fatal("accepted old manifest")
	}
	if _, err := c.ReadMap(backends, nil, nil); !errors.Is(err, sdk.ErrQueryAbsent) {
		t.Fatal(err)
	}
	if _, err := c.ReadMap(buckets, nil, nil); !errors.Is(err, sdk.ErrQueryDenied) {
		t.Fatal(err)
	}
	if _, err := c.SlotStats("headend_v6", 16); !errors.Is(err, sdk.ErrQueryDenied) {
		t.Fatal(err)
	}
	if r, err := c.SlotStats("headend_v4", 16); err != nil || r.Packets != 42 || r.Bytes != 901 {
		t.Fatal(r, err)
	}
	if _, err := c.ActiveSRPolicy(10, "bad"); !errors.Is(err, sdk.ErrQueryInvalid) {
		t.Fatal(err)
	}
	if _, err := c.ActiveSRPolicy(10, "2001:db8:1::1"); !errors.Is(err, sdk.ErrQueryDenied) {
		t.Fatal(err)
	}
	if _, err := c.ActiveSRPolicy(9, "2001:db8::1"); !errors.Is(err, sdk.ErrQueryDenied) {
		t.Fatal(err)
	}
	if _, err := c.ActiveSRPolicy(11, "2001:db8::1"); !errors.Is(err, sdk.ErrQueryAbsent) {
		t.Fatal(err)
	}
	if r, err := c.ActiveSRPolicy(10, "2001:db8::1"); err != nil || r.Origin != "local" || r.Preference != 300 || r.Distinguisher != 7 || len(r.Segments) != 1 || r.Segments[0] != "2001:db8::1" ||
		len(r.Lists) != 2 || r.Lists[0].Weight != 3 || r.Lists[1].Weight != 1 || len(r.Lists[1].Segments) != 2 || r.Lists[1].Segments[0] != "2001:db8::2" {
		t.Fatal(r, err)
	}
	for _, topic := range []string{"map:", "map:headend_v4:0/test", "map:headend_v4:16/../foo"} {
		if _, err := ParseScope(ScopeSpec{Observe: []string{topic}}); err == nil {
			t.Fatal(topic)
		}
	}
}

func newQueryMap(t *testing.T, typ ebpf.MapType, n uint32) *ebpf.Map {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("requires BPF maps")
	}
	spec := &ebpf.MapSpec{Type: typ, KeySize: 4, ValueSize: 6, MaxEntries: n}
	if typ == ebpf.LPMTrie {
		spec.KeySize = 8
		spec.Flags = unix.BPF_F_NO_PREALLOC
	}
	m, err := ebpf.NewMap(spec)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	return m
}

func TestQueryKernel(t *testing.T) {
	for _, typ := range []ebpf.MapType{ebpf.Hash, ebpf.Array, ebpf.LPMTrie, ebpf.PerCPUHash, ebpf.PerCPUArray} {
		t.Run(typ.String(), func(t *testing.T) {
			m := newQueryMap(t, typ, 16)
			cpus := 1
			if typ == ebpf.PerCPUHash || typ == ebpf.PerCPUArray {
				cpus, _ = ebpf.PossibleCPU()
			}
			var key []byte
			if typ == ebpf.LPMTrie {
				key = binary.NativeEndian.AppendUint32(nil, 32)
			}
			key = binary.NativeEndian.AppendUint32(key, 3)
			values := make([][6]byte, cpus)
			for i := range values {
				values[i][5] = byte(i + 1)
			}
			var value any = values
			if typ != ebpf.PerCPUHash && typ != ebpf.PerCPUArray {
				value = values[0]
			}
			if err := m.Put(key, value); err != nil {
				t.Fatal(err)
			}
			for _, r := range []*v1.PluginMapQuery{{Keys: key, KeySize: m.KeySize()}, {}} {
				page, status := (&PluginOps{}).readMapPage(t.Context(), m, r, 4<<20)
				if status != 0 {
					t.Fatal(status)
				}
				found := false
				for _, row := range page.Rows {
					if string(row.Key) != string(key) {
						continue
					}
					found = true
					if len(row.Values) != cpus {
						t.Fatal(len(row.Values))
					}
					for i, v := range row.Values {
						if string(v) != string(values[i][:]) {
							t.Fatal(i, v)
						}
					}
				}
				if !found {
					t.Fatal("missing key")
				}
			}
		})
	}
}

func TestQueryHashChurn(t *testing.T) {
	m := newQueryMap(t, ebpf.Hash, 256)
	ops := &PluginOps{}
	rng := rand.New(rand.NewPCG(77, 12))
	stable := map[uint32]bool{}
	for i := range uint32(200) {
		if err := m.Put(i, [6]byte{}); err != nil {
			t.Fatal(err)
		}
		stable[i] = true
	}
	r := &v1.PluginMapQuery{}
	for pages := 0; ; pages++ {
		if pages > 256 {
			t.Fatal("non-terminating cursor")
		}
		page, status := ops.readMapPage(t.Context(), m, r, 42)
		if status != 0 || proto.Size(page) > 42 {
			t.Fatal(status, proto.Size(page))
		}
		for _, row := range page.Rows {
			delete(stable, binary.NativeEndian.Uint32(row.Key))
		}
		if len(page.Cursor) == 0 {
			break
		}
		r.Cursor = page.Cursor
		for range 30 {
			k := rng.Uint32N(256)
			if rng.IntN(2) == 0 {
				delete(stable, k)
				if err := m.Delete(k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
					t.Fatal(err)
				}
			} else if err := m.Put(k, [6]byte{}); err != nil {
				t.Fatal(err)
			}
		}
	}
	if len(stable) != 0 {
		t.Fatal("missed unchanged keys", stable)
	}
}

func TestQueryBound(t *testing.T) {
	m := newQueryMap(t, ebpf.Array, 4200)
	r := &v1.PluginMapQuery{}
	page, status := (&PluginOps{}).readMapPage(t.Context(), m, r, 4<<20)
	if status != 0 || len(page.Rows) != 4096 || len(page.Cursor) == 0 {
		t.Fatal(status, len(page.Rows))
	}
	r.Cursor = page.Cursor
	page, status = (&PluginOps{}).readMapPage(t.Context(), m, r, 4<<20)
	if status != 0 || len(page.Rows) != 104 || len(page.Cursor) != 0 {
		t.Fatal(status, len(page.Rows))
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, status = (&PluginOps{}).readMapPage(ctx, m, r, 4<<20); status != QueryRetry {
		t.Fatal(status)
	}
}

// Expire the page between two lookups without depending on scheduler timing.
type pageDeadline struct {
	context.Context
	checks int
}

func (d *pageDeadline) Err() error {
	if d.checks <= 0 {
		return context.DeadlineExceeded
	}
	d.checks--
	return nil
}

func TestQueryPartialPage(t *testing.T) {
	m := newQueryMap(t, ebpf.Array, 16)
	s := mapScope([]string{backends})
	s.Observe = []string{"map:" + backends}
	ops := &PluginOps{guard: NewGuard(s, nil, nil), mapBook: &mapBook{registry: querySource{m: m}}}
	keys := [][]byte{{9, 0, 0, 0}, {4, 0, 0, 0}, {3, 0, 0, 0}}
	req := &v1.PluginMapQuery{Map: backends, KeySize: 4}
	for _, k := range keys {
		req.Keys = append(req.Keys, k...)
	}
	raw, err := proto.Marshal(&v1.PluginQuery{Request: &v1.PluginQuery_Map{Map: req}})
	if err != nil {
		t.Fatal(err)
	}
	ctx := &pageDeadline{Context: t.Context(), checks: 3}
	if _, status := ops.Query(ctx, raw, 4096); status != QueryRetry {
		t.Fatalf("first lookup exceeded deadline: %d", status)
	}
	ctx.checks = 5
	b, status := ops.Query(ctx, raw, 4096)
	var first v1.PluginQueryResult
	if status != 0 || proto.Unmarshal(b, &first) != nil || len(first.Rows) != 1 || len(first.Cursor) == 0 || first.Rows[0].Key[0] != 9 {
		t.Fatal(status, b)
	}
	c := sdk.Client{Host: queryHost{ops: ops}}
	last, err := c.ReadMap(backends, keys, first.Cursor)
	if err != nil || len(last.Rows) != 2 || last.Rows[0].Key[0] != 4 || last.Rows[1].Key[0] != 3 || len(last.Cursor) != 0 {
		t.Fatal(last, err)
	}
	if _, err := c.ReadMap(backends, keys, []byte{0}); !errors.Is(err, sdk.ErrQueryInvalid) {
		t.Fatal(err)
	}
	if _, err := c.ReadMap(backends, [][]byte{{1}}, nil); !errors.Is(err, sdk.ErrQueryInvalid) {
		t.Fatal(err)
	}
	ops.mapBook.registry = querySource{m: newQueryMap(t, ebpf.LPMTrie, 16)}
	if _, err := c.ReadMap(backends, keys, first.Cursor); !errors.Is(err, sdk.ErrQueryAbsent) {
		t.Fatal("mixed maps", err)
	}
}

func TestQueryCursorSpace(t *testing.T) {
	m := newQueryMap(t, ebpf.Array, 128)
	s := Scope{Observe: []string{"map:" + backends}}
	ops := &PluginOps{guard: NewGuard(s, nil, nil), mapBook: &mapBook{registry: querySource{m: m}}}
	r := &v1.PluginMapQuery{Map: backends, KeySize: 4, Keys: make([]byte, 256)}
	req, err := proto.Marshal(&v1.PluginQuery{Request: &v1.PluginQuery_Map{Map: r}})
	if err != nil {
		t.Fatal(err)
	}
	if _, status := ops.Query(t.Context(), req, len(req)); status != QueryInvalid {
		t.Fatalf("unusable continuation accepted: %d", status)
	}
}

func TestQueryTrieDeletePrevious(t *testing.T) {
	m := newQueryMap(t, ebpf.LPMTrie, 3)
	unseen := map[string]bool{}
	for i := range uint32(3) {
		key := binary.NativeEndian.AppendUint32(nil, 32)
		key = binary.BigEndian.AppendUint32(key, i)
		if err := m.Put(key, [6]byte{}); err != nil {
			t.Fatal(err)
		}
		unseen[string(key)] = true
	}
	ops := &PluginOps{}
	r := &v1.PluginMapQuery{}
	for step := 0; ; step++ {
		if step > 12 {
			t.Fatal("cursor loop")
		}
		page, status := ops.readMapPage(t.Context(), m, r, 40)
		if status != 0 {
			t.Fatal(status)
		}
		for _, row := range page.Rows {
			delete(unseen, string(row.Key))
			if step == 1 {
				if err := m.Delete(row.Key); err != nil {
					t.Fatal(err)
				}
			}
		}
		r.Cursor = page.Cursor
		if len(r.Cursor) == 0 {
			break
		}
	}
	if len(unseen) != 0 {
		t.Fatal("missed stable key", unseen)
	}
}

// Lower the scratch bound so ordinary collisions take the large-bucket
// path without allocating multi-megabyte values in the fixture.
func TestQueryLargeBucket(t *testing.T) {
	m := newQueryMap(t, ebpf.Hash, 128)
	for i := range uint32(128) {
		if err := m.Put(i, [6]byte{}); err != nil {
			t.Fatal(err)
		}
	}
	info, err := m.Info()
	if err != nil {
		t.Fatal(err)
	}
	id, _ := info.ID()
	p := mapPage{Map: m, id: uint32(id), width: 4, stride: 6, cpus: 1, bucket: true, capacity: 1}
	ops := &PluginOps{}
	for range 128 {
		page, status := p.hashPage(t.Context(), ops, 40, 10)
		if status != 0 {
			t.Fatal(status)
		}
		if len(page.Cursor) == 16 {
			seen := map[string]bool{}
			for len(page.Cursor) > 0 {
				for _, row := range page.Rows {
					seen[string(row.Key)] = true
				}
				page, status = ops.readMapPage(t.Context(), m, &v1.PluginMapQuery{Cursor: page.Cursor}, 40)
				if status != 0 {
					t.Fatal(status)
				}
			}
			for _, row := range page.Rows {
				seen[string(row.Key)] = true
			}
			if len(seen) != 128 {
				t.Fatal(len(seen))
			}
			return
		}
		if len(page.Cursor) == 0 {
			break
		}
		p.result.Reset()
	}
	t.Fatal("no colliding bucket")
}

func TestQueryTrieDeletePending(t *testing.T) {
	m := newQueryMap(t, ebpf.LPMTrie, 3)
	for i := range uint32(3) {
		var prefix uint32
		if i != 0 {
			prefix = 32
		}
		key := binary.NativeEndian.AppendUint32(nil, prefix)
		key = binary.BigEndian.AppendUint32(key, i)
		if err := m.Put(key, [6]byte{byte(i)}); err != nil {
			t.Fatal(err)
		}
	}
	ops := &PluginOps{}
	r := &v1.PluginMapQuery{}
	for step := 0; ; step++ {
		page, status := ops.readMapPage(t.Context(), m, r, 40)
		if status != 0 {
			t.Fatal(status)
		}
		for _, row := range page.Rows {
			if row.Key[7] != row.Values[0][0] {
				t.Fatalf("key %x got covering prefix value %x", row.Key, row.Values)
			}
		}
		r.Cursor = page.Cursor
		if len(r.Cursor) == 0 {
			break
		}
		if step == 0 {
			if err := m.Delete(r.Cursor[8:]); err != nil {
				t.Fatal(err)
			}
		}
	}
}
