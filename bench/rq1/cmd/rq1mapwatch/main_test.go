//go:build bench

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/takehaya/vinbero/pkg/bpf"
)

type fakeReader struct {
	v4  map[bpf.HeadendV4Key]bpf.HeadendEntry
	v6  map[bpf.HeadendV6Key]bpf.HeadendEntry
	grp map[uint32]bpf.EcmpGroupInfo
	pth map[bpf.EcmpPathKey]bpf.HeadendEntry
	// repeat returns every v4 key twice, as a restarted LPM walk can.
	repeat     bool
	groupReads int
}

func (f *fakeReader) headendsV4(fn func(*bpf.HeadendV4Key, *bpf.HeadendEntry)) error {
	for k, v := range f.v4 {
		fn(&k, &v)
		if f.repeat {
			fn(&k, &v)
		}
	}
	return nil
}

func (f *fakeReader) headendsV6(fn func(*bpf.HeadendV6Key, *bpf.HeadendEntry)) error {
	for k, v := range f.v6 {
		fn(&k, &v)
	}
	return nil
}

func (f *fakeReader) groups(fn func(*uint32, *bpf.EcmpGroupInfo)) error {
	f.groupReads++
	for k, v := range f.grp {
		fn(&k, &v)
	}
	return nil
}

func (f *fakeReader) paths(fn func(*bpf.EcmpPathKey, *bpf.HeadendEntry)) error {
	for k, v := range f.pth {
		fn(&k, &v)
	}
	return nil
}

func encap(t *testing.T, src string, segs ...string) bpf.HeadendEntry {
	t.Helper()
	s, err := bpf.ParseIPv6(src)
	if err != nil {
		t.Fatal(err)
	}
	segments, n, err := bpf.ParseSegments(segs)
	if err != nil {
		t.Fatal(err)
	}
	d, err := bpf.ParseIPv6(segs[0])
	if err != nil {
		t.Fatal(err)
	}
	return bpf.HeadendEntry{Mode: 2, NumSegments: n, SrcAddr: s, DstAddr: d, Segments: segments}
}

func v4key(t *testing.T, vrf uint32, cidr string) bpf.HeadendV4Key {
	t.Helper()
	k, err := bpf.BuildHeadendV4Key(vrf, cidr)
	if err != nil {
		t.Fatal(err)
	}
	return *k
}

func v6key(t *testing.T, vrf uint32, cidr string) bpf.HeadendV6Key {
	t.Helper()
	k, err := bpf.BuildHeadendV6Key(vrf, cidr)
	if err != nil {
		t.Fatal(err)
	}
	return *k
}

func TestSweepDecodesBothTablesAndResolvesGroups(t *testing.T) {
	grouped := encap(t, "fd00:100::", "fd00:a::100")
	grouped.GroupId = 7
	dangling := encap(t, "fd00:100::", "fd00:a::100")
	dangling.GroupId = 9
	r := &fakeReader{
		v4: map[bpf.HeadendV4Key]bpf.HeadendEntry{
			v4key(t, 0, "10.1.0.1/32"): encap(t, "fd00:100::", "fd00:a::100"),
			v4key(t, 0, "10.0.2.0/24"): grouped,
			v4key(t, 3, "10.0.2.0/24"): encap(t, "fd00:100::", "fd00:b::100", "fd00:c::1"),
			v4key(t, 0, "10.1.0.2/32"): dangling,
		},
		v6:  map[bpf.HeadendV6Key]bpf.HeadendEntry{v6key(t, 0, "2001:db8::/64"): encap(t, "fd00:100::", "fd00:b::100")},
		grp: map[uint32]bpf.EcmpGroupInfo{7: {NumPaths: 2, Weight: [8]uint16{1, 3}}},
		pth: map[bpf.EcmpPathKey]bpf.HeadendEntry{
			{GroupId: 7, PathIndex: 0}: encap(t, "fd00:100::", "fd00:b::100"),
			// index 1 is missing
		},
		repeat: true,
	}
	entries, err := sweep(r)
	if err != nil {
		t.Fatal(err)
	}
	var keys []string
	for _, e := range entries {
		keys = append(keys, e.Table+"|"+e.Prefix)
	}
	want := []string{"headend_v4|10.0.2.0/24", "headend_v4|10.1.0.1/32", "headend_v4|10.1.0.2/32", "headend_v4|10.0.2.0/24", "headend_v6|2001:db8::/64"}
	if !slices.Equal(keys, want) {
		t.Fatalf("order or duplicates: %v", keys)
	}
	g := entries[0]
	if g.GroupID != 7 || g.GroupMissing || !g.GroupIncomplete || len(g.Paths) != 1 || g.Paths[0].Weight != 1 ||
		!slices.Equal(g.Paths[0].Segments, []string{"fd00:b::100"}) {
		t.Fatalf("group not resolved: %+v", g)
	}
	if got := g.forwarding(); len(got) != 1 || got[0][0] != "fd00:b::100" {
		t.Fatalf("a group's members, not the trigger, forward: %v", got)
	}
	if d := entries[2]; !d.GroupMissing || d.forwarding()[0][0] != "fd00:a::100" {
		t.Fatalf("a missing group falls back to the trigger: %+v", d)
	}
	plain := entries[1]
	if plain.Mode != "SRV6_HEADEND_BEHAVIOR_H_ENCAPS" || plain.Src != "fd00:100::" || plain.Dst != "fd00:a::100" ||
		!slices.Equal(plain.Segments, []string{"fd00:a::100"}) || plain.VRF != 0 {
		t.Fatalf("decode: %+v", plain)
	}
	if v := entries[3]; v.VRF != 3 || !slices.Equal(v.Segments, []string{"fd00:b::100", "fd00:c::1"}) {
		t.Fatalf("VRF entry: %+v", v)
	}

	r.grp, r.pth, r.groupReads = nil, nil, 0
	delete(r.v4, v4key(t, 0, "10.0.2.0/24"))
	delete(r.v4, v4key(t, 0, "10.1.0.2/32"))
	if _, err := sweep(r); err != nil || r.groupReads != 0 {
		t.Fatalf("group tables are read only when referenced: reads=%d err=%v", r.groupReads, err)
	}
}

func TestHeadendPrefixRejectsMalformedKeys(t *testing.T) {
	r := &fakeReader{v4: map[bpf.HeadendV4Key]bpf.HeadendEntry{{Prefixlen: 65}: {}}}
	if _, err := sweep(r); err == nil || !strings.Contains(err.Error(), "malformed") {
		t.Fatalf("prefixlen 65: %v", err)
	}
	r = &fakeReader{v4: map[bpf.HeadendV4Key]bpf.HeadendEntry{{Prefixlen: 31}: {}}}
	if _, err := sweep(r); err == nil {
		t.Fatal("a key shorter than the VRF field was accepted")
	}
}

func entry(prefix string, segs ...string) Entry {
	return Entry{Table: tableV4, Prefix: prefix, Mode: "SRV6_HEADEND_BEHAVIOR_H_ENCAPS", Src: "fd00:100::", Dst: segs[0], Segments: segs}
}

func stamp(n uint64) Stamp {
	return Stamp{Sweep: n, StartUnixNS: int64(n) * 1000, EndUnixNS: int64(n)*1000 + 100, PrevStartUnix: int64(n-1) * 1000}
}

func expect(match string, ref int64, entries ...ExpectedEntry) *Expectation {
	return &Expectation{Match: match, ReferenceUnixNS: ref, Entries: &entries}
}

func want(prefix, sid string) ExpectedEntry {
	return ExpectedEntry{Table: tableV4, Prefix: prefix, Segments: []string{sid}}
}

func TestTrackerReportsChanges(t *testing.T) {
	tr := newTracker()
	got := tr.update([]Entry{entry("10.1.0.1/32", "fd00:a::100"), entry("10.1.0.2/32", "fd00:a::100")}, stamp(1))
	if len(got) != 2 || got[0].Op != "set" || got[0].Key.Prefix != "10.1.0.1/32" {
		t.Fatalf("initial sweep: %+v", got)
	}
	if got := tr.update([]Entry{entry("10.1.0.1/32", "fd00:a::100"), entry("10.1.0.2/32", "fd00:a::100")}, stamp(2)); len(got) != 0 {
		t.Fatalf("unchanged sweep reported %+v", got)
	}
	got = tr.update([]Entry{entry("10.1.0.2/32", "fd00:b::100"), entry("10.1.0.3/32", "fd00:a::100")}, stamp(3))
	ops := []string{}
	for _, c := range got {
		ops = append(ops, c.Op+" "+c.Key.Prefix)
	}
	if !slices.Equal(ops, []string{"del 10.1.0.1/32", "set 10.1.0.2/32", "set 10.1.0.3/32"}) {
		t.Fatalf("changes: %v", ops)
	}
	if tr.current[Key{Table: tableV4, Prefix: "10.1.0.2/32"}].since.Sweep != 3 {
		t.Fatal("a changed value must restart its observation time")
	}
}

func TestMatchTimeIsWhenTheLastExpectedValueAppeared(t *testing.T) {
	tr := newTracker()
	tr.update([]Entry{entry("10.1.0.1/32", "fd00:a::100"), entry("10.1.0.2/32", "fd00:a::100")}, stamp(1))
	tr.update([]Entry{entry("10.1.0.1/32", "fd00:b::100"), entry("10.1.0.2/32", "fd00:a::100")}, stamp(2))
	e := expect("subset", 1500, want("10.1.0.1/32", "fd00:b::100"), want("10.1.0.2/32", "fd00:b::100"))
	if ok, _, n, sample := tr.match(e, 10); ok || n != 1 || sample[0].Key.Prefix != "10.1.0.2/32" {
		t.Fatalf("partial state matched: ok=%v n=%d %+v", ok, n, sample)
	}
	tr.update([]Entry{entry("10.1.0.1/32", "fd00:b::100"), entry("10.1.0.2/32", "fd00:b::100")}, stamp(3))
	// The expectation arrives several sweeps after the state settled: the
	// match time must still be the sweep that completed it.
	tr.update([]Entry{entry("10.1.0.1/32", "fd00:b::100"), entry("10.1.0.2/32", "fd00:b::100")}, stamp(4))
	tr.update([]Entry{entry("10.1.0.1/32", "fd00:b::100"), entry("10.1.0.2/32", "fd00:b::100"), entry("10.0.2.0/24", "fd00:a::100")}, stamp(5))
	ok, at, n, _ := tr.match(e, 10)
	if !ok || n != 0 || at.Sweep != 3 {
		t.Fatalf("ok=%v n=%d at=%+v", ok, n, at)
	}
	res := newResult(e, ok, at, n, nil)
	if res.DrainNS == nil || *res.DrainNS != 3100-1500 || res.DrainLowerNS == nil || *res.DrainLowerNS != 2000-1500 {
		t.Fatalf("drain bounds: %+v", res)
	}

	exact := expect("exact", 0, want("10.1.0.1/32", "fd00:b::100"), want("10.1.0.2/32", "fd00:b::100"))
	if ok, _, n, _ := tr.match(exact, 10); ok || n != 1 {
		t.Fatalf("exact matching ignored an extra key: ok=%v n=%d", ok, n)
	}
	tr.update([]Entry{entry("10.1.0.1/32", "fd00:b::100"), entry("10.1.0.2/32", "fd00:b::100")}, stamp(6))
	if ok, at, _, _ := tr.match(exact, 10); !ok || at.Sweep != 6 {
		t.Fatalf("exact match must date from the removal of the extra key: ok=%v at=%+v", ok, at)
	}
	if r := newResult(exact, true, stamp(6), 0, nil); r.DrainNS != nil {
		t.Fatal("no drain without a reference time")
	}
}

func TestMatchUsesGroupMembers(t *testing.T) {
	tr := newTracker()
	g := entry("10.0.2.0/24", "fd00:a::100")
	g.GroupID = 4
	g.Paths = []Path{{Weight: 1, Segments: []string{"fd00:b::100"}}}
	tr.update([]Entry{g}, stamp(1))
	if ok, _, _, _ := tr.match(expect("subset", 0, want("10.0.2.0/24", "fd00:a::100")), 10); ok {
		t.Fatal("the trigger's fallback segments matched while the group forwards elsewhere")
	}
	if ok, _, _, _ := tr.match(expect("subset", 0, want("10.0.2.0/24", "fd00:b::100")), 10); !ok {
		t.Fatal("the group member did not match")
	}
	g.Paths = append(g.Paths, Path{Weight: 1, Segments: []string{"fd00:b::100"}})
	tr.update([]Entry{g}, stamp(2))
	if ok, _, _, _ := tr.match(expect("subset", 0, want("10.0.2.0/24", "fd00:b::100")), 10); ok {
		t.Fatal("a two-member group matched a single expected path")
	}
}

func TestLoadExpectation(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	// A load generator's own state file without entries must not match.
	if _, err := loadExpectation(write("no-entries.json", `{"complete":true,"sessions":[]}`)); err == nil {
		t.Fatal("a file without entries was accepted")
	}
	if _, err := loadExpectation(write("bad-match.json", `{"match":"most","entries":[]}`)); err == nil {
		t.Fatal("unknown match mode accepted")
	}
	if _, err := loadExpectation(write("dup.json", `{"entries":[{"table":"headend_v4","prefix":"10.0.0.1/32","segments":["fd00::1"]},{"table":"headend_v4","prefix":"10.0.0.1/32","segments":["fd00::2"]}]}`)); err == nil {
		t.Fatal("duplicate key accepted")
	}
	e, err := loadExpectation(write("ok.json", `{"reference_unix_ns":5,"complete":true,"entries":[{"table":"headend_v6","vrf":2,"prefix":"2001:db8::/64","segments":["fd00::1"]}]}`))
	if err != nil || e.Match != "subset" || len(*e.Entries) != 1 || (*e.Entries)[0].VRF != 2 || e.ReferenceUnixNS != 5 {
		t.Fatalf("load: %+v %v", e, err)
	}
	empty, err := loadExpectation(write("empty.json", `{"match":"exact","entries":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	tr := newTracker()
	tr.update(nil, stamp(1))
	if ok, at, _, _ := tr.match(empty, 10); !ok || at.Sweep != 1 {
		t.Fatalf("empty exact expectation over empty tables: ok=%v at=%+v", ok, at)
	}
}

func TestChangeRecordIsFlat(t *testing.T) {
	s := stamp(2)
	e := entry("10.1.0.1/32", "fd00:a::100")
	k := e.key()
	raw, err := json.Marshal(record{Kind: "set", Stamp: &s, Key: &k, Entry: &e})
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"kind", "sweep", "start_unix_ns", "end_unix_ns", "start_mono_ns", "end_mono_ns", "key", "entry"} {
		if _, ok := got[field]; !ok {
			t.Fatalf("missing %s in %s", field, raw)
		}
	}
}

func TestEntryEqualCoversEveryField(t *testing.T) {
	base := entry("10.1.0.1/32", "fd00:a::100")
	base.Paths = []Path{{Weight: 1, Segments: []string{"fd00:b::100"}}}
	same := base
	if !base.equal(&same) {
		t.Fatal("identical entries differ")
	}
	v := reflect.ValueOf(&same).Elem()
	for i := 0; i < v.NumField(); i++ {
		changed := base
		changed.Segments = slices.Clone(base.Segments)
		changed.Paths = []Path{{Weight: 1, Segments: []string{"fd00:b::100"}}}
		f := reflect.ValueOf(&changed).Elem().Field(i)
		switch f.Kind() {
		case reflect.String:
			f.SetString(f.String() + "x")
		case reflect.Uint8, reflect.Uint16, reflect.Uint32:
			f.SetUint(f.Uint() + 1)
		case reflect.Bool:
			f.SetBool(!f.Bool())
		case reflect.Slice:
			f.Set(reflect.Append(f, f.Index(0)))
		default:
			t.Fatalf("field %s of kind %s is not covered by this test", v.Type().Field(i).Name, f.Kind())
		}
		if base.equal(&changed) {
			t.Fatalf("a change of %s is not detected", v.Type().Field(i).Name)
		}
	}
	changed := base
	changed.Paths = []Path{{Weight: 2, Segments: []string{"fd00:b::100"}}}
	if base.equal(&changed) {
		t.Fatal("a member weight change is not detected")
	}
}
