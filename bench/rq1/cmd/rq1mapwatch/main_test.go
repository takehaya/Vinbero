//go:build bench

package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/takehaya/vinbero/pkg/bpf"
)

type fakeReader struct {
	v4  map[bpf.HeadendV4Key]bpf.HeadendEntry
	v6  map[bpf.HeadendV6Key]bpf.HeadendEntry
	grp map[uint32]bpf.EcmpGroupInfo
	pth map[bpf.EcmpPathKey]bpf.HeadendEntry
	lv  map[uint32]uint64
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

func (f *fakeReader) live(fn func(*uint32, *uint64)) error {
	for k, v := range f.lv {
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
	if g.GroupID != 7 || g.GroupMissing || len(g.Paths) != 2 || g.Paths[0].Weight != 1 || g.Paths[1].Weight != 3 ||
		!slices.Equal(g.Paths[0].Segments, []string{"fd00:b::100"}) || !g.Paths[1].Missing || !g.Paths[0].Live || g.LiveBitmap != nil {
		t.Fatalf("group not resolved: %+v", g)
	}
	// Member 1 is selected but absent, so its share falls back to the trigger.
	if !sameForwarding(g.Forwarding, [][]string{{"fd00:b::100"}, {"fd00:a::100"}}) {
		t.Fatalf("forwarding %v", g.Forwarding)
	}
	if d := entries[2]; !d.GroupMissing || !sameForwarding(d.Forwarding, [][]string{{"fd00:a::100"}}) {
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

func member(index uint32, weight uint16, live bool, sid string) Path {
	return Path{Index: index, Weight: weight, Live: live, Segments: []string{sid}}
}

// forwarding mirrors ecmp_select_path and ecmp_resolve_headend.
func TestForwardingFollowsTheDataPlaneSelection(t *testing.T) {
	a, b, c := "fd00:a::100", "fd00:b::100", "fd00:c::100"
	group := func(paths ...Path) Entry {
		e := entry("10.0.2.0/24", a)
		e.GroupID = 4
		e.Paths = paths
		return e
	}
	for _, tc := range []struct {
		name string
		e    Entry
		want [][]string
	}{
		{"no group", entry("10.0.2.0/24", a), [][]string{{a}}},
		{"one member", group(member(0, 1, true, b)), [][]string{{b}}},
		{"dead member is skipped", group(member(0, 1, false, b), member(1, 1, true, c)), [][]string{{c}}},
		{"all dead fails open", group(member(0, 1, false, b), member(1, 1, false, c)), [][]string{{b}, {c}}},
		{"zero weight is never selected", group(member(0, 0, true, b), member(1, 2, true, c)), [][]string{{c}}},
		{"no weight falls back to the trigger", group(member(0, 0, true, b)), [][]string{{a}}},
		{"same segments on two members", group(member(0, 1, true, b), member(1, 1, true, b)), [][]string{{b}}},
		{"absent member falls back", group(Path{Index: 0, Weight: 1, Live: true, Missing: true}), [][]string{{a}}},
	} {
		if got := tc.e.forwarding(); !sameForwarding(got, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
	empty := group(Path{Index: 0, Weight: 1, Live: true, Missing: true})
	empty.Segments = nil
	if got := empty.forwarding(); len(got) != 0 {
		t.Fatalf("a fallback without segments drops: %v", got)
	}
	missing := entry("10.0.2.0/24", a)
	missing.GroupID, missing.GroupMissing = 4, true
	if got := missing.forwarding(); !sameForwarding(got, [][]string{{a}}) {
		t.Fatalf("missing group: %v", got)
	}
}

func TestSweepReadsLiveness(t *testing.T) {
	g := encap(t, "fd00:100::", "fd00:a::100")
	g.GroupId = 5
	bad := encap(t, "fd00:100::", "fd00:a::100")
	bad.GroupId = 6
	r := &fakeReader{
		v4:  map[bpf.HeadendV4Key]bpf.HeadendEntry{v4key(t, 0, "10.0.2.0/24"): g, v4key(t, 0, "10.0.3.0/24"): bad},
		grp: map[uint32]bpf.EcmpGroupInfo{5: {NumPaths: 2, Weight: [8]uint16{1, 1}}, 6: {NumPaths: 9}},
		pth: map[bpf.EcmpPathKey]bpf.HeadendEntry{
			{GroupId: 5, PathIndex: 0}: encap(t, "fd00:100::", "fd00:b::100"),
			{GroupId: 5, PathIndex: 1}: encap(t, "fd00:100::", "fd00:c::100"),
		},
		lv: map[uint32]uint64{5: 0b10},
	}
	entries, err := sweep(r)
	if err != nil {
		t.Fatal(err)
	}
	if e := entries[0]; e.LiveBitmap == nil || *e.LiveBitmap != 2 || e.Paths[0].Live || !e.Paths[1].Live ||
		!sameForwarding(e.Forwarding, [][]string{{"fd00:c::100"}}) {
		t.Fatalf("liveness: %+v", e)
	}
	if e := entries[1]; !e.GroupMissing || len(e.Paths) != 0 {
		t.Fatalf("a path count above 8 makes the group unusable: %+v", e)
	}
}

func TestMatchUsesForwarding(t *testing.T) {
	tr := newTracker()
	g := entry("10.0.2.0/24", "fd00:a::100")
	g.GroupID = 4
	g.Paths = []Path{member(0, 1, true, "fd00:b::100")}
	tr.update([]Entry{g}, stamp(1))
	if ok, _, _, _ := tr.match(expect("subset", 0, want("10.0.2.0/24", "fd00:a::100")), 10); ok {
		t.Fatal("the trigger's fallback segments matched while the group forwards elsewhere")
	}
	if ok, _, _, _ := tr.match(expect("subset", 0, want("10.0.2.0/24", "fd00:b::100")), 10); !ok {
		t.Fatal("the group member did not match")
	}
	g.Paths = []Path{member(0, 1, true, "fd00:b::100"), member(1, 1, true, "fd00:c::100")}
	tr.update([]Entry{g}, stamp(2))
	if ok, _, _, _ := tr.match(expect("subset", 0, want("10.0.2.0/24", "fd00:b::100")), 10); ok {
		t.Fatal("a group spreading over two segment lists matched one")
	}
	// A change that keeps the forwarding (a weight, the source, the mode)
	// is logged but does not move the match time.
	g.Paths = []Path{member(0, 1, true, "fd00:b::100")}
	tr.update([]Entry{g}, stamp(3))
	g.Paths = []Path{member(0, 7, true, "fd00:b::100")}
	g.Src = "fd00:101::"
	if changes := tr.update([]Entry{g}, stamp(4)); len(changes) != 1 {
		t.Fatalf("the weight and source change must be logged: %+v", changes)
	}
	if ok, at, _, _ := tr.match(expect("subset", 0, want("10.0.2.0/24", "fd00:b::100")), 10); !ok || at.Sweep != 3 {
		t.Fatalf("match time moved with a non-forwarding change: ok=%v at=%+v", ok, at)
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
	fresh := func() Entry {
		e := entry("10.1.0.1/32", "fd00:a::100")
		e.Paths = []Path{member(0, 1, true, "fd00:b::100")}
		bitmap := uint64(1)
		e.LiveBitmap = &bitmap
		e.Forwarding = [][]string{{"fd00:b::100"}}
		return e
	}
	base := fresh()
	if same := fresh(); !base.equal(&same) {
		t.Fatal("identical entries differ")
	}
	typ := reflect.TypeOf(base)
	for i := 0; i < typ.NumField(); i++ {
		changed := fresh()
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
		case reflect.Pointer:
			other := *base.LiveBitmap + 1
			f.Set(reflect.ValueOf(&other))
		default:
			t.Fatalf("field %s of kind %s is not covered by this test", typ.Field(i).Name, f.Kind())
		}
		if base.equal(&changed) {
			t.Fatalf("a change of %s is not detected", typ.Field(i).Name)
		}
	}
	for name, edit := range map[string]func(*Path){
		"index": func(p *Path) { p.Index++ }, "weight": func(p *Path) { p.Weight++ }, "live": func(p *Path) { p.Live = !p.Live },
		"missing": func(p *Path) { p.Missing = !p.Missing }, "segments": func(p *Path) { p.Segments = []string{"fd00:c::100"} },
	} {
		changed := fresh()
		edit(&changed.Paths[0])
		if base.equal(&changed) {
			t.Fatalf("a member %s change is not detected", name)
		}
	}
	changed := fresh()
	changed.LiveBitmap = nil
	if base.equal(&changed) {
		t.Fatal("removing the liveness entry is not detected")
	}
}

// A producer that does not rename its file into place exposes a truncated
// document for a moment; that must not end the run unless it persists.
func TestPartialExpectationIsRetried(t *testing.T) {
	path := filepath.Join(t.TempDir(), "expected.json")
	w := &watcher{cfg: watchConfig{expected: path}}
	if err := w.loadExpected(); err != nil || w.exp != nil {
		t.Fatalf("absent file: %v", err)
	}
	if err := os.WriteFile(path, []byte(`{"entries":[{"table":"headend_v4",`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := w.loadExpected(); err != nil || w.exp != nil {
		t.Fatalf("a truncated file must be retried: %v", err)
	}
	w.badSince -= 2 * partialGrace.Nanoseconds()
	if err := w.loadExpected(); err == nil {
		t.Fatal("a file that stays truncated must end the run")
	}
	w.badSince = 0
	if err := os.WriteFile(path, []byte(`{"match":"most","entries":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := w.loadExpected(); err == nil {
		t.Fatal("a complete but invalid expectation must end the run at once")
	}
	if err := os.WriteFile(path, []byte(`{"entries":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := w.loadExpected(); err != nil || w.exp == nil {
		t.Fatalf("valid file: %v", err)
	}
}

func TestWatchProcessSeesExit(t *testing.T) {
	child := exec.Command("sleep", "30")
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	exited, release, err := watchProcess(child.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if gone, err := exited(); gone || err != nil {
		t.Fatalf("running child reported gone=%v err=%v", gone, err)
	}
	_ = child.Process.Kill()
	_ = child.Wait()
	deadline := time.Now().Add(2 * time.Second)
	for {
		if gone, err := exited(); err != nil || gone {
			if err != nil {
				t.Fatal(err)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("exit not seen")
		}
		time.Sleep(5 * time.Millisecond)
	}
}
