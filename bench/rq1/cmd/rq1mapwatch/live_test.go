//go:build bench

package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"

	"github.com/takehaya/vinbero/pkg/bpf"
)

// TestSweepOwnMaps creates maps shaped like the daemon's in this process,
// finds them through its own fdinfo and reads them with both scan methods.
// It needs root and only creates maps; nothing is attached.
func TestSweepOwnMaps(t *testing.T) {
	maps := createMaps(t)
	const n = 600 // more than one batch chunk
	for i := 0; i < n; i++ {
		prefix := netPrefix(i)
		e := encap(t, "fd00:100::", "fd00:a::100")
		if i%100 == 0 {
			e.GroupId = uint32(i/100 + 1)
		}
		k := v4key(t, uint32(i%3), prefix)
		if err := maps[mapHeadendV4].Put(&k, &e); err != nil {
			t.Fatal(err)
		}
		if e.GroupId != 0 {
			gid := e.GroupId
			if err := maps[mapEcmpGroup].Put(&gid, &bpf.EcmpGroupInfo{NumPaths: 1, Weight: [8]uint16{1}}); err != nil {
				t.Fatal(err)
			}
			p := encap(t, "fd00:100::", "fd00:b::100")
			if err := maps[mapEcmpPath].Put(&bpf.EcmpPathKey{GroupId: gid}, &p); err != nil {
				t.Fatal(err)
			}
		}
	}
	k6 := v6key(t, 0, "2001:db8::/64")
	e6 := encap(t, "fd00:100::", "fd00:b::100")
	if err := maps[mapHeadendV6].Put(&k6, &e6); err != nil {
		t.Fatal(err)
	}

	r, err := openReader(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	began := time.Now()
	batched, err := sweep(r)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("batch sweep of %d entries: %s", len(batched), time.Since(began))
	if r.readMethod() != "batch" {
		t.Logf("kernel refused batch lookups; read_method=%s", r.readMethod())
	}
	r.v4.batch, r.v6.batch, r.grp.batch, r.path.batch, r.lv.batch = false, false, false, false, false
	began = time.Now()
	iterated, err := sweep(r)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("iterated sweep: %s", time.Since(began))
	if len(batched) != n+1 || !reflect.DeepEqual(batched, iterated) {
		t.Fatalf("batch and iterate disagree: %d vs %d entries", len(batched), len(iterated))
	}
	groups := 0
	for _, e := range batched {
		if e.GroupID != 0 {
			groups++
			if got := e.Forwarding; len(got) != 1 || got[0][0] != "fd00:b::100" {
				t.Fatalf("group %d not resolved: %+v", e.GroupID, e)
			}
		}
	}
	if groups != n/100 {
		t.Fatalf("resolved %d groups", groups)
	}
}

func netPrefix(i int) string { return fmt.Sprintf("10.1.%d.%d/32", i/256, i%256) }

// createMaps creates empty maps named and shaped like the daemon's.
func createMaps(t *testing.T) map[string]*ebpf.Map {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root to create BPF maps")
	}
	entrySize := uint32(binary.Size(bpf.HeadendEntry{}))
	specs := []*ebpf.MapSpec{
		{Name: mapHeadendV4, Type: ebpf.LPMTrie, KeySize: uint32(binary.Size(bpf.HeadendV4Key{})), ValueSize: entrySize, MaxEntries: 1024, Flags: 1 /* BPF_F_NO_PREALLOC */},
		{Name: mapHeadendV6, Type: ebpf.LPMTrie, KeySize: uint32(binary.Size(bpf.HeadendV6Key{})), ValueSize: entrySize, MaxEntries: 1024, Flags: 1},
		{Name: mapEcmpGroup, Type: ebpf.Hash, KeySize: 4, ValueSize: uint32(binary.Size(bpf.EcmpGroupInfo{})), MaxEntries: 4096},
		{Name: mapEcmpPath, Type: ebpf.Hash, KeySize: uint32(binary.Size(bpf.EcmpPathKey{})), ValueSize: entrySize, MaxEntries: 32768},
		{Name: mapEcmpLive, Type: ebpf.Hash, KeySize: 4, ValueSize: 8, MaxEntries: 4096},
	}
	maps := make(map[string]*ebpf.Map)
	for _, s := range specs {
		m, err := ebpf.NewMap(s)
		if err != nil {
			t.Fatalf("create %s: %v", s.Name, err)
		}
		t.Cleanup(func() { _ = m.Close() })
		maps[s.Name] = m
	}
	return maps
}

// TestWatchReportsDrain runs the watch loop against this process's maps:
// changes are logged, an expected set written later resolves to the sweep
// that completed it, and the stop file ends the run.
func TestWatchReportsDrain(t *testing.T) {
	maps := createMaps(t)
	put := func(prefix, sid string) {
		t.Helper()
		k := v4key(t, 0, prefix)
		e := encap(t, "fd00:100::", sid)
		if err := maps[mapHeadendV4].Put(&k, &e); err != nil {
			t.Fatal(err)
		}
	}
	put("10.1.0.1/32", "fd00:a::100")
	dir := t.TempDir()
	logPath, expPath, resPath, stop := dir+"/maps.jsonl", dir+"/expected.json", dir+"/drain.json", dir+"/stop"
	done := make(chan error, 1)
	go func() {
		_, err := runWatch(context.Background(), []string{"-pid", fmt.Sprint(os.Getpid()), "-interval", "1ms", "-log", logPath,
			"-stop-file", stop, "-expected", expPath, "-result", resPath, "-match-timeout", "5s"}, false)
		done <- err
	}()
	time.Sleep(50 * time.Millisecond)
	reference := time.Now().UnixNano()
	put("10.1.0.1/32", "fd00:b::100")
	put("10.1.0.2/32", "fd00:b::100")
	time.Sleep(50 * time.Millisecond) // the expected set arrives after the state settled
	exp := Expectation{ReferenceUnixNS: reference, Entries: &[]ExpectedEntry{want("10.1.0.1/32", "fd00:b::100"), want("10.1.0.2/32", "fd00:b::100")}}
	if err := writeJSONAtomic(expPath, exp); err != nil {
		t.Fatal(err)
	}
	var res Result
	deadline := time.Now().Add(5 * time.Second)
	for {
		raw, err := os.ReadFile(resPath)
		if err == nil {
			if err := json.Unmarshal(raw, &res); err != nil {
				t.Fatal(err)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no result")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := os.WriteFile(stop, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !res.Matched || res.DrainNS == nil || *res.DrainNS <= 0 || *res.DrainNS > int64(40*time.Millisecond) || res.Observed.EndUnixNS >= res.LoadedUnixNS {
		t.Fatalf("drain must date from the change, not from loading the set: %+v drain=%v", res, res.DrainNS)
	}
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]int{}
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		var r map[string]any
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatalf("%q: %v", line, err)
		}
		kinds[r["kind"].(string)]++
	}
	if kinds["start"] != 1 || kinds["stop"] != 1 || kinds["set"] != 3 || kinds["expected"] != 1 || kinds["result"] != 1 {
		t.Fatalf("log records: %v", kinds)
	}
}
