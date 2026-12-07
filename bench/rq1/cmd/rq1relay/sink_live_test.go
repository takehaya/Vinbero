//go:build bench

package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"os"
	"testing"

	"github.com/cilium/ebpf"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
)

// TestMapSinkWritesTheRPCEntry writes a map shaped like headend_v4_map,
// with batch updates and with single-element writes, and reads it back.
// It needs root and only creates a map; nothing is attached.
func TestMapSinkWritesTheRPCEntry(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to create a BPF map")
	}
	for _, batch := range []bool{true, false} {
		t.Run(fmt.Sprintf("batch=%v", batch), func(t *testing.T) {
			m, err := ebpf.NewMap(&ebpf.MapSpec{Name: "headend_v4_map", Type: ebpf.LPMTrie, KeySize: uint32(binary.Size(bpf.HeadendV4Key{})),
				ValueSize: uint32(binary.Size(bpf.HeadendEntry{})), MaxEntries: 1024, Flags: 1 /* BPF_F_NO_PREALLOC */})
			if err != nil {
				t.Fatal(err)
			}
			defer m.Close()
			stats := &sinkStats{}
			s, err := newMapSink(m, "fd00:100::", stats)
			if err != nil {
				t.Fatal(err)
			}
			s.batch = batch
			var events []bgp.RouteEvent
			for i := 0; i < 40; i++ {
				ev := event(fmt.Sprintf("10.1.0.%d/32", i))
				ev.VPN.SRv6SID = "fd00:a::100"
				events = append(events, ev)
			}
			if err := s.apply(context.Background(), events); err != nil {
				t.Fatal(err)
			}
			wantCalls := 40
			if batch {
				wantCalls = 1
			}
			if stats.Calls != wantCalls || (batch && stats.MapBatch != "supported") {
				t.Fatalf("calls=%d map_batch=%s", stats.Calls, stats.MapBatch)
			}
			key, err := bpf.BuildHeadendV4Key(0, "10.1.0.7/32")
			if err != nil {
				t.Fatal(err)
			}
			var got bpf.HeadendEntry
			if err := m.Lookup(key, &got); err != nil {
				t.Fatal(err)
			}
			src, _ := bpf.ParseIPv6("fd00:100::")
			dst, _ := bpf.ParseIPv6("fd00:a::100")
			segs, n, _ := bpf.ParseSegments([]string{"fd00:a::100"})
			want := bpf.HeadendEntry{Mode: 2, NumSegments: n, SrcAddr: src, DstAddr: dst, Segments: segs}
			if got != want {
				t.Fatalf("entry %+v, want the RPC's %+v", got, want)
			}
			// Withdraw an absent prefix between two present ones.
			var withdraws []bgp.RouteEvent
			for _, p := range []string{"10.1.0.1/32", "10.9.9.9/32", "10.1.0.2/32"} {
				ev := event(p)
				ev.IsWithdraw = true
				withdraws = append(withdraws, ev)
			}
			if err := s.apply(context.Background(), withdraws); err != nil {
				t.Fatal(err)
			}
			for _, p := range []string{"10.1.0.1/32", "10.1.0.2/32"} {
				k, _ := bpf.BuildHeadendV4Key(0, p)
				if err := m.Lookup(k, &got); err == nil {
					t.Fatalf("%s was not withdrawn", p)
				}
			}
			if err := m.Lookup(key, &got); err != nil {
				t.Fatal("an unrelated entry was removed")
			}
		})
	}
}
