//go:build bench

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"

	"connectrpc.com/connect"
	"github.com/cilium/ebpf"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/api/vinbero/v1/vinberov1connect"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
)

// sinkStats counts what the relay wrote. Calls is RPCs for the rpc sink
// and syscalls for the map sink.
type sinkStats struct {
	mu        sync.Mutex
	Sink      string `json:"sink"`
	Batches   int    `json:"batches"`
	Events    int    `json:"events"`
	Entries   int    `json:"entries"` // after coalescing per prefix
	Calls     int    `json:"calls"`
	MaxBatch  int    `json:"max_batch"`
	MapBatch  string `json:"map_batch,omitempty"`
	BatchMax  int    `json:"batch_max"`
	WindowNS  int64  `json:"batch_window_ns"`
	Withdraws int    `json:"withdraws"`
}

func (s *sinkStats) batch(events, entries, withdraws int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Batches++
	s.Events += events
	s.Entries += entries
	s.Withdraws += withdraws
	s.MaxBatch = max(s.MaxBatch, events)
}

func (s *sinkStats) call(n int) {
	s.mu.Lock()
	s.Calls += n
	s.mu.Unlock()
}

func (s *sinkStats) json() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	raw, _ := json.Marshal(s)
	return string(raw)
}

// rpcApply writes one batch through the daemon's Headendv4 RPCs: one Delete
// for the withdrawn prefixes and one Create for the others.
func rpcApply(client vinberov1connect.Headendv4ServiceClient, source string, stats *sinkStats) func(context.Context, []bgp.RouteEvent) error {
	return func(ctx context.Context, events []bgp.RouteEvent) error {
		creates, deletes := coalesce(events)
		stats.batch(len(events), len(creates)+len(deletes), len(deletes))
		if len(deletes) > 0 {
			stats.call(1)
			resp, err := client.Headendv4Delete(ctx, connect.NewRequest(&v1.Headendv4DeleteRequest{TriggerPrefixes: deletes}))
			if err != nil {
				return fmt.Errorf("withdraw %v: %w", deletes, err)
			}
			// A prefix advertised and withdrawn within one batch was never
			// installed, so its withdrawal finds no entry.
			for _, e := range resp.Msg.Errors {
				if !strings.HasPrefix(e.Reason, v1.ReasonNotFound) {
					return fmt.Errorf("withdraw %v: %v", deletes, resp.Msg.Errors)
				}
			}
		}
		if len(creates) == 0 {
			return nil
		}
		entries := make([]*v1.Headendv4, len(creates))
		for i, r := range creates {
			entries[i] = &v1.Headendv4{TriggerPrefix: r.Prefix, Mode: v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS,
				SrcAddr: source, DstAddr: r.SRv6SID, Segments: []string{r.SRv6SID}}
		}
		stats.call(1)
		resp, err := client.Headendv4Create(ctx, connect.NewRequest(&v1.Headendv4CreateRequest{Headendv4S: entries}))
		if err != nil {
			return fmt.Errorf("install %d entries from %s: %w", len(entries), creates[0].Prefix, err)
		}
		if len(resp.Msg.Errors) != 0 {
			return fmt.Errorf("install %d entries from %s: %v", len(entries), creates[0].Prefix, resp.Msg.Errors)
		}
		return nil
	}
}

// mapSink writes the daemon's headend_v4_map directly, in the global VRF,
// with the entry the Headendv4 RPC would build. It bypasses the daemon's
// owner tags and its encapsulation-neighbour hook.
//
// Several entries go out in one BPF_MAP_UPDATE_BATCH (LPM tries have it from
// Linux 5.13). The kernel applies the elements one at a time inside that
// syscall, so a batch is not atomic; on failure it reports how many it wrote.
// When the kernel refuses the command, the sink writes one element per
// syscall from then on and reports map_batch "unsupported".
type mapSink struct {
	m      *ebpf.Map
	src    [16]byte
	batch  bool
	stats  *sinkStats
	keys   []bpf.HeadendV4Key
	values []bpf.HeadendEntry
}

func newMapSink(m *ebpf.Map, source string, stats *sinkStats) (*mapSink, error) {
	src, err := bpf.ParseIPv6(source)
	if err != nil {
		return nil, fmt.Errorf("encap-src: %w", err)
	}
	stats.MapBatch = "unused"
	return &mapSink{m: m, src: src, batch: true, stats: stats}, nil
}

func (s *mapSink) entry(r *bgp.VPNRoute) (*bpf.HeadendV4Key, *bpf.HeadendEntry, error) {
	key, err := bpf.BuildHeadendV4Key(0, r.Prefix)
	if err != nil {
		return nil, nil, err
	}
	dst, err := bpf.ParseIPv6(r.SRv6SID)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: SID: %w", r.Prefix, err)
	}
	segments, n, err := bpf.ParseSegments([]string{r.SRv6SID})
	if err != nil {
		return nil, nil, fmt.Errorf("%s: SID: %w", r.Prefix, err)
	}
	return key, &bpf.HeadendEntry{Mode: uint8(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS),
		NumSegments: n, SrcAddr: s.src, DstAddr: dst, Segments: segments}, nil
}

func (s *mapSink) apply(_ context.Context, events []bgp.RouteEvent) error {
	creates, deletes := coalesce(events)
	s.stats.batch(len(events), len(creates)+len(deletes), len(deletes))
	if err := s.delete(deletes); err != nil {
		return err
	}
	s.keys, s.values = s.keys[:0], s.values[:0]
	for _, r := range creates {
		k, v, err := s.entry(r)
		if err != nil {
			return err
		}
		s.keys, s.values = append(s.keys, *k), append(s.values, *v)
	}
	return s.update()
}

func (s *mapSink) update() error {
	if len(s.keys) == 0 {
		return nil
	}
	if len(s.keys) > 1 && s.batch {
		s.stats.call(1)
		n, err := s.m.BatchUpdate(s.keys, s.values, nil)
		switch {
		case err == nil:
			s.setMapBatch("supported")
			return nil
		case !errors.Is(err, ebpf.ErrNotSupported):
			return fmt.Errorf("batch update of %d entries stopped after %d: %w", len(s.keys), n, err)
		}
		s.batch = false
		s.setMapBatch("unsupported")
	}
	for i := range s.keys {
		s.stats.call(1)
		if err := s.m.Put(&s.keys[i], &s.values[i]); err != nil {
			return fmt.Errorf("update headend_v4_map: %w", err)
		}
	}
	return nil
}

// delete removes withdrawn prefixes; one that is already absent is not an
// error, as with the RPC.
func (s *mapSink) delete(prefixes []string) error {
	keys := make([]bpf.HeadendV4Key, 0, len(prefixes))
	for _, p := range prefixes {
		k, err := bpf.BuildHeadendV4Key(0, p)
		if err != nil {
			return err
		}
		keys = append(keys, *k)
	}
	for len(keys) > 1 && s.batch {
		s.stats.call(1)
		n, err := s.m.BatchDelete(keys, nil)
		switch {
		case err == nil:
			return nil
		case errors.Is(err, ebpf.ErrKeyNotExist):
			keys = keys[n+1:] // skip the absent key and continue after it
			continue
		case !errors.Is(err, ebpf.ErrNotSupported):
			return fmt.Errorf("batch delete stopped after %d: %w", n, err)
		}
		s.batch = false
		s.setMapBatch("unsupported")
	}
	for i := range keys {
		s.stats.call(1)
		if err := s.m.Delete(&keys[i]); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return fmt.Errorf("delete from headend_v4_map: %w", err)
		}
	}
	return nil
}

func (s *mapSink) setMapBatch(state string) {
	s.stats.mu.Lock()
	s.stats.MapBatch = state
	s.stats.mu.Unlock()
}
