package cplane

import (
	"context"
	"net/netip"
	"slices"

	"github.com/cilium/ebpf"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"google.golang.org/protobuf/proto"
)

const (
	QueryInvalid = -1
	QueryDenied  = -2
	QueryRetry   = -3
	QueryAbsent  = -4
)

// RunQuery shares authorization and framing with the conformance harness.
func (s Scope) RunQuery(ctx context.Context, data []byte, limit int, read func(context.Context, *v1.PluginQuery, int) (*v1.PluginQueryResult, int64)) ([]byte, int64) {
	var q v1.PluginQuery
	if len(data) > limit || proto.Unmarshal(data, &q) != nil {
		return nil, QueryInvalid
	}
	if status := s.checkQuery(&q); status != 0 {
		return nil, status
	}
	if ctx.Err() != nil {
		return nil, QueryRetry
	}
	if read == nil {
		return nil, QueryAbsent
	}
	r, status := read(ctx, &q, limit)
	if status != 0 {
		return nil, status
	}
	if r == nil || len(r.Rows) > 4096 || proto.Size(r) > limit {
		return nil, QueryInvalid
	}
	// A continuation has to fit in the request buffer as well.
	if m := q.GetMap(); m != nil && len(r.Cursor) > 0 {
		m.Cursor = r.Cursor
		if proto.Size(&q) > limit {
			return nil, QueryInvalid
		}
	}
	out, err := proto.Marshal(r)
	if err != nil {
		return nil, QueryInvalid
	}
	return out, 0
}

func (s Scope) checkQuery(q *v1.PluginQuery) int64 {
	switch x := q.Request.(type) {
	case *v1.PluginQuery_Map:
		if !mapID.MatchString(x.Map.Map) {
			return QueryInvalid
		}
		if !slices.Contains(s.Observe, "map:"+x.Map.Map) {
			return QueryDenied
		}
	case *v1.PluginQuery_SlotStats:
		r := x.SlotStats
		if bpf.ValidatePluginSlot(r.Type, r.Slot) != nil {
			return QueryInvalid
		}
		if !s.allowsSlot(r.Type, r.Slot) {
			return QueryDenied
		}
	case *v1.PluginQuery_SrPolicy:
		r := x.SrPolicy
		ip, err := netip.ParseAddr(r.Endpoint)
		if err != nil || !policyIP(ip) || r.Color == 0 {
			return QueryInvalid
		}
		if !s.allowsCandidate(srCandidate{Color: r.Color, Endpoint: ip}) {
			return QueryDenied
		}
	default:
		return QueryInvalid
	}
	return 0
}

func (p *PluginOps) Query(ctx context.Context, data []byte, limit int) ([]byte, int64) {
	if p.guard == nil {
		return nil, QueryDenied
	}
	return p.guard.scope.RunQuery(ctx, data, limit, p.readQuery)
}

func (p *PluginOps) readQuery(ctx context.Context, q *v1.PluginQuery, limit int) (*v1.PluginQueryResult, int64) {
	if r := q.GetSrPolicy(); r != nil {
		return p.readPolicy(ctx, r)
	}
	if p.mapBook == nil {
		return nil, QueryAbsent
	}
	if r := q.GetSlotStats(); r != nil {
		source, ok := p.mapBook.registry.(interface {
			QuerySlot(string, uint32) (bpf.SlotStatsEntry, error)
		})
		if !ok {
			return nil, QueryAbsent
		}
		st, err := source.QuerySlot(r.Type, r.Slot)
		if err != nil || ctx.Err() != nil {
			return nil, QueryRetry
		}
		return &v1.PluginQueryResult{Packets: st.Packets, Bytes: st.Bytes}, 0
	}
	source, ok := p.mapBook.registry.(interface {
		OpenQueryMap(string) (*ebpf.Map, error)
	})
	if !ok {
		return nil, QueryAbsent
	}
	m, err := source.OpenQueryMap(q.GetMap().Map)
	if err != nil {
		return nil, QueryRetry
	}
	if m == nil {
		return nil, QueryAbsent
	}
	defer m.Close()
	return p.readMapPage(ctx, m, q.GetMap(), limit)
}

func (p *PluginOps) readPolicy(ctx context.Context, r *v1.PluginPolicyQuery) (*v1.PluginQueryResult, int64) {
	if p.policies == nil {
		return nil, QueryAbsent
	}
	a, ok := p.policies.writer.(interface {
		ActiveSRPolicy(uint32, netip.Addr) (bgp.CandidatePath, error)
	})
	if !ok {
		return nil, QueryAbsent
	}
	cp, err := a.ActiveSRPolicy(r.Color, netip.MustParseAddr(r.Endpoint))
	if err != nil {
		return nil, QueryRetry
	}
	if ctx.Err() != nil {
		return nil, QueryRetry
	}
	if cp.Origin == 0 {
		return nil, QueryAbsent
	}
	out := &v1.PluginQueryResult{Origin: cp.Origin.String(), Distinguisher: cp.Distinguisher, Preference: cp.Preference}
	for _, l := range cp.Lists() {
		list := &v1.PluginSegmentList{Weight: l.Weight}
		for _, addr := range l.Segments {
			list.Segments = append(list.Segments, addr.String())
		}
		out.Lists = append(out.Lists, list)
	}
	if len(out.Lists) > 0 {
		out.Segments = out.Lists[0].Segments
	}
	return out, 0
}
