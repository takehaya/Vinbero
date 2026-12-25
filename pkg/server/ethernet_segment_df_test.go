package server

import (
	"context"
	"path/filepath"
	"testing"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/netresource"
	"github.com/takehaya/vinbero/pkg/vinbero"
)

// EsCreate answers with the DF esi_map holds once DF election has run, not
// the one asked for, and the state file keeps the one asked for.
func TestEthernetSegmentServer_CreateAnswersWithMapDF(t *testing.T) {
	res, err := netresource.NewResourceManager(filepath.Join(t.TempDir(), "state.json"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	m := memEsiMap{}
	elected, _ := bpf.ParseIPv6("fc00:1::1")
	s := NewEthernetSegmentServer(nil, func(esi [bpf.ESILen]byte) {
		if _, err := m.SetEsiDfPe(esi, elected); err != nil {
			t.Error(err)
		}
	}, nil, zap.NewNop())
	s.SetSegments(vinbero.NewEthernetSegments(m, res, zap.NewNop()))
	es := &v1.EthernetSegment{Esi: "01:00:00:00:00:00:00:00:01:00", LocalAttached: true, LocalPeSrcAddr: "fc00:1::1",
		DfPeSrcAddr: "fc00:2::2", RedundancyMode: v1.EsiRedundancyMode_ESI_REDUNDANCY_MODE_ALL_ACTIVE}
	resp, err := s.EsCreate(context.Background(), connect.NewRequest(&v1.EsCreateRequest{Entries: []*v1.EthernetSegment{es}}))
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Msg.Created) != 1 || resp.Msg.Created[0].DfPeSrcAddr != "fc00:1::1" {
		t.Fatalf("created = %+v, want the elected DF fc00:1::1", resp.Msg.Created)
	}
	if es.DfPeSrcAddr != "fc00:2::2" {
		t.Errorf("the request was changed: %+v", es)
	}
	if recs := res.EthernetSegments(); len(recs) != 1 || recs[0].DfPeSrcAddr != "fc00:2::2" {
		t.Errorf("records = %+v, want the operator's DF fc00:2::2", recs)
	}
}

// es df-set and es df-clear write through the applier's election lock.
func TestEthernetSegmentServer_SetDfWritesUnderElectionLock(t *testing.T) {
	m := memEsiMap{}
	s := NewEthernetSegmentServer(nil, nil, nil, zap.NewNop())
	esi, _ := bpf.ParseESI("01:00:00:00:00:00:00:00:01:00")
	m[esi] = bpf.EsiEntry{LocalAttached: 1}
	locked := false
	calls := 0
	s.SetOperatorDFWrite(func(_ [bpf.ESILen]byte, write func() error) error {
		calls++
		locked = true
		defer func() { locked = false }()
		return write()
	})
	s.SetSegments(vinbero.NewEthernetSegments(lockCheckingEsiMap{m, &locked, t}, nil, zap.NewNop()))
	if _, err := s.EsSetDf(context.Background(), connect.NewRequest(&v1.EsSetDfRequest{Esi: "01:00:00:00:00:00:00:00:01:00", DfPeSrcAddr: "fc00:2::2"})); err != nil {
		t.Fatal(err)
	}
	if _, err := s.EsClearDf(context.Background(), connect.NewRequest(&v1.EsClearDfRequest{Esi: "01:00:00:00:00:00:00:00:01:00"})); err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Errorf("operator DF writes through the election lock = %d, want 2", calls)
	}
}

// lockCheckingEsiMap fails the test when the DF is written outside the
// election lock.
type lockCheckingEsiMap struct {
	memEsiMap
	locked *bool
	t      *testing.T
}

func (l lockCheckingEsiMap) SetEsiDfPe(esi [bpf.ESILen]byte, df [bpf.IPv6AddrLen]byte) (*bpf.EsiEntry, error) {
	if !*l.locked {
		l.t.Error("DF written outside the election lock")
	}
	return l.memEsiMap.SetEsiDfPe(esi, df)
}
