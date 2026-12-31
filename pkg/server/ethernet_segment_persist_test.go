package server

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"connectrpc.com/connect"
	"github.com/cilium/ebpf"
	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp/export"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/netresource"
	"github.com/takehaya/vinbero/pkg/vinbero"
)

type memEsiMap map[[bpf.ESILen]byte]bpf.EsiEntry

func (f memEsiMap) CreateEsi(esi [bpf.ESILen]byte, e *bpf.EsiEntry) error { f[esi] = *e; return nil }
func (f memEsiMap) DeleteEsi(esi [bpf.ESILen]byte) error {
	if _, ok := f[esi]; !ok {
		return ebpf.ErrKeyNotExist
	}
	delete(f, esi)
	return nil
}
func (f memEsiMap) GetEsi(esi [bpf.ESILen]byte) (*bpf.EsiEntry, error) {
	e, ok := f[esi]
	if !ok {
		return nil, fmt.Errorf("lookup: %w", ebpf.ErrKeyNotExist)
	}
	return &e, nil
}
func (f memEsiMap) SetEsiDfPe(esi [bpf.ESILen]byte, df [bpf.IPv6AddrLen]byte) (*bpf.EsiEntry, error) {
	e, ok := f[esi]
	if !ok {
		return nil, fmt.Errorf("lookup: %w", ebpf.ErrKeyNotExist)
	}
	e.DfPeSrcAddr = df
	f[esi] = e
	return &e, nil
}

func (r *recordingES) CheckAutoESI([10]byte, string) error { return r.conflict }
func (r *recordingES) AutoESIError([10]byte) string        { return r.reason }

type recordingES struct {
	conflict          error
	fail              error
	reason            string
	enabled, disabled int
	localPE           [bpf.IPv6AddrLen]byte // of the last EnableES
}

func (*recordingES) DFLinkStatus([10]byte) export.DFLinkStatus { return export.DFLinkStatus{} }
func (r *recordingES) ConfigureESLinks(_ [bpf.ESILen]byte, _ string, localPE [bpf.IPv6AddrLen]byte, _, _ bool, _ string) error {
	r.enabled++
	r.localPE = localPE
	return r.fail
}
func (r *recordingES) DisableES([bpf.ESILen]byte) { r.disabled++ }
func (r *recordingES) RDForESI([bpf.ESILen]byte) (string, bool) {
	return "", false
}

// A create or delete whose save fails reports the error for its ESI and does
// not advertise, withdraw or elect anything; a DF change reports internal.
// The write goes through the applier, which sees it fail after the map is
// put back, so that it reads the segment's attachment again and an RT4 that
// read the map in between does not leave its record wrong.
func TestEthernetSegmentServer_SaveFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	res, err := netresource.NewResourceManager(path, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	m := memEsiMap{}
	hook := &recordingES{}
	elected := 0
	synced := 0
	var sawLocalPE netip.Addr // the local PE address in esi_map at the last resync
	// The applier elects again inside its write (WriteOperatorES), before
	// the operator's next one; the server must not elect after it.
	s := NewEthernetSegmentServer(nil, func([bpf.ESILen]byte) { t.Error("the server elected outside the applier's write") }, hook, zap.NewNop())
	s.SetOperatorWrite(func(esi [bpf.ESILen]byte, write func() error) error {
		err := write()
		if err != nil {
			synced++
			sawLocalPE = netip.AddrFrom16(m[esi].LocalPeSrcAddr)
			return err
		}
		elected++
		return nil
	})
	s.SetSegments(vinbero.NewEthernetSegments(m, res, zap.NewNop()))
	es := &v1.EthernetSegment{Esi: "01:00:00:00:00:00:00:00:01:00", LocalAttached: true, LocalPeSrcAddr: "fc00:1::1",
		RedundancyMode: v1.EsiRedundancyMode_ESI_REDUNDANCY_MODE_ALL_ACTIVE, Rd: "65000:1"}
	create := func() *v1.EsCreateResponse {
		resp, err := s.EsCreate(context.Background(), connect.NewRequest(&v1.EsCreateRequest{Entries: []*v1.EthernetSegment{es}}))
		if err != nil {
			t.Fatal(err)
		}
		return resp.Msg
	}
	if r := create(); len(r.Errors) != 0 || hook.enabled != 1 || elected != 1 {
		t.Fatalf("create: %+v enabled=%d elected=%d", r.Errors, hook.enabled, elected)
	}
	// The RT4 is advertised from the address DF election uses for this PE.
	if got := netip.AddrFrom16(hook.localPE); got != netip.MustParseAddr("fc00:1::1") {
		t.Errorf("RT4 enabled with local PE %s, want local_pe_src_addr fc00:1::1", got)
	}

	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0755); err != nil {
		t.Fatal(err)
	}
	es.Rd = "65000:2"
	es.LocalPeSrcAddr = "fc00:1::9"
	if r := create(); len(r.Errors) != 1 || len(r.Created) != 0 || hook.enabled != 1 || elected != 1 || synced != 1 {
		t.Errorf("create with a failed save: %+v enabled=%d elected=%d synced=%d", r, hook.enabled, elected, synced)
	}
	if sawLocalPE != netip.MustParseAddr("fc00:1::1") {
		t.Errorf("applier called with local PE %s in esi_map, want the restored fc00:1::1", sawLocalPE)
	}
	resp, err := s.EsDelete(context.Background(), connect.NewRequest(&v1.EsDeleteRequest{Esis: []string{es.Esi}}))
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Msg.Errors) != 1 || len(resp.Msg.Deleted) != 0 || hook.disabled != 0 || len(m) != 1 || elected != 1 || synced != 2 {
		t.Errorf("delete with a failed save: %+v disabled=%d map=%v elected=%d synced=%d", resp.Msg, hook.disabled, m, elected, synced)
	}
	if sawLocalPE != netip.MustParseAddr("fc00:1::1") {
		t.Errorf("applier called with local PE %s in esi_map after a failed delete, want the restored fc00:1::1", sawLocalPE)
	}
	_, err = s.EsSetDf(context.Background(), connect.NewRequest(&v1.EsSetDfRequest{Esi: es.Esi, DfPeSrcAddr: "fc00:2::2"}))
	if connect.CodeOf(err) != connect.CodeInternal {
		t.Errorf("set-df with a failed save: %v", err)
	}
	if recs := res.EthernetSegments(); len(recs) != 1 || recs[0].RD != "65000:1" || recs[0].DfPeSrcAddr != "" {
		t.Errorf("record after failed calls = %+v", recs)
	}
	_, err = s.EsSetDf(context.Background(), connect.NewRequest(&v1.EsSetDfRequest{Esi: "01:00:00:00:00:00:00:00:00:09", DfPeSrcAddr: "fc00:2::2"}))
	if connect.CodeOf(err) != connect.CodeNotFound {
		t.Errorf("set-df of an unknown ESI: %v", err)
	}
}
