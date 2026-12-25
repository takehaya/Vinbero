package server

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"

	"connectrpc.com/connect"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/netresource"
	"github.com/takehaya/vinbero/pkg/vinbero"
)

type fakeEsCircuits map[[bpf.ESILen]byte][]bpf.EsiCircuit

func (f fakeEsCircuits) HeadendL2OnEsi(esi [bpf.ESILen]byte) ([]bpf.EsiCircuit, error) {
	return f[esi], nil
}

// Deleting a segment that circuits still carry, or making it not attached,
// succeeds and warns with the circuits, which the data plane then treats as
// single-homed. A segment without circuits gives no warning.
func TestEthernetSegmentServer_WarnsAboutCircuitsLeft(t *testing.T) {
	res, err := netresource.NewResourceManager(filepath.Join(t.TempDir(), "state.json"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	core, logs := observer.New(zapcore.WarnLevel)
	s := NewEthernetSegmentServer(nil, nil, nil, zap.New(core))
	s.SetSegments(vinbero.NewEthernetSegments(memEsiMap{}, res, zap.NewNop()))
	used, _ := bpf.ParseESI("01:00:00:00:00:00:00:00:01:00")
	s.circuits = fakeEsCircuits{used: {{Ifindex: 1 << 30, VlanID: 100, BdID: 10}}}
	create := func(esi string, attached bool) {
		t.Helper()
		e := &v1.EthernetSegment{Esi: esi, LocalAttached: attached, RedundancyMode: v1.EsiRedundancyMode_ESI_REDUNDANCY_MODE_ALL_ACTIVE}
		if attached {
			e.LocalPeSrcAddr = "fc00:1::1"
		}
		resp, err := s.EsCreate(context.Background(), connect.NewRequest(&v1.EsCreateRequest{Entries: []*v1.EthernetSegment{e}}))
		if err != nil || len(resp.Msg.Errors) != 0 {
			t.Fatalf("create %s: %v %+v", esi, err, resp.Msg.Errors)
		}
	}
	del := func(esi string) {
		t.Helper()
		resp, err := s.EsDelete(context.Background(), connect.NewRequest(&v1.EsDeleteRequest{Esis: []string{esi}}))
		if err != nil || len(resp.Msg.Errors) != 0 || len(resp.Msg.Deleted) != 1 {
			t.Fatalf("delete %s: %v %+v", esi, err, resp.Msg)
		}
	}
	// warned returns the circuits the one warning since the last call names.
	warned := func() string {
		t.Helper()
		all := logs.TakeAll()
		if len(all) == 0 {
			return ""
		}
		return fmt.Sprint(all[0].ContextMap()["circuits"])
	}

	create("01:00:00:00:00:00:00:00:01:00", true)
	if w := warned(); w != "" {
		t.Errorf("warning on an attached create: %v", w)
	}
	create("01:00:00:00:00:00:00:00:01:00", false)
	if w := warned(); w != "[ifindex 1073741824 vlan 100 bd 10]" {
		t.Errorf("create as not attached warned %v", w)
	}
	del("01:00:00:00:00:00:00:00:01:00")
	if w := warned(); w != "[ifindex 1073741824 vlan 100 bd 10]" {
		t.Errorf("delete warned %v", w)
	}
	create("01:00:00:00:00:00:00:00:02:00", true)
	del("01:00:00:00:00:00:00:00:02:00")
	if w := warned(); w != "" {
		t.Errorf("warning for a segment without circuits: %v", w)
	}
}

// A SINGLE_ACTIVE segment is created, with a warning that it forwards as
// ALL_ACTIVE; an ALL_ACTIVE one gives none.
func TestEthernetSegmentServer_WarnsSingleActive(t *testing.T) {
	core, logs := observer.New(zapcore.WarnLevel)
	s := NewEthernetSegmentServer(nil, nil, nil, zap.New(core))
	s.SetSegments(vinbero.NewEthernetSegments(memEsiMap{}, nil, zap.NewNop()))
	for _, mode := range []v1.EsiRedundancyMode{v1.EsiRedundancyMode_ESI_REDUNDANCY_MODE_ALL_ACTIVE, v1.EsiRedundancyMode_ESI_REDUNDANCY_MODE_SINGLE_ACTIVE} {
		e := &v1.EthernetSegment{Esi: "01:00:00:00:00:00:00:00:01:00", LocalAttached: true, LocalPeSrcAddr: "fc00:1::1", RedundancyMode: mode}
		resp, err := s.EsCreate(context.Background(), connect.NewRequest(&v1.EsCreateRequest{Entries: []*v1.EthernetSegment{e}}))
		if err != nil || len(resp.Msg.Created) != 1 {
			t.Fatalf("create %v: %v %+v", mode, err, resp.Msg.Errors)
		}
		warned := logs.FilterMessage(vinbero.SingleActiveWarning).TakeAll()
		if want := mode == v1.EsiRedundancyMode_ESI_REDUNDANCY_MODE_SINGLE_ACTIVE; (len(warned) == 1) != want {
			t.Errorf("%v: %d warnings, want one: %v", mode, len(warned), want)
		}
	}
}
