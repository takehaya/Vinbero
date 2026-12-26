package server

import (
	"context"
	"testing"

	"connectrpc.com/connect"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
)

const gtp6dDiIgnoredPolicyWarning = "End.M.GTP6.D.Di SIDs were created with segments or src_addr"

// End.M.GTP6.D.Di stores no SR Policy, so a SID created with segments or a
// src_addr is named in a warning; one without them, one with only "::" as
// src_addr, and End.M.GTP6.D, which binds them, are not.
func TestWarnIgnoredGtp6dDiPolicy(t *testing.T) {
	const (
		di = v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_M_GTP6_D_DI
		d  = v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_M_GTP6_D
	)
	core, logs := observer.New(zap.WarnLevel)
	s := NewSidFunctionServer(nil, nil, nil, zap.New(core))
	s.warnIgnoredGtp6dDiPolicy([]*v1.SidFunction{
		{Action: di, TriggerPrefix: "fc00:1::1/128"},
		{Action: di, TriggerPrefix: "fc00:1::2/128", SrcAddr: "::"},
		{Action: d, TriggerPrefix: "fc00:1::3/128", SrcAddr: "fc00::1", Segments: []string{"fc00:2::1"}},
	})
	if logs.Len() != 0 {
		t.Fatalf("no End.M.GTP6.D.Di SID sets segments or src_addr: logs %v", logs.All())
	}
	s.warnIgnoredGtp6dDiPolicy([]*v1.SidFunction{
		{Action: di, TriggerPrefix: "fc00:1::4/128", Segments: []string{"fc00:2::1"}},
		{Action: di, TriggerPrefix: "fc00:1::5/128", SrcAddr: "fc00::1"},
		{Action: d, TriggerPrefix: "fc00:1::6/128", SrcAddr: "fc00::1", Segments: []string{"fc00:2::1"}},
	})
	got := logs.FilterMessageSnippet(gtp6dDiIgnoredPolicyWarning).All()
	if len(got) != 1 {
		t.Fatalf("want one warning, logs %v", logs.All())
	}
	sids, _ := got[0].ContextMap()["sids"].([]interface{})
	if len(sids) != 2 || sids[0] != "fc00:1::4/128" || sids[1] != "fc00:1::5/128" {
		t.Errorf("warning sids = %v", sids)
	}
}

// End to end: an End.M.GTP6.D.Di with segments and src_addr is still
// created, and the create names it in the warning.
func TestSidFunctionCreateWarnsAboutIgnoredGtp6dDiPolicy(t *testing.T) {
	objs, err := bpf.ReadCollection(nil, nil)
	if err != nil {
		t.Skipf("BPF collection load failed (needs sudo): %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	core, logs := observer.New(zap.WarnLevel)
	s := NewSidFunctionServer(bpf.NewMapOperations(objs), nil, nil, zap.New(core))
	f := &v1.SidFunction{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_M_GTP6_D_DI, TriggerPrefix: "fc00:1::d1/128",
		SrcAddr: "fc00::1", Segments: []string{"fc00:2::1"}}
	resp, err := s.SidFunctionCreate(context.Background(), connect.NewRequest(&v1.SidFunctionCreateRequest{SidFunctions: []*v1.SidFunction{f}}))
	if err != nil || len(resp.Msg.Created) != 1 {
		t.Fatalf("create %v: %v %v", f, resp, err)
	}
	if got := logs.FilterMessageSnippet(gtp6dDiIgnoredPolicyWarning).All(); len(got) != 1 {
		t.Fatalf("want one warning, logs %v", logs.All())
	}
}
