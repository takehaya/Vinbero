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

const dxIgnoredVrfNameWarning = "End.DX4 / End.DX6 SIDs were created with vrf_name"

// End.DX4 and End.DX6 do not store vrf_name, so a SID created with one is
// named in a warning; one without it, one with only a nexthop, and the
// behaviours that read vrf_name are not.
func TestWarnIgnoredDXVrfName(t *testing.T) {
	const (
		dx4 = v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DX4
		dx6 = v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DX6
	)
	core, logs := observer.New(zap.WarnLevel)
	s := NewSidFunctionServer(nil, nil, nil, zap.New(core))
	s.warnIgnoredDXVrfName([]*v1.SidFunction{
		{Action: dx4, TriggerPrefix: "fc00:1::1/128"},
		{Action: dx6, TriggerPrefix: "fc00:1::2/128", Nexthop: "fc00:34::4"},
		{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_X, TriggerPrefix: "fc00:1::3/128", Nexthop: "fe80::1"},
		{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT4, TriggerPrefix: "fc00:1::4/128", VrfName: "vrf-a"},
	})
	if logs.Len() != 0 {
		t.Fatalf("no End.DX SID sets vrf_name: logs %v", logs.All())
	}
	s.warnIgnoredDXVrfName([]*v1.SidFunction{
		{Action: dx4, TriggerPrefix: "fc00:1::5/128", VrfName: "vrf-a"},
		{Action: dx6, TriggerPrefix: "fc00:1::6/128", VrfName: "vrf-a"},
		{Action: dx4, TriggerPrefix: "fc00:1::7/128", Nexthop: "10.0.0.1"},
	})
	got := logs.FilterMessageSnippet(dxIgnoredVrfNameWarning).All()
	if len(got) != 1 {
		t.Fatalf("want one warning, logs %v", logs.All())
	}
	sids, _ := got[0].ContextMap()["sids"].([]interface{})
	if len(sids) != 2 || sids[0] != "fc00:1::5/128" || sids[1] != "fc00:1::6/128" {
		t.Errorf("warning sids = %v", sids)
	}
}

// End to end: End.DX4 and End.DX6 with a vrf_name are still created, as
// they forward today, and the create warns; End.DX4 without one, with or
// without a nexthop, does not.
func TestSidFunctionCreateWarnsAboutIgnoredDXVrfName(t *testing.T) {
	objs, err := bpf.ReadCollection(nil, nil)
	if err != nil {
		t.Skipf("BPF collection load failed (needs sudo): %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	core, logs := observer.New(zap.WarnLevel)
	s := NewSidFunctionServer(bpf.NewMapOperations(objs), nil, nil, zap.New(core))
	create := func(f *v1.SidFunction) {
		t.Helper()
		resp, err := s.SidFunctionCreate(context.Background(), connect.NewRequest(&v1.SidFunctionCreateRequest{SidFunctions: []*v1.SidFunction{f}}))
		if err != nil || len(resp.Msg.Created) != 1 {
			t.Fatalf("create %v: %v %v", f, resp, err)
		}
	}
	create(&v1.SidFunction{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DX4, TriggerPrefix: "fc00:1::1/128"})
	create(&v1.SidFunction{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DX4, TriggerPrefix: "fc00:1::2/128", Nexthop: "10.0.0.1"})
	if got := logs.FilterMessageSnippet(dxIgnoredVrfNameWarning).All(); len(got) != 0 {
		t.Fatalf("End.DX4 without vrf_name: logs %v", logs.All())
	}
	create(&v1.SidFunction{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DX4, TriggerPrefix: "fc00:1::3/128", VrfName: "lo"})
	create(&v1.SidFunction{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DX6, TriggerPrefix: "fc00:1::4/128", VrfName: "lo"})
	if got := logs.FilterMessageSnippet(dxIgnoredVrfNameWarning).All(); len(got) != 2 {
		t.Fatalf("End.DX4 and End.DX6 with vrf_name: logs %v", logs.All())
	}
}
