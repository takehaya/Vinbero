package server

import (
	"context"
	"testing"

	"connectrpc.com/connect"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/vrf"
)

// vrfPortLister returns one VRF member port and counts its calls.
func vrfPortLister(calls *int) func() ([]vrf.SIDPort, error) {
	return func() ([]vrf.SIDPort, error) {
		*calls++
		return []vrf.SIDPort{{VRF: "vrf-open", Interface: "eth9"}}, nil
	}
}

// Only a SID that looks a packet up on its ingress port counts.
func TestTakesVRFPortPackets(t *testing.T) {
	staticMAC := "02:00:00:00:00:01"
	for _, c := range []struct {
		f    *v1.SidFunction
		want bool
	}{
		{&v1.SidFunction{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT4}, true},
		{&v1.SidFunction{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END}, true},
		{&v1.SidFunction{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_B6_ENCAPS}, true},
		{&v1.SidFunction{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT4, VrfName: "vrf-a"}, false},
		{&v1.SidFunction{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DX2}, false},
		{&v1.SidFunction{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DX2V}, false},
		{&v1.SidFunction{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT2}, false},
		{&v1.SidFunction{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT2M}, false},
		// vrf_name moves only the T/DT lookups; End.X ignores it.
		{&v1.SidFunction{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_X, VrfName: "vrf-a"}, true},
		{&v1.SidFunction{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UT, VrfName: "vrf-a"}, false},
		{&v1.SidFunction{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_T_REPLACE, VrfName: "vrf-a"}, false},
		// No program: the packet goes to the kernel.
		{&v1.SidFunction{}, false},
		{&v1.SidFunction{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_M_GTP6_D_DI}, false},
		{&v1.SidFunction{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_M_GTP6_D}, true},
		{&v1.SidFunction{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_BM}, false},
		{&v1.SidFunction{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_S}, false},
		{&v1.SidFunction{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_BPF}, false},
		// The proxies look up only an L3 inner packet without a static MAC.
		{&v1.SidFunction{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_AS, InnerType: v1.Srv6ProxyInnerType_SRV6_PROXY_INNER_TYPE_IPV4}, true},
		{&v1.SidFunction{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_AD, InnerType: v1.Srv6ProxyInnerType_SRV6_PROXY_INNER_TYPE_IPV6}, true},
		{&v1.SidFunction{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_AS, InnerType: v1.Srv6ProxyInnerType_SRV6_PROXY_INNER_TYPE_IPV4, ServiceMac: &staticMAC}, false},
		{&v1.SidFunction{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_AD, InnerType: v1.Srv6ProxyInnerType_SRV6_PROXY_INNER_TYPE_ETHERNET}, false},
		{&v1.SidFunction{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_AM, InnerType: v1.Srv6ProxyInnerType_SRV6_PROXY_INNER_TYPE_IPV4, ServiceMac: &staticMAC}, false},
	} {
		if got := takesVRFPortPackets(c.f); got != c.want {
			t.Errorf("%v vrf %q: %v, want %v", c.f.GetAction(), c.f.GetVrfName(), got, c.want)
		}
	}
}

// The warning names the SIDs that count and the ports; the links are read
// only when a SID counts.
func TestWarnSIDPorts(t *testing.T) {
	core, logs := observer.New(zap.WarnLevel)
	calls := 0
	s := NewSidFunctionServer(nil, nil, nil, zap.New(core))
	s.SetVRFPortCheck(vrfPortLister(&calls))
	s.warnSIDPorts([]*v1.SidFunction{
		{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DX2, TriggerPrefix: "fc00:1::2/128"},
		{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT4, TriggerPrefix: "fc00:1::3/128", VrfName: "vrf-a"},
	})
	if calls != 0 || logs.Len() != 0 {
		t.Fatalf("no SID counts: %d reads, logs %v", calls, logs.All())
	}
	s.warnSIDPorts([]*v1.SidFunction{{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT4, TriggerPrefix: "fc00:1::4/128"}})
	got := logs.FilterMessageSnippet("take packets from VRF member ports").All()
	if calls != 1 || len(got) != 1 {
		t.Fatalf("%d reads, logs %v", calls, logs.All())
	}
	ctx := got[0].ContextMap()
	if sids, ports := ctx["sids"].([]interface{}), ctx["ports"].([]interface{}); len(sids) != 1 || sids[0] != "fc00:1::4/128" ||
		len(ports) != 1 || ports[0] != "vrf-open/eth9" {
		t.Errorf("warning fields = %v", ctx)
	}
}

// End to end: adding End.DT4 without a VRF warns; End.DX2 does not.
func TestSidFunctionCreateWarnsAboutVRFPorts(t *testing.T) {
	objs, err := bpf.ReadCollection(nil, nil)
	if err != nil {
		t.Skipf("BPF collection load failed (needs sudo): %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	core, logs := observer.New(zap.WarnLevel)
	calls := 0
	s := NewSidFunctionServer(bpf.NewMapOperations(objs), nil, nil, zap.New(core))
	s.SetVRFPortCheck(vrfPortLister(&calls))
	create := func(f *v1.SidFunction) {
		t.Helper()
		resp, err := s.SidFunctionCreate(context.Background(), connect.NewRequest(&v1.SidFunctionCreateRequest{SidFunctions: []*v1.SidFunction{f}}))
		if err != nil || len(resp.Msg.Created) != 1 {
			t.Fatalf("create %v: %v %v", f, resp, err)
		}
	}
	create(&v1.SidFunction{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DX2, TriggerPrefix: "fc00:1::2/128", Oif: 7})
	if calls != 0 || logs.Len() != 0 {
		t.Fatalf("End.DX2: %d reads, logs %v", calls, logs.All())
	}
	create(&v1.SidFunction{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT4, TriggerPrefix: "fc00:1::4/128"})
	if got := logs.FilterMessageSnippet("take packets from VRF member ports").All(); calls != 1 || len(got) != 1 {
		t.Fatalf("End.DT4 without a VRF: %d reads, logs %v", calls, logs.All())
	}
}
