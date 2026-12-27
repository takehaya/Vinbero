package native

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	"github.com/takehaya/vinbero/sdk/go/cplane"
	"google.golang.org/protobuf/proto"
)

type sharedCall struct {
	Method string
	Value  uint64
	Data   []byte
}

type sharedOps struct {
	Calls      []sharedCall
	Logs       []sharedLog
	next       uint64
	failCommit bool
	refuse     map[uint32]bool
}

type sharedLog struct {
	Level   int32
	Message string
}

func (o *sharedOps) Log(level int32, message string) {
	o.Logs = append(o.Logs, sharedLog{level, message})
}
func (o *sharedOps) ApplyBegin(kind uint32) (uint64, error) {
	o.Calls = append(o.Calls, sharedCall{Method: "begin", Value: uint64(kind)})
	if o.refuse[kind] {
		return 0, errors.New("kind unavailable")
	}
	o.next++
	return o.next, nil
}
func (o *sharedOps) ApplyPut(id uint64, data []byte) error {
	o.Calls = append(o.Calls, sharedCall{Method: "put", Value: id, Data: append([]byte(nil), data...)})
	return nil
}
func (o *sharedOps) ApplyCommit(id uint64) error {
	o.Calls = append(o.Calls, sharedCall{Method: "commit", Value: id})
	if o.failCommit {
		return errors.New("injected commit failure")
	}
	return nil
}
func (o *sharedOps) ApplyAbort(id uint64) {
	o.Calls = append(o.Calls, sharedCall{Method: "abort", Value: id})
}

func sharedModule(t *testing.T, id string) []byte {
	t.Helper()
	path := filepath.Join("..", "..", "..", "out", "cplane-bgp-observer.wasm")
	switch id {
	case L4LB:
		path = filepath.Join("..", "..", "..", "out", "cplane-l4lb.wasm")
	case ColorSteer:
		path = filepath.Join("..", "..", "..", "out", "cplane-color-steer.wasm")
	case ServiceChain:
		path = filepath.Join("..", "..", "..", "out", "cplane-service-chain.wasm")
	case CustomBehavior:
		path = filepath.Join("..", "..", "..", "sdk", "examples", "cplane-custom-behavior", "plugin.wasm")
	case CustomCDplaneBehavior:
		path = filepath.Join("..", "..", "..", "out", "cplane-custom-cdplane-behavior.wasm")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.Getenv("VINBERO_CPLANE_PARITY") == "1" {
			t.Fatal("build every parity module with make cplane-parity-wasm: ", err)
		}
		t.Skip("build shared controller artifacts: ", err)
	}
	return raw
}

func sharedInstances(t *testing.T, id string, config []byte) ([]eventInstance, []*sharedOps) {
	t.Helper()
	return sharedInstancesWithGrants(t, id, config, nil)
}

// sharedGrants encodes registration grants the way the manager hands them
// to both backends.
func sharedGrants(t *testing.T, grants *v1.PluginGrants) []byte {
	t.Helper()
	grants.Version = 1
	raw, err := proto.Marshal(grants)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func sharedInstancesWithGrants(t *testing.T, id string, config, grants []byte) ([]eventInstance, []*sharedOps) {
	t.Helper()
	instances := make([]eventInstance, 2)
	ops := []*sharedOps{{}, {}}
	for index := range instances {
		cfg := wasm.Config{Name: id, Ops: ops[index], ConfigBlob: config, Grants: grants}
		if id == L4LB {
			cfg.Capabilities = wasm.Capabilities{wasm.CapMap: {}}
		}
		if id == ColorSteer {
			cfg.Capabilities = wasm.Capabilities{wasm.CapSRPolicy: {}}
		}
		if id == CustomBehavior || id == CustomCDplaneBehavior || id == ServiceChain {
			cfg.Capabilities = wasm.Capabilities{wasm.CapHeadend: {}}
		}
		var err error
		if index == 0 {
			instances[index], err = Instantiate(context.Background(), Config{Config: cfg, Implementation: id, Version: ImplementationVersion})
		} else {
			cfg.Module = sharedModule(t, id)
			instances[index], err = wasm.Instantiate(context.Background(), cfg)
		}
		if err != nil {
			t.Fatal(err)
		}
		instance := instances[index]
		t.Cleanup(func() { _ = instance.Close(context.Background()) })
	}
	return instances, ops
}

func sharedDeliver(t *testing.T, instances []eventInstance, events ...*v1.PluginEvent) []byte {
	t.Helper()
	raw, err := proto.Marshal(&v1.PluginEventBatch{Events: events})
	if err != nil {
		t.Fatal(err)
	}
	var previous []byte
	for index, instance := range instances {
		out, err := instance.HandleEvents(context.Background(), raw)
		if err != nil {
			t.Fatal(err)
		}
		if index == 0 {
			previous = out
		} else if !bytes.Equal(previous, out) {
			t.Fatalf("event statuses differ: %x != %x", previous, out)
		}
	}
	return previous
}

func sharedCompare(t *testing.T, ops []*sharedOps) {
	t.Helper()
	if !reflect.DeepEqual(ops[0], ops[1]) {
		t.Fatalf("native/WASM transcripts differ:\nnative=%+v\nwasm=%+v", ops[0], ops[1])
	}
}

func sharedTick(t *testing.T, instances []eventInstance, ops []*sharedOps) {
	t.Helper()
	for _, instance := range instances {
		if err := instance.Tick(context.Background(), 123); err != nil {
			t.Fatal(err)
		}
	}
	sharedCompare(t, ops)
}

func TestCustomBehaviorEncodedParity(t *testing.T) {
	// No configuration: the behavior and the receive filter come from the
	// registration's grants on both backends.
	grants := sharedGrants(t, &v1.PluginGrants{Behaviors: []uint32{0x8001}, HeadendPrefixes: []string{"10.0.0.0/8"}})
	instances, ops := sharedInstancesWithGrants(t, CustomBehavior, nil, grants)
	sharedCompare(t, ops)
	if len(ops[0].Calls) != 4 || ops[0].Calls[0].Value != uint64(cplane.Advertise) || ops[0].Calls[2].Value != uint64(cplane.LocalSIDs) {
		t.Fatal("configure cleanup order changed")
	}
	marker := func(kind v1.PluginEventKind) *v1.PluginEvent {
		return &v1.PluginEvent{Kind: kind, ReplaySource: cplane.BGPSource}
	}
	route := func(peer, sid string) *v1.PluginEvent {
		return &v1.PluginEvent{Kind: v1.PluginEventKind_PLUGIN_EVENT_KIND_ROUTE, Route: &v1.PluginRoute{
			Family: "vpnv4", Rd: "65000:7", Peer: peer, Prefix: "10.0.0.0/24", Srv6Sid: sid, EndpointBehavior: 0x8001}}
	}
	first := route("192.0.2.1", "fd00:1::1")
	sharedDeliver(t, instances, marker(v1.PluginEventKind_PLUGIN_EVENT_KIND_START_OF_REPLAY), first)
	sharedTick(t, instances, ops)
	if len(ops[0].Calls) != 4 {
		t.Fatal("incomplete replay submitted headends")
	}
	sharedDeliver(t, instances, marker(v1.PluginEventKind_PLUGIN_EVENT_KIND_END_OF_REPLAY))
	sharedCompare(t, ops)
	var output v1.PluginApplyChunk
	if err := proto.Unmarshal(ops[0].Calls[len(ops[0].Calls)-2].Data, &output); err != nil || len(output.HeadendEntries) != 1 || output.HeadendEntries[0].Segments[0] != "fd00:1::1" {
		t.Fatalf("missing expected initial headend: %+v %v", &output, err)
	}
	for _, o := range ops {
		o.failCommit = true
	}
	sharedDeliver(t, instances, route("192.0.2.2", "fd00:2::1"))
	sharedCompare(t, ops)
	for _, o := range ops {
		o.failCommit = false
	}
	sharedTick(t, instances, ops)
	before := len(ops[0].Calls)
	sharedTick(t, instances, ops)
	if len(ops[0].Calls) != before {
		t.Fatal("successful desired set retried")
	}
	// Attribute loss replaces the same key; the second peer must survive.
	replacement := route("192.0.2.1", "")
	replacement.Route.EndpointBehavior = 0
	sharedDeliver(t, instances, replacement)
	sharedCompare(t, ops)
	output.Reset()
	if err := proto.Unmarshal(ops[0].Calls[len(ops[0].Calls)-2].Data, &output); err != nil || len(output.HeadendEntries) != 1 || output.HeadendEntries[0].Segments[0] != "fd00:2::1" {
		t.Fatal("remaining path did not replace the lost attribute path")
	}
	withdraw := route("192.0.2.2", "")
	withdraw.Route.EndpointBehavior, withdraw.Route.IsWithdraw = 0, true
	sharedDeliver(t, instances, withdraw)
	sharedDeliver(t, instances, marker(v1.PluginEventKind_PLUGIN_EVENT_KIND_START_OF_REPLAY), marker(v1.PluginEventKind_PLUGIN_EVENT_KIND_END_OF_REPLAY))
	sharedCompare(t, ops)
}

func TestBGPObserverEncodedParity(t *testing.T) {
	// The observer ignores its opaque payload, including non-envelope bytes.
	instances, ops := sharedInstances(t, BGPObserver, []byte{0xff})
	first := parityRoutes(t, 256)[0]
	first.Sequence = 7
	bad := proto.Clone(first).(*v1.PluginEvent)
	bad.Sequence, bad.Route.BgpPath.Nlri = 8, []byte{0xff}
	out := sharedDeliver(t, instances, first, bad, &v1.PluginEvent{Kind: v1.PluginEventKind_PLUGIN_EVENT_KIND_END_OF_REPLAY})
	sharedTick(t, instances, ops)
	var status v1.PluginEventStatus
	if err := proto.Unmarshal(out, &status); err != nil || len(status.Results) != 1 || status.Results[0].Sequence != 8 || status.Results[0].Disposition != v1.PluginEventDisposition_PLUGIN_EVENT_DISPOSITION_QUARANTINE {
		t.Fatalf("observer did not quarantine malformed NLRI: %+v %v", &status, err)
	}
	if len(ops[0].Calls) != 0 || len(ops[0].Logs) != 1 {
		t.Fatal("observer wrote host state or failed to log its route")
	}
	first.Route.IsWithdraw = true
	sharedDeliver(t, instances, first)
	sharedCompare(t, ops)
}

func TestCustomSenderEncodedParity(t *testing.T) {
	// The locator, VRF and endpoint slot come from the grants; the
	// configuration names only what the registration cannot.
	grants := sharedGrants(t, &v1.PluginGrants{Behaviors: []uint32{0x8001}, Locators: []string{"main"}, Vrfs: []string{"vpn-a"}, EndpointSlots: []uint32{33}})
	config := []byte(`{"schema_version":1,"routing":{"prefix":"10.7.0.0/24","next_hop":"2001:db8::1"}}`)
	instances, ops := sharedInstancesWithGrants(t, CustomBehavior, config, grants)
	sharedCompare(t, ops)
	if len(ops[0].Calls) != 3 || ops[0].Calls[0].Value != uint64(cplane.LocalSIDs) {
		t.Fatal("sender did not request its local SID during configure")
	}
	sharedTick(t, instances, ops)
	if len(ops[0].Calls) != 6 {
		t.Fatal("missing SID notification was not retried")
	}
	allocated := &v1.PluginEvent{Kind: v1.PluginEventKind_PLUGIN_EVENT_KIND_LOCAL_SID,
		LocalSid: &v1.PluginLocalSidAllocated{Name: "self", Sid: "fd00:100::1", Locator: "main"}}
	sharedDeliver(t, instances, allocated)
	sharedCompare(t, ops)
	var output v1.PluginApplyChunk
	if err := proto.Unmarshal(ops[0].Calls[len(ops[0].Calls)-2].Data, &output); err != nil || len(output.AdvertisedRoutes) != 1 || output.AdvertisedRoutes[0].Srv6Sid != "fd00:100::1" {
		t.Fatalf("sender did not advertise allocated SID: %+v %v", &output, err)
	}
	before := len(ops[0].Calls)
	sharedTick(t, instances, ops)
	if len(ops[0].Calls) != before {
		t.Fatal("successful sender declaration retried")
	}
}

func TestCustomNativeInstancesHaveIndependentConfiguration(t *testing.T) {
	ops := []*sharedOps{{}, {}}
	instances := make([]eventInstance, 2)
	for i := range instances {
		payload := []byte(fmt.Sprintf(`{"schema_version":1,"routing":{"behavior":%d}}`, 0x8001+i))
		cfg := Config{Config: wasm.Config{Name: "independent", Ops: ops[i], ConfigBlob: payload,
			Capabilities: wasm.Capabilities{wasm.CapHeadend: {}}}, Implementation: CustomBehavior, Version: ImplementationVersion}
		instance, err := Instantiate(context.Background(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		instances[i] = instance
		t.Cleanup(func() { _ = instance.Close(context.Background()) })
	}
	event := &v1.PluginEvent{Kind: v1.PluginEventKind_PLUGIN_EVENT_KIND_ROUTE, Route: &v1.PluginRoute{
		Family: "vpnv4", Rd: "65000:7", Peer: "192.0.2.1", Prefix: "10.0.0.0/24", Srv6Sid: "fd00:1::1", EndpointBehavior: 0x8001}}
	sharedDeliver(t, instances, event)
	if len(ops[0].Calls) != 7 || len(ops[1].Calls) != 4 {
		t.Fatal("native instances shared route/config state")
	}
	event.Route.EndpointBehavior = 0x8002
	sharedDeliver(t, instances, event)
	if len(ops[0].Calls) != 9 || len(ops[1].Calls) != 7 {
		t.Fatal("other instance overwrote the first instance's config")
	}
}

func TestCustomKindRefusalEncodedParity(t *testing.T) {
	instances, ops := sharedInstances(t, CustomBehavior, nil)
	for _, o := range ops {
		o.refuse = map[uint32]bool{uint32(cplane.HeadendV4): true}
	}
	sharedDeliver(t, instances, &v1.PluginEvent{Kind: v1.PluginEventKind_PLUGIN_EVENT_KIND_ROUTE,
		Route: &v1.PluginRoute{Family: "vpnv4", Rd: "65000:7", Prefix: "10.0.0.0/24", Srv6Sid: "fd00:1::1", EndpointBehavior: 0x8001}})
	sharedCompare(t, ops)
	before := len(ops[0].Calls)
	sharedTick(t, instances, ops)
	if len(ops[0].Calls) != before {
		t.Fatal("unavailable kind was retried")
	}
}

// A configuration that contradicts the grants fails Configure on both
// backends before anything is declared.
func TestCustomGrantConflictParity(t *testing.T) {
	grants := sharedGrants(t, &v1.PluginGrants{Behaviors: []uint32{0x8001}, HeadendPrefixes: []string{"10.2.0.0/16"}})
	for _, data := range []string{
		`{"schema_version":1,"routing":{"behavior":32770}}`,
		`{"schema_version":1,"routing":{"headend_prefixes":["10.0.0.0/8"]}}`,
	} {
		for _, backend := range []string{"native", "wasm"} {
			op := &sharedOps{}
			cfg := wasm.Config{Name: "conflict", Ops: op, ConfigBlob: []byte(data), Grants: grants, Capabilities: wasm.Capabilities{wasm.CapHeadend: {}}}
			var err error
			if backend == "native" {
				_, err = Instantiate(context.Background(), Config{Config: cfg, Implementation: CustomBehavior, Version: ImplementationVersion})
			} else {
				cfg.Module = sharedModule(t, CustomBehavior)
				_, err = wasm.Instantiate(context.Background(), cfg)
			}
			if err == nil || len(op.Calls) != 0 {
				t.Fatalf("%s accepted %s against its grants or declared: %v", backend, data, err)
			}
			if backend == "wasm" && (len(op.Logs) != 1 || !strings.HasPrefix(op.Logs[0].Message, "routing.")) {
				t.Fatalf("wasm configure did not explain the conflict: %+v", op.Logs)
			}
		}
	}
}

func TestNewControllersAdmissionBeforeWrites(t *testing.T) {
	for _, id := range []string{CustomBehavior, BGPObserver} {
		d, ok := Lookup(id)
		if !ok || len(d.Identity) != 64 || d.Write != (id == CustomBehavior) {
			t.Fatalf("descriptor: %+v", d)
		}
	}
	for _, config := range []Config{
		{Config: wasm.Config{Name: "test", Ops: &sharedOps{}}, Implementation: CustomBehavior, Version: ImplementationVersion},
		{Config: wasm.Config{Name: "test", Ops: &sharedOps{}, ConfigBlob: []byte{0xff}, Capabilities: wasm.Capabilities{wasm.CapHeadend: {}}}, Implementation: CustomBehavior, Version: ImplementationVersion},
	} {
		for _, backend := range []string{"native", "wasm"} {
			config.Ops = &sharedOps{}
			var err error
			if backend == "native" {
				_, err = Instantiate(context.Background(), config)
			} else {
				config.Module = sharedModule(t, CustomBehavior)
				_, err = wasm.Instantiate(context.Background(), config.Config)
			}
			if err == nil {
				t.Fatalf("%s accepted a forbidden or malformed configuration", backend)
			}
			if !errors.Is(err, wasm.ErrAdmission) {
				t.Fatalf("%s configuration error lost admission classification: %v", backend, err)
			}
			if len(config.Ops.(*sharedOps).Calls) != 0 {
				t.Fatal("rejected configure wrote declarations")
			}
		}
	}
}

func TestColorSteerParity(t *testing.T) {
	grants := sharedGrants(t, &v1.PluginGrants{Capabilities: []string{"sr_policy"}, SrPolicyColors: []string{"120-130"}, SrPolicyEndpoints: []string{"2001:db8::/64"}, SrPolicyMaxPreference: 100})
	instances, ops := sharedInstancesWithGrants(t, ColorSteer, nil, grants)
	marker := func(kind v1.PluginEventKind) *v1.PluginEvent {
		return &v1.PluginEvent{Kind: kind, ReplaySource: cplane.BGPSource}
	}
	r := &v1.PluginRoute{Family: "ipv6_unicast", Peer: "2001:db8::9", NextHop: "2001:db8::1", Prefix: "2001:db8:a::/64", LargeCommunities: []*v1.PluginLargeCommunity{{GlobalAdmin: 65000, LocalData1: 128, LocalData2: 1}}}
	route := &v1.PluginEvent{Kind: v1.PluginEventKind_PLUGIN_EVENT_KIND_ROUTE, Route: r}
	sharedDeliver(t, instances, marker(v1.PluginEventKind_PLUGIN_EVENT_KIND_START_OF_REPLAY), route)
	sharedTick(t, instances, ops)
	if len(ops[0].Calls) != 0 {
		t.Fatal("partial replay declared a set")
	}
	sharedDeliver(t, instances, marker(v1.PluginEventKind_PLUGIN_EVENT_KIND_END_OF_REPLAY))
	sharedCompare(t, ops)
	calls := ops[0].Calls
	var out v1.PluginApplyChunk
	if len(calls) != 3 || calls[0].Value != 7 || proto.Unmarshal(calls[1].Data, &out) != nil || len(out.SrPolicies) != 1 {
		t.Fatalf("calls %v", calls)
	}
	c := out.SrPolicies[0]
	if c.Endpoint != r.NextHop || c.Color != 128 || c.Preference != 100 || c.Lists[0].Segments[0] != "2001:db8:a::1" {
		t.Fatal(c)
	}
	outside := proto.Clone(route).(*v1.PluginEvent)
	outside.Route.NextHop = "2001:db8:1::2"
	outside.Route.Prefix = "2001:db8:b::/64"
	r.LargeCommunities = nil
	sharedDeliver(t, instances, route, outside)
	sharedCompare(t, ops)
	if calls := ops[0].Calls; len(calls) != 5 || calls[3].Value != 7 || calls[4].Method != "commit" {
		t.Fatalf("lost algorithm did not withdraw: %v", calls)
	}
}

func TestServiceChainEncodedParity(t *testing.T) {
	raw, err := os.ReadFile("../../../sdk/examples/cplane-service-chain/config.json")
	if err != nil {
		t.Fatal(err)
	}
	instances, ops := sharedInstances(t, ServiceChain, raw)
	sharedCompare(t, ops)
	if len(ops[0].Calls) != 3 || ops[0].Calls[1].Method != "put" {
		t.Fatal("missing headend declaration")
	}
	var chunk v1.PluginApplyChunk
	if err := proto.Unmarshal(ops[0].Calls[1].Data, &chunk); err != nil {
		t.Fatal(err)
	}
	h := chunk.HeadendEntries[0]
	if !h.FailClosed || len(h.Segments) != 0 || len(h.Paths) != 2 || h.Paths[1].Tier != 1 || h.Paths[0].Probe == nil {
		t.Fatal(h)
	}
	sharedDeliver(t, instances, &v1.PluginEvent{Kind: v1.PluginEventKind_PLUGIN_EVENT_KIND_END_OF_REPLAY, ReplaySource: "bgp"})
	sharedCompare(t, ops)
}

func TestL4LBParity(t *testing.T) {
	const family = "ipv6_unicast"
	if err := bgp.CheckDeliverableFamily(family); err != nil {
		t.Fatal(err)
	}
	grants := sharedGrants(t, &v1.PluginGrants{Families: []string{family}, Capabilities: []string{"map"}, HeadendV4Slots: []uint32{16}, Maps: []string{"headend_v4:16/maglev"}})
	instances, ops := sharedInstancesWithGrants(t, L4LB, nil, grants)
	route := &v1.PluginEvent{Kind: v1.PluginEventKind_PLUGIN_EVENT_KIND_ROUTE, Route: &v1.PluginRoute{Family: family, Prefix: "2001:db8:7::7/128", Peer: "2001:db8::1"}}
	sharedDeliver(t, instances, &v1.PluginEvent{Kind: v1.PluginEventKind_PLUGIN_EVENT_KIND_START_OF_REPLAY, ReplaySource: cplane.BGPSource}, route)
	sharedTick(t, instances, ops)
	if len(ops[0].Calls) != 0 {
		t.Fatal("partial replay")
	}
	sharedDeliver(t, instances, &v1.PluginEvent{Kind: v1.PluginEventKind_PLUGIN_EVENT_KIND_END_OF_REPLAY, ReplaySource: cplane.BGPSource})
	sharedCompare(t, ops)
	calls := ops[0].Calls
	var out v1.PluginApplyChunk
	if len(calls) != 3 || calls[0].Value != 8 || proto.Unmarshal(calls[1].Data, &out) != nil || len(out.MapEntries) != 257 {
		t.Fatalf("wrong table, %d calls", len(calls))
	}
	if !bytes.Equal(out.MapEntries[256].Key, []byte{0, 1, 0, 0}) || !bytes.Equal(out.MapEntries[256].Value, []byte{2, 0, 0, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}) {
		t.Fatal(out.MapEntries[256])
	}
	route.Route.IsWithdraw = true
	sharedDeliver(t, instances, route)
	sharedTick(t, instances, ops)
	calls = ops[0].Calls
	if len(calls) != 6 || proto.Unmarshal(calls[4].Data, &out) != nil || len(out.MapEntries) != 1 || len(out.MapEntries[0].Key) != 0 {
		t.Fatal("last backend not cleared")
	}
}

func (o *sharedOps) Query(_ context.Context, req []byte, _ int) ([]byte, int64) {
	o.Calls = append(o.Calls, sharedCall{Method: "query", Data: bytes.Clone(req)})
	var q v1.PluginQuery
	if proto.Unmarshal(req, &q) != nil || q.GetMap().GetMap() != "headend_v4:16/maglev" {
		return nil, -1
	}
	value := make([]byte, 16)
	value[0], value[5], value[8] = 2, 7, 100
	raw, _ := proto.Marshal(&v1.PluginQueryResult{Rows: []*v1.PluginMapRow{{Key: make([]byte, 4), Values: [][]byte{value}}}})
	return raw, 0
}

func TestQueryL4LBParity(t *testing.T) {
	const id = "headend_v4:16/maglev"
	grants := sharedGrants(t, &v1.PluginGrants{Capabilities: []string{"map"}, HeadendV4Slots: []uint32{16}, Maps: []string{id}, Observe: []string{"map:" + id}})
	instances, ops := sharedInstancesWithGrants(t, L4LB, nil, grants)
	for _, addr := range []string{"7", "8"} {
		sharedDeliver(t, instances, &v1.PluginEvent{Kind: v1.PluginEventKind_PLUGIN_EVENT_KIND_ROUTE, Route: &v1.PluginRoute{Family: "ipv6_unicast", Prefix: "2001:db8:7::" + addr + "/128", Peer: "2001:db8::1"}})
	}
	sharedTick(t, instances, ops)
	sharedTick(t, instances, ops)
	calls := ops[0].Calls
	var out v1.PluginApplyChunk
	if len(calls) != 7 || calls[3].Method != "query" || proto.Unmarshal(calls[5].Data, &out) != nil || len(out.MapEntries) != 257 {
		t.Fatalf("expected a query and second table, got %d calls", len(calls))
	}
	count := 0
	for _, entry := range out.MapEntries {
		if entry.Value[5] == 7 {
			count++
		}
	}
	if count != 86 {
		t.Fatalf("busy backend got %d buckets", count)
	}
}

type policyQueryOps struct {
	sharedOps
	result *v1.PluginQueryResult
}

func (o *policyQueryOps) Query(_ context.Context, req []byte, _ int) ([]byte, int64) {
	var q v1.PluginQuery
	if proto.Unmarshal(req, &q) != nil || q.GetSrPolicy().GetColor() != 10 || q.GetSrPolicy().GetEndpoint() != "2001:db8::1" {
		return nil, -1
	}
	raw, _ := proto.Marshal(o.result)
	return raw, 0
}

// The guest passes request and reply through vinbero.query. Use the SDK
// codec on both sides of that round trip and the native host's Query.
type queryGuest struct {
	cplane.Host
	ctx  context.Context
	inst *wasm.Instance
}

func (g queryGuest) Query(req []byte) ([]byte, int64) {
	data, err := g.inst.HandleEvents(g.ctx, req)
	if err != nil {
		return nil, -1
	}
	return data, 0
}

func TestQueryPolicyParity(t *testing.T) {
	raw, err := os.ReadFile("../wasm/testdata/query_echo.wasm")
	if err != nil {
		t.Fatal(err)
	}
	first := []string{"fd00::3"}
	ops := &policyQueryOps{result: &v1.PluginQueryResult{Origin: "local", Segments: first, Lists: []*v1.PluginSegmentList{
		{Segments: first, Weight: 7}, {Segments: []string{"fd00::1", "fd00::2"}, Weight: 3},
	}}}
	ctx := t.Context()
	inst, err := wasm.Instantiate(ctx, wasm.Config{Name: "policy-query", Module: raw, Ops: ops})
	if err != nil {
		t.Fatal(err)
	}
	defer inst.Close(ctx)
	native := (&host{ops: ops, active: ctx, limit: 4096}).client()
	guest := &cplane.Client{Host: queryGuest{ctx: ctx, inst: inst}}
	want := cplane.QueryResult{Origin: "local", Segments: first, Lists: []cplane.SegmentList{
		{Segments: first, Weight: 7}, {Segments: []string{"fd00::1", "fd00::2"}, Weight: 3},
	}}
	for _, legacy := range []bool{false, true} {
		if legacy {
			ops.result.Lists = nil
			want.Lists = []cplane.SegmentList{{Segments: first, Weight: 1}}
		}
		for name, c := range map[string]*cplane.Client{"native": native, "wasm": guest} {
			r, err := c.ActiveSRPolicy(10, "2001:db8::1")
			if err != nil || !reflect.DeepEqual(r, want) {
				t.Fatalf("%s legacy=%t: %+v, %v", name, legacy, r, err)
			}
		}
	}
}
