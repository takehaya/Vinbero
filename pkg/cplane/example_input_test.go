package cplane

import (
	"context"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	gp "github.com/osrg/gobgp/v4/pkg/packet/bgp"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/cplane/native"
	"github.com/takehaya/vinbero/sdk/go/cplane/gobgppath"
)

// The custom-behavior controller under an input policy, on both backends.

func customInputPolicy(maxBatch, maxPaths uint32) *v1.CplaneInputPolicy {
	return &v1.CplaneInputPolicy{Version: 1, MaxBatchEvents: maxBatch, MaxPaths: maxPaths,
		Contexts: []*v1.CplaneInputContext{{Name: "vpn", Grants: []*v1.CplaneInputGrant{{Families: []string{"vpnv4"}, RouteTargets: []string{"65000:1"}}}}}}
}

// customInputRoute is a VPNv4 route as the host receives it, with the packet
// model an input policy reads its route targets from.
func customInputRoute(t testing.TB, prefix, sid, rt string, withdraw bool) bgp.RouteEvent {
	t.Helper()
	return customInputRouteOf(t, 0x8001, prefix, sid, rt, withdraw)
}

// customInputRouteOf is customInputRoute for another endpoint behavior,
// 0x8001 upwards, with a route distinguisher of its own, so both can have a
// path for one prefix.
func customInputRouteOf(t testing.TB, behavior uint16, prefix, sid, rt string, withdraw bool) bgp.RouteEvent {
	t.Helper()
	rd := gp.NewRouteDistinguisherTwoOctetAS(65000, uint32(behavior)-0x8000)
	nlri, err := gp.NewLabeledVPNIPAddrPrefix(netip.MustParsePrefix(prefix), *gp.NewMPLSLabelStack(0), rd)
	if err != nil {
		t.Fatal(err)
	}
	var attrs []gp.PathAttributeInterface
	ev := bgp.RouteEvent{Family: bgp.FamilyVPNv4, IsWithdraw: withdraw, Source: bgp.PathSource{Peer: netip.MustParseAddr("192.0.2.1")},
		VPN: &bgp.VPNRoute{RD: rd.String(), Prefix: prefix}}
	if !withdraw {
		attrs = append(attrs, rtAttribute(rt), gp.NewPathAttributePrefixSID(gp.NewSRv6ServiceTLV(gp.TLVTypeSRv6L3Service,
			gp.NewSRv6InformationSubTLV(netip.MustParseAddr(sid), gp.SRBehavior(behavior)))))
		ev.EndpointBehavior = behavior
		ev.VPN.SRv6SID, ev.VPN.RTs = sid, []string{rt}
	}
	p, err := gobgppath.Encode(gp.RF_IPv4_VPN, nlri, attrs)
	if err != nil {
		t.Fatal(err)
	}
	ev.BGPPath = &bgp.EncodedBGPPath{Codec: p.Codec, AFI: p.AFI, SAFI: p.SAFI, NLRI: p.NLRI, RouteKey: []byte(nlri.String()), Attributes: p.Attributes}
	return ev
}

const customInputConfig = `{"schema_version":1,"routing":{"headend_source":"fd00:feed::1"}}`

func customInputManager(t *testing.T, backend string, policy *v1.CplaneInputPolicy) (*Manager, *fakeSource, *fakeHeadendOps) {
	t.Helper()
	m, src, ops, _ := customInputManagerWith(t, backend, policy, customInputConfig)
	return m, src, ops
}

func customInputManagerWith(t testing.TB, backend string, policy *v1.CplaneInputPolicy, config string) (*Manager, *fakeSource, *fakeHeadendOps, *fakeSIDOps) {
	t.Helper()
	reg := Registration{Name: "custom-behavior", Behaviors: []uint16{0x8001}, Capabilities: testCaps(), Scope: testScope(), Input: policy, Config: []byte(config)}
	if backend == BackendNative {
		reg.Backend, reg.NativeID, reg.NativeVersion = BackendNative, native.CustomBehavior, native.ImplementationVersion
	} else {
		reg.Module = examplePlugin(t)
	}
	src, ops, sids := newFakeSource(), newFakeHeadendOps(), newFakeSIDOps()
	m, err := NewManager(ManagerConfig{AllowNative: true, Source: src, Claims: newFakeClaims(), Headend: ops,
		EncapSource: testEncapSource, LocatorInfo: testLocators(), VRFBindings: testBindings(), Locators: &fakeAllocator{}, SIDFunctions: sids})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close(context.Background()) })
	if err := m.Register(context.Background(), reg); err != nil {
		t.Fatalf("register with an input policy: %v", err)
	}
	waitDelivered(t, m, reg.Name)
	return m, src, ops, sids
}

func forEachCustomBackend(t *testing.T, run func(*testing.T, string)) {
	for _, backend := range []string{BackendNative, BackendWASM} {
		t.Run(backend, func(t *testing.T) { run(t, backend) })
	}
}

// The host passes the input envelope with its version first; the controller
// tells the envelope from a JSON configuration by that first byte.
func TestInputEnvelopeStartsWithItsVersion(t *testing.T) {
	policy, err := parseInputPolicy(customInputPolicy(16, 0), []bgp.Family{bgp.FamilyVPNv4})
	if err != nil {
		t.Fatal(err)
	}
	for _, payload := range [][]byte{nil, []byte(`{"schema_version":1}`)} {
		data, err := policy.configure(payload, 0, true)
		if err != nil || len(data) == 0 || data[0] != 0x08 {
			t.Fatalf("envelope %x, %v: want it to start with the version field", data, err)
		}
	}
}

// Registered with an input policy, the controller steers what the policy
// lets through and removes it again on a withdrawal, which the host delivers
// by the path's BGP identity alone, and when the path leaves its context.
func TestCustomBehaviorUnderAnInputPolicy(t *testing.T) {
	forEachCustomBackend(t, func(t *testing.T, backend string) {
		m, src, ops := customInputManager(t, backend, customInputPolicy(16, 0))
		src.emit("custom-behavior", customInputRoute(t, "10.1.0.0/24", "fd00:2::1", "65000:1", false))
		src.emit("custom-behavior", customInputRoute(t, "10.1.1.0/24", "fd00:2::2", "65000:1", false))
		src.emit("custom-behavior", customInputRoute(t, "10.1.2.0/24", "fd00:2::3", "65000:9", false))
		waitDelivered(t, m, "custom-behavior")
		entry, ok := ops.getV4("10.1.0.0/24")
		if !ok || ops.countV4() != 2 || netip.AddrFrom16(entry.Segments[0]) != netip.MustParseAddr("fd00:2::1") {
			t.Fatalf("entries %v, want the two routes the policy grants, steering into their SIDs", sortedV4(ops))
		}
		if _, ok := ops.getV4("10.1.2.0/24"); ok {
			t.Fatal("a route outside the policy reached the plugin")
		}
		// A replay keeps them: the declaration after it carries a revision
		// the host takes.
		src.setRib(customInputRoute(t, "10.1.0.0/24", "fd00:2::1", "65000:1", false), customInputRoute(t, "10.1.1.0/24", "fd00:2::2", "65000:1", false))
		m.snapshot(m.plugins["custom-behavior"])
		waitDelivered(t, m, "custom-behavior")
		if st, _ := m.StatsFor("custom-behavior"); ops.countV4() != 2 || st.OutputFailure != "" || st.AppliedRevision != st.DesiredRevision || st.AppliedRevision < 2 {
			t.Fatalf("after a replay: entries %v, revisions %d/%d, failure %q", sortedV4(ops), st.AppliedRevision, st.DesiredRevision, st.OutputFailure)
		}
		src.emit("custom-behavior", customInputRoute(t, "10.1.0.0/24", "", "", true))
		src.emit("custom-behavior", customInputRoute(t, "10.1.1.0/24", "fd00:2::2", "65000:9", false))
		waitDelivered(t, m, "custom-behavior")
		if ops.countV4() != 0 {
			t.Fatalf("entries %v left after a withdrawal and a path leaving its context", sortedV4(ops))
		}
		st, _ := m.StatsFor("custom-behavior")
		if st.InputFault != "" || !st.InputReady {
			t.Fatalf("input state %+v, want ready without a fault", st)
		}
	})
}

// With max_batch_events 16, route events queued behind a busy worker reach
// the controller in one call, which declares once. The headends are the
// ones the same events give delivered one by one, and the route added and
// withdrawn inside the group is never written.
func TestCustomBehaviorGroupsQueuedEvents(t *testing.T) {
	forEachCustomBackend(t, func(t *testing.T, backend string) {
		events := []bgp.RouteEvent{
			customInputRoute(t, "10.1.0.0/24", "fd00:2::1", "65000:1", false),
			customInputRoute(t, "10.1.1.0/24", "fd00:2::2", "65000:1", false),
			customInputRoute(t, "10.1.0.0/24", "fd00:3::1", "65000:1", false),
			customInputRoute(t, "10.1.2.0/24", "fd00:2::3", "65000:1", false),
			customInputRoute(t, "10.1.2.0/24", "", "", true),
		}
		m, src, ops := customInputManager(t, backend, customInputPolicy(16, 0))
		ops.takeWrites()
		entered, release := make(chan struct{}), make(chan struct{})
		m.plugins["custom-behavior"].worker.submitBarrier(func() { close(entered); <-release })
		<-entered
		for _, ev := range events {
			src.emit("custom-behavior", ev)
		}
		close(release)
		waitDelivered(t, m, "custom-behavior")
		grouped, _ := m.StatsFor("custom-behavior")

		single, singleSrc, singleOps := customInputManager(t, backend, customInputPolicy(16, 0))
		for _, ev := range events {
			singleSrc.emit("custom-behavior", ev)
			waitDelivered(t, single, "custom-behavior")
		}
		oneByOne, _ := single.StatsFor("custom-behavior")
		if !reflect.DeepEqual(ops.snapshotV4(), singleOps.snapshotV4()) || ops.countV4() != 2 {
			t.Fatalf("grouped entries %v, one by one %v", sortedV4(ops), sortedV4(singleOps))
		}
		if grouped.DesiredRevision >= oneByOne.DesiredRevision {
			t.Fatalf("grouped delivery declared %d times, one by one %d: the events were not grouped", grouped.DesiredRevision, oneByOne.DesiredRevision)
		}
		for _, w := range ops.takeWrites() {
			if strings.Contains(w, "10.1.2.0/24") {
				t.Fatalf("writes include %q: the group was not declared once", w)
			}
		}
	})
}

// More paths than the policy's max_paths invalidate the input: the host marks
// it incomplete and removes the plugin's forwarding state until a complete
// replay, as the route API documents.
func TestCustomBehaviorBeyondMaxPaths(t *testing.T) {
	forEachCustomBackend(t, func(t *testing.T, backend string) {
		m, src, ops := customInputManager(t, backend, customInputPolicy(0, 2))
		src.emit("custom-behavior", customInputRoute(t, "10.1.0.0/24", "fd00:2::1", "65000:1", false))
		src.emit("custom-behavior", customInputRoute(t, "10.1.1.0/24", "fd00:2::2", "65000:1", false))
		waitDelivered(t, m, "custom-behavior")
		if ops.countV4() != 2 {
			t.Fatalf("entries %v, want the two paths within max_paths", sortedV4(ops))
		}
		src.emit("custom-behavior", customInputRoute(t, "10.1.2.0/24", "fd00:2::3", "65000:1", false))
		deadline := time.Now().Add(5 * time.Second)
		for {
			st, _ := m.StatsFor("custom-behavior")
			if st.InputFault != "" && ops.countV4() == 0 {
				if !strings.Contains(st.InputFault, "max_paths") {
					t.Fatalf("input fault %q, want max_paths", st.InputFault)
				}
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("after a third path: fault %q, entries %v; want the input invalidated and its entries removed", st.InputFault, sortedV4(ops))
			}
			time.Sleep(5 * time.Millisecond)
		}
		// The host refuses declarations until a replay within the limit;
		// the controller declares again when that replay ends.
		src.setRib(customInputRoute(t, "10.1.0.0/24", "fd00:2::1", "65000:1", false), customInputRoute(t, "10.1.1.0/24", "fd00:2::2", "65000:1", false))
		m.snapshot(m.plugins["custom-behavior"])
		waitDelivered(t, m, "custom-behavior")
		if st, _ := m.StatsFor("custom-behavior"); ops.countV4() != 2 || st.InputFault != "" || st.OutputFailure != "" {
			t.Fatalf("after a replay within max_paths: entries %v, fault %q, failure %q", sortedV4(ops), st.InputFault, st.OutputFailure)
		}
	})
}

// The host releases the plugin's local SID with its forwarding state when the
// input becomes incomplete; the replay that completes it restores both.
func TestCustomBehaviorRestoresItsLocalSIDAfterAnIncompleteInput(t *testing.T) {
	forEachCustomBackend(t, func(t *testing.T, backend string) {
		m, src, ops, sids := customInputManagerWith(t, backend, customInputPolicy(0, 1),
			`{"schema_version":1,"routing":{"headend_source":"fd00:feed::1","locator":"main","slot":33}}`)
		if sids.count() != 1 {
			t.Fatalf("%d local SIDs after registration, want 1", sids.count())
		}
		src.emit("custom-behavior", customInputRoute(t, "10.1.0.0/24", "fd00:2::1", "65000:1", false))
		src.emit("custom-behavior", customInputRoute(t, "10.1.1.0/24", "fd00:2::2", "65000:1", false))
		waitDelivered(t, m, "custom-behavior")
		deadline := time.Now().Add(5 * time.Second)
		for st, _ := m.StatsFor("custom-behavior"); st.InputFault == "" || sids.count() != 0; st, _ = m.StatsFor("custom-behavior") {
			if time.Now().After(deadline) {
				t.Fatalf("fault %q with %d local SIDs, want the input invalidated and the SID released", st.InputFault, sids.count())
			}
			time.Sleep(5 * time.Millisecond)
		}
		src.setRib(customInputRoute(t, "10.1.0.0/24", "fd00:2::1", "65000:1", false))
		m.snapshot(m.plugins["custom-behavior"])
		waitDelivered(t, m, "custom-behavior")
		if st, _ := m.StatsFor("custom-behavior"); sids.count() != 1 || ops.countV4() != 1 || st.InputFault != "" {
			t.Fatalf("after the replay: %d local SIDs, entries %v, fault %q", sids.count(), sortedV4(ops), st.InputFault)
		}
	})
}
