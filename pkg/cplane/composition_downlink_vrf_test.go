package cplane

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/cplane/native"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
)

// The MUP composition controller puts its downlinks in the VRF its
// downlink_vrf setting names, so a context delegating the ST1s of mup_vrf
// encapsulates the downlink packets of that VRF's ACs, as the built-in
// applier does; uplinks go to the MUP instance of mup_vrf either way.
// Without the setting the downlinks stay in the global VRF.
func TestCompositionDownlinkInTheConfiguredVRF(t *testing.T) {
	ctx := context.Background()
	f := newServiceFake()
	heads := newVRFHeadendOps()
	src := &compositionSource{newFakeSource()}
	src.rib = mupFixture(t)
	instance := func(name string) (uint32, error) {
		if name != "vrf-mobile" {
			return 0, fmt.Errorf("unexpected MUP VRF %q", name)
		}
		return 5, nil
	}
	m, err := NewManager(ManagerConfig{AllowNative: true, Source: src, Headend: heads, ForwardingMaps: f,
		VRFs: &fakeVRFs{ids: map[string]uint32{"vrf-mobile": 5}}, ResolveMUPInstance: instance,
		ResolveInputTarget: func(bgp.RouteEvent) (string, uint16, bool) { return "vrf-mobile", 0, true }})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close(ctx)
	scope, err := ParseScope(ScopeSpec{HeadendPrefixes: []string{"10.0.0.0/8", "192.0.2.0/24"}, VRFs: []string{"vrf-mobile"}})
	if err != nil {
		t.Fatal(err)
	}
	caps, _ := wasm.ParseCapabilities([]string{"headend", "mup"})
	for _, tc := range []struct {
		setting string
		vrf     uint32
	}{{``, 0}, {`,"downlink_vrf":"vrf-mobile"`, 5}} {
		reg := Registration{Name: "composition", Backend: BackendNative, NativeID: native.MUPComposition, NativeVersion: native.ImplementationVersion,
			Input: compositionPolicy(), Capabilities: caps, Scope: scope,
			Config: []byte(`{"context":"mobile","source":"fd00:feed::1","args_offset":7,"observe_only":false` + tc.setting + `}`)}
		reg.Input.Contexts[0].MupVrf = "vrf-mobile"
		reg.Input.Contexts[0].DelegateEvpn = false
		reg.Input.Contexts[0].BridgeDomain = 0
		if err = m.Register(ctx, reg); err != nil {
			t.Fatalf("%q: %v", tc.setting, err)
		}
		if !m.WaitIdle(reg.Name, 5*time.Second) {
			t.Fatalf("%q: not idle", tc.setting)
		}
		st, _ := m.StatsFor(reg.Name)
		if st.OutputFailure != "" || st.AppliedRevision != st.DesiredRevision {
			t.Fatalf("%q: composition not applied: %+v", tc.setting, st)
		}
		downlinks, _ := heads.ids(false)
		if downlinks[vrfKey(tc.vrf, "10.0.0.1/32")] == nil || downlinks[vrfKey(5-tc.vrf, "10.0.0.1/32")] != nil {
			t.Fatalf("%q: headend entries %v, want the downlink in vrf_id %d only", tc.setting, downlinks, tc.vrf)
		}
		if _, ok := f.uplinks[serviceKey(5, "192.0.2.1", 256, 32)]; !ok || len(f.uplinks) != 1 {
			t.Fatalf("%q: uplinks %v, want the one of MUP instance 5", tc.setting, f.uplinks)
		}
		if err = m.Unregister(ctx, reg.Name); err != nil {
			t.Fatal(err)
		}
		if downlinks, _ = heads.ids(false); len(downlinks) != 0 || len(f.uplinks) != 0 {
			t.Fatalf("%q: unregister left %v and %v", tc.setting, downlinks, f.uplinks)
		}
	}
}
