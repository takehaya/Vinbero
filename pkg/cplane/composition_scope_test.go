package cplane

import (
	"context"
	"net/netip"
	"testing"
	"time"

	gp "github.com/osrg/gobgp/v4/pkg/packet/bgp"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
)

// mupSession is an ST1 for the UE prefix towards mupFixture's gNB, carrying
// the RT compositionPolicy grants.
func mupSession(t *testing.T, prefix string) bgp.RouteEvent {
	t.Helper()
	rd := gp.NewRouteDistinguisherTwoOctetAS(65000, 7)
	n := gp.NewMUPType1SessionTransformedRoute(rd, netip.MustParsePrefix(prefix), netip.AddrFrom4([4]byte{0, 0, 1, 0}), 9, netip.MustParseAddr("172.16.0.1"), nil)
	r := nativeInput(t, n, rtAttribute("65000:7"))
	return bgp.RouteEvent{Family: bgp.FamilyMUPIPv4, Source: bgp.PathSource{Peer: netip.MustParseAddr(r.Peer)}, MUP: &bgp.MUPRoute{Type: bgp.MUPRouteTypeT1ST, RD: "65000:7"}, BGPPath: &bgp.EncodedBGPPath{Codec: r.BgpPath.Codec, AFI: uint16(r.BgpPath.Afi), SAFI: uint8(r.BgpPath.Safi), NLRI: r.BgpPath.Nlri, RouteKey: r.BgpPath.RouteKey, Attributes: r.BgpPath.Attributes}}
}

// scopedComposition registers the MUP composition controller on backend
// with the headend scope 10.0.0.0/24 and 192.0.2.0/24 and the input policy
// policy edits, over a RIB of mupFixture and rib.
func scopedComposition(t *testing.T, backend string, edit func(*v1.CplaneInputContext), rib ...bgp.RouteEvent) (*Manager, *compositionSource, *serviceFake) {
	t.Helper()
	reg := compositionBackendRegistration(t, backend)
	f := newServiceFake()
	src := &compositionSource{newFakeSource()}
	src.rib = append(mupFixture(t), rib...)
	scope, err := ParseScope(ScopeSpec{HeadendPrefixes: []string{"10.0.0.0/24", "192.0.2.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	m, err := NewManager(ManagerConfig{AllowNative: true, Source: src, Headend: f, ForwardingMaps: f, ResolveMUPInstance: func(string) (uint32, error) { return 7, nil }, ResolveInputTarget: func(bgp.RouteEvent) (string, uint16, bool) { return "", 0, true }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close(context.Background()) })
	caps, _ := wasm.ParseCapabilities([]string{"headend", "mup"})
	policy := compositionPolicy()
	policy.Contexts[0].DelegateEvpn = false
	policy.Contexts[0].BridgeDomain = 0
	if edit != nil {
		edit(policy.Contexts[0])
	}
	reg.Name = "composition"
	reg.Config = []byte(`{"context":"mobile","source":"fd00:feed::1","args_offset":7,"observe_only":false}`)
	reg.Capabilities, reg.Scope, reg.Input = caps, scope, policy
	if err = m.Register(context.Background(), reg); err != nil {
		t.Fatal(err)
	}
	if !m.WaitIdle(reg.Name, 5*time.Second) {
		t.Fatal("not idle")
	}
	return m, src, f
}

func requireApplied(t *testing.T, m *Manager, what string) {
	t.Helper()
	st, _ := m.StatsFor("composition")
	if !st.InputReady || st.OutputFailure != "" || st.AppliedRevision == 0 || st.AppliedRevision != st.DesiredRevision {
		t.Fatalf("%s: composition not applied: %+v", what, st)
	}
}

// A peer's ST1 for a UE outside the headend scope does not stop the
// composition: the host takes the rest, and the in-scope session's
// withdrawal and a new session still reach the maps.
func TestCompositionSessionOutsideTheHeadendScope(t *testing.T) {
	for _, backend := range []string{BackendNative, BackendWASM} {
		t.Run(backend, func(t *testing.T) {
			m, src, f := scopedComposition(t, backend, nil, mupSession(t, "203.0.113.9/32"))
			requireApplied(t, m, "replay")
			if f.v4["10.0.0.1/32"] == nil || f.v4["203.0.113.9/32"] != nil || len(f.uplinks) != 1 {
				t.Fatalf("v4 %v uplinks %v, want 10.0.0.1/32 and the uplink", f.v4, f.uplinks)
			}
			withdraw := src.rib[0]
			withdraw.IsWithdraw = true
			if !src.emit("composition", withdraw) || !m.WaitIdle("composition", 5*time.Second) {
				t.Fatal("withdraw idle")
			}
			requireApplied(t, m, "withdraw")
			if f.v4["10.0.0.1/32"] != nil {
				t.Fatal("withdrawn session kept its downlink")
			}
			if !src.emit("composition", mupSession(t, "10.0.0.3/32")) || !m.WaitIdle("composition", 5*time.Second) {
				t.Fatal("new session idle")
			}
			requireApplied(t, m, "new session")
			if f.v4["10.0.0.3/32"] == nil {
				t.Fatal("new session not installed")
			}
		})
	}
}

// The controller learns the context's endpoint and TEID scope from the
// envelope: an uplink outside either is left out and the downlink applied.
func TestCompositionUplinkOutsideTheContextScope(t *testing.T) {
	for _, backend := range []string{BackendNative, BackendWASM} {
		for name, edit := range map[string]func(*v1.CplaneInputContext){
			"endpoint": func(c *v1.CplaneInputContext) { c.EndpointPrefixes = []string{"198.51.100.0/24"} },
			"TEID":     func(c *v1.CplaneInputContext) { c.TeidPrefixes = []string{"0x10000000/4"} },
			"ST1 only": func(c *v1.CplaneInputContext) { c.DelegateMupTypes = []uint32{3} },
		} {
			t.Run(backend+"/"+name, func(t *testing.T) {
				m, _, f := scopedComposition(t, backend, edit)
				requireApplied(t, m, "replay")
				if f.v4["10.0.0.1/32"] == nil || len(f.uplinks) != 0 {
					t.Fatalf("v4 %v uplinks %v, want the downlink only", f.v4, f.uplinks)
				}
			})
		}
	}
}
