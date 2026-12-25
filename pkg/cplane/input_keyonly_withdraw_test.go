package cplane

import (
	"bytes"
	"testing"

	gp "github.com/osrg/gobgp/v4/pkg/packet/bgp"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/gobgp"
)

// A path that leaves every context of the plugin is withdrawn with its key
// only: the update that took it out is one the plugin may no longer see,
// so none of its NLRI bytes beyond the key reach the plugin.
func TestInputWithdrawOfAPathLeavingItsContextsCarriesOnlyTheKey(t *testing.T) {
	spec := bgp.OpaqueFamilySpec{Name: bgp.Family("keyonly_opaque_v4"), AFI: 1, SAFI: 225, FixedLen: 8, KeyBytes: 4}
	if err := gobgp.RegisterOpaqueFamily(spec); err != nil {
		t.Fatalf("RegisterOpaqueFamily: %v", err)
	}
	t.Cleanup(func() {
		bgp.UnregisterOpaqueFamily(spec.Name)
		gp.UnregisterOpaqueFamily(gp.NewFamily(spec.AFI, spec.SAFI))
	})
	policy, err := parseInputPolicy(&v1.CplaneInputPolicy{
		Version: 1,
		Contexts: []*v1.CplaneInputContext{{
			Name:   "ctx",
			Grants: []*v1.CplaneInputGrant{{Families: []string{string(spec.Name)}, Peers: []string{"192.0.2.1"}}},
		}},
	}, []bgp.Family{spec.Name})
	if err != nil {
		t.Fatalf("parseInputPolicy: %v", err)
	}
	routeKey := []byte{0x01, 0x02, 0x03, 0x04}
	route := func(seq uint64, payload []byte, encodingError string) *v1.PluginEventBatch {
		raw := append(append([]byte(nil), routeKey...), payload...)
		nlri, err := gp.NewPluginOpaqueNLRI(gp.NewFamily(spec.AFI, spec.SAFI), raw)
		if err != nil {
			t.Fatalf("NewPluginOpaqueNLRI: %v", err)
		}
		nlriBytes, err := nlri.Serialize()
		if err != nil {
			t.Fatalf("Serialize: %v", err)
		}
		origin, err := gp.NewPathAttributeOrigin(0).Serialize()
		if err != nil {
			t.Fatalf("origin: %v", err)
		}
		return &v1.PluginEventBatch{Events: []*v1.PluginEvent{{
			Kind: v1.PluginEventKind_PLUGIN_EVENT_KIND_ROUTE, Sequence: seq,
			Route: &v1.PluginRoute{
				Family: string(spec.Name), Peer: "192.0.2.1", OpaqueNlri: raw, OpaqueRouteKey: routeKey,
				BgpPath: &v1.PluginBGPPath{
					Codec: bgp.BGPPathCodec, Afi: uint32(spec.AFI), Safi: uint32(spec.SAFI),
					Nlri: nlriBytes, RouteKey: routeKey, Attributes: [][]byte{origin},
					EncodingError: encodingError,
				},
			},
		}}}
	}

	d := &inputDelivery{policy: policy}
	if out, err := d.prepare(route(1, []byte{0xaa, 0xbb, 0xcc, 0xdd}, "")); err != nil || len(out.Events) != 1 {
		t.Fatalf("advertise: err=%v out=%v", err, out)
	}
	// The update matches no context any more; its payload must stay with the host.
	out, err := d.prepare(route(2, []byte{0x5e, 0xc2, 0xe7, 0x00}, "attribute the host could not encode"))
	if err != nil || len(out.Events) != 1 {
		t.Fatalf("update leaving the context: err=%v out=%v", err, out)
	}
	wd := out.Events[0].Route
	if !wd.IsWithdraw {
		t.Fatal("the plugin was not told the path is gone")
	}
	if !bytes.Equal(wd.OpaqueRouteKey, routeKey) || !bytes.Equal(wd.BgpPath.GetRouteKey(), routeKey) {
		t.Fatalf("withdraw keys = %x, %x; want %x", wd.OpaqueRouteKey, wd.BgpPath.GetRouteKey(), routeKey)
	}
	if len(wd.OpaqueNlri) != 0 || len(wd.BgpPath.GetNlri()) != 0 || len(wd.BgpPath.GetAttributes()) != 0 {
		t.Fatalf("withdraw carries the new path: opaque_nlri=%x nlri=%x attributes=%d",
			wd.OpaqueNlri, wd.BgpPath.GetNlri(), len(wd.BgpPath.GetAttributes()))
	}
}
