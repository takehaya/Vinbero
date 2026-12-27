package gobgp

import (
	"bytes"
	"context"
	"net/netip"
	"slices"
	"testing"
	"time"

	api "github.com/osrg/gobgp/v4/api"
	"github.com/osrg/gobgp/v4/pkg/apiutil"
	gp "github.com/osrg/gobgp/v4/pkg/packet/bgp"
	"github.com/takehaya/vinbero/pkg/bgp"
)

func TestLSFamily(t *testing.T) {
	f, err := bgp.ParseFamily("ls")
	if err != nil {
		t.Fatal(err)
	}
	api, err := familyToAPI(f)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := familyFromAPI(api); !ok || got != f {
		t.Fatalf("family %v got %v", api, got)
	}
	if got, err := vinberoFamilyToAPI(f); err != nil || got != gp.RF_LS {
		t.Fatalf("table %v, %v", got, err)
	}
	if slices.Contains(effectivePeerFamilies(bgp.PeerConfig{Neighbor: "192.0.2.1"}, nil), f) {
		t.Fatal("ls enabled by default")
	}
}

// An OSPF area is part of the key even though GoBGP omits it from String.
func TestLSDestinationKey(t *testing.T) {
	for _, area := range []byte{1, 2} {
		raw := lsNode(area)
		n, err := gp.NLRIFromSlice(gp.RF_LS, raw)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := packetRouteKey(n); err != nil || !bytes.Equal(got, raw) {
			t.Fatalf("key %x, want %x, err %v", got, raw, err)
		}
	}
}

// A plain GoBGP speaker originates two nodes with the same router ID.
// An explicit withdrawal and loss of the peer must each remove just one.
func TestLSWire(t *testing.T) {
	port := freePort(t)
	s := startWithdrawSpeaker(t, port, []bgp.Family{bgp.FamilyLS})
	events := make(chan bgp.RouteEvent, 16)
	cancel, err := s.Subscribe(bgp.FamilyLS, func(e bgp.RouteEvent) {
		if !e.EndOfRIB {
			select {
			case events <- e:
			default:
			}
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cancel)
	peer := withdrawNeighbor(t, uint32(port), []*api.Family{{Afi: api.Family_AFI_LS, Safi: api.Family_SAFI_LS}})
	waitEstablishedWithNeighbor(t, s)
	receive := func(withdraw bool) []byte {
		t.Helper()
		select {
		case e := <-events:
			if e.IsWithdraw != withdraw || e.BGPPath == nil || e.Source.Peer.String() != "127.0.0.2" || e.BGPPath.EncodingError != "" || !bytes.Equal(e.BGPPath.NLRI, e.BGPPath.RouteKey) {
				t.Fatalf("bad event %+v, path %+v", e, e.BGPPath)
			}
			if !withdraw {
				hasLS := slices.ContainsFunc(e.BGPPath.Attributes, func(raw []byte) bool {
					return len(raw) >= 2 && raw[1] == byte(gp.BGP_ATTR_TYPE_LS)
				})
				if hasLS != bytes.Equal(e.BGPPath.NLRI, lsNode(2)) {
					t.Fatalf("expected only the second node to carry attribute 29: %x", e.BGPPath.Attributes)
				}
			}
			return e.BGPPath.RouteKey
		case <-time.After(10 * time.Second):
			t.Fatalf("no event withdraw=%v", withdraw)
		}
		return nil
	}
	var paths []*apiutil.Path
	for _, area := range []byte{1, 2} {
		n, err := gp.NLRIFromSlice(gp.RF_LS, lsNode(area))
		if err != nil {
			t.Fatal(err)
		}
		reach, err := gp.NewPathAttributeMpReachNLRI(gp.RF_LS, []gp.PathNLRI{{NLRI: n}}, netip.MustParseAddr("192.0.2.1"))
		if err != nil {
			t.Fatal(err)
		}
		p := &apiutil.Path{Family: gp.RF_LS, Nlri: n, Attrs: []gp.PathAttributeInterface{gp.NewPathAttributeOrigin(0), reach}}
		// The first export carries a truncated LS metric TLV. The session
		// and both NLRIs must survive attribute discard.
		metric := []byte{4, 71, 0, 2, 0, 1}
		if area == 1 {
			metric = metric[:5]
		}
		p.Attrs = append(p.Attrs, gp.NewPathAttributeUnknown(gp.BGP_ATTR_FLAG_OPTIONAL, gp.BGP_ATTR_TYPE_LS, metric))
		paths = append(paths, p)
		if _, err := peer.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{p}}); err != nil {
			t.Fatal(err)
		}
		if got := receive(false); !bytes.Equal(got, lsNode(area)) {
			t.Fatalf("node %d: %x", area, got)
		}
	}
	snapshot := func(want int) {
		t.Helper()
		waitUntil(t, "LS snapshot", func() bool {
			keys := map[string]bool{}
			err := s.ListRoutes(bgp.FamilyLS, func(e bgp.RouteEvent) { keys[string(e.BGPPath.RouteKey)] = true })
			return err == nil && len(keys) == want && (want == 0 || keys[string(lsNode(2))])
		})
	}
	snapshot(2)
	if err := peer.DeletePath(apiutil.DeletePathRequest{Paths: paths[:1]}); err != nil {
		t.Fatal(err)
	}
	if got := receive(true); !bytes.Equal(got, lsNode(1)) {
		t.Fatalf("explicit withdraw: %x", got)
	}
	snapshot(1)
	if err := peer.StopBgp(context.Background(), &api.StopBgpRequest{}); err != nil {
		t.Fatal(err)
	}
	if got := receive(true); !bytes.Equal(got, lsNode(2)) {
		t.Fatalf("peer down: %x", got)
	}
	snapshot(0)
}

func lsNode(area byte) []byte {
	return []byte{0, 1, 0, 29, 3, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 16, 2, 2, 0, 4, 0, 0, 0, area, 2, 3, 0, 4, 10, 0, 0, 1}
}
