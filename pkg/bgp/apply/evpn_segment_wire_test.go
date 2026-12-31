package apply

import (
	"context"
	"fmt"
	api "github.com/osrg/gobgp/v4/api"
	server "github.com/osrg/gobgp/v4/pkg/server"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/gobgp"
	"go.uber.org/zap"
	"net"
	"net/netip"
	"testing"
	"time"
)

// Feed a real applier from a passive observer. Both reflectors carry the
// same NLRIs, so order and path multiplicity can differ from local writes.
func TestAutoESISegmentWire(t *testing.T) {
	for rr := range 3 {
		t.Run(fmt.Sprintf("reflectors%d", rr), func(t *testing.T) {
			ctx := t.Context()
			tx, txPort := segmentSpeaker(t, 1)
			rx, rxPort := segmentSpeaker(t, 2)
			events := make(chan bgp.RouteEvent, 512)
			stop, err := rx.Subscribe(bgp.FamilyEVPN, func(ev bgp.RouteEvent) { events <- ev })
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(stop)
			if rr == 0 {
				segmentPeer(t, tx, "127.0.0.2", "127.0.0.1", 0)
				segmentPeer(t, rx, "127.0.0.1", "127.0.0.2", txPort)
			}
			for i := range rr {
				addr := fmt.Sprintf("127.0.0.%d", i+3)
				segmentPeer(t, tx, addr, "127.0.0.1", 0)
				segmentPeer(t, rx, addr, "127.0.0.2", 0)
				segmentReflector(t, addr, txPort, rxPort)
			}
			peer := newESISpeakerWith(t, 1, false, tx.AsEVPNProducer(gobgp.ProducerExport))
			a, f := evpnApplier(t)
			peer.frame(t)
			routes := map[string]bgp.EVPNRoute{}
			check := func(on, up bool, rd string) {
				t.Helper()
				deadline := time.After(20 * time.Second)
				perES, perEVI, mac, es := 0, 0, 0, 0
				for {
					select {
					case ev := <-events:
						r := ev.EVPN
						if r == nil {
							continue
						}
						a.Apply(ev)
						id := fmt.Sprintf("%v/%d/%d/%s", ev.Source, r.Type, r.EthernetTag, r.RD)
						if ev.IsWithdraw {
							delete(routes, id)
						} else {
							routes[id] = *r
						}
						perES, perEVI, mac, es = 0, 0, 0, 0
						for _, path := range routes {
							switch path.Type {
							case bgp.EVPNRouteTypeEthernetAD:
								if path.IsPerES() {
									if path.RD == rd {
										perES++
									} else {
										perES = -100
									}
								} else {
									perEVI++
								}
							case bgp.EVPNRouteTypeEthernetSegment:
								if path.RD == rd {
									es++
								} else {
									es = -100
								}
							case bgp.EVPNRouteTypeMACIP:
								if (path.ESI == testESI) == on {
									mac++
								} else {
									mac = -100
								}
							}
						}
						count := max(1, rr)
						if !up && es == 0 && mac == 0 && perES == 0 && perEVI == 0 && f.fdb[fdbKey{100, mobilityMAC}] == nil {
							return
						}
						if up && es == count && mac == count && ((on && perES == count && perEVI == count) || (!on && perES == 0 && perEVI == 0)) {
							if row := mobilityEntry(t, f); row.IsRemote == 0 || f.bdPeers[bdPeerKey{100, row.PeerIndex}] == nil {
								t.Fatal("missing next hop")
							}
							return
						}
					case <-deadline:
						t.Fatalf("on=%t up=%t rd=%s RT4=%d ES=%d EVI=%d MAC=%d", on, up, rd, es, perES, perEVI, mac)
					case <-ctx.Done():
						t.Fatal(ctx.Err())
					}
				}
			}
			check(false, true, "10.0.0.1:1")
			for _, step := range []struct {
				on bool
				rd string
			}{{true, "10.0.0.1:1"}, {true, "10.0.0.1:2"}, {false, "10.0.0.1:2"}, {true, "10.0.0.1:2"}} {
				if err := peer.exp.ConfigureES(testESI, step.rd, netip.MustParseAddr("2001:db8::1").As16(), false, step.on); err != nil {
					t.Fatal(err)
				}
				check(step.on, true, step.rd)
			}
			peer.exp.CircuitPortChanged(7, false)
			check(true, false, "10.0.0.1:2")
			peer.exp.CircuitPortChanged(7, true)
			peer.frame(t)
			check(true, true, "10.0.0.1:2")
		})
	}
}
func segmentSpeaker(t *testing.T, n int) (*gobgp.Session, int) {
	t.Helper()
	for range 8 {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := ln.Addr().(*net.TCPAddr).Port
		_ = ln.Close()
		s := gobgp.NewSession(zap.NewNop())
		if err = s.Start(t.Context(), bgp.GlobalConfig{LocalASN: 65000, RouterID: fmt.Sprintf("10.0.0.%d", n), ListenPort: int32(port)}); err == nil {
			t.Cleanup(func() { _ = s.Stop(context.Background()) })
			return s, port
		}
	}
	t.Fatal("no BGP listener")
	return nil, 0
}
func segmentPeer(t *testing.T, s *gobgp.Session, remote, local string, port int) {
	t.Helper()
	if err := s.AddPeer(t.Context(), bgp.PeerConfig{Neighbor: remote, LocalAddress: local, PeerASN: 65000, PassiveSet: true, Passive: port == 0, RemotePort: uint16(port), Families: []bgp.Family{bgp.FamilyEVPN}, ConnectRetrySec: 1, HoldTimeSec: 90, KeepaliveSec: 30}); err != nil {
		t.Fatal(err)
	}
}
func segmentReflector(t *testing.T, addr string, ports ...int) {
	t.Helper()
	rr := server.NewBgpServer()
	go rr.Serve()
	t.Cleanup(rr.Stop)
	if err := rr.StartBgp(t.Context(), &api.StartBgpRequest{Global: &api.Global{Asn: 65000, RouterId: addr, ListenPort: -1}}); err != nil {
		t.Fatal(err)
	}
	for i, port := range ports {
		remote := fmt.Sprintf("127.0.0.%d", i+1)
		if err := rr.AddPeer(t.Context(), &api.AddPeerRequest{Peer: &api.Peer{
			Conf:           &api.PeerConf{NeighborAddress: remote, PeerAsn: 65000},
			Transport:      &api.Transport{RemoteAddress: remote, RemotePort: uint32(port), LocalAddress: addr},
			RouteReflector: &api.RouteReflector{RouteReflectorClient: true, RouteReflectorClusterId: addr},
			Timers:         &api.Timers{Config: &api.TimersConfig{ConnectRetry: 1}},
			AfiSafis:       []*api.AfiSafi{{Config: &api.AfiSafiConfig{Family: &api.Family{Afi: api.Family_AFI_L2VPN, Safi: api.Family_SAFI_EVPN}}}},
		}}); err != nil {
			t.Fatal(err)
		}
	}
}
