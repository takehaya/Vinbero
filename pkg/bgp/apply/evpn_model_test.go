package apply

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
)

// evpnModel is what the sources announce. The data plane must be what these
// routes ask for, whatever order they came in.
type evpnModel map[evpnRouteKey]map[bgp.PathSource]*bgp.EVPNRoute

// attached is whether a per-ES route names m's PE, and aliasable whether none
// of them says Single-Active.
func (m evpnModel) attached(mk esMemberKey) (attached, aliasable bool) {
	aliasable = true
	for k, paths := range m {
		for _, r := range paths {
			if k.perES() && r.ESI == mk.esi && r.NextHop == mk.pe {
				attached, aliasable = true, aliasable && !r.SingleActive
			}
		}
	}
	return attached, attached && aliasable
}

// preferred is the route of k's first source in order that ok accepts.
func (m evpnModel) preferred(k evpnRouteKey, ok func(*bgp.EVPNRoute) bool) *bgp.EVPNRoute {
	var sources []bgp.PathSource
	for src := range m[k] {
		sources = append(sources, src)
	}
	slices.SortFunc(sources, comparePathSources)
	for _, src := range sources {
		if r := m[k][src]; ok(r) {
			return r
		}
	}
	return nil
}

func anyRoute(*bgp.EVPNRoute) bool { return true }

// members are the aliasing SIDs of segment esi.
func (m evpnModel) members(esi [bpf.ESILen]byte) []string {
	var out []string
	for k := range m {
		if k.typ != bgp.EVPNRouteTypeEthernetAD || k.perES() || k.esi != esi {
			continue
		}
		r := m.preferred(k, anyRoute)
		if _, ok := m.attached(esMemberKey{esi: esi, pe: r.NextHop}); ok {
			out = append(out, netip.MustParseAddr(r.SRv6SID).String())
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// check compares the data plane with the model. departed holds the {ESI, PE}
// whose per-ES routes were all withdrawn while an RT2 over it was there.
func (m evpnModel) check(t *testing.T, a *Applier, fh *fakeHeadend, departed map[esMemberKey]bool) {
	t.Helper()
	var floods []string
	macs := map[string][]*bgp.EVPNRoute{}
	for k := range m {
		switch k.typ {
		case bgp.EVPNRouteTypeInclusiveMulticast:
			floods = append(floods, netip.MustParseAddr(m.preferred(k, anyRoute).SRv6SID).String())
		case bgp.EVPNRouteTypeMACIP:
			r := m.preferred(k, func(r *bgp.EVPNRoute) bool { return !departed[esMemberKey{esi: r.ESI, pe: r.NextHop}] })
			if r == nil {
				r = m.preferred(k, func(r *bgp.EVPNRoute) bool { return len(m.members(r.ESI)) > 0 })
			}
			if r != nil {
				macs[k.mac] = append(macs[k.mac], r)
			}
		}
	}
	slices.Sort(floods)
	if got, want := floodSIDs(fh), slices.Compact(floods); !slices.Equal(got, want) {
		t.Fatalf("flood peers = %v, want %v", got, want)
	}
	if len(fh.fdb) != len(macs) {
		t.Fatalf("FDB has %d MACs, want %d: %v", len(fh.fdb), len(macs), fh.fdb)
	}
	for mac, routes := range macs {
		e := fh.fdb[fdbKey{100, mac}]
		if e == nil {
			t.Fatalf("MAC %s is not installed", mac)
		}
		peer := fh.bdPeers[bdPeerKey{100, e.PeerIndex}]
		if peer == nil {
			t.Fatalf("MAC %s points at index %d, which holds no peer", mac, e.PeerIndex)
		}
		members := m.members(e.Esi)
		if (len(members) > 0) != (peer.GroupId != 0) {
			t.Fatalf("MAC %s on a group = %v, but its segment has members %v", mac, peer.GroupId != 0, members)
		}
		if len(members) > 0 {
			var got []string
			for _, p := range fh.ecmpGroups[peer.GroupId] {
				got = append(got, netip.AddrFrom16(p.Entry.Segments[0]).String())
			}
			slices.Sort(got)
			if !slices.Equal(got, members) {
				t.Fatalf("group members = %v, want %v", got, members)
			}
		}
		if !slices.ContainsFunc(routes, func(r *bgp.EVPNRoute) bool {
			return r.ESI == e.Esi && (peer.GroupId != 0 || netip.MustParseAddr(r.SRv6SID).As16() == peer.Segments[0])
		}) {
			t.Fatalf("MAC %s forwards to %v on ESI %x, which none of its routes asks for", mac, netip.AddrFrom16(peer.Segments[0]), e.Esi)
		}
	}
}

// randomEVPNRoute picks from a small world, so routes meet often: three PEs,
// two segments, two RDs and two MACs in one bridge domain.
func randomEVPNRoute(rng *rand.Rand) *bgp.EVPNRoute {
	n := 2 + rng.IntN(3)
	pe, rd := fmt.Sprintf("fd00::%d", n), fmt.Sprintf("65000:%d", 1+rng.IntN(2))
	esi := [bpf.ESILen]byte{0, byte(1 + rng.IntN(2))}
	switch rng.IntN(5) {
	case 0:
		r := perESAD(pe, esi, rng.IntN(6) == 0).EVPN
		r.RD = rd
		return r
	case 1:
		return perEVIAD(rd, pe, fmt.Sprintf("fd00:%d:%d:ad::", n, n), esi).EVPN
	case 2:
		return rt3From(rd, fmt.Sprintf("fd00::%d", 2+rng.IntN(3)), fmt.Sprintf("fd00:%d:%d:24::", n, n)).EVPN
	default:
		if rng.IntN(4) == 0 {
			esi = [bpf.ESILen]byte{}
		}
		r := rt2From(rd, fmt.Sprintf("aa:bb:cc:00:00:%02d", 1+rng.IntN(2)), fmt.Sprintf("fd00:%d:%d:d%d::", n, n, rng.IntN(2)), pe, esi)
		r.IPAddr = []string{"", "10.0.0.5"}[rng.IntN(2)]
		return r
	}
}

// Random announcements, changes and withdrawals by three sources. After each
// the data plane is what the routes ask for, and nothing is left once they are
// all withdrawn. With failures, map writes fail at random, and the state must
// be right after a replay and the tracked pass that follow.
func TestEVPNRandomRoutesMatchTheDataPlane(t *testing.T) {
	sources := []bgp.PathSource{evpnPeerA, evpnPeerB, {Peer: evpnPeerA.Peer, PathID: 7}}
	for _, failures := range []bool{false, true} {
		for seed := range uint64(100) {
			t.Run(fmt.Sprintf("failures=%v/%d", failures, seed), func(t *testing.T) {
				rng := rand.New(rand.NewPCG(seed, 1))
				a, fh := evpnApplier(t)
				m, departed := evpnModel{}, map[esMemberKey]bool{}
				live := func() []bgp.RouteEvent {
					var out []bgp.RouteEvent
					for _, paths := range m {
						for src, r := range paths {
							out = append(out, evpnFrom(src, r))
						}
					}
					return out
				}
				overRT2 := func(mk esMemberKey) bool {
					return slices.ContainsFunc(live(), func(ev bgp.RouteEvent) bool {
						return ev.EVPN.Type == bgp.EVPNRouteTypeMACIP && ev.EVPN.ESI == mk.esi && ev.EVPN.NextHop == mk.pe
					})
				}
				apply := func(ev bgp.RouteEvent) {
					k := evpnRouteKeyOf(ev.EVPN)
					old := m[k][ev.Source]
					if m[k] == nil {
						m[k] = map[bgp.PathSource]*bgp.EVPNRoute{}
					}
					m[k][ev.Source] = ev.EVPN
					if ev.IsWithdraw {
						delete(m[k], ev.Source)
						if len(m[k]) == 0 {
							delete(m, k)
						}
					}
					if old != nil && k.perES() {
						mk := esMemberKey{esi: old.ESI, pe: old.NextHop}
						if on, _ := m.attached(mk); !on && overRT2(mk) {
							departed[mk] = true
						}
					}
					for mk := range departed {
						if on, _ := m.attached(mk); on || !overRT2(mk) {
							delete(departed, mk)
						}
					}
					a.Apply(ev)
				}
				heal := func() {
					fh.fdbErr, fh.fdbDelErr, fh.bdPeerDelErr = nil, nil, nil
					fh.FailBdPeerWrites(0)
				}
				settle := func() {
					heal()
					if err := a.ReplayEVPN(func(h bgp.RouteHandler) error {
						for _, ev := range live() {
							h(ev)
						}
						return nil
					}); err != nil {
						t.Fatal(err)
					}
					reconcileTracked(t, a)
				}
				step := func(ev bgp.RouteEvent) {
					if failures {
						busy := errors.New("busy")
						heal()
						switch rng.IntN(6) {
						case 0:
							fh.fdbErr = busy
						case 1:
							fh.fdbDelErr = busy
						case 2:
							fh.bdPeerDelErr = busy
						case 3:
							fh.FailBdPeerWrites(1)
						}
					}
					apply(ev)
					if failures && rng.IntN(4) != 0 {
						return // let some failures pile up
					}
					if failures {
						settle()
					}
					m.check(t, a, fh, departed)
				}
				for range 40 {
					routes := live()
					if len(routes) > 0 && rng.IntN(5) < 2 {
						slices.SortFunc(routes, func(x, y bgp.RouteEvent) int {
							return slices.Compare([]byte(fmt.Sprint(x.Source, *x.EVPN)), []byte(fmt.Sprint(y.Source, *y.EVPN)))
						})
						ev := routes[rng.IntN(len(routes))]
						step(evpnWithdrawFrom(ev.Source, ev.EVPN))
						continue
					}
					step(evpnFrom(sources[rng.IntN(len(sources))], randomEVPNRoute(rng)))
				}
				for _, ev := range live() {
					step(evpnWithdrawFrom(ev.Source, ev.EVPN))
				}
				settle()
				e := a.evpn
				if n := len(fh.fdb) + len(fh.bdPeers) + len(fh.ecmpGroups); n != 0 {
					t.Fatalf("left in the data plane: fdb=%v peers=%v groups=%v", fh.fdb, fh.bdPeers, fh.ecmpGroups)
				}
				for name, n := range map[string]int{
					"paths": len(e.paths), "peers": len(e.peers), "fdb": len(e.fdb), "mcast": len(e.mcast), "floods": len(e.floods),
					"macsByES": len(e.macsByES), "rt2ByES": len(e.rt2ByES), "esAD": len(e.esAD), "eviAD": len(e.eviAD), "esDests": len(e.esDests),
					"macContribs": len(e.macContribs), "fdbFrom": len(e.fdbFrom), "esWithdrawn": len(e.esWithdrawn), "esPending": len(e.esPending),
					"routePending": len(e.routePending), "perESRoutes": e.perESRoutes, "perEVIRoutes": e.perEVIRoutes,
				} {
					if n != 0 {
						t.Errorf("%s holds %d entries after every route was withdrawn", name, n)
					}
				}
			})
		}
	}
}
