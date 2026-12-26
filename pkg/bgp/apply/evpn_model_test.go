package apply

import (
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
)

// evpnModel is what the sources announce. The data plane must be what these
// routes ask for, whatever order they came in.
type evpnModel map[evpnRouteKey]map[bgp.PathSource]*bgp.EVPNRoute

// attached is whether a per-ES route names m's PE, and aliasable whether it is
// and no per-ES route of the segment, whichever PE it names, says
// Single-Active.
func (m evpnModel) attached(mk esMemberKey) (attached, aliasable bool) {
	aliasable = true
	for k, paths := range m {
		for _, r := range paths {
			if !k.perES() || r.ESI != mk.esi {
				continue
			}
			aliasable = aliasable && !r.SingleActive
			attached = attached || r.NextHop == mk.pe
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

// modelBD is the bridge domain that imports r.
func modelBD(r *bgp.EVPNRoute) uint16 {
	if r.RTs[0] == "65000:200" {
		return 200
	}
	return 100
}

// members are the aliasing SIDs of segment esi in bridge domain bd: those of
// every per-EVI path whose PE is attached.
func (m evpnModel) members(bd uint16, esi [bpf.ESILen]byte) []string {
	var out []string
	for k, paths := range m {
		if k.typ != bgp.EVPNRouteTypeEthernetAD || k.perES() || k.esi != esi {
			continue
		}
		for _, r := range paths {
			if _, ok := m.attached(esMemberKey{esi: esi, pe: r.NextHop}); ok && modelBD(r) == bd {
				out = append(out, netip.MustParseAddr(r.SRv6SID).String())
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// macTargets says where each MAC goes: its ESI, and the SID or "group".
func macTargets(fh *fakeHeadend) map[fdbKey]string {
	out := map[fdbKey]string{}
	for k, e := range fh.fdb {
		to := "nowhere"
		if peer := fh.bdPeers[bdPeerKey{k.bdID, e.PeerIndex}]; peer != nil && peer.GroupId != 0 {
			to = "group"
		} else if peer != nil {
			to = netip.AddrFrom16(peer.Segments[0]).String()
		}
		out[k] = fmt.Sprintf("%x %s", e.Esi, to)
	}
	return out
}

// check compares the data plane with the model. departed holds the {ESI, PE}
// whose per-ES routes were all withdrawn.
func (m evpnModel) check(t *testing.T, fh *fakeHeadend, departed map[esMemberKey]bool) {
	t.Helper()
	floods, macs := map[string]bool{}, map[fdbKey][]*bgp.EVPNRoute{}
	for k := range m {
		switch k.typ {
		case bgp.EVPNRouteTypeInclusiveMulticast:
			r := m.preferred(k, anyRoute)
			floods[fmt.Sprint(modelBD(r), " ", netip.MustParseAddr(r.SRv6SID))] = true
		case bgp.EVPNRouteTypeMACIP:
			r := m.preferred(k, func(r *bgp.EVPNRoute) bool { return !departed[esMemberKey{esi: r.ESI, pe: r.NextHop}] })
			if r == nil {
				r = m.preferred(k, func(r *bgp.EVPNRoute) bool { return len(m.members(modelBD(r), r.ESI)) > 0 })
			}
			if r != nil {
				mac := fdbKey{modelBD(r), k.mac}
				macs[mac] = append(macs[mac], r)
			}
		}
	}
	got := map[string]bool{}
	for k, e := range fh.bdPeers {
		if sid := fmt.Sprint(k.bdID, " ", netip.AddrFrom16(e.Segments[0])); e.Flags&bpf.HeadendFlagFloodExclude == 0 {
			if got[sid] {
				t.Fatalf("two flood peers for %s", sid)
			}
			got[sid] = true
		}
	}
	if !maps.Equal(got, floods) {
		t.Fatalf("flood peers = %v, want %v", got, floods)
	}
	if len(fh.fdb) != len(macs) {
		t.Fatalf("FDB has %d MACs, want %d: %v", len(fh.fdb), len(macs), macTargets(fh))
	}
	for mac, routes := range macs {
		e := fh.fdb[mac]
		if e == nil {
			t.Fatalf("MAC %v is not installed", mac)
		}
		peer := fh.bdPeers[bdPeerKey{mac.bdID, e.PeerIndex}]
		if peer == nil {
			t.Fatalf("MAC %v points at index %d, which holds no peer", mac, e.PeerIndex)
		}
		members := m.members(mac.bdID, e.Esi)
		if (len(members) > 0) != (peer.GroupId != 0) {
			t.Fatalf("MAC %v on a group = %v, but its segment has members %v", mac, peer.GroupId != 0, members)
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
			t.Fatalf("MAC %v forwards to %v on ESI %x, which none of its routes asks for", mac, netip.AddrFrom16(peer.Segments[0]), e.Esi)
		}
	}
}

// randomEVPNRoute picks from a small world, so routes meet often: three PEs,
// two segments, two RDs, two MACs, and two bridge domains.
func randomEVPNRoute(rng *rand.Rand) *bgp.EVPNRoute {
	r := randomEVPNRouteInBD100(rng)
	if rng.IntN(4) == 0 {
		r.RTs = []string{"65000:200"}
	}
	return r
}

func randomEVPNRouteInBD100(rng *rand.Rand) *bgp.EVPNRoute {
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
// all withdrawn, also when map writes fail and the tracked pass makes up for it.
//
// Where several routes back a MAC, the order of the events decides between
// them, so a second applier gets the same events without failures and the MACs
// must go to the same places: they may not depend on the order a map is walked
// in, nor on which writes failed.
func TestEVPNRandomRoutesMatchTheDataPlane(t *testing.T) {
	sources := []bgp.PathSource{evpnPeerA, evpnPeerB, {Peer: evpnPeerA.Peer, PathID: 7}}
	for _, mode := range []struct {
		name     string
		failures bool
		settle   int // settle after one event in this many
	}{
		{name: "no failures", settle: 1},
		{name: "failures", failures: true, settle: 1},
		{name: "failures pile up", failures: true, settle: 4},
	} {
		for seed := range uint64(40) {
			t.Run(fmt.Sprintf("%s/%d", mode.name, seed), func(t *testing.T) {
				rng := rand.New(rand.NewPCG(seed, 1))
				a, fh, _ := evpnTwoBDApplier(t, testLocatorManager(t))
				twin, twinFH, _ := evpnTwoBDApplier(t, testLocatorManager(t))
				m, departed := evpnModel{}, map[esMemberKey]bool{}
				heal := func() {
					fh.fdbErr, fh.fdbDelErr, fh.bdPeerDelErr = nil, nil, nil
					fh.FailBdPeerWrites(0)
					fh.FailEcmpWrites(0)
				}
				fail := func() {
					busy := errors.New("busy")
					switch rng.IntN(8) {
					case 0:
						fh.fdbErr = busy
					case 1:
						fh.fdbDelErr = busy
					case 2:
						fh.bdPeerDelErr = busy
					case 3:
						fh.FailBdPeerWrites(1)
					case 4:
						fh.FailEcmpWrites(1)
					}
				}
				record := func(ev bgp.RouteEvent) {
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
						departed[esMemberKey{esi: old.ESI, pe: old.NextHop}] = true
					}
					for mk := range departed {
						if on, _ := m.attached(mk); on {
							delete(departed, mk)
						}
					}
				}
				step := func(ev bgp.RouteEvent) {
					record(ev)
					if mode.failures {
						heal()
						fail()
					}
					a.Apply(ev)
					twin.Apply(ev)
					checkEVPNIndexes(t, a)
					if rng.IntN(mode.settle) != 0 {
						return
					}
					heal()
					reconcileTracked(t, a)
					m.check(t, fh, departed)
					if got, want := macTargets(fh), macTargets(twinFH); !maps.Equal(got, want) {
						t.Fatalf("MACs go to %v, and to %v on the second applier", got, want)
					}
				}
				live := func() []bgp.RouteEvent {
					var out []bgp.RouteEvent
					for _, paths := range m {
						for src, r := range paths {
							out = append(out, evpnFrom(src, r))
						}
					}
					slices.SortFunc(out, func(x, y bgp.RouteEvent) int {
						return strings.Compare(fmt.Sprint(x.Source, *x.EVPN), fmt.Sprint(y.Source, *y.EVPN))
					})
					return out
				}
				for range 40 {
					if routes := live(); len(routes) > 0 && rng.IntN(5) < 2 {
						ev := routes[rng.IntN(len(routes))]
						step(evpnWithdrawFrom(ev.Source, ev.EVPN))
						continue
					}
					step(evpnFrom(sources[rng.IntN(len(sources))], randomEVPNRoute(rng)))
				}
				for _, ev := range live() {
					step(evpnWithdrawFrom(ev.Source, ev.EVPN))
				}
				heal()
				reconcileTracked(t, a)
				if n := len(fh.fdb) + len(fh.bdPeers) + len(fh.ecmpGroups); n != 0 {
					t.Fatalf("left in the data plane: fdb=%v peers=%v groups=%v", fh.fdb, fh.bdPeers, fh.ecmpGroups)
				}
				e := a.evpn
				for name, n := range map[string]int{
					"paths": len(e.paths), "peers": len(e.peers), "fdb": len(e.fdb), "mcast": len(e.mcast), "floods": len(e.floods),
					"macsByES": len(e.macsByES), "rt2ByES": len(e.rt2ByES), "esAD": len(e.esAD), "esSingleActive": len(e.esSingleActive), "eviAD": len(e.eviAD), "eviADByES": len(e.eviADByES), "esDests": len(e.esDests),
					"macContribs": len(e.macContribs), "fdbFrom": len(e.fdbFrom), "esPending": len(e.esPending),
					"routePending": len(e.routePending), "places": len(e.places), "fdbUnknown": len(e.fdbUnknown), "perESRoutes": e.perESRoutes, "perEVIRoutes": e.perEVIRoutes,
				} {
					if n != 0 {
						t.Errorf("%s holds %d entries after every route was withdrawn", name, n)
					}
				}
			})
		}
	}
}

// checkEVPNIndexes compares each index of the EVPN table with what a full
// walk of the table it indexes finds.
func checkEVPNIndexes(t *testing.T, a *Applier) {
	t.Helper()
	walked := map[[bpf.ESILen]byte]map[uint16]map[evpnEviADKey]struct{}{}
	for ak, st := range a.evpn.eviAD {
		if walked[ak.esi] == nil {
			walked[ak.esi] = map[uint16]map[evpnEviADKey]struct{}{}
		}
		if walked[ak.esi][st.bdID] == nil {
			walked[ak.esi][st.bdID] = map[evpnEviADKey]struct{}{}
		}
		walked[ak.esi][st.bdID][ak] = struct{}{}
	}
	if !maps.EqualFunc(a.evpn.eviADByES, walked, func(x, y map[uint16]map[evpnEviADKey]struct{}) bool {
		return maps.EqualFunc(x, y, maps.Equal)
	}) {
		t.Fatalf("eviADByES %v, a walk of eviAD finds %v", a.evpn.eviADByES, walked)
	}
	macs := map[esDestKey]map[evpnFdbKey]struct{}{}
	for fk, st := range a.evpn.fdb {
		if st.esi == ([bpf.ESILen]byte{}) || st.pe == "" {
			continue
		}
		k := esDestKey{bdID: st.bdID, esi: st.esi}
		if macs[k] == nil {
			macs[k] = map[evpnFdbKey]struct{}{}
		}
		macs[k][fk] = struct{}{}
	}
	if !maps.EqualFunc(a.evpn.macsByES, macs, maps.Equal) {
		t.Fatalf("macsByES %v, a walk of fdb finds %v", a.evpn.macsByES, macs)
	}
	dests := map[[bpf.ESILen]byte]map[uint16]struct{}{}
	for dk := range a.evpn.esDests {
		if dests[dk.esi] == nil {
			dests[dk.esi] = map[uint16]struct{}{}
		}
		dests[dk.esi][dk.bdID] = struct{}{}
	}
	if !maps.EqualFunc(a.evpn.esDestsByES, dests, maps.Equal) {
		t.Fatalf("esDestsByES %v, a walk of esDests finds %v", a.evpn.esDestsByES, dests)
	}
}
