package apply

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/locator"
)

// claimHost is the RT2 of one MAC from PE n under RD 65000:n, for the bridge
// domain that imports rt.
func claimHost(n int, rt string) *bgp.EVPNRoute {
	r := rt2IP(fmt.Sprintf("65000:%d", n), "aa:bb:cc:00:00:01", "", fmt.Sprintf("fd00:%d:%d:d2::", n, n), fmt.Sprintf("fd00::%d", n))
	r.RTs = []string{rt}
	return r
}

// macSIDIn is macSID for bridge domain bd.
func macSIDIn(fh *fakeHeadend, bd uint16) string {
	e := fh.fdb[fdbKey{bd, "aa:bb:cc:00:00:01"}]
	if e == nil || fh.bdPeers[bdPeerKey{bd, e.PeerIndex}] == nil {
		return "nowhere"
	}
	return netip.AddrFrom16(fh.bdPeers[bdPeerKey{bd, e.PeerIndex}].Segments[0]).String()
}

// The order of the advertisements decides where a MAC is, also when some of
// them are written late. In each case the host is behind PE3.
func TestEVPNLateWritesKeepTheOrderOfMoves(t *testing.T) {
	const rt, other = "65000:100", "65000:200"
	pe2, pe3, pe4 := claimHost(2, rt), claimHost(3, rt), claimHost(4, rt)
	failed := func(a *Applier, fh *fakeHeadend, r *bgp.EVPNRoute) {
		fh.fdbErr = errors.New("busy")
		a.Apply(evpnFrom(evpnPeerA, r))
		fh.fdbErr = nil
	}
	for name, events := range map[string]func(*Applier, *fakeHeadend){
		"the same MAC appears in another bridge domain": func(a *Applier, fh *fakeHeadend) {
			a.Apply(evpnFrom(evpnPeerA, pe2))
			failed(a, fh, pe3)
			a.Apply(evpnFrom(evpnPeerA, claimHost(5, other)))
		},
		"another copy of the old route arrives": func(a *Applier, fh *fakeHeadend) {
			a.Apply(evpnFrom(evpnPeerA, pe2))
			failed(a, fh, pe3)
			a.Apply(evpnFrom(evpnPeerB, pe2))
		},
		"two moves fail in a row": func(a *Applier, fh *fakeHeadend) {
			a.Apply(evpnFrom(evpnPeerA, pe2))
			failed(a, fh, pe4)
			failed(a, fh, pe3)
		},
		"an older move fails and a newer one does not": func(a *Applier, fh *fakeHeadend) {
			a.Apply(evpnFrom(evpnPeerA, pe2))
			failed(a, fh, pe4)
			a.Apply(evpnFrom(evpnPeerA, pe3))
		},
	} {
		t.Run(name, func(t *testing.T) {
			a, fh, _ := evpnTwoBDApplier(t, testLocatorManager(t))
			events(a, fh)
			reconcileTracked(t, a)
			if got := macSIDIn(fh, 100); got != pe3.SRv6SID {
				t.Errorf("MAC forwards to %s, want PE3", got)
			}
		})
	}
}

// PE3 has the MAC only because the route that moved it there went. One of its
// two paths goes and the other cannot be written at once. It is still PE3's.
func TestEVPNHeirKeepsTheMacThroughAFailedTakeover(t *testing.T) {
	a, fh := evpnApplier(t)
	const rt = "65000:100"
	pe3, pe4, pe5 := claimHost(3, rt), claimHost(4, rt), claimHost(5, rt)
	other := *pe3
	other.SRv6SID = "fd00:3:3:d3::"
	a.Apply(evpnFrom(evpnPeerA, pe4))
	a.Apply(evpnFrom(evpnPeerA, pe3))
	a.Apply(evpnFrom(evpnPeerB, &other))
	a.Apply(evpnFrom(evpnPeerA, pe5))
	a.Apply(evpnWithdrawFrom(evpnPeerA, pe5))
	if got := macSIDIn(fh, 100); got != pe3.SRv6SID {
		t.Fatalf("setup: MAC forwards to %s, want PE3 as the heir", got)
	}
	fh.FailBdPeerWrites(1)
	a.Apply(evpnWithdrawFrom(evpnPeerA, pe3))
	reconcileTracked(t, a)
	if got := macSIDIn(fh, 100); got != other.SRv6SID {
		t.Errorf("MAC forwards to %s after the tracked pass, want PE3's other path", got)
	}
}

// Three PEs announce the MAC in turn and the first one's write fails. The last
// one withdraws before the retry, so the MAC is the second one's.
func TestEVPNHandOffGoesToTheLatestRoute(t *testing.T) {
	const rt = "65000:100"
	a, fh := evpnApplier(t)
	first, second, last := claimHost(2, rt), claimHost(4, rt), claimHost(3, rt)
	fh.fdbErr = errors.New("busy")
	a.Apply(evpnFrom(evpnPeerA, first))
	fh.fdbErr = nil
	a.Apply(evpnFrom(evpnPeerA, second))
	a.Apply(evpnFrom(evpnPeerA, last))
	a.Apply(evpnWithdrawFrom(evpnPeerA, last))
	reconcileTracked(t, a)
	if got := macSIDIn(fh, 100); got != second.SRv6SID {
		t.Errorf("MAC forwards to %s, want the latest route that is left", got)
	}
}

// The route that has the MAC goes and the entry cannot be handed over at once.
// An older route that changes path meanwhile does not get it: the retry gives
// it to the latest one.
func TestEVPNPendingHandOffIsNotTakenByAnOlderRoute(t *testing.T) {
	const rt = "65000:100"
	a, fh := evpnApplier(t)
	older, latest, gone := claimHost(2, rt), claimHost(4, rt), claimHost(3, rt)
	copyB := *older
	copyB.SRv6SID = "fd00:2:2:d3::"
	for _, r := range []*bgp.EVPNRoute{older, latest, gone} {
		a.Apply(evpnFrom(evpnPeerA, r))
	}
	a.Apply(evpnFrom(evpnPeerB, &copyB))
	fh.fdbErr = errors.New("busy")
	a.Apply(evpnWithdrawFrom(evpnPeerA, gone))
	fh.fdbErr = nil
	a.Apply(evpnWithdrawFrom(evpnPeerA, older))
	reconcileTracked(t, a)
	if got := macSIDIn(fh, 100); got != latest.SRv6SID {
		t.Errorf("MAC forwards to %s, want the latest route that is left", got)
	}
}

// The host moved from PE2 to PE3. Then PE2's NLRI is announced for PE4, which
// cannot be installed, and for PE2 again: that is what is installed already,
// and still the latest word on the host.
func TestEVPNMoveBackToTheInstalledPath(t *testing.T) {
	const rt = "65000:100"
	a, fh := evpnApplier(t)
	pe2, pe3 := claimHost(2, rt), claimHost(3, rt)
	viaPE4, back := claimHost(4, rt), claimHost(2, rt)
	viaPE4.RD = pe2.RD
	a.Apply(evpnFrom(evpnPeerB, pe2))
	a.Apply(evpnFrom(evpnPeerA, pe3))
	fh.FailBdPeerWrites(1)
	a.Apply(evpnFrom(evpnPeerA, viaPE4))
	a.Apply(evpnFrom(evpnPeerA, back))
	if got := macSIDIn(fh, 100); got != pe2.SRv6SID {
		t.Errorf("MAC forwards to %s, want PE2, where it was announced last", got)
	}
}

// fillUnicast takes unicast peer indexes of bd 100 until left are free.
func fillUnicast(a *Applier, fh *fakeHeadend, left int) {
	used := 0
	for k := range fh.bdPeers {
		if k.bdID == 100 && bpf.UnicastPeerRange.Contains(k.index) {
			used++
		}
	}
	for n := range bpf.MaxUnicastPeersPerBd - used - left {
		a.Apply(evpnFrom(evpnPeerA, rt2IP("65000:9", fmt.Sprintf("aa:bb:cc:00:01:%02x", n), "", fmt.Sprintf("fd00:9:%x:d2::", n), "fd00::9")))
	}
}

// B's RT2 is installed on a segment's group, and the preferred one of A waits
// for a free index. B's RT2 goes, the delete of the FDB entry fails, and B's
// RT2 is back before the retry. The entry is B's again: it has to follow the
// group when that dissolves, or it would point at the index of the next one.
func TestEVPNReturningRT2OwnsItsEntryAfterFailedDelete(t *testing.T) {
	const mac = "aa:bb:cc:00:00:01"
	for name, partial := range map[string]bool{"entry left": false, "entry gone": true} {
		t.Run(name, func(t *testing.T) {
			a, fh := evpnApplier(t)
			pe2 := segPE{2}
			host := pe2.host("65000:1", mac)
			for _, r := range []*bgp.EVPNRoute{pe2.perES(), pe2.perEVI(), host} {
				a.Apply(evpnFrom(evpnPeerB, r))
			}
			fillUnicast(a, fh, 0)
			a.Apply(evpnFrom(evpnPeerA, rt2IP("65000:1", mac, "", "fd00:3:3:d2::", "fd00::3")))
			fh.fdbDelErr = errors.New("busy")
			a.Apply(evpnWithdrawFrom(evpnPeerB, host))
			fh.fdbDelErr = nil
			if partial {
				delete(fh.fdb, fdbKey{100, mac})
			}
			a.Apply(evpnFrom(evpnPeerB, host))
			if !fh.HasFdb(100, mac) {
				t.Fatal("the MAC is not installed although B announces it")
			}
			a.Apply(evpnWithdrawFrom(evpnPeerB, pe2.perEVI()))
			if got := macSID(t, fh, mac).String(); got != pe2.sid() {
				t.Errorf("MAC forwards to %s after the group dissolved, want PE2's own peer", got)
			}
		})
	}
}

// The preferred path is for another bridge domain, which has no room for it.
// The path that is installed is still announced and stays.
func TestEVPNMoveToFullBDKeepsTheInstalledPath(t *testing.T) {
	a, fh, _ := evpnTwoBDApplier(t, testLocatorManager(t))
	installed, better := claimHost(2, "65000:200"), claimHost(3, "65000:100")
	better.RD = installed.RD
	a.Apply(evpnFrom(evpnPeerB, installed))
	fillUnicast(a, fh, 0)
	a.Apply(evpnFrom(evpnPeerA, better))
	if got := macSIDIn(fh, 200); got != installed.SRv6SID {
		t.Errorf("MAC in bd 200 forwards to %s, want the path that is still announced", got)
	}
}

// A's path is preferred and cannot be installed, so B's is in use. B changes its
// path to a PE that can be had. That is what has to be installed then, not
// nothing: without a free index, without the source locator, and when the
// preferred one fails.
func TestEVPNNextPathWhileThePreferredOneCannotBeHad(t *testing.T) {
	const mac = "aa:bb:cc:00:00:01"
	build := map[string]func(sid string) *bgp.EVPNRoute{
		"RT2": func(sid string) *bgp.EVPNRoute { return rt2IP("65000:1", mac, "", sid, "fd00::1") },
		"RT3": func(sid string) *bgp.EVPNRoute { return rt3From("65000:1", "fd00::1", sid).EVPN },
	}
	used := map[string]func(t *testing.T, fh *fakeHeadend) string{
		"RT2": func(t *testing.T, fh *fakeHeadend) string { return macSID(t, fh, mac).String() },
		"RT3": func(_ *testing.T, fh *fakeHeadend) string {
			for _, sid := range floodSIDs(fh) {
				if sid != "fd00:5:5::" {
					return sid
				}
			}
			return "fd00:5:5::" // only the shared peer: this RT3 stands behind it
		},
	}
	only := map[string]func(t *testing.T, fh *fakeHeadend) string{
		"RT2": used["RT2"],
		"RT3": func(_ *testing.T, fh *fakeHeadend) string { return strings.Join(floodSIDs(fh), " ") },
	}
	for _, typ := range []string{"RT2", "RT3"} {
		for _, why := range []string{"no source locator", "write fails"} {
			t.Run(typ+", "+why, func(t *testing.T) {
				locs := locator.NewManager()
				addTestLocator(t, locs, "fd00:1:1::/48")
				a, fh := evpnApplierOn(t, locs)
				// PE5's peer is there already, through another route.
				other := build[typ]("fd00:5:5::")
				other.RD = "65000:5"
				if typ == "RT2" {
					other.MAC = "aa:bb:cc:00:00:05"
				}
				a.Apply(evpnFrom(evpnPeerA, other))
				a.Apply(evpnFrom(evpnPeerB, build[typ]("fd00:2:2::")))
				if why == "no source locator" {
					if err := locs.Delete("LOC1", false); err != nil {
						t.Fatal(err)
					}
				} else {
					fh.FailBdPeerWrites(1)
				}
				a.Apply(evpnFrom(evpnPeerA, build[typ]("fd00:3:3::")))
				if got := used[typ](t, fh); got != "fd00:2:2::" {
					t.Fatalf("forwards to %s, want the path B announces", got)
				}
				if why == "write fails" {
					fh.FailBdPeerWrites(1)
				}
				a.Apply(evpnFrom(evpnPeerB, build[typ]("fd00:5:5::")))
				if got := used[typ](t, fh); got != "fd00:5:5::" {
					t.Errorf("forwards to %s, want B's new path", got)
				}
				// Without the other route only this one stands behind PE5's
				// peer, and every flood peer left is this route's.
				a.Apply(evpnWithdrawFrom(evpnPeerA, other))
				if got := only[typ](t, fh); got != "fd00:5:5::" {
					t.Errorf("forwards to %s once the other route is gone, want B's new path", got)
				}
				if why == "write fails" {
					reconcileTracked(t, a)
					if got := only[typ](t, fh); got != "fd00:3:3::" {
						t.Errorf("forwards to %s after the tracked pass, want the preferred path", got)
					}
				}
			})
		}
	}
}

// The import of PE3's per-EVI route was taken back. When PE3 attaches to the
// segment it forms no group there, and brings back no MAC of a PE that left.
func TestEVPNGroupNeedsTheImportOfItsMembers(t *testing.T) {
	const mac = "aa:bb:cc:00:00:01"
	a, fh, vm := evpnTwoBDApplier(t, testLocatorManager(t))
	if err := vm.Bind(evpnBinding("evi-100", "65000:100", "65000:101")); err != nil {
		t.Fatal(err)
	}
	pe2, pe3 := segPE{2}, segPE{3}
	evi := pe3.perEVI()
	evi.RTs = []string{"65000:101"}
	for _, r := range []*bgp.EVPNRoute{pe2.perES(), pe2.host(pe2.rd(), mac), evi} {
		a.Apply(evpnFrom(evpnPeerA, r))
	}
	a.Apply(evpnWithdrawFrom(evpnPeerA, pe2.perES()))
	if err := vm.Bind(evpnBinding("evi-100", "65000:100")); err != nil {
		t.Fatal(err)
	}
	a.Apply(evpnFrom(evpnPeerA, pe3.perES()))
	if fh.HasFdb(100, mac) || len(fh.ecmpGroups) != 0 {
		t.Errorf("fdb=%v groups=%v, want neither over a route that is not imported", fh.fdb, fh.ecmpGroups)
	}
}

// A MAC with many host addresses has one FDB entry. A mass withdraw removes it
// once, not once per address.
func TestEVPNMassWithdrawRemovesASharedEntryOnce(t *testing.T) {
	const mac = "aa:bb:cc:00:00:01"
	a, fh := evpnApplier(t)
	pe2 := segPE{2}
	a.Apply(evpnFrom(evpnPeerA, pe2.perES()))
	for n := range 50 {
		r := pe2.host(pe2.rd(), mac)
		r.IPAddr = fmt.Sprintf("10.0.0.%d", n)
		a.Apply(evpnFrom(evpnPeerA, r))
	}
	before := fh.fdbDeletes
	a.Apply(evpnWithdrawFrom(evpnPeerA, pe2.perES()))
	if fh.HasFdb(100, mac) || len(fh.bdPeers) != 0 {
		t.Fatalf("after the mass withdraw: fdb=%v peers=%v, want none", fh.fdb, fh.bdPeers)
	}
	if n := fh.fdbDeletes - before; n != 1 {
		t.Errorf("%d deletes of one FDB entry, want 1", n)
	}
}

// An NLRI that has the MAC is announced for another bridge domain, and falls
// back to its old path there. The host was last seen elsewhere, so a route that
// was announced for this bridge domain alone comes first, whether or not the
// detour was written.
func TestEVPNFallBackFromAnotherBDYields(t *testing.T) {
	for _, written := range []bool{true, false} {
		t.Run(fmt.Sprintf("written=%v", written), func(t *testing.T) {
			a, fh, _ := evpnTwoBDApplier(t, testLocatorManager(t))
			stays, holder, detour := claimHost(2, "65000:100"), claimHost(3, "65000:100"), claimHost(4, "65000:200")
			detour.RD = holder.RD
			a.Apply(evpnFrom(evpnPeerA, stays))
			a.Apply(evpnFrom(evpnPeerB, holder))
			if !written {
				fh.fdbErr = errors.New("busy")
			}
			a.Apply(evpnFrom(evpnPeerA, detour))
			fh.fdbErr = nil
			a.Apply(evpnWithdrawFrom(evpnPeerA, detour))
			reconcileTracked(t, a)
			if got := macSIDIn(fh, 100); got != stays.SRv6SID {
				t.Errorf("MAC forwards to %s, want the route announced for this bridge domain", got)
			}
		})
	}
}

// The path that takes over is for another bridge domain, where the host was
// seen elsewhere since. Holding the MAC in the first one gives it no claim.
func TestEVPNTakeoverInAnotherBDMovesNoMac(t *testing.T) {
	a, fh, _ := evpnTwoBDApplier(t, testLocatorManager(t))
	inUse, backup := claimHost(2, "65000:100"), claimHost(3, "65000:200")
	backup.RD = inUse.RD
	pe4 := claimHost(4, "65000:200")
	a.Apply(evpnFrom(evpnPeerA, inUse))
	a.Apply(evpnFrom(evpnPeerB, backup))
	a.Apply(evpnFrom(evpnPeerA, pe4))
	a.Apply(evpnWithdrawFrom(evpnPeerA, inUse))
	if got := macSIDIn(fh, 200); got != pe4.SRv6SID {
		t.Errorf("MAC in bd 200 forwards to %s, want to stay with PE4", got)
	}
	if got := macSIDIn(fh, 100); got != "nowhere" {
		t.Errorf("MAC in bd 100 forwards to %s after its route went", got)
	}
}

// The replacement of a route cannot be written. What it had installed is still
// announced by another neighbor, so it keeps backing the MAC when the other
// route of that MAC goes, also while there is no index for the replacement.
func TestEVPNFailedReplacementKeepsBackingTheMac(t *testing.T) {
	const mac = "aa:bb:cc:00:00:01"
	a, fh := evpnApplier(t)
	fill := func(n int) {
		a.Apply(evpnFrom(evpnPeerA, rt2IP("65000:9", fmt.Sprintf("aa:bb:cc:00:01:%02x", n), "", fmt.Sprintf("fd00:9:%x:d2::", n), "fd00::9")))
	}
	for n := range bpf.MaxUnicastPeersPerBd - 2 {
		fill(n)
	}
	first := rt2IP("65000:1", mac, "", "fd00:2:2:d2::", "fd00::2")
	a.Apply(evpnFrom(evpnPeerB, first))
	a.Apply(evpnFrom(evpnPeerB, rt2IP("65000:2", mac, "", "fd00:2:2:d2::", "fd00::2")))
	fh.fdbErr = errors.New("busy")
	a.Apply(evpnFrom(evpnPeerA, rt2IP("65000:2", mac, "", "fd00:3:3:d2::", "fd00::3")))
	fh.fdbErr = nil
	fill(bpf.MaxUnicastPeersPerBd) // takes the index the replacement gave back
	a.Apply(evpnWithdrawFrom(evpnPeerB, first))
	if got := macSID(t, fh, mac).String(); got != "fd00:2:2:d2::" {
		t.Fatalf("MAC forwards to %s, want the route that is still announced", got)
	}
	reconcileTracked(t, a)
	if got := macSID(t, fh, mac).String(); got != "fd00:2:2:d2::" {
		t.Errorf("MAC forwards to %s after the tracked pass, want it kept without a free index", got)
	}
}

// The import moves to another bridge domain and the routes are replayed. The
// host is still where it was announced last, in whatever order the replay
// delivers the routes.
func TestEVPNOrderOfMovesSurvivesARebind(t *testing.T) {
	const rt = "65000:300"
	for _, c := range []struct{ lastFirst, newRTs bool }{{false, false}, {true, false}, {false, true}, {true, true}} {
		t.Run(fmt.Sprintf("%+v", c), func(t *testing.T) {
			a, fh, vm := evpnTwoBDApplier(t, testLocatorManager(t))
			if err := vm.Bind(evpnBinding("evi-100", "65000:100", rt)); err != nil {
				t.Fatal(err)
			}
			routes := []*bgp.EVPNRoute{claimHost(2, rt), claimHost(3, rt)}
			for _, r := range routes {
				a.Apply(evpnFrom(evpnPeerA, r))
			}
			if c.newRTs {
				// The same target under one more route target is no move.
				more := *routes[1]
				more.RTs = []string{rt, "65000:999"}
				routes[1] = &more
				a.Apply(evpnFrom(evpnPeerA, &more))
			}
			if err := errors.Join(vm.Bind(evpnBinding("evi-100", "65000:100")), vm.Bind(evpnBinding("evi-200", "65000:200", rt))); err != nil {
				t.Fatal(err)
			}
			if c.lastFirst {
				slices.Reverse(routes)
			}
			for _, r := range routes {
				again := *r // the loc-rib is decoded anew
				a.Apply(evpnFrom(evpnPeerA, &again))
			}
			if got := macSIDIn(fh, 200); got != "fd00:3:3:d2::" {
				t.Errorf("MAC in bd 200 forwards to %s, want PE3, where it was announced last", got)
			}
			if got := macSIDIn(fh, 100); got != "nowhere" {
				t.Errorf("MAC still in bd 100, towards %s", got)
			}
		})
	}
}

// Neighbors A and B announce PE3's RT2 after PE2's in bd 100, and A's path is
// the one installed. B alone then sends PE3's RT2 with a target bd 200 imports,
// first only that and then again after A's copy is delivered once more (a
// replay). A's path still announces the MAC in bd 100, where PE3's RT2 came
// last, so the MAC stays at PE3 there whatever B sends.
func TestEVPNPathThatIsNotUsedMovesNoMac(t *testing.T) {
	for _, replay := range []bool{false, true} {
		t.Run(fmt.Sprintf("replay=%v", replay), func(t *testing.T) {
			a, fh, _ := evpnTwoBDApplier(t, testLocatorManager(t))
			pe2, pe3 := claimHost(2, "65000:100"), claimHost(3, "65000:100")
			a.Apply(evpnFrom(evpnPeerA, pe2))
			a.Apply(evpnFrom(evpnPeerA, pe3))
			a.Apply(evpnFrom(evpnPeerB, pe3))
			viaB := *pe3
			viaB.RTs = []string{"65000:200"}
			a.Apply(evpnFrom(evpnPeerB, &viaB))
			if replay {
				again, againB := *pe3, viaB
				a.Apply(evpnFrom(evpnPeerA, &again))
				a.Apply(evpnFrom(evpnPeerB, &againB))
			}
			if got := macSIDIn(fh, 100); got != pe3.SRv6SID {
				t.Errorf("MAC in bd 100 forwards to %s, want PE3 (%s)", got, pe3.SRv6SID)
			}
		})
	}
}

// Both neighbors announce the routes of TestEVPNOrderOfMovesSurvivesARebind.
// When the import moves, the copy of the neighbor whose path is not used is
// delivered first. The order of the moves still holds in the new bridge domain.
func TestEVPNOrderOfMovesSurvivesARebindFromTwoNeighbors(t *testing.T) {
	const rt = "65000:300"
	a, fh, vm := evpnTwoBDApplier(t, testLocatorManager(t))
	if err := vm.Bind(evpnBinding("evi-100", "65000:100", rt)); err != nil {
		t.Fatal(err)
	}
	routes := []*bgp.EVPNRoute{claimHost(2, rt), claimHost(3, rt)}
	for _, r := range routes {
		a.Apply(evpnFrom(evpnPeerA, r))
		a.Apply(evpnFrom(evpnPeerB, r))
	}
	if err := errors.Join(vm.Bind(evpnBinding("evi-100", "65000:100")), vm.Bind(evpnBinding("evi-200", "65000:200", rt))); err != nil {
		t.Fatal(err)
	}
	for _, r := range []*bgp.EVPNRoute{routes[1], routes[0]} {
		for _, src := range []bgp.PathSource{evpnPeerB, evpnPeerA} {
			again := *r
			a.Apply(evpnFrom(src, &again))
		}
	}
	if got := macSIDIn(fh, 200); got != "fd00:3:3:d2::" {
		t.Errorf("MAC in bd 200 forwards to %s, want PE3, where it was announced last", got)
	}
	if got := macSIDIn(fh, 100); got != "nowhere" {
		t.Errorf("MAC still in bd 100, towards %s", got)
	}
}

// PE3's NLRI is announced after PE2's in bd 100. Neighbor A's copy is the one
// in use, and B's names another SID of PE3. When A withdraws, B's copy takes
// over: no news, so the place stays. The import then moves to bd 200 and the
// routes are delivered again, in either order. PE3's NLRI keeps its place
// ahead of PE2's although B's copy has another target than A's had.
func TestEVPNOrderOfMovesSurvivesARebindAfterATakeover(t *testing.T) {
	const rt = "65000:300"
	for _, lastFirst := range []bool{false, true} {
		t.Run(fmt.Sprintf("last announced replayed first=%v", lastFirst), func(t *testing.T) {
			a, fh, vm := evpnTwoBDApplier(t, testLocatorManager(t))
			if err := vm.Bind(evpnBinding("evi-100", "65000:100", rt)); err != nil {
				t.Fatal(err)
			}
			pe2, pe3 := claimHost(2, rt), claimHost(3, rt)
			pe3B := *pe3
			pe3B.SRv6SID = "fd00:3:3:d3::"
			a.Apply(evpnFrom(evpnPeerA, pe2))
			a.Apply(evpnFrom(evpnPeerA, pe3))
			a.Apply(evpnFrom(evpnPeerB, &pe3B))
			a.Apply(evpnWithdrawFrom(evpnPeerA, pe3))
			if got := macSIDIn(fh, 100); got != pe3B.SRv6SID {
				t.Fatalf("setup: MAC in bd 100 forwards to %s, want PE3 through B's copy", got)
			}
			if err := errors.Join(vm.Bind(evpnBinding("evi-100", "65000:100")), vm.Bind(evpnBinding("evi-200", "65000:200", rt))); err != nil {
				t.Fatal(err)
			}
			replay := []struct {
				src bgp.PathSource
				r   bgp.EVPNRoute
			}{{evpnPeerA, *pe2}, {evpnPeerB, pe3B}}
			if lastFirst {
				slices.Reverse(replay)
			}
			for _, e := range replay {
				a.Apply(evpnFrom(e.src, &e.r))
			}
			if got := macSIDIn(fh, 200); got != pe3B.SRv6SID {
				t.Errorf("MAC in bd 200 forwards to %s, want PE3 (%s), whose NLRI was announced last", got, pe3B.SRv6SID)
			}
		})
	}
}

// The range is full, and the only route of a peer moves to another PE. The index
// it frees itself is the one its new peer gets.
func TestEVPNMoveWithinAFullRange(t *testing.T) {
	t.Run("RT2", func(t *testing.T) {
		a, fh := evpnApplier(t)
		a.Apply(evpnFrom(evpnPeerA, claimHost(2, "65000:100")))
		fillUnicast(a, fh, 0)
		moved := claimHost(3, "65000:100")
		moved.RD = claimHost(2, "65000:100").RD
		a.Apply(evpnFrom(evpnPeerA, moved))
		if got := macSIDIn(fh, 100); got != moved.SRv6SID {
			t.Errorf("MAC forwards to %s, want the new PE", got)
		}
	})
	t.Run("RT3", func(t *testing.T) {
		a, fh := evpnApplier(t)
		for n := 1; n <= bpf.MaxBumNexthops; n++ {
			a.Apply(peRT3(n))
		}
		moved := peRT3(1)
		moved.EVPN.SRv6SID = "fd00:9:9:24::"
		a.Apply(moved)
		if got := floodSIDs(fh); len(got) != bpf.MaxBumNexthops || !slices.Contains(got, "fd00:9:9:24::") {
			t.Errorf("flood peers = %v, want the new SID in the slot of the old one", got)
		}
	})
}

// A route whose import was taken back is not what a MAC falls back to.
func TestEVPNSurvivorMustStillBeImported(t *testing.T) {
	a, fh, vm := evpnTwoBDApplier(t, testLocatorManager(t))
	if err := vm.Bind(evpnBinding("evi-100", "65000:100", "65000:101")); err != nil {
		t.Fatal(err)
	}
	a.Apply(evpnFrom(evpnPeerA, claimHost(2, "65000:101")))
	pe3 := claimHost(3, "65000:100")
	a.Apply(evpnFrom(evpnPeerA, pe3))
	if err := vm.Bind(evpnBinding("evi-100", "65000:100")); err != nil {
		t.Fatal(err)
	}
	a.Apply(evpnWithdrawFrom(evpnPeerA, pe3))
	if got := macSIDIn(fh, 100); got != "nowhere" {
		t.Errorf("MAC fell back to %s, which no VRF imports any more", got)
	}
}

// An RT3 whose replacement cannot be installed keeps its flood peer for as long
// as a neighbor announces it: without the source locator, and when an RT3 comes
// back before its failed removal was retried.
func TestEVPNRT3KeepsItsPeerWithoutSourceLocator(t *testing.T) {
	locs := locator.NewManager()
	addTestLocator(t, locs, "fd00:1:1::/48")
	a, fh := evpnApplierOn(t, locs)
	old := rt3From("65000:1", "fd00::2", "fd00:2:2:24::").EVPN
	better := rt3From("65000:1", "fd00::2", "fd00:2:2:25::").EVPN
	a.Apply(evpnFrom(evpnPeerB, old))
	if err := locs.Delete("LOC1", false); err != nil {
		t.Fatal(err)
	}
	a.Apply(evpnFrom(evpnPeerA, better))
	if got := floodSIDs(fh); len(got) != 1 || got[0] != old.SRv6SID {
		t.Fatalf("flood peers = %v, want the one that is still announced", got)
	}
	a.Apply(evpnWithdrawFrom(evpnPeerA, better))

	fh.bdPeerDelErr = errors.New("busy")
	a.Apply(evpnWithdrawFrom(evpnPeerB, old))
	fh.bdPeerDelErr = nil
	a.Apply(evpnFrom(evpnPeerB, old))
	reconcileTracked(t, a)
	if got := floodSIDs(fh); len(got) != 1 || got[0] != old.SRv6SID {
		t.Errorf("flood peers = %v after the RT3 came back, want its peer", got)
	}
}

// The per-ES route with an all-zero ESI is refused, and its withdrawal, which
// the demux sends with the next hop, is no statement about single-homed MACs.
// The withdrawal of a route that was not accepted is none about later RT2s.
func TestEVPNWithdrawalOfRefusedPerESMarksNothing(t *testing.T) {
	const mac = "aa:bb:cc:00:00:01"
	for name, esi := range map[string][bpf.ESILen]byte{"zero ESI": {}, "never accepted": evpnTestESI} {
		t.Run(name, func(t *testing.T) {
			a, fh := evpnApplier(t)
			a.Apply(withdrawn(perESAD("fd00::2", esi, false)))
			a.Apply(evpnFrom(evpnPeerA, rt2From("65000:100", mac, "fd00:2:2:d2::", "fd00::2", esi)))
			if !fh.HasFdb(100, mac) {
				t.Error("the RT2 was not installed")
			}
		})
	}
}

// The marks of departed PEs are bounded, the latest departure is always marked,
// and one that an RT2 depends on is not given up.
func TestEVPNDepartedMarksAreBounded(t *testing.T) {
	const mac = "aa:bb:cc:00:00:01"
	a, fh := evpnApplier(t)
	depart := func(n int) {
		r := perESAD(fmt.Sprintf("fd00:f::%x", n), evpnTestESI, false).EVPN
		a.Apply(evpnFrom(evpnPeerA, r))
		a.Apply(evpnWithdrawFrom(evpnPeerA, r))
	}
	held := rt2From("65000:1", mac, "fd00:2:2:d2::", "fd00:f::1", evpnTestESI)
	a.Apply(evpnFrom(evpnPeerA, held))
	for n := 1; n <= maxTrackedESADs+10; n++ {
		depart(n)
	}
	if n := len(a.evpn.esWithdrawn); n != maxTrackedESADs {
		t.Errorf("%d marks, want the bound %d", n, maxTrackedESADs)
	}
	last := rt2From("65000:2", mac, "fd00:3:3:d2::", fmt.Sprintf("fd00:f::%x", maxTrackedESADs+10), evpnTestESI)
	a.Apply(evpnFrom(evpnPeerA, last))
	a.Apply(evpnFrom(evpnPeerB, held))
	if fh.HasFdb(100, mac) {
		t.Errorf("MAC installed towards %v, which left the segment", macSID(t, fh, mac))
	}
}

// Marks that RT2s depend on are kept past the bound, and go with the RT2s.
func TestEVPNDepartedMarksPastTheBoundGoWithTheirRT2s(t *testing.T) {
	a, fh := evpnApplier(t)
	var hosts []*bgp.EVPNRoute
	for n := range maxTrackedESADs + 5 {
		pe := fmt.Sprintf("fd00:f::%x", n)
		host := rt2From(fmt.Sprintf("65000:%d", n), "aa:bb:cc:00:00:01", "fd00:2:2:d2::", pe, evpnTestESI)
		hosts = append(hosts, host)
		a.Apply(evpnFrom(evpnPeerA, perESAD(pe, evpnTestESI, false).EVPN))
		a.Apply(evpnFrom(evpnPeerA, host))
		a.Apply(evpnWithdrawFrom(evpnPeerA, perESAD(pe, evpnTestESI, false).EVPN))
	}
	if n := len(a.evpn.esWithdrawn); n != maxTrackedESADs+5 {
		t.Fatalf("%d marks, want one for each PE an RT2 is over", n)
	}
	// With every mark protected, keep one more departure. Only that
	// mark can make room for the next one.
	for _, pe := range []string{"fd00::1", "fd00::2"} {
		ad := perESAD(pe, evpnTestESI, false)
		a.Apply(ad)
		a.Apply(withdrawn(ad))
		if len(a.evpn.esWithdrawn) != len(hosts)+1 || a.evpn.esHistory.Len() != 1 {
			t.Fatalf("after %s left: %d marks, %d unbacked", pe, len(a.evpn.esWithdrawn), a.evpn.esHistory.Len())
		}
	}
	// Replaying the sole path above the limit must not demote it first.
	a.Apply(evpnFrom(evpnPeerA, hosts[0]))
	if fh.HasFdb(100, hosts[0].MAC) || !a.evpn.departed(hosts[0]) {
		t.Fatal("replacing the sole RT2 path lost a protected mark")
	}
	for _, host := range hosts {
		a.Apply(evpnWithdrawFrom(evpnPeerA, host))
	}
	if len(a.evpn.esBacked) != 0 || len(a.evpn.esWithdrawn) != maxTrackedESADs || a.evpn.esHistory.Len() != maxTrackedESADs {
		t.Errorf("after all paths left: %d backed segments, %d marks, %d unbacked", len(a.evpn.esBacked), len(a.evpn.esWithdrawn), a.evpn.esHistory.Len())
	}
}

// A per-ES path is replaced by one that names another PE, and the MAC of the
// PE that left cannot be removed at once. It must not be pointed at that PE.
func TestEVPNReplacedAttachmentDoesNotPointAtDepartedPE(t *testing.T) {
	const mac = "aa:bb:cc:00:00:01"
	pe2, pe3 := segPE{2}, segPE{3}
	a, fh := evpnApplier(t)
	for _, r := range []*bgp.EVPNRoute{pe2.perES(), pe2.perEVI(), pe2.host(pe2.rd(), mac)} {
		a.Apply(evpnFrom(evpnPeerA, r))
	}
	replaced := pe3.perES()
	replaced.RD = pe2.perES().RD
	fh.fdbDelErr = errors.New("busy")
	a.Apply(evpnFrom(evpnPeerA, replaced))
	fh.fdbDelErr = nil
	if idx, _ := esPeerOf(t, fh); fh.fdb[fdbKey{100, mac}].PeerIndex != idx {
		t.Errorf("MAC points at index %d, want it left on the ES peer %d", fh.fdb[fdbKey{100, mac}].PeerIndex, idx)
	}
	reconcileTracked(t, a)
	if len(fh.fdb) != 0 || len(fh.ecmpGroups) != 0 {
		t.Errorf("after the tracked pass: fdb=%v groups=%v, want none", fh.fdb, fh.ecmpGroups)
	}
}

// Two RT2s back one MAC over departed PEs of one segment, and one has a path
// over another segment. Which of them the forming group adopts first decides
// who has the MAC, so it must not depend on the order of a map.
func TestEVPNAdoptionDoesNotDependOnMapOrder(t *testing.T) {
	const mac = "aa:bb:cc:00:00:01"
	pe2, pe3, pe4 := segPE{2}, segPE{3}, segPE{4}
	otherESI := [bpf.ESILen]byte{0, 9, 9}
	perES5 := perESAD("fd00::5", otherESI, false).EVPN
	outcomes := map[string]int{}
	for range 100 {
		a, fh := evpnApplier(t)
		for _, r := range []*bgp.EVPNRoute{
			pe2.perES(), pe3.perES(), perES5,
			pe2.host("65000:1", mac), pe3.host("65000:2", mac),
		} {
			a.Apply(evpnFrom(evpnPeerA, r))
		}
		a.Apply(evpnFrom(evpnPeerB, rt2From("65000:1", mac, "fd00:5:5:d2::", "fd00::5", otherESI)))
		for _, r := range []*bgp.EVPNRoute{pe2.perES(), pe3.perES(), perES5} {
			a.Apply(evpnWithdrawFrom(evpnPeerA, r))
		}
		for _, r := range []*bgp.EVPNRoute{pe4.perES(), pe4.perEVI(), perES5} {
			a.Apply(evpnFrom(evpnPeerA, r))
		}
		outcomes[macTargets(fh)[fdbKey{100, mac}]]++
	}
	if len(outcomes) != 1 {
		t.Errorf("the same events led to %v", outcomes)
	}
}

// Three routes of one MAC are in bridge domain 200, and the latest moves to
// bridge domain 100 without handing its entry over: the write fails. An older
// route delivered again meanwhile (by a replay, say) is later than the moving
// one there, but not than the third: the entry goes to the third.
func TestEVPNEntryOfAMovingRouteGoesToTheLatestLeft(t *testing.T) {
	const rt100, rt200 = "65000:100", "65000:200"
	a, fh, _ := evpnTwoBDApplier(t, testLocatorManager(t))
	older, latest, moving := claimHost(2, rt200), claimHost(4, rt200), claimHost(3, rt200)
	for _, r := range []*bgp.EVPNRoute{older, latest, moving} {
		a.Apply(evpnFrom(evpnPeerB, r))
	}
	fh.fdbErr = errors.New("busy")
	a.Apply(evpnFrom(evpnPeerA, claimHost(3, rt100)))
	fh.fdbErr = nil
	a.Apply(evpnFrom(evpnPeerB, older))
	reconcileTracked(t, a)
	if got := macSIDIn(fh, 200); got != latest.SRv6SID {
		t.Errorf("MAC of bridge domain 200 forwards to %s, want the latest route left there (%s)", got, latest.SRv6SID)
	}
	if got := macSIDIn(fh, 100); got != moving.SRv6SID {
		t.Errorf("MAC of bridge domain 100 forwards to %s, want the route that moved there", got)
	}
}

// A route's ESI changes while the source locator is missing, and the rewrite of
// its bd_peer fails. The MAC stays where it is until the tracked pass writes
// the change: removing the peer first would leave the retry without a source
// to write it again.
func TestEVPNFailedPeerRewriteKeepsTheMacWithoutSourceLocator(t *testing.T) {
	locs := locator.NewManager()
	addTestLocator(t, locs, "fd00:1:1::/48")
	a, fh := evpnApplierOn(t, locs)
	r := claimHost(2, "65000:100")
	a.Apply(evpnFrom(evpnPeerA, r))
	if err := locs.Delete("LOC1", false); err != nil {
		t.Fatal(err)
	}
	changed := *r
	changed.ESI = [bpf.ESILen]byte{0, 1}
	fh.FailBdPeerWrites(1)
	a.Apply(evpnFrom(evpnPeerA, &changed))
	if got := macSIDIn(fh, 100); got != r.SRv6SID {
		t.Fatalf("MAC forwards to %s after the failed rewrite, want it kept", got)
	}
	reconcileTracked(t, a)
	e := fh.fdb[fdbKey{100, r.MAC}]
	if got := macSIDIn(fh, 100); got != r.SRv6SID || e.Esi != changed.ESI {
		t.Errorf("after the tracked pass the MAC forwards to %s with ESI %x, want %s with %x", got, e.Esi, r.SRv6SID, changed.ESI)
	}
}

// PE3's route keeps its installed state through a failed rewrite of its peer,
// is announced again (the latest word on the host) and cannot write its entry.
// The route of PE4 then installed is older and leaves the entry to it. When
// PE3's route is withdrawn before the retry, PE4's gets the entry: with or
// without another route holding it meanwhile.
func TestEVPNWithdrawalOfAnUnwrittenLatestRouteHandsTheMacOn(t *testing.T) {
	const rt = "65000:100"
	for _, holderLeft := range []bool{false, true} {
		t.Run(fmt.Sprintf("other route withdrawn=%v", holderLeft), func(t *testing.T) {
			a, fh := evpnApplier(t)
			pe2, pe3, pe4 := claimHost(2, rt), claimHost(3, rt), claimHost(4, rt)
			pe4.RD = "65000:1"
			viaPE5 := *pe3
			viaPE5.NextHop = "fd00::5"
			a.Apply(evpnFrom(evpnPeerA, pe3))
			a.Apply(evpnFrom(evpnPeerA, pe2))
			fh.FailBdPeerWrites(2)
			a.Apply(evpnFrom(evpnPeerA, pe4))
			a.Apply(evpnFrom(evpnPeerA, &viaPE5))
			fh.FailBdPeerWrites(0)
			if holderLeft {
				a.Apply(evpnWithdrawFrom(evpnPeerA, pe2))
			}
			fh.fdbErr = errors.New("busy")
			a.Apply(evpnFrom(evpnPeerA, pe3))
			fh.fdbErr = nil
			a.Apply(evpnFrom(evpnPeerB, pe4))
			a.Apply(evpnWithdrawFrom(evpnPeerA, pe3))
			reconcileTracked(t, a)
			if got := macSIDIn(fh, 100); got != pe4.SRv6SID {
				t.Errorf("MAC forwards to %s, want PE4's route, the latest left", got)
			}
		})
	}
}

// PE1's route is announced for bd 200 and its peer cannot be written at once.
// PE2's and PE3's routes are announced for bd 100 and then for bd 200 by
// neighbor B alone, so in bd 200 they only fell back there; PE2's has the MAC
// meanwhile. PE3's route is announced again (a new target, or another next hop
// first) and cannot write its entry, then PE1's is written and PE3's goes. PE1's
// is the one announced for bd 200, so it gets the MAC, not the fallback that
// held it: the holder no longer stands for the latest route once PE1's place is
// in bd 200 and its own is not.
func TestEVPNRouteOfTheBDTakesTheMacFromAFallback(t *testing.T) {
	const rtA, rtB = "65000:100", "65000:200"
	for _, newNextHop := range []bool{false, true} {
		t.Run(fmt.Sprintf("new next hop=%v", newNextHop), func(t *testing.T) {
			a, fh, _ := evpnTwoBDApplier(t, testLocatorManager(t))
			pe1, pe2, pe3 := claimHost(1, rtB), claimHost(2, rtB), claimHost(3, rtB)
			fh.FailBdPeerWrites(1)
			a.Apply(evpnFrom(evpnPeerA, pe1))
			for _, r := range []*bgp.EVPNRoute{pe2, pe3} {
				inA := *r
				inA.RTs = []string{rtA}
				a.Apply(evpnFrom(evpnPeerA, &inA))
				a.Apply(evpnFrom(evpnPeerB, r))
				a.Apply(evpnWithdrawFrom(evpnPeerA, &inA))
			}
			if newNextHop {
				viaPE9 := *pe3
				viaPE9.NextHop = "fd00::9"
				fh.FailBdPeerWrites(1)
				a.Apply(evpnFrom(evpnPeerB, &viaPE9))
			}
			again := *pe3
			again.RTs = []string{rtB, "65000:299"}
			fh.fdbErr = errors.New("busy")
			a.Apply(evpnFrom(evpnPeerB, &again))
			fh.fdbErr = nil
			a.Apply(evpnFrom(evpnPeerB, pe1))
			a.Apply(evpnWithdrawFrom(evpnPeerB, &again))
			reconcileTracked(t, a)
			if got := macSIDIn(fh, 200); got != pe1.SRv6SID {
				t.Errorf("MAC of bd 200 forwards to %s, want PE1's route, announced for it", got)
			}
		})
	}
}

// PE1's route is announced for bd 200; PE2's and PE3's are announced for bd 100
// by neighbor A and for bd 200 by B. A then announces PE3's route for bd 200
// while the FDB cannot be written. B withdraws its copy, before PE1's route is
// delivered once more or after it, and the FDB cannot be written then either.
// A's copy goes too. The MAC of bd 200 is PE1's: a holder that only fell back
// there does not keep it from the route that was announced there.
func TestEVPNFallbackHolderYieldsAfterTheLatestGoes(t *testing.T) {
	const rtA, rtB = "65000:100", "65000:200"
	for _, bLeavesLate := range []bool{false, true} {
		t.Run(fmt.Sprintf("B withdraws after PE1=%v", bLeavesLate), func(t *testing.T) {
			a, fh, _ := evpnTwoBDApplier(t, testLocatorManager(t))
			pe1, pe2, pe3 := claimHost(1, rtB), claimHost(2, rtB), claimHost(3, rtB)
			fillUnicast(a, fh, 0)
			fh.FailBdPeerWrites(1)
			a.Apply(evpnFrom(evpnPeerA, pe1))
			for _, r := range []*bgp.EVPNRoute{pe2, pe3} {
				inA := *r
				inA.RTs = []string{rtA}
				a.Apply(evpnFrom(evpnPeerA, &inA))
				a.Apply(evpnFrom(evpnPeerB, r))
			}
			bLeaves := func() {
				fh.fdbErr = errors.New("busy")
				a.Apply(evpnWithdrawFrom(evpnPeerB, pe3))
				fh.fdbErr = nil
			}
			fh.fdbErr = errors.New("busy")
			a.Apply(evpnFrom(evpnPeerA, pe3))
			fh.fdbErr = nil
			if !bLeavesLate {
				bLeaves()
			}
			a.Apply(evpnFrom(evpnPeerB, pe1))
			if bLeavesLate {
				bLeaves()
			}
			a.Apply(evpnWithdrawFrom(evpnPeerA, pe3))
			for range 3 {
				reconcileTracked(t, a)
			}
			if got := macSIDIn(fh, 200); got != pe1.SRv6SID {
				t.Errorf("MAC of bd 200 forwards to %s, want PE1's route, announced for it", got)
			}
		})
	}
}
