package vinbero

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/apply"
	"github.com/takehaya/vinbero/pkg/bgp/export"
	"github.com/takehaya/vinbero/pkg/bgp/gobgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/config"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/netlinkwatch"
	"github.com/takehaya/vinbero/pkg/vrf"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"
)

// Each PE has its own maps, veth pair and bridge. Pass the actual exports
// to the other applier, controlling only when the routes arrive.
type segmentPE struct {
	main       *ebpf.Program
	fdb        *ebpf.Map
	lastKind   atomic.Uint32
	unicastSID netip.Addr
	source     netip.Addr
	nextHop    netip.Addr
	returnAds
	ops        *bpf.MapOperations
	a          *apply.Applier
	ex         *export.EVPNExporter
	host, port uint32
	secondHost uint32
	probeID    byte
	updates    chan bgp.RouteEvent
	events     atomic.Int32
	*bpf.FdbEventReader
}

func (p *segmentPE) Read() (bpf.FdbEvent, error) {
	ev, err := p.FdbEventReader.Read()
	if err == nil && ev.MAC.String() == p.mac {
		p.lastKind.Store(uint32(ev.Kind))
		p.events.Add(1)
	}
	return ev, err
}

func (p *segmentPE) PushEVPNMac(_ context.Context, r bgp.EVPNRoute) error {
	if r.MAC == "" || r.MAC == p.mac {
		p.updates <- bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: &r}
	}
	return nil
}
func (p *segmentPE) PushEVPNEthernetSegment(ctx context.Context, r bgp.EVPNRoute) error {
	return p.PushEVPNMac(ctx, r)
}
func (p *segmentPE) PushEVPNEthernetAD(ctx context.Context, r bgp.EVPNRoute) error {
	return p.PushEVPNMac(ctx, r)
}
func (p *segmentPE) WithdrawEVPNMac(_ context.Context, k bgp.EVPNMACKey) error {
	if k.MAC == p.mac {
		r := &bgp.EVPNRoute{Type: bgp.EVPNRouteTypeMACIP, RD: k.RD, MAC: k.MAC}
		p.updates <- bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: r, IsWithdraw: true}
	}
	return nil
}
func (*segmentPE) WithdrawEVPNEthernetAD(context.Context, bgp.EVPNADKey) error      { return nil }
func (*segmentPE) WithdrawEVPNEthernetSegment(context.Context, bgp.EVPNESKey) error { return nil }

func newSegmentPE(t *testing.T, id int, mode string, mac net.HardwareAddr, automatic bool, wire export.EVPNAdvertiser) *segmentPE {
	t.Helper()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	port, host, bridge := fmt.Sprintf("ac%d", id), fmt.Sprintf("host%d", id), fmt.Sprintf("br%d", id)
	addVeth(t, port, host)
	ports := []string{port}
	if id == 1 {
		addVeth(t, "ac-move", "host-move")
		ports = append(ports, "ac-move")
	}
	l2 := config.L2Config{BumMode: mode}
	if mode == "live" {
		l2.BumMode = "tc"
	}
	if mode == "fallback" {
		l2.BumMode = "xdp"
		l2.DisableXDP("exercise tc fallback")
	}
	v := newKernelVinberoL2(t, filepath.Join(t.TempDir(), "state.json"), l2, ports...)
	t.Cleanup(func() { check(v.Close()) })
	if v.cfg.Setting.L2.EffectiveBumMode(100) != l2.EffectiveBumMode(100) {
		t.Fatal("unexpected BUM mode")
	}
	p := &segmentPE{main: v.obj.VinberoMain, fdb: v.obj.FdbMap, ops: v.GetMapOperations(), port: linkID(t, port).Ifindex, host: linkID(t, host).Ifindex, updates: make(chan bgp.RouteEvent, 32)}
	p.mac = mac.String()
	br, err := v.GetResourceManager().CreateBridge(bridge, 100, ports, "evi-100")
	check(err)
	// RT4 names the encapsulation source. RT1 and RT2 use a reachable
	// loopback outside the locator prefix.
	p.source = netip.MustParseAddr(fmt.Sprintf("fd00:%d:1::", id))
	p.nextHop = netip.MustParseAddr(fmt.Sprintf("2001:db8::%x", id))
	if id != 3 {
		es := &bpf.EsiEntry{LocalAttached: 1, RedundancyMode: uint8(v1.EsiRedundancyMode_ESI_REDUNDANCY_MODE_ALL_ACTIVE), LocalPeSrcAddr: p.source.As16()}
		es.SetAutoESIRoutes(automatic)
		check(p.ops.CreateEsi(esi1, es))
		check(v.L2Circuits().Create(circuitOn(linkID(t, port), 0, 100, esi1)))
	}
	locs := locator.NewManager()
	check(locs.Add(&locator.Locator{Name: "LOC1", Prefix: netip.MustParsePrefix(fmt.Sprintf("fd00:%d:1::/48", id)),
		BlockLen: 32, NodeLen: 16, FunctionLen: 16, ArgumentLen: 64, Behavior: locator.BehaviorClassic, FunctionAutoStart: 16, FunctionAutoEnd: 0xfffe}))
	vm := vrfbgp.NewManager()
	_, err = vm.VRF().SetBridge("evi-100", vrf.Bridge{Name: bridge, BdID: 100, Ifindex: br})
	check(err)
	b := vrfbgp.Binding{VRFName: "evi-100", VRFID: 1, VRFSaved: true, RD: fmt.Sprintf("65000:%d", id), DefaultLocator: "LOC1",
		Families: map[bgp.Family]vrfbgp.FamilyPolicy{bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:100", Direction: vrfbgp.DirectionBoth}}}}}
	check(vm.Bind(b))
	p.a = apply.NewApplier(p.ops, locs, vm, returnFib{}, "LOC1", 65000, zap.NewNop())
	t.Cleanup(func() { p.a.Close() })
	if id == 3 { // The observer only imports.
		return p
	}
	if wire == nil {
		wire = p
	}
	p.ex = export.NewEVPNExporter(wire, p.ops, locs, p.nextHop.String(), zap.NewNop())
	p.ex.SetSourceLocator("LOC1")
	t.Cleanup(p.ex.Close)
	p.ex.SetMACMobility(p.a)
	p.ex.CircuitChanged(p.port, 0, 100, esi1, true)
	if id == 1 {
		ac := linkID(t, "ac-move")
		check(v.L2Circuits().Create(circuitOn(ac, 0, 100, [10]byte{})))
		p.ex.CircuitChanged(ac.Ifindex, 0, 100, [10]byte{}, true)
		p.secondHost = linkID(t, "host-move").Ifindex
	}
	check(p.ex.ConfigureES(esi1, fmt.Sprintf("65000:1%d", id), p.source.As16(), false, automatic))
	check(p.ex.EnableBD(b, 100, br))
	w := netlinkwatch.NewFDBWatcher(p.ops, zap.NewNop())
	w.SetXDPLearnedBDs(func(uint16) bool { return mode == "xdp" })
	w.RegisterBridge(int(br), 100)
	w.SetLocalMACClaimer(p.a)
	w.SetMACSink(p.ex)
	t.Cleanup(w.Stop)
	if id == 1 || mode == "live" {
		check(w.Start(context.Background()))
	} else {
		// A refresh of the bridge's remembered port gives no NEWNEIGH.
		// Deliver only ring events so the test fails without a held report.
		check(netlink.NeighSet(&netlink.Neigh{LinkIndex: int(p.port), Family: unix.AF_BRIDGE, Flags: netlink.NTF_MASTER, State: netlink.NUD_REACHABLE, HardwareAddr: mac}))
	}
	p.FdbEventReader, err = p.ops.NewFdbEventReader()
	check(err)
	check(w.StartXDPEvents(p))
	return p
}

var sharedMAC = net.HardwareAddr{2, 0, 0, 0, 15, 15}

func sharedFrame() []byte {
	frame := make([]byte, 64)
	copy(frame, []byte{255, 255, 255, 255, 255, 255})
	copy(frame[6:], sharedMAC)
	frame[12], frame[13] = 0x88, 0xb5
	return frame
}

func sendShared(t *testing.T, host uint32) {
	t.Helper()
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(fd) }()
	addr := &unix.SockaddrLinklayer{Ifindex: int(host), Halen: 6, Protocol: binary.NativeEndian.Uint16([]byte{0x88, 0xb5})}
	if err := unix.Sendto(fd, sharedFrame(), 0, addr); err != nil {
		t.Fatal(err)
	}
}

func (p *segmentPE) route(t *testing.T, withdrawn bool, esi [10]byte, seq uint32) bgp.RouteEvent {
	t.Helper()
	select {
	case ev := <-p.updates:
		r := ev.EVPN
		if ev.IsWithdraw != withdrawn || r.MAC != p.mac || !withdrawn && (r.ESI != esi || r.MobilitySeq != seq) {
			t.Fatalf("port %d: withdrawal=%t route=%+v", p.port, ev.IsWithdraw, r)
		}
		if !withdrawn {
			p.unicastSID = netip.MustParseAddr(r.SRv6SID)
			if r.RemoteSrc != p.source.String() || r.NextHop != p.nextHop.String() {
				t.Fatalf("RT2 source %s, next hop %s", r.RemoteSrc, r.NextHop)
			}
		}
		return ev
	case <-time.After(3 * time.Second):
		t.Fatalf("missing RT2 on port %d, events %d", p.port, p.events.Load())
	}
	return bgp.RouteEvent{}
}

func (p *segmentPE) row(t *testing.T, remote, static bool) *bpf.FdbEntry {
	t.Helper()
	e, err := p.ops.GetFdb(100, sharedMAC)
	if err != nil || (e.IsRemote != 0) != remote || (e.IsStatic != 0) != static || !remote && e.Oif != p.port {
		t.Fatalf("port %d: want remote=%t static=%t, got %+v (%v)", p.port, remote, static, e, err)
	}
	return e
}

// Apply the watcher's reconciliation callbacks in order for this host.
func (p *segmentPE) pass() {
	if p.ops.LocalFdbSeen(100, sharedMAC, 0) {
		p.ex.OnLocalMAC(100, sharedMAC, true)
	}
	p.ex.WithdrawGoneMACs()
	p.a.ReleaseGoneLocalMACs()
}

// Run a real reduced End.DT2U packet. A fresh source on the same packet
// path checks that the sender has a reverse entry and learning works.
func (p *segmentPE) cross(t *testing.T, from *segmentPE) {
	t.Helper()
	frame := make([]byte, 54+64)
	frame[12], frame[13], frame[14] = 0x86, 0xdd, 0x60
	binary.BigEndian.PutUint16(frame[18:20], 64)
	frame[20], frame[21] = 143, 64
	copy(frame[22:38], from.source.AsSlice())
	copy(frame[38:54], p.unicastSID.AsSlice())
	copy(frame[54:], sharedFrame())
	copy(frame[54:60], []byte{2, 0, 0, 0, 7, 1})
	p.probeID++
	probe := net.HardwareAddr{2, 0, 0, 0, 8, p.probeID}
	copy(frame[60:66], probe)
	if _, _, err := p.main.Test(frame); err != nil {
		t.Fatal(err)
	}
	if e, err := p.ops.GetFdb(100, probe); err != nil || e.IsRemote == 0 || e.IsStatic != 0 {
		t.Fatalf("no dynamic learn from %s: %+v %v", from.source, e, err)
	}
	copy(frame[60:66], sharedMAC)
	if _, _, err := p.main.Test(frame); err != nil {
		t.Fatal(err)
	}
}

func segmentPair(t *testing.T, mode string, autoB bool) (a, b *segmentPE) {
	t.Helper()
	withKernelNetns(t)
	a = newSegmentPE(t, 1, mode, sharedMAC, true, nil)
	b = newSegmentPE(t, 2, mode, sharedMAC, autoB, nil)
	for _, pair := range [][2]*segmentPE{{a, b}, {b, a}} {
		for len(pair[0].updates) > 0 {
			pair[1].a.Apply(<-pair[0].updates)
		}
	}
	return
}

func sharedPair(t *testing.T, mode string) (*segmentPE, *segmentPE) {
	t.Helper()
	a, b := segmentPair(t, mode, true)
	sendShared(t, a.host)
	b.a.Apply(a.route(t, false, esi1, 0))
	b.row(t, true, true)
	sendShared(t, b.host)
	a.a.Apply(b.route(t, false, esi1, 0))
	want := bpf.FdbEventTCHeld
	if mode == "xdp" {
		want = bpf.FdbEventRemoteHeld
	}
	if b.events.Load() != 1 || b.lastKind.Load() != uint32(want) {
		t.Fatalf("reports %d kind %d", b.events.Load(), b.lastKind.Load())
	}
	return a, b
}

func TestSharedHostReturnsKernel(t *testing.T) {
	for _, mode := range []string{"tc", "fallback", "xdp"} {
		t.Run(mode, func(t *testing.T) {
			a, b := sharedPair(t, mode)
			left, right := a.row(t, false, false), b.row(t, false, false)
			before := a.events.Load()
			check := func() {
				t.Helper()
				if *left != *a.row(t, false, false) || *right != *b.row(t, false, false) {
					t.Fatal("crossing refreshed a local entry")
				}
				if len(a.updates)+len(b.updates) != 0 || a.events.Load() != before || b.events.Load() != 1 {
					t.Fatal("crossing generated an event or route update")
				}
			}
			for range 3 {
				a.cross(t, b)
				check()
				b.cross(t, a)
				check()
				a.pass()
				b.pass()
				check()
				b.cross(t, a)
				b.pass()
				check()
			}
			// A sender outside the segment can teach the MAC immediately.
			if err := a.ops.DeleteEsiPeer(esi1, b.source.As16()); err != nil {
				t.Fatal(err)
			}
			a.cross(t, b)
			a.row(t, true, false)
			a.pass()
			a.route(t, true, esi1, 0)
			a.row(t, true, true)
		})
	}
}

// The host alternates links more slowly than the local hold. After the
// second crossing there is no further host frame to repair a withdrawal.
func TestSharedHostAlternatingKernel(t *testing.T) {
	for _, mode := range []string{"tc", "xdp"} {
		for _, order := range []string{"A-first", "B-first"} {
			t.Run(mode+"/"+order, func(t *testing.T) {
				a, b := sharedPair(t, mode)
				age := func(p *segmentPE) {
					e := p.row(t, false, false)
					e.LastSeen = bpf.CurrentKtimeNs() - uint64(31*time.Second)
					if err := p.fdb.Put(&bpf.FdbKey{BdId: 100, Mac: [6]byte(sharedMAC)}, e); err != nil {
						t.Fatal(err)
					}
				}
				age(a)
				a.cross(t, b)
				a.row(t, true, false)
				before := a.events.Load()
				sendShared(t, a.host)
				// Give the ring reader time to handle the return. Run both
				// passes even if no report arrived, to check the exports.
				for deadline := time.Now().Add(time.Second); time.Now().Before(deadline); {
					if a.ops.LocalFdbSeen(100, sharedMAC, 0) {
						break
					}
					time.Sleep(time.Millisecond)
				}
				age(b)
				b.cross(t, a)
				b.row(t, true, false)
				pass := func(p, other *segmentPE) bool {
					p.pass()
					advertised := true
					for len(p.updates) > 0 {
						event := <-p.updates
						advertised = !event.IsWithdraw
						other.a.Apply(event)
					}
					return advertised
				}
				first, second := a, b
				if order == "B-first" {
					first, second = b, a
				}
				one := pass(first, second)
				two := pass(second, first)
				if !one && !two {
					t.Fatal("both members withdrew the host")
				}
				a.row(t, false, false)
				if n := a.events.Load() - before; n != 1 {
					t.Fatalf("got %d reports on return, want one", n)
				}
			})
		}
	}
}

func TestSharedHostMoveKernel(t *testing.T) {
	for _, mode := range []string{"tc", "xdp"} {
		t.Run(mode, func(t *testing.T) {
			a, b := sharedPair(t, mode)
			sendShared(t, a.secondHost)
			b.a.Apply(a.route(t, false, [10]byte{}, 0))
			before := b.row(t, false, false)
			// Exercise both sides of the cutoff without sleeping for 30 s.
			age := func(d time.Duration) {
				before.LastSeen = bpf.CurrentKtimeNs() - uint64(d)
				if err := b.fdb.Put(&bpf.FdbKey{BdId: 100, Mac: [6]byte(sharedMAC)}, before); err != nil {
					t.Fatal(err)
				}
			}
			age(29 * time.Second)
			b.cross(t, a)
			if *before != *b.row(t, false, false) {
				t.Fatal("crossing changed recent learn")
			}
			age(30 * time.Second)
			b.cross(t, a)
			b.row(t, true, false)
			b.pass()
			b.route(t, true, esi1, 0)
			b.row(t, true, true)
		})
	}
}

// A plain port of a member gives ESI zero. The segment port still needs
// a live bridge learn for that move, and the move advances the sequence.
func TestSharedHostFromPlainKernel(t *testing.T) {
	a, b := segmentPair(t, "live", true)
	sendShared(t, a.secondHost)
	b.a.Apply(a.route(t, false, [10]byte{}, 0))
	b.row(t, true, true)
	sendShared(t, b.host)
	b.route(t, false, esi1, 1)
	b.row(t, false, false)
	if b.events.Load() != 0 {
		t.Fatal("tc reported a different ESI")
	}
}

// A sends an RT2 with B's ESI, but B has the option off. Keep the legacy
// return in both modes and let the first crossing frame replace a local row.
func TestSharedHostOptionOffKernel(t *testing.T) {
	for _, mode := range []string{"tc", "fallback", "xdp"} {
		t.Run(mode, func(t *testing.T) {
			a, b := segmentPair(t, mode, false)
			sendShared(t, a.host)
			b.a.Apply(a.route(t, false, esi1, 0))
			if e := b.row(t, true, true); e.Esi != esi1 {
				t.Fatalf("wrong ESI: %x", e.Esi)
			}
			sendShared(t, b.host)
			if mode == "xdp" {
				b.route(t, false, [10]byte{}, 1)
				if b.events.Load() != 1 || b.lastKind.Load() != uint32(bpf.FdbEventRemoteHeld) {
					t.Fatal("missing XDP report")
				}
			} else {
				time.Sleep(150 * time.Millisecond)
				b.row(t, true, true)
				if b.events.Load() != 0 || len(b.updates) != 0 {
					t.Fatal("tc reported a legacy segment")
				}
				// Supply the live bridge learn the ring-only fixture omits.
				if !b.a.ClaimLocalMAC(100, sharedMAC, func() bool {
					ok, err := b.ops.LearnFdb(100, sharedMAC, b.port, true)
					return ok && err == nil
				}) {
					t.Fatal("legacy claim")
				}
				b.ex.OnLocalMAC(100, sharedMAC, true)
				b.route(t, false, [10]byte{}, 1)
			}
			local := b.row(t, false, false)
			b.cross(t, a)
			remote := b.row(t, true, false)
			b.pass()
			b.route(t, true, esi1, 0)
			held := b.row(t, true, true)
			t.Logf("events=%d kind=%d RT2 zero/1 then withdrawal, local port=%t VID=%d remote=%d/%d held=%d/%d", b.events.Load(), b.lastKind.Load(), local.Oif == b.port, local.PeerIndex, remote.Oif, remote.PeerIndex, held.Oif, held.PeerIndex)
		})
	}
}

func sharedSpeaker(t *testing.T, n int) (*gobgp.Session, int) {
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

func sharedWait(t *testing.T, what string, ready func() bool) {
	t.Helper()
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); {
		if ready() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func (p *segmentPE) alias() (uint32, [2][16]byte) {
	var paths [2][16]byte
	f, err := p.ops.GetFdb(100, sharedMAC)
	if err != nil || f.IsRemote == 0 {
		return 0, paths
	}
	peer, err := p.ops.GetBdPeer(100, f.PeerIndex)
	if err != nil || peer.GroupId == 0 {
		return 0, paths
	}
	_, entries, err := p.ops.GetEcmpGroup(peer.GroupId)
	if err != nil || len(entries) != 2 || entries[0] == nil || entries[1] == nil {
		return 0, paths
	}
	for i, e := range entries {
		paths[i] = e.Segments[0]
	}
	return peer.GroupId, paths
}

// Use real sessions and appliers, including the receiving PE's alias group.
// Count updates too, since a withdrawal and an identical replacement would
// otherwise leave the same four routes on the observer.
func TestSharedHostMeshKernel(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root (netns, BPF load and XDP attach)")
	}
	var s [3]*gobgp.Session
	var port [3]int
	for i := range s {
		s[i], port[i] = sharedSpeaker(t, i+1)
	}
	withKernelNetns(t)
	var pe [3]*segmentPE
	var changes atomic.Int32
	var applied sync.Map
	for i := range s {
		p := newSegmentPE(t, i+1, "tc", sharedMAC, true, s[i].AsEVPNProducer(gobgp.ProducerExport))
		pe[i] = p
		stop, err := s[i].Subscribe(bgp.FamilyEVPN, func(ev bgp.RouteEvent) {
			if ev.EVPN == nil || ev.Source.IsLocal() {
				return
			}
			p.a.Apply(ev)
			if i == 2 && ev.EVPN.MAC == p.mac {
				changes.Add(1)
				key := ev.EVPN.NextHop + "/" + ev.EVPN.IPAddr
				if ev.IsWithdraw {
					applied.Delete(key)
				} else {
					applied.Store(key, true)
				}
			}
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(stop)
	}
	for i := range s {
		for j := range s {
			if i == j {
				continue
			}
			if err := s[i].AddPeer(t.Context(), bgp.PeerConfig{Neighbor: fmt.Sprintf("127.0.0.%d", j+1), LocalAddress: fmt.Sprintf("127.0.0.%d", i+1), PeerASN: 65000, PassiveSet: true, Passive: i < j, RemotePort: uint16(port[j]), Families: []bgp.Family{bgp.FamilyEVPN}, ConnectRetrySec: 1, HoldTimeSec: 90, KeepaliveSec: 30}); err != nil {
				t.Fatal(err)
			}
		}
	}
	a, b, obs := pe[0], pe[1], pe[2]
	ip := netip.MustParseAddr("10.0.0.1")
	for i, p := range pe[:2] {
		p.ex.SetBDIRB(100, &export.BDIRBExportConfig{Asymmetric: true})
		sharedWait(t, "RT4 membership", func() bool {
			members, err := p.ops.ListEsiPeers()
			return err == nil && len(members) == 1
		})
		sendShared(t, p.host)
		sharedWait(t, "local learn", func() bool { e, err := p.ops.GetFdb(100, sharedMAC); return err == nil && e.IsRemote == 0 })
		p.ex.OnLocalNeigh(100, sharedMAC, ip, true)
		if i == 0 {
			sharedWait(t, "remote RT2", func() bool { e, err := b.ops.GetFdb(100, sharedMAC); return err == nil && e.IsRemote != 0 })
		}
	}
	routes := func() bool {
		seen := map[string]bool{}
		err := s[2].ListRoutes(bgp.FamilyEVPN, func(ev bgp.RouteEvent) {
			r := ev.EVPN
			if r == nil || r.MAC != a.mac {
				return
			}
			if r.ESI != esi1 || r.MobilitySeq != 0 {
				t.Fatalf("unexpected RT2 %+v", r)
			}
			for _, p := range pe[:2] {
				if r.NextHop == p.nextHop.String() && (r.IPAddr == "" || r.IPAddr == ip.String()) {
					// ListRoutes can run ahead of the subscriber.
					key := r.NextHop + "/" + r.IPAddr
					if _, ok := applied.Load(key); ok {
						seen[key] = true
					}
					if r.IPAddr == "" {
						p.unicastSID = netip.MustParseAddr(r.SRv6SID)
					}
				}
			}
		})
		if err != nil {
			t.Fatal(err)
		}
		return len(seen) == 4
	}
	sharedWait(t, "four RT2s", routes)
	sharedWait(t, "observer alias group", func() bool { id, _ := obs.alias(); return id != 0 })
	id, paths := obs.alias()
	if paths[0] == paths[1] {
		t.Fatal("duplicate alias path")
	}
	before := changes.Load()
	for range 3 {
		a.cross(t, b)
		b.cross(t, a)
		a.row(t, false, false)
		b.row(t, false, false)
		a.pass()
		b.pass()
		time.Sleep(300 * time.Millisecond)
		if now, via := obs.alias(); now != id || via != paths || !routes() || changes.Load() != before {
			t.Fatalf("alias %d -> %d paths %x -> %x, updates %d -> %d", id, now, paths, via, before, changes.Load())
		}
	}
}
