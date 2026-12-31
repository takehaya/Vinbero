package export

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"runtime/metrics"
	"slices"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/google/uuid"
	gobgpapi "github.com/osrg/gobgp/v4/api"
	gobgpsrv "github.com/osrg/gobgp/v4/pkg/server"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/gobgp"
	"github.com/takehaya/vinbero/pkg/bpf"
)

type meshPE struct {
	n int
	s *gobgp.Session
	e *EVPNExporter
}

func meshMAC(i int) net.HardwareAddr {
	return net.HardwareAddr{2, 6, 0, byte(i >> 16), byte(i >> 8), byte(i)}
}

func (p *meshPE) configure(t *testing.T, auto bool) {
	t.Helper()
	if err := p.e.ConfigureES(adID, fmt.Sprintf("10.0.0.%d:7", p.n), netip.MustParseAddr(p.e.nextHop).As16(), false, auto); err != nil {
		t.Fatalf("PE%d ConfigureES(auto=%v): %v", p.n, auto, err)
	}
}

func (p *meshPE) learn(hosts int, added bool) {
	for h := range hosts {
		p.e.OnLocalMAC(100, meshMAC(h), added)
	}
}

// startMesh starts n PEs and one observer (index n). auto(i) says whether PE i
// (1-based) starts with the option.
func startMesh(t *testing.T, n, hosts, reflectors int, auto func(int) bool) ([]*meshPE, *gobgp.Session) {
	t.Helper()
	ctx := t.Context()
	total := n + 1
	ports := make([]int, total+1)
	sessions := make([]*gobgp.Session, total+1)
	pes := make([]*meshPE, n)
	for i := 1; i <= total; i++ {
		var s *gobgp.Session
		var err error
		for range 8 {
			ports[i] = sessionPort(t)
			s = gobgp.NewSession(zap.NewNop())
			if err = s.Start(ctx, bgp.GlobalConfig{LocalASN: 65000, RouterID: fmt.Sprintf("10.0.0.%d", i), ListenPort: int32(ports[i])}); err == nil {
				break
			}
		}
		if err != nil {
			t.Fatal(err)
		}
		sessions[i] = s
		t.Cleanup(func() { _ = s.Stop(context.Background()) })
		if i > n {
			continue
		}
		pe := &meshPE{n: i, s: s}
		e, _, _ := newADExporter(t)
		ops := e.sidOps.(*fdbEntrySidOps)
		for h := range hosts {
			ops.entries[meshMAC(h).String()] = &bpf.FdbEntry{Oif: 7, PeerIndex: 10}
		}
		e.evpn = s.AsEVPNProducer(gobgp.ProducerExport)
		e.nextHop = fmt.Sprintf("2001:db8::%d", i)
		e.CircuitChanged(7, 10, 100, adID, true)
		pe.e = e
		pe.configure(t, auto(i))
		b := evpnTestBinding()
		b.RD = fmt.Sprintf("10.0.0.%d:100", i)
		if err := e.EnableBD(b, 100, 10); err != nil {
			t.Fatal(err)
		}
		pes[i-1] = pe
	}
	expected := total - 1
	if reflectors > 0 {
		expected = reflectors
		for rr := range reflectors {
			startReflector(t, sessions[1:], ports[1:], rr)
		}
	}
	for i := 1; i <= total && reflectors == 0; i++ {
		for j := 1; j <= total; j++ {
			if i == j {
				continue
			}
			cfg := bgp.PeerConfig{Neighbor: fmt.Sprintf("127.0.1.%d", j), LocalAddress: fmt.Sprintf("127.0.1.%d", i), PeerASN: 65000,
				Families: []bgp.Family{bgp.FamilyEVPN}, HoldTimeSec: 90, KeepaliveSec: 30, ConnectRetrySec: 1}
			if j < i {
				cfg.RemotePort = uint16(ports[j])
			} else {
				cfg.Passive, cfg.PassiveSet = true, true
			}
			if err := sessions[i].AddPeer(ctx, cfg); err != nil {
				t.Fatal(err)
			}
		}
	}
	until := time.Now().Add(60 * time.Second)
	for i := 1; i <= total; i++ {
		for {
			peers, err := sessions[i].Peers(ctx)
			up := 0
			for _, p := range peers {
				if p.SessionState == "established" {
					up++
				}
			}
			if err == nil && up == expected {
				break
			}
			if time.Now().After(until) {
				t.Fatalf("speaker %d: %d of %d sessions established", i, up, expected)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	return pes, sessions[total]
}

func startReflector(t *testing.T, sessions []*gobgp.Session, ports []int, n int) {
	t.Helper()
	ctx := t.Context()
	rr := gobgpsrv.NewBgpServer()
	go rr.Serve()
	t.Cleanup(rr.Stop)
	addr := fmt.Sprintf("127.0.2.%d", n+1)
	if err := rr.StartBgp(ctx, &gobgpapi.StartBgpRequest{Global: &gobgpapi.Global{Asn: 65000, RouterId: addr, ListenPort: -1}}); err != nil {
		t.Fatal(err)
	}
	for j, s := range sessions {
		if err := s.AddPeer(ctx, bgp.PeerConfig{Neighbor: addr, PeerASN: 65000, Passive: true, PassiveSet: true, Families: []bgp.Family{bgp.FamilyEVPN}, HoldTimeSec: 90, KeepaliveSec: 30}); err != nil {
			t.Fatal(err)
		}
		dst := fmt.Sprintf("127.0.1.%d", j+1)
		if err := rr.AddPeer(ctx, &gobgpapi.AddPeerRequest{Peer: &gobgpapi.Peer{
			Conf:           &gobgpapi.PeerConf{NeighborAddress: dst, PeerAsn: 65000},
			Transport:      &gobgpapi.Transport{RemoteAddress: dst, RemotePort: uint32(ports[j]), LocalAddress: addr},
			RouteReflector: &gobgpapi.RouteReflector{RouteReflectorClient: true, RouteReflectorClusterId: addr},
			Timers:         &gobgpapi.Timers{Config: &gobgpapi.TimersConfig{ConnectRetry: 1}},
			AfiSafis:       []*gobgpapi.AfiSafi{{Config: &gobgpapi.AfiSafiConfig{Family: &gobgpapi.Family{Afi: gobgpapi.Family_AFI_L2VPN, Safi: gobgpapi.Family_SAFI_EVPN}}}},
		}}); err != nil {
			t.Fatal(err)
		}
	}
}

type meshPath struct {
	rd, mac string
	esi     esiID
}

func meshRoutes(t *testing.T, s *gobgp.Session) map[meshPath]uint32 {
	t.Helper()
	routes := map[meshPath]uint32{}
	if err := s.ListRoutes(bgp.FamilyEVPN, func(ev bgp.RouteEvent) {
		if r := ev.EVPN; r != nil && r.Type == bgp.EVPNRouteTypeMACIP {
			routes[meshPath{r.RD, r.MAC, r.ESI}] = r.MobilitySeq
		}
	}); err != nil {
		t.Fatal(err)
	}
	return routes
}

func meshWait(t *testing.T, obs *gobgp.Session, ready func(map[meshPath]uint32) bool) {
	t.Helper()
	end := time.Now().Add(90 * time.Second)
	for {
		routes := meshRoutes(t, obs)
		if ready(routes) {
			return
		}
		if time.Now().After(end) {
			t.Fatalf("observer did not converge, %d paths", len(routes))
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// Assert the actual remote routes, and that another pass makes no installs.
func meshConverged(t *testing.T, obs *gobgp.Session, pes []*meshPE, hosts int, esi esiID) {
	t.Helper()
	want := make(map[meshPath]bool)
	for _, p := range pes {
		for i := range hosts {
			want[meshPath{fmt.Sprintf("10.0.0.%d:100", p.n), meshMAC(i).String(), esi}] = true
		}
	}
	meshWait(t, obs, func(routes map[meshPath]uint32) bool {
		for _, p := range pes {
			p.e.repairMACs(t.Context())
		}
		if len(routes) != len(want) {
			return false
		}
		for k := range routes {
			if !want[k] {
				return false
			}
		}
		return true
	})
	for _, p := range pes {
		_, keys := p.e.repairKeys(100)
		if len(keys) != hosts {
			t.Fatalf("PE%d has %d claims, want %d", p.n, len(keys), hosts)
		}
		r := p.e.evpn.(macRepairer)
		ids := make([]uuid.UUID, len(keys))
		for i, k := range keys {
			ids[i], _ = r.MACPublication(k.key, esi)
		}
		p.e.repairMACs(t.Context())
		for i, k := range keys {
			if id, ok := r.MACPublication(k.key, esi); !ok || id != ids[i] {
				t.Fatalf("PE%d churn on %v", p.n, k.key)
			}
		}
	}
}

func TestAutoESIFirstOptInLeaves(t *testing.T) {
	for _, rr := range []int{0, 1, 2} {
		t.Run(fmt.Sprintf("reflectors%d", rr), func(t *testing.T) {
			const hosts = 200
			pes, obs := startMesh(t, 3, hosts, rr, func(i int) bool { return i == 1 })
			for _, p := range pes[1:] {
				p.learn(hosts, true)
			}
			meshConverged(t, obs, pes[1:], hosts, esiID{})
			a := pes[0]
			a.e.SetMACMobility(takeoverSeq{})
			a.learn(hosts, true)
			meshConverged(t, obs, pes[:1], hosts, adID)
			for _, p := range pes[1:] {
				p.e.repairMACs(t.Context())
				_, keys := p.e.repairKeys(100)
				for _, k := range keys {
					if id, ok := p.e.evpn.(macRepairer).MACPublication(k.key, esiID{}); id == uuid.Nil || ok {
						t.Fatal("restored across live conflict")
					}
				}
			}
			a.e.CircuitPortChanged(7, false)
			meshConverged(t, obs, pes[1:], hosts, esiID{})
		})
	}
}

func TestAutoESIRollingMesh(t *testing.T) {
	for _, tc := range []struct {
		n, hosts int
		race     bool
	}{{5, 500, false}, {3, 2000, true}} {
		t.Run(fmt.Sprintf("%dx%d", tc.n, tc.hosts), func(t *testing.T) {
			if testing.Short() {
				t.Skip("large loopback mesh")
			}
			pes, obs := startMesh(t, tc.n, tc.hosts, 0, func(int) bool { return false })
			for _, p := range pes {
				p.learn(tc.hosts, true)
			}
			meshConverged(t, obs, pes, tc.hosts, esiID{})
			for _, on := range []bool{true, false} {
				var wg sync.WaitGroup
				for _, p := range pes {
					if tc.race {
						wg.Go(func() { p.configure(t, on) })
					} else {
						p.configure(t, on)
					}
				}
				wg.Wait()
				var esi esiID
				if on {
					esi = adID
				}
				meshConverged(t, obs, pes, tc.hosts, esi)
			}
		})
	}
}

// Include the BGP server, peer and observer in process-wide cost samples.
// A concurrent Peers call samples control-plane latency during the pass.
func measureRepair(t *testing.T, p *meshPE, phase string, passes int) {
	t.Helper()
	snapshot := func() (time.Duration, runtime.MemStats, float64) {
		var r syscall.Rusage
		if err := syscall.Getrusage(syscall.RUSAGE_SELF, &r); err != nil {
			t.Fatal(err)
		}
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		samples := []metrics.Sample{{Name: "/sync/mutex/wait/total:seconds"}}
		metrics.Read(samples)
		return time.Duration(r.Utime.Nano() + r.Stime.Nano()), m, samples[0].Value.Float64()
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan []time.Duration, 1)
	cpu, mem, wait := snapshot()
	start := time.Now()
	go func() {
		var latencies []time.Duration
		for ctx.Err() == nil {
			before := time.Now()
			if _, err := p.s.Peers(t.Context()); err != nil {
				t.Error(err)
				break
			}
			latencies = append(latencies, time.Since(before))
			time.Sleep(time.Millisecond)
		}
		done <- latencies
	}()
	var buf repairBuffer
	for range passes {
		p.e.repairPass(t.Context(), &buf)
	}
	elapsed := time.Since(start)
	cancel()
	latencies := <-done
	after, end, waitEnd := snapshot()
	slices.Sort(latencies)
	if len(latencies) == 0 {
		t.Fatal("no concurrent Peers sample")
	}
	t.Logf("%s %d passes wall=%v cpu=%v alloc=%d bytes=%d mutex=%v Peers n=%d p95=%v max=%v", phase, passes, elapsed, after-cpu, end.Mallocs-mem.Mallocs, end.TotalAlloc-mem.TotalAlloc, time.Duration((waitEnd-wait)*1e9), len(latencies), latencies[len(latencies)*95/100], latencies[len(latencies)-1])
}

func TestAutoESIBacklog(t *testing.T) {
	if testing.Short() {
		t.Skip("5000 real MAC paths")
	}
	const hosts = 5000
	pes, obs := startMesh(t, 2, hosts, 0, func(i int) bool { return i == 1 })
	a, b := pes[0], pes[1]
	a.e.SetMACMobility(takeoverSeq{})
	b.learn(hosts, true)
	meshConverged(t, obs, pes[1:], hosts, esiID{})
	a.learn(hosts, true)
	meshConverged(t, obs, pes[:1], hosts, adID)
	measureRepair(t, b, "blocked", 3)
	if n := len(meshRoutes(t, a.s)); n != 0 {
		t.Fatalf("restored %d blocked paths", n)
	}
	a.e.CircuitPortChanged(7, false)
	meshWait(t, b.s, func(paths map[meshPath]uint32) bool { return len(paths) == 0 })
	measureRepair(t, b, "recovery", 1)
	if _, keys := b.e.repairKeys(100); len(keys) != hosts {
		t.Fatal("lost keys")
	} else {
		for _, k := range keys {
			if _, live := b.e.evpn.(macRepairer).MACPublication(k.key, esiID{}); !live {
				t.Fatalf("missed %v", k.key)
			}
		}
	}
	meshConverged(t, obs, pes[1:], hosts, esiID{})
	measureRepair(t, b, "healthy", 5)
}

func (e *EVPNExporter) repairMACs(ctx context.Context) {
	e.repairPass(ctx, &repairBuffer{})
}
func (e *EVPNExporter) repairKeys(bd uint16) (*bdState, []repairKey) {
	return e.snapshotRepairKeys(bd, nil)
}

// The zero-ESI survivor needs repair even before opt-in. The healthy pass
// must reuse the same snapshot without per-MAC formatting or FDB reads.
func TestAutoESIOptionOffCost(t *testing.T) {
	if testing.Short() {
		t.Skip("real MAC paths")
	}
	for _, hosts := range []int{5000, 20000} {
		t.Run(fmt.Sprint(hosts), func(t *testing.T) {
			pes, obs := startMesh(t, 1, hosts, 0, func(int) bool { return false })
			p := pes[0]
			p.learn(hosts, true)
			meshWait(t, obs, func(r map[meshPath]uint32) bool { return len(r) == hosts })
			var buf repairBuffer
			run := func(phase string, passes int) {
				p.e.repairPass(t.Context(), &buf)
				runtime.GC()
				var before, after runtime.MemStats
				runtime.ReadMemStats(&before)
				start := time.Now()
				for range passes {
					p.e.repairPass(t.Context(), &buf)
				}
				elapsed := time.Since(start)
				runtime.ReadMemStats(&after)
				t.Logf("%s per pass %v, %d allocations, %d bytes", phase, elapsed/time.Duration(passes), (after.Mallocs-before.Mallocs)/uint64(passes), (after.TotalAlloc-before.TotalAlloc)/uint64(passes))
			}
			run("attached", 10)
			if cap(buf.keys) < hosts {
				t.Fatal("lost reusable buffer")
			}
			measureRepair(t, p, "attached plus Peers", 10)
			p.e.CircuitChanged(7, 10, 100, esiID{}, true)
			run("detached", 1000)
			if buf.keys != nil || len(meshRoutes(t, obs)) != hosts {
				t.Fatal("retained keys or changed routes")
			}
		})
	}
}
