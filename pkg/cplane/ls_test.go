package cplane

import (
	"context"
	"encoding/binary"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/cplane/native"
)

func lsPolicy() *v1.CplaneInputPolicy {
	return &v1.CplaneInputPolicy{Version: 1, MaxPaths: 16384, MaxBatchEvents: 16, Contexts: []*v1.CplaneInputContext{{
		Name: "area", Grants: []*v1.CplaneInputGrant{{Families: []string{"ls"}, Peers: []string{"192.0.2.1"}}},
	}}}
}

func TestLSInputPolicy(t *testing.T) {
	t.Run("unfiltered observer", func(t *testing.T) {
		// The fake source ignores subscriptions. A stale live callback
		// can also resolve a successor that did not ask for LS.
		src := newFakeSource()
		src.rib = []bgp.RouteEvent{lsEvent(1, 0, 0)}
		core, logs := observer.New(zapcore.InfoLevel)
		m, err := NewManager(ManagerConfig{AllowNative: true, Source: src, Headend: newFakeHeadendOps(), Logger: zap.New(core)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { m.Close(context.Background()) })
		reg := Registration{Name: native.BGPObserver, Backend: BackendNative}
		if err := m.Register(context.Background(), reg); err != nil {
			t.Fatal(err)
		}
		waitDelivered(t, m, reg.Name)
		if !src.emit(reg.Name, lsEvent(1, 0, 0)) {
			t.Fatal("no subscriber")
		}
		if err := m.snapshotFor(reg.Name); err != nil {
			t.Fatal(err)
		}
		waitDelivered(t, m, reg.Name)
		st, _ := m.StatsFor(reg.Name)
		if logs.FilterMessageSnippet("BGP family=").Len() != 0 || st.Quarantined != 0 {
			t.Fatalf("LS reached raw observer: %+v", logs.All())
		}
	})

	reg := Registration{Families: []bgp.Family{bgp.FamilyLS}}
	if err := checkDeliveredFamilies(&reg); err == nil {
		t.Fatal("unfiltered LS input")
	}
	reg.Input = &v1.CplaneInputPolicy{Version: 1}
	if err := checkDeliveredFamilies(&reg); err == nil {
		t.Fatal("missing grant")
	}
	reg.Families = nil
	if reg.subscribedFamilies() != nil {
		t.Fatal("expanded unrelated wildcard")
	}
	reg.Input = lsPolicy()
	if !slices.Contains(reg.subscribedFamilies(), bgp.FamilyLS) {
		t.Fatal("grant did not subscribe to ls")
	}
	for _, edit := range []func(*v1.CplaneInputGrant){
		func(g *v1.CplaneInputGrant) { g.Peers = nil },
		func(g *v1.CplaneInputGrant) { g.Prefixes = []string{"192.0.2.0/24"} },
		func(g *v1.CplaneInputGrant) { g.RouteTargets = []string{"65000:1"} },
	} {
		p := lsPolicy()
		edit(p.Contexts[0].Grants[0])
		if _, err := parseInputPolicy(p, nil); err == nil {
			t.Fatalf("accepted %v", p)
		}
	}
	if _, err := parseInputPolicy(lsPolicy(), []bgp.Family{bgp.FamilyEVPN}); err == nil {
		t.Fatal("ls outside subscription")
	}
}

func lsEvent(from, to int, metric byte) bgp.RouteEvent {
	raw := []byte{0, 1, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0}
	node := func(role byte, id int) {
		raw = append(raw, 1, role, 0, 8, 2, 3, 0, 4)
		raw = binary.BigEndian.AppendUint32(raw, 0x0a000000+uint32(id))
	}
	node(0, from)
	p := &bgp.EncodedBGPPath{Codec: bgp.BGPPathCodec, AFI: 16388, SAFI: 71}
	if to != 0 {
		raw[1] = 2
		node(1, to)
		p.Attributes = [][]byte{{0x80, 29, 6, 4, 71, 0, 2, 0, metric}}
	}
	binary.BigEndian.PutUint16(raw[2:], uint16(len(raw)-4))
	p.NLRI, p.RouteKey = raw, raw
	return bgp.RouteEvent{Family: bgp.FamilyLS, Source: bgp.PathSource{Peer: netip.MustParseAddr("192.0.2.1")}, BGPPath: p}
}

func lsManager(t testing.TB, backend string, rib []bgp.RouteEvent) (*Manager, *fakeSource, *observer.ObservedLogs, *plugin) {
	t.Helper()
	src := newFakeSource()
	src.rib = rib
	core, logs := observer.New(zapcore.InfoLevel)
	m, err := NewManager(ManagerConfig{AllowNative: true, Source: src, Headend: newFakeHeadendOps(), Logger: zap.New(core)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close(context.Background()) })
	reg := Registration{Name: native.SRPCE, Backend: backend, Config: []byte("0a000001\n"), Input: lsPolicy(), Families: []bgp.Family{bgp.FamilyLS}}
	if backend == BackendWASM {
		reg.Module, err = os.ReadFile("../../out/cplane-srpce.wasm")
		if err != nil {
			if os.Getenv("VINBERO_CPLANE_PARITY") == "1" {
				t.Fatal(err)
			}
			t.Skip("make cplane-srpce")
		}
	}
	if err := m.Register(context.Background(), reg); err != nil {
		t.Fatal(err)
	}
	waitDelivered(t, m, reg.Name)
	m.mu.Lock()
	p := m.plugins[reg.Name]
	m.mu.Unlock()
	return m, src, logs, p
}

func TestLSBackendReplay(t *testing.T) {
	for _, backend := range []string{BackendNative, BackendWASM} {
		t.Run(backend, func(t *testing.T) {
			excluded := lsEvent(1, 3, 1)
			excluded.Source.Peer = netip.MustParseAddr("192.0.2.2")
			m, src, logs, p := lsManager(t, backend, []bgp.RouteEvent{
				lsEvent(1, 0, 0), lsEvent(2, 0, 0), lsEvent(3, 0, 0),
				lsEvent(1, 2, 2), lsEvent(2, 3, 3), lsEvent(1, 3, 9), excluded,
			})
			check := func(want string) {
				t.Helper()
				lines := logs.FilterMessageSnippet("srpce nodes=").All()
				if len(lines) != 1 || !strings.Contains(lines[0].Message, want) {
					t.Fatalf("want %q, got %+v", want, lines)
				}
				logs.TakeAll()
			}
			check("0a000003=5 via=0a000002")
			emit := func(ev bgp.RouteEvent) {
				t.Helper()
				if !src.emit(p.name, ev) {
					t.Fatal("no subscriber")
				}
				waitDelivered(t, m, p.name)
				if err := m.tick(p); err != nil {
					t.Fatal(err)
				}
			}
			wd := lsEvent(2, 3, 3)
			wd.IsWithdraw = true
			emit(wd)
			check("0a000003=9 via=0a000001")
			bad := lsEvent(1, 3, 1)
			bad.BGPPath.Attributes[0][6] = 9 // invalid length displaces the previous metric
			emit(bad)
			check("0a000003=unreachable")
			src.setRib(lsEvent(2, 0, 0))
			m.snapshot(p)
			waitDelivered(t, m, p.name)
			check("nodes=1 links=0 root=0a000001 absent")
			st, _ := m.StatsFor(p.name)
			if !st.InputReady || st.Restarts != 0 || st.Quarantined != 0 || st.OutputFailure != "" || st.HeadendEntries != 0 || st.AdvertisedRoutes != 0 {
				t.Fatalf("%+v", st)
			}
		})
	}
}

// BenchmarkLSReplay runs after compilation and configuration. Count the
// manager's ordinary snapshot, policy checks, guest delivery and SPF together.
func BenchmarkLSReplay(b *testing.B) {
	m, src, logs, p := lsManager(b, BackendWASM, nil)
	var rib []bgp.RouteEvent
	for i := 1; i <= 1000; i++ {
		rib = append(rib, lsEvent(i, 0, 0))
		for j := 0; j < 7; j++ {
			rib = append(rib, lsEvent(i, (i+j)%1000+1, byte(j+1)))
		}
	}
	src.setRib(rib...)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		m.snapshot(p)
		if !m.WaitIdle(p.name, time.Minute) {
			b.Fatal("replay did not finish")
		}
	}
	b.StopTimer()
	st, _ := m.StatsFor(p.name)
	if !st.InputReady || st.Restarts != 0 || st.Quarantined != 0 || logs.FilterMessageSnippet("nodes=1000 links=7000").Len() != b.N {
		b.Fatalf("incomplete replay: %+v", st)
	}
	b.ReportMetric(float64(st.MemoryPeakPages)*65536, "bytes-linear")
}

func TestLSZonedPeer(t *testing.T) {
	p := lsPolicy()
	p.Contexts[0].Grants[0].Peers = []string{"fe80::2%eth0", "192.0.2.1"}
	policy, err := parseInputPolicy(p, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, addr := range []string{"fe80::2%eth0", "fe80::2%eth1", "fe80::2", "192.0.2.1", "192.0.2.2"} {
		ev := lsEvent(1, 0, 0)
		ev.Source.Peer = netip.MustParseAddr(addr)
		ctx, err := policy.memberships(EncodeRouteEvent(ev))
		want := addr == "fe80::2%eth0" || addr == "192.0.2.1"
		if err != nil || (len(ctx) > 0) != want {
			t.Errorf("%s: got %v, %v", addr, ctx, err)
		}
	}
}
