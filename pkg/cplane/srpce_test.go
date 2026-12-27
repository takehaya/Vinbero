package cplane

import (
	"context"
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/cplane/native"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
)

func pceIP(id int, sid bool) netip.Addr {
	a := netip.MustParseAddr("2001:db8::").As16()
	if sid {
		a[0] = 0xfd
	}
	binary.BigEndian.PutUint32(a[12:], uint32(id))
	return netip.AddrFrom16(a)
}

func pceAdvertisement(id int, sid bool) bgp.RouteEvent {
	ev := lsEvent(id, 0, 0)
	p := ev.BGPPath
	raw := p.NLRI
	if sid {
		raw[1] = 6
		raw = append(raw, 2, 6, 0, 16)
		p.Attributes = [][]byte{{0x80, 29, 8, 4, 226, 0, 4, 0, 1, 0, 0}}
	} else {
		raw[1] = 4
		raw = append(raw, 1, 9, 0, 17, 128)
	}
	raw = append(raw, pceIP(id, sid).AsSlice()...)
	binary.BigEndian.PutUint16(raw[2:], uint16(len(raw)-4))
	p.NLRI, p.RouteKey = raw, raw
	return ev
}

func pceManager(t testing.TB, backend string, first, count int) (*Manager, *fakeSource, *testPolicyWriter, Registration) {
	t.Helper()
	src := newFakeSource()
	w := &testPolicyWriter{live: make(map[bgp.SRPolicyKey]netip.Addr)}
	m, err := NewManager(ManagerConfig{Logger: zaptest.NewLogger(t, zaptest.Level(zap.WarnLevel)), AllowNative: true, Source: src, Claims: newFakeClaims(), Headend: newFakeHeadendOps(), SRPolicies: w})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close(context.Background()) })
	var intents []string
	for i := first; i < first+count; i++ {
		intents = append(intents, fmt.Sprintf(`{"color":100,"endpoint":"%s","metric":"igp","exclude":["3"],"preference":90}`, pceIP(i, false)))
	}
	reg := Registration{Name: native.SRPCE, Backend: backend, Input: lsPolicy(), Families: []bgp.Family{bgp.FamilyLS},
		Config:       []byte(`{"root":"0a000001","intents":[` + strings.Join(intents, ",") + `]}`),
		Capabilities: wasm.Capabilities{wasm.CapSRPolicy: {}},
		Scope:        Scope{SRPolicyColors: []string{"100"}, SRPolicyEndpoints: []string{"2001:db8::/64"}}}
	if backend == BackendWASM {
		reg.Module, err = os.ReadFile("../../out/cplane-srpce-policies.wasm")
		if err != nil {
			if os.Getenv("VINBERO_CPLANE_PARITY") == "1" {
				t.Fatal(err)
			}
			t.Skip("make cplane-srpce")
		}
	}
	return m, src, w, reg
}

func pceExcluded(metric byte) bgp.RouteEvent {
	ev := lsEvent(1, 3, metric)
	a := ev.BGPPath.Attributes[0]
	a[2] += 8
	ev.BGPPath.Attributes[0] = append(a, 4, 64, 0, 4, 0, 0, 0, 8)
	return ev
}

func TestSRPCEPolicies(t *testing.T) {
	for _, backend := range []string{BackendNative, BackendWASM} {
		t.Run(backend, func(t *testing.T) {
			for _, loss := range []v1.CplaneInputLoss{v1.CplaneInputLoss_CPLANE_INPUT_LOSS_UNSPECIFIED, v1.CplaneInputLoss_CPLANE_INPUT_LOSS_REMOVE} {
				t.Run(loss.String(), func(t *testing.T) {
					testPolicyLoss(t, backend, loss)
				})
			}
		})
	}
}

func testPolicyLoss(t *testing.T, backend string, loss v1.CplaneInputLoss) {
	m, src, w, r := pceManager(t, backend, 3, 1)
	rib := []bgp.RouteEvent{
		lsEvent(1, 0, 0), lsEvent(2, 0, 0), lsEvent(3, 0, 0),
		lsEvent(1, 2, 2), lsEvent(2, 3, 2), pceExcluded(1),
		pceAdvertisement(3, false), pceAdvertisement(2, true), pceAdvertisement(3, true),
	}
	src.setRib(rib...)

	r.Input.OnInputLoss = loss
	policyRegister(t, m, r)
	m.mu.Lock()
	p := m.plugins[r.Name]
	m.mu.Unlock()
	tick := func() {
		t.Helper()
		waitDelivered(t, m, r.Name)
		if err := m.tick(p); err != nil {
			t.Fatal(err)
		}
	}
	check := func(want ...netip.Addr) {
		t.Helper()
		w.check(t, 1, want[0].String())
		m.applyMu.Lock()
		defer m.applyMu.Unlock()
		installed := p.ops.policyState().installed
		if len(installed) != 1 {
			t.Fatalf("installed %v", installed)
		}
		for _, c := range installed {
			if c.Color != 100 || c.Preference != 90 || c.Endpoint != pceIP(3, false) || !slices.Equal(c.Segments, want) {
				t.Fatalf("candidate %+v, want segments %v", c, want)
			}
		}
	}
	// Exercise repeated loss and recovery without recompiling WASM.
	for round := range 50 {
		if round != 0 {
			src.setRib(rib...)
			m.snapshot(p)
			waitDelivered(t, m, r.Name)
		}
		// The direct link is excluded. Until it costs more than the
		// detour, the path needs an explicit waypoint at router 2.
		check(pceIP(2, true), pceIP(3, true))
		if !src.emit(r.Name, pceExcluded(5)) {
			t.Fatal("no subscriber")
		}
		tick()
		check(pceIP(3, true))
		// Losing the only peer withdraws every NLRI in its Adj-RIB-In.
		src.setRib()
		for _, ev := range rib {
			ev.IsWithdraw = true
			if !src.emit(r.Name, ev) {
				t.Fatal("no subscriber")
			}
		}
		tick()
		w.check(t, 0, "")
		st, _ := m.StatsFor(r.Name)
		if !st.InputReady || st.Restarts != 0 || st.Quarantined != 0 || st.OutputFailure != "" {
			t.Fatalf("%+v", st)
		}
	}
}

// Time the dirty tick, excluding compilation, initial replay and event delivery.
func BenchmarkSRPCETick(b *testing.B) {
	for _, backend := range []string{BackendNative, BackendWASM} {
		b.Run(backend, func(b *testing.B) {
			m, src, w, r := pceManager(b, backend, 951, 50)
			var rib []bgp.RouteEvent
			for i := 1; i <= 1000; i++ {
				rib = append(rib, lsEvent(i, 0, 0), pceAdvertisement(i, true), pceAdvertisement(i, false))
				for j := 1; j <= 4; j++ {
					rib = append(rib, lsEvent(i, (i+j-1)%1000+1, byte(j*j)))
				}
			}
			src.setRib(rib...)
			if err := m.Register(context.Background(), r); err != nil {
				b.Fatal(err)
			}
			waitDelivered(b, m, r.Name)
			m.mu.Lock()
			p := m.plugins[r.Name]
			m.mu.Unlock()
			st, _ := m.StatsFor(r.Name)
			if !st.InputReady || st.Restarts != 0 || st.Quarantined != 0 || st.OutputFailure != "" {
				b.Fatalf("replay: %+v", st)
			}
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				b.StopTimer()
				if !src.emit(r.Name, lsEvent(1, 2, byte(1+i%2))) {
					b.Fatal("no subscriber")
				}
				waitDelivered(b, m, r.Name)
				b.StartTimer()
				if err := m.tick(p); err != nil {
					b.Fatal(err)
				}
			}
			b.StopTimer()
			w.mu.Lock()
			defer w.mu.Unlock()
			if len(w.live) != 50 {
				b.Fatalf("got %d candidates, calls %d", len(w.live), w.calls)
			}
		})
	}
}
