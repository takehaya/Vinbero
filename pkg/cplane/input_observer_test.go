package cplane

import (
	"context"
	"fmt"
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/demux"
)

func registerInputObserver(t testing.TB, src EventSource) {
	t.Helper()
	f := newServiceFake()
	m, err := NewManager(ManagerConfig{
		AllowNative: true, Source: src, Headend: f, ForwardingMaps: f,
		ResolveInputTarget: func(bgp.RouteEvent) (string, uint16, bool) { return "", 0, true },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close(context.Background()) })
	reg := nativeObserverRegistration()
	reg.Families = []bgp.Family{bgp.FamilyMUPIPv4, bgp.FamilyMUPIPv6, bgp.FamilyEVPN}
	if err := m.Register(context.Background(), reg); err != nil {
		t.Fatal(err)
	}
}

func TestInputObserverInstallsNoDelegation(t *testing.T) {
	src := &delegationRecorder{compositionSource: &compositionSource{newFakeSource()}}
	registerInputObserver(t, src)
	src.mu.Lock()
	defer src.mu.Unlock()
	if src.delegated != nil {
		t.Fatal("an observer installed a delegation matcher")
	}
}

// An unrelated observer must leave the demux free to update one VPN path
// without decoding every other path of the same prefix.
func BenchmarkInputObserverVPNEvent(b *testing.B) {
	for _, paths := range []int{1, 100} {
		b.Run(fmt.Sprint(paths), func(b *testing.B) {
			src := &rollbackSubscriber{}
			d := demux.New(src, nil, nil)
			if _, err := d.RegisterBuiltin("vpn", nil, func(bgp.RouteEvent) {}); err != nil {
				b.Fatal(err)
			}
			if err := d.Start(); err != nil {
				b.Fatal(err)
			}
			b.Cleanup(d.Stop)
			registerInputObserver(b, d)
			ev := customInputRoute(b, "10.0.0.0/24", "2001:db8::1", "65000:1", false)
			for i := range paths {
				ev.Source.PathID = uint32(i)
				src.handler(ev)
			}
			b.ReportAllocs()
			for b.Loop() {
				src.handler(ev)
			}
		})
	}
}
