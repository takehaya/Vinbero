package gobgp

import (
	"context"
	"net/netip"
	"testing"
	"time"

	gobgpapi "github.com/osrg/gobgp/v4/api"
	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// The fallback for a failed static hold wins even over a host range. A
// more specific active range, on the other hand, beats a pending range.
// Read the actual prefixes GoBGP matches, independently of Vinbero's view.
func TestDynamicAdmissionNestedExclusions(t *testing.T) {
	ctx := context.Background()
	hub := NewSession(zap.NewNop())
	if err := hub.Start(ctx, bgp.GlobalConfig{LocalASN: 65480, RouterID: "198.51.100.80", ListenPort: -1}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = hub.Stop(ctx) })
	for _, name := range []string{"parent", "child"} {
		if err := hub.PutPeerGroup(ctx, bgp.PeerGroupConfig{Name: name}); err != nil {
			t.Fatal(err)
		}
	}
	const host = "2001:db8::21"
	const pending = "2001:db8::20/124"
	hub.ExcludeDynamicAtBoot(netip.MustParsePrefix(host+"/128"), true)
	hub.ExcludeDynamicAtBoot(netip.MustParsePrefix(pending), false)
	add := func(prefix, group string) {
		t.Helper()
		if err := hub.AddDynamicNeighbor(ctx, bgp.DynamicNeighborConfig{Prefix: prefix, PeerGroup: group, AllowOpenImport: true}); err != nil {
			t.Fatal(err)
		}
	}
	check := func(ip, want string) {
		t.Helper()
		addr := netip.MustParseAddr(ip)
		got := ""
		bits := -1
		err := hub.bgpServer().ListDynamicNeighbor(ctx, &gobgpapi.ListDynamicNeighborRequest{}, func(d *gobgpapi.DynamicNeighbor) {
			p := netip.MustParsePrefix(d.GetPrefix())
			if !p.Contains(addr) || p.Bits() < bits {
				return
			}
			if p.Bits() == bits {
				t.Errorf("ambiguous range %s", p)
			}
			bits, got = p.Bits(), publicGroupName(d.GetPeerGroup())
		})
		if err != nil || got != want {
			t.Fatalf("group for %s = %q, %v, want %q", ip, got, err, want)
		}
	}
	add("2001:db8::/120", "parent")
	add("2001:db8::20/125", "child")
	add(host+"/128", "parent")
	check(host, "")
	check("2001:db8::22", "child")
	check("2001:db8::2f", "")
	check("2001:db8::30", "parent")
	if err := hub.DeletePeer(ctx, host); err != nil {
		t.Fatal(err)
	}
	check(host, "parent")
	if err := hub.DeleteDynamicNeighbor(ctx, host+"/128", "parent"); err != nil {
		t.Fatal(err)
	}
	check(host, "child")
	if err := hub.DeleteDynamicNeighbor(ctx, pending, "gone"); err != nil {
		t.Fatal(err)
	}
	check("2001:db8::2f", "parent")
	check(host, "child")
	if err := hub.DeleteDynamicNeighbor(ctx, "2001:db8::20/125", "child"); err != nil {
		t.Fatal(err)
	}
	check(host, "parent")
	if err := hub.DeleteDynamicNeighbor(ctx, "2001:db8::/120", "parent"); err != nil {
		t.Fatal(err)
	}
	check(host, "")
}

// Deleting pending ranges while Stop runs reads the admission state with
// the server it belongs to, so Stop cannot detach one between the reads.
// Run with -race.
func TestDynamicAdmissionDeleteDuringStop(t *testing.T) {
	ctx := context.Background()
	hub := NewSession(zap.NewNop())
	if err := hub.Start(ctx, bgp.GlobalConfig{LocalASN: 65480, RouterID: "198.51.100.80", ListenPort: -1}); err != nil {
		t.Fatal(err)
	}
	var pending []string
	for i := 1; i <= 32; i++ {
		p := netip.PrefixFrom(netip.AddrFrom4([4]byte{192, 0, 2, byte(i)}), 32)
		hub.ExcludeDynamicAtBoot(p, false)
		pending = append(pending, p.String())
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for _, p := range pending {
			if err := hub.DeleteDynamicNeighbor(ctx, p, "gone"); err != nil {
				return
			}
		}
	}()
	time.Sleep(200 * time.Microsecond)
	if err := hub.Stop(ctx); err != nil {
		t.Error(err)
	}
	<-done
}
