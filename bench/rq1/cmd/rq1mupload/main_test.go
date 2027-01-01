//go:build bench

package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	gobgpapi "github.com/osrg/gobgp/v4/api"
	"github.com/osrg/gobgp/v4/pkg/apiutil"
	gobgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"
	gobgpsrv "github.com/osrg/gobgp/v4/pkg/server"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/gobgp"
	"go.uber.org/zap"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestIPv4SessionRange(t *testing.T) {
	routes, err := prefixes("10.0.2.2", 512)
	if err != nil {
		t.Fatal(err)
	}
	if routes[0].Prefix != "10.0.2.2/32" || routes[253].Prefix != "10.0.2.255/32" || routes[254].Prefix != "10.0.3.0/32" || routes[511].Prefix != "10.0.4.1/32" {
		t.Fatalf("wrong range: %s %s %s %s", routes[0].Prefix, routes[253].Prefix, routes[254].Prefix, routes[511].Prefix)
	}
	seen := make(map[string]bool)
	for i, r := range routes {
		if seen[r.Prefix] || r.TEID != uint32(256+i) {
			t.Fatalf("duplicate prefix or wrong initial TEID: %+v", r)
		}
		seen[r.Prefix] = true
	}
	if _, err := prefixes("255.255.255.255", 1); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		base  string
		count int
	}{{"255.255.254.1", 512}, {"255.255.255.255", 2}, {"::ffff:10.0.2.2", 512}, {"::1", 64}, {"invalid", 64}, {"10.0.2.2", 0}} {
		if _, err := prefixes(tc.base, tc.count); err == nil {
			t.Fatalf("accepted invalid range %+v", tc)
		}
	}
}

func TestFiniteLoadWindow(t *testing.T) {
	c := config{family: familyMUP, sentinel: true, sessions: 512, rate: 200, duration: 5 * time.Minute, hold: 120 * time.Second, readyTimeout: time.Minute}
	if slots, err := loadSlots(c); err != nil || slots != 60_000 {
		t.Fatalf("maximum finite load: slots=%d error=%v", slots, err)
	}
	start := time.Unix(100, 0)
	planned, missed := slot(start, 59_999, 200, c.duration, start.Add(c.duration-time.Nanosecond))
	if planned != start.Add(c.duration-5*time.Millisecond) || missed {
		t.Fatal("last admitted slot must remain inside the 300-second window")
	}
	if _, missed := slot(start, 59_999, 200, c.duration, start.Add(c.duration)); !missed {
		t.Fatal("last slot must expire at the finite deadline")
	}
	for _, duration := range []time.Duration{time.Second - time.Nanosecond, 5*time.Minute + time.Nanosecond, time.Duration(1<<63 - 1)} {
		bad := c
		bad.duration = duration
		if _, err := loadSlots(bad); err == nil {
			t.Fatalf("accepted invalid duration %s", duration)
		}
	}
	c.duration = time.Second + time.Nanosecond
	if slots, err := loadSlots(c); err != nil || slots != 201 {
		t.Fatalf("partial final slot changed: slots=%d error=%v", slots, err)
	}
	c.rate, c.burst, c.duration = 0, 512, 10*time.Second
	if slots, err := loadSlots(c); err != nil || slots != 512 {
		t.Fatalf("burst schedule changed: slots=%d error=%v", slots, err)
	}
}

func TestLateSlotsDoNotCatchUp(t *testing.T) {
	start := time.Unix(100, 0)
	// Waking 350ms late at 10/s discards slots 0,1,2; only the current
	// slot 3 may emit. A later slot remains scheduled for the future.
	now := start.Add(350 * time.Millisecond)
	for i := 0; i < 5; i++ {
		planned, missed := slot(start, i, 10, time.Second, now)
		if planned != start.Add(time.Duration(i)*100*time.Millisecond) || missed != (i < 3) {
			t.Fatalf("slot %d: planned=%s missed=%v", i, planned, missed)
		}
	}
	if _, missed := slot(start, 0, 10, time.Second, start.Add(100*time.Millisecond)); !missed {
		t.Fatal("slot exactly at its deadline must be missed")
	}
	if _, missed := slot(start, 9, 10, 950*time.Millisecond, start.Add(950*time.Millisecond)); !missed {
		t.Fatal("final partial slot continued beyond the load window")
	}
}

func TestSuccessfulPerSessionUpdatesAlwaysChangePayload(t *testing.T) {
	if nextTEID(7, 0) != 1048583 || nextTEID(7, 1) != 2097159 || nextTEID(7, 2) != 1048583 {
		t.Fatal("updates must alternate between the two non-initial TEID ranges")
	}
	for _, count := range []int{64, 512} {
		routes, err := prefixes("10.0.2.2", count)
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 5*count; i++ {
			index := i % count
			r := &routes[index]
			next := nextTEID(index, r.Version)
			if next == r.TEID || next == uint32(256+index) {
				t.Fatalf("N=%d slot=%d repeats payload: %+v", count, i, r)
			}
			if i%7 == 0 { // A missed slot or failed call must not advance state.
				if nextTEID(index, r.Version) != next {
					t.Fatal("retry payload changed without a successful update")
				}
				continue
			}
			r.TEID, r.Version = next, r.Version+1
		}
	}
	// Eight full rounds (N64 burst512) must not return the map to its initial
	// contents, which would make a never-delivered burst pass the final oracle.
	for index := 0; index < 64; index++ {
		if nextTEID(index, 7) == uint32(256+index) {
			t.Fatal("burst final output equals initial output")
		}
	}
}

func TestExpectedStateAndStartBarrier(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "expected.json")
	want := expectedState{Complete: true, Sessions: []sessionState{{Prefix: "10.0.2.2/32", TEID: 1048576, Version: 1}}, SentinelSID: "fd00:b::100"}
	if err := saveExpected(path, &want); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var got expectedState
	if err := json.Unmarshal(raw, &got); err != nil || !got.Complete || len(got.Sessions) != 1 || got.Sessions[0] != want.Sessions[0] || got.SentinelSID != want.SentinelSID {
		t.Fatalf("saved state: %+v, %v", got, err)
	}
	startPath := filepath.Join(dir, "start")
	if err := os.WriteFile(startPath, []byte("1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := awaitStart(context.Background(), startPath, time.Second); err == nil {
		t.Fatal("stale start file accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := waitUntil(ctx, time.Now().Add(time.Hour)); err == nil {
		t.Fatal("cancelled wait succeeded")
	}
}

func sourcePort(t *testing.T) int32 {
	t.Helper()
	listener, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	port := int32(listener.Addr().(*net.TCPAddr).Port)
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	return port
}

// GoBGP opens its own listener. If another process took the port in
// between, start a fresh speaker before configuring the receiving peer.
func startTestSource(t *testing.T, ctx context.Context, port int32) (*gobgp.Session, int32) {
	t.Helper()
	for attempt := 1; ; attempt++ {
		if port == 0 {
			port = sourcePort(t)
		}
		source := gobgp.NewSession(zap.NewNop())
		err := source.Start(ctx, bgp.GlobalConfig{LocalASN: 65100, RouterID: "10.255.0.2", ListenPort: port})
		if err == nil {
			t.Cleanup(func() { _ = source.Stop(ctx) })
			return source, port
		}
		if !errors.Is(err, syscall.EADDRINUSE) || attempt == 10 {
			t.Fatalf("source listen attempt %d: %v", attempt, err)
		}
		port = 0
	}
}

func TestSourceRetriesBusyPort(t *testing.T) {
	held, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	busy := int32(held.Addr().(*net.TCPAddr).Port)
	_, port := startTestSource(t, context.Background(), busy)
	if port == busy {
		t.Fatalf("source used occupied port %d", port)
	}
}

// A real TCP peer checks the instrument's replacement semantics independently
// of the controller: one received path per prefix, new TEID, and intact VPN SID.
func TestLiveRouteReplacements(t *testing.T) {
	ctx := context.Background()
	source, port := startTestSource(t, ctx, 0)
	if err := source.AddPeer(ctx, bgp.PeerConfig{Neighbor: "127.0.0.1", PeerASN: 65100, Passive: true, Families: []bgp.Family{bgp.FamilyMUPIPv4, bgp.FamilyVPNv4}}); err != nil {
		t.Fatal(err)
	}
	sink := gobgpsrv.NewBgpServer()
	go sink.Serve()
	t.Cleanup(sink.Stop)
	if err := sink.StartBgp(ctx, &gobgpapi.StartBgpRequest{Global: &gobgpapi.Global{Asn: 65100, RouterId: "10.255.0.1", ListenPort: -1}}); err != nil {
		t.Fatal(err)
	}
	families := []*gobgpapi.AfiSafi{}
	for _, safi := range []gobgpapi.Family_Safi{gobgpapi.Family_SAFI_MUP, gobgpapi.Family_SAFI_MPLS_VPN} {
		families = append(families, &gobgpapi.AfiSafi{Config: &gobgpapi.AfiSafiConfig{Family: &gobgpapi.Family{Afi: gobgpapi.Family_AFI_IP, Safi: safi}}})
	}
	if err := sink.AddPeer(ctx, &gobgpapi.AddPeerRequest{Peer: &gobgpapi.Peer{Conf: &gobgpapi.PeerConf{NeighborAddress: "127.0.0.1", PeerAsn: 65100}, Transport: &gobgpapi.Transport{RemoteAddress: "127.0.0.1", RemotePort: uint32(port), LocalAddress: "127.0.0.1"}, AfiSafis: families}}); err != nil {
		t.Fatal(err)
	}
	wait := func(what string, fn func() bool) {
		t.Helper()
		deadline := time.Now().Add(15 * time.Second)
		for time.Now().Before(deadline) {
			if fn() {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatal("timeout: " + what)
	}
	wait("peer established", func() bool {
		peers, err := source.Peers(ctx)
		return err == nil && len(peers) == 1 && peers[0].SessionState == "established"
	})
	paths := func(family gobgppkt.Family) []*apiutil.Path {
		t.Helper()
		var result []*apiutil.Path
		if err := sink.ListPath(apiutil.ListPathRequest{TableType: gobgpapi.TableType_TABLE_TYPE_GLOBAL, Family: family}, func(_ gobgppkt.NLRI, p []*apiutil.Path) { result = append(result, p...) }); err != nil {
			t.Fatal(err)
		}
		return result
	}
	for version := 0; version < 5; version++ {
		teid := uint32(256)
		if version > 0 {
			teid = nextTEID(0, version-1)
		}
		route := st1Route("10.0.2.2/32", teid, version, "127.0.0.1")
		if route.RTs[0] != "65000:7" || version > 0 && (len(route.RTs) != 2 || route.RTs[1] != fmt.Sprintf("65000:%d", 1000+(version-1)%2)) {
			t.Fatalf("wrong RTs: %v", route.RTs)
		}
		if err := source.PushMUPT1ST(ctx, route); err != nil {
			t.Fatal(err)
		}
		wait(fmt.Sprintf("TEID version %d", version), func() bool {
			got := paths(gobgppkt.RF_MUP_IPv4)
			if len(got) != 1 {
				return false
			}
			n, ok := got[0].Nlri.(*gobgppkt.MUPNLRI)
			if !ok {
				return false
			}
			r, ok := n.RouteTypeData.(*gobgppkt.MUPType1SessionTransformedRoute)
			if !ok {
				return false
			}
			bytes := r.TEID.As4()
			return binary.BigEndian.Uint32(bytes[:]) == teid
		})
		sid := "fd00:a::100"
		if version%2 == 1 {
			sid = "fd00:b::100"
		}
		if err := source.Advertise(ctx, sentinelRoute(sid, "127.0.0.1")); err != nil {
			t.Fatal(err)
		}
		wait(fmt.Sprintf("sentinel SID version %d", version), func() bool {
			got := paths(gobgppkt.RF_IPv4_VPN)
			if len(got) != 1 {
				return false
			}
			for _, attr := range got[0].Attrs {
				psid, ok := attr.(*gobgppkt.PathAttributePrefixSID)
				if !ok {
					continue
				}
				for _, tlv := range psid.TLVs {
					service, ok := tlv.(*gobgppkt.SRv6ServiceTLV)
					if !ok {
						continue
					}
					for _, sub := range service.SubTLVs {
						info, ok := sub.(*gobgppkt.SRv6InformationSubTLV)
						if !ok {
							continue
						}
						addr, ok := netip.AddrFromSlice(info.SID)
						return ok && addr.String() == sid && info.EndpointBehavior == 32769
					}
				}
			}
			return false
		})
	}
}

func TestVPNv4LoadBounds(t *testing.T) {
	base := config{family: familyVPNv4, sentinel: true, sentinelPrefix: "10.0.2.0/24", prefixes: 512, behavior: 0,
		duration: 20 * time.Second, hold: time.Minute, readyTimeout: time.Minute}
	for _, tc := range []struct {
		name  string
		edit  func(*config)
		slots int
	}{
		{"sentinel only", func(c *config) {}, 0},
		{"10k per second", func(c *config) { c.rate = 10_000 }, 200_000},
		{"highest rate", func(c *config) { c.rate = maxRate; c.duration = 30 * time.Second }, maxSlots},
		{"burst of 4096 without sentinel", func(c *config) { c.burst, c.prefixes, c.sentinel = 4096, 4096, false }, 4096},
		{"largest prefix set", func(c *config) { c.prefixes = maxPrefixes; c.rate = 100 }, 2000},
	} {
		c := base
		tc.edit(&c)
		if slots, err := loadSlots(c); err != nil || slots != tc.slots {
			t.Errorf("%s: slots=%d err=%v", tc.name, slots, err)
		}
	}
	for _, tc := range []struct {
		name string
		edit func(*config)
	}{
		{"rate and burst", func(c *config) { c.rate, c.burst = 100, 10 }},
		{"rate too high", func(c *config) { c.rate = maxRate + 1 }},
		{"too many slots", func(c *config) { c.rate = maxRate; c.duration = 31 * time.Second }},
		{"negative rate", func(c *config) { c.rate = -1 }},
		{"no prefixes", func(c *config) { c.prefixes = 0 }},
		{"too many prefixes", func(c *config) { c.prefixes = maxPrefixes + 1 }},
		{"nothing to do", func(c *config) { c.sentinel = false }},
		{"unmasked sentinel", func(c *config) { c.sentinelPrefix = "10.0.2.2/24" }},
		{"IPv6 sentinel", func(c *config) { c.sentinelPrefix = "2001:db8::/64" }},
		{"behavior out of range", func(c *config) { c.behavior = 65536 }},
		{"unknown family", func(c *config) { c.family = "evpn" }},
	} {
		c := base
		tc.edit(&c)
		if _, err := loadSlots(c); err == nil {
			t.Errorf("%s: accepted %+v", tc.name, c)
		}
	}
}

func TestVPNSIDAlternatesAndABurstChangesEveryPrefix(t *testing.T) {
	if vpnSID(0) != sidA || vpnSID(1) != sidB || vpnSID(2) != sidA {
		t.Fatal("SIDs must alternate starting from PE A")
	}
	routes, err := vpnPrefixes("10.1.0.0", 4096)
	if err != nil {
		t.Fatal(err)
	}
	if routes[0].Prefix != "10.1.0.0/32" || routes[4095].Prefix != "10.1.15.255/32" || routes[0].SID != sidA {
		t.Fatalf("range: %+v %+v", routes[0], routes[4095])
	}
	g := &generator{c: config{family: familyVPNv4, sentinel: false}, vpn: routes}
	for i := 0; i < 4096; i++ {
		_, _, commit := g.loadUpdate(context.Background(), i, time.Time{}, time.Time{})
		commit()
	}
	g.finalize()
	for i, e := range *g.state.Entries {
		if len(e.Segments) != 1 || e.Segments[0] != sidB || e.Prefix != routes[i].Prefix || e.Table != "headend_v4" {
			t.Fatalf("a burst of one update per prefix must leave every prefix on PE B: %+v", e)
		}
	}
	if len(*g.state.Entries) != 4096 {
		t.Fatalf("entries without the sentinel: %d", len(*g.state.Entries))
	}
}

func TestWaitUntilDoesNotOvershootShortSlots(t *testing.T) {
	var overshoot []time.Duration
	for i := 0; i < 21; i++ {
		at := time.Now().Add(300 * time.Microsecond)
		if err := waitUntil(context.Background(), at); err != nil {
			t.Fatal(err)
		}
		overshoot = append(overshoot, time.Since(at))
	}
	slices.Sort(overshoot)
	// A plain timer overshoots by about a millisecond; spinning should not.
	if overshoot[10] > 600*time.Microsecond || overshoot[0] < 0 {
		t.Fatalf("median overshoot %s", overshoot[10])
	}
	at := time.Now().Add(20 * time.Millisecond)
	if err := waitUntil(context.Background(), at); err != nil || time.Now().Before(at) {
		t.Fatal("long wait returned early")
	}
}

// A real TCP peer receives the VPNv4 workload: every load prefix and the
// sentinel end on the SID the expected set names, and the counters account
// for every slot.
func TestFixedAndTriggerRouteBounds(t *testing.T) {
	base := config{family: familyVPNv4, sentinel: true, sentinelPrefix: "10.0.2.0/24", prefixes: 512, rate: 100,
		duration: 20 * time.Second, hold: time.Minute, readyTimeout: time.Minute,
		fixedPrefix: "10.0.3.0/24", triggerPrefix: "10.99.200.0/24", triggerBehavior: 0x80FA, triggerAfter: 5 * time.Second}
	if _, err := loadSlots(base); err != nil {
		t.Fatalf("valid fixed and trigger routes refused: %v", err)
	}
	for _, tc := range []struct {
		name string
		edit func(*config)
	}{
		{"trigger at the start", func(c *config) { c.triggerAfter = 0 }},
		{"trigger after the window", func(c *config) { c.triggerAfter = c.duration }},
		{"trigger-after without a trigger", func(c *config) { c.triggerPrefix, c.triggerBehavior = "", 0 }},
		{"trigger behavior without a trigger", func(c *config) { c.triggerPrefix, c.triggerAfter = "", 0 }},
		{"fixed behavior without a fixed route", func(c *config) { c.fixedPrefix, c.fixedBehavior = "", 19 }},
		{"unmasked fixed route", func(c *config) { c.fixedPrefix = "10.0.3.2/24" }},
		{"IPv6 trigger", func(c *config) { c.triggerPrefix = "2001:db8::/64" }},
		{"fixed behavior out of range", func(c *config) { c.fixedBehavior = 65536 }},
		{"overlapping fixed and trigger", func(c *config) { c.triggerPrefix = "10.0.3.128/25" }},
		{"MUP with a fixed route", func(c *config) { c.family, c.sessions = familyMUP, 64 }},
		{"MUP with only a trigger behavior", func(c *config) {
			c.family, c.sessions, c.fixedPrefix, c.triggerPrefix, c.triggerAfter = familyMUP, 64, "", "", 0
		}},
		{"MUP with only a fixed prefix", func(c *config) {
			c.family, c.sessions, c.triggerPrefix, c.triggerBehavior, c.triggerAfter = familyMUP, 64, "", 0, 0
		}},
		{"MUP with only a trigger prefix", func(c *config) {
			c.family, c.sessions, c.fixedPrefix, c.triggerBehavior, c.triggerAfter = familyMUP, 64, "", 0, 0
		}},
		{"MUP with only a fixed behavior", func(c *config) {
			c.family, c.sessions, c.fixedPrefix, c.triggerPrefix, c.triggerBehavior, c.triggerAfter, c.fixedBehavior = familyMUP, 64, "", "", 0, 0, 19
		}},
		{"MUP with only trigger-after", func(c *config) {
			c.family, c.sessions, c.fixedPrefix, c.triggerPrefix, c.triggerBehavior = familyMUP, 64, "", "", 0
		}},
	} {
		c := base
		tc.edit(&c)
		if _, err := loadSlots(c); err == nil {
			t.Errorf("%s: accepted %+v", tc.name, c)
		}
	}
	load, err := vpnPrefixes("10.1.0.0", 4)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkOverlaps(base, load); err != nil {
		t.Fatalf("disjoint routes refused: %v", err)
	}
	for _, tc := range []struct {
		name string
		edit func(*config)
	}{
		{"fixed over the sentinel", func(c *config) { c.fixedPrefix = "10.0.0.0/16" }},
		{"trigger over a load prefix", func(c *config) { c.triggerPrefix = "10.1.0.2/32" }},
	} {
		c := base
		tc.edit(&c)
		if err := checkOverlaps(c, load); err == nil {
			t.Errorf("%s: accepted", tc.name)
		}
	}
}

func TestVPNv4LoadOverRealSession(t *testing.T) {
	ctx := context.Background()
	source, port := startTestSource(t, ctx, 0)
	if err := source.AddPeer(ctx, bgp.PeerConfig{Neighbor: "127.0.0.1", PeerASN: 65100, Passive: true, Families: []bgp.Family{bgp.FamilyVPNv4}}); err != nil {
		t.Fatal(err)
	}
	sink := gobgpsrv.NewBgpServer()
	go sink.Serve()
	t.Cleanup(sink.Stop)
	if err := sink.StartBgp(ctx, &gobgpapi.StartBgpRequest{Global: &gobgpapi.Global{Asn: 65100, RouterId: "10.255.0.1", ListenPort: -1}}); err != nil {
		t.Fatal(err)
	}
	family := &gobgpapi.AfiSafi{Config: &gobgpapi.AfiSafiConfig{Family: &gobgpapi.Family{Afi: gobgpapi.Family_AFI_IP, Safi: gobgpapi.Family_SAFI_MPLS_VPN}}}
	if err := sink.AddPeer(ctx, &gobgpapi.AddPeerRequest{Peer: &gobgpapi.Peer{Conf: &gobgpapi.PeerConf{NeighborAddress: "127.0.0.1", PeerAsn: 65100}, Transport: &gobgpapi.Transport{RemoteAddress: "127.0.0.1", RemotePort: uint32(port), LocalAddress: "127.0.0.1"}, AfiSafis: []*gobgpapi.AfiSafi{family}}}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(15 * time.Second)
	for {
		peers, err := source.Peers(ctx)
		if err == nil && len(peers) == 1 && peers[0].SessionState == "established" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("peer not established")
		}
		time.Sleep(20 * time.Millisecond)
	}
	logFile, err := os.Create(filepath.Join(t.TempDir(), "events.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer logFile.Close()
	g := &generator{c: config{family: familyVPNv4, nextHop: "127.0.0.1", rate: 200, prefixes: 8, behavior: 0,
		sentinel: true, sentinelPrefix: "10.0.2.0/24", logUpdates: false,
		fixedPrefix: "10.0.3.0/24", triggerPrefix: "10.99.200.0/24", triggerBehavior: 0x80FA, triggerAfter: 500 * time.Millisecond},
		speaker: source, record: &recorder{enc: json.NewEncoder(logFile)}}
	if g.vpn, err = vpnPrefixes("10.1.0.0", 8); err != nil {
		t.Fatal(err)
	}
	if err := g.advertiseInitial(ctx); err != nil {
		t.Fatal(err)
	}
	start, active := time.Now().Add(50*time.Millisecond), 1500*time.Millisecond
	done, triggered := make(chan error, 1), make(chan error, 1)
	go func() { done <- g.runSentinel(ctx, start, active) }()
	go func() { triggered <- g.runTrigger(ctx, start) }()
	if err := g.runLoad(ctx, start, active, 300); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(<-done, <-triggered); err != nil {
		t.Fatal(err)
	}
	g.finalize()
	st := g.state
	if st.UpdatesOK+st.UpdatesSkipped != 300 || st.UpdatesFailed != 0 || st.SentinelVersion+st.SentinelSkipped != 2 ||
		st.FirstUpdateStartNS < start.UnixNano() || st.LastUpdateStartNS < st.FirstUpdateStartNS ||
		st.ReferenceUnixNS != max(st.LastUpdateStartNS, st.ReferenceUnixNS) || st.ReferenceUnixNS < st.LastUpdateStartNS {
		t.Fatalf("counters: %+v", st)
	}
	want := make(map[string]string)
	for _, e := range *st.Entries {
		want[e.Prefix] = e.Segments[0]
	}
	// The fixed route is expected; the trigger route is not.
	if len(want) != 10 || want["10.0.2.0/24"] != st.SentinelSID || want["10.0.3.0/24"] != sidA {
		t.Fatalf("expected set: %v", want)
	}
	if st.TriggerStartNS < start.Add(500*time.Millisecond).UnixNano() || st.TriggerEndNS < st.TriggerStartNS || st.TriggerError != "" {
		t.Fatalf("trigger: %+v", st)
	}
	want["10.99.200.0/24"] = sidA
	for {
		got := make(map[string]string)
		if err := sink.ListPath(apiutil.ListPathRequest{TableType: gobgpapi.TableType_TABLE_TYPE_GLOBAL, Family: gobgppkt.RF_IPv4_VPN}, func(n gobgppkt.NLRI, paths []*apiutil.Path) {
			for _, p := range paths {
				prefix := strings.SplitN(n.String(), ":", 3)[2]
				got[prefix] = serviceSID(p.Attrs)
			}
		}); err != nil {
			t.Fatal(err)
		}
		if reflect.DeepEqual(got, want) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("receiver RIB %v, expected %v", got, want)
		}
		time.Sleep(20 * time.Millisecond)
	}
	raw, err := os.ReadFile(logFile.Name())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), `"kind":"update"`) || !strings.Contains(string(raw), `"kind":"sentinel"`) {
		t.Fatal("-log-updates=false must log the sentinel but not the load updates")
	}
	if !strings.Contains(string(raw), `"kind":"fixed"`) || strings.Count(string(raw), `"kind":"trigger"`) != 1 {
		t.Fatal("the fixed route and the one trigger advertisement must be logged")
	}
}

func serviceSID(attrs []gobgppkt.PathAttributeInterface) string {
	for _, attr := range attrs {
		psid, ok := attr.(*gobgppkt.PathAttributePrefixSID)
		if !ok {
			continue
		}
		for _, tlv := range psid.TLVs {
			service, ok := tlv.(*gobgppkt.SRv6ServiceTLV)
			if !ok {
				continue
			}
			for _, sub := range service.SubTLVs {
				if info, ok := sub.(*gobgppkt.SRv6InformationSubTLV); ok {
					addr, _ := netip.AddrFromSlice(info.SID)
					return addr.String()
				}
			}
		}
	}
	return ""
}
