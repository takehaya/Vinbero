package vinbero

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/apply"
	"github.com/takehaya/vinbero/pkg/bgp/export"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/config"
	"github.com/takehaya/vinbero/pkg/fib"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/vrf"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"
)

type returnFib struct{}

func (returnFib) Add(fib.Route) error        { return nil }
func (returnFib) Delete(netip.Prefix) error  { return nil }
func (returnFib) List() ([]fib.Route, error) { return nil, nil }

type returnAds struct {
	export.EVPNAdvertiser
	mac string
	seq chan uint32
}

func (p *returnAds) PushEVPNMac(_ context.Context, r bgp.EVPNRoute) error {
	if r.MAC == p.mac {
		p.seq <- r.MobilitySeq
	}
	return nil
}
func (*returnAds) WithdrawEVPNMac(context.Context, bgp.EVPNMACKey) error                  { return nil }
func (*returnAds) PushEVPNInclusiveMulticast(context.Context, bgp.EVPNRoute) error        { return nil }
func (*returnAds) WithdrawEVPNInclusiveMulticast(context.Context, bgp.EVPNMcastKey) error { return nil }

// Keep both ports up while an RT2 takes the MAC away. Returning to a
// port the bridge remembers refreshes its dynamic entry silently.
func TestMACReturnKernel(t *testing.T) {
	for _, mode := range []string{"tc", "xdp"} {
		for _, port := range []int{0, 1} {
			for _, expired := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/ac%d/expired=%t", mode, port, expired), func(t *testing.T) {
					testMACReturn(t, config.L2Config{BumMode: mode}, returnPath{port: port, expired: expired})
				})
			}
		}
	}
	t.Run("forced tc fallback", func(t *testing.T) {
		l2 := config.L2Config{BumMode: "xdp"}
		l2.DisableXDP("test fallback")
		testMACReturn(t, l2, returnPath{})
	})
	t.Run("tc override with a known remote destination", func(t *testing.T) {
		l2 := config.L2Config{BumMode: "xdp", BridgeDomains: []config.BridgeDomainL2Config{{BdID: 100, BumMode: "tc"}}}
		testMACReturn(t, l2, returnPath{port: 1, unicast: true})
	})
	t.Run("tc segment waits for a bridge learn", func(t *testing.T) {
		testMACReturn(t, config.L2Config{BumMode: "tc"}, returnPath{port: 1, esi: esi1})
	})
}

type returnPath struct {
	port             int
	expired, unicast bool
	esi              [bpf.ESILen]byte
}

func testMACReturn(t *testing.T, l2 config.L2Config, path returnPath) {
	withKernelNetns(t)
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	addVeth(t, "ac0", "host0")
	addVeth(t, "ac1", "host1")
	v := newKernelVinberoL2(t, filepath.Join(t.TempDir(), "state.json"), l2, "ac0", "ac1")
	defer func() { check(v.Close()) }()
	xdp := l2.EffectiveBumMode(100) == config.BumModeValueXDP
	if got := v.cfg.Setting.L2.EffectiveBumMode(100); got != l2.EffectiveBumMode(100) {
		t.Fatalf("unexpected mode %d", got)
	}
	ops := v.GetMapOperations()
	ports := []string{"ac0", "ac1"}
	age := uint32(30000)
	if path.expired {
		age = 100
	}
	check(netlink.LinkAdd(&netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "br100"}, AgeingTime: &age}))
	br, err := v.GetResourceManager().CreateBridge("br100", 100, ports, "evi-100")
	check(err)
	for _, n := range ports {
		check(v.L2Circuits().Create(circuitOn(linkID(t, n), 0, 100, path.esi)))
	}
	mac := net.HardwareAddr{2, 0, 0, 0, 15, 15}
	locs := locator.NewManager()
	check(locs.Add(&locator.Locator{
		Name: "LOC1", Prefix: netip.MustParsePrefix("fd00:1:1::/48"),
		BlockLen: 32, NodeLen: 16, FunctionLen: 16, ArgumentLen: 64,
		Behavior: locator.BehaviorClassic, FunctionAutoStart: 16, FunctionAutoEnd: 0xfffe,
	}))
	vm := vrfbgp.NewManager()
	_, err = vm.VRF().SetBridge("evi-100", vrf.Bridge{Name: "br100", BdID: 100, Ifindex: br})
	check(err)
	binding := vrfbgp.Binding{
		VRFName: "evi-100", VRFID: 1, VRFSaved: true, RD: "65000:1", DefaultLocator: "LOC1",
		Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:100", Direction: vrfbgp.DirectionBoth}}},
		},
	}
	check(vm.Bind(binding))
	a := apply.NewApplier(ops, locs, vm, returnFib{}, "LOC1", 65000, zap.NewNop())
	defer a.Close()
	p := &returnAds{mac: mac.String(), seq: make(chan uint32, 10)}
	ex := export.NewEVPNExporter(p, ops, locs, "2001:db8::1", zap.NewNop())
	defer ex.Close()
	check(ex.EnableBD(binding, 100, br))
	ex.SetMACMobility(a)
	check(v.StartFDBWatcher(context.Background(), nil))
	w := v.GetFDBWatcher()
	defer w.Stop()
	w.SetLocalMACClaimer(a)
	w.SetMACSink(ex)
	bridgePort := func() int {
		req := nl.NewNetlinkRequest(unix.RTM_GETNEIGH, 0)
		req.AddData(&netlink.Ndmsg{Family: unix.AF_BRIDGE})
		req.AddData(nl.NewRtAttr(netlink.NDA_MASTER, nl.Uint32Attr(br)))
		req.AddData(nl.NewRtAttr(netlink.NDA_LLADDR, mac))
		msgs, err := req.Execute(unix.NETLINK_ROUTE, unix.RTM_NEWNEIGH)
		check(err)
		if len(msgs) != 1 {
			t.Fatal("missing bridge entry")
		}
		n, err := netlink.NeighDeserialize(msgs[0])
		check(err)
		return n.LinkIndex
	}
	send := func(host string, dst net.HardwareAddr) {
		fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, 0)
		check(err)
		defer func() { _ = unix.Close(fd) }()
		frame := make([]byte, 64)
		copy(frame, dst)
		copy(frame[6:], mac)
		frame[12], frame[13] = 0x88, 0xb5
		addr := &unix.SockaddrLinklayer{Ifindex: int(linkID(t, host).Ifindex), Halen: 6, Protocol: binary.NativeEndian.Uint16(frame[12:])}
		check(unix.Sendto(fd, frame, 0, addr))
	}
	expect := func(stage string, want uint32) {
		select {
		case got := <-p.seq:
			t.Logf("%s: exported RT2 seq=%d", stage, got)
			if got != want {
				t.Fatalf("want %d", want)
			}
		case <-time.After(time.Second):
			t.Fatalf("%s: no RT2", stage)
		}
	}
	updates := make(chan netlink.NeighUpdate, 256)
	done := make(chan struct{})
	check(netlink.NeighSubscribe(updates, done))
	defer close(done)
	next := func(kind uint16, port string) {
		t.Helper()
		i := int(linkID(t, port).Ifindex)
		timeout := time.After(7 * time.Second)
		for {
			select {
			case u, ok := <-updates:
				if !ok {
					t.Fatal("netlink monitor closed")
				}
				if u.Family != unix.AF_BRIDGE || u.HardwareAddr.String() != mac.String() {
					continue
				}
				// NeighSet can also populate the default VLAN. Follow
				// VID 0, the key used when filtering is off.
				if u.Vlan != 0 {
					continue
				}
				if u.Type != kind || u.LinkIndex != i {
					t.Fatalf("want type=%d link=%d", kind, i)
				}
				return
			case <-timeout:
				t.Fatalf("no bridge event of type %d on %s", kind, port)
			}
		}
	}
	flood := net.HardwareAddr{255, 255, 255, 255, 255, 255}
	send("host0", flood)
	expect("initial", 0)
	if xdp {
		// XDP bypasses the bridge. Give it the same dynamic row as tc
		// and check that its creation and expiry cannot trigger a move.
		check(netlink.NeighSet(&netlink.Neigh{LinkIndex: int(linkID(t, "ac0").Ifindex), Family: unix.AF_BRIDGE, Flags: netlink.NTF_MASTER, State: netlink.NUD_REACHABLE, HardwareAddr: mac}))
	}
	next(unix.RTM_NEWNEIGH, "ac0")
	away := func(addr net.HardwareAddr) {
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: &bgp.EVPNRoute{
			Type: bgp.EVPNRouteTypeMACIP, MAC: addr.String(), RD: "65000:2", RTs: []string{"65000:100"},
			NextHop: "2001:db8::2", SRv6SID: "fd00:2:2:d2::", MobilitySeq: 1,
		}})
	}
	away(mac)
	dst := flood
	if path.unicast {
		dst = net.HardwareAddr{2, 0, 0, 0, 15, 16}
		away(dst)
		e, err := ops.GetFdb(100, dst)
		check(err)
		if e.IsRemote != 1 {
			t.Fatal("destination must bypass the bridge")
		}
	}
	if path.expired {
		next(unix.RTM_DELNEIGH, "ac0")
	} else if bridgePort() != int(linkID(t, "ac0").Ifindex) {
		t.Fatal("lost the old bridge port")
	}
	verify := func(remote bool) {
		t.Helper()
		e, err := ops.GetFdb(100, mac)
		check(err)
		owner, owned, err := ops.GetFdbOwner(100, mac)
		check(err)
		if remote {
			if e.IsRemote != 1 || e.IsStatic != 1 || !owned || owner != bpf.OwnerBGPEVPN(65000) {
				t.Fatalf("want RT2 before return, got %+v, owner %q", e, owner)
			}
		} else if e.IsRemote != 0 || e.IsStatic != 0 || owned || e.Oif != linkID(t, ports[path.port]).Ifindex || a.LocalMACSeq(100, mac) != 2 {
			t.Fatalf("want dynamic local entry on %s at sequence 2, got %+v, owner %q", ports[path.port], e, owner)
		}
	}
	verify(true)
	if path.esi != ([bpf.ESILen]byte{}) {
		// A dual-homed host can send through either PE. A silent
		// refresh on ac0 must leave the other PE's RT2 alone. Only
		// the live bridge learn on ac1 below should take it over.
		send("host0", dst)
		select {
		case seq := <-p.seq:
			t.Fatalf("same segment refresh advertised sequence %d", seq)
		case <-time.After(time.Second):
		}
		verify(true)
	}
	send(fmt.Sprintf("host%d", path.port), dst)
	expect("return", 2)
	if !xdp && !path.unicast && (path.expired || path.port != 0) {
		next(unix.RTM_NEWNEIGH, ports[path.port])
	}
	if path.unicast && bridgePort() != int(linkID(t, "ac0").Ifindex) {
		t.Fatal("known unicast reached bridge")
	}
	verify(false)
	select {
	case seq := <-p.seq:
		t.Fatalf("duplicate RT2 at sequence %d", seq)
	case <-time.After(50 * time.Millisecond):
	}
}
