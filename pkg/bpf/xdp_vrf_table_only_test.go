package bpf

import (
	"bytes"
	"fmt"
	"net"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/vishvananda/netlink"
)

// A lookup in a VRF reads that VRF's table and nothing else, whatever the ip
// rules of the namespace are. Each host below has a VRF V and the main table
// routing the same destinations through different next hops (vrfSelectTable),
// and a main default route. Every behavior that looks a packet up on V's
// device is sent once per host: End.DT4/DT6/DT46 bound to V, a plugin's
// decapsulation granted V, and End.T and uT bound to V with their USD
// decapsulation. The next-hop MAC tells which table answered.
func TestXDPProgVRFLookupReadsOnlyVRFTable(t *testing.T) {
	const (
		routed4, routed6     = vrfSelDst4, vrfSelDst6
		mainOnly4, mainOnly6 = "203.0.113.9", "2001:db8:77::9"
	)
	hosts := []struct {
		name         string
		open         bool       // V's table has no unreachable default
		setup        [][]string // ip(8) commands after the tables are built
		dst4, dst6   string
		want         string
		failsWithout string // what a lookup through the ip rules gives
	}{
		{
			name:  "no l3mdev rule, main's next hop resolved",
			setup: [][]string{{"-4", "rule", "del", "pref", "1000"}, {"-6", "rule", "del", "pref", "1000"}},
			dst4:  routed4, dst6: routed6, want: "VRF A", failsWithout: "main",
		},
		{
			name: "no l3mdev rule, main's next hop unresolved",
			setup: [][]string{
				{"-4", "rule", "del", "pref", "1000"}, {"-6", "rule", "del", "pref", "1000"},
				{"neigh", "del", "10.250.47.2", "dev", "vto-m-p"}, {"neigh", "del", "fd00:5e:2f::2", "dev", "vto-m-p"},
			},
			dst4: routed4, dst6: routed6, want: "VRF A", failsWithout: "dropped",
		},
		{
			name:  "a rule before the l3mdev rule",
			setup: [][]string{{"-4", "rule", "add", "pref", "100", "lookup", "main"}, {"-6", "rule", "add", "pref", "100", "lookup", "main"}},
			dst4:  routed4, dst6: routed6, want: "VRF A", failsWithout: "main",
		},
		{
			name: "open VRF table, a destination only main routes",
			open: true,
			dst4: mainOnly4, dst6: mainOnly6, want: "dropped", failsWithout: "main",
		},
		{
			name:  "a leak route in V's table to a device outside V",
			setup: vrfLeakRoutes,
			dst4:  mainOnly4, dst6: mainOnly6, want: "leak", failsWithout: "leak",
		},
		{
			name:  "a leak route in V's table, no l3mdev rule",
			setup: append([][]string{{"-4", "rule", "del", "pref", "1000"}, {"-6", "rule", "del", "pref", "1000"}}, vrfLeakRoutes...),
			dst4:  mainOnly4, dst6: mainOnly6, want: "leak", failsWithout: "main",
		},
		{
			name: "closed VRF table with the l3mdev rule, a destination V routes",
			dst4: routed4, dst6: routed6, want: "VRF A", failsWithout: "VRF A",
		},
		{
			name: "closed VRF table with the l3mdev rule, a destination V does not route",
			dst4: mainOnly4, dst6: mainOnly6, want: "dropped", failsWithout: "dropped",
		},
	}
	n := 0
	for _, host := range hosts {
		t.Run(host.name, func(t *testing.T) {
			// One goroutine from here on: the namespace is the locked
			// thread's.
			h := newXDPTestHelperWithStats(t)
			e := newVrfTableOnlyEnv(t, host.open)
			for _, args := range host.setup {
				ipCmd(t, args...)
			}
			for _, b := range vrfTableOnlyBehaviors(h, host.dst4, host.dst6) {
				n++
				pkt, ok := b.pkt(t, n, e.vrfA)
				if !ok {
					continue
				}
				before := readStatPackets(t, h)
				ret, out := h.run(pkt)
				if got := e.tableOrLeak(ret, out); got != host.want {
					t.Errorf("%s: ret %d, next hop from %s, want %s (a lookup through the ip rules gives %s)",
						b.name, ret, got, host.want, host.failsWithout)
				}
				if host.want == "dropped" {
					checkVrfMissCounted(t, b.name, host.open, before, readStatPackets(t, h))
				}
			}
		})
	}
}

// readStatPackets returns every stats counter's packet count by name.
func readStatPackets(t *testing.T, h *xdpTestHelper) map[string]uint64 {
	t.Helper()
	all, err := h.mapOps.ReadStats()
	if err != nil {
		t.Fatalf("read stats: %v", err)
	}
	m := make(map[string]uint64, len(all))
	for _, s := range all {
		m[s.Name] = s.Packets
	}
	return m
}

// checkVrfMissCounted checks how a packet dropped for a miss in V's table
// was counted: DROP for every behavior, and for a decapsulated one
// DECAP_NOT_HANDED when V's table is open (the lookup is NOT_FWDED) or
// DECAP_FIB_DROP when its unreachable default matched. A behavior
// decapsulates when its name says DT, DX or USD.
func checkVrfMissCounted(t *testing.T, name string, open bool, before, after map[string]uint64) {
	t.Helper()
	want := map[string]uint64{"DROP": 1, "DECAP_NOT_HANDED": 0, "DECAP_FIB_DROP": 0}
	if strings.Contains(name, "DT") || strings.Contains(name, "DX") || strings.Contains(name, "USD") {
		if open {
			want["DECAP_NOT_HANDED"] = 1
		} else {
			want["DECAP_FIB_DROP"] = 1
		}
	}
	for c, d := range want {
		if got := after[c] - before[c]; got != d {
			t.Errorf("%s: %s +%d, want +%d", name, c, got, d)
		}
	}
}

// A SID bound to a device that is not a VRF device (its aux not marked by
// SidAuxMarkVrfDevice) keeps the lookup through the ip rules: an iif rule
// for that device still picks the table. vto-l is in no VRF; the rule
// sends its lookups to V's table, so V's next hop shows the rule applied.
func TestXDPProgSIDOnNonVRFDeviceKeepsRules(t *testing.T) {
	h := newXDPTestHelper(t)
	e := newVrfTableOnlyEnv(t, false)
	for _, fam := range []string{"-4", "-6"} {
		ipCmd(t, fam, "rule", "add", "pref", "100", "iif", "vto-l", "lookup", "121")
	}
	l, err := netlink.LinkByName("vto-l")
	if err != nil {
		t.Fatal(err)
	}
	dev := uint32(l.Attrs().Index)
	rows := []struct {
		name   string
		action uint8
		v4     bool
	}{
		{"End.DT4", actionEndDT4, true},
		{"End.DT6", actionEndDT6, false},
		{"End.DT46 IPv4 inner", actionEndDT46, true},
	}
	for i, r := range rows {
		sid := net.ParseIP(fmt.Sprintf("fd00:5e:6%02x::1", i+1))
		prefix := sid.String() + "/128"
		if err := h.mapOps.CreateSidFunction(prefix, &SidFunctionEntry{Action: r.action}, NewSidAuxL3Vrf(dev), OwnerRPC); err != nil {
			t.Fatalf("create SID %s: %v", prefix, err)
		}
		t.Cleanup(func() { _ = h.mapOps.ForceDeleteSidFunction(prefix) })
		pkt, innerSrc, innerDst := decapPacket(t, sid, r.v4, false)
		ret, out := h.run(pkt)
		if got := e.tableOrLeak(ret, out); got != "VRF A" {
			t.Errorf("%s: ret %d, next hop from %s, want V's next hop (the iif rule applied)", r.name, ret, got)
		}
		verifyDecapsulated(t, out, innerSrc, innerDst, r.v4)
	}
}

// vrfLeakRoutes is how an operator sends a destination out of V on
// purpose: a route in V's own table (121) through a device in no VRF,
// vto-l, whose next hop is at vrfLeakMAC.
var vrfLeakRoutes = [][]string{
	{"-4", "route", "add", "203.0.113.0/24", "via", "10.250.48.2", "dev", "vto-l", "table", "121"},
	{"-6", "route", "add", "2001:db8:77::/48", "via", "fd00:5e:30::2", "dev", "vto-l", "table", "121"},
}

var vrfLeakMAC = net.HardwareAddr{0x02, 0x5e, 0x00, 0x00, 0x00, 0x30}

// tableOrLeak is table, naming the leak route's next hop "leak" and an
// XDP_DROP "dropped" (a miss must not reach the kernel either).
func (e *vrfSelectEnv) tableOrLeak(ret uint32, out []byte) string {
	if ret == XDP_DROP {
		return "dropped"
	}
	if ret == XDP_REDIRECT && bytes.Equal(out[0:6], vrfLeakMAC) {
		return "leak"
	}
	return e.table(ret, out)
}

// newVrfTableOnlyEnv builds, in a new namespace, VRF V (table 121, the
// vrfSelectEnv's VRF A, closed by an unreachable default unless open) and
// the main table with the same routes through another next hop, plus a main
// default route through that next hop (10.250.47.2, fd00:5e:2f::2 on
// vto-m-p), and vto-l, a device in no VRF with a resolved next hop that
// only vrfLeakRoutes use. Creating V adds the l3mdev rule at pref 1000.
func newVrfTableOnlyEnv(t *testing.T, open bool) *vrfSelectEnv {
	t.Helper()
	inNewNetns(t)
	enableIPForwarding(t)
	e := &vrfSelectEnv{}
	e.macA, _ = net.ParseMAC("02:5e:00:00:00:21")
	e.macMain, _ = net.ParseMAC("02:5e:00:00:00:2f")
	var err error
	if e.vrfA, err = vrfSelectTable(t, "vto-v", 121, 0x21, e.macA); err != nil {
		t.Fatal(err)
	}
	if _, err = vrfSelectTable(t, "vto-m", 0, 0x2f, e.macMain); err != nil {
		t.Fatal(err)
	}
	ipCmd(t, "-4", "route", "add", "default", "via", "10.250.47.2", "dev", "vto-m-p")
	ipCmd(t, "-6", "route", "add", "default", "via", "fd00:5e:2f::2", "dev", "vto-m-p")
	for _, args := range [][]string{
		{"link", "add", "vto-l", "type", "dummy"},
		{"link", "set", "vto-l", "up"},
		{"addr", "add", "10.250.48.1/24", "dev", "vto-l"},
		{"-6", "addr", "add", "fd00:5e:30::1/64", "dev", "vto-l", "nodad"},
		{"neigh", "replace", "10.250.48.2", "lladdr", vrfLeakMAC.String(), "dev", "vto-l", "nud", "permanent"},
		{"-6", "neigh", "replace", "fd00:5e:30::2", "lladdr", vrfLeakMAC.String(), "dev", "vto-l", "nud", "permanent"},
	} {
		ipCmd(t, args...)
	}
	if !open {
		for _, fam := range []string{"-4", "-6"} {
			ipCmd(t, fam, "route", "add", "unreachable", "default", "table", "121", "metric", "4278198272")
		}
	}
	return e
}

type vrfTableOnlyBehavior struct {
	name string
	// pkt installs the n-th SID of the behavior bound to vrf and returns
	// the packet for it; ok is false when the behavior cannot address the
	// host's destination.
	pkt func(t *testing.T, n int, vrf uint32) (pkt []byte, ok bool)
}

// vrfTableOnlyBehaviors lists every behavior whose lookup runs on the VRF
// device, each looking up dst4 or dst6. The SIDs they install are removed
// when the test ends.
func vrfTableOnlyBehaviors(h *xdpTestHelper, dst4, dst6 string) []vrfTableOnlyBehavior {
	const pluginSlot = uint32(32) // an endpoint plugin slot (>= ENDPOINT_PLUGIN_BASE)
	src := net.ParseIP("fd00:1:1::1")
	inner := func(v4 bool) (net.IP, net.IP, innerPacketType) {
		if v4 {
			return net.ParseIP("10.0.0.1"), net.ParseIP(dst4), innerTypeIPv4
		}
		return net.ParseIP("2001:db8:41::1"), net.ParseIP(dst6), innerTypeIPv6
	}
	encap := func(t *testing.T, sid net.IP, srh, v4 bool) []byte {
		t.Helper()
		s, d, typ := inner(v4)
		var pkt []byte
		var err error
		if srh {
			pkt, err = buildEncapsulatedPacket(src, sid, []net.IP{sid}, 0, s, d, typ)
		} else {
			pkt, err = buildEncapsulatedPacketNoSRH(src, sid, s, d, typ)
		}
		if err != nil {
			t.Fatal(err)
		}
		return pkt
	}
	install := func(t *testing.T, prefix string, entry *SidFunctionEntry, aux *SidAuxEntry) {
		t.Helper()
		if err := h.mapOps.CreateSidFunction(prefix, entry, aux, OwnerRPC); err != nil {
			t.Fatalf("create SID %s: %v", prefix, err)
		}
		t.Cleanup(func() { _ = h.mapOps.ForceDeleteSidFunction(prefix) })
	}
	builtin := func(name string, action uint8, srh, v4 bool) vrfTableOnlyBehavior {
		return vrfTableOnlyBehavior{name, func(t *testing.T, n int, vrf uint32) ([]byte, bool) {
			sid := net.ParseIP(fmt.Sprintf("fd00:5e:5%02x::1", n))
			install(t, sid.String()+"/128", &SidFunctionEntry{Action: action}, SidAuxMarkVrfDevice(NewSidAuxL3Vrf(vrf)))
			return encap(t, sid, srh, v4), true
		}}
	}
	plugin := func(name string, prog *ebpf.Program, v4 bool) vrfTableOnlyBehavior {
		return vrfTableOnlyBehavior{name, func(t *testing.T, n int, vrf uint32) ([]byte, bool) {
			if err := h.objs.SidEndpointProgs.Update(pluginSlot, prog, ebpf.UpdateAny); err != nil {
				t.Fatalf("load the built-in into the plugin slot: %v", err)
			}
			t.Cleanup(func() { _ = h.objs.SidEndpointProgs.Delete(pluginSlot) })
			sid := net.ParseIP(fmt.Sprintf("fd00:5e:5%02x::1", n))
			entry := &SidFunctionEntry{Action: uint8(pluginSlot)}
			install(t, sid.String()+"/128", entry, NewSidAuxL3Vrf(0))
			h.grantPluginEndtVrf(uint32(entry.AuxIndex), vrf)
			return encap(t, sid, true, v4), true
		}}
	}
	endT := func(t *testing.T, n int, flavor uint8, vrf uint32) net.IP {
		sid := net.ParseIP(fmt.Sprintf("fd00:5e:4%02x::1", n))
		install(t, sid.String()+"/128", &SidFunctionEntry{Action: actionEndT, Flavor: flavor}, SidAuxMarkVrfDevice(NewSidAuxL3Vrf(vrf)))
		return sid
	}
	// uT SID fd00:5e:3<n>::/48 (F3216); its next uSID 0x0101 shifts the DA
	// to fd00:5e:101::, which both tables route like vrfSelDst6.
	uT := func(t *testing.T, n int, flavor uint8, vrf uint32) net.IP {
		sid := net.ParseIP(fmt.Sprintf("fd00:5e:3%02x::", n))
		install(t, sid.String()+"/48", &SidFunctionEntry{Action: actionEndUt, Flavor: flavor}, SidAuxMarkVrfDevice(NewSidAuxUsidVrf(vrf, usidBlockLenBytes)))
		return sid
	}
	// End.T(REP) for C-SID 0x5e0001<n> (LNFL 32); replDA addresses it, in
	// fd00:aabb:ccdd::/48, which both tables route.
	tRep := func(t *testing.T, n int, flavor uint8, vrf uint32) uint32 {
		csid := uint32(0x5e000100 | n)
		install(t, replDA(csid, 0).String()+"/80", &SidFunctionEntry{Action: actionEndReplace, Flavor: flavor}, SidAuxMarkVrfDevice(NewSidAuxReplaceVrf(vrf, replBlockBytes, 4)))
		return csid
	}
	return []vrfTableOnlyBehavior{
		builtin("End.DT4", actionEndDT4, true, true),
		builtin("End.DT6", actionEndDT6, true, false),
		builtin("End.DT46 IPv4 inner", actionEndDT46, true, true),
		builtin("End.DT46 IPv6 inner", actionEndDT46, true, false),
		builtin("End.DT4 no SRH", actionEndDT4, false, true),
		builtin("End.DT6 no SRH", actionEndDT6, false, false),
		plugin("plugin End.DT4 grant", h.objs.TailcallEndpointEndDt4, true),
		plugin("plugin End.DT6 grant", h.objs.TailcallEndpointEndDt6, false),
		plugin("plugin End.DX4 grant", h.objs.TailcallEndpointEndDx4, true),
		plugin("plugin End.DX6 grant", h.objs.TailcallEndpointEndDx6, false),
		{"End.T SRH step", func(t *testing.T, n int, vrf uint32) ([]byte, bool) {
			sid := endT(t, n, 0, vrf)
			pkt, err := buildSRv6Packet(src, sid, []net.IP{net.ParseIP(dst6), sid}, 1)
			if err != nil {
				t.Fatal(err)
			}
			return pkt, true
		}},
		{"End.T USD IPv4 inner", func(t *testing.T, n int, vrf uint32) ([]byte, bool) {
			return encap(t, endT(t, n, flavorUSD, vrf), true, true), true
		}},
		{"End.T USD IPv6 inner", func(t *testing.T, n int, vrf uint32) ([]byte, bool) {
			return encap(t, endT(t, n, flavorUSD, vrf), true, false), true
		}},
		{"End then a local End.DT4", func(t *testing.T, n int, vrf uint32) ([]byte, bool) {
			end, dt4 := net.ParseIP(fmt.Sprintf("fd00:5e:6%02x::1", n)), net.ParseIP(fmt.Sprintf("fd00:5e:6%02x::4", n))
			install(t, end.String()+"/128", &SidFunctionEntry{Action: actionEnd}, nil)
			install(t, dt4.String()+"/128", &SidFunctionEntry{Action: actionEndDT4}, SidAuxMarkVrfDevice(NewSidAuxL3Vrf(vrf)))
			s, d, typ := inner(true)
			pkt, err := buildEncapsulatedPacket(src, end, []net.IP{dt4, end}, 1, s, d, typ)
			if err != nil {
				t.Fatal(err)
			}
			return pkt, true
		}},
		{"End.T USD no SRH IPv4 inner", func(t *testing.T, n int, vrf uint32) ([]byte, bool) {
			return encap(t, endT(t, n, flavorUSD, vrf), false, true), true
		}},
		{"End.T USD no SRH IPv6 inner", func(t *testing.T, n int, vrf uint32) ([]byte, bool) {
			return encap(t, endT(t, n, flavorUSD, vrf), false, false), true
		}},
		{"uT shift", func(t *testing.T, n int, vrf uint32) ([]byte, bool) {
			if dst6 != vrfSelDst6 {
				return nil, false // the shifted DA is fixed: a routed one
			}
			da := append(net.IP{}, uT(t, n, 0, vrf)...)
			da[6], da[7] = 0x01, 0x01
			pkt, err := buildUsidIPv6Packet(src, da, 64)
			if err != nil {
				t.Fatal(err)
			}
			return pkt, true
		}},
		{"End.T(REP) advance", func(t *testing.T, n int, vrf uint32) ([]byte, bool) {
			if dst6 != vrfSelDst6 {
				return nil, false // the advanced DA is fixed: a routed one
			}
			segs := []net.IP{mkContainer32(0, 0, 0, 0), mkContainer32(0x510500aa, 0x510500bb, 0x510500cc, 0x510500dd)}
			pkt, err := buildSRv6Packet(src, replDA(tRep(t, n, 0, vrf), 2), segs, 1)
			if err != nil {
				t.Fatal(err)
			}
			return pkt, true
		}},
		{"End.T(REP) USD IPv6 inner", func(t *testing.T, n int, vrf uint32) ([]byte, bool) {
			s, d, typ := inner(false)
			pkt, err := buildEncapsulatedPacket(src, replDA(tRep(t, n, flavorUSD, vrf), 0), []net.IP{mkContainer32(0, 0, 0, 0)}, 0, s, d, typ)
			if err != nil {
				t.Fatal(err)
			}
			return pkt, true
		}},
		{"uT USD no SRH IPv4 inner", func(t *testing.T, n int, vrf uint32) ([]byte, bool) {
			return encap(t, uT(t, n, flavorUSD, vrf), false, true), true
		}},
		{"uT USD no SRH IPv6 inner", func(t *testing.T, n int, vrf uint32) ([]byte, bool) {
			return encap(t, uT(t, n, flavorUSD, vrf), false, false), true
		}},
	}
}
