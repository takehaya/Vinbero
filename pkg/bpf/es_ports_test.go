package bpf

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	vinberov1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

func TestPlanBdLocalEsi(t *testing.T) {
	es1, es2 := [ESILen]byte{1}, [ESILen]byte{2}
	var plain [ESILen]byte
	ac := func(ifindex uint32, vlan uint16, esi [ESILen]byte) bdAC {
		return bdAC{key: HeadendL2Key{Ifindex: ifindex, VlanId: vlan}, esi: esi}
	}

	if p := planBdLocalEsi([]bdAC{ac(1, 0, plain), ac(2, 0, plain)}); p.ok {
		t.Fatalf("BD without a port on a segment: %+v, want none", p)
	}
	if p := planBdLocalEsi([]bdAC{ac(2, 0, es1), ac(1, 0, es1)}); !p.ok || p.esi != es1 || p.table != nil {
		t.Fatalf("BD whose ports are all on one segment: %+v, want its ESI and no table", p)
	}

	// The lowest key on a segment names the BD's ESI.
	p := planBdLocalEsi([]bdAC{ac(5, 100, plain), ac(3, 100, es2), ac(4, 100, es1), ac(6, 100, es2)})
	if !p.ok || p.esi != es2 || p.table == nil {
		t.Fatalf("mixed BD: %+v, want ESI %x and a table", p, es2)
	}
	tb := p.table
	if tb.Nports != 4 || tb.Nesis != 2 || tb.Nplain != 1 {
		t.Fatalf("table: %d ports, %d segments, %d plain; want 4, 2, 1", tb.Nports, tb.Nesis, tb.Nplain)
	}
	want := []struct {
		ifindex uint32
		esi     [ESILen]byte
	}{{3, es2}, {4, es1}, {5, plain}, {6, es2}}
	for i, w := range want {
		got := tb.Port[i]
		if got.Ifindex != w.ifindex {
			t.Fatalf("port %d: device %d, want %d", i, got.Ifindex, w.ifindex)
		}
		if w.esi == plain {
			if got.Es != bdEsPortPlain {
				t.Fatalf("port %d: segment %d, want none", i, got.Es)
			}
			continue
		}
		if got.Es >= tb.Nesis || tb.Esi[got.Es].Esi != w.esi {
			t.Fatalf("port %d: segment %d, want %x", i, got.Es, w.esi)
		}
	}

	// ACs with different VLAN IDs: the copies would carry the sender's tag
	// where the bridge may rewrite it.
	if p := planBdLocalEsi([]bdAC{ac(1, 100, es1), ac(2, 200, plain)}); !p.ok || p.esi != es1 || p.table != nil || p.overflow == "" {
		t.Fatalf("BD with ACs of different VLAN IDs: %+v, want its ESI, no table and the reason", p)
	}
	if p := planBdLocalEsi([]bdAC{ac(1, 100, es1), ac(1, 200, plain)}); p.table != nil || p.overflow == "" {
		t.Fatalf("BD with two VLANs on one device: %+v, want no table and the reason", p)
	}

	var many []bdAC
	for i := range bdEsMaxPorts + 1 {
		esi := plain
		if i == 0 {
			esi = es1
		}
		many = append(many, ac(uint32(i+1), 0, esi))
	}
	if p := planBdLocalEsi(many); !p.ok || p.table != nil || p.overflow == "" {
		t.Fatalf("BD beyond the table's ports: %+v, want its ESI, no table and the overflow", p)
	}
	many = many[:0]
	for i := range bdEsMaxESIs + 1 {
		many = append(many, ac(uint32(i+1), 0, [ESILen]byte{byte(i + 1)}))
	}
	if p := planBdLocalEsi(many); !p.ok || p.table != nil || p.overflow == "" {
		t.Fatalf("BD beyond the table's segments: %+v, want its ESI, no table and the overflow", p)
	}
}

// The map entries follow the BD's ACs: a plain AC joining a BD whose ports
// are all on a segment makes it mixed, and leaving makes it uniform again.
func TestDeriveBdLocalEsiFollowsACs(t *testing.T) {
	h := newXDPTestHelper(t)
	es1 := [ESILen]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}
	entry := &HeadendEntry{Mode: uint8(vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2), NumSegments: 1, BdId: 100}
	state := func() (BpfBdLocalEsiVal, bool, bool) {
		t.Helper()
		var v BpfBdLocalEsiVal
		var tb BpfBdEsPorts
		hasV := h.objs.BdLocalEsiMap.Lookup(uint32(100), &v) == nil
		hasT := h.objs.BdEsPortMap.Lookup(uint32(100), &tb) == nil
		return v, hasV, hasT
	}
	must(t, "ES AC", h.mapOps.CreateHeadendL2(11, 100, entry, es1))
	if v, hasV, hasT := state(); !hasV || v.Esi != es1 || v.Flags != 0 || hasT {
		t.Fatalf("all ports on the segment: entry %v %+v, table %v; want the ESI without the mixed flag, no table", hasV, v, hasT)
	}
	must(t, "plain AC", h.mapOps.CreateHeadendL2(12, 100, entry, [ESILen]byte{}))
	if v, hasV, hasT := state(); !hasV || v.Flags != bdLocalEsiMixed || !hasT {
		t.Fatalf("plain AC joined: entry %v %+v, table %v; want the mixed flag and a table", hasV, v, hasT)
	}
	must(t, "plain AC leaves", h.mapOps.DeleteHeadendL2(12, 100))
	if v, hasV, hasT := state(); !hasV || v.Flags != 0 || hasT {
		t.Fatalf("plain AC left: entry %v %+v, table %v; want no mixed flag and no table", hasV, v, hasT)
	}
	must(t, "ES AC leaves", h.mapOps.DeleteHeadendL2(11, 100))
	if _, hasV, hasT := state(); hasV || hasT {
		t.Fatalf("no AC left: entry %v, table %v; want neither", hasV, hasT)
	}
}

// A BD whose ACs are on different segments and that gets no port table is
// warned about once, with the advice that gives it one: every AC of the BD
// on the same VLAN ID. Two ACs of one port and ACs of separate ports with
// different VLAN IDs are the same case. A BD with a table, or with all of
// its ACs on one segment, gets no warning; a BD that got a table is warned
// about again when it loses it. CheckBdLocalEsi warns at start about every
// such BD in the maps not warned about yet, including ACs written past the
// derivation (left pinned by a version that saved no circuits), and writes
// no map.
func TestBdLocalEsiOverflowWarning(t *testing.T) {
	h := newXDPTestHelper(t)
	core, logs := observer.New(zap.WarnLevel)
	h.mapOps.sidLogger = zap.New(core)
	es1, es2 := [ESILen]byte{0, 0xe1, 1}, [ESILen]byte{0, 0xe2, 2}
	var plain [ESILen]byte
	entry := func(bd uint16) *HeadendEntry {
		return &HeadendEntry{Mode: uint8(vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2), NumSegments: 1, BdId: bd}
	}
	const warning = "bridge domain mixes ports of an Ethernet Segment"
	warned := func() []string {
		t.Helper()
		var bds []string
		for _, e := range logs.TakeAll() {
			if !strings.Contains(e.Message, warning) {
				t.Fatalf("other warning: %s", e.Message)
			}
			if !strings.Contains(e.Message, "give every AC of the bridge domain the same VLAN ID") {
				t.Errorf("warning without the advice of one VLAN ID: %s", e.Message)
			}
			f := e.ContextMap()
			if r, _ := f["reason"].(string); r == "" || f["esi"] != FormatESI(es1) {
				t.Errorf("fields %v, want the reason and ESI %s", f, FormatESI(es1))
			}
			bds = append(bds, fmt.Sprint(f["bd_id"]))
		}
		return bds
	}

	must(t, "ES-1 on eth11", h.mapOps.CreateHeadendL2(11, 100, entry(100), es1))
	must(t, "ES-2 on eth12", h.mapOps.CreateHeadendL2(12, 100, entry(100), es2))
	if got := warned(); len(got) != 0 {
		t.Fatalf("one VLAN ID on ports of their own: warned for BDs %v", got)
	}
	must(t, "plain on eth16 VLAN 200", h.mapOps.CreateHeadendL2(16, 200, entry(100), plain))
	if got := warned(); !slices.Equal(got, []string{"100"}) {
		t.Fatalf("a BD with a table, joined by another VLAN ID: warned for BDs %v, want 100", got)
	}
	must(t, "ES-1 on eth11 VLAN 200", h.mapOps.CreateHeadendL2(11, 200, entry(200), es1))
	must(t, "ES-1 on eth11 VLAN 300", h.mapOps.CreateHeadendL2(11, 300, entry(200), es1))
	if got := warned(); len(got) != 0 {
		t.Fatalf("one segment on one port: warned for BDs %v", got)
	}
	must(t, "ES-2 on eth11 VLAN 300", h.mapOps.CreateHeadendL2(11, 300, entry(200), es2))
	if got := warned(); !slices.Equal(got, []string{"200"}) {
		t.Fatalf("two segments on one port: warned for BDs %v, want 200", got)
	}
	must(t, "plain on eth12 VLAN 400", h.mapOps.CreateHeadendL2(12, 400, entry(200), plain))
	if got := warned(); len(got) != 0 {
		t.Fatalf("a third AC: warned again for BDs %v", got)
	}
	must(t, "eth11 VLAN 300 leaves", h.mapOps.DeleteHeadendL2(11, 300))
	must(t, "eth12 VLAN 400 leaves", h.mapOps.DeleteHeadendL2(12, 400))
	must(t, "ES-2 on eth11 VLAN 300 again", h.mapOps.CreateHeadendL2(11, 300, entry(200), es2))
	if got := warned(); !slices.Equal(got, []string{"200"}) {
		t.Fatalf("one segment, then two again: warned for BDs %v, want 200", got)
	}
	must(t, "ES-1 on eth13 VLAN 100", h.mapOps.CreateHeadendL2(13, 100, entry(300), es1))
	must(t, "plain on eth14 VLAN 200", h.mapOps.CreateHeadendL2(14, 200, entry(300), plain))
	if got := warned(); !slices.Equal(got, []string{"300"}) {
		t.Fatalf("ports of their own with different VLAN IDs: warned for BDs %v, want 300", got)
	}

	// Past the derivation: BD 400 has no bd_local_esi entry.
	for _, ac := range []bdAC{{HeadendL2Key{Ifindex: 15, VlanId: 100}, es1, 0}, {HeadendL2Key{Ifindex: 15, VlanId: 200}, plain, 0}} {
		must(t, "put headend_l2", h.objs.HeadendL2Map.Put(&ac.key, entry(400)))
		if ac.esi != plain {
			must(t, "put headend_l2 ESI", h.objs.HeadendL2ExtMap.Put(&ac.key, &BpfHeadendL2ExtVal{Esi: ac.esi}))
		}
	}
	must(t, "CheckBdLocalEsi", h.mapOps.CheckBdLocalEsi())
	if got := warned(); !slices.Equal(got, []string{"400"}) {
		t.Fatalf("at start: warned for BDs %v, want 400 only", got)
	}
	// A BD with a table and one on a single segment stay silent at start.
	must(t, "ES-1 on eth17", h.mapOps.CreateHeadendL2(17, 100, entry(500), es1))
	must(t, "ES-2 on eth18", h.mapOps.CreateHeadendL2(18, 100, entry(500), es2))
	must(t, "ES-1 on eth19 VLAN 100", h.mapOps.CreateHeadendL2(19, 100, entry(600), es1))
	must(t, "ES-1 on eth19 VLAN 200", h.mapOps.CreateHeadendL2(19, 200, entry(600), es1))
	if got := warned(); len(got) != 0 {
		t.Fatalf("a BD with a table and one on one segment: warned for BDs %v", got)
	}
	h.mapOps.bdLocalEsiWarned = nil // a start after a restart of the daemon
	must(t, "CheckBdLocalEsi", h.mapOps.CheckBdLocalEsi())
	if got := warned(); !slices.Equal(got, []string{"100", "200", "300", "400"}) {
		t.Fatalf("at a fresh start: warned for BDs %v, want 100, 200, 300 and 400", got)
	}
	var v BpfBdLocalEsiVal
	if err := h.objs.BdLocalEsiMap.Lookup(uint32(400), &v); !errors.Is(err, ebpf.ErrKeyNotExist) {
		t.Fatalf("CheckBdLocalEsi wrote bd_local_esi of BD 400: %+v, %v", v, err)
	}
}

// esPortCase is a BD (100) with an End.DT2M SID whose ports are the ACs
// below on devices 11.., and ES-1 locally attached with this PE at
// esLocal.
type esPortCase struct {
	h      *xdpTestHelper
	es1    [ESILen]byte
	es2    [ESILen]byte
	local  [IPv6AddrLen]byte
	other  [IPv6AddrLen]byte
	sender [IPv6AddrLen]byte
}

const esPortSID = "fd00:1:100::10"

var xdpStatsConstants = map[string]any{"enable_stats": uint8(1)}

func newEsPortCase(t *testing.T, h *xdpTestHelper, acs ...[ESILen]byte) *esPortCase {
	t.Helper()
	c := &esPortCase{h: h, es1: [ESILen]byte{0, 0xe1, 1}, es2: [ESILen]byte{0, 0xe2, 2}}
	c.local, _ = ParseIPv6("fd00:a::2")
	c.other, _ = ParseIPv6("fd00:a::1")
	c.sender, _ = ParseIPv6("fd00:a::1")
	h.createSidFunctionWithBD(esPortSID+"/128", actionEndDT2M, 100)
	for _, es := range [][ESILen]byte{c.es1, c.es2} {
		must(t, "CreateEsi", h.mapOps.CreateEsi(es, NewEsiEntry(EsiConfig{LocalAttached: true, LocalPeSrcAddr: c.local})))
	}
	for i, esi := range acs {
		entry := &HeadendEntry{Mode: uint8(vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2), NumSegments: 1, SrcAddr: c.local, BdId: 100}
		must(t, "CreateHeadendL2", h.mapOps.CreateHeadendL2(uint32(11+i), 100, entry, esi))
	}
	return c
}

func (c *esPortCase) df(t *testing.T, esi [ESILen]byte, df [IPv6AddrLen]byte) {
	t.Helper()
	must(t, "CreateEsi", c.h.mapOps.CreateEsi(esi, NewEsiEntry(EsiConfig{LocalAttached: true, LocalPeSrcAddr: c.local, DfPeSrcAddr: df})))
}

func (c *esPortCase) frame(t *testing.T, noSRH bool) []byte {
	t.Helper()
	var pkt []byte
	var err error
	if noSRH {
		pkt, err = buildL2EncapsulatedPacketNoSRH(net.IP(c.sender[:]), net.ParseIP(esPortSID), 100, net.ParseIP("10.0.0.1"), net.ParseIP("192.0.2.100"), true)
	} else {
		pkt, err = buildL2EncapsulatedPacket(net.IP(c.sender[:]), net.ParseIP(esPortSID), []net.IP{net.ParseIP(esPortSID)}, 0, 100, net.ParseIP("10.0.0.1"), net.ParseIP("192.0.2.100"), true)
	}
	must(t, "build the frame", err)
	return pkt
}

// run runs the frame and returns the action and the hand-over metadata
// (nil without one: no metadata, or the 4 zero bytes vinbero_main writes on
// entry).
func (c *esPortCase) run(t *testing.T, pkt []byte) (uint32, []byte) {
	t.Helper()
	out := &xdpMdCtx{}
	opts := ebpf.RunOptions{
		Data: pkt, DataOut: make([]byte, 1600),
		Context:    xdpMdCtx{DataEnd: uint32(len(pkt)), IngressIfindex: 1},
		ContextOut: out,
	}
	ret, err := c.h.objs.VinberoMain.Run(&opts)
	must(t, "run", err)
	if out.Data == 0 || out.Data == ownPassMetaLen {
		return ret, nil
	}
	return ret, opts.DataOut[:out.Data]
}

// End.DT2M leaves out the ports of a segment, not the whole BD: a frame
// from a PE on the segment (split horizon) or into a segment this PE is not
// the DF of still reaches the BD's other ports. A flood goes to tc with the
// sender (DECAP_META_KIND_ES_FLOOD); a known unicast to a port left out is
// dropped, to another port delivered.
func TestXDPProgEndDT2MLeavesOutOnlyTheSegmentsPorts(t *testing.T) {
	for _, mode := range []struct {
		name   string
		consts map[string]any
	}{{"tc", xdpStatsConstants}, {"xdp", xdpBumConstants}} {
		for _, noSRH := range []bool{false, true} {
			name := mode.name + "/SRH"
			if noSRH {
				name = mode.name + "/noSRH"
			}
			t.Run(name, func(t *testing.T) {
				testDT2MPerPort(t, mode.consts, noSRH)
			})
		}
	}
}

func testDT2MPerPort(t *testing.T, consts map[string]any, noSRH bool) {
	dst := net.HardwareAddr{0, 0, 0, 0, 0, 2}
	var plain [ESILen]byte
	for _, tc := range []struct {
		name     string
		member   bool // the sender is on ES-1 (RT4)
		nonDF    bool // this PE is not ES-1's DF
		oif      uint32
		want     uint32
		handed   bool
		statName string
	}{
		{name: "flood from a PE on the segment", member: true, want: XDP_PASS, handed: true},
		{name: "flood into a non-DF segment", nonDF: true, want: XDP_PASS, handed: true},
		// No bridge and no port map in the BD: nowhere to flood to.
		{name: "flood with nothing left out", want: XDP_DROP, statName: "L2_NO_FLOOD_DROP"},
		{name: "unicast to a plain port from a PE on the segment", member: true, oif: 12, want: XDP_REDIRECT},
		{name: "unicast to the segment's port from a PE on it", member: true, oif: 11, want: XDP_DROP, statName: "SPLIT_HORIZON_RX"},
		{name: "unicast to the non-DF segment's port", nonDF: true, oif: 11, want: XDP_DROP, statName: "NON_DF_DROP"},
		// A device the table does not know (a VLAN device on a port, say):
		// flooded to the ports left in.
		{name: "unicast to a device that is not a port", member: true, oif: 13, want: XDP_PASS, handed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newXDPTestHelperWithConstants(t, consts)
			c := newEsPortCase(t, h, [ESILen]byte{0, 0xe1, 1}, plain)
			if tc.member {
				must(t, "CreateEsiPeer", h.mapOps.CreateEsiPeer(c.es1, c.sender))
			}
			if tc.nonDF {
				c.df(t, c.es1, c.other)
			}
			if tc.oif != 0 {
				h.createFdbEntry(100, dst, tc.oif)
			}
			ret, meta := c.run(t, c.frame(t, noSRH))
			if ret != tc.want {
				t.Fatalf("action %d, want %d", ret, tc.want)
			}
			if got := len(meta) == 32 && meta[28] == 4; got != tc.handed {
				t.Fatalf("handed to tc %v (metadata %x), want %v", got, meta, tc.handed)
			}
			if tc.handed {
				if bd := uint32(meta[0]) | uint32(meta[1])<<8; bd != 100 || !bytes.Equal(meta[12:28], c.sender[:]) {
					t.Fatalf("hand-over for bd %d from %x, want bd 100 from %x", bd, meta[12:28], c.sender)
				}
				if n := statCount(t, h.mapOps, "ES_FLOOD_HANDED"); n != 1 {
					t.Fatalf("ES_FLOOD_HANDED %d, want 1", n)
				}
			}
			if tc.statName != "" {
				if n := statCount(t, h.mapOps, tc.statName); n != 1 {
					t.Fatalf("%s %d, want 1", tc.statName, n)
				}
			}
		})
	}
}

// A frame from a PE that shares a segment of the BD, delivered to the other
// ports, does not teach this PE its source MAC as remote: the host may be
// on the segment, local here. From a PE that shares none, it does.
func TestXDPProgEndDT2MLearnsNotFromAPEOnTheSegment(t *testing.T) {
	src := net.HardwareAddr{0, 0, 0, 0, 0, 1} // the inner frame's source
	for _, member := range []bool{true, false} {
		h := newXDPTestHelperWithStats(t)
		c := newEsPortCase(t, h, [ESILen]byte{0, 0xe1, 1}, [ESILen]byte{})
		peer := &HeadendEntry{Mode: uint8(vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2), NumSegments: 1, SrcAddr: c.local}
		must(t, "CreateBdPeer", h.mapOps.CreateBdPeer(100, 0, peer, [ESILen]byte{}, c.sender, true))
		if member {
			must(t, "CreateEsiPeer", h.mapOps.CreateEsiPeer(c.es1, c.sender))
		} else {
			c.df(t, c.es1, c.other)
		}
		// The host is on the segment's port here.
		must(t, "put the local entry", h.objs.FdbMap.Put(buildFdbKey(100, src), &FdbEntry{Oif: 11, BdId: 100, LastSeen: CurrentKtimeNs()}))
		if ret, meta := c.run(t, c.frame(t, false)); ret != XDP_PASS || meta == nil {
			t.Fatalf("member %v: action %d, metadata %x; want a hand-over", member, ret, meta)
		}
		var got FdbEntry
		must(t, "read the entry", h.objs.FdbMap.Lookup(buildFdbKey(100, src), &got))
		if remote := got.IsRemote != 0; remote == member {
			t.Fatalf("member %v: entry %+v, want remote %v", member, got, !member)
		}
	}
}

// Nine segments exceed the port table. ES-1 decides forwarding, but the
// local source belongs to ES-2. Only a member of ES-2 should keep it local.
func TestXDPProgEndDT2MSharedSourceBeyondPortTable(t *testing.T) {
	h := newXDPTestHelperWithStats(t)
	c := newEsPortCase(t, h)
	m := h.mapOps
	for i := 0; i <= bdEsMaxESIs; i++ {
		id := [ESILen]byte{0, byte(i + 1)}
		es := NewEsiEntry(EsiConfig{LocalAttached: true, LocalPeSrcAddr: c.local, DfPeSrcAddr: c.local})
		es.SetAutoESIRoutes(true)
		must(t, "automatic segment", m.CreateEsi(id, es))
		must(t, "circuit", m.CreateHeadendL2(uint32(11+i), 100, headendL2TestEntry(100), id))
	}
	peer := headendL2TestEntry(0)
	peer.SrcAddr = c.local
	must(t, "remote peer", m.CreateBdPeer(100, 0, peer, [ESILen]byte{}, c.sender, true))
	second := [ESILen]byte{0, 2}
	must(t, "member of ES-2", m.CreateEsiPeer(second, c.sender))
	h.createFdbEntry(100, net.HardwareAddr{0, 0, 0, 0, 0, 2}, 11)
	key := buildFdbKey(100, net.HardwareAddr{0, 0, 0, 0, 0, 1})
	for _, member := range []bool{true, false} {
		if !member {
			must(t, "withdraw RT4", m.DeleteEsiPeer(second, c.sender))
		}
		for _, noSRH := range []bool{false, true} {
			before := FdbEntry{Oif: 12, PeerIndex: 100, BdId: 100, LastSeen: CurrentKtimeNs()}
			must(t, "learn on ES-2", h.objs.FdbMap.Put(key, &before))
			if ret, _ := h.run(c.frame(t, noSRH)); ret != XDP_REDIRECT {
				t.Fatalf("noSRH %t, member %t: action %d, want redirect", noSRH, member, ret)
			}
			// When both MACs match, the previous remote learn made
			// this a flood. Keeping the row must not redirect it.
			if member {
				pkt := c.frame(t, noSRH)
				inner := ethHeaderLen + ipv6HeaderLen
				if !noSRH {
					inner += srhBaseLen + ipv6AddrLen
				}
				copy(pkt[inner:inner+6], pkt[inner+6:inner+12])
				delta := statDelta(t, h)
				if ret, _ := h.run(pkt); ret != XDP_DROP || delta("L2_NO_FLOOD_DROP") != 1 {
					t.Errorf("noSRH %t: matching MACs: action %d, want flood without a target", noSRH, ret)
				}
			}
			var got FdbEntry
			must(t, "read source", h.objs.FdbMap.Lookup(key, &got))
			if member && got != before {
				t.Errorf("noSRH %t: member changed local row from %+v to %+v", noSRH, before, got)
			}
			if !member && (got.IsRemote != 1 || got.PeerIndex != 0) {
				t.Errorf("noSRH %t: missed move after RT4 withdrawal: %+v", noSRH, got)
			}
		}
	}
}

// The sender's reverse entry names ES-1, which it shares with this PE. In a
// BD with per-port verdicts, once RT4 lists it on ES-1, RT4 alone decides:
// ES-2, which it does not share, keeps its ports. Without RT4 the reverse
// entry leaves out every segment, as it cannot tell which ones it shares.
func TestXDPProgEndDT2MReverseEntryDefersToRT4(t *testing.T) {
	dst := net.HardwareAddr{0, 0, 0, 0, 0, 2}
	for _, rt4 := range []bool{true, false} {
		h := newXDPTestHelperWithStats(t)
		c := newEsPortCase(t, h, [ESILen]byte{0, 0xe1, 1}, [ESILen]byte{0, 0xe2, 2}, [ESILen]byte{})
		peer := &HeadendEntry{Mode: uint8(vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2), NumSegments: 1, SrcAddr: c.local}
		must(t, "CreateBdPeer", h.mapOps.CreateBdPeer(100, 0, peer, c.es1, c.sender, true))
		if rt4 {
			must(t, "CreateEsiPeer", h.mapOps.CreateEsiPeer(c.es1, c.sender))
		}
		h.createFdbEntry(100, dst, 12) // on ES-2
		ret, _ := c.run(t, c.frame(t, false))
		want := uint32(XDP_REDIRECT)
		if !rt4 {
			want = XDP_DROP
		}
		if ret != want {
			t.Fatalf("RT4 %v: unicast to ES-2's port: action %d, want %d", rt4, ret, want)
		}
	}
}

// The same malformed SRH must have the same drop reason even if split
// horizon or the DF check would have excluded every port.
func TestXDPProgEndDT2MSRHFilter(t *testing.T) {
	h := newXDPTestHelperWithStats(t)
	c := newEsPortCase(t, h, [ESILen]byte{0, 0xe1, 1})
	c.df(t, c.es1, c.other)
	const srh = ethHeaderLen + ipv6HeaderLen
	for _, esDrop := range []string{"NON_DF_DROP", "SPLIT_HORIZON_RX"} {
		if esDrop == "SPLIT_HORIZON_RX" {
			must(t, "sender on ES-1", h.mapOps.CreateEsiPeer(c.es1, c.sender))
		}
		for _, tc := range []struct {
			name, reason string
			nh, sl, last byte
			shortPayload bool
			shortFrame   bool
		}{
			{name: "Segments Left", reason: "SEGMENTS_LEFT_DROP", nh: 143, sl: 1},
			{name: "SL before protocol", reason: "SEGMENTS_LEFT_DROP", nh: 41, sl: 1},
			{name: "Next Header", reason: "DECAP_PROTO_DROP", nh: 41},
			{name: "protocol before length", reason: "DECAP_PROTO_DROP", nh: 41, last: 1},
			{name: "Last Entry", reason: "PKT_PARSE_DROP", nh: 143, last: 1},
			{name: "Payload Length", reason: "PKT_PARSE_DROP", nh: 143, shortPayload: true},
			{name: "truncated list", reason: "PKT_PARSE_DROP", nh: 143, shortFrame: true},
			{name: "valid Ethernet", reason: esDrop, nh: 143},
		} {
			t.Run(esDrop+"/"+tc.name, func(t *testing.T) {
				pkt := c.frame(t, false)
				pkt[srh], pkt[srh+3], pkt[srh+4] = tc.nh, tc.sl, tc.last
				const short = srhBaseLen + ipv6AddrLen - 1
				if tc.shortPayload {
					pkt[ethHeaderLen+5] = short
				}
				if tc.shortFrame {
					pkt = pkt[:srh+short]
				}
				delta := statDelta(t, h)
				if ret, out := h.run(pkt); ret != XDP_DROP || !bytes.Equal(pkt, out) {
					t.Fatalf("action %d, changed %v, want DROP before decap", ret, !bytes.Equal(pkt, out))
				}
				for _, name := range []string{"DROP", "SEGMENTS_LEFT_DROP", "DECAP_PROTO_DROP", "PKT_PARSE_DROP", "NON_DF_DROP", "SPLIT_HORIZON_RX"} {
					var want uint64
					if name == "DROP" || name == tc.reason {
						want = 1
					}
					if got := delta(name); got != want {
						t.Errorf("%s +%d, want +%d", name, got, want)
					}
				}
			})
		}
	}
}

// A BD whose ports are all on segments takes the verdict for the whole frame
// when every segment is left out, and it costs no hand-over.
func TestXDPProgEndDT2MDropsWhenEveryPortIsLeftOut(t *testing.T) {
	for _, tc := range []struct {
		name   string
		acs    int  // 1: both ports on ES-1, 2: one on ES-1, one on ES-2
		member bool // the sender is on ES-1
		nonDF2 bool // this PE is not ES-2's DF
		want   uint32
		handed bool
	}{
		{name: "one segment, sender on it", acs: 1, member: true, want: XDP_DROP},
		{name: "two segments, sender on one, non-DF of the other", acs: 2, member: true, nonDF2: true, want: XDP_DROP},
		{name: "two segments, sender on one", acs: 2, member: true, want: XDP_PASS, handed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newXDPTestHelperWithStats(t)
			c := newEsPortCase(t, h)
			acs := [][ESILen]byte{c.es1, c.es1}
			if tc.acs == 2 {
				acs[1] = c.es2
			}
			for i, esi := range acs {
				entry := &HeadendEntry{Mode: uint8(vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2), NumSegments: 1, SrcAddr: c.local, BdId: 100}
				must(t, "CreateHeadendL2", h.mapOps.CreateHeadendL2(uint32(11+i), 100, entry, esi))
			}
			if tc.member {
				must(t, "CreateEsiPeer", h.mapOps.CreateEsiPeer(c.es1, c.sender))
			}
			if tc.nonDF2 {
				c.df(t, c.es2, c.other)
			}
			ret, meta := c.run(t, c.frame(t, false))
			if ret != tc.want || (meta != nil) != tc.handed {
				t.Fatalf("action %d, metadata %x; want %d, handed %v", ret, meta, tc.want, tc.handed)
			}
			if tc.want == XDP_DROP {
				if n := statCount(t, h.mapOps, "SPLIT_HORIZON_RX"); n != 1 {
					t.Fatalf("SPLIT_HORIZON_RX %d, want 1", n)
				}
			}
		})
	}
}

func TestDomainDF(t *testing.T) {
	a, b := [ESILen]byte{1}, [ESILen]byte{2}
	acs := []bdAC{{HeadendL2Key{Ifindex: 1, VlanId: 101}, a, 0}, {HeadendL2Key{Ifindex: 2, VlanId: 99}, a, 0}, {HeadendL2Key{Ifindex: 3, VlanId: 1}, b, 0}}
	if got := planBdLocalEsi(acs); got.id != 99 || got.table != nil {
		t.Fatalf("fallback %+v", got)
	}
	if got := planBdLocalEsi(append(acs[:1:1], acs[2])); got.id != 101 {
		t.Fatalf("minimum removal %+v", got)
	}
	for i := range acs {
		acs[i].key.VlanId = 0
	}
	acs[0].id = 70001
	if domainDF(acs, a).ID != 0 {
		t.Fatal("partial override")
	}
	acs[1].id = 70002
	if domainDF(acs, a).ID != 0 {
		t.Fatal("conflicting overrides")
	}
	acs[1].id = 70001
	acs[2].id = 100
	got := planBdLocalEsi(acs)
	if got.id != 70001 || got.table.Esi[0].DfId != 70001 || got.table.Esi[1].DfId != 100 {
		t.Fatalf("mixed ports %+v", got)
	}
}

func TestDT2MRFC7432(t *testing.T) {
	for _, mixed := range []bool{false, true} {
		h := newXDPTestHelperWithConstants(t, xdpStatsConstants)
		acs := [][ESILen]byte{{0, 0xe1, 1}}
		if mixed {
			acs = append(acs, [ESILen]byte{})
		}
		c := newEsPortCase(t, h, acs...)
		h.createFdbEntry(100, net.HardwareAddr{0, 0, 0, 0, 0, 2}, 11)
		e := &EsiEntry{LocalAttached: 1, LocalPeSrcAddr: c.local, DfMode: DFRFC7432, DfCount: 2}
		for _, noSRH := range []bool{false, true} {
			for _, tc := range []struct {
				ready, rank uint8
				want        uint32
			}{{0, 0, XDP_DROP}, {1, 1, XDP_DROP}, {1, 0, XDP_REDIRECT}} {
				e.DfReady, e.DfRank = tc.ready, tc.rank
				must(t, "create ESI", h.mapOps.CreateEsi(c.es1, e))
				if ret, _ := c.run(t, c.frame(t, noSRH)); ret != tc.want {
					t.Fatalf("mixed=%v noSRH=%v %+v got %d", mixed, noSRH, tc, ret)
				}
			}
		}
	}
}

// The V comes from the attachment, independent of BD and packet tag.
// Use a value whose remainder modulo 3 changes if it is truncated to 16 bits.
func TestDT2MRFC7432Override(t *testing.T) {
	h := newXDPTestHelperWithConstants(t, xdpStatsConstants)
	c := newEsPortCase(t, h, [ESILen]byte{0, 0xe1, 1}, [ESILen]byte{})
	edge, err := h.mapOps.GetHeadendL2(11, 100)
	must(t, "get circuit", err)
	e := &EsiEntry{LocalAttached: 1, LocalPeSrcAddr: c.local, DfMode: DFRFC7432, DfReady: 1, DfCount: 3, DfRank: 2}
	must(t, "set rank", h.mapOps.CreateEsi(c.es1, e))
	for _, tc := range []struct {
		id     uint32
		handed bool
	}{{0, true}, {70001, false}, {0, true}} {
		must(t, "set override", h.mapOps.CreateHeadendL2WithDF(11, 100, edge, c.es1, tc.id))
		for _, noSRH := range []bool{false, true} {
			ret, meta := c.run(t, c.frame(t, noSRH))
			// Without a flood list, an unfiltered frame has nowhere to go.
			// A non-DF hands the plain port to TC for per-port replication.
			if tc.handed && (ret != XDP_PASS || len(meta) == 0) || !tc.handed && ret != XDP_DROP {
				t.Fatalf("V override %d noSRH=%v action=%d metadata=%x", tc.id, noSRH, ret, meta)
			}
		}
	}
}

func TestDFCircuitChanges(t *testing.T) {
	h := newXDPTestHelper(t)
	esi := [ESILen]byte{0, 1}
	add := func(dev uint32, vlan, bd uint16) {
		t.Helper()
		must(t, "add AC", h.mapOps.CreateHeadendL2(dev, vlan, &HeadendEntry{BdId: bd}, esi))
	}
	check := func(bd, want uint32) {
		t.Helper()
		var v BpfBdLocalEsiVal
		must(t, "read BD", h.objs.BdLocalEsiMap.Lookup(bd, &v))
		if v.Esi != esi || v.DfId != want {
			t.Fatalf("BD %d: %+v, want V=%d", bd, v, want)
		}
	}
	add(11, 101, 7)
	check(7, 101)
	add(12, 99, 7)
	check(7, 99)
	must(t, "remove minimum", h.mapOps.DeleteHeadendL2(12, 99))
	check(7, 101)
	add(12, 99, 7)
	add(12, 99, 8)
	check(7, 101)
	check(8, 99)
	must(t, "add another segment", h.mapOps.CreateHeadendL2WithDF(13, 99, &HeadendEntry{BdId: 8}, [ESILen]byte{0, 2}, 70001))
	var ports BpfBdEsPorts
	must(t, "read ports", h.objs.BdEsPortMap.Lookup(uint32(8), &ports))
	if ports.Esi[0].DfId != 99 || ports.Esi[1].DfId != 70001 {
		t.Fatalf("mixed table: %+v", ports.Esi)
	}
}
