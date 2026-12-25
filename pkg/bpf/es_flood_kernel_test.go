package bpf

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	vinberov1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// Live End.DT2M floods into a BD that mixes a shared Ethernet Segment with
// a single-homed port (src/l2vpn/es_filter.h): a sender namespace sends
// SRv6 frames to the node's uplink, which runs vinbero_main in native or
// generic XDP and vinbero_tc_ingress on TCX. The BD's ports are two veths
// enslaved to a bridge, es-s on ES-1 and es-p on no segment, whose far ends
// are in a capture namespace. A flood that split horizon or DF leaves out of
// ES-1 still reaches es-p, sent by tc, and never es-s.

const esFloodSID = "fc00:e5::2"

var (
	esMACu  = net.HardwareAddr{0x02, 0xe5, 0, 0, 0, 0x01} // node uplink
	esMACsn = net.HardwareAddr{0x02, 0xe5, 0, 0, 0, 0x02} // sender
	esMACs  = net.HardwareAddr{0x02, 0xe5, 0, 0, 0, 0x03} // node port on ES-1
	esMACsc = net.HardwareAddr{0x02, 0xe5, 0, 0, 0, 0x04} // its far end
	esMACp  = net.HardwareAddr{0x02, 0xe5, 0, 0, 0, 0x05} // node plain port
	esMACpc = net.HardwareAddr{0x02, 0xe5, 0, 0, 0, 0x06} // its far end
)

type esFloodLive struct {
	e             *decapLive
	sndFd, sndIdx int
	esFd, plainFd int
	es1           [ESILen]byte
	local, peer   [IPv6AddrLen]byte
	stranger      [IPv6AddrLen]byte
	esPort, plain netlink.Link
	native        bool
}

func newESFloodLive(t *testing.T, xdpMode link.XDPAttachFlags, consts map[string]any) *esFloodLive {
	t.Helper()
	requireScratchNetns(t)
	e := newLiveNodeWith(t, newXDPTestHelperWithConstants(t, consts))
	l := &esFloodLive{e: e, es1: [ESILen]byte{0, 0xe5, 1}, native: xdpMode == link.XDPDriverMode}
	l.local, _ = ParseIPv6("fc00:e5:a::2")
	l.peer, _ = ParseIPv6("fc00:e5:a::1")
	l.stranger, _ = ParseIPv6("fc00:e5:a::9")
	snd, sndH := e.makeNS()
	capNS, capH := e.makeNS()
	up := e.vethTo("es-u", esMACu, "es-sn", esMACsn, snd)
	l.esPort = e.vethTo("es-s", esMACs, "es-sc", esMACsc, capNS)
	l.plain = e.vethTo("es-p", esMACp, "es-pc", esMACpc, capNS)
	for _, p := range []struct {
		h    *netlink.Handle
		name string
	}{{sndH, "es-sn"}, {capH, "es-sc"}, {capH, "es-pc"}} {
		pl, err := p.h.LinkByName(p.name)
		must(t, "look up "+p.name, err)
		must(t, "up "+p.name, p.h.LinkSetUp(pl))
	}
	must(t, "add bridge", netlink.LinkAdd(&netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "es-br"}}))
	br, err := netlink.LinkByName("es-br")
	must(t, "look up the bridge", err)
	t.Cleanup(func() { _ = netlink.LinkDel(br) })
	must(t, "enslave es-s", netlink.LinkSetMaster(l.esPort, br))
	must(t, "enslave es-p", netlink.LinkSetMaster(l.plain, br))
	must(t, "up the bridge", netlink.LinkSetUp(br))

	x, err := link.AttachXDP(link.XDPOptions{Program: e.h.objs.VinberoMain, Interface: up.Attrs().Index, Flags: xdpMode})
	must(t, "attach XDP to the uplink", err)
	t.Cleanup(func() { _ = x.Close() })
	tc, err := link.AttachTCX(link.TCXOptions{
		Program: e.h.objs.VinberoTcIngress, Attach: ebpf.AttachTCXIngress, Interface: up.Attrs().Index,
	})
	must(t, "attach TCX ingress to the uplink", err)
	t.Cleanup(func() { _ = tc.Close() })
	// What the control plane writes: the bridge takes no redirect from
	// native XDP (pkg/vinbero/redirect_tc.go), and the uplink is in native
	// XDP or not (pkg/vinbero/device.go).
	bi := uint32(br.Attrs().Index)
	must(t, "redirect_tc_dev_map", e.h.mapOps.SetRedirectTCWord(bi/64, 1<<(bi%64)))
	must(t, "redirect_native_in_map", e.h.mapOps.SetRedirectNativeIngress(up.Attrs().Index, l.native))

	aux := NewSidAuxL2(100, bi)
	must(t, "End.DT2M SID", e.h.mapOps.CreateSidFunction(esFloodSID+"/128",
		&SidFunctionEntry{Action: actionEndDT2M}, aux, OwnerRPC))
	must(t, "CreateEsi", e.h.mapOps.CreateEsi(l.es1, NewEsiEntry(EsiConfig{LocalAttached: true, LocalPeSrcAddr: l.local})))
	for _, ac := range []struct {
		dev netlink.Link
		esi [ESILen]byte
	}{{l.esPort, l.es1}, {l.plain, [ESILen]byte{}}} {
		entry := &HeadendEntry{
			Mode:        uint8(vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2),
			NumSegments: 1, SrcAddr: l.local, BdId: 100,
		}
		must(t, "CreateHeadendL2", e.h.mapOps.CreateHeadendL2(uint32(ac.dev.Attrs().Index), 0, entry, ac.esi))
	}

	l.sndFd, l.sndIdx = rhPacketSocket(t, e, snd, "es-sn")
	l.esFd, _ = rhPacketSocket(t, e, capNS, "es-sc")
	l.plainFd, _ = rhPacketSocket(t, e, capNS, "es-pc")
	return l
}

// send sends inner from src to the End.DT2M SID, without SRH.
func (l *esFloodLive) send(t *testing.T, src [IPv6AddrLen]byte, inner []byte) {
	t.Helper()
	f := append(append(append([]byte{}, esMACu...), esMACsn...), 0x86, 0xdd)
	ip6 := make([]byte, ipv6HeaderLen)
	ip6[0] = 0x60
	binary.BigEndian.PutUint16(ip6[4:6], uint16(len(inner)))
	ip6[6], ip6[7] = 143, 64
	copy(ip6[8:24], src[:])
	copy(ip6[24:40], net.ParseIP(esFloodSID).To16())
	f = append(append(f, ip6...), inner...)
	must(t, "send from the sender", unix.Sendto(l.sndFd, f, 0, &unix.SockaddrLinklayer{Ifindex: l.sndIdx, Halen: 6}))
}

func TestEndDT2MFloodLeavesOutTheSegmentsPortLive(t *testing.T) {
	for _, m := range []struct {
		name   string
		mode   link.XDPAttachFlags
		consts map[string]any
	}{
		{"native/tc", link.XDPDriverMode, xdpStatsConstants},
		{"generic/tc", link.XDPGenericMode, xdpStatsConstants},
		{"native/xdp", link.XDPDriverMode, xdpBumConstants},
		{"generic/xdp", link.XDPGenericMode, xdpBumConstants},
	} {
		t.Run(m.name, func(t *testing.T) {
			l := newESFloodLive(t, m.mode, m.consts)
			stats := func() string { return (&tcBumVlanLive{e: l.e}).stats() }
			got := func(fd int, inner []byte) bool {
				return rhRecv(t, fd, func(f []byte) bool { return bytes.Equal(f, inner) }) != nil
			}

			// The sender is on ES-1 (RT4): split horizon leaves out es-s.
			must(t, "CreateEsiPeer", l.e.h.mapOps.CreateEsiPeer(l.es1, l.peer))
			inner := rhInnerFrame(0xe1)
			l.send(t, l.peer, inner)
			if !got(l.plainFd, inner) {
				t.Errorf("split horizon: flood not out of the plain port; %s", stats())
			}
			if got(l.esFd, inner) {
				t.Errorf("split horizon: flood out of the port on the sender's segment; %s", stats())
			}

			// Another PE is ES-1's DF: this PE leaves out es-s for a frame
			// from a PE not on the segment.
			must(t, "CreateEsi", l.e.h.mapOps.CreateEsi(l.es1, NewEsiEntry(EsiConfig{
				LocalAttached: true, LocalPeSrcAddr: l.local, DfPeSrcAddr: l.peer,
			})))
			inner = rhInnerFrame(0xe2)
			l.send(t, l.stranger, inner)
			if !got(l.plainFd, inner) {
				t.Errorf("non-DF: flood not out of the plain port; %s", stats())
			}
			if got(l.esFd, inner) {
				t.Errorf("non-DF: flood out of the port on the segment this PE is not the DF of; %s", stats())
			}

			if n := l.e.stat("ES_FLOOD_TC_TX"); n != 2 {
				t.Errorf("ES_FLOOD_TC_TX = %d, want 2; %s", n, stats())
			}
			if n := l.e.stat("ES_FLOOD_HANDED"); n != 2 {
				t.Errorf("ES_FLOOD_HANDED = %d, want 2; %s", n, stats())
			}

			// This PE is the DF and the sender is not on ES-1: nothing is
			// left out and the bridge floods as before, in a tc-mode BD.
			if m.consts["bum_mode_default"] != nil {
				return
			}
			must(t, "CreateEsi", l.e.h.mapOps.CreateEsi(l.es1, NewEsiEntry(EsiConfig{
				LocalAttached: true, LocalPeSrcAddr: l.local, DfPeSrcAddr: l.local,
			})))
			inner = rhInnerFrame(0xe3)
			l.send(t, l.stranger, inner)
			if !got(l.plainFd, inner) || !got(l.esFd, inner) {
				t.Errorf("nothing left out: flood not out of both ports; %s", stats())
			}
			if n := l.e.stat("ES_FLOOD_HANDED"); n != 2 {
				t.Errorf("nothing left out: ES_FLOOD_HANDED = %d, want 2", n)
			}
		})
	}
}
