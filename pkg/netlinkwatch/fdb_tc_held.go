package netlinkwatch

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"syscall"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"
)

// A core learn has no RT2 to release. Replacing it spends no additional
// learning capacity. In tc mode the bridge must admit this frame too.
func (w *FDBWatcher) learnCoreHeld(ev bpf.FdbEvent) {
	xdp := ev.Kind == bpf.FdbEventRemoteHeld
	var master int
	if !xdp {
		master = learningBridge(ev)
		if master == 0 {
			return
		}
	}
	w.localMu.Lock()
	defer w.localMu.Unlock()
	w.mu.RLock()
	registered := w.isXDPLearnedLocked(ev.BdID) == xdp && (xdp || w.allowed[master] == ev.BdID)
	sinks := w.snapshotMACSinks()
	w.mu.RUnlock()
	if !registered {
		return
	}
	if local, err := w.mapOps.LearnHeldFdb(ev); err == nil && local {
		w.notifyMAC(sinks, ev.BdID, ev.MAC, true)
	}
}

// A static tc report is evidence only for the RT2 that stopped the learner.
// Never use an unguarded LearnFdb here, even if that entry is now gone.
type heldMACClaimer interface {
	MayClaimHeldMAC(bdID uint16, mac net.HardwareAddr, peer uint16) bool
	ClaimHeldMAC(bdID uint16, mac net.HardwareAddr, peer uint16, learn func() bool) bool
}

func (w *FDBWatcher) learnTCHeld(ev bpf.FdbEvent, lookup func(bpf.FdbEvent) int) {
	c, ok := w.localMACClaimer().(heldMACClaimer)
	peer := uint16(ev.PeerIndex)
	if !ok || ev.Oif == 0 || [6]byte(ev.MAC) == [6]byte{} || !c.MayClaimHeldMAC(ev.BdID, ev.MAC, peer) {
		return
	}

	// Netlink can block. Let bridge learns and port removals proceed,
	// then check the registration and circuit under localMu.
	master := lookup(ev)
	if master == 0 {
		return
	}
	w.localMu.Lock()
	defer w.localMu.Unlock()
	w.mu.RLock()
	c, ok = w.claimer.(heldMACClaimer)
	registered := ok && w.allowed[master] == ev.BdID && !w.isXDPLearnedLocked(ev.BdID)
	sinks := w.snapshotMACSinks()
	w.mu.RUnlock()
	if !registered || w.mapOps.FdbLearnFull(ev.BdID) {
		return
	}
	ac, err := w.mapOps.GetHeadendL2(ev.Oif, ev.VLAN)
	if err != nil || ac.BdId != ev.BdID {
		return
	}
	// The peer index can survive an RT2 change to another segment.
	// Compare the current ESI with the report when recording the learn.
	if ev.Segment {
		row, err := w.mapOps.GetFdb(ev.BdID, ev.MAC)
		if err != nil || row == nil || row.IsStatic == 0 || row.IsRemote == 0 || row.PeerIndex != peer {
			return
		}
		ev.RT2ESI = row.Esi
	}
	if c.ClaimHeldMAC(ev.BdID, ev.MAC, peer, func() bool {
		local, err := w.mapOps.LearnHeldFdb(ev)
		if err != nil {
			w.logger.Debug("learn held MAC", zap.Error(err))
		}
		return err == nil && local
	}) {
		w.notifyMAC(sinks, ev.BdID, ev.MAC, true)
	}
}

// A frame redirected in XDP need never reach the bridge. Check what
// the bridge would admit, including when it has no row for this MAC.
// Keep socket waits short on the reader shared with XDP learns.
func learningBridge(ev bpf.FdbEvent) int {
	sock, err := nl.Subscribe(unix.NETLINK_ROUTE)
	if err != nil {
		return 0
	}
	defer sock.Close()
	timeout := unix.Timeval{Usec: 100000}
	if sock.SetSendTimeout(&timeout) != nil || sock.SetReceiveTimeout(&timeout) != nil {
		return 0
	}
	q := bridgeQuery{unix.NETLINK_ROUTE: {Socket: sock}}
	port := q.link(ev.Oif, ev.MAC)
	index := port[unix.IFLA_MASTER].Value
	if len(index) != 4 || !port.canLearn() {
		return 0
	}
	master := binary.NativeEndian.Uint32(index)
	if master == 0 {
		return 0
	}
	bridge := q.link(master, ev.MAC).linkData(unix.IFLA_INFO_DATA)
	ageing := bridge[unix.IFLA_BR_AGEING_TIME].Value
	if len(ageing) != 4 || binary.NativeEndian.Uint32(ageing) == 0 {
		return 0
	}
	// VID 0 also holds local addresses of other ports on the bridge.
	if !q.learnableRow(master, ev.MAC, 0) {
		return 0
	}
	if bridge.hasByte(unix.IFLA_BR_VLAN_FILTERING, 0) {
		return int(master)
	}
	if !bridge.hasByte(unix.IFLA_BR_VLAN_FILTERING, 1) {
		return 0
	}
	// Linux uses the PVID when the outer tag is for another protocol.
	proto := bridge[unix.IFLA_BR_VLAN_PROTOCOL].Value
	if len(proto) != 2 {
		return 0
	}
	tag := ev.VLAN
	if (binary.BigEndian.Uint16(proto) == unix.ETH_P_8021AD) != ev.Dot1AD {
		tag = 0
	}
	vid := q.ingressVID(ev.Oif, tag)
	if vid == 0 || !q.learnableRow(master, ev.MAC, vid) {
		return 0
	}
	return int(master)
}

type bridgeQuery map[int]*nl.SocketHandle
type bridgeAttrs map[uint16]syscall.NetlinkRouteAttr

func (a bridgeAttrs) hasByte(k uint16, v byte) bool {
	b := a[k].Value
	return len(b) == 1 && b[0] == v
}

func (a bridgeAttrs) linkData(kind uint16) bridgeAttrs {
	info, err := nl.ParseRouteAttrAsMap(a[unix.IFLA_LINKINFO].Value)
	if err != nil {
		return nil
	}
	data, err := nl.ParseRouteAttrAsMap(info[kind].Value)
	if err != nil {
		return nil
	}
	return data
}

const bridgeForwarding = 3 // BR_STATE_FORWARDING

func (a bridgeAttrs) canLearn() bool {
	port := a.linkData(unix.IFLA_INFO_SLAVE_DATA)
	return port.hasByte(unix.IFLA_BRPORT_STATE, bridgeForwarding) &&
		port.hasByte(unix.IFLA_BRPORT_LEARNING, 1) && port.hasByte(unix.IFLA_BRPORT_LOCKED, 0)
}

func (q bridgeQuery) link(index uint32, mac net.HardwareAddr) bridgeAttrs {
	req := nl.NewNetlinkRequest(unix.RTM_GETLINK, 0)
	req.Sockets = q
	msg := nl.NewIfInfomsg(unix.AF_UNSPEC)
	msg.Index = int32(index)
	req.AddData(msg)
	msgs, err := req.Execute(unix.NETLINK_ROUTE, unix.RTM_NEWLINK)
	if err != nil || len(msgs) != 1 || len(msgs[0]) < unix.SizeofIfInfomsg {
		return nil
	}
	hdr := nl.DeserializeIfInfomsg(msgs[0])
	if hdr.Index != msg.Index || hdr.Flags&unix.IFF_RUNNING == 0 {
		return nil
	}
	attrs, err := nl.ParseRouteAttrAsMap(msgs[0][unix.SizeofIfInfomsg:])
	addr := attrs[unix.IFLA_ADDRESS].Value
	if err != nil || len(addr) != 6 || bytes.Equal(addr, mac) {
		return nil
	}
	return attrs
}

// RTM_GETNEIGH with NDA_MASTER and NDA_LLADDR addresses one bridge FDB
// key. An ordinary dynamic row on any port is consistent with a move.
func (q bridgeQuery) learnableRow(master uint32, mac net.HardwareAddr, vid uint16) bool {
	req := nl.NewNetlinkRequest(unix.RTM_GETNEIGH, 0)
	req.Sockets = q
	req.AddData(&netlink.Ndmsg{Family: unix.AF_BRIDGE})
	req.AddData(nl.NewRtAttr(netlink.NDA_MASTER, nl.Uint32Attr(master)))
	req.AddData(nl.NewRtAttr(netlink.NDA_LLADDR, mac))
	if vid != 0 {
		req.AddData(nl.NewRtAttr(netlink.NDA_VLAN, nl.Uint16Attr(vid)))
	}
	msgs, err := req.Execute(unix.NETLINK_ROUTE, unix.RTM_NEWNEIGH)
	if err != nil || len(msgs) != 1 {
		return errors.Is(err, unix.ENOENT)
	}
	n, err := netlink.NeighDeserialize(msgs[0])
	return err == nil && n.State&(netlink.NUD_PERMANENT|netlink.NUD_NOARP) == 0 &&
		n.Flags&(netlink.NTF_STICKY|netlink.NTF_EXT_LEARNED) == 0
}

// RTM_GETVLAN takes a br_vlan_msg with a single port index. Linux
// returns that port's compressed VLAN ranges, bounded by the 12-bit VID.
// An untagged frame needs the port's PVID. Zero means no admission.
func (q bridgeQuery) ingressVID(index uint32, tag uint16) uint16 {
	req := nl.NewNetlinkRequest(unix.RTM_GETVLAN, unix.NLM_F_DUMP)
	req.Sockets = q
	req.AddRawData([]byte{unix.AF_BRIDGE, 0, 0, 0})
	req.AddRawData(nl.Uint32Attr(index))
	msgs, err := req.Execute(unix.NETLINK_ROUTE, unix.RTM_NEWVLAN)
	if err != nil {
		return 0
	}
	var vid uint16
	for _, msg := range msgs {
		if len(msg) < 8 || binary.NativeEndian.Uint32(msg[4:]) != index {
			return 0
		}
		entries, err := nl.ParseRouteAttr(msg[8:])
		if err != nil {
			return 0
		}
		for _, e := range entries {
			const bridgeVLANEntry = 1 // BRIDGE_VLANDB_ENTRY
			if e.Attr.Type&^unix.NLA_F_NESTED != bridgeVLANEntry {
				continue
			}
			if v := matchingVID(e.Value, tag); v != 0 {
				if vid != 0 {
					return 0
				}
				vid = v
			}
		}
	}
	return vid
}

func matchingVID(data []byte, tag uint16) uint16 {
	// BRIDGE_VLANDB_ENTRY_* in linux/if_bridge.h
	const (
		info  = 1
		end   = 2
		state = 3
	)
	a, err := nl.ParseRouteAttrAsMap(data)
	if err != nil || len(a[info].Value) != 4 || !bridgeAttrs(a).hasByte(state, bridgeForwarding) {
		return 0
	}
	v := nl.DeserializeBridgeVlanInfo(a[info].Value)
	if tag == 0 {
		if v.Flags&nl.BRIDGE_VLAN_INFO_PVID != 0 {
			return v.Vid
		}
		return 0
	}
	last := v.Vid
	if b, ok := a[end]; ok {
		if len(b.Value) != 2 {
			return 0
		}
		last = binary.NativeEndian.Uint16(b.Value)
	}
	if v.Vid <= tag && tag <= last {
		return tag
	}
	return 0
}
