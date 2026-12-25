package vinbero

import (
	"errors"
	"fmt"
	"slices"
	"syscall"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// The netdev features with which a NIC takes the VLAN tag out of a frame it
// receives and hands it to the driver beside the frame (RX VLAN offload):
// the 802.1Q tag and the 802.1ad (QinQ outer) tag. ethtool -K also calls the
// first rxvlan / rx-vlan-offload.
const (
	featRxVlanCtag = "rx-vlan-hw-parse"
	featRxVlanStag = "rx-vlan-stag-hw-parse"
)

var rxVlanFeatures = []string{featRxVlanCtag, featRxVlanStag}

// ethtoolFeatures is the part of ETHTOOL_MSG_FEATURES_GET this package reads,
// each a set of feature names.
type ethtoolFeatures struct {
	active   map[string]bool // ETHTOOL_A_FEATURES_ACTIVE: in effect
	hw       map[string]bool // ETHTOOL_A_FEATURES_HW: the device lets them change
	nochange map[string]bool // ETHTOOL_A_FEATURES_NOCHANGE: never changed by a request
}

// changeable reports whether a request can turn the feature on or off.
func (f ethtoolFeatures) changeable(name string) bool {
	return f.hw[name] && !f.nochange[name]
}

// ethtoolConn sends ethtool netlink requests in one network namespace: the
// one its socket was opened in, whatever the thread that sends them.
type ethtoolConn struct {
	sock   *nl.SocketHandle
	family uint16
}

// openEthtoolConn opens a generic netlink socket in ns and resolves the
// ethtool family.
func openEthtoolConn(ns netns.NsHandle) (*ethtoolConn, error) {
	h, err := netlink.NewHandleAt(ns, unix.NETLINK_GENERIC)
	if err != nil {
		return nil, fmt.Errorf("open generic netlink in the daemon's network namespace: %w", err)
	}
	fam, err := h.GenlFamilyGet(unix.ETHTOOL_GENL_NAME)
	h.Close()
	if err != nil {
		return nil, fmt.Errorf("resolve the ethtool netlink family: %w", err)
	}
	s, err := nl.GetNetlinkSocketAt(ns, netns.None(), unix.NETLINK_GENERIC)
	if err != nil {
		return nil, fmt.Errorf("open an ethtool netlink socket: %w", err)
	}
	return &ethtoolConn{sock: &nl.SocketHandle{Socket: s}, family: fam.ID}, nil
}

func (c *ethtoolConn) close() { c.sock.Close() }

// execute sends req on the connection's socket and returns the replies.
func (c *ethtoolConn) execute(req *nl.NetlinkRequest) ([][]byte, error) {
	req.Sockets = map[int]*nl.SocketHandle{unix.NETLINK_GENERIC: c.sock}
	return req.Execute(unix.NETLINK_GENERIC, 0)
}

// ethtoolRequest builds an ethtool netlink request for ifindex. Both
// commands ask for an ACK: a GET answers with its reply and then the ACK, a
// SET with OMIT_REPLY with only the ACK, which ends the read.
func ethtoolRequest(family uint16, cmd uint8, ifindex int, headerFlags uint32) *nl.NetlinkRequest {
	req := nl.NewNetlinkRequest(int(family), unix.NLM_F_ACK)
	req.AddData(&nl.Genlmsg{Command: cmd, Version: unix.ETHTOOL_GENL_VERSION})
	hdr := nl.NewRtAttr(unix.ETHTOOL_A_FEATURES_HEADER|unix.NLA_F_NESTED, nil)
	hdr.AddRtAttr(unix.ETHTOOL_A_HEADER_DEV_INDEX, nl.Uint32Attr(uint32(ifindex)))
	if headerFlags != 0 {
		hdr.AddRtAttr(unix.ETHTOOL_A_HEADER_FLAGS, nl.Uint32Attr(headerFlags))
	}
	req.AddData(hdr)
	return req
}

// readFeatures runs ETHTOOL_MSG_FEATURES_GET on ifindex. The bit sets come
// in the verbose form, which names each bit.
func (c *ethtoolConn) readFeatures(ifindex int) (ethtoolFeatures, error) {
	msgs, err := c.execute(ethtoolRequest(c.family, unix.ETHTOOL_MSG_FEATURES_GET, ifindex, 0))
	if err != nil {
		return ethtoolFeatures{}, fmt.Errorf("read the features of ifindex %d: %w", ifindex, err)
	}
	for _, m := range msgs {
		if len(m) < nl.SizeofGenlmsg || m[0] != unix.ETHTOOL_MSG_FEATURES_GET_REPLY {
			continue
		}
		return parseEthtoolFeatures(m[nl.SizeofGenlmsg:])
	}
	return ethtoolFeatures{}, fmt.Errorf("read the features of ifindex %d: no reply", ifindex)
}

// parseEthtoolFeatures decodes the attributes of a FEATURES_GET reply.
func parseEthtoolFeatures(b []byte) (ethtoolFeatures, error) {
	attrs, err := nl.ParseRouteAttr(b)
	if err != nil {
		return ethtoolFeatures{}, err
	}
	var f ethtoolFeatures
	for _, a := range attrs {
		var dst *map[string]bool
		switch a.Attr.Type &^ unix.NLA_F_NESTED {
		case unix.ETHTOOL_A_FEATURES_ACTIVE:
			dst = &f.active
		case unix.ETHTOOL_A_FEATURES_HW:
			dst = &f.hw
		case unix.ETHTOOL_A_FEATURES_NOCHANGE:
			dst = &f.nochange
		default:
			continue
		}
		if *dst, err = parseBitsetNames(a.Value); err != nil {
			return ethtoolFeatures{}, err
		}
	}
	if f.active == nil {
		return ethtoolFeatures{}, errors.New("the features reply has no active set")
	}
	return f, nil
}

// parseBitsetNames returns the names of the bits set in a verbose ethtool
// bit set: every listed bit of a set without a mask (NOMASK), and the bits
// with the VALUE flag of one with a mask.
func parseBitsetNames(b []byte) (map[string]bool, error) {
	attrs, err := nl.ParseRouteAttr(b)
	if err != nil {
		return nil, err
	}
	nomask := false
	var bits []syscall.NetlinkRouteAttr
	for _, a := range attrs {
		switch a.Attr.Type &^ unix.NLA_F_NESTED {
		case unix.ETHTOOL_A_BITSET_NOMASK:
			nomask = true
		case unix.ETHTOOL_A_BITSET_BITS:
			if bits, err = nl.ParseRouteAttr(a.Value); err != nil {
				return nil, err
			}
		}
	}
	out := map[string]bool{}
	for _, bit := range bits {
		if bit.Attr.Type&^unix.NLA_F_NESTED != unix.ETHTOOL_A_BITSET_BITS_BIT {
			continue
		}
		fields, err := nl.ParseRouteAttr(bit.Value)
		if err != nil {
			return nil, err
		}
		name, set := "", nomask
		for _, fa := range fields {
			switch fa.Attr.Type &^ unix.NLA_F_NESTED {
			case unix.ETHTOOL_A_BITSET_BIT_NAME:
				name = string(trimNUL(fa.Value))
			case unix.ETHTOOL_A_BITSET_BIT_VALUE:
				set = true
			}
		}
		if name != "" && set {
			out[name] = true
		}
	}
	return out, nil
}

func trimNUL(b []byte) []byte {
	if i := slices.Index(b, 0); i >= 0 {
		return b[:i]
	}
	return b
}

// setFeatures turns the named features of ifindex on or off with
// ETHTOOL_MSG_FEATURES_SET; the others stay as they are. The request sets
// what the device wants; the kernel leaves a feature the device cannot
// change as it is, and keeps the new wanted bits also when the driver fails
// to apply them, without an error either way: read the features again to
// see what took effect.
func (c *ethtoolConn) setFeatures(ifindex int, names []string, on bool) error {
	req := ethtoolRequest(c.family, unix.ETHTOOL_MSG_FEATURES_SET, ifindex, unix.ETHTOOL_FLAG_OMIT_REPLY)
	// A verbose bit set with a mask: each listed bit is changed, to on when
	// it carries the VALUE flag and to off when it does not.
	wanted := nl.NewRtAttr(unix.ETHTOOL_A_FEATURES_WANTED|unix.NLA_F_NESTED, nil)
	bits := wanted.AddRtAttr(unix.ETHTOOL_A_BITSET_BITS|unix.NLA_F_NESTED, nil)
	for _, name := range names {
		bit := bits.AddRtAttr(unix.ETHTOOL_A_BITSET_BITS_BIT|unix.NLA_F_NESTED, nil)
		bit.AddRtAttr(unix.ETHTOOL_A_BITSET_BIT_NAME, nl.ZeroTerminated(name))
		if on {
			bit.AddRtAttr(unix.ETHTOOL_A_BITSET_BIT_VALUE, nil)
		}
	}
	req.AddData(wanted)
	if _, err := c.execute(req); err != nil {
		return fmt.Errorf("set %v to %s on ifindex %d: %w", names, onOff(on), ifindex, err)
	}
	return nil
}

func onOff(on bool) string {
	if on {
		return "on"
	}
	return "off"
}
