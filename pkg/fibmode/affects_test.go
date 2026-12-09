package fibmode

import (
	"encoding/binary"
	"syscall"
	"testing"

	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// linkMsg builds an RTM_NEWLINK/RTM_DELLINK payload: an ifinfomsg with the
// given interface index followed by attributes.
func linkMsg(index int32, attrs ...*nl.RtAttr) []byte {
	b := make([]byte, unix.SizeofIfInfomsg)
	binary.NativeEndian.PutUint32(b[4:8], uint32(index))
	for _, a := range attrs {
		b = append(b, a.Serialize()...)
	}
	return b
}

// linkInfoAttr is IFLA_LINKINFO carrying IFLA_INFO_KIND of the given kind.
func linkInfoAttr(kind string) *nl.RtAttr {
	inner := nl.NewRtAttr(unix.IFLA_INFO_KIND, append([]byte(kind), 0))
	return nl.NewRtAttr(unix.IFLA_LINKINFO, inner.Serialize())
}

// eventWatcher is a watcher that knows the VRF tables and links of a
// snapshot in which VRF "red" has table 100 and ifindex 10.
func eventWatcher() *Watcher {
	return &Watcher{
		vrfTables: map[uint32]bool{100: true},
		vrfLinks:  map[int32]bool{10: true},
	}
}

// TestAffects pins which events may change which family's decision. An
// event of an unrelated table or link is ignored; a rule or a relevant route
// of one family only leaves that family's decision open to change.
func TestAffects(t *testing.T) {
	delRule := func(family uint8) syscall.NetlinkMessage {
		return syscall.NetlinkMessage{
			Header: syscall.NlMsghdr{Type: unix.RTM_DELRULE},
			Data:   kernelRule(family, 100, 200),
		}
	}
	link := func(index int32, typ uint16, attrs ...*nl.RtAttr) syscall.NetlinkMessage {
		return syscall.NetlinkMessage{
			Header: syscall.NlMsghdr{Type: typ},
			Data:   linkMsg(index, attrs...),
		}
	}
	cases := []struct {
		name   string
		msg    syscall.NetlinkMessage
		v4, v6 bool
	}{
		{"IPv4 rule added", ruleEvent(unix.AF_INET)[0], true, false},
		{"IPv6 rule removed", delRule(unix.AF_INET6), false, true},
		{"rule of another family", ruleEvent(unix.AF_UNSPEC)[0], false, false},
		{"rule message without a family byte", syscall.NetlinkMessage{Header: syscall.NlMsghdr{Type: unix.RTM_NEWRULE}}, true, true},

		{"route in the main table", routeEvent(unix.AF_INET, unix.RT_TABLE_MAIN, unix.RTN_UNICAST)[0], false, false},
		{"route in the local table", routeEvent(unix.AF_INET6, unix.RT_TABLE_LOCAL, unix.RTN_LOCAL)[0], false, true},
		{"route in the IPv4 default table", routeEvent(unix.AF_INET, tableDefault, unix.RTN_UNICAST)[0], true, false},
		{"route in the IPv6 default table", routeEvent(unix.AF_INET6, tableDefault, unix.RTN_UNICAST)[0], false, false},
		{"default route in a VRF table", routeEvent(unix.AF_INET, 100, unix.RTN_UNICAST)[0], true, false},
		{"default route in an IPv6 VRF table", routeEvent(unix.AF_INET6, 100, unix.RTN_UNICAST)[0], false, true},
		{"throw route in a VRF table", syscall.NetlinkMessage{
			Header: syscall.NlMsghdr{Type: unix.RTM_NEWROUTE},
			Data: rtMsg(unix.AF_INET, 24, 0, 0, unix.RTN_THROW, 100, 0,
				nl.NewRtAttr(unix.RTA_DST, []byte{10, 2, 0, 0})),
		}, true, false},
		{"route through a blackhole nexthop in a VRF table", syscall.NetlinkMessage{
			Header: syscall.NlMsghdr{Type: unix.RTM_NEWROUTE},
			Data: rtMsg(unix.AF_INET, 24, 0, 0, unix.RTN_BLACKHOLE, 100, 0,
				nl.NewRtAttr(unix.RTA_DST, []byte{10, 2, 0, 0}), u32(rtaNHID, 7)),
		}, true, false},
		{"unicast route through a nexthop object in a VRF table", syscall.NetlinkMessage{
			Header: syscall.NlMsghdr{Type: unix.RTM_NEWROUTE},
			Data: rtMsg(unix.AF_INET, 24, 0, 0, unix.RTN_UNICAST, 100, 0,
				nl.NewRtAttr(unix.RTA_DST, []byte{10, 2, 0, 0}), u32(rtaNHID, 7)),
		}, false, false},
		{"prefix route in a VRF table", syscall.NetlinkMessage{
			Header: syscall.NlMsghdr{Type: unix.RTM_NEWROUTE},
			Data: rtMsg(unix.AF_INET, 24, 0, 0, unix.RTN_UNICAST, 100, 0,
				nl.NewRtAttr(unix.RTA_DST, []byte{10, 2, 0, 0})),
		}, false, false},
		{"route in a table no VRF uses", routeEvent(unix.AF_INET, 200, unix.RTN_UNICAST)[0], false, false},
		{"cloned route", syscall.NetlinkMessage{
			Header: syscall.NlMsghdr{Type: unix.RTM_NEWROUTE},
			Data:   rtMsg(unix.AF_INET, 0, 0, 0, unix.RTN_UNICAST, unix.RT_TABLE_LOCAL, unix.RTM_F_CLONED),
		}, false, false},
		{"malformed route message", syscall.NetlinkMessage{
			Header: syscall.NlMsghdr{Type: unix.RTM_NEWROUTE},
			Data:   make([]byte, rtMsgLen+unix.SizeofRtAttr),
		}, true, true},

		{"link message shorter than an ifinfomsg", syscall.NetlinkMessage{
			Header: syscall.NlMsghdr{Type: unix.RTM_NEWLINK},
			Data:   make([]byte, 8),
		}, true, true},
		{"link of a known VRF", link(10, unix.RTM_NEWLINK), true, true},
		{"VRF device removed", link(11, unix.RTM_DELLINK, linkInfoAttr("vrf")), true, true},
		{"link that is not a VRF", link(11, unix.RTM_NEWLINK, linkInfoAttr("veth")), false, false},
		{"link without a kind", link(11, unix.RTM_NEWLINK), false, false},
		{"link with malformed attributes", link(11, unix.RTM_NEWLINK,
			nl.NewRtAttr(unix.IFLA_LINKINFO, make([]byte, unix.SizeofRtAttr))), true, true},
		{"event of another type", syscall.NetlinkMessage{Header: syscall.NlMsghdr{Type: unix.RTM_NEWADDR}}, false, false},
	}
	w := eventWatcher()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			v4, v6 := w.affects(c.msg)
			if v4 != c.v4 || v6 != c.v6 {
				t.Errorf("affects IPv4=%v IPv6=%v, want %v %v", v4, v6, c.v4, c.v6)
			}
		})
	}
}

// TestLinkKind pins that the kind of a link is read from the nested
// IFLA_LINKINFO attribute, and that anything else is not mistaken for a VRF.
func TestLinkKind(t *testing.T) {
	cases := []struct {
		name    string
		attrs   []byte
		want    string
		wantErr bool
	}{
		{"VRF", linkInfoAttr("vrf").Serialize(), "vrf", false},
		{"other kind", linkInfoAttr("veth").Serialize(), "veth", false},
		{"link info after another attribute", append(nl.NewRtAttr(unix.IFLA_MTU, nl.Uint32Attr(1500)).Serialize(),
			linkInfoAttr("vrf").Serialize()...), "vrf", false},
		{"no attributes", nil, "", false},
		{"link info without a kind", nl.NewRtAttr(unix.IFLA_LINKINFO,
			nl.NewRtAttr(unix.IFLA_MTU, nl.Uint32Attr(1500)).Serialize()).Serialize(), "", false},
		{"malformed attribute run", make([]byte, unix.SizeofRtAttr), "", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			kind, err := linkKind(c.attrs)
			if c.wantErr != (err != nil) {
				t.Fatalf("error %v, want error %v", err, c.wantErr)
			}
			if kind != c.want {
				t.Errorf("kind %q, want %q", kind, c.want)
			}
		})
	}
}

// TestHandleReportsRelevance pins that one relevant event among several is
// enough, and a batch of unrelated ones is not: handle ORs over the batch.
func TestHandleReportsRelevance(t *testing.T) {
	w := eventWatcher()
	unrelated := []syscall.NetlinkMessage{
		routeEvent(unix.AF_INET, unix.RT_TABLE_MAIN, unix.RTN_UNICAST)[0],
		routeEvent(unix.AF_INET, 200, unix.RTN_UNICAST)[0],
	}
	if w.handle(unrelated) {
		t.Error("a batch of unrelated events was reported as relevant")
	}
	batch := append(unrelated,
		routeEvent(unix.AF_INET, unix.RT_TABLE_MAIN, unix.RTN_UNICAST)[0],
		ruleEvent(unix.AF_INET6)[0],
	)
	if !w.handle(batch) {
		t.Error("a batch with an IPv6 rule was reported as irrelevant")
	}
}
