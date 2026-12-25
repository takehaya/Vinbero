package netlinkwatch

import (
	"net"
	"testing"

	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// The route families of multicast routing entries (linux/rtnetlink.h).
const (
	rtnlFamilyIPMR  = 128
	rtnlFamilyIP6MR = 129
)

// routeMessage builds an RTM_NEWROUTE payload of family in table 100 with
// protocol static and dst as its RTA_DST.
func routeMessage(family uint8, dstLen uint8, dst []byte) []byte {
	msg := &nl.RtMsg{}
	msg.Family = family
	msg.Dst_len = dstLen
	msg.Table = 100
	msg.Protocol = unix.RTPROT_STATIC
	msg.Type = unix.RTN_UNICAST
	b := msg.Serialize()
	b = append(b, nl.NewRtAttr(unix.RTA_DST, dst).Serialize()...)
	return b
}

// An all-family dump also holds MPLS routes and multicast routing entries;
// their destination is no IP prefix of the table, so they are skipped.
func TestParseDumpedRouteSkipsOtherFamilies(t *testing.T) {
	for _, tc := range []struct {
		name   string
		family uint8
		dstLen uint8
		dst    []byte
		want   bool
	}{
		{"IPv4", unix.AF_INET, 24, net.IPv4(10, 0, 0, 0).To4(), true},
		{"IPv6", unix.AF_INET6, 64, net.ParseIP("2001:db8::"), true},
		{"MPLS", unix.AF_MPLS, 20, []byte{0, 1, 0x91, 0}, false},
		{"IPv4 multicast routing", rtnlFamilyIPMR, 32, net.IPv4(239, 1, 2, 3).To4(), false},
		{"IPv6 multicast routing", rtnlFamilyIP6MR, 128, net.ParseIP("ff0e::1"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, ok, err := parseDumpedRoute(routeMessage(tc.family, tc.dstLen, tc.dst), unix.AF_UNSPEC, 100)
			if err != nil {
				t.Fatal(err)
			}
			if ok != tc.want {
				t.Fatalf("parseDumpedRoute kept %v (%+v), want %v", ok, r, tc.want)
			}
		})
	}
}

// A cloned route and a route of another family or table than the one
// listed are skipped by their header, before their attributes are read:
// one that cannot be decoded does not fail the listing of the table. The
// header holds a table below 256, and RT_TABLE_COMPAT for any other.
func TestParseDumpedRouteSkipsByTheHeaderFirst(t *testing.T) {
	broken := []byte{0xff, 0x00, byte(unix.RTA_OIF), 0} // length 255 in 4 bytes
	cloned := routeMessage(unix.AF_INET6, 128, net.ParseIP("2001:db8::1"))
	nl.DeserializeRtMsg(cloned).Flags |= unix.RTM_F_CLONED // the header is read in place
	inTable := func(table uint8) []byte {
		m := routeMessage(unix.AF_INET, 24, net.IPv4(10, 0, 0, 0).To4())
		nl.DeserializeRtMsg(m).Table = table
		return m
	}
	for name, tc := range map[string]struct {
		m      []byte
		family int
		table  uint32
	}{
		"cloned":                 {append(cloned, broken...), unix.AF_UNSPEC, 100},
		"another family":         {append(routeMessage(unix.AF_INET, 24, net.IPv4(10, 0, 0, 0).To4()), broken...), unix.AF_INET6, 100},
		"another table":          {append(inTable(101), broken...), unix.AF_UNSPEC, 100},
		"a table below 256":      {append(inTable(100), broken...), unix.AF_UNSPEC, 1000},
		"a table of 256 or more": {append(inTable(unix.RT_TABLE_COMPAT), broken...), unix.AF_UNSPEC, 100},
	} {
		if _, ok, err := parseDumpedRoute(tc.m, tc.family, tc.table); ok || err != nil {
			t.Errorf("%s: kept %v, error %v; want skipped", name, ok, err)
		}
	}
}
