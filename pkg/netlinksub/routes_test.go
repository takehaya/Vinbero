package netlinksub

import (
	"encoding/binary"
	"errors"
	"net"
	"testing"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// A route message without RTA_DST, a default route, decodes to the zero
// prefix of its family, as the netlink library decodes it. A message of
// another family is passed over, and a truncated one is an error.
func TestDecodeRoute(t *testing.T) {
	for _, tc := range []struct {
		family uint8
		want   string
	}{{unix.AF_INET6, "::/0"}, {unix.AF_INET, "0.0.0.0/0"}} {
		msg := nl.NewRtMsg()
		msg.Family = tc.family
		msg.Table = unix.RT_TABLE_MAIN
		b := msg.Serialize()
		b = append(b, nl.NewRtAttr(unix.RTA_OIF, nl.Uint32Attr(2)).Serialize()...)
		r, ok, err := DecodeRoute(b)
		if err != nil || !ok {
			t.Fatalf("family %d: not decoded: %v", tc.family, err)
		}
		if r.Dst == nil || r.Dst.String() != tc.want || r.LinkIndex != 2 {
			t.Errorf("family %d: Dst %v dev %d, want %s dev 2", tc.family, r.Dst, r.LinkIndex, tc.want)
		}
	}
	mpls := nl.NewRtMsg()
	mpls.Family = nl.FAMILY_MPLS
	if _, ok, err := DecodeRoute(mpls.Serialize()); ok || err != nil {
		t.Errorf("MPLS route: decoded %v, %v; want passed over", ok, err)
	}
	if _, _, err := DecodeRoute(make([]byte, 4)); err == nil {
		t.Error("a truncated message decoded")
	}
}

// multipathRoute is an IPv4 route message to 10.0.0.0/24 whose next hops
// have the given attributes, each on device 3, 4, ...
func multipathRoute(hops ...*nl.RtAttr) []byte {
	msg := nl.NewRtMsg()
	msg.Family = unix.AF_INET
	msg.Dst_len = 24
	b := msg.Serialize()
	b = append(b, nl.NewRtAttr(unix.RTA_DST, net.IPv4(10, 0, 0, 0).To4()).Serialize()...)
	var mp []byte
	for i, a := range hops {
		nh := &nl.RtNexthop{RtNexthop: unix.RtNexthop{Ifindex: int32(3 + i)}, Children: []nl.NetlinkRequestData{a}}
		mp = append(mp, nh.Serialize()...)
	}
	return append(b, nl.NewRtAttr(unix.RTA_MULTIPATH, mp).Serialize()...)
}

func viaAttr(ip net.IP) *nl.RtAttr {
	v := make([]byte, 2+net.IPv6len)
	binary.NativeEndian.PutUint16(v, unix.AF_INET6)
	copy(v[2:], ip.To16())
	return nl.NewRtAttr(unix.RTA_VIA, v)
}

// Each next hop of a multipath route gets its own device, gateway or via,
// though the next hops and their vias share one array each.
func TestDecodeRouteMultipath(t *testing.T) {
	r, ok, err := DecodeRoute(multipathRoute(
		viaAttr(net.ParseIP("fe80::1")),
		nl.NewRtAttr(unix.RTA_GATEWAY, net.IPv4(10, 1, 0, 1).To4()),
		viaAttr(net.ParseIP("fe80::3")),
	))
	if err != nil || !ok {
		t.Fatalf("not decoded: %v", err)
	}
	if len(r.MultiPath) != 3 {
		t.Fatalf("%d next hops, want 3", len(r.MultiPath))
	}
	want := []struct{ gw, via string }{{"", "fe80::1"}, {"10.1.0.1", ""}, {"", "fe80::3"}}
	for i, nh := range r.MultiPath {
		gw, via := "", ""
		if nh.Gw != nil {
			gw = nh.Gw.String()
		}
		if v, ok := nh.Via.(*netlink.Via); ok {
			via = v.Addr.String()
		}
		if nh.LinkIndex != 3+i || gw != want[i].gw || via != want[i].via {
			t.Errorf("next hop %d: dev %d gw %q via %q, want dev %d gw %q via %q", i, nh.LinkIndex, gw, via, 3+i, want[i].gw, want[i].via)
		}
	}
}

// An attribute whose length does not fit is EINVAL, as with
// nl.ParseRouteAttr, even after an attribute that cannot be decoded:
// encap_neigh takes EINVAL for a route the kernel refused.
func TestDecodeRouteChecksLengthsFirst(t *testing.T) {
	msg := nl.NewRtMsg()
	msg.Family = unix.AF_INET6
	b := msg.Serialize()
	b = append(b, nl.NewRtAttr(unix.RTA_VIA, []byte{1, 2}).Serialize()...) // too short to decode
	b = append(b, 0xff, 0x00, byte(unix.RTA_OIF), 0)                       // length 255 in 4 bytes
	if _, _, err := DecodeRoute(b); !errors.Is(err, unix.EINVAL) {
		t.Errorf("top level: %v, want EINVAL", err)
	}
	bad := nl.NewRtAttr(unix.RTA_VIA, []byte{1, 2})
	mp := &nl.RtNexthop{RtNexthop: unix.RtNexthop{Ifindex: 3}}
	member := append(mp.Serialize(), append(bad.Serialize(), 0xff, 0x00, byte(unix.RTA_GATEWAY), 0)...)
	binary.NativeEndian.PutUint16(member[0:2], uint16(len(member)))
	m := nl.NewRtMsg()
	m.Family = unix.AF_INET
	whole := append(m.Serialize(), nl.NewRtAttr(unix.RTA_MULTIPATH, member).Serialize()...)
	if _, _, err := DecodeRoute(whole); !errors.Is(err, unix.EINVAL) {
		t.Errorf("next hop: %v, want EINVAL", err)
	}
}
