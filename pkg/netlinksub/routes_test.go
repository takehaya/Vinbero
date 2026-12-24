package netlinksub

import (
	"testing"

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
