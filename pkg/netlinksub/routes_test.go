package netlinksub

import (
	"testing"

	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// A route message without RTA_DST, a default route, decodes to the zero
// prefix of its family, as the netlink library decodes it: a route list
// that falls back to this decoder gives the same routes.
func TestDecodeRouteDefaultDestination(t *testing.T) {
	for _, tc := range []struct {
		family uint8
		want   string
	}{{unix.AF_INET6, "::/0"}, {unix.AF_INET, "0.0.0.0/0"}} {
		msg := nl.NewRtMsg()
		msg.Family = tc.family
		msg.Table = unix.RT_TABLE_MAIN
		b := msg.Serialize()
		b = append(b, nl.NewRtAttr(unix.RTA_OIF, nl.Uint32Attr(2)).Serialize()...)
		r, ok := decodeRoute(b)
		if !ok {
			t.Fatalf("family %d: not decoded", tc.family)
		}
		if r.Dst == nil || r.Dst.String() != tc.want {
			t.Errorf("family %d: Dst = %v, want %s", tc.family, r.Dst, tc.want)
		}
		if r.LinkIndex != 2 {
			t.Errorf("family %d: LinkIndex = %d, want 2", tc.family, r.LinkIndex)
		}
	}
}
