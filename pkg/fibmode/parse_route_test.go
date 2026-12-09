package fibmode

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// rtMsg builds an RTM_NEWROUTE payload as the kernel dumps it.
func rtMsg(family, dstLen, srcLen, tos, typ, table uint8, flags uint32, attrs ...*nl.RtAttr) []byte {
	b := make([]byte, rtMsgLen)
	b[0], b[1], b[2], b[3], b[4], b[7] = family, dstLen, srcLen, tos, table, typ
	binary.NativeEndian.PutUint32(b[8:], flags)
	for _, a := range attrs {
		b = append(b, a.Serialize()...)
	}
	return b
}

// TestParseRouteEdgeCases pins the parts of a route message that the
// decision depends on: the address family, the destination prefix, whether
// the route covers only part of the flows, and which malformed messages are
// rejected instead of guessed at.
func TestParseRouteEdgeCases(t *testing.T) {
	v6 := netip.MustParseAddr("2001:db8::1").As16()
	cases := []struct {
		name    string
		msg     []byte
		want    Route
		wantOK  bool
		wantErr string
	}{
		{
			name:    "message shorter than an rtmsg",
			msg:     []byte{unix.AF_INET, 0, 0},
			wantErr: "route message",
		},
		{
			name: "malformed attribute run",
			// A zero-length attribute is not a valid attribute.
			msg:     make([]byte, rtMsgLen+unix.SizeofRtAttr),
			wantErr: "route attributes",
		},
		{
			name:   "IPv6 destination",
			msg:    rtMsg(unix.AF_INET6, 64, 0, 0, unix.RTN_UNICAST, unix.RT_TABLE_MAIN, 0, nl.NewRtAttr(unix.RTA_DST, v6[:])),
			want:   Route{Family: unix.AF_INET6, Table: unix.RT_TABLE_MAIN, Type: unix.RTN_UNICAST, Dst: netip.MustParsePrefix("2001:db8::/64")},
			wantOK: true,
		},
		{
			name:   "address family the decision does not handle",
			msg:    rtMsg(unix.AF_UNSPEC, 0, 0, 0, unix.RTN_UNICAST, unix.RT_TABLE_MAIN, 0),
			wantOK: false,
		},
		{
			name:    "destination length larger than the family allows",
			msg:     rtMsg(unix.AF_INET, 33, 0, 0, unix.RTN_UNICAST, unix.RT_TABLE_MAIN, 0, nl.NewRtAttr(unix.RTA_DST, []byte{192, 0, 2, 1})),
			wantErr: "route prefix /33",
		},
		{
			name:   "source prefix and TOS make the route cover part of the flows",
			msg:    rtMsg(unix.AF_INET, 0, 8, 0x10, unix.RTN_UNICAST, unix.RT_TABLE_MAIN, 0),
			want:   Route{Family: unix.AF_INET, Table: unix.RT_TABLE_MAIN, Type: unix.RTN_UNICAST, Dst: netip.MustParsePrefix("0.0.0.0/0"), Src: true, Tos: 0x10},
			wantOK: true,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r, ok, err := parseRoute(c.msg)
			switch {
			case c.wantErr != "":
				if err == nil || !strings.Contains(err.Error(), c.wantErr) {
					t.Fatalf("error %v, want one containing %q", err, c.wantErr)
				}
				if ok || r != (Route{}) {
					t.Errorf("a rejected message returned %+v ok=%v", r, ok)
				}
			case err != nil:
				t.Fatal(err)
			case ok != c.wantOK:
				t.Fatalf("ok=%v, want %v (route %+v)", ok, c.wantOK, r)
			case r != c.want:
				t.Errorf("parsed %+v, want %+v", r, c.want)
			}
		})
	}
}

// TestParseRouteNexthopAttribute pins the attribute type of a route through
// a nexthop object against the kernel header rather than against the
// package's own constant: in include/uapi/linux/rtnetlink.h RTA_NH_ID
// follows RTA_DPORT, which x/sys/unix names as 29.
func TestParseRouteNexthopAttribute(t *testing.T) {
	const rtaNHIDHeader = 30
	msg := rtMsg(unix.AF_INET, 0, 0, 0, unix.RTN_UNICAST, unix.RT_TABLE_MAIN, 0,
		nl.NewRtAttr(rtaNHIDHeader, nl.Uint32Attr(1)))
	r, ok, err := parseRoute(msg)
	if err != nil || !ok {
		t.Fatalf("parse: ok=%v err=%v", ok, err)
	}
	if !r.NH {
		t.Errorf("attribute %d did not mark the route as through a nexthop object: %+v", rtaNHIDHeader, r)
	}
}

// TestParseRouteMalformedAttributes pins that a malformed attribute run is
// reported with the underlying error, so a caller can tell it apart from a
// short message.
func TestParseRouteMalformedAttributes(t *testing.T) {
	msg := make([]byte, rtMsgLen+unix.SizeofRtAttr)
	if _, _, err := parseRoute(msg); !errors.Is(err, unix.EINVAL) {
		t.Errorf("error %v does not wrap EINVAL", err)
	}
}
