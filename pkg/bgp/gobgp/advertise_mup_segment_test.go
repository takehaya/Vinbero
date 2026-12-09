package gobgp

import (
	"testing"

	"github.com/osrg/gobgp/v4/pkg/apiutil"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// mupFinishPath's third argument selects whether the MUP Extended Community
// (Direct Segment identifier) is put on the wire. ISD and T1ST pass false:
// neither identifies a direct segment. DSD and T2ST pass true and carry it.
func TestMUPSegmentIDPresenceMatchesRouteType(t *testing.T) {
	const (
		rd = "65000:1"
		nh = "fd00:1::1"
	)
	base := func() bgp.MUPRoute {
		return bgp.MUPRoute{RD: rd, NextHop: nh, SegmentID2: 7, SegmentID4: 8}
	}

	isd := base()
	isd.Type = bgp.MUPRouteTypeISD
	isd.Prefix = "192.0.2.0/24"

	t1st := base()
	t1st.Type = bgp.MUPRouteTypeT1ST
	t1st.Prefix = "10.0.0.1/32"
	t1st.Endpoint = "203.0.113.5"
	t1st.TEID = 1
	t1st.QFI = 9

	dsd := base()
	dsd.Type = bgp.MUPRouteTypeDSD
	dsd.Address = "192.0.2.1"

	t2st := base()
	t2st.Type = bgp.MUPRouteTypeT2ST
	t2st.Endpoint = "192.0.2.100"
	t2st.TEID = 0xab000000
	t2st.TEIDLen = 8

	tests := []struct {
		name   string
		route  bgp.MUPRoute
		encode func(bgp.MUPRoute) (*apiutil.Path, error)
		want2  uint16
		want4  uint32
	}{
		{"ISD", isd, encodeMUPISDPath, 0, 0},
		{"T1ST", t1st, encodeMUPT1STPath, 0, 0},
		{"DSD", dsd, encodeMUPDSDPath, 7, 8},
		{"T2ST", t2st, encodeMUPT2STPath, 7, 8},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p, err := tc.encode(tc.route)
			if err != nil {
				t.Fatalf("encode: %v", err)
			}
			got := decodeMUPRoute(p)
			if got == nil {
				t.Fatal("route did not decode")
			}
			if got.SegmentID2 != tc.want2 || got.SegmentID4 != tc.want4 {
				t.Fatalf("SegmentID = %d:%d, want %d:%d", got.SegmentID2, got.SegmentID4, tc.want2, tc.want4)
			}
		})
	}
}
