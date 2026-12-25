package apply

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// A withdrawn T2ST is no anchor for the GTP4 source embed, also while the
// removal of its uplink entry fails and the session is kept to retry it: the
// downlinks of its RD are written again at the withdraw, with another T2ST
// that covers their TEID or with the plain encap source, and the tracked pass
// that removes the uplink later leaves them so.
func TestApplyMUP_T1ST_GTP4AnchorNotAWithdrawnT2ST(t *testing.T) {
	const (
		rd       = "65000:100"
		uePrefix = "10.1.0.1/32"
		teid     = uint32(0x100)
	)
	plain := netip.MustParsePrefix("fd00:1:1::/48").Masked().Addr().As16()
	t2st := func(upf string, withdraw bool) bgp.RouteEvent {
		return bgp.RouteEvent{Family: bgp.FamilyMUPIPv4, IsWithdraw: withdraw, MUP: &bgp.MUPRoute{
			Type: bgp.MUPRouteTypeT2ST, RD: rd, Endpoint: upf, TEID: teid, TEIDLen: 32,
			SRv6SID: "fd00:3:3:c::",
		}}
	}
	for _, tc := range []struct {
		name  string
		other string // another T2ST of the RD that covers the TEID, or ""
		want  [16]byte
	}{
		{"no other anchor", "", plain},
		// 172.16.0.1 sorts before 172.16.0.254, so it is the anchor until withdrawn.
		{"another anchor", "172.16.0.254", netip.MustParseAddr("ac10:fe::").As16()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fh := newFakeHeadend()
			a := newMUPApplierWithGTP4Src(t, fh, rd, "::/0")
			a.Apply(bgp.RouteEvent{Family: bgp.FamilyMUPIPv4, MUP: &bgp.MUPRoute{
				Type: bgp.MUPRouteTypeT1ST, RD: rd, Prefix: uePrefix, Endpoint: "172.16.1.1",
				TEID: teid, TEIDLen: 32, QFI: 9, SRv6SID: "fd00:2:2:b::",
			}})
			if tc.other != "" {
				a.Apply(t2st(tc.other, false))
			}
			a.Apply(t2st("172.16.0.1", false))
			if got, want := fh.v4created[uePrefix].SrcAddr, netip.MustParseAddr("ac10:1::").As16(); got != want {
				t.Fatalf("src = %v, want the anchor 172.16.0.1 embedded (%v)", netip.AddrFrom16(got), netip.AddrFrom16(want))
			}

			fh.mupUplinkDelErr = errors.New("transient")
			a.Apply(t2st("172.16.0.1", true))
			if got := fh.v4created[uePrefix].SrcAddr; got != tc.want {
				t.Errorf("src after the withdraw whose removal failed = %v, want %v", netip.AddrFrom16(got), netip.AddrFrom16(tc.want))
			}

			fh.mupUplinkDelErr = nil
			if err := a.ReconcileTracked(); err != nil {
				t.Fatalf("ReconcileTracked: %v", err)
			}
			if _, ok := fh.mupUplink[mupUplinkKey{0, "172.16.0.1", teid, 32}]; ok {
				t.Error("the withdrawn uplink is still in the map")
			}
			if got := fh.v4created[uePrefix].SrcAddr; got != tc.want {
				t.Errorf("src after the tracked pass = %v, want %v", netip.AddrFrom16(got), netip.AddrFrom16(tc.want))
			}
		})
	}
}
