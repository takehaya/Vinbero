package apply

import (
	"net/netip"
	"slices"
	"testing"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// unusableServiceSIDs are service SIDs that decode as a 16-byte address but
// name no remote PE: a path that carries one has no valid SID (RFC 9252
// Sec. 7).
var unusableServiceSIDs = []string{"::", "::1", "fe80::1", "ff02::1", "::ffff:10.0.0.1"}

// An L3VPN path whose service SID is unusable is not programmed, and a
// re-advertisement that turns a good SID into an unusable one removes the
// path it replaces instead of replacing it: the other PE's path stays the
// only member and the trigger's destination.
func TestVPN_UnusableSIDIsTreatedAsMissing(t *testing.T) {
	for _, bad := range unusableServiceSIDs {
		t.Run(bad, func(t *testing.T) {
			fh := newFakeHeadend()
			a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
			a.Apply(vpnEvent("10.0.0.0/24", "65000:1", "fd00:1:1:a::", "fd00::1", false))
			a.Apply(vpnEvent("10.0.0.0/24", "65000:2", "fd00:1:1:b::", "fd00::2", false))
			a.Apply(vpnEvent("10.0.0.0/24", "65000:2", bad, "fd00::2", false))

			trigger := fh.v4created["10.0.0.0/24"]
			if trigger == nil {
				t.Fatal("trigger of the remaining path is gone")
			}
			if got := netip.AddrFrom16(trigger.DstAddr).String(); got != "fd00:1:1:a::" {
				t.Errorf("trigger destination = %s, want fd00:1:1:a::", got)
			}
			if trigger.GroupId != 0 {
				if sids := groupSIDs(t, fh, trigger.GroupId); !slices.Equal(sids, []string{"fd00:1:1:a::"}) {
					t.Errorf("group members = %v, want [fd00:1:1:a::]", sids)
				}
			}
		})
	}
}

// A first advertisement with an unusable SID installs nothing, and one that
// replaces the only path removes the prefix, as an empty SID does.
func TestVPN_UnusableSIDOfOnlyPathRemovesIt(t *testing.T) {
	for _, bad := range unusableServiceSIDs {
		t.Run(bad, func(t *testing.T) {
			fh := newFakeHeadend()
			a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
			a.Apply(vpnEvent("10.1.0.0/24", "65000:1", bad, "fd00::1", false))
			if e := fh.v4created["10.1.0.0/24"]; e != nil {
				t.Fatalf("path with SID %s was programmed: %+v", bad, e)
			}

			route := bgp.VPNRoute{
				Family: bgp.FamilyVPNv4, Prefix: "10.2.0.0/24", RD: "65000:1",
				SRv6SID: "fd00:1:1:a::", NextHop: "fd00::1",
			}
			a.Apply(bgp.RouteEvent{Family: bgp.FamilyVPNv4, VPN: &route})
			if fh.v4created["10.2.0.0/24"] == nil {
				t.Fatal("route was not installed")
			}
			replaced := route
			replaced.SRv6SID = bad
			a.Apply(bgp.RouteEvent{Family: bgp.FamilyVPNv4, VPN: &replaced})
			if !slices.Contains(fh.v4deleted, "10.2.0.0/24") {
				t.Errorf("update with SID %s left the previous path installed (deleted=%v)", bad, fh.v4deleted)
			}
		})
	}
}
