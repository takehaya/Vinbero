package apply

import (
	"testing"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// The routes BGP imports into the headend maps yield to a local prefix of
// the VRF on the same prefix (a VPN route, a MUP T1ST downlink); a MUP
// gate, which is often an own address of the node, does not.
func TestImportedHeadendEntriesYieldToLocalPrefixes(t *testing.T) {
	fh := newFakeHeadend()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	a.Apply(bgp.RouteEvent{
		Family: bgp.FamilyVPNv4,
		VPN:    &bgp.VPNRoute{Family: bgp.FamilyVPNv4, Prefix: "10.0.0.0/24", RD: "65000:100", SRv6SID: "fd00:1:1:a::"},
	})
	if e := fh.v4created["10.0.0.0/24"]; e == nil || e.Flags&bpf.HeadendFlagYieldsLocal == 0 {
		t.Fatalf("VPN route entry %+v does not yield to a local prefix", e)
	}

	dp := newMUPOwnedUplinkFake()
	d := newDupRDApplier(t, dp)
	d.Apply(dupT1ST("65100:1", 0x100, false))
	if e := dp.v4created["10.1.0.1/32"]; e == nil || e.Flags&bpf.HeadendFlagYieldsLocal == 0 {
		t.Fatalf("MUP T1ST downlink entry %+v does not yield to a local prefix", e)
	}
	d.Apply(dupT2ST("65100:1", false))
	gate := dp.v4created["192.0.2.100/32"]
	if gate == nil {
		t.Fatal("no MUP gate written")
	}
	if gate.Flags&bpf.HeadendFlagYieldsLocal != 0 {
		t.Fatalf("MUP gate %+v yields to a local prefix", gate)
	}
}
