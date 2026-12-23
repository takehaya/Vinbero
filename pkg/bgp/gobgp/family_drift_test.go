package gobgp

import (
	"slices"
	"testing"

	gobgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// gobgpFamiliesToProbe lists the GoBGP families the drift test feeds to
// apiFamilyToVinbero: every family GoBGP names, every SAFI under the IPv4,
// IPv6 and L2VPN AFIs, and the extra codes given.
func gobgpFamiliesToProbe(extra ...gobgppkt.Family) []gobgppkt.Family {
	out := make([]gobgppkt.Family, 0, len(gobgppkt.AddressFamilyNameMap)+3*256+len(extra))
	for f := range gobgppkt.AddressFamilyNameMap {
		out = append(out, f)
	}
	for _, afi := range []uint16{gobgppkt.AFI_IP, gobgppkt.AFI_IP6, gobgppkt.AFI_L2VPN} {
		for safi := range 256 {
			out = append(out, gobgppkt.NewFamily(afi, uint8(safi)))
		}
	}
	return append(out, extra...)
}

// bgp.DeliverableFamilies is the list the demux replays and lets consumers
// subscribe to; this session decides what is actually delivered, through
// apiFamilyToVinbero for live routes and vinberoFamilyToAPI for snapshots.
// They must agree: a family delivered live but missing from the list is
// never replayed, and a listed family the session cannot list makes every
// full snapshot fail. A listed family must also be configurable on a peer
// (familyToAPI), or a consumer could subscribe to routes no peer can send.
// ipv4_unicast is negotiated with peers only, so it is
// on neither side.
func TestFamilyConversionMatchesDeliverableFamilies(t *testing.T) {
	opaque := bgp.Family("test_opaque_deliverable")
	registerOpaqueTestFamily(t, opaqueTestSpec(opaque))
	deliverable := bgp.DeliverableFamilies()
	if !slices.Contains(deliverable, opaque) {
		t.Fatalf("DeliverableFamilies() = %v misses the registered opaque family %q", deliverable, opaque)
	}

	for _, f := range deliverable {
		api, err := vinberoFamilyToAPI(f)
		if err != nil {
			t.Errorf("deliverable family %q cannot be listed: %v", f, err)
			continue
		}
		if negotiated, err := familyToAPI(f); err != nil || uint16(negotiated.Afi) != api.Afi() || uint8(negotiated.Safi) != api.Safi() {
			t.Errorf("deliverable family %q lists as %v but is negotiated with a peer as (%v, %v)", f, api, negotiated, err)
		}
		if back, ok := apiFamilyToVinbero(api); !ok || back != f {
			t.Errorf("deliverable family %q lists as %v, which converts back to (%q, %v)", f, api, back, ok)
		}
	}

	for _, api := range gobgpFamiliesToProbe(gobgppkt.NewFamily(opaqueTestAFI, opaqueTestSAFI)) {
		if f, ok := apiFamilyToVinbero(api); ok && !slices.Contains(deliverable, f) && f != bgp.FamilyIPv4Unicast {
			t.Errorf("GoBGP family %v is delivered as %q, which is not in bgp.DeliverableFamilies()", api, f)
		}
	}

	// ipv4_unicast is converted symmetrically as a built-in underlay family
	// (delivered to built-in appliers only), while remaining excluded from
	// bgp.DeliverableFamilies() so control-plane plugins still reject it.
	if slices.Contains(deliverable, bgp.FamilyIPv4Unicast) {
		t.Errorf("DeliverableFamilies() = %v includes ipv4_unicast", deliverable)
	}
	if f, ok := apiFamilyToVinbero(gobgppkt.RF_IPv4_UC); !ok || f != bgp.FamilyIPv4Unicast {
		t.Errorf("apiFamilyToVinbero(RF_IPv4_UC) = (%q, %v), want (%q, true)", f, ok, bgp.FamilyIPv4Unicast)
	}
	if api, err := vinberoFamilyToAPI(bgp.FamilyIPv4Unicast); err != nil || api != gobgppkt.RF_IPv4_UC {
		t.Errorf("vinberoFamilyToAPI(ipv4_unicast) = (%v, %v), want (%v, nil)", api, err, gobgppkt.RF_IPv4_UC)
	}
}
