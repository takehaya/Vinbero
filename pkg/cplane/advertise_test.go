package cplane

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/sdk/go/cplane/opaquecontroller"
)

// fakeAdvertiser records what was originated and withdrawn.
type fakeAdvertiser struct {
	mu           sync.Mutex
	advertise    []bgp.VPNRoute
	unicast      []bgp.UnicastRoute
	withdrawn    []bgp.RouteKey
	failOn       string // prefix whose advertise fails
	failWithdraw string // prefix whose withdraw fails
}

func (f *fakeAdvertiser) Advertise(_ context.Context, r bgp.VPNRoute) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Prefix == f.failOn {
		return errors.New("simulated advertise failure")
	}
	f.advertise = append(f.advertise, r)
	return nil
}

func (f *fakeAdvertiser) AdvertiseUnicast(_ context.Context, r bgp.UnicastRoute) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.unicast = append(f.unicast, r)
	return nil
}

func (f *fakeAdvertiser) Withdraw(_ context.Context, key bgp.RouteKey) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if key.Prefix == f.failWithdraw {
		return errors.New("simulated withdraw failure")
	}
	f.withdrawn = append(f.withdrawn, key)
	return nil
}

// ValidateVPNRoute and CanonicalRD make this a RouteValidator, as the real
// session is: the set asks the encoder rather than reimplementing its
// rules. The canonical form here collapses leading zeros, which is enough
// to stand in for the wire form.
func (f *fakeAdvertiser) ValidateVPNRoute(bgp.VPNRoute) error { return nil }

func (f *fakeAdvertiser) ValidateUnicastRoute(bgp.UnicastRoute) error { return nil }

func (f *fakeAdvertiser) CanonicalRD(rd string) (string, error) {
	parts := strings.SplitN(rd, ":", 2)
	if len(parts) != 2 {
		return "", errors.New("not an RD")
	}
	out := make([]string, 0, 2)
	for _, part := range parts {
		trimmed := strings.TrimLeft(part, "0")
		if trimmed == "" {
			trimmed = "0"
		}
		out = append(out, trimmed)
	}
	return strings.Join(out, ":"), nil
}

func (f *fakeAdvertiser) counts() (int, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.advertise), len(f.withdrawn)
}

// unlimited turns the quota off for tests that are about something else.
const unlimited = -1

func vpnRoute(prefix, sid string) AdvertisedRoute {
	// The RD is filled in as the guard would have: these tests are about
	// the tracker, which sees a route after the VRF it names has been
	// resolved.
	return AdvertisedRoute{
		Family:       bgp.FamilyVPNv4,
		VRF:          testVRF,
		RD:           testRD,
		Prefix:       prefix,
		SRv6SID:      sid,
		NextHop:      "2001:db8::1",
		RouteTargets: nil,
	}
}

func TestAdvertiseSetOriginates(t *testing.T) {
	adv := &fakeAdvertiser{}
	set := NewAdvertiseSet(adv, NewLeases())
	res, err := set.Apply(context.Background(), ownerA, []AdvertisedRoute{
		vpnRoute("10.0.1.0/24", "fd00:2::1"),
		vpnRoute("10.0.2.0/24", "fd00:2::2"),
	}, unlimited)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if res.Created != 2 {
		t.Fatalf("result = %+v, want 2 originated", res)
	}
	if got, _ := adv.counts(); got != 2 {
		t.Fatalf("advertiser saw %d routes, want 2", got)
	}
}

// A route the plugin stops declaring is withdrawn. There is no withdraw
// call precisely so a plugin does not have to remember what it advertised
// in order to retract it -- which is what it cannot do after a restart.
func TestAdvertiseSetWithdrawsWhatIsNoLongerDeclared(t *testing.T) {
	adv := &fakeAdvertiser{}
	set := NewAdvertiseSet(adv, NewLeases())
	ctx := context.Background()
	if _, err := set.Apply(ctx, ownerA, []AdvertisedRoute{
		vpnRoute("10.0.1.0/24", "fd00:2::1"),
		vpnRoute("10.0.2.0/24", "fd00:2::2"),
	}, unlimited); err != nil {
		t.Fatalf("first apply: %v", err)
	}
	res, err := set.Apply(ctx, ownerA, []AdvertisedRoute{vpnRoute("10.0.1.0/24", "fd00:2::1")}, unlimited)
	if err != nil {
		t.Fatalf("second apply: %v", err)
	}
	if res.Pruned != 1 {
		t.Fatalf("result = %+v, want one withdrawal", res)
	}
	_, withdrawn := adv.counts()
	if withdrawn != 1 {
		t.Fatalf("advertiser saw %d withdrawals, want 1", withdrawn)
	}
	if set.LiveCount(ownerA) != 1 {
		t.Fatalf("owner still originates %d routes, want 1", set.LiveCount(ownerA))
	}
}

// gobgp's AddPath silently supersedes, so two owners originating the same
// NLRI would have the second replace the first with no error anywhere. The
// lease is the only thing that catches it.
func TestAdvertiseSetRefusesAnotherOwnersNLRI(t *testing.T) {
	adv := &fakeAdvertiser{}
	leases := NewLeases()
	set := NewAdvertiseSet(adv, leases)
	ctx := context.Background()
	if _, err := set.Apply(ctx, ownerA, []AdvertisedRoute{vpnRoute("10.0.1.0/24", "fd00:2::1")}, unlimited); err != nil {
		t.Fatalf("first owner: %v", err)
	}
	_, err := set.Apply(ctx, ownerB, []AdvertisedRoute{vpnRoute("10.0.1.0/24", "fd00:2::9")}, unlimited)
	if !errors.Is(err, ErrLeaseHeld) {
		t.Fatalf("second owner got %v, want ErrLeaseHeld", err)
	}
	if got, _ := adv.counts(); got != 1 {
		t.Fatalf("the refused declaration still advertised: %d routes", got)
	}
}

// Withdrawals run before advertisements so a route moving between RDs is
// never briefly present twice.
func TestAdvertiseSetWithdrawsBeforeAdvertising(t *testing.T) {
	adv := &fakeAdvertiser{}
	set := NewAdvertiseSet(adv, NewLeases())
	ctx := context.Background()
	if _, err := set.Apply(ctx, ownerA, []AdvertisedRoute{vpnRoute("10.0.1.0/24", "fd00:2::1")}, unlimited); err != nil {
		t.Fatalf("setup: %v", err)
	}
	moved := vpnRoute("10.0.1.0/24", "fd00:2::1")
	moved.RD = "65000:2"
	if _, err := set.Apply(ctx, ownerA, []AdvertisedRoute{moved}, unlimited); err != nil {
		t.Fatalf("apply: %v", err)
	}
	adv.mu.Lock()
	defer adv.mu.Unlock()
	if len(adv.withdrawn) != 1 || adv.withdrawn[0].RD != "65000:1" {
		t.Fatalf("withdrawals = %+v, want the old RD", adv.withdrawn)
	}
	if len(adv.advertise) != 2 || adv.advertise[1].RD != "65000:2" {
		t.Fatalf("advertisements = %+v, want the new RD last", adv.advertise)
	}
}

func TestAdvertiseSetWithdrawOwnerRetractsEverything(t *testing.T) {
	adv := &fakeAdvertiser{}
	leases := NewLeases()
	set := NewAdvertiseSet(adv, leases)
	ctx := context.Background()
	if _, err := set.Apply(ctx, ownerA, []AdvertisedRoute{
		vpnRoute("10.0.1.0/24", "fd00:2::1"),
		vpnRoute("10.0.2.0/24", "fd00:2::2"),
	}, unlimited); err != nil {
		t.Fatalf("setup: %v", err)
	}
	if err := set.WithdrawOwner(ctx, ownerA); err != nil {
		t.Fatalf("withdraw owner: %v", err)
	}
	if _, withdrawn := adv.counts(); withdrawn != 2 {
		t.Fatalf("withdrew %d routes, want 2", withdrawn)
	}
	if set.LiveCount(ownerA) != 0 {
		t.Fatal("the owner still originates routes")
	}
	// The NLRIs are free for another owner.
	if err := leases.Acquire(LeaseAdvertise, vpnRoute("10.0.1.0/24", "").key(), ownerB); err != nil {
		t.Errorf("withdrawn NLRI is still leased: %v", err)
	}
}

// A daemon with no BGP session cannot originate, and says so rather than
// accepting a declaration it will never send.
func TestAdvertiseSetWithoutASession(t *testing.T) {
	set := NewAdvertiseSet(nil, NewLeases())
	if _, err := set.Apply(context.Background(), ownerA, []AdvertisedRoute{vpnRoute("10.0.1.0/24", "fd00:2::1")}, unlimited); err == nil {
		t.Fatal("a declaration was accepted with no advertiser")
	}
	// Declaring nothing is still fine: it is how a plugin says it wants
	// nothing originated.
	if _, err := set.Apply(context.Background(), ownerA, nil, unlimited); err != nil {
		t.Fatalf("empty declaration: %v", err)
	}
}

func TestAdvertiseSetRejectsMalformed(t *testing.T) {
	set := NewAdvertiseSet(&fakeAdvertiser{}, NewLeases())
	ctx := context.Background()
	tests := []struct {
		name  string
		route AdvertisedRoute
	}{
		{name: "unknown family", route: AdvertisedRoute{Family: "nonsense", Prefix: "10.0.0.0/24"}},
		{name: "no prefix", route: AdvertisedRoute{Family: bgp.FamilyVPNv4, VRF: testVRF}},
		{name: "vpn without a vrf", route: AdvertisedRoute{Family: bgp.FamilyVPNv4, Prefix: "10.0.0.0/24", NextHop: "2001:db8::1"}},
		// The daemon has no defensible guess at a next hop: the encap
		// source is a locator address, not necessarily the node's BGP
		// transport address, and picking one silently would advertise a
		// route peers cannot follow.
		{name: "no next hop", route: AdvertisedRoute{Family: bgp.FamilyVPNv4, VRF: testVRF, Prefix: "10.0.0.0/24"}},
		{name: "family a plugin cannot originate", route: AdvertisedRoute{Family: bgp.FamilyEVPN, Prefix: "10.0.0.0/24"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := set.Apply(ctx, ownerA, []AdvertisedRoute{tt.route}, unlimited); err == nil {
				t.Fatal("a malformed declaration was accepted")
			}
		})
	}
}

func TestAdvertiseSetRejectsDuplicateNLRI(t *testing.T) {
	set := NewAdvertiseSet(&fakeAdvertiser{}, NewLeases())
	_, err := set.Apply(context.Background(), ownerA, []AdvertisedRoute{
		vpnRoute("10.0.1.0/24", "fd00:2::1"),
		vpnRoute("10.0.1.0/24", "fd00:2::2"),
	}, unlimited)
	if err == nil {
		t.Fatal("the same NLRI declared twice was accepted")
	}
}

// The behavior codepoint rides through to the advertiser: that one field
// is what lets a plugin originate a behavior it implements itself.
func TestAdvertiseSetCarriesTheBehaviorCodepoint(t *testing.T) {
	adv := &fakeAdvertiser{}
	set := NewAdvertiseSet(adv, NewLeases())
	route := vpnRoute("10.0.1.0/24", "fd00:2::1")
	route.EndpointBehavior = 0x8001
	if _, err := set.Apply(context.Background(), ownerA, []AdvertisedRoute{route}, unlimited); err != nil {
		t.Fatalf("apply: %v", err)
	}
	adv.mu.Lock()
	defer adv.mu.Unlock()
	if len(adv.advertise) != 1 || adv.advertise[0].EndpointBehavior != 0x8001 {
		t.Fatalf("advertised %+v, want the plugin's codepoint", adv.advertise)
	}
}

func TestDecodeAdvertisedRoute(t *testing.T) {
	got, err := DecodeAdvertisedRoute(&v1.PluginAdvertisedRoute{
		Family:           "vpnv4",
		Vrf:              testVRF,
		Prefix:           "10.0.0.0/24",
		Srv6Sid:          "fd00:2::100",
		EndpointBehavior: 0x8001,
		NextHop:          "2001:db8::1",
	})
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.Family != bgp.FamilyVPNv4 || got.VRF != testVRF || got.Prefix != "10.0.0.0/24" {
		t.Fatalf("decoded %+v", got)
	}
	if got.EndpointBehavior != 0x8001 {
		t.Errorf("behavior = %#x, want 0x8001", got.EndpointBehavior)
	}
	// The route distinguisher and the route targets are the host's to
	// derive, so decoding leaves them empty rather than carrying anything
	// the plugin said.
	if got.RD != "" || len(got.RouteTargets) != 0 {
		t.Errorf("decoded RD %q and route targets %v, want neither", got.RD, got.RouteTargets)
	}
}

// A plugin built against the shape that let it name the VPN is told what
// changed, rather than having those fields quietly ignored and its routes
// originated somewhere else.
func TestDecodeAdvertisedRouteRefusesADeclaredVPN(t *testing.T) {
	if _, err := DecodeAdvertisedRoute(&v1.PluginAdvertisedRoute{
		Family: "vpnv4", Rd: testRD, Vrf: testVRF, Prefix: "10.0.0.0/24", NextHop: "2001:db8::1",
	}); err == nil {
		t.Error("a declared route distinguisher was accepted")
	}
	if _, err := DecodeAdvertisedRoute(&v1.PluginAdvertisedRoute{
		Family: "vpnv4", Vrf: testVRF, RouteTargets: []string{testRD},
		Prefix: "10.0.0.0/24", NextHop: "2001:db8::1",
	}); err == nil {
		t.Error("declared route targets were accepted")
	}
}

func TestDecodeAdvertisedRouteRejectsBadInput(t *testing.T) {
	if _, err := DecodeAdvertisedRoute(nil); err == nil {
		t.Error("nil was accepted")
	}
	if _, err := DecodeAdvertisedRoute(&v1.PluginAdvertisedRoute{
		Family: "nonsense", Prefix: "10.0.0.0/24", NextHop: "2001:db8::1",
	}); err == nil {
		t.Error("an unknown family was accepted")
	}
	if _, err := DecodeAdvertisedRoute(&v1.PluginAdvertisedRoute{
		Family: "vpnv4", Vrf: testVRF, Prefix: "10.0.0.0/24",
		NextHop: "2001:db8::1", EndpointBehavior: 0x10000,
	}); err == nil {
		t.Error("a behavior codepoint wider than 16 bits was accepted")
	}
}

// One malformed route must not cost the plugin the routes it already has.
// Apply withdraws before it advertises, so a declaration validated only at
// send time retracts the live set and then fails.
func TestOneBadRouteLeavesTheLiveSetAlone(t *testing.T) {
	ctx := context.Background()
	adv := &fakeAdvertiser{}
	set := NewAdvertiseSet(adv, NewLeases())

	if _, err := set.Apply(ctx, ownerA, []AdvertisedRoute{vpnRoute("10.0.1.0/24", "fd00:2::1")}, unlimited); err != nil {
		t.Fatalf("first apply: %v", err)
	}
	advertised, withdrawn := adv.counts()
	if advertised != 1 {
		t.Fatalf("advertised %d routes, want 1", advertised)
	}

	// The second route is nonsense. The first is unchanged and must stay.
	_, err := set.Apply(ctx, ownerA, []AdvertisedRoute{
		vpnRoute("10.0.1.0/24", "fd00:2::1"),
		vpnRoute("not-a-prefix", "fd00:2::2"),
	}, unlimited)
	if err == nil {
		t.Fatal("a declaration containing a malformed prefix was accepted")
	}
	if _, nowWithdrawn := adv.counts(); nowWithdrawn != withdrawn {
		t.Errorf("the failed declaration withdrew %d routes; it must withdraw none",
			nowWithdrawn-withdrawn)
	}
}

// The lease key has to be the NLRI as it goes on the wire. Two spellings
// of one prefix leasing separately would let a second plugin originate a
// route the first already holds, and gobgp's AddPath supersedes silently.
func TestPrefixIsNormalizedBeforeLeasing(t *testing.T) {
	ctx := context.Background()
	adv := &fakeAdvertiser{}
	leases := NewLeases()
	set := NewAdvertiseSet(adv, leases)

	if _, err := set.Apply(ctx, ownerA, []AdvertisedRoute{vpnRoute("10.0.1.0/24", "fd00:2::1")}, unlimited); err != nil {
		t.Fatalf("owner A: %v", err)
	}
	// Same route, spelled with a host bit set.
	_, err := set.Apply(ctx, ownerB, []AdvertisedRoute{vpnRoute("10.0.1.7/24", "fd00:2::9")}, unlimited)
	if err == nil {
		t.Fatal("a second owner took the same NLRI spelled differently")
	}
	var le *LeaseError
	if !errors.As(err, &le) {
		t.Fatalf("error = %v, want a lease conflict", err)
	}
}

// The tracker withdraws before it advertises, and the conformance harness has
// no encoder to ask, so what the encoder refuses is refused here too.
func TestNormalizeRefusesWhatTheEncoderRefuses(t *testing.T) {
	vpnv6 := vpnRoute("2001:db8:1::/48", "fd00:2::1")
	vpnv6.Family = bgp.FamilyVPNv6
	unicast := AdvertisedRoute{Family: bgp.FamilyIPv6Unicast, Prefix: "2001:db8:1::/48", NextHop: "2001:db8::1"}

	tests := []struct {
		name    string
		route   AdvertisedRoute
		mutate  func(*AdvertisedRoute)
		wantErr string
	}{
		{"VPNv4", vpnRoute("10.0.1.0/24", "fd00:2::1"), func(*AdvertisedRoute) {}, ""},
		{"VPNv6", vpnv6, func(*AdvertisedRoute) {}, ""},
		{"IPv6 unicast", unicast, func(*AdvertisedRoute) {}, ""},
		{"IPv4-mapped VPNv6 prefix", vpnv6, func(r *AdvertisedRoute) { r.Prefix = "::ffff:10.0.0.0/120" }, "is not IPv6"},
		{"IPv4-mapped unicast prefix", unicast, func(r *AdvertisedRoute) { r.Prefix = "::ffff:10.0.0.0/24" }, "prefix ::ffff:10.0.0.0/24 is not IPv6"},
		{"IPv4 VPN next hop", vpnv6, func(r *AdvertisedRoute) { r.NextHop = "10.1.1.1" }, "must be a routable IPv6 address"},
		{"link-local unicast next hop", unicast, func(r *AdvertisedRoute) { r.NextHop = "fe80::1" }, "must be a routable IPv6 address"},
		{"unspecified unicast next hop", unicast, func(r *AdvertisedRoute) { r.NextHop = "::" }, "must be a routable IPv6 address"},
		{"zoned VPN next hop", vpnv6, func(r *AdvertisedRoute) { r.NextHop = "fd00:2::1%eth0" }, "must be a routable IPv6 address"},
		{"multicast VPN next hop", vpnv6, func(r *AdvertisedRoute) { r.NextHop = "ff02::1" }, "must be a routable IPv6 address"},
		{"zoned SID", vpnv6, func(r *AdvertisedRoute) { r.SRv6SID = "fd00:2::1%eth0" }, ""},
		{"IPv4 SID", vpnv6, func(r *AdvertisedRoute) { r.SRv6SID = "10.1.1.1" }, "not a usable IPv6 address"},
		{"IPv4-mapped SID", vpnv6, func(r *AdvertisedRoute) { r.SRv6SID = "::ffff:10.1.1.1" }, "not a usable IPv6 address"},
		{"unspecified SID", vpnv6, func(r *AdvertisedRoute) { r.SRv6SID = "::" }, "not a usable IPv6 address"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tc.mutate(&tc.route)
			_, err := normalizeAdvertised(tc.route)
			if tc.wantErr == "" && err != nil {
				t.Fatalf("normalizeAdvertised: %v", err)
			}
			if tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("error = %v, want it to contain %q", err, tc.wantErr)
			}
		})
	}
}

// An opaque family chooses its NLRI and its next hop, not what a SID is.
func TestNormalizeRefusesUnusableOpaqueSID(t *testing.T) {
	spec := registerTestSliceSessionFamily(t)
	nlri, err := opaquecontroller.EncodeSliceSessionNLRI(opaquecontroller.SliceSessionNLRI{
		Prefix: netip.MustParsePrefix("10.200.1.0/24"), QFI: 5, SessionArg: 0x11112222,
	})
	if err != nil {
		t.Fatalf("EncodeSliceSessionNLRI: %v", err)
	}
	route := AdvertisedRoute{Family: spec.Name, VRF: "vpn-a", NextHop: "fd00:1::1", OpaqueNLRI: nlri}
	for _, sid := range []string{"10.1.1.1", "::ffff:10.1.1.1", "::", "::%eth0", "::1", "fe80::1", "ff02::1"} {
		route.SRv6SID = sid
		_, err := normalizeAdvertised(route)
		if err == nil || !strings.Contains(err.Error(), "not a usable IPv6 address") {
			t.Errorf("SID %s: error = %v, want it refused as unusable", sid, err)
		}
	}
	route.SRv6SID = "fd00:1:1:1::"
	if _, err := normalizeAdvertised(route); err != nil {
		t.Errorf("usable SID: %v", err)
	}
}

// An endpoint behavior travels in the SID TLV, and the encoder builds that
// TLV only when there is a SID. Accepting the pair silently drops the
// codepoint the plugin asked for.
func TestBehaviorWithoutSIDIsRefused(t *testing.T) {
	r := vpnRoute("10.0.1.0/24", "")
	r.EndpointBehavior = 0x8001
	_, err := normalizeAdvertised(r)
	if err == nil {
		t.Fatal("a behavior with no SID to carry it was accepted")
	}
	if !strings.Contains(err.Error(), "no SRv6 SID") {
		t.Errorf("error does not explain the missing SID: %v", err)
	}
}

// Two spellings of one RD are one route on the wire. Leasing the string
// would let a second plugin take an NLRI the first already originates, and
// AddPath supersedes it with no error anywhere.
func TestRouteDistinguisherIsCanonicalizedBeforeLeasing(t *testing.T) {
	ctx := context.Background()
	adv := &fakeAdvertiser{}
	set := NewAdvertiseSet(adv, NewLeases())

	if _, err := set.Apply(ctx, ownerA, []AdvertisedRoute{vpnRoute("10.0.1.0/24", "fd00:2::1")}, unlimited); err != nil {
		t.Fatalf("owner A: %v", err)
	}
	padded := vpnRoute("10.0.1.0/24", "fd00:2::9")
	padded.RD = "065000:0001"
	_, err := set.Apply(ctx, ownerB, []AdvertisedRoute{padded}, unlimited)
	if err == nil {
		t.Fatal("a second owner took the same NLRI with the RD spelled differently")
	}
	var le *LeaseError
	if !errors.As(err, &le) {
		t.Fatalf("error = %v, want a lease conflict", err)
	}
}

// A withdrawal that failed leaves the route on the wire. Forgetting it
// would leave a route nothing tracks, with the state behind it about to be
// removed, and hand its lease to whoever asks next.
func TestFailedWithdrawKeepsTheRouteAndItsLease(t *testing.T) {
	ctx := context.Background()
	adv := &fakeAdvertiser{failWithdraw: "10.0.1.0/24"}
	leases := NewLeases()
	set := NewAdvertiseSet(adv, leases)

	if _, err := set.Apply(ctx, ownerA, []AdvertisedRoute{vpnRoute("10.0.1.0/24", "fd00:2::1")}, unlimited); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if err := set.WithdrawOwner(ctx, ownerA); err == nil {
		t.Fatal("a failed withdrawal was reported as success")
	}
	if got := set.LiveCount(ownerA); got != 1 {
		t.Fatalf("the set holds %d routes after a failed withdrawal, want the one still advertised", got)
	}
	// The lease is still held, so nobody else can originate over it.
	if _, err := leases.AcquireAll(LeaseAdvertise, []string{
		vpnRoute("10.0.1.0/24", "fd00:2::1").key(),
	}, ownerB); err == nil {
		t.Error("another owner took the lease on a route that is still advertised")
	}
}

// An owner the tracker cannot attribute routes to is refused before
// anything is looked up or sent.
func TestAdvertiseSetApplyRefusesAnEmptyOwner(t *testing.T) {
	set := NewAdvertiseSet(&fakeAdvertiser{}, NewLeases())
	_, err := set.Apply(context.Background(), "", []AdvertisedRoute{
		vpnRoute("10.0.1.0/24", "fd00:2::1"),
	}, unlimited)
	if !errors.Is(err, bpf.ErrEmptyOwner) {
		t.Fatalf("empty owner = %v, want ErrEmptyOwner", err)
	}
}

// A route the encoder cannot canonicalize is refused during validation,
// before the withdraw phase can take the live set down with it.
func TestAdvertiseSetCanonicalizeFailureLeavesTheLiveSetAlone(t *testing.T) {
	ctx := context.Background()
	adv := &fakeAdvertiser{}
	set := NewAdvertiseSet(adv, NewLeases())

	if _, err := set.Apply(ctx, ownerA, []AdvertisedRoute{
		vpnRoute("10.0.1.0/24", "fd00:2::1"),
	}, unlimited); err != nil {
		t.Fatalf("first apply: %v", err)
	}
	bad := vpnRoute("10.0.2.0/24", "fd00:2::2")
	bad.RD = "notanrd"
	_, err := set.Apply(ctx, ownerA, []AdvertisedRoute{
		vpnRoute("10.0.1.0/24", "fd00:2::1"),
		bad,
	}, unlimited)
	if err == nil {
		t.Fatal("a route the encoder cannot canonicalize was accepted")
	}
	if !strings.Contains(err.Error(), "notanrd") {
		t.Errorf("error does not name the refused route distinguisher: %v", err)
	}
	if _, withdrawn := adv.counts(); withdrawn != 0 {
		t.Errorf("the failed declaration withdrew %d routes", withdrawn)
	}
	if got := set.LiveCount(ownerA); got != 1 {
		t.Errorf("live set holds %d routes, want the one already advertised", got)
	}
}

// A failed advertisement leaves the routes already sent in place and frees
// the leases of the declared routes that never went out: the failed one and
// every one after it. Holding those leases would deny another plugin a
// route this owner does not advertise.
func TestAdvertiseSetFailedAdvertisementReleasesOnlyUnoriginatedLeases(t *testing.T) {
	ctx := context.Background()
	leases := NewLeases()
	adv := &fakeAdvertiser{failOn: "10.0.2.0/24"}
	set := NewAdvertiseSet(adv, leases)
	desired := []AdvertisedRoute{
		vpnRoute("10.0.1.0/24", "fd00:2::1"),
		vpnRoute("10.0.2.0/24", "fd00:2::2"),
		vpnRoute("10.0.3.0/24", "fd00:2::3"),
	}
	res, err := set.Apply(ctx, ownerA, desired, unlimited)
	if err == nil {
		t.Fatal("a failed advertisement was reported as success")
	}
	if !strings.Contains(err.Error(), "10.0.2.0/24") {
		t.Errorf("error does not name the failed route: %v", err)
	}
	if res.Created != 1 {
		t.Errorf("result = %+v, want the one route advertised before the failure", res)
	}
	if got := set.LiveCount(ownerA); got != 1 {
		t.Errorf("live set holds %d routes, want the one advertised", got)
	}
	if _, held := leases.HolderOf(LeaseAdvertise, desired[0].key()); !held {
		t.Error("the originated route lost its lease")
	}
	for _, r := range desired[1:] {
		if holder, held := leases.HolderOf(LeaseAdvertise, r.key()); held {
			t.Errorf("%s is still leased to %q after never being advertised", r.Prefix, holder)
		}
	}
}

// The tracker is usable without a lease table: both phases run, and a
// failure still reports rather than tripping over a nil lease set.
func TestAdvertiseSetWithoutLeases(t *testing.T) {
	ctx := context.Background()
	adv := &fakeAdvertiser{}
	set := NewAdvertiseSet(adv, nil)

	if _, err := set.Apply(ctx, ownerA, []AdvertisedRoute{
		vpnRoute("10.0.1.0/24", "fd00:2::1"),
		vpnRoute("10.0.2.0/24", "fd00:2::2"),
	}, unlimited); err != nil {
		t.Fatalf("apply: %v", err)
	}
	res, err := set.Apply(ctx, ownerA, []AdvertisedRoute{
		vpnRoute("10.0.1.0/24", "fd00:2::1"),
	}, unlimited)
	if err != nil {
		t.Fatalf("narrowing apply: %v", err)
	}
	if res.Pruned != 1 || set.LiveCount(ownerA) != 1 {
		t.Fatalf("result = %+v, live = %d, want one pruned and one live",
			res, set.LiveCount(ownerA))
	}
	adv.failOn = "10.0.2.0/24"
	if _, err := set.Apply(ctx, ownerA, []AdvertisedRoute{
		vpnRoute("10.0.1.0/24", "fd00:2::1"),
		vpnRoute("10.0.2.0/24", "fd00:2::2"),
	}, unlimited); err == nil {
		t.Fatal("a failed advertisement with no leases was reported as success")
	}
}
