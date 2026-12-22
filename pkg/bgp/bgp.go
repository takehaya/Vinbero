// Package bgp is Vinbero's BGP control-plane integration. It defines a
// BGPd-agnostic interface surface so the daemon can embed GoBGP today
// (pkg/bgp/gobgp) and, if needed later, swap in an out-of-process BGP
// speaker without touching the call sites.
package bgp

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// ValidateIPv6NextHop validates a BGP next hop for an advertised SRv6 route and
// returns the parsed address. SRv6 VPN / SR Policy / MUP / EVPN transport is
// IPv6-only, so the next hop must be a specific, routable IPv6 address: empty,
// IPv4, v4-in-6, and the unspecified address (::) are all rejected.
func ValidateIPv6NextHop(nextHop string) (netip.Addr, error) {
	if nextHop == "" {
		return netip.Addr{}, errors.New("is required (a routable IPv6 address)")
	}
	a, err := netip.ParseAddr(nextHop)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("%q is not a valid IP address", nextHop)
	}
	if !a.Is6() || a.Is4In6() || a.IsUnspecified() || a.IsLoopback() ||
		a.IsLinkLocalUnicast() || a.IsMulticast() {
		return netip.Addr{}, fmt.Errorf("%q must be a routable IPv6 address", nextHop)
	}
	return a, nil
}

// Family identifies an AFI/SAFI pair in operator-friendly form.
type Family string

const (
	FamilyVPNv4        Family = "vpnv4"
	FamilyVPNv6        Family = "vpnv6"
	FamilyIPv4Unicast  Family = "ipv4_unicast"
	FamilyIPv6Unicast  Family = "ipv6_unicast"
	FamilySRPolicyIPv6 Family = "sr_policy_ipv6"
	FamilyEVPN         Family = "evpn"     // AFI 25 (L2VPN) / SAFI 70 (EVPN)
	FamilyMUPIPv4      Family = "mup_ipv4" // AFI 1 (IPv4) / SAFI 85 (BGP MUP, GTP4)
	FamilyMUPIPv6      Family = "mup_ipv6" // AFI 2 (IPv6) / SAFI 85 (BGP MUP, GTP6)
)

func (f Family) String() string { return string(f) }

// Valid reports whether f is one of the recognized families (built-in or
// registered opaque family).
func (f Family) Valid() bool {
	if IsBuiltinFamily(f) {
		return true
	}
	_, ok := LookupOpaqueFamily(f)
	return ok
}

// ParseFamily validates an operator-supplied family string (as written
// in vinbero.yml) and returns the typed Family.
func ParseFamily(s string) (Family, error) {
	f := Family(s)
	if !f.Valid() {
		return "", fmt.Errorf("unknown BGP family %q (want vpnv4|vpnv6|ipv4_unicast|ipv6_unicast|sr_policy_ipv6|evpn|mup_ipv4|mup_ipv6)", s)
	}
	return f, nil
}

// deliverableBuiltinFamilies are the built-in families whose received routes
// reach route consumers, in the order a full snapshot replays them.
var deliverableBuiltinFamilies = [...]Family{
	FamilyVPNv4,
	FamilyVPNv6,
	FamilyIPv6Unicast,
	FamilySRPolicyIPv6,
	FamilyEVPN,
	FamilyMUPIPv4,
	FamilyMUPIPv6,
}

// DeliverableFamilies lists the families whose received routes reach route
// consumers: the built-in ones, then every registered opaque family sorted
// by name. A family outside this list may be negotiated with peers, but no
// consumer receives its routes, live or in a snapshot.
//
// The opaque part is read when called, but a BGP session creates its table
// for an opaque family only when it starts, and only for the families GoBGP
// knows then. Opaque families are therefore registered through
// GlobalConfig.OpaqueFamilies or gobgp.RegisterOpaqueFamily before the session
// starts, and stay registered while it runs: one known to this package only,
// or added later, would be listed here and fail every full snapshot.
func DeliverableFamilies() []Family {
	opaque := RegisteredOpaqueFamilies()
	out := make([]Family, 0, len(deliverableBuiltinFamilies)+len(opaque))
	out = append(out, deliverableBuiltinFamilies[:]...)
	for _, spec := range opaque {
		out = append(out, spec.Name)
	}
	return out
}

// IsDeliverableFamily reports whether f is one of DeliverableFamilies.
func IsDeliverableFamily(f Family) bool {
	if slices.Contains(deliverableBuiltinFamilies[:], f) {
		return true
	}
	_, ok := LookupOpaqueFamily(f)
	return ok
}

// ErrFamilyNotDelivered is a built-in family outside DeliverableFamilies. The
// name is right and peers can negotiate it, but a route consumer that lists it
// would receive none of its routes, so whoever asked for it has to drop it.
var ErrFamilyNotDelivered = errors.New("not delivered to route consumers")

// CheckDeliverableFamily says why a route consumer cannot subscribe to f, or
// returns nil when it can. Only a family that is negotiated with peers and
// never delivered wraps ErrFamilyNotDelivered; any other name is unknown.
func CheckDeliverableFamily(f Family) error {
	if IsDeliverableFamily(f) {
		return nil
	}
	if IsBuiltinFamily(f) {
		return fmt.Errorf("family %q is %w: it is negotiated with BGP peers only", f, ErrFamilyNotDelivered)
	}
	names := make([]string, 0, len(deliverableBuiltinFamilies))
	for _, d := range DeliverableFamilies() {
		names = append(names, string(d))
	}
	return fmt.Errorf("unknown family %q (want %s)", f, strings.Join(names, "|"))
}

// PathSource identifies which BGP path an update came from, so a consumer
// can hold several paths for one NLRI instead of collapsing them.
type PathSource struct {
	Peer   netip.Addr
	PathID uint32
}

// IsLocal reports whether the path was originated by this node rather than
// learned from a neighbor.
func (s PathSource) IsLocal() bool { return !s.Peer.IsValid() }

// String renders the source for logs: "local" for a locally originated
// path, the bare peer address when no ADD-PATH id applies, and
// "<peer address>#<path id>" otherwise.
func (s PathSource) String() string {
	if s.IsLocal() {
		return "local"
	}
	if s.PathID == 0 {
		return s.Peer.String()
	}
	return fmt.Sprintf("%s#%d", s.Peer, s.PathID)
}

// UnknownAttribute is a BGP path attribute Vinbero does not interpret,
// carried through verbatim so a consumer that does understand it can.
type UnknownAttribute struct {
	Type  uint8
	Flags uint8
	Value []byte
}

// RouteEvent is a single received BGP route update delivered to a
// RouteHandler. IsWithdraw distinguishes a withdrawal from an
// advertisement.
type RouteEvent struct {
	Family              Family
	Source              PathSource
	VPN                 *VPNRoute
	Unicast             *UnicastRoute
	SRPolicy            *SRPolicy
	EVPN                *EVPNRoute
	MUP                 *MUPRoute
	Opaque              *OpaqueRoute
	IsWithdraw          bool
	EndpointBehavior    uint16
	UnknownAttrs        []UnknownAttribute
	PrefixSIDSubSubTLVs []PrefixSIDSubSubTLV
	LargeCommunities    []LargeCommunity
	BGPPath             *EncodedBGPPath
	ExcludedVRFs        []uint32
	EndOfRIB            bool
}

// BGPPathCodec identifies the packet codec, including the MUP framing fork.
const BGPPathCodec = "gobgp-v4.11.0-mup-draft01/binary-v1"

type EncodedBGPPath struct {
	Codec         string
	AFI           uint16
	SAFI          uint8
	NLRI          []byte
	RouteKey      []byte
	Attributes    [][]byte
	EncodingError string
	Metadata      BGPPathMetadata
}

type BGPPathMetadata struct {
	Age                int64
	PeerASN            uint32
	PeerRouterID       string
	Stale              bool
	IsFromExternal     bool
	NoImplicitWithdraw bool
	IsNexthopInvalid   bool
	LocalPathID        uint32
	Best               *bool
}

// UnknownAttr returns the first unknown attribute of the given type.
func (ev RouteEvent) UnknownAttr(typ uint8) (UnknownAttribute, bool) {
	for _, a := range ev.UnknownAttrs {
		if a.Type == typ {
			return a, true
		}
	}
	return UnknownAttribute{}, false
}

// RouteHandler consumes received BGP routes. It is invoked from a
// GoBGP-internal goroutine; implementations must not block.
type RouteHandler func(ev RouteEvent)

type RouteSubscriber interface {
	Subscribe(filter Family, handler RouteHandler) (cancel func(), err error)
}

// RouteLister reads a snapshot of the current loc-rib for one family and
// hands each peer-learned route to handler, synchronously on the calling
// goroutine. Locally originated paths are skipped.
type RouteLister interface {
	ListRoutes(family Family, handler RouteHandler) error
}
