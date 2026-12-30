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
// IPv4, v4-in-6, and the unspecified address (::) are all rejected. GoBGP
// replaces :: with the local address of each peering session, which is not a
// next hop these routes choose. The VRF and EVPN exporters, MupService and the
// SR Policy calls use it.
func ValidateIPv6NextHop(nextHop string) (netip.Addr, error) {
	if nextHop == "" {
		return netip.Addr{}, errors.New("is required (a routable IPv6 address)")
	}
	a, err := netip.ParseAddr(nextHop)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("%q is not a valid IP address", nextHop)
	}
	// Must be a global-scope IPv6 unicast address a remote PE can forward toward:
	// reject IPv4 / v4-in-6, and the unspecified (::), loopback (::1),
	// link-local (fe80::/10), and multicast (ff00::/8) addresses. A zone hides
	// :: from IsUnspecified, and the wire carries no zone, so ::%eth0 is :: too.
	if !a.Is6() || a.Is4In6() || a.WithZone("").IsUnspecified() || a.IsLoopback() ||
		a.IsLinkLocalUnicast() || a.IsMulticast() {
		return netip.Addr{}, fmt.Errorf("%q must be a routable IPv6 address", nextHop)
	}
	return a, nil
}

// ValidateUnderlayNextHop validates a next hop for underlay unicast routes
// (ipv4_unicast and ipv6_unicast). Unlike ValidateIPv6NextHop (which stays
// strictly global-IPv6-only for SRv6 overlay families), underlay unicast
// accepts global IPv4, global IPv6, and zoned IPv6 link-local addresses
// ("fe80::1%eth0") used by RFC 5549/8950 unnumbered BGP peering. Unzoned
// link-local addresses are rejected because the kernel needs an egress
// interface to install them.
func ValidateUnderlayNextHop(raw string) (netip.Addr, error) {
	if raw == "" {
		return netip.Addr{}, errors.New("is required (a global IPv4, global IPv6, or zoned IPv6 link-local address)")
	}
	a, err := netip.ParseAddr(raw)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("%q is not a valid IP address", raw)
	}
	if a.Is4In6() {
		return netip.Addr{}, fmt.Errorf("%q must not be an IPv4-mapped IPv6 address", raw)
	}
	w := a.WithZone("")
	if w.IsUnspecified() || w.IsLoopback() || w.IsMulticast() {
		return netip.Addr{}, fmt.Errorf("%q must be a routable unicast address", raw)
	}
	if w.Is4() {
		b := w.As4()
		if !w.IsGlobalUnicast() || b[0] == 0 || b[0]&0xf0 == 0xf0 {
			return netip.Addr{}, fmt.Errorf("%q must be a routable IPv4 unicast address", raw)
		}
		return a, nil
	}
	if w.IsLinkLocalUnicast() {
		if a.Zone() == "" {
			return netip.Addr{}, fmt.Errorf("%q link-local IPv6 next hop requires an interface zone", raw)
		}
		return a, nil
	}
	if !w.IsGlobalUnicast() {
		return netip.Addr{}, fmt.Errorf("%q must be a routable IPv6 address", raw)
	}
	return a, nil
}

// ValidateNextHop validates the next hop of a VPN, IPv6 unicast or MUP route
// that the caller names, and returns the address as parsed. Any address a
// peer keeps passes, of either family: IPv4, loopback and link-local next hops
// are the transport's to reach, and :: or 0.0.0.0 asks GoBGP to put the local
// address of each session in its place. Refused are an empty or unparsable
// value, the addresses a receiver drops as an invalid next hop (RFC 4271 6.3,
// as GoBGP applies it): multicast, and IPv4 in 0.0.0.0/8 or 240.0.0.0/4 other
// than 0.0.0.0 itself, and :: with a zone and ::ffff:0.0.0.0, which GoBGP
// does not replace and sends as unspecified. An IPv4-mapped address is checked
// as the IPv4 address that a receiver reads in it.
func ValidateNextHop(nextHop string) (netip.Addr, error) {
	if nextHop == "" {
		return netip.Addr{}, errors.New("is required")
	}
	a, err := netip.ParseAddr(nextHop)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("%q is not a valid IP address", nextHop)
	}
	if a.IsUnspecified() {
		return a, nil
	}
	w := a.Unmap().WithZone("")
	dropped := w.IsUnspecified() || w.IsMulticast()
	if w.Is4() {
		b := w.As4()
		dropped = dropped || b[0] == 0 || b[0]&0xf0 == 0xf0
	}
	if dropped {
		return netip.Addr{}, fmt.Errorf("%q is not a next hop a peer accepts", nextHop)
	}
	return a, nil
}

// ValidateSRv6SID validates the SRv6 service SID of an advertised route and
// returns the address as parsed. The SID field of the Prefix-SID attribute is
// 16 bytes with nothing that gives its length, so an IPv4 address there moves
// the fields after it and a peer reads another SID. The other addresses
// refused here are ones a peer cannot send to: IPv4-mapped, ::, loopback,
// link-local and multicast. The wire carries no zone, so an address is checked
// without one: fd00::1%eth0 goes out as fd00::1, and ::%eth0 as ::.
func ValidateSRv6SID(sid string) (netip.Addr, error) {
	a, err := netip.ParseAddr(sid)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("parse SRv6 SID %q: %w", sid, err)
	}
	if w := a.WithZone(""); !w.Is6() || w.Is4In6() || !w.IsGlobalUnicast() {
		return netip.Addr{}, fmt.Errorf("SRv6 SID %q is not a usable IPv6 address", sid)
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
	FamilyLS           Family = "ls"       // AFI 16388 / SAFI 71, BGP-LS (plugins cannot originate it)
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
		return "", fmt.Errorf("unknown BGP family %q (want vpnv4|vpnv6|ipv4_unicast|ipv6_unicast|sr_policy_ipv6|evpn|mup_ipv4|mup_ipv6|ls)", s)
	}
	return f, nil
}

// deliverableBuiltinFamilies lists the built-in families a plugin can request.
var deliverableBuiltinFamilies = [...]Family{
	FamilyVPNv4,
	FamilyVPNv6,
	FamilyIPv6Unicast,
	FamilySRPolicyIPv6,
	FamilyEVPN,
	FamilyMUPIPv4,
	FamilyMUPIPv6,
	FamilyLS,
}

// WildcardFamilies omits LS so a wildcard subscription never reads the
// topology. Only a plugin with an LS input grant subscribes to it.
func WildcardFamilies() []Family {
	return slices.DeleteFunc(DeliverableFamilies(), func(f Family) bool { return f == FamilyLS })
}

// DeliverableFamilies lists the families a plugin can subscribe to, with
// the built-in families followed by registered opaque families sorted by name.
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

// IsDeliverableFamily reports whether a consumer may subscribe to f explicitly.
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
	LLGRStale           bool
	NoLLGR              bool
}

// BGPPathCodec identifies the packet codec, including the MUP framing fork.
const BGPPathCodec = "gobgp-463bc5ff-mup-draft01/binary-v1"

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
