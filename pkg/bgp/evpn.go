package bgp

import (
	"context"
	"errors"
)

// ErrSegmentPolicy means local import policy rejected or changed the segment advertisement.
var ErrSegmentPolicy = errors.New("local policy rejected or changed EVPN segment reachability")

// ErrMACElsewhere means GoBGP declined a guarded MAC advertisement.
// A competing route or local import policy can prevent installation.
var ErrMACElsewhere = errors.New("another PE advertises the MAC")

// MACClaim identifies one local learn. A later learn can reuse the
// sequence on the same Ethernet segment. Only Sequence goes on the wire.
type MACClaim struct {
	Sequence   uint32
	Displacing bool // a winning remote RT2 is writing the FDB entry
	Generation uint64
}

// EVPNRouteType enumerates the RFC 7432 / RFC 9252 EVPN NLRI types
// Vinbero consumes.
type EVPNRouteType uint8

const (
	EVPNRouteTypeEthernetAD         EVPNRouteType = 1
	EVPNRouteTypeMACIP              EVPNRouteType = 2
	EVPNRouteTypeInclusiveMulticast EVPNRouteType = 3
	EVPNRouteTypeEthernetSegment    EVPNRouteType = 4
	EVPNRouteTypeIPPrefix           EVPNRouteType = 5
)

// EVPNIPPrefixKey identifies a previously-advertised RT5 for withdrawal.
type EVPNIPPrefixKey struct {
	RD          string
	EthernetTag uint32
	Prefix      string
}

// EVPNMACKey identifies a previously-advertised RT2 for withdrawal.
// IPAddr is empty for a MAC-only RT2 and non-empty for a MAC+IP RT2.
type EVPNMACKey struct {
	RD          string
	EthernetTag uint32
	MAC         string
	IPAddr      string
}

// EVPNMcastKey identifies a previously-advertised RT3 for withdrawal.
type EVPNMcastKey struct {
	RD          string
	EthernetTag uint32
}

// EVPNESKey identifies a previously-advertised RT4 for withdrawal.
type EVPNESKey struct {
	RD  string
	ESI [10]byte
}

// EVPNADKey identifies a previously-advertised RT1 for withdrawal.
type EVPNADKey struct {
	RD          string
	ESI         [10]byte
	EthernetTag uint32
}

// EVPNController advertises Vinbero's local EVPN state into BGP (AFI 25 / SAFI 70).
type EVPNController interface {
	PushEVPNMac(ctx context.Context, r EVPNRoute) error
	WithdrawEVPNMac(ctx context.Context, key EVPNMACKey) error
	PushEVPNInclusiveMulticast(ctx context.Context, r EVPNRoute) error
	WithdrawEVPNInclusiveMulticast(ctx context.Context, key EVPNMcastKey) error
	PushEVPNEthernetSegment(ctx context.Context, r EVPNRoute) error
	WithdrawEVPNEthernetSegment(ctx context.Context, key EVPNESKey) error
	PushEVPNEthernetAD(ctx context.Context, r EVPNRoute) error
	WithdrawEVPNEthernetAD(ctx context.Context, key EVPNADKey) error
	PushEVPNIPPrefix(ctx context.Context, r EVPNRoute) error
	WithdrawEVPNIPPrefix(ctx context.Context, key EVPNIPPrefixKey) error
}

// EVPNMACBatchWithdrawer and EVPNIPPrefixBatchWithdrawer are EVPN
// advertisers that also withdraw several MAC/IP (RT2) or IP Prefix (RT5)
// routes in one call, as BatchWithdrawer does for VPN routes. Each returns
// one error per key, in the order of keys: nil where the single withdraw
// would have returned nil.
type EVPNMACBatchWithdrawer interface {
	WithdrawEVPNMacs(ctx context.Context, keys []EVPNMACKey) []error
}

type EVPNIPPrefixBatchWithdrawer interface {
	WithdrawEVPNIPPrefixes(ctx context.Context, keys []EVPNIPPrefixKey) []error
}

// EVPNRoute is a decoded BGP EVPN NLRI (AFI 25 / SAFI 70).
type EVPNRoute struct {
	Type        EVPNRouteType
	RD          string
	RTs         []string
	ESI         [10]byte
	EthernetTag uint32
	MAC         string
	IPAddr      string
	SRv6SID     string
	// SIDStructure is the SID Structure Sub-Sub-TLV (RFC 9252 Sec. 3.2.1) of
	// SRv6SID, zero when none is signalled. A receiver takes the advertising
	// PE's locator length from it (see RemoteSrc), so a route originated
	// from a locator that is not /48 must carry it.
	SIDStructure     SIDStructure
	EndpointBehavior uint16
	NextHop          string
	ESImportRT       string
	// AutoESIRoutes selects RFC 9252 label encoding and local bias for automatic RT1/RT2.
	AutoESIRoutes bool
	// DFEC marks a single RFC 8584 DF Election community on an RT4.
	DFEC               bool
	DFNonDefault       bool // peer requests another algorithm or capabilities
	SingleActive       bool
	RemoteSrc          string
	Prefix             string
	GWIPAddr           string
	L3SRv6SID          string
	L3SIDStructure     SIDStructure
	L3EndpointBehavior uint16
	L3RTs              []string
	Color              uint32
	RouterMAC          string
	// MobilitySeq and Sticky are the MAC Mobility extended community of an
	// RT2 (RFC 7432 Sec. 7.7): the sequence number a PE raises each time it
	// learns a MAC another PE advertised, and the flag of a static MAC no
	// local learning may move. A route without the community has sequence
	// number 0 and is not sticky (RFC 7432 Sec. 15.1).
	MobilitySeq uint32
	Sticky      bool
}

// EVPNMaxEthernetTag is the reserved Ethernet Tag (MAX-ET) that marks a
// per-ES Ethernet A-D route (RFC 7432 §8.2).
const EVPNMaxEthernetTag uint32 = 0xFFFFFFFF

func (r EVPNRoute) IsPerES() bool {
	return r.Type == EVPNRouteTypeEthernetAD && r.EthernetTag == EVPNMaxEthernetTag
}
