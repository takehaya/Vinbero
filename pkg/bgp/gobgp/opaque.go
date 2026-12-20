package gobgp

import (
	"context"
	"encoding/hex"
	"fmt"
	"net/netip"

	"github.com/osrg/gobgp/v4/pkg/apiutil"
	gobgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// RegisterOpaqueFamily registers spec in both Vinbero's family registry and
// GoBGP's packet/RIB opaque family table. Must be called before StartBgp so
// GoBGP allocates a Loc-RIB table for the family.
func RegisterOpaqueFamily(spec bgp.OpaqueFamilySpec) error {
	if err := bgp.RegisterOpaqueFamily(spec); err != nil {
		return err
	}
	framer, err := gobgppkt.NewOpaqueFramer(gobgppkt.OpaqueFramingSpec{
		FixedLen:        spec.FixedLen,
		HeaderBeforeLen: spec.HeaderBeforeLen,
		LengthFieldLen:  spec.LengthFieldLen,
		KeyBytes:        spec.KeyBytes,
	})
	if err != nil {
		return fmt.Errorf("opaque family %q framer: %w", spec.Name, err)
	}
	fam := gobgppkt.NewFamily(spec.AFI, spec.SAFI)
	return gobgppkt.RegisterOpaqueFamily(gobgppkt.OpaqueFamilyRegistration{
		Family: fam,
		Name:   string(spec.Name),
		Framer: framer,
		IsVPN:  spec.HasRD,
	})
}

func registerOpaqueFamilies(specs []bgp.OpaqueFamilySpec) error {
	for _, spec := range specs {
		if err := RegisterOpaqueFamily(spec); err != nil {
			return err
		}
	}
	return nil
}

// AdvertiseOpaque injects a route for a registered opaque BGP family.
func (s *Session) AdvertiseOpaque(_ context.Context, r bgp.OpaqueRoute) error {
	srv := s.bgpServer()
	if srv == nil {
		return bgp.ErrSessionNotStarted
	}
	path, key, err := encodeOpaquePath(r)
	if err != nil {
		return err
	}
	return s.addAndTrack(srv, path, key)
}

// AdvertiseOpaque injects an opaque-family route on behalf of this producer.
func (p *ProducerSession) AdvertiseOpaque(_ context.Context, r bgp.OpaqueRoute) error {
	srv := p.session.bgpServer()
	if srv == nil {
		return bgp.ErrSessionNotStarted
	}
	path, key, err := encodeOpaquePath(r)
	if err != nil {
		return err
	}
	return p.session.addAndTrackAs(srv, path, key, p.producer)
}

// ValidateOpaqueRoute reports whether r can be encoded without sending it.
func (s *Session) ValidateOpaqueRoute(r bgp.OpaqueRoute) error {
	_, _, err := encodeOpaquePath(r)
	return err
}

// ValidateOpaqueRoute reports whether r can be encoded without sending it.
func (p *ProducerSession) ValidateOpaqueRoute(r bgp.OpaqueRoute) error {
	return p.session.ValidateOpaqueRoute(r)
}

func encodeOpaquePath(r bgp.OpaqueRoute) (*apiutil.Path, bgp.RouteKey, error) {
	spec, ok := bgp.LookupOpaqueFamily(r.Family)
	if !ok {
		return nil, bgp.RouteKey{}, fmt.Errorf("opaque family %q is not registered", r.Family)
	}
	family := gobgppkt.NewFamily(spec.AFI, spec.SAFI)
	nlri, err := gobgppkt.NewPluginOpaqueNLRI(family, r.NLRI)
	if err != nil {
		return nil, bgp.RouteKey{}, fmt.Errorf("build opaque NLRI for %s: %w", r.Family, err)
	}
	attrs, err := encodeOpaqueAttrs(family, nlri, r)
	if err != nil {
		return nil, bgp.RouteKey{}, err
	}
	key := bgp.RouteKey{
		Family:    r.Family,
		RD:        r.RD,
		OpaqueKey: hex.EncodeToString(nlri.RouteKey()),
	}
	return &apiutil.Path{Family: family, Nlri: nlri, Attrs: attrs}, key, nil
}

func encodeOpaqueAttrs(family gobgppkt.Family, nlri gobgppkt.NLRI, r bgp.OpaqueRoute) ([]gobgppkt.PathAttributeInterface, error) {
	attrs := []gobgppkt.PathAttributeInterface{gobgppkt.NewPathAttributeOrigin(0)}
	ecs, err := parseRouteTargets(r.RTs)
	if err != nil {
		return nil, err
	}
	if r.Color != 0 {
		ecs = append(ecs, gobgppkt.NewColorExtended(r.Color))
	}
	if len(ecs) > 0 {
		attrs = append(attrs, gobgppkt.NewPathAttributeExtendedCommunities(ecs))
	}
	if len(r.PrefixSIDSubSubTLVs) > 0 && r.SRv6SID == "" {
		return nil, fmt.Errorf("Prefix-SID Sub-Sub-TLVs require an SRv6 SID")
	}
	if r.SRv6SID != "" {
		psid, err := buildOpaquePrefixSIDAttr(r)
		if err != nil {
			return nil, err
		}
		attrs = append(attrs, psid)
	}
	if lcAttr, err := buildLargeCommunitiesAttr(r.LargeCommunities); err != nil {
		return nil, err
	} else if lcAttr != nil {
		attrs = append(attrs, lcAttr)
	}
	nh, err := netip.ParseAddr(r.NextHop)
	if err != nil {
		return nil, fmt.Errorf("parse nexthop %q: %w", r.NextHop, err)
	}
	mpReach, err := gobgppkt.NewPathAttributeMpReachNLRI(family, []gobgppkt.PathNLRI{{NLRI: nlri}}, nh)
	if err != nil {
		return nil, fmt.Errorf("build MP_REACH_NLRI: %w", err)
	}
	attrs = append(attrs, mpReach)
	return attrs, nil
}

func buildOpaquePrefixSIDAttr(r bgp.OpaqueRoute) (*gobgppkt.PathAttributePrefixSID, error) {
	sid, err := netip.ParseAddr(r.SRv6SID)
	if err != nil {
		return nil, fmt.Errorf("parse SRv6 SID %q: %w", r.SRv6SID, err)
	}
	var subSubs []gobgppkt.PrefixSIDTLVInterface
	if st := r.SIDStructure; !st.IsZero() {
		if st.TranspositionLen != 0 || st.TranspositionOffset != 0 {
			return nil, fmt.Errorf("SID Structure with transposition %d/%d is not supported on advertise",
				st.TranspositionLen, st.TranspositionOffset)
		}
		subSubs = append(subSubs, gobgppkt.NewSRv6SIDStructureSubSubTLV(
			st.LocatorBlockLen, st.LocatorNodeLen, st.FunctionLen,
			st.ArgumentLen, st.TranspositionLen, st.TranspositionOffset))
	}
	customSubs, err := buildCustomPrefixSIDSubSubTLVs(r.PrefixSIDSubSubTLVs)
	if err != nil {
		return nil, err
	}
	subSubs = append(subSubs, customSubs...)
	infoSubTLV := gobgppkt.NewSRv6InformationSubTLV(sid, gobgppkt.SRBehavior(r.EndpointBehavior), subSubs...)
	svcTLV := gobgppkt.NewSRv6ServiceTLV(gobgppkt.TLVTypeSRv6L3Service, infoSubTLV)
	return gobgppkt.NewPathAttributePrefixSID(svcTLV), nil
}

func decodeOpaqueRoute(p *apiutil.Path, fam bgp.Family) *bgp.OpaqueRoute {
	or := &bgp.OpaqueRoute{Family: fam}
	if n, ok := p.Nlri.(*gobgppkt.PluginOpaqueNLRI); ok {
		or.NLRI = n.RawBytes()
		or.RouteKey = n.RouteKey()
		if spec, ok := bgp.LookupOpaqueFamily(fam); ok && spec.HasRD && spec.RDOffset+8 <= len(or.NLRI) {
			or.RD = gobgppkt.GetRouteDistinguisher(or.NLRI[spec.RDOffset : spec.RDOffset+8]).String()
		}
	}
	// An opaque NLRI has no label field to carry a transposition.
	label := serviceLabel{}
	if sid, st, ok := srv6ServiceSIDBytes(p.Attrs, label, gobgppkt.TLVTypeSRv6L3Service); ok {
		if addr, ok := netip.AddrFromSlice(sid); ok {
			or.SRv6SID = addr.String()
			or.SIDStructure = st
		}
	}
	or.EndpointBehavior = decodeEndpointBehavior(p.Attrs, label, gobgppkt.TLVTypeSRv6L3Service)
	or.PrefixSIDSubSubTLVs = decodePrefixSIDSubSubTLVs(p.Attrs, label, gobgppkt.TLVTypeSRv6L3Service)
	or.RTs = decodeRouteTargets(p.Attrs)
	or.NextHop = decodeNextHop(p.Attrs)
	or.Color = decodeColor(p.Attrs)
	or.LargeCommunities = decodeLargeCommunities(p.Attrs)
	return or
}
