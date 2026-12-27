package cplane

import (
	"fmt"
	"net/netip"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
)

// EncodeRouteEvent renders a received BGP route for delivery to a plugin.
//
// Legacy flattened fields remain available alongside the full BGP packet model.
func EncodeRouteEvent(ev bgp.RouteEvent) *v1.PluginRoute {
	out := &v1.PluginRoute{
		Family:           string(ev.Family),
		IsWithdraw:       ev.IsWithdraw,
		PathId:           ev.Source.PathID,
		EndpointBehavior: uint32(ev.EndpointBehavior),
	}
	if ev.Source.Peer.IsValid() {
		out.Peer = ev.Source.Peer.String()
	}
	if p := ev.BGPPath; p != nil {
		out.BgpPath = &v1.PluginBGPPath{
			Codec: p.Codec, Afi: uint32(p.AFI), Safi: uint32(p.SAFI),
			Nlri: append([]byte(nil), p.NLRI...), EncodingError: p.EncodingError,
			RouteKey: append([]byte(nil), p.RouteKey...),
			Metadata: &v1.PluginBGPPathMetadata{
				Age: p.Metadata.Age, PeerAsn: p.Metadata.PeerASN, PeerRouterId: p.Metadata.PeerRouterID,
				Stale: p.Metadata.Stale, IsFromExternal: p.Metadata.IsFromExternal,
				NoImplicitWithdraw: p.Metadata.NoImplicitWithdraw, IsNexthopInvalid: p.Metadata.IsNexthopInvalid,
				LocalPathId: p.Metadata.LocalPathID,
			},
		}
		if p.Metadata.Best != nil {
			best := *p.Metadata.Best
			out.BgpPath.Metadata.Best = &best
		}
		for _, attr := range p.Attributes {
			out.BgpPath.Attributes = append(out.BgpPath.Attributes, append([]byte(nil), attr...))
		}
	}
	for _, a := range ev.UnknownAttrs {
		out.UnknownAttrs = append(out.UnknownAttrs, &v1.PluginUnknownAttribute{
			Type:  uint32(a.Type),
			Flags: uint32(a.Flags),
			Value: append([]byte(nil), a.Value...),
		})
	}
	switch {
	case ev.VPN != nil:
		out.Rd = ev.VPN.RD
		out.Prefix = ev.VPN.Prefix
		out.Srv6Sid = ev.VPN.SRv6SID
		out.NextHop = ev.VPN.NextHop
		out.RouteTargets = append(out.RouteTargets, ev.VPN.RTs...)
		out.Color = ev.VPN.Color
		out.SidStructure = encodeSIDStructure(ev.VPN.SIDStructure)
	case ev.Unicast != nil:
		out.Prefix = ev.Unicast.Prefix
		out.NextHop = ev.Unicast.NextHop
	case ev.EVPN != nil:
		encodeEVPNRoute(out, ev.EVPN)
	case ev.MUP != nil:
		out.Rd = ev.MUP.RD
		out.Prefix = ev.MUP.Prefix
		// An ISD has no label to fold transposed bits back from, so its
		// SID is kept as sent; srv6_sid holds only a reassembled SID.
		if ev.MUP.SIDStructure.TranspositionLen == 0 {
			out.Srv6Sid = ev.MUP.SRv6SID
		}
		out.NextHop = ev.MUP.NextHop
		out.RouteTargets = append(out.RouteTargets, ev.MUP.RTs...)
		out.SidStructure = encodeSIDStructure(ev.MUP.SIDStructure)
	case ev.SRPolicy != nil:
		out.Color = ev.SRPolicy.Color
		if ev.SRPolicy.Endpoint.IsValid() {
			out.Prefix = ev.SRPolicy.Endpoint.String()
		}
	case ev.Opaque != nil:
		o := ev.Opaque
		out.Rd = o.RD
		out.Srv6Sid = o.SRv6SID
		out.NextHop = o.NextHop
		out.RouteTargets = append(out.RouteTargets, o.RTs...)
		out.Color = o.Color
		out.SidStructure = encodeSIDStructure(o.SIDStructure)
		out.OpaqueNlri = append([]byte(nil), o.NLRI...)
		out.OpaqueRouteKey = append([]byte(nil), o.RouteKey...)
	}
	encodeRouteMetadata(out, ev)
	return out
}

// encodeEVPNRoute fills the flattened fields of an EVPN route. The service
// SID is the one the route type carries: the L2 service SID of RT1, RT2 and
// RT3, and the L3 service SID of RT5, which has no other. An RT2 that also
// carries an L3 service SID keeps it in bgp_path only.
func encodeEVPNRoute(out *v1.PluginRoute, e *bgp.EVPNRoute) {
	out.Rd = e.RD
	out.NextHop = e.NextHop
	out.RouteTargets = append(out.RouteTargets, e.RTs...)
	out.Color = e.Color
	out.Mac = e.MAC
	out.IpAddr = e.IPAddr
	out.EthernetTag = e.EthernetTag
	esi := e.ESI
	out.Esi = append([]byte(nil), esi[:]...)
	out.Srv6Sid = e.SRv6SID
	out.SidStructure = encodeSIDStructure(e.SIDStructure)
	if e.Type == bgp.EVPNRouteTypeIPPrefix {
		out.Prefix = e.Prefix
		out.Srv6Sid = e.L3SRv6SID
		out.SidStructure = encodeSIDStructure(e.L3SIDStructure)
	}
}

func encodeRouteMetadata(out *v1.PluginRoute, ev bgp.RouteEvent) {
	subs := ev.PrefixSIDSubSubTLVs
	if len(subs) == 0 && ev.VPN != nil {
		subs = ev.VPN.PrefixSIDSubSubTLVs
	} else if len(subs) == 0 && ev.Opaque != nil {
		subs = ev.Opaque.PrefixSIDSubSubTLVs
	}
	for _, sub := range subs {
		out.PrefixSidSubSubTlvs = append(out.PrefixSidSubSubTlvs, &v1.PluginPrefixSidSubSubTlv{
			Type:  uint32(sub.Type),
			Value: append([]byte(nil), sub.Value...),
		})
	}
	lcs := ev.LargeCommunities
	if len(lcs) == 0 && ev.VPN != nil {
		lcs = ev.VPN.LargeCommunities
	} else if len(lcs) == 0 && ev.Unicast != nil {
		lcs = ev.Unicast.LargeCommunities
	} else if len(lcs) == 0 && ev.Opaque != nil {
		lcs = ev.Opaque.LargeCommunities
	}
	for _, lc := range lcs {
		out.LargeCommunities = append(out.LargeCommunities, &v1.PluginLargeCommunity{
			GlobalAdmin: lc.GlobalAdmin,
			LocalData1:  lc.LocalData1,
			LocalData2:  lc.LocalData2,
		})
	}
}

func encodeSIDStructure(st bgp.SIDStructure) *v1.PluginSidStructure {
	if st.IsZero() {
		return nil
	}
	return &v1.PluginSidStructure{
		LocatorBlockLen:     uint32(st.LocatorBlockLen),
		LocatorNodeLen:      uint32(st.LocatorNodeLen),
		FunctionLen:         uint32(st.FunctionLen),
		ArgumentLen:         uint32(st.ArgumentLen),
		TranspositionLen:    uint32(st.TranspositionLen),
		TranspositionOffset: uint32(st.TranspositionOffset),
	}
}

// DecodeHeadendEntry converts a plugin's declared entry into the BPF entry
// the map holds.
//
// A plugin never sees the map layout: it declares segments and a source
// address, and the layout stays the host's business, so a change to the
// BPF struct does not break every plugin built against it. defaultSrc is
// the daemon's encap source, used when the plugin leaves the source empty.
//
// An entry with no usable source is refused rather than written with a
// zero one. A zero source produces packets that go nowhere, and a
// blackhole that reports success is far harder to diagnose than a
// declaration that was refused.
func DecodeHeadendEntry(in *v1.PluginHeadendEntry, af AddressFamily, defaultSrc netip.Addr) (string, *bpf.HeadendEntry, error) {
	if in == nil {
		return "", nil, fmt.Errorf("nil headend entry")
	}
	if len(in.Paths) > 0 || in.FailClosed {
		return "", nil, fmt.Errorf("single headend entry cannot carry paths or fail_closed")
	}
	if in.GetTriggerPrefix() == "" {
		return "", nil, fmt.Errorf("headend entry has no trigger prefix")
	}
	pfx, err := netip.ParsePrefix(in.GetTriggerPrefix())
	if err != nil {
		return "", nil, fmt.Errorf("trigger prefix %q: %w", in.GetTriggerPrefix(), err)
	}
	// Normalized before it becomes a key. The map is an LPM trie and stores
	// the masked network, so a declaration spelled 10.0.0.7/24 is written
	// as 10.0.0.0/24 and read back that way. Leasing and diffing the
	// unmasked spelling would leave the lease under a key the map never
	// reports: the owner's own next declaration would not recognize the
	// entry it just wrote, prune it, write it again, and never release the
	// lease -- and a second owner spelling it differently would slip past
	// the lease the first one holds.
	//
	// The advertise path does the same thing for the same reason; this is
	// its counterpart.
	// The family has to match the map the transaction is for. The caller
	// picks the map from the transaction's kind, so a prefix of the other
	// family is an entry that cannot be written -- and the reconcile prunes
	// before it writes, so the owner's whole set in that family goes first
	// and the write then fails. It repeats identically on every
	// declaration, so nothing recovers it.
	if af == AFv4 && !pfx.Addr().Is4() {
		return "", nil, fmt.Errorf("trigger prefix %q is not IPv4, and this is a %s declaration",
			in.GetTriggerPrefix(), af)
	}
	if af == AFv6 && pfx.Addr().Is4() {
		return "", nil, fmt.Errorf("trigger prefix %q is not IPv6, and this is a %s declaration",
			in.GetTriggerPrefix(), af)
	}
	trigger := pfx.Masked().String()

	segments := in.GetSegments()
	if len(segments) == 0 {
		return "", nil, fmt.Errorf("headend entry for %q declares no segments", in.GetTriggerPrefix())
	}
	if len(segments) > bpf.MaxSegments {
		return "", nil, fmt.Errorf("headend entry for %q declares %d segments, limit %d",
			in.GetTriggerPrefix(), len(segments), bpf.MaxSegments)
	}
	// Mode 0 means "the ordinary encapsulation" to a plugin, which is not
	// the same number the data plane uses: 0 is UNSPECIFIED there, and an
	// entry carrying it is written but never acted on -- a blackhole that
	// looks installed. The plugin-facing default stays 0 because a plugin
	// pairing with its own data-plane half is the only one that should
	// have to name a mode at all.
	declared := in.GetMode()
	if declared == 0 {
		declared = uint32(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS)
	}
	if err := validateHeadendMode(declared, af); err != nil {
		return "", nil, fmt.Errorf("headend entry for %q: %w", in.GetTriggerPrefix(), err)
	}
	if err := refuseArgsOffsetMode(declared); err != nil {
		return "", nil, fmt.Errorf("headend entry for %q: %w", in.GetTriggerPrefix(), err)
	}
	if limit := bpf.MaxHeadendSegments(declared); len(segments) > limit {
		return "", nil, fmt.Errorf("headend entry for %q declares %d segments, limit %d for mode %d",
			in.GetTriggerPrefix(), len(segments), limit, declared)
	}
	mode := uint8(declared)
	entry := &bpf.HeadendEntry{
		Mode:        mode,
		NumSegments: uint8(len(segments)),
	}
	for i, s := range segments {
		addr, err := netip.ParseAddr(s)
		if err != nil {
			return "", nil, fmt.Errorf("segment %d of %q: %w", i, in.GetTriggerPrefix(), err)
		}
		// The first segment is the outer destination; a later one may be
		// a packed REPLACE-C-SID container (bpf.IsSRv6Segment).
		if !bpf.IsSRv6Segment(i, addr) {
			return "", nil, fmt.Errorf("segment %d of %q (%s) is not an IPv6 node address or, after the first, a packed C-SID container",
				i, in.GetTriggerPrefix(), s)
		}
		entry.Segments[i] = addr.As16()
	}
	// The outer destination is the FIRST segment: that is the next hop the
	// encapsulated packet is sent to, and the rest of the list is what the
	// SRH carries for the hops after it. The data plane reads
	// segments[0] for the outer daddr and treats dst_addr as reserved, so
	// this mirrors what the built-in applier writes rather than inventing
	// a second convention for plugins.
	entry.DstAddr = entry.Segments[0]

	src := defaultSrc
	if in.GetSrcAddr() != "" {
		parsed, err := netip.ParseAddr(in.GetSrcAddr())
		if err != nil {
			return "", nil, fmt.Errorf("source address of %q: %w", in.GetTriggerPrefix(), err)
		}
		src = parsed
	}
	if !src.IsValid() {
		return "", nil, fmt.Errorf("headend entry for %q has no source address and the daemon has no encap source to lend it",
			in.GetTriggerPrefix())
	}
	// Only a mode that writes the source into the packet needs it to name
	// a node; H.Insert keeps the packet's own and F-TEID takes the
	// session's, so a placeholder there passes as it always did.
	if !src.Is6() {
		return "", nil, fmt.Errorf("source address of %q is not IPv6", in.GetTriggerPrefix())
	}
	if bpf.HeadendModeReadsSrc(declared) && !bpf.IsSRv6NodeAddr(src) {
		return "", nil, fmt.Errorf("source address of %q is not an IPv6 node address", in.GetTriggerPrefix())
	}
	entry.SrcAddr = src.As16()
	return trigger, entry, nil
}

// refuseArgsOffsetMode refuses H.M.GTP4.D and H.M.GTP6.D. They write
// Args.Mob.Session into the last SID at the entry's args_offset, which a
// PluginHeadendEntry has no field for, so the entry would carry 0 and the
// arguments would overwrite that SID's locator: every packet routed
// nowhere. The F-TEID modes take the offset from the session entry and
// stay accepted.
func refuseArgsOffsetMode(mode uint32) error {
	switch v1.Srv6HeadendBehavior(mode) {
	case v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_M_GTP4_D,
		v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_M_GTP6_D:
		return fmt.Errorf("mode %s needs an args_offset, which a plugin headend entry cannot set "+
			"(0 would overwrite the last SID's locator); create it with Headendv4Create / Headendv6Create", v1.Srv6HeadendBehavior(mode))
	}
	return nil
}

// validateHeadendMode refuses a mode the data plane has nothing behind.
//
// The mode indexes the headend PROG_ARRAY of the family, so a number
// outside what is there is an entry that looks installed and tail-calls
// into an empty slot: the packet is dropped (SLOT_EMPTY_DROP) or goes on
// unencapsulated, and nothing in the entry says why. A plugin may name one of vinbero's own behaviors of that family --
// ordinary encapsulation is the common case -- or one of the slots
// reserved for plugins, where its own data-plane half lives. Anything
// else, H.Insert on IPv4 or an L2 mode among them, is a mistake worth
// refusing at the boundary.
func validateHeadendMode(mode uint32, af AddressFamily) error {
	mapType := bpf.MapTypeHeadendV4
	if af == AFv6 {
		mapType = bpf.MapTypeHeadendV6
	}
	if err := bpf.ValidateHeadendMode(mapType, mode); err != nil {
		return fmt.Errorf("mode %d is neither a behavior vinbero implements for %s nor a headend plugin slot: %w",
			mode, mapType, err)
	}
	return nil
}
