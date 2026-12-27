package gobgp

import (
	"fmt"
	"reflect"

	"github.com/osrg/gobgp/v4/pkg/apiutil"
	gobgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"

	"github.com/takehaya/vinbero/pkg/bgp"
)

func encodeBGPPath(p *apiutil.Path, bestKnown bool) *bgp.EncodedBGPPath {
	out := &bgp.EncodedBGPPath{
		Codec: bgp.BGPPathCodec, AFI: p.Family.Afi(), SAFI: p.Family.Safi(),
		Metadata: bgp.BGPPathMetadata{
			Age: p.Age, PeerASN: p.PeerASN, Stale: p.Stale,
			IsFromExternal: p.IsFromExternal, NoImplicitWithdraw: p.NoImplicitWithdraw,
			IsNexthopInvalid: p.IsNexthopInvalid, LocalPathID: p.LocalID,
		},
	}
	if p.PeerID.IsValid() {
		out.Metadata.PeerRouterID = p.PeerID.String()
	}
	if bestKnown {
		best := p.Best
		out.Metadata.Best = &best
	}
	if p.Nlri == nil || (reflect.ValueOf(p.Nlri).Kind() == reflect.Pointer && reflect.ValueOf(p.Nlri).IsNil()) {
		out.EncodingError = "missing NLRI"
		return out
	}
	nlri := copyPacketValue(reflect.ValueOf(p.Nlri)).Interface().(gobgppkt.NLRI)
	// Derive the destination key from the decoded fields before encoding.
	// Even if serialization fails, a consumer can withdraw the previous path.
	key, keyErr := packetRouteKey(nlri)
	if keyErr == nil {
		out.RouteKey = key
	}
	var err error
	out.NLRI, err = nlri.Serialize()
	if err != nil {
		out.NLRI = nil
		out.EncodingError = fmt.Sprintf("encode NLRI: %v", err)
		return out
	}
	if keyErr != nil {
		out.EncodingError = fmt.Sprintf("encode route key: %v", keyErr)
		return out
	}
	// A withdraw carries the same destination key without stale attributes.
	if p.Withdrawal {
		return out
	}
	for i, attr := range p.Attrs {
		if attr == nil || (reflect.ValueOf(attr).Kind() == reflect.Pointer && reflect.ValueOf(attr).IsNil()) {
			out.EncodingError = fmt.Sprintf("encode attribute %d: nil attribute", i)
			break
		}
		owned := copyPacketValue(reflect.ValueOf(attr)).Interface().(gobgppkt.PathAttributeInterface)
		if ls, ok := owned.(*gobgppkt.PathAttributeLs); ok && p.Family == gobgppkt.RF_LS {
			if data := encodeLSAttribute(ls); data != nil {
				out.Attributes = append(out.Attributes, data)
			}
			continue
		}
		data, err := owned.Serialize()
		if err != nil {
			out.EncodingError = fmt.Sprintf("encode attribute %d: %v", i, err)
			break
		}
		out.Attributes = append(out.Attributes, data)
	}
	if out.EncodingError != "" {
		out.Attributes = nil // Never expose a successful-looking partial attribute set.
	}
	return out
}

// Discard a malformed BGP-LS Attribute as a unit (RFC 9552), keeping
// the NLRI and other attributes. GoBGP may skip a partial TLV header or
// an End.X sub-TLV. Once those bytes are gone we cannot distinguish a
// malformed sub-TLV from an unknown one. Never infer a shorter length.
func encodeLSAttribute(a *gobgppkt.PathAttributeLs) []byte {
	data, err := a.Serialize()
	if err != nil || a.Length != 0 && len(data) != a.Len() {
		return nil
	}
	return data
}

// Some packet serializers mutate nested TLV lengths. Copy the packet graph
// before calling them; GoBGP shares those objects with its RIB and watchers.
// This is for the pinned codec's supported packet types, not arbitrary graphs.
func copyPacketValue(v reflect.Value) reflect.Value {
	if isNilReference(v) {
		return reflect.Zero(v.Type())
	}
	switch v.Kind() {
	case reflect.Pointer:
		out := reflect.New(v.Type().Elem())
		out.Elem().Set(copyPacketValue(v.Elem()))
		return out
	case reflect.Interface:
		out := reflect.New(v.Type()).Elem()
		out.Set(copyPacketValue(v.Elem()))
		return out
	case reflect.Slice:
		return copyPacketSlice(v)
	case reflect.Map:
		return copyPacketMap(v)
	case reflect.Array:
		return copyPacketArray(v)
	case reflect.Struct:
		return copyPacketStruct(v)
	default:
		return v
	}
}

// isNilReference reports whether v is a nil pointer, interface, slice or map.
// copyPacketValue returns those as the typed zero, keeping nil distinct from
// an empty slice or map.
func isNilReference(v reflect.Value) bool {
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface, reflect.Slice, reflect.Map:
		return v.IsNil()
	}
	return false
}

// copyPacketSlice returns a new slice of the same length whose elements are
// copies of v's.
func copyPacketSlice(v reflect.Value) reflect.Value {
	out := reflect.MakeSlice(v.Type(), v.Len(), v.Len())
	for i := 0; i < v.Len(); i++ {
		out.Index(i).Set(copyPacketValue(v.Index(i)))
	}
	return out
}

// copyPacketMap returns a new map with v's keys, as they are, and copies of
// its values.
func copyPacketMap(v reflect.Value) reflect.Value {
	out := reflect.MakeMapWithSize(v.Type(), v.Len())
	iter := v.MapRange()
	for iter.Next() {
		out.SetMapIndex(iter.Key(), copyPacketValue(iter.Value()))
	}
	return out
}

// copyPacketArray returns a copy of v with each element replaced by its copy.
func copyPacketArray(v reflect.Value) reflect.Value {
	out := reflect.New(v.Type()).Elem()
	out.Set(v)
	for i := 0; i < v.Len(); i++ {
		out.Index(i).Set(copyPacketValue(v.Index(i)))
	}
	return out
}

// copyPacketStruct returns a copy of v with each exported field replaced by
// its copy. Unexported fields keep the value they had in v.
func copyPacketStruct(v reflect.Value) reflect.Value {
	out := reflect.New(v.Type()).Elem()
	out.Set(v)
	for i := 0; i < v.NumField(); i++ {
		// Opaque value types such as netip.Addr have immutable internals.
		if v.Type().Field(i).IsExported() {
			out.Field(i).Set(copyPacketValue(v.Field(i)))
		}
	}
	return out
}

// Match the pinned GoBGP table's addrPrefixOnlySerialize/tableKey semantics.
// In particular VPN labels, EVPN ESI/labels, and MUP ST1 session parameters
// can change without creating a new BGP destination. Full NLRI stays separate.
func packetRouteKey(nlri gobgppkt.NLRI) ([]byte, error) {
	switch n := nlri.(type) {
	case *gobgppkt.IPAddrPrefix:
		return append(n.Prefix.Addr().AsSlice(), byte(n.Prefix.Bits())), nil
	case *gobgppkt.LabeledVPNIPAddrPrefix:
		rd, err := n.RD.Serialize()
		if err != nil {
			return nil, err
		}
		key := append(rd, n.Prefix.Addr().AsSlice()...)
		return append(key, byte(n.Prefix.Bits())), nil
	case *gobgppkt.LsAddrPrefix:
		// GoBGP keys the LS table on the full NLRI. String omits
		// descriptors such as the OSPF area.
		return n.Serialize()
	case *gobgppkt.PluginOpaqueNLRI:
		return n.RouteKey(), nil
	default:
		return []byte(nlri.String()), nil
	}
}
