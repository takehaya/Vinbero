package cplane

import (
	"strings"

	"github.com/takehaya/vinbero/sdk/go/cplane/wire"
)

func decodeMessage(data []byte, field func(*wire.Decoder) bool) error {
	d := wire.NewDecoder(data)
	for d.Next() {
		if !field(d) {
			return wire.ErrMalformed
		}
	}
	return d.Err()
}

// DecodeEvents copies all retained data out of the borrowed host buffer. A
// malformed batch returns no events, so callers never act on a truncated replay.
func DecodeEvents(data []byte) ([]Event, error) {
	var events []Event
	err := decodeMessage(data, func(d *wire.Decoder) bool {
		if d.Field != 1 {
			return true
		}
		if d.Type != wire.Bytes {
			return false
		}
		ev, err := decodeEvent(d.Bytes)
		if err != nil {
			return false
		}
		// Each batch goes to one callback. Reject a mixed batch before
		// either handler can act on a partial input stream.
		if len(events) > 0 && events[0].IsObservation() != ev.IsObservation() {
			return false
		}
		events = append(events, ev)
		return true
	})
	if err != nil {
		return nil, err
	}
	return events, nil
}

// EncodeResults encodes the optional per-event disposition returned to the host.
// A reason that is not valid UTF-8 (one that quotes a route key's raw bytes,
// say) is sent with each invalid run replaced by U+FFFD: the host decodes the
// status as protobuf, and one string it cannot decode would lose every result
// of the batch, an InputIncomplete with them.
func EncodeResults(results []EventResult) []byte {
	var out wire.Encoder
	for _, result := range results {
		var r wire.Encoder
		r.Uint(1, result.Sequence)
		r.Uint(2, uint64(result.Disposition))
		r.String(3, strings.ToValidUTF8(result.Reason, "\uFFFD"))
		out.Message(1, r)
	}
	return out
}

func decodeEvent(data []byte) (Event, error) {
	var out Event
	err := decodeMessage(data, func(d *wire.Decoder) bool {
		switch d.Field {
		case 1:
			if d.Type != wire.Varint {
				return false
			}
			if d.Uint > 1<<32-1 {
				return false
			}
			out.Kind = EventKind(d.Uint)
		case 2:
			if d.Type != wire.Varint {
				return false
			}
			out.Sequence = d.Uint
		case 3:
			if d.Type != wire.Bytes {
				return false
			}
			v, err := decodeRoute(d.Bytes)
			if err != nil {
				return false
			}
			out.Route = v
		case 4:
			if d.Type != wire.Bytes {
				return false
			}
			v, err := decodeMACEvent(d.Bytes)
			if err != nil {
				return false
			}
			out.MAC = v
		case 5:
			if d.Type != wire.Bytes {
				return false
			}
			out.ReplaySource = string(d.Bytes)
		case 7:
			if d.Type != wire.Bytes {
				return false
			}
			v, err := decodeLocalSIDAllocated(d.Bytes)
			if err != nil {
				return false
			}
			out.LocalSID = v
		case 8:
			return d.Type == wire.Bytes && decodeObservation(d.Bytes, &out.Observation)
		}
		return true
	})
	return out, err
}

func decodeObservation(data []byte, o *Observation) bool {
	return decodeMessage(data, func(d *wire.Decoder) bool {
		switch d.Field {
		case 1:
			return decodeBytesString(d, &o.Topic)
		case 51, 2:
			return decodeBytesString(d, &o.Key)
		case 52:
			return decodeBytesString(d, &o.PublicationState)
		case 3:
			return decodeBytesCopy(d, &o.Value)
		case 4:
			o.Removed = d.Uint != 0
			return d.Type == wire.Varint
		}
		return true
	}) == nil
}

func decodeBytesString(d *wire.Decoder, dst *string) bool {
	if d.Type != wire.Bytes {
		return false
	}
	*dst = string(d.Bytes)
	return true
}

func decodeBytesAppendString(d *wire.Decoder, dst *[]string) bool {
	if d.Type != wire.Bytes {
		return false
	}
	*dst = append(*dst, string(d.Bytes))
	return true
}

func decodeVarintUint32(d *wire.Decoder, dst *uint32) bool {
	if d.Type != wire.Varint || d.Uint > 1<<32-1 {
		return false
	}
	*dst = uint32(d.Uint)
	return true
}

func decodeFamilyString(d *wire.Decoder, dst *string) bool {
	if d.Type != wire.Bytes {
		return false
	}
	switch string(d.Bytes) {
	case "vpnv4":
		*dst = "vpnv4"
	case "vpnv6":
		*dst = "vpnv6"
	case "ipv4_unicast":
		*dst = "ipv4_unicast"
	case "ipv6_unicast":
		*dst = "ipv6_unicast"
	case "l2vpn_evpn":
		*dst = "l2vpn_evpn"
	case "ipv4_mup":
		*dst = "ipv4_mup"
	case "ipv6_mup":
		*dst = "ipv6_mup"
	default:
		*dst = string(d.Bytes)
	}
	return true
}

func decodeRouteField(d *wire.Decoder, out *Route) bool {
	switch d.Field {
	case 1:
		return decodeFamilyString(d, &out.Family)
	case 2:
		if d.Type != wire.Varint {
			return false
		}
		out.Withdraw = d.Uint != 0
		return true
	case 3:
		return decodeBytesString(d, &out.Peer)
	case 4:
		return decodeVarintUint32(d, &out.PathID)
	case 5:
		return decodeVarintUint32(d, &out.EndpointBehavior)
	case 6:
		return decodeBytesString(d, &out.RD)
	case 7:
		return decodeBytesString(d, &out.Prefix)
	case 8:
		return decodeBytesString(d, &out.SRv6SID)
	case 9:
		return decodeBytesString(d, &out.NextHop)
	case 10:
		return decodeBytesAppendString(d, &out.RouteTargets)
	default:
		return decodeRouteExtendedField(d, out)
	}
}

func decodeBytesCopy(d *wire.Decoder, dst *[]byte) bool {
	if d.Type != wire.Bytes {
		return false
	}
	*dst = append([]byte(nil), d.Bytes...)
	return true
}

func decodeRouteExtendedField(d *wire.Decoder, out *Route) bool {
	switch d.Field {
	case 11:
		return decodeVarintUint32(d, &out.Color)
	case 12:
		return decodeBytesString(d, &out.MAC)
	case 13:
		return decodeBytesString(d, &out.IPAddr)
	case 14:
		return decodeVarintUint32(d, &out.EthernetTag)
	case 15:
		if d.Type != wire.Bytes {
			return false
		}
		out.ESI = append([]byte(nil), d.Bytes...)
	case 16:
		if d.Type != wire.Bytes {
			return false
		}
		v, err := decodeUnknownAttribute(d.Bytes)
		if err != nil {
			return false
		}
		out.UnknownAttributes = append(out.UnknownAttributes, v)
	case 17:
		if d.Type != wire.Bytes {
			return false
		}
		v, err := decodeBGPPath(d.Bytes)
		if err != nil {
			return false
		}
		out.BGPPath = v
	case 18:
		return decodeBytesAppendString(d, &out.Contexts)
	case 19:
		if d.Type != wire.Bytes {
			return false
		}
		v, err := decodeSIDStructure(d.Bytes)
		if err != nil {
			return false
		}
		out.SIDStructure = v
	case 20:
		if d.Type != wire.Bytes {
			return false
		}
		v, err := decodePrefixSIDSubSubTLV(d.Bytes)
		if err != nil {
			return false
		}
		out.PrefixSIDSubSubTLVs = append(out.PrefixSIDSubSubTLVs, v)
	case 21:
		if d.Type != wire.Bytes {
			return false
		}
		v, err := decodeLargeCommunity(d.Bytes)
		if err != nil {
			return false
		}
		out.LargeCommunities = append(out.LargeCommunities, v)
	case 22:
		return decodeBytesCopy(d, &out.OpaqueNLRI)
	case 23:
		return decodeBytesCopy(d, &out.OpaqueRouteKey)
	case 24:
		if d.Type != wire.Varint {
			return false
		}
		out.SourceHandle = d.Uint
	}
	return true
}

func decodePrefixSIDSubSubTLV(data []byte) (PrefixSIDSubSubTLV, error) {
	var out PrefixSIDSubSubTLV
	err := decodeMessage(data, func(d *wire.Decoder) bool {
		switch d.Field {
		case 1:
			if d.Type != wire.Varint || d.Uint > 0xFF {
				return false
			}
			out.Type = uint8(d.Uint)
		case 2:
			if d.Type != wire.Bytes {
				return false
			}
			out.Value = append([]byte(nil), d.Bytes...)
		}
		return true
	})
	return out, err
}

func decodeLargeCommunity(data []byte) (LargeCommunity, error) {
	var out LargeCommunity
	err := decodeMessage(data, func(d *wire.Decoder) bool {
		switch d.Field {
		case 1:
			return decodeVarintUint32(d, &out.GlobalAdmin)
		case 2:
			return decodeVarintUint32(d, &out.LocalData1)
		case 3:
			return decodeVarintUint32(d, &out.LocalData2)
		}
		return true
	})
	return out, err
}

func decodeRoute(data []byte) (Route, error) {
	var out Route
	err := decodeMessage(data, func(d *wire.Decoder) bool {
		return decodeRouteField(d, &out)
	})
	return out, err
}

func decodeMACEvent(data []byte) (MACEvent, error) {
	var out MACEvent
	err := decodeMessage(data, func(d *wire.Decoder) bool {
		switch d.Field {
		case 1:
			if d.Type != wire.Varint {
				return false
			}
			if d.Uint > 1<<32-1 {
				return false
			}
			out.BDID = uint32(d.Uint)
		case 2:
			if d.Type != wire.Bytes {
				return false
			}
			out.MAC = string(d.Bytes)
		case 3:
			if d.Type != wire.Varint {
				return false
			}
			out.Added = d.Uint != 0
		}
		return true
	})
	return out, err
}

func decodeLocalSIDAllocated(data []byte) (LocalSIDAllocated, error) {
	var out LocalSIDAllocated
	err := decodeMessage(data, func(d *wire.Decoder) bool {
		switch d.Field {
		case 1:
			if d.Type != wire.Bytes {
				return false
			}
			out.Name = string(d.Bytes)
		case 2:
			if d.Type != wire.Bytes {
				return false
			}
			out.SID = string(d.Bytes)
		case 3:
			if d.Type != wire.Bytes {
				return false
			}
			out.Locator = string(d.Bytes)
		case 4:
			if d.Type != wire.Bytes {
				return false
			}
			v, err := decodeSIDStructure(d.Bytes)
			if err != nil {
				return false
			}
			out.SIDStructure = v
		}
		return true
	})
	return out, err
}

func decodeVarintUint8(d *wire.Decoder, dst *uint8) bool {
	if d.Type != wire.Varint || d.Uint > 0xff {
		return false
	}
	*dst = uint8(d.Uint)
	return true
}

func decodeSIDStructure(data []byte) (SIDStructure, error) {
	var out SIDStructure
	err := decodeMessage(data, func(d *wire.Decoder) bool {
		switch d.Field {
		case 1:
			return decodeVarintUint8(d, &out.LocatorBlockLen)
		case 2:
			return decodeVarintUint8(d, &out.LocatorNodeLen)
		case 3:
			return decodeVarintUint8(d, &out.FunctionLen)
		case 4:
			return decodeVarintUint8(d, &out.ArgumentLen)
		case 5:
			return decodeVarintUint8(d, &out.TranspositionLen)
		case 6:
			return decodeVarintUint8(d, &out.TranspositionOffset)
		}
		return true
	})
	return out, err
}

func decodeUnknownAttribute(data []byte) (UnknownAttribute, error) {
	var out UnknownAttribute
	err := decodeMessage(data, func(d *wire.Decoder) bool {
		switch d.Field {
		case 1:
			if d.Type != wire.Varint {
				return false
			}
			if d.Uint > 1<<32-1 {
				return false
			}
			out.Type = uint32(d.Uint)
		case 2:
			if d.Type != wire.Varint {
				return false
			}
			if d.Uint > 1<<32-1 {
				return false
			}
			out.Flags = uint32(d.Uint)
		case 3:
			if d.Type != wire.Bytes {
				return false
			}
			out.Value = append([]byte(nil), d.Bytes...)
		}
		return true
	})
	return out, err
}
