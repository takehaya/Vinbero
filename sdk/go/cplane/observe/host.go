package observe

import "github.com/takehaya/vinbero/sdk/go/cplane/wire"

type LinkState struct {
	Oper    string
	Ifindex uint32
}

type KernelRoute struct {
	Nexthop          string
	Protocol, Metric uint32
}

type PeerState struct {
	State    string
	Families []string
}

func DecodeLink(value []byte) (s LinkState, err error) {
	err = decodeHost(value, &s.Oper, nil, &s.Ifindex, nil)
	return
}

func DecodeRoute(value []byte) (s KernelRoute, err error) {
	err = decodeHost(value, &s.Nexthop, nil, &s.Protocol, &s.Metric)
	return
}

func DecodePeer(value []byte) (s PeerState, err error) {
	err = decodeHost(value, &s.State, &s.Families, nil, nil)
	return
}

func decodeHost(value []byte, text *string, families *[]string, number, metric *uint32) error {
	d := wire.NewDecoder(value)
	for d.Next() {
		switch {
		case d.Field == 1:
			if d.Type != wire.Bytes {
				return wire.ErrMalformed
			}
			*text = string(d.Bytes)
		case d.Field == 2 && families != nil:
			if d.Type != wire.Bytes {
				return wire.ErrMalformed
			}
			*families = append(*families, string(d.Bytes))
		case d.Field == 2 || d.Field == 3 && metric != nil:
			if d.Type != wire.Varint || d.Uint > 1<<32-1 {
				return wire.ErrMalformed
			}
			if d.Field == 2 {
				*number = uint32(d.Uint)
			} else {
				*metric = uint32(d.Uint)
			}
		}
	}
	return d.Err()
}
