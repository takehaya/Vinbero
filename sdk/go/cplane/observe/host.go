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
	State string
}

func DecodeLink(value []byte) (s LinkState, err error) {
	err = decodeHost(value, &s.Oper, &s.Ifindex, nil)
	return
}

func DecodeRoute(value []byte) (s KernelRoute, err error) {
	err = decodeHost(value, &s.Nexthop, &s.Protocol, &s.Metric)
	return
}

func DecodePeer(value []byte) (s PeerState, err error) {
	err = decodeHost(value, &s.State, nil, nil)
	return
}

func decodeHost(value []byte, text *string, number, metric *uint32) error {
	d := wire.NewDecoder(value)
	for d.Next() {
		switch {
		case d.Field == 1:
			if d.Type != wire.Bytes {
				return wire.ErrMalformed
			}
			*text = string(d.Bytes)
		case d.Field == 2 && number != nil || d.Field == 3 && metric != nil:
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
