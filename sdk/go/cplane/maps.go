package cplane

import (
	"errors"

	"github.com/takehaya/vinbero/sdk/go/cplane/wire"
)

const FeatureMap uint64 = 256

var ErrNoMap = errors.New("cplane: host does not support map declarations")

// MapEntry uses the grant's full map name and the XDP program's wire layout.
// Leave both Key and Value empty to clear the named map.
type MapEntry struct {
	Map        string
	Key, Value []byte
}

// ApplyMaps replaces just the named maps, in order of first appearance.
func (c *Client) ApplyMaps(entries ...MapEntry) error {
	if h, ok := c.Host.(FeatureHost); !ok || h.Features()&FeatureMap == 0 {
		return ErrNoMap
	}
	return c.apply(Maps, len(entries), func(i int) []byte {
		e := entries[i]
		var body, chunk wire.Encoder
		body.String(1, e.Map)
		body.Message(2, e.Key)
		body.Message(3, e.Value)
		chunk.Message(41, body)
		return chunk
	})
}
