package cplane

import (
	"errors"

	"github.com/takehaya/vinbero/sdk/go/cplane/wire"
)

const (
	FeaturePublish uint64 = 512
	Publications   Kind   = 9
)

type Publication struct{ Key, Value []byte }

var ErrNoPublish = errors.New("cplane: host does not support publications")

// Publish replaces the entire set, including when entries is empty.
func (c *Client) Publish(entries []Publication) error {
	if h, ok := c.Host.(FeatureHost); !ok || h.Features()&FeaturePublish == 0 {
		return ErrNoPublish
	}
	return c.apply(Publications, len(entries), func(i int) []byte {
		var body, chunk wire.Encoder
		body.Message(1, entries[i].Key)
		body.Message(2, entries[i].Value)
		chunk.Message(51, body)
		return chunk
	})
}
