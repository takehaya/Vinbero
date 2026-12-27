package cplane

import (
	"errors"

	"github.com/takehaya/vinbero/sdk/go/cplane/wire"
)

// SRPolicyCandidate declares one transport path. The VPN applier appends
// the service SID. Preference zero selects 100.
type SRPolicyCandidate struct {
	Color      uint32
	Endpoint   string
	Preference uint32
	Segments   []string
}

var ErrNoSRPolicy = errors.New("cplane: host does not support SR Policy candidates")

// ApplySRPolicies replaces this plugin's candidates. An empty set withdraws all.
func (c *Client) ApplySRPolicies(entries []SRPolicyCandidate) error {
	if h, ok := c.Host.(FeatureHost); !ok || h.Features()&FeatureSRPolicy == 0 {
		return ErrNoSRPolicy
	}
	return c.apply(SRPolicies, len(entries), func(i int) []byte {
		e := entries[i]
		var body, list, chunk wire.Encoder
		body.Uint(1, uint64(e.Color))
		body.String(2, e.Endpoint)
		body.Uint(3, uint64(e.Preference))
		for _, sid := range e.Segments {
			list.Message(1, []byte(sid))
		}
		body.Message(4, list)
		chunk.Message(12, body)
		return chunk
	})
}
