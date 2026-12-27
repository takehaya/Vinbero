package cplane

import (
	"errors"

	"github.com/takehaya/vinbero/sdk/go/cplane/wire"
)

type SegmentList struct {
	Segments []string
	Weight   uint32
}

// SRPolicyCandidate declares a set of transport paths. The VPN applier appends
// the service SID. Preference zero selects 100.
type SRPolicyCandidate struct {
	Color      uint32
	Endpoint   string
	Preference uint32
	Segments   []string // shorthand for one list
	Lists      []SegmentList
}

var ErrNoSRPolicy = errors.New("cplane: host does not support SR Policy candidates")

// ApplySRPolicies replaces this plugin's candidates. An empty set withdraws all.
func (c *Client) ApplySRPolicies(entries []SRPolicyCandidate) error {
	if h, ok := c.Host.(FeatureHost); !ok || h.Features()&FeatureSRPolicy == 0 {
		return ErrNoSRPolicy
	}
	for _, e := range entries {
		if len(e.Segments) > 0 && len(e.Lists) > 0 {
			return errors.New("cplane: specify segments or lists, not both")
		}
	}
	return c.apply(SRPolicies, len(entries), func(i int) []byte {
		e := entries[i]
		var body, chunk wire.Encoder
		body.Uint(1, uint64(e.Color))
		body.String(2, e.Endpoint)
		body.Uint(3, uint64(e.Preference))
		lists := e.Lists
		if len(lists) == 0 {
			lists = []SegmentList{{Segments: e.Segments}}
		}
		for _, l := range lists {
			var list wire.Encoder
			for _, sid := range l.Segments {
				list.Message(1, []byte(sid))
			}
			if l.Weight != 0 {
				list.Uint(2, uint64(l.Weight))
			}
			body.Message(4, list)
		}
		chunk.Message(12, body)
		return chunk
	})
}
