package cplane

import (
	"errors"

	"github.com/takehaya/vinbero/sdk/go/cplane/wire"
)

// Querier is an optional Host extension. Query transports a PluginQuery
// and returns a PluginQueryResult and zero, or a negative ABI status.
type Querier interface{ Query([]byte) ([]byte, int64) }

var (
	ErrQueryInvalid = errors.New("invalid query or buffer")
	ErrQueryDenied  = errors.New("query not granted")
	ErrQueryRetry   = errors.New("retry query")
	ErrQueryAbsent  = errors.New("query target unavailable")
)

type MapRow struct {
	Key    []byte
	Values [][]byte
}

type QueryResult struct {
	Rows                      []MapRow
	Cursor                    []byte
	Packets, Bytes            uint64
	Origin                    string
	Distinguisher, Preference uint32
	Segments                  []string      // first installed list
	Lists                     []SegmentList // all installed lists in candidate order
}

// ReadMap reads a page. Repeat the same keys with the returned cursor
// until it is empty. An empty key list walks the map.
func (c *Client) ReadMap(id string, keys [][]byte, cursor []byte) (QueryResult, error) {
	var req wire.Encoder
	req.String(1, id)
	if len(keys) > 0 {
		var raw []byte
		for _, k := range keys {
			if len(k) == 0 || len(k) != len(keys[0]) {
				return QueryResult{}, ErrQueryInvalid
			}
			raw = append(raw, k...)
		}
		req.Bytes(2, raw)
		req.Uint(3, uint64(len(keys[0])))
	}
	req.Bytes(4, cursor)
	return c.query(1, req)
}

func (c *Client) SlotStats(kind string, slot uint32) (QueryResult, error) {
	var req wire.Encoder
	req.String(1, kind)
	req.Uint(2, uint64(slot))
	return c.query(2, req)
}

func (c *Client) ActiveSRPolicy(color uint32, endpoint string) (QueryResult, error) {
	var req wire.Encoder
	req.Uint(1, uint64(color))
	req.String(2, endpoint)
	r, err := c.query(3, req)
	if len(r.Lists) == 0 && len(r.Segments) != 0 {
		// A host predating weighted steering returns only segments.
		r.Lists = []SegmentList{{Segments: r.Segments, Weight: 1}}
	}
	return r, err
}

func (c *Client) query(field int, req wire.Encoder) (QueryResult, error) {
	var result QueryResult
	host, ok := c.Host.(Querier)
	if !ok {
		return result, ErrQueryAbsent
	}
	var msg wire.Encoder
	msg.Message(field, req)
	data, status := host.Query(msg)
	switch status {
	case -2:
		return result, ErrQueryDenied
	case -3:
		return result, ErrQueryRetry
	case -4:
		return result, ErrQueryAbsent
	case 0:
	default:
		return result, ErrQueryInvalid
	}
	if decodeMessage(data, result.field) != nil {
		return QueryResult{}, ErrQueryInvalid
	}
	return result, nil
}

func (r *QueryResult) field(d *wire.Decoder) bool {
	switch d.Field {
	case 1:
		var row MapRow
		if decodeMessage(d.Bytes, func(v *wire.Decoder) bool {
			switch v.Field {
			case 1:
				row.Key = v.Bytes
			case 2:
				row.Values = append(row.Values, v.Bytes)
			}
			return true
		}) != nil || len(row.Key) == 0 || len(row.Values) == 0 {
			return false
		}
		r.Rows = append(r.Rows, row)
	case 2:
		r.Cursor = d.Bytes
	case 3:
		r.Packets = d.Uint
	case 4:
		r.Bytes = d.Uint
	case 5:
		r.Origin = string(d.Bytes)
	case 6:
		r.Distinguisher = uint32(d.Uint)
	case 7:
		r.Preference = uint32(d.Uint)
	case 8:
		r.Segments = append(r.Segments, string(d.Bytes))
	case 9:
		var list SegmentList
		if decodeMessage(d.Bytes, func(v *wire.Decoder) bool {
			switch v.Field {
			case 1:
				list.Segments = append(list.Segments, string(v.Bytes))
			case 2:
				list.Weight = uint32(v.Uint)
			}
			return true
		}) != nil || len(list.Segments) == 0 {
			return false
		}
		r.Lists = append(r.Lists, list)
	}
	return true
}
