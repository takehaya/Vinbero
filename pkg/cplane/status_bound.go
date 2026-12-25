package cplane

import (
	"fmt"

	"go.uber.org/zap"
	"google.golang.org/protobuf/encoding/protowire"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
)

// statusResultsField is the field number of PluginEventStatus.results.
const statusResultsField protowire.Number = 1

// boundStatusResults keeps at most limit results of an encoded
// PluginEventStatus, before it is decoded, and reports how many it left
// out, and drops every other field. Decoding every one first would let a
// guest make the host allocate a result for every two bytes of a status
// the buffer limit admits.
//
// The first INPUT_INCOMPLETE is kept wherever it is, so that a plugin whose
// several views each report the events, and one of them the input
// incomplete after its results, still fails the input.
func boundStatusResults(raw []byte, limit int) ([]byte, int, error) {
	kept := 0
	dropped := 0
	incomplete := false
	out := raw[:0:0]
	rest := raw
	for len(rest) > 0 {
		num, typ, n := protowire.ConsumeTag(rest)
		if n < 0 {
			return nil, 0, fmt.Errorf("status: %w", protowire.ParseError(n))
		}
		m := protowire.ConsumeFieldValue(num, typ, rest[n:])
		if m < 0 {
			return nil, 0, fmt.Errorf("status: %w", protowire.ParseError(m))
		}
		field := rest[:n+m]
		rest = rest[n+m:]
		if num != statusResultsField || typ != protowire.BytesType {
			// Results are all a status holds; the decoder would keep
			// anything else as unknown bytes, growing them a field at a
			// time.
			continue
		}
		inc := resultIncomplete(field[n:])
		if kept >= limit && (!inc || incomplete) {
			dropped++
			continue
		}
		incomplete = incomplete || inc
		kept++
		out = append(out, field...)
	}
	return out, dropped, nil
}

// resultIncomplete reports whether an encoded PluginEventResult, with its
// length prefix, says INPUT_INCOMPLETE. The last disposition decides, as
// it does for the decoder.
func resultIncomplete(value []byte) bool {
	inner, n := protowire.ConsumeBytes(value)
	if n < 0 {
		return false
	}
	incomplete := false
	for len(inner) > 0 {
		num, typ, k := protowire.ConsumeTag(inner)
		if k < 0 {
			return false
		}
		inner = inner[k:]
		if num == 2 && typ == protowire.VarintType {
			v, m := protowire.ConsumeVarint(inner)
			if m < 0 {
				return false
			}
			// The decoder keeps the low 32 bits of an enum.
			incomplete = int32(v) == int32(v1.PluginEventDisposition_PLUGIN_EVENT_DISPOSITION_INPUT_INCOMPLETE)
		}
		m := protowire.ConsumeFieldValue(num, typ, inner)
		if m < 0 {
			return false
		}
		inner = inner[m:]
	}
	return incomplete
}

// boundStatus is the status the worker decodes: raw with at most one
// result per event of the batch and one for the batch as a whole, such as
// the INPUT_INCOMPLETE the SDK's resolver adds when its work budget runs
// out. A malformed status is not decoded at all, as the decoder would
// refuse it only after it had allocated everything before the fault: it is
// ignored like any status the decoder refuses.
func (w *worker) boundStatus(raw []byte, events int) []byte {
	bounded, dropped, err := boundStatusResults(raw, events+1)
	if err != nil {
		w.statusLog.Warn(w.logger, "plugin returned an undecodable status", err.Error(),
			zap.String("plugin", w.name))
		return nil
	}
	if dropped > 0 {
		w.statusLog.WarnAs(w.logger, "plugin returned more results than it was given events",
			"reason", "one result per event and one for the batch are kept", zap.String("plugin", w.name),
			zap.Int("events", events), zap.Int("results_left_out", dropped))
	}
	return bounded
}
