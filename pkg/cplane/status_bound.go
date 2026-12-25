package cplane

import (
	"fmt"

	"go.uber.org/zap"
	"google.golang.org/protobuf/encoding/protowire"
)

// statusResultsField is the field number of PluginEventStatus.results.
const statusResultsField protowire.Number = 1

// boundStatusResults keeps at most limit results of an encoded
// PluginEventStatus, before it is decoded, and reports how many it left
// out, and drops every other field. Decoding every one first would let a
// guest make the host allocate a result for every two bytes of a status
// the buffer limit admits.
func boundStatusResults(raw []byte, limit int) ([]byte, int, error) {
	kept := 0
	dropped := 0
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
		if kept >= limit {
			dropped++
			continue
		}
		kept++
		out = append(out, field...)
	}
	return out, dropped, nil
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
