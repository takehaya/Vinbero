package vinbero

import (
	"fmt"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/config"
	"go.uber.org/zap"
	"gopkg.in/yaml.v3"
)

// Only the dispatcher uses the slot policy. Keep these constants out of
// cfg.BpfConstants, which is also applied to plugin objects.
func dataPlaneConstants(cfg *config.Config, logger *zap.Logger) map[string]any {
	constants := cfg.BpfConstants()
	list := &cfg.Setting.EmptyPluginSlots
	if list.Kind == yaml.AliasNode {
		list = list.Alias
	}
	if list.IsZero() || list.Kind == yaml.ScalarNode && list.ShortTag() == "!!null" {
		return constants
	}
	if list.Kind != yaml.SequenceNode {
		logger.Warn("ignoring settings.empty_plugin_slots: expected a list")
		return constants
	}
	// Two bits per slot relative to its plugin base (srv6_dispatch.c).
	// An explicit auto uses zero bits but still reserves the pair.
	actions := map[string]uint64{"auto": 0, "drop": 1, "linux": 2}
	seen := map[string]uint64{}
	for i, item := range list.Content {
		log := logger.With(zap.Int("index", i))
		r, err := parseEmptySlot(item)
		if err != nil {
			log.Warn("ignoring settings.empty_plugin_slots record", zap.Error(err))
			continue
		}
		log = log.With(zap.String("map_type", r.MapType), zap.Uint32("slot", r.Slot), zap.String("action", r.Action))
		mode, ok := actions[r.Action]
		if !ok {
			log.Warn("ignoring settings.empty_plugin_slots record: expected auto, drop or linux")
			continue
		}
		bit := uint64(1) << r.shift
		if seen[r.MapType]&bit != 0 {
			log.Warn("ignoring duplicate settings.empty_plugin_slots record")
			continue
		}
		seen[r.MapType] |= bit
		name := "empty_" + r.MapType + "_slots"
		word, _ := constants[name].(uint64)
		constants[name] = word | mode<<r.shift
		if r.Action == "linux" {
			log.Warn("empty plugin slot passes packets to Linux, which may forward them by its own routes without the tunnel")
		} else {
			log.Info("configured empty plugin slot")
		}
	}
	return constants
}

type emptySlot struct {
	config.EmptyPluginSlot
	shift uint32
}

func parseEmptySlot(item *yaml.Node) (emptySlot, error) {
	var r emptySlot
	if err := item.Decode(&r.EmptyPluginSlot); err != nil {
		return r, err
	}
	base, limit, err := bpf.PluginSlotRange(r.MapType)
	if err != nil || r.MapType == bpf.MapTypeHeadendL2 {
		return r, fmt.Errorf("unsupported map_type %q, expected endpoint, headend_v4 or headend_v6", r.MapType)
	}
	if r.Slot < base || r.Slot >= limit {
		return r, fmt.Errorf("slot %d outside %s plugin range %d–%d", r.Slot, r.MapType, base, limit-1)
	}
	r.shift = 2 * (r.Slot - base)
	return r, nil
}
