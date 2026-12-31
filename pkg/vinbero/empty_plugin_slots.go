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
	if list.IsZero() {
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
		log = log.With(zap.String("map_type", r.mapType), zap.Uint32("slot", r.slot), zap.String("action", r.action))
		mode, ok := actions[r.action]
		if !ok {
			log.Warn("ignoring settings.empty_plugin_slots record: expected auto, drop or linux")
			continue
		}
		bit := uint64(1) << r.shift
		if seen[r.mapType]&bit != 0 {
			log.Warn("ignoring duplicate settings.empty_plugin_slots record")
			continue
		}
		seen[r.mapType] |= bit
		name := "empty_" + r.mapType + "_slots"
		word, _ := constants[name].(uint64)
		constants[name] = word | mode<<r.shift
		if r.action == "linux" {
			log.Warn("empty plugin slot passes packets to Linux, which may forward them by its own routes without the tunnel")
		} else {
			log.Info("configured empty plugin slot")
		}
	}
	return constants
}

type emptySlot struct {
	mapType, action string
	slot, shift     uint32
}

func parseEmptySlot(item *yaml.Node) (emptySlot, error) {
	var fields map[string]yaml.Node
	if err := item.Decode(&fields); err != nil {
		return emptySlot{}, err
	}
	kind, slot, action := fields["map_type"], fields["slot"], fields["action"]
	var r emptySlot
	if len(fields) != 3 || kind.ShortTag() != "!!str" || action.ShortTag() != "!!str" || slot.ShortTag() != "!!int" ||
		kind.Decode(&r.mapType) != nil || action.Decode(&r.action) != nil || slot.Decode(&r.slot) != nil {
		return r, fmt.Errorf("expected map_type, integer slot and action")
	}
	base, limit, err := bpf.PluginSlotRange(r.mapType)
	if err != nil || r.mapType == bpf.MapTypeHeadendL2 {
		return r, fmt.Errorf("unsupported map_type %q, expected endpoint, headend_v4 or headend_v6", r.mapType)
	}
	if r.slot < base || r.slot >= limit {
		return r, fmt.Errorf("slot %d outside %s plugin range %d–%d", r.slot, r.mapType, base, limit-1)
	}
	r.shift = 2 * (r.slot - base)
	return r, nil
}
