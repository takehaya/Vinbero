package vinbero

import (
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/takehaya/vinbero/pkg/config"
)

// A start with a SID hold time and without pin_maps warns that the holds do
// not last through a restart; with pin_maps, or without a hold time, it
// says nothing.
func TestWarnHoldsWithoutPins(t *testing.T) {
	for _, tc := range []struct {
		name string
		hold uint32
		pins bool
		warn bool
	}{
		{"hold without pins", 60, false, true},
		{"hold with pins", 60, true, false},
		{"no hold", 0, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.Config{}
			cfg.Setting.SidHoldTimeSec = tc.hold
			cfg.Setting.PinMaps.Enabled = tc.pins
			core, logs := observer.New(zapcore.WarnLevel)
			warnHoldsWithoutPins(cfg, zap.New(core))
			got := logs.FilterMessageSnippet("pin_maps").Len()
			if (got > 0) != tc.warn {
				t.Fatalf("warnings %d, want warn=%v", got, tc.warn)
			}
		})
	}
}
