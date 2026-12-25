package vinbero

import (
	"testing"

	"github.com/takehaya/vinbero/pkg/config"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

// settings.entries.max_segments is read and has no effect: a config that
// sets it to another value still loads and is warned about at start, and
// one that leaves it out or sets the value in effect is not.
func TestWarnIgnoredSettingsMaxSegments(t *testing.T) {
	for _, tc := range []struct {
		name string
		yaml string
		warn int
	}{
		{"left out", "settings: {}\n", 0},
		{"the value in effect", "settings:\n  entries:\n    max_segments: 10\n", 0},
		{"another value", "settings:\n  entries:\n    max_segments: 4\n", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := config.Load(tc.yaml)
			if err != nil {
				t.Fatalf("load: %v", err)
			}
			core, logs := observer.New(zap.WarnLevel)
			warnIgnoredSettings(cfg, zap.New(core))
			if got := logs.FilterMessageSnippet("settings.entries.max_segments").Len(); got != tc.warn {
				t.Errorf("%d warnings about max_segments, want %d", got, tc.warn)
			}
		})
	}
}
