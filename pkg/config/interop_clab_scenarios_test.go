package config_test

import (
	"net/netip"
	"path/filepath"
	"testing"

	"github.com/takehaya/vinbero/pkg/config"
	"github.com/takehaya/vinbero/pkg/locator"
)

// TestInteropClabEvpnIrbUsidHaConfigs validates the pe-tokyo and pe-osaka YAML
// configs of the evpn-irb-usid-ha containerlab scenario against config.LoadFile,
// Config.Validate, and locator.Manager so config typos fail locally in unit tests.
func TestInteropClabEvpnIrbUsidHaConfigs(t *testing.T) {
	base := filepath.Join("..", "..", "examples", "interop-clab", "scenarios", "evpn-irb-usid-ha")
	for _, rel := range []string{
		filepath.Join("pe-tokyo", "vinbero.yml"),
		filepath.Join("pe-osaka", "vinbero.yml"),
	} {
		t.Run(rel, func(t *testing.T) {
			cfg, err := config.LoadFile(filepath.Join(base, rel))
			if err != nil {
				t.Fatalf("LoadFile(%s): %v", rel, err)
			}
			if err := cfg.Validate(); err != nil {
				t.Fatalf("Validate(%s): %v", rel, err)
			}
			mgr := locator.NewManager()
			for _, lc := range cfg.BGP.Locators {
				pfx, err := netip.ParsePrefix(lc.Prefix)
				if err != nil {
					t.Fatalf("locator %q prefix %q: %v", lc.Name, lc.Prefix, err)
				}
				beh, err := locator.ParseBehavior(lc.Behavior)
				if err != nil {
					t.Fatalf("locator %q behavior %q: %v", lc.Name, lc.Behavior, err)
				}
				if err := mgr.Add(&locator.Locator{
					Name:              lc.Name,
					Prefix:            pfx,
					BlockLen:          lc.BlockLen,
					NodeLen:           lc.NodeLen,
					FunctionLen:       lc.FunctionLen,
					ArgumentLen:       lc.ArgumentLen,
					Behavior:          beh,
					FunctionAutoStart: lc.FunctionAutoStart,
					FunctionAutoEnd:   lc.FunctionAutoEnd,
				}); err != nil {
					t.Fatalf("locator.Manager.Add(%s): %v", lc.Name, err)
				}
			}
		})
	}
}
