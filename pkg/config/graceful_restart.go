package config

import (
	"errors"
	"fmt"
	"slices"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// MaxRestartTimeSec is the largest Restart Time the BGP Graceful Restart
// Capability can carry: the field is 12 bits (RFC 4724 Section 3).
const MaxRestartTimeSec = 4095

// MaxLLGRRestartTimeSec is the largest Long-lived Stale Time the BGP
// Long-Lived Graceful Restart Capability can carry: the field is 24 bits
// (RFC 9494 Section 4.1).
const MaxLLGRRestartTimeSec = 16777215

// GracefulRestartConfig keeps forwarding across a vinberod restart, a
// planned one or a crash. The data plane stays attached with the pinned
// maps, the routes BGP delivered stay installed until the restarted daemon
// has received them again, and the BGP sessions negotiate Graceful Restart
// (RFC 4724) and optional Long-Lived Graceful Restart (RFC 9494) so peers
// keep this node's routes in the meantime. It needs pin_maps: without pinned
// maps there is no forwarding state to keep.
type GracefulRestartConfig struct {
	Enabled bool `yaml:"enabled,omitempty" default:"false"`
	// RestartTimeSec is the Restart Time advertised to the peers: how long
	// they keep this node's routes while its session is down. A restarted
	// daemon also waits at most this long for the End-of-RIB markers of its
	// peers before it removes the routes they did not deliver again.
	RestartTimeSec uint32 `yaml:"restart_time_sec,omitempty" default:"120"`
	// Families restricts Graceful Restart to a subset of built-in and
	// configured opaque families. BGP-LS requires an explicit entry.
	Families []string `yaml:"families,omitempty"`
	// LongLived configures RFC 9494 Long-Lived Graceful Restart (LLGR).
	LongLived LongLivedGRConfig `yaml:"long_lived,omitempty"`
}

// LongLivedGRConfig configures RFC 9494 Long-Lived Graceful Restart (LLGR).
type LongLivedGRConfig struct {
	Enabled bool `yaml:"enabled,omitempty" default:"false"`
	// RestartTimeSec is the Long-lived Stale Time advertised to peers in
	// seconds (1..16777215, default 3600).
	RestartTimeSec uint32 `yaml:"restart_time_sec,omitempty" default:"3600"`
	// Families restricts LLGR to a subset of the effective Graceful Restart
	// families. When omitted, all effective Graceful Restart families enable LLGR.
	Families []string `yaml:"families,omitempty"`
}

// Validate checks the graceful restart settings against pin_maps without
// opaque families.
func (g GracefulRestartConfig) Validate(pin PinMapsConfig) error {
	return g.ValidateWithOpaque(pin, nil)
}

// ValidateWithOpaque checks the graceful restart and LLGR settings against
// pin_maps and any configured opaque family names.
func (g GracefulRestartConfig) ValidateWithOpaque(pin PinMapsConfig, opaqueNames []string) error {
	if !g.Enabled {
		if g.LongLived.Enabled {
			return errors.New("settings.graceful_restart.long_lived.enabled requires settings.graceful_restart.enabled")
		}
		return nil
	}
	if !pin.Enabled {
		return errors.New("settings.graceful_restart.enabled requires settings.pin_maps.enabled: the forwarding state a restart keeps lives in the pinned maps")
	}
	if g.RestartTimeSec == 0 || g.RestartTimeSec > MaxRestartTimeSec {
		return fmt.Errorf("settings.graceful_restart.restart_time_sec %d out of range (1..%d)", g.RestartTimeSec, MaxRestartTimeSec)
	}
	if err := validateGRFamilyList("settings.graceful_restart.families", g.Families, opaqueNames); err != nil {
		return err
	}
	if !g.LongLived.Enabled {
		return nil
	}
	if g.LongLived.RestartTimeSec == 0 || g.LongLived.RestartTimeSec > MaxLLGRRestartTimeSec {
		return fmt.Errorf("settings.graceful_restart.long_lived.restart_time_sec %d out of range (1..%d)",
			g.LongLived.RestartTimeSec, MaxLLGRRestartTimeSec)
	}
	if err := validateGRFamilyList("settings.graceful_restart.long_lived.families", g.LongLived.Families, opaqueNames); err != nil {
		return err
	}
	for _, fam := range g.LongLived.Families {
		// Default GR includes configured opaque families, even a legacy
		// "ls" declaration on a daemon without BGP. Built-in BGP-LS
		// requires explicit GR so LLGR cannot widen an empty intersection.
		if len(g.Families) == 0 && (fam != string(bgp.FamilyLS) || slices.Contains(opaqueNames, fam)) {
			continue
		}
		if !slices.Contains(g.Families, fam) {
			return fmt.Errorf("settings.graceful_restart.long_lived.families: family %q is not in settings.graceful_restart.families", fam)
		}
	}
	return nil
}

func validateGRFamilyList(field string, families, opaqueNames []string) error {
	for _, fam := range families {
		if bgp.IsBuiltinFamily(bgp.Family(fam)) || slices.Contains(opaqueNames, fam) {
			continue
		}
		return fmt.Errorf("%s: unknown BGP family %q", field, fam)
	}
	return nil
}
