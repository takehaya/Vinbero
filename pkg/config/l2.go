package config

import (
	"fmt"
)

// BUM replication modes accepted in settings.l2. The numeric values are the
// BUM_MODE_* constants of src/l2vpn/bum_xdp.h.
const (
	BumModeTC  = "tc"
	BumModeXDP = "xdp"
)

const (
	BumModeValueInherit uint8 = 0
	BumModeValueTC      uint8 = 1
	BumModeValueXDP     uint8 = 2
	// BumModeValueTCFallback is what an xdp-mode BD runs as when the kernel
	// cannot do xdp-mode replication (see DisableXDP): the tc path, with
	// each BUM frame counted as BUM_XDP_FALLBACK.
	BumModeValueTCFallback uint8 = 4
)

// L2Config holds L2VPN data-plane settings.
type L2Config struct {
	// BumMode selects how BUM frames of a bridge domain are replicated:
	// "tc" (default) clones them in TC and floods locally through the
	// kernel bridge; "xdp" replicates them in XDP through a per-BD devmap
	// and keeps the bridge off the path. It applies to every BD that
	// bridge_domains does not override.
	BumMode string `yaml:"bum_mode,omitempty"`
	// BridgeDomains overrides BumMode per bridge domain and sets its
	// learning cap.
	BridgeDomains []BridgeDomainL2Config `yaml:"bridge_domains,omitempty"`

	// xdpUnavailable, when set, says why xdp mode cannot run on this host;
	// BDs configured for it then run in tc mode.
	xdpUnavailable string
}

// BridgeDomainL2Config is a per-BD override of the L2 settings.
type BridgeDomainL2Config struct {
	BdID    uint16 `yaml:"bd_id"`
	BumMode string `yaml:"bum_mode,omitempty"`
	// MaxLearnedMACs caps the dynamic FDB entries of the BD, the MACs the
	// data plane and the kernel bridge learn: once it has that many, a frame
	// from a new MAC is still forwarded, but the MAC is not learned, and
	// frames to it are flooded. fdb_map is shared by every BD, so a cap
	// keeps one BD from filling it for the others. 0 (the default) is no
	// cap. Entries written by a route or an RPC are not counted.
	MaxLearnedMACs uint32 `yaml:"max_learned_macs,omitempty"`
}

func bumModeValue(mode string) (uint8, error) {
	switch mode {
	case "":
		return BumModeValueInherit, nil
	case BumModeTC:
		return BumModeValueTC, nil
	case BumModeXDP:
		return BumModeValueXDP, nil
	case "auto":
		return 0, fmt.Errorf("bum_mode %q is not implemented yet (want %q or %q)", mode, BumModeTC, BumModeXDP)
	}
	return 0, fmt.Errorf("unknown bum_mode %q (want %q or %q)", mode, BumModeTC, BumModeXDP)
}

// Validate checks the mode strings and the attach-mode requirement: xdp
// mode runs in generic or native ("driver") XDP. The devmap egress program
// learns which frame a copy belongs to from the CPU's latest replication
// plan in generic XDP, and from the frame's metadata in native XDP;
// offloaded programs have neither devmaps nor metadata.
func (c *L2Config) Validate(deviceMode string) error {
	def, err := bumModeValue(c.BumMode)
	if err != nil {
		return fmt.Errorf("settings.l2: %w", err)
	}
	xdp := def == BumModeValueXDP
	seen := make(map[uint16]struct{}, len(c.BridgeDomains))
	for _, bd := range c.BridgeDomains {
		if bd.BdID == 0 {
			return fmt.Errorf("settings.l2.bridge_domains: bd_id must be non-zero")
		}
		if _, dup := seen[bd.BdID]; dup {
			return fmt.Errorf("settings.l2.bridge_domains: bd_id %d listed twice", bd.BdID)
		}
		seen[bd.BdID] = struct{}{}
		v, err := bumModeValue(bd.BumMode)
		if err != nil {
			return fmt.Errorf("settings.l2.bridge_domains[bd_id=%d]: %w", bd.BdID, err)
		}
		if v == BumModeValueXDP {
			xdp = true
		}
	}
	if xdp && deviceMode != "generic" && deviceMode != "driver" {
		return fmt.Errorf("settings.l2: bum_mode %q requires internal.bpf.device_mode \"generic\" or \"driver\" (got %q)",
			BumModeXDP, deviceMode)
	}
	return nil
}

// DisableXDP makes every BD configured for xdp mode run in tc mode
// (BumModeValueTCFallback) and records why.
func (c *L2Config) DisableXDP(reason string) {
	c.xdpUnavailable = reason
}

// XDPUnavailable returns the reason given to DisableXDP, or "".
func (c *L2Config) XDPUnavailable() string {
	return c.xdpUnavailable
}

// effective maps a configured BUM_MODE_* value to the one the data plane runs.
func (c *L2Config) effective(v uint8) uint8 {
	if v == BumModeValueXDP && c.xdpUnavailable != "" {
		return BumModeValueTCFallback
	}
	return v
}

func (c *L2Config) configuredDefault() uint8 {
	if v, err := bumModeValue(c.BumMode); err == nil && v != BumModeValueInherit {
		return v
	}
	return BumModeValueTC
}

func (c *L2Config) configuredOverrides() map[uint16]uint8 {
	out := make(map[uint16]uint8, len(c.BridgeDomains))
	for _, bd := range c.BridgeDomains {
		if v, err := bumModeValue(bd.BumMode); err == nil && v != BumModeValueInherit {
			out[bd.BdID] = v
		}
	}
	return out
}

// DefaultBumMode returns the BUM_MODE_* value for BDs without an override.
func (c *L2Config) DefaultBumMode() uint8 {
	return c.effective(c.configuredDefault())
}

// BumModeOverrides returns the per-BD BUM_MODE_* values that are set.
func (c *L2Config) BumModeOverrides() map[uint16]uint8 {
	out := c.configuredOverrides()
	for bd, v := range out {
		out[bd] = c.effective(v)
	}
	return out
}

// EffectiveBumMode returns the BUM_MODE_* value bdID runs with. It sits on
// per-event paths (the FDB watcher), so it scans the overrides in place
// rather than building BumModeOverrides.
func (c *L2Config) EffectiveBumMode(bdID uint16) uint8 {
	for _, bd := range c.BridgeDomains {
		if bd.BdID != bdID {
			continue
		}
		if v, err := bumModeValue(bd.BumMode); err == nil && v != BumModeValueInherit {
			return c.effective(v)
		}
		break
	}
	return c.DefaultBumMode()
}

// FdbLearnCaps returns the learning cap of each BD that sets one.
func (c *L2Config) FdbLearnCaps() map[uint16]uint32 {
	out := map[uint16]uint32{}
	for _, bd := range c.BridgeDomains {
		if bd.MaxLearnedMACs > 0 {
			out[bd.BdID] = bd.MaxLearnedMACs
		}
	}
	return out
}

// ConfiguresXDP reports whether the configuration puts any bridge domain in
// xdp mode, whether or not the host can run it.
func (c *L2Config) ConfiguresXDP() bool {
	if c.configuredDefault() == BumModeValueXDP {
		return true
	}
	for _, v := range c.configuredOverrides() {
		if v == BumModeValueXDP {
			return true
		}
	}
	return false
}

// AnyXDP reports whether any bridge domain runs in xdp mode.
func (c *L2Config) AnyXDP() bool {
	return c.ConfiguresXDP() && c.xdpUnavailable == ""
}
