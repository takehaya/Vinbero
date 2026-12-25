package cplane

import (
	"fmt"
	"github.com/takehaya/vinbero/sdk/go/cplane/wire"
)

// InputConfig is the configure envelope explicitly selected by input API v1.
// Payload is the unchanged operator configuration for the plugin itself.
// MaxPaths is the most paths the host delivers at once (the registration's
// input max_paths); zero means a host that does not say. CallTimeoutMs is how
// long the host lets one call into a WASM instance run before it stops the
// instance; zero means a host that does not say, or a native controller.
type InputConfig struct {
	Version       uint32
	Payload       []byte
	Codec         string
	Contexts      []InputContext
	MaxPaths      uint32
	CallTimeoutMs uint32
}

// MaxInputPaths is the largest max_paths an input policy may set.
const MaxInputPaths = 65536

type InputContext struct {
	Name     string
	Families []string
	// MUPOutput is what the context lets a MUP uplink name. Nil means a
	// host that does not say, not an empty scope.
	MUPOutput *MUPOutputScope
}

func DecodeInputConfig(data []byte, features uint64) (InputConfig, error) {
	var out InputConfig
	if features&(FeatureBGPPath|FeatureInputContexts) != FeatureBGPPath|FeatureInputContexts {
		return out, fmt.Errorf("context-filtered BGP inputs unavailable")
	}
	err := decodeMessage(data, func(d *wire.Decoder) bool {
		switch d.Field {
		case 1, 5, 6:
			if d.Type != wire.Varint || d.Uint > 1<<32-1 {
				return false
			}
			switch d.Field {
			case 1:
				out.Version = uint32(d.Uint)
			case 5:
				out.MaxPaths = uint32(d.Uint)
			default:
				out.CallTimeoutMs = uint32(d.Uint)
			}
		case 2, 3, 4:
			if d.Type != wire.Bytes {
				return false
			}
			switch d.Field {
			case 2:
				out.Payload = append([]byte(nil), d.Bytes...)
			case 3:
				out.Codec = string(d.Bytes)
			case 4:
				ctx, err := decodeInputContext(d.Bytes)
				if err != nil {
					return false
				}
				out.Contexts = append(out.Contexts, ctx)
			}
		}
		return true
	})
	if err != nil {
		return InputConfig{}, err
	}
	if out.Version != 1 {
		return InputConfig{}, fmt.Errorf("unsupported input version %d", out.Version)
	}
	if out.MaxPaths > MaxInputPaths {
		return InputConfig{}, fmt.Errorf("input max_paths %d exceeds %d", out.MaxPaths, MaxInputPaths)
	}
	if out.Codec != BGPPathCodec {
		return InputConfig{}, fmt.Errorf("host BGP path codec %q differs from this guest's %q: rebuild the plugin with the SDK of the host's Vinbero version", out.Codec, BGPPathCodec)
	}
	seen := make(map[string]bool)
	for _, ctx := range out.Contexts {
		if ctx.Name == "" || seen[ctx.Name] || len(ctx.Families) == 0 {
			return InputConfig{}, fmt.Errorf("invalid input context %q", ctx.Name)
		}
		seen[ctx.Name] = true
	}
	return out, nil
}

func decodeInputContext(data []byte) (InputContext, error) {
	var ctx InputContext
	err := decodeMessage(data, func(c *wire.Decoder) bool {
		if c.Field > 3 {
			return true
		}
		if c.Type != wire.Bytes {
			return false
		}
		switch c.Field {
		case 1:
			ctx.Name = string(c.Bytes)
		case 2:
			ctx.Families = append(ctx.Families, string(c.Bytes))
		case 3:
			scope, err := decodeMUPOutputScope(c.Bytes)
			if err != nil {
				return false
			}
			ctx.MUPOutput = &scope
		}
		return true
	})
	return ctx, err
}
