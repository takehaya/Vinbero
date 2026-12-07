package mup

import (
	"errors"
	"strings"
	"testing"

	"github.com/takehaya/vinbero/sdk/go/cplane/gobgppath"
)

func TestArgsOffset(t *testing.T) {
	st := func(lbl, lnl, fl, al uint8) gobgppath.SIDStructure {
		return gobgppath.SIDStructure{LocatorBlock: lbl, LocatorNode: lnl, Function: fl, Argument: al}
	}
	type profile struct {
		name         string
		argsLen, max uint8
		offset       uint8
		errSubstring string
		noStructure  bool
	}
	gtp4 := func(offset uint8, errSubstring string) profile {
		return profile{name: "gtp4", argsLen: GTP4ArgsLen, max: GTP4MaxArgsOffset, offset: offset, errSubstring: errSubstring}
	}
	gtp6 := func(offset uint8, errSubstring string) profile {
		return profile{name: "gtp6", argsLen: GTP6ArgsLen, max: GTP6MaxArgsOffset, offset: offset, errSubstring: errSubstring}
	}
	tests := []struct {
		name     string
		st       gobgppath.SIDStructure
		profiles []profile
	}{
		{"32/16/8/72", st(32, 16, 8, 72), []profile{gtp4(7, ""), gtp6(7, "")}},
		{"argument-not-signalled", st(32, 16, 8, 0), []profile{gtp4(7, ""), gtp6(7, "")}},
		{"function-to-byte-8", st(32, 16, 16, 64), []profile{gtp4(0, "past the maximum 7"), gtp6(8, "")}},
		{"gtp6-last-offset", st(32, 40, 16, 40), []profile{gtp4(0, "past the maximum 7"), gtp6(11, "")}},
		{"gtp6-past-last-offset", st(32, 48, 16, 0), []profile{gtp6(0, "past the maximum 11")}},
		{"not-byte-aligned", st(32, 16, 4, 72), []profile{gtp4(0, "byte boundary"), gtp6(0, "byte boundary")}},
		{"short-argument", st(32, 16, 8, 64), []profile{gtp4(0, "shorter than 72 bits"), gtp6(7, "")}},
		{"gtp6-short-argument", st(32, 16, 16, 32), []profile{gtp6(0, "shorter than 40 bits")}},
		{"locator-node-only", st(0, 48, 8, 0), []profile{gtp4(7, "")}},
		{"no-locator", st(0, 0, 56, 72), []profile{gtp4(0, "no locator"), gtp6(0, "no locator")}},
		{"no-function", st(32, 24, 0, 72), []profile{gtp4(0, "no function"), gtp6(0, "no function")}},
		{"no-function-argument-not-signalled", st(32, 24, 0, 0), []profile{gtp4(0, "no function"), gtp6(0, "no function")}},
		{"transposition", gobgppath.SIDStructure{LocatorBlock: 32, LocatorNode: 16, Function: 8, Argument: 72, TranspositionLength: 8, TranspositionOffset: 48}, []profile{gtp4(0, "transposition"), gtp6(0, "transposition")}},
		{"transposition-offset-only", gobgppath.SIDStructure{LocatorBlock: 32, LocatorNode: 16, Function: 8, TranspositionOffset: 48}, []profile{gtp4(0, "transposition")}},
		{"none", gobgppath.SIDStructure{}, []profile{{name: "gtp4", argsLen: GTP4ArgsLen, max: GTP4MaxArgsOffset, noStructure: true}, {name: "gtp6", argsLen: GTP6ArgsLen, max: GTP6MaxArgsOffset, noStructure: true}}},
	}
	for _, tt := range tests {
		for _, p := range tt.profiles {
			t.Run(tt.name+"/"+p.name, func(t *testing.T) {
				got, err := ArgsOffset(tt.st, p.argsLen, p.max)
				switch {
				case p.noStructure:
					if !errors.Is(err, ErrNoSIDStructure) {
						t.Fatalf("err = %v, want ErrNoSIDStructure", err)
					}
				case p.errSubstring != "":
					if err == nil || !strings.Contains(err.Error(), p.errSubstring) || errors.Is(err, ErrNoSIDStructure) {
						t.Fatalf("ArgsOffset = %d, %v; want error containing %q", got, err, p.errSubstring)
					}
				default:
					if err != nil || got != p.offset {
						t.Fatalf("ArgsOffset = %d, %v; want %d", got, err, p.offset)
					}
				}
			})
		}
	}
}
