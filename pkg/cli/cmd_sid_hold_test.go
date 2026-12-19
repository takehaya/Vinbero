package cli

import (
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
)

// P1 in the CLI: a hold whose installer is unknown (the identity "unknown",
// or no identity row at all) is shown as held from everyone; any other shows
// the identity that may take it back.
func TestHolderOf(t *testing.T) {
	for _, tc := range []struct {
		identity, want string
	}{
		{"", "no one (installer unknown)"},
		{"unknown", "no one (installer unknown)"},
		{"rpc:aa", "rpc:aa"},
		{"vrf:blue:3:8", "vrf:blue:3:8"},
	} {
		if got := holderOf(&v1.SidHold{Identity: tc.identity}); got != tc.want {
			t.Errorf("holderOf(%q) = %q, want %q", tc.identity, got, tc.want)
		}
	}
}
