package wasm

import (
	"errors"
	"strings"
	"testing"
)

// A guest that logs why and then traps in configure keeps the reason in the
// error, which is a failure of the guest rather than a refusal.
func TestTrappedConfigureCarriesTheGuestsReason(t *testing.T) {
	_, err := instantiate(t, "refuseconfig", Config{ConfigBlob: []byte("x")})
	if err == nil {
		t.Fatal("a configure that trapped was accepted")
	}
	if errors.Is(err, ErrAdmission) {
		t.Fatalf("error = %v, a trap is not a refusal", err)
	}
	if !strings.Contains(err.Error(), `unknown key "colr"`) {
		t.Fatalf("error = %q, want the guest's reason", err)
	}
}

// Control characters in the guest's reason do not reach the operator.
func TestConfigureReasonHasNoControlCharacters(t *testing.T) {
	if got := cutReason("bad\nkey\x1b[2J\u202eyek\u2028\u200b", false); strings.ContainsAny(got, "\n\x1b\u202e\u2028\u200b") {
		t.Fatalf("cutReason kept control, format or separator characters: %q", got)
	}
}
