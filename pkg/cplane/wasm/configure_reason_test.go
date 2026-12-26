package wasm

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestSilentConfigureRefusalOmitsAllocWarning(t *testing.T) {
	_, err := instantiate(t, "refuseconfig", Config{ConfigBlob: []byte("{}")})
	if !errors.Is(err, ErrAdmission) || !strings.HasSuffix(err.Error(), "configure rejected the config (status 1)") {
		t.Fatalf("error = %v, want the refusal without an allocator warning", err)
	}
}

func TestConfigureReasonIgnoresOutOfRangeWarning(t *testing.T) {
	inst := mustInstantiate(t, "echo", Config{})
	// Only the quoted prefix of the second warning fits in guest memory.
	ptr := int32(inst.mod.Memory().Size() - MaxQuotedBytes)
	if !inst.mod.Memory().WriteString(uint32(ptr), "bad key") {
		t.Fatal("write warning")
	}
	inst.watchConfigureReason(true)
	inst.hostLog(t.Context(), inst.mod, logLevelWarn, ptr, 7)
	inst.hostLog(t.Context(), inst.mod, logLevelWarn, ptr, MaxQuotedBytes+1)
	if got := inst.watchConfigureReason(false); got != "bad key" {
		t.Fatalf("configure reason = %q, want the last valid warning", got)
	}
}

func TestTimedOutConfigureCarriesTheGuestsReason(t *testing.T) {
	_, err := instantiate(t, "refuseconfig", Config{
		ConfigBlob: []byte("xxx"),
		Limits:     Limits{CallTimeout: 250 * time.Millisecond},
	})
	if !errors.Is(err, ErrCallTimeout) || !strings.Contains(err.Error(), `unknown key "colr"`) {
		t.Fatalf("error = %v, want a timeout with the guest's reason", err)
	}
}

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
