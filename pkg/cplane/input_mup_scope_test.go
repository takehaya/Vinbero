package cplane

import (
	"testing"

	sdk "github.com/takehaya/vinbero/sdk/go/cplane"
)

// The envelope states each context's uplink scope in the form the guest
// parses: masked endpoint prefixes and decimal TEID prefixes.
func TestInputEnvelopeStatesTheMUPOutputScope(t *testing.T) {
	policy := compositionPolicy()
	policy.Contexts[0].EndpointPrefixes = []string{"192.0.2.7/24", "2001:db8::1/32"}
	policy.Contexts[0].TeidPrefixes = []string{"0x10000005/4", "0/0"}
	p, err := parseInputPolicy(policy, nil)
	if err != nil {
		t.Fatal(err)
	}
	data, err := inputEnvelope(p, Registration{Backend: BackendWASM})
	if err != nil {
		t.Fatal(err)
	}
	input, err := sdk.DecodeInputConfig(data, sdk.FeatureBGPPath|sdk.FeatureInputContexts)
	if err != nil {
		t.Fatal(err)
	}
	got := input.Contexts[0].MUPOutput
	if got == nil || len(got.DelegatedTypes) != 2 || len(got.Endpoints) != 2 || got.Endpoints[0].String() != "192.0.2.0/24" || got.Endpoints[1].String() != "2001:db8::/32" ||
		len(got.TEIDs) != 2 || got.TEIDs[0] != (sdk.TEIDPrefix{Value: 0x10000000, Bits: 4}) || got.TEIDs[1] != (sdk.TEIDPrefix{}) {
		t.Fatalf("MUP output scope %+v", got)
	}
}

// The scope is left out before the call timeout when the envelope would
// pass the buffer limit, so a registration whose envelope fitted before
// still registers; its guest then works as under an older host.
func TestEnvelopeAtTheBufferLimitLeavesTheScopeOut(t *testing.T) {
	p, err := parseInputPolicy(compositionPolicy(), nil)
	if err != nil {
		t.Fatal(err)
	}
	full, err := p.configure(nil, 2000, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		limit          int
		scope, timeout bool
	}{
		{len(full), true, true},
		{len(full) - 1, false, true},
	} {
		reg := Registration{Backend: BackendWASM}
		reg.Limits.MaxBufferBytes = tc.limit
		data, err := inputEnvelope(p, reg)
		if err != nil {
			t.Fatal(err)
		}
		input, err := sdk.DecodeInputConfig(data, sdk.FeatureBGPPath|sdk.FeatureInputContexts)
		if err != nil {
			t.Fatal(err)
		}
		if (input.Contexts[0].MUPOutput != nil) != tc.scope || (input.CallTimeoutMs != 0) != tc.timeout || len(data) > tc.limit {
			t.Fatalf("limit %d: %d bytes, scope %v, timeout %d", tc.limit, len(data), input.Contexts[0].MUPOutput, input.CallTimeoutMs)
		}
	}
}
