package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/takehaya/vinbero/sdk/go/cplane"
	"github.com/takehaya/vinbero/sdk/go/cplane/wire"
)

// withKeys returns retryConfig with the listed keys replaced or removed (an
// empty value removes the key) and extra keys added.
func withKeys(t *testing.T, replace map[string]string, extra string) string {
	t.Helper()
	lines := strings.Split(retryConfig, "\n")
	out := lines[:0]
	for _, line := range lines {
		key, _, _ := strings.Cut(strings.TrimSpace(line), ":")
		if value, ok := replace[strings.Trim(key, `"`)]; ok {
			if value == "" {
				continue
			}
			line = "\t" + key + ": " + value + ","
		}
		out = append(out, line)
	}
	cfg := strings.Join(out, "\n")
	return strings.Replace(cfg, `"schema_version": 1,`, `"schema_version": 1,`+extra, 1)
}

// Settings the host refuses on every declaration that carries them are
// refused before anything is declared.
func TestNewController_RefusesSettingsTheHostAlwaysRefuses(t *testing.T) {
	for name, tc := range map[string]struct{ cfg, want string }{
		"link-local headend_src": {withKeys(t, map[string]string{"headend_src": `"fe80::1"`}, ""), `headend_src "fe80::1" must be`},
		"IPv4 headend_src":       {withKeys(t, map[string]string{"headend_src": `"192.0.2.1"`}, ""), `headend_src "192.0.2.1" must be`},
		"bad headend_src":        {withKeys(t, map[string]string{"headend_src": `"fd00:100::/64"`}, ""), `headend_src "fd00:100::/64" must be`},
		"no next_hop":            {withKeys(t, map[string]string{"next_hop": ""}, ""), "next_hop is required"},
		"empty next_hop":         {withKeys(t, map[string]string{"next_hop": `""`}, ""), "next_hop is required"},
		"bad next_hop":           {withKeys(t, map[string]string{"next_hop": `"pe2"`}, ""), `next_hop "pe2" is not an IP address`},
		"unclaimed behavior":     {withKeys(t, map[string]string{"behavior": "32771"}, ""), "behavior 0x8003 is advertised but not claimed"},
		"headend_vrf outside the grant": {withKeys(t, map[string]string{"headend_vrf": `"vrf-other"`}, ""),
			"headend_vrf vrf-other is outside the registration's VRFs (vrf-cust)"},
	} {
		t.Run(name, func(t *testing.T) {
			host := newFakeHost()
			g := testGrants
			g.Capabilities = []string{"local_sid", "advertise"}
			if strings.HasPrefix(tc.want, "headend_") {
				g.Capabilities = []string{"local_sid", "headend"}
			}
			_, err := NewController([]byte(tc.cfg), g, &cplane.Client{Host: host}, nil)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("NewController: %v, want an error containing %q", err, tc.want)
			}
			if host.nextGen != 0 {
				t.Fatalf("declared %d times before refusing", host.nextGen)
			}
		})
	}
}

// A registration that grants no VRF cannot install a headend entry in a
// tenant VRF: the host refuses every such entry, so the configuration is
// refused when it is registered.
func TestNewController_RefusesAHeadendVRFNoGrantHolds(t *testing.T) {
	noVRF := testGrants
	noVRF.VRFs = nil
	noVRF.Capabilities = []string{"local_sid", "headend"}
	host := newFakeHost()
	_, err := NewController([]byte(retryConfig), noVRF, &cplane.Client{Host: host}, nil)
	if err == nil || !strings.Contains(err.Error(), "headend_vrf vrf-cust is set, but the registration grants no VRFs") {
		t.Fatalf("NewController: %v, want a refusal naming the missing VRF grant", err)
	}
	if host.nextGen != 0 {
		t.Fatalf("declared %d times before refusing", host.nextGen)
	}
}

// What the configuration does not use is not refused: a headend source
// where nothing is received, a next hop where nothing is advertised, a
// repeated prefix where nothing is advertised, and the global VRF by its
// name. A key the controller does not know is ignored as before, now with
// a warning that names it.
func TestNewController_AcceptsWhatItDoesNotUse(t *testing.T) {
	noHeadend := testGrants
	noHeadend.Capabilities = []string{cplane.CapabilityLocalSID, cplane.CapabilityAdvertise}
	noAdvertise := testGrants
	noAdvertise.Capabilities = []string{cplane.CapabilityLocalSID, cplane.CapabilityHeadend}
	for name, tc := range map[string]struct {
		cfg    string
		grants cplane.Grants
	}{
		"receiver without next_hop":                      {withKeys(t, map[string]string{"next_hop": "", "local_sessions": "[]"}, ""), testGrants},
		"sessions not advertised":                        {withKeys(t, map[string]string{"next_hop": ""}, ""), noAdvertise},
		"unclaimed behavior where nothing is advertised": {withKeys(t, map[string]string{"behavior": "32771"}, ""), noAdvertise},
		"headend_vrf global":                             {withKeys(t, map[string]string{"headend_vrf": `"global"`}, ""), testGrants},
		"headend_src where nothing is received":          {withKeys(t, map[string]string{"headend_src": `"fe80::1"`}, ""), noHeadend},
		"repeated prefix where nothing is advertised": {withKeys(t, map[string]string{"local_sessions": `[{"prefix": "10.1.0.0/24", "session_arg": 1},
			{"prefix": "10.1.0.0/24", "session_arg": 2}]`}, ""), noAdvertise},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := NewController([]byte(tc.cfg), tc.grants, &cplane.Client{Host: newFakeHost()}, nil); err != nil {
				t.Fatalf("NewController: %v", err)
			}
		})
	}
	misspelled := withKeys(t, map[string]string{"headend_vrf": ""}, ` "headend_vfr": "vrf-cust", "Next_Hop": "2001:db8:ff::1",`)
	var warnings []string
	log := func(level cplane.LogLevel, msg string) {
		if level == cplane.LogWarn {
			warnings = append(warnings, msg)
		}
	}
	ctrl, err := NewController([]byte(misspelled), testGrants, &cplane.Client{Host: newFakeHost()}, log)
	if err != nil {
		t.Fatalf("configuration with an unknown key: %v", err)
	}
	if ctrl.cfg.HeadendVRF != "" {
		t.Fatalf("HeadendVRF = %q, want the global VRF", ctrl.cfg.HeadendVRF)
	}
	// encoding/json matches Next_Hop to next_hop, so it is not unknown.
	if len(warnings) != 1 || !strings.Contains(warnings[0], "headend_vfr") || strings.Contains(warnings[0], "Next_Hop") {
		t.Fatalf("warnings = %q, want one naming headend_vfr only", warnings)
	}
}

func envelopeOf(payload string, contexts ...string) []byte {
	var enc wire.Encoder
	enc.Uint(1, 1)
	enc.Bytes(2, []byte(payload))
	enc.String(3, cplane.BGPPathCodec)
	for _, name := range contexts {
		var ctx wire.Encoder
		ctx.String(1, name)
		ctx.String(2, "slice_session")
		enc.Message(4, ctx)
	}
	enc.Uint(5, 4096)
	return enc
}

// Under an input policy the host installs received sessions only as groups
// of a context the policy names, with a source of their own; without one it
// refuses groups. A registration that receives but cannot install any
// received session is refused.
func TestNewFromConfigure_RefusesAnInputContextTheRegistrationCannotServe(t *testing.T) {
	features := func() uint64 { return cplane.FeatureBGPPath | cplane.FeatureInputContexts }
	withContext := withKeys(t, nil, ` "input_context": "peer-sessions",`)
	for name, tc := range map[string]struct {
		data []byte
		want string
	}{
		"policy without input_context": {envelopeOf(retryConfig, "peer-sessions"), "input_context is required under an input policy"},
		"context the policy lacks": {envelopeOf(withKeys(t, nil, ` "input_context": "other",`), "peer-sessions"),
			`input_context "other" is not a context of the input policy (peer-sessions)`},
		"policy without headend_src": {envelopeOf(withKeys(t, map[string]string{"headend_src": ""}, ` "input_context": "peer-sessions",`),
			"peer-sessions"), "headend_src is required under an input policy"},
		"input_context without a policy": {[]byte(withContext), `input_context "peer-sessions" needs an input policy`},
	} {
		t.Run(name, func(t *testing.T) {
			host := newFakeHost()
			g := testGrants
			g.Capabilities = []string{"local_sid", "headend"}
			_, err := NewFromConfigure(tc.data, features, grantsOf(g), &cplane.Client{Host: host}, nil)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("NewFromConfigure: %v, want an error containing %q", err, tc.want)
			}
			if host.nextGen != 0 {
				t.Fatalf("declared %d times before refusing", host.nextGen)
			}
		})
	}
	for name, tc := range map[string]struct {
		data   []byte
		grants cplane.Grants
	}{
		"input_context the policy names": {envelopeOf(withContext, "peer-sessions"), testGrants},
		"no policy and no input_context": {[]byte(retryConfig), testGrants},
		// A sender under a policy receives nothing, so it needs neither.
		"sender under a policy": {envelopeOf(withKeys(t, map[string]string{"headend_src": ""}, ""), "peer-sessions"),
			cplane.Grants{Capabilities: []string{cplane.CapabilityLocalSID, cplane.CapabilityAdvertise}, Behaviors: []uint32{0x8002}}},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := NewFromConfigure(tc.data, features, grantsOf(tc.grants), &cplane.Client{Host: newFakeHost()}, nil); err != nil {
				t.Fatalf("NewFromConfigure: %v", err)
			}
		})
	}
}

func TestSenderNegotiatesAfterReplay(t *testing.T) {
	h := &refusingKindHost{fakeHost: newFakeHost(), refuse: cplane.Groups}
	g := testGrants
	g.Capabilities = []string{"local_sid", "advertise"}
	features := func() uint64 { return cplane.FeatureBGPPath | cplane.FeatureInputContexts }
	c, err := NewFromConfigure(envelopeOf(retryConfig, "peer"), features, grantsOf(g), &cplane.Client{Host: h}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c.Update([]cplane.Event{sidEvent("fd00:100:0:1::")})
	c.Update(bgpReplay())
	c.Update([]cplane.Event{peerSession(t, "10.2.0.0/24", 1, 2)})
	if h.begins != 0 || c.agreedVer != 2 || len(h.last[cplane.Advertise]) == 0 {
		t.Fatalf("group attempts %d, version %d, declarations %v", h.begins, c.agreedVer, h.last)
	}
}

func TestHeadendOnlyGrant(t *testing.T) {
	h := &refusingKindHost{fakeHost: newFakeHost(), refuse: cplane.LocalSIDs}
	g := testGrants
	g.Capabilities = []string{"headend"}
	c, err := NewController([]byte(retryConfig), g, &cplane.Client{Host: h}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c.Update(bgpReplay(peerSession(t, "10.2.0.0/24", 1, 2)))
	c.Tick(1)
	if h.begins != 0 || len(h.last[cplane.HeadendV4]) == 0 {
		t.Fatalf("local SID attempts %d, declarations %v", h.begins, h.last)
	}
}

func TestValidPrefixesSurviveBadCIDRs(t *testing.T) {
	h := newFakeHost()
	cfg := withKeys(t, map[string]string{"local_sessions": `[{"prefix":"bad-session"},{"prefix":"10.1.0.0/24","session_arg":1}]`}, "")
	cfg = strings.Replace(cfg, `["10.2.0.0/24"]`, `["bad-scope","10.2.0.0/24"]`, 1)
	var warnings []string
	c, err := NewController([]byte(cfg), testGrants, &cplane.Client{Host: h}, func(level cplane.LogLevel, msg string) {
		if level == cplane.LogWarn {
			warnings = append(warnings, msg)
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	c.Update([]cplane.Event{sidEvent("fd00:100:0:1::")})
	c.Update(bgpReplay(peerSession(t, "10.2.0.0/24", 1, 2)))
	if len(h.last[cplane.Advertise]) == 0 || len(h.last[cplane.HeadendV4]) == 0 || len(warnings) != 1 || !strings.Contains(warnings[0], "bad-session") || !strings.Contains(warnings[0], "bad-scope") {
		t.Fatalf("declarations %v, warnings %v", h.last, warnings)
	}
}

func TestIndependentDirections(t *testing.T) {
	for _, tc := range []struct {
		key  string
		data []byte
		send bool
	}{
		{"headend_vrf", []byte(withKeys(t, map[string]string{"headend_vrf": `"other"`}, "")), true},
		{"input_context", envelopeOf(retryConfig, "peer"), true},
		{"next_hop", []byte(withKeys(t, map[string]string{"next_hop": ""}, "")), false},
	} {
		t.Run(tc.key, func(t *testing.T) {
			h := newFakeHost()
			var warnings []string
			log := func(level cplane.LogLevel, msg string) {
				if level == cplane.LogWarn {
					warnings = append(warnings, msg)
				}
			}
			features := func() uint64 { return cplane.FeatureBGPPath | cplane.FeatureInputContexts }
			c, err := NewFromConfigure(tc.data, features, grantsOf(testGrants), &cplane.Client{Host: h}, log)
			if err != nil {
				t.Fatal(err)
			}
			c.Update([]cplane.Event{sidEvent("fd00:100:0:1::")})
			c.Update(bgpReplay(peerSession(t, "10.2.0.0/24", 1, 2)))
			c.Tick(1)
			if c.agreedVer != 2 || h.commits[cplane.Advertise] == 0 || (len(h.last[cplane.Advertise]) > 0) != tc.send || (len(h.last[cplane.HeadendV4]) > 0) == tc.send {
				t.Fatalf("version %d, declarations %v", c.agreedVer, h.last)
			}
			if len(warnings) != 1 || !strings.Contains(warnings[0], tc.key) {
				t.Fatalf("warnings %v", warnings)
			}
		})
	}
}

func TestRepeatedPrefix(t *testing.T) {
	cfg := withKeys(t, map[string]string{"local_sessions": `[{"prefix":"10.1.0.0/24","session_arg":1},{"prefix":"10.1.0.9/24","session_arg":2}]`}, "")
	h := newFakeHost()
	var warnings []string
	log := func(level cplane.LogLevel, msg string) {
		if level == cplane.LogWarn {
			warnings = append(warnings, msg)
		}
	}
	c, err := NewController([]byte(cfg), testGrants, &cplane.Client{Host: h}, log)
	if err != nil {
		t.Fatal(err)
	}
	c.Update([]cplane.Event{sidEvent("fd00:100:0:1::")})
	if len(warnings) != 1 || !strings.Contains(warnings[0], "10.1.0.0/24") || bytes.Count(h.last[cplane.Advertise], []byte{10, 1, 0, 0, 24}) != 2 {
		t.Fatalf("warnings %v, advertisement %x", warnings, h.last[cplane.Advertise])
	}
}
