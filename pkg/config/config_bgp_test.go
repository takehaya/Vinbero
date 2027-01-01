package config

import (
	"strings"
	"testing"
	"time"
)

// TestLoad_BGPPeerDefaults pins that per-peer timer defaults survive the
// load path. The defaults live on slice-of-struct fields, which the
// pre-unmarshal SetDefaults pass cannot reach -- Load runs a second pass
// after unmarshal precisely to cover this.
func TestLoad_BGPPeerDefaults(t *testing.T) {
	const y = `
bgp:
  global:
    local_asn: 65000
    router_id: "10.0.0.1"
  peers:
    - neighbor: "10.0.0.2"
      peer_asn: 65001
`
	cfg, err := Load(y)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(cfg.BGP.Peers) != 1 {
		t.Fatalf("BGP.Peers len = %d, want 1", len(cfg.BGP.Peers))
	}
	p := cfg.BGP.Peers[0]
	if p.HoldTimeSec != 90 {
		t.Errorf("HoldTimeSec = %d, want 90 (default)", p.HoldTimeSec)
	}
	if p.KeepaliveSec != 30 {
		t.Errorf("KeepaliveSec = %d, want 30 (default)", p.KeepaliveSec)
	}
	if p.ConnectRetrySec != 5 {
		t.Errorf("ConnectRetrySec = %d, want 5 (default)", p.ConnectRetrySec)
	}
	if p.Passive {
		t.Errorf("Passive = true, want false (default)")
	}
	if cfg.BGP.Global.ListenPort != -1 {
		t.Errorf("Global.ListenPort = %d, want -1 (default)", cfg.BGP.Global.ListenPort)
	}
}

// TestLoad_BGPPeerExplicitOverride pins that explicit YAML values are not
// clobbered by the second SetDefaults pass.
func TestLoad_BGPPeerExplicitOverride(t *testing.T) {
	const y = `
bgp:
  peers:
    - neighbor: "10.0.0.2"
      peer_asn: 65001
      hold_time_sec: 180
      keepalive_sec: 60
      connect_retry_sec: 10
      passive: true
`
	cfg, err := Load(y)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	p := cfg.BGP.Peers[0]
	if p.HoldTimeSec != 180 {
		t.Errorf("HoldTimeSec = %d, want 180 (explicit)", p.HoldTimeSec)
	}
	if p.KeepaliveSec != 60 {
		t.Errorf("KeepaliveSec = %d, want 60 (explicit)", p.KeepaliveSec)
	}
	if p.ConnectRetrySec != 10 {
		t.Errorf("ConnectRetrySec = %d, want 10 (explicit)", p.ConnectRetrySec)
	}
	if !p.Passive {
		t.Errorf("Passive = false, want true (explicit)")
	}
}

// TestLoad_NoBGPSection confirms a config without a bgp: block loads
// cleanly with an empty BGPConfig.
func TestLoad_NoBGPSection(t *testing.T) {
	cfg, err := Load("settings:\n  enable_stats: true\n")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(cfg.BGP.Peers) != 0 {
		t.Errorf("BGP.Peers should be empty, got %d", len(cfg.BGP.Peers))
	}
}

// TestLoad_ExplicitZeroSurvives is the regression guard for the BGP-peer
// default fix: the per-peer SetDefaults pass must stay scoped to
// bgp.peers[] and never re-stamp the rest of the config. A user who
// writes settings.fdb_aging_seconds: 0 ("disabled") must keep the 0,
// not have it bounced back to the 300 default.
func TestLoad_ExplicitZeroSurvives(t *testing.T) {
	cfg, err := Load("settings:\n  fdb_aging_seconds: 0\n")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Setting.FdbAgingSeconds != 0 {
		t.Errorf("fdb_aging_seconds = %d, want 0 (explicit 0 = disabled must survive)",
			cfg.Setting.FdbAgingSeconds)
	}
}

// TestLoad_BGPAutoAdvertiseFields pins that the auto-advertise config surface
// round-trips through Load: the global next_hop / underlay fields, the per-VRF
// rd / redistribute / max_prefixes, and the locator defaults (which live on a
// slice-of-struct field, so the second SetDefaults pass must reach them).
func TestLoad_BGPAutoAdvertiseFields(t *testing.T) {
	const y = `
bgp:
  global:
    local_asn: 65100
    auto_advertise: true
    next_hop: "2001:db8:ff::1"
    underlay_redistribute: [connected]
    underlay_max_prefixes: 100
  locators:
    - name: LOC1
      prefix: "fd00:100::/48"
      block_len: 32
      node_len: 16
      function_len: 16
      argument_len: 64
  vrf_bindings:
    - vrf_name: vrf1
      rd: "65100:200"
      import_rts: ["65000:200"]
      export_rts: ["65000:200"]
      default_locator: LOC1
      redistribute: [connected, static]
      max_prefixes: 1000
`
	cfg, err := Load(y)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	g := cfg.BGP.Global
	if !g.AutoAdvertise {
		t.Error("AutoAdvertise = false, want true")
	}
	if g.NextHop != "2001:db8:ff::1" {
		t.Errorf("NextHop = %q", g.NextHop)
	}
	if len(g.UnderlayRedistribute) != 1 || g.UnderlayRedistribute[0] != "connected" {
		t.Errorf("UnderlayRedistribute = %v", g.UnderlayRedistribute)
	}
	if g.UnderlayMaxPrefixes != 100 {
		t.Errorf("UnderlayMaxPrefixes = %d, want 100", g.UnderlayMaxPrefixes)
	}
	if len(cfg.BGP.Locators) != 1 {
		t.Fatalf("Locators len = %d, want 1", len(cfg.BGP.Locators))
	}
	loc := cfg.BGP.Locators[0]
	if loc.Name != "LOC1" || loc.Prefix != "fd00:100::/48" {
		t.Errorf("locator = %+v", loc)
	}
	// Defaults reach the slice-of-struct locator via the second pass.
	if loc.Behavior != "classic" {
		t.Errorf("locator Behavior = %q, want classic (default)", loc.Behavior)
	}
	// An unwritten automatic range stays unset: the daemon picks the
	// default of the behavior (locator.DefaultFunctionAutoRange).
	if loc.FunctionAutoStart != nil || loc.FunctionAutoEnd != nil {
		t.Errorf("locator function auto range = %v, %v, want both unset", loc.FunctionAutoStart, loc.FunctionAutoEnd)
	}
	if len(cfg.BGP.VrfBindings) != 1 {
		t.Fatalf("VrfBindings len = %d, want 1", len(cfg.BGP.VrfBindings))
	}
	b := cfg.BGP.VrfBindings[0]
	if b.RD != "65100:200" {
		t.Errorf("binding RD = %q", b.RD)
	}
	if len(b.Redistribute) != 2 {
		t.Errorf("binding Redistribute = %v", b.Redistribute)
	}
	if b.MaxPrefixes != 1000 {
		t.Errorf("binding MaxPrefixes = %d, want 1000", b.MaxPrefixes)
	}
}

// TestLoad_VrfBindingFamiliesRoundTrip pins that the new rt-afi-safi
// families form survives Load: every family is parsed, and each
// route-target retains the operator-supplied direction string verbatim
// (translation to the runtime Direction bitmask happens later, in
// cmd/vinberod/configToBinding).
func TestLoad_VrfBindingFamiliesRoundTrip(t *testing.T) {
	const y = `
bgp:
  vrf_bindings:
    - vrf_name: vrf1
      rd: "65100:200"
      families:
        vpnv4:
          route_targets:
            - rt: "65000:200"
              direction: both
        mup_ipv4:
          route_targets:
            - rt: "65000:6000"
              direction: import
            - rt: "65000:2000"
              direction: export
`
	cfg, err := Load(y)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(cfg.BGP.VrfBindings) != 1 {
		t.Fatalf("VrfBindings len = %d, want 1", len(cfg.BGP.VrfBindings))
	}
	b := cfg.BGP.VrfBindings[0]
	if len(b.Families) != 2 {
		t.Fatalf("families len = %d, want 2", len(b.Families))
	}
	if vpnv4, ok := b.Families["vpnv4"]; !ok || len(vpnv4.RouteTargets) != 1 || vpnv4.RouteTargets[0].RT != "65000:200" {
		t.Errorf("vpnv4 round trip = %+v", b.Families["vpnv4"])
	}
	mup, ok := b.Families["mup_ipv4"]
	if !ok || len(mup.RouteTargets) != 2 {
		t.Fatalf("mup_ipv4 round trip = %+v", mup)
	}
	if mup.RouteTargets[0].Direction != "import" || mup.RouteTargets[1].Direction != "export" {
		t.Errorf("mup directions = %+v", mup.RouteTargets)
	}
}

// TestLoad_VrfBindingMupGTP4SourcePrefix pins that the per-binding RFC 9433
// §6.6 source prefix loads from YAML. Load does not validate the prefix
// syntax (that happens at the vrfbgp boundary on startup, like RT strings).
func TestLoad_VrfBindingMupGTP4SourcePrefix(t *testing.T) {
	const y = `
bgp:
  vrf_bindings:
    - vrf_name: mup1
      rd: "65001:1"
      mup_gtp4_source_prefix: "fd00:d::/64"
`
	cfg, err := Load(y)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(cfg.BGP.VrfBindings) != 1 {
		t.Fatalf("VrfBindings len = %d, want 1", len(cfg.BGP.VrfBindings))
	}
	if got := cfg.BGP.VrfBindings[0].MupGTP4SourcePrefix; got != "fd00:d::/64" {
		t.Errorf("MupGTP4SourcePrefix = %q, want %q", got, "fd00:d::/64")
	}
}

// TestLoad_VrfBindingUnknownFamilyRejected pins that a typoed family name
// (e.g. "vpnv8") fails Load rather than silently dropping the family.
func TestLoad_VrfBindingUnknownFamilyRejected(t *testing.T) {
	const y = `
bgp:
  vrf_bindings:
    - vrf_name: vrf1
      families:
        vpnv8:
          route_targets:
            - rt: "65000:200"
`
	_, err := Load(y)
	if err == nil {
		t.Fatal("Load should reject an unknown family name")
	}
	if !strings.Contains(err.Error(), "unknown family") {
		t.Errorf("error %q must mention 'unknown family' to help operators diagnose", err)
	}
}

// TestLoad_VrfBindingUnknownDirectionRejected pins that direction "inbound"
// (a common typo for "import") fails Load.
func TestLoad_VrfBindingUnknownDirectionRejected(t *testing.T) {
	const y = `
bgp:
  vrf_bindings:
    - vrf_name: vrf1
      families:
        vpnv4:
          route_targets:
            - rt: "65000:200"
              direction: inbound
`
	_, err := Load(y)
	if err == nil {
		t.Fatal("Load should reject an unknown direction string")
	}
	if !strings.Contains(err.Error(), "unknown direction") {
		t.Errorf("error %q must mention 'unknown direction' to help operators diagnose", err)
	}
}

// Mixing the legacy import_rts/export_rts lists with the new families map in
// the same binding must fail Load: runtime Normalize treats Families as the
// source of truth so the legacy side would be silently ignored otherwise.
func TestLoad_VrfBindingFamiliesAndLegacyMutexed(t *testing.T) {
	const y = `
bgp:
  vrf_bindings:
    - vrf_name: vrf1
      import_rts: ["65000:1"]
      families:
        vpnv4:
          route_targets:
            - rt: "65000:2"
              direction: import
`
	_, err := Load(y)
	if err == nil {
		t.Fatal("Load must reject a binding that mixes legacy and families forms")
	}
	if !strings.Contains(err.Error(), "families and import_rts/export_rts") {
		t.Errorf("error %q must call out the mutex (legacy vs families) so the operator can fix it", err)
	}
}

// TestLoad_VrfBindingBdIdTombstone pins that a config still setting the
// removed bgp.vrf_bindings[].bd_id fails at Load with a pointer to the
// bridge facet, instead of the lenient yaml decode silently dropping the
// key and leaving EVPN routes uninstallable with no hint at the cause.
func TestLoad_VrfBindingBdIdTombstone(t *testing.T) {
	const y = `
bgp:
  vrf_bindings:
    - vrf_name: evi-100
      bd_id: 100
`
	_, err := Load(y)
	if err == nil {
		t.Fatal("Load with bgp.vrf_bindings[].bd_id must fail")
	}
	if !strings.Contains(err.Error(), "vrfs.entries[].bridge") {
		t.Errorf("error should point at the bridge facet, got: %v", err)
	}
}

func TestLoad_VrfBindingOpaqueFamily(t *testing.T) {
	const okYAML = `
bgp:
  global:
    local_asn: 65100
    opaque_families:
      - name: slice_session_v4
        afi: 1
        safi: 220
        header_before_len: 1
        length_field_len: 1
        key_bytes: 15
        has_rd: true
        rd_offset: 2
  vrf_bindings:
    - vrf_name: vrf-cust
      rd: "65100:100"
      families:
        vpnv4:
          route_targets:
            - rt: "65000:200"
              direction: both
        slice_session_v4:
          route_targets:
            - rt: "65000:200"
              direction: both
`
	if _, err := Load(okYAML); err != nil {
		t.Fatalf("Load with declared opaque family in vrf_bindings failed: %v", err)
	}

	const badYAML = `
bgp:
  vrf_bindings:
    - vrf_name: vrf-cust
      rd: "65100:100"
      families:
        undeclared_opaque:
          route_targets:
            - rt: "65000:200"
              direction: both
`
	if _, err := Load(badYAML); err == nil {
		t.Fatal("Load must reject undeclared opaque family in vrf_bindings")
	}

	const nonRDYAML = `
bgp:
  global:
    local_asn: 65100
    opaque_families:
      - name: nonrd_opaque
        afi: 1
        safi: 225
        fixed_len: 8
        key_bytes: 4
        has_rd: false
  vrf_bindings:
    - vrf_name: vrf-cust
      rd: "65100:100"
      families:
        nonrd_opaque:
          route_targets:
            - rt: "65000:200"
              direction: both
`
	if _, err := Load(nonRDYAML); err == nil {
		t.Fatal("Load must reject non-RD opaque family in vrf_bindings")
	}
}

// endpoint_behavior is taken only from an integer the file states, however
// the YAML gets it there. A binding without the key is the built-in
// behavior (0), and anything else that is present but is not an integer in
// range is refused rather than read as 0 or as another codepoint.
func TestLoad_VrfBindingEndpointBehaviorForms(t *testing.T) {
	const (
		noValue    = "endpoint_behavior has no value"
		notInteger = "want an integer codepoint"
		outOfRange = "must be 0 (built-in End.DT4/End.DT6) or a plugin's codepoint"
	)
	// Anchors the cases refer to.
	const anchors = "x-anchors:\n" +
		"  none: &none null\n" +
		"  code: &code 0x8001\n" +
		"  claimed: &claimed {endpoint_behavior: 0x8001}\n" +
		"  builtin: &builtin {endpoint_behavior: 0}\n" +
		"  nullbinding: &nullbinding {vrf_name: tenant-a, rd: \"65000:100\", endpoint_behavior: null}\n" +
		"  nulllist: &nulllist [{vrf_name: tenant-a, rd: \"65000:100\", endpoint_behavior: ~}]\n"
	// binding is one binding with extra lines (indented six spaces).
	binding := func(lines string) string {
		return anchors + "bgp:\n  vrf_bindings:\n    - vrf_name: tenant-a\n      rd: \"65000:100\"\n" + lines
	}
	value := func(v string) string { return binding("      endpoint_behavior: " + v + "\n") }
	cases := []struct {
		name    string
		doc     string
		want    EndpointBehaviorCode
		wantErr string // substring; empty means it loads with want
	}{
		{name: "omitted", doc: binding("")},
		{name: "zero", doc: value("0")},
		{name: "minus zero", doc: value("-0")},
		{name: "decimal", doc: value("32770"), want: 0x8002},
		{name: "hex", doc: value("0x8001"), want: 0x8001},
		{name: "hex upper bound", doc: value("0xFFFE"), want: 0xFFFE},
		{name: "hex lower bound", doc: value("0x8000"), want: 0x8000},
		{name: "octal 0o", doc: value("0o100001"), want: 0x8001},
		{name: "octal leading zero", doc: value("0100001"), want: 0x8001},
		{name: "binary", doc: value("0b1000000000000001"), want: 0x8001},
		{name: "underscore", doc: value("0x8_001"), want: 0x8001},
		{name: "plus", doc: value("+32769"), want: 0x8001},
		{name: "int tag on a quoted hex", doc: value(`!!int "0x8001"`), want: 0x8001},
		{name: "integer alias", doc: value("*code"), want: 0x8001},
		{name: "merged", doc: binding("      <<: *claimed\n"), want: 0x8001},
		{name: "merge list, first map wins", doc: binding("      <<: [*builtin, *claimed]\n")},
		{name: "explicit zero over a merge", doc: binding("      <<: *claimed\n      endpoint_behavior: 0\n")},
		{name: "explicit code over a merge", doc: binding("      <<: *builtin\n      endpoint_behavior: 0x8002\n"), want: 0x8002},
		{name: "flow mapping", doc: anchors + "bgp:\n  vrf_bindings: [{vrf_name: tenant-a, rd: \"65000:100\", endpoint_behavior: 0x8001}]\n", want: 0x8001},
		{name: "null-tagged binding with a code", doc: anchors + "bgp:\n  vrf_bindings:\n    - !!null {vrf_name: tenant-a, rd: \"65000:100\", endpoint_behavior: 0x8001}\n", want: 0x8001},
		{name: "null-tagged binding without the key", doc: anchors + "bgp:\n  vrf_bindings:\n    - !!null {vrf_name: tenant-a, rd: \"65000:100\"}\n"},

		{name: "null", doc: value("null"), wantErr: noValue},
		{name: "tilde", doc: value("~"), wantErr: noValue},
		{name: "empty", doc: binding("      endpoint_behavior:\n"), wantErr: noValue},
		{name: "null tag", doc: value("!!null"), wantErr: noValue},
		{name: "alias to null", doc: value("*none"), wantErr: noValue},
		{name: "null over a merge", doc: binding("      <<: *claimed\n      endpoint_behavior: null\n"), wantErr: noValue},
		{name: "null over a merge list", doc: binding("      <<: [*claimed]\n      endpoint_behavior: ~\n"), wantErr: noValue},
		{name: "null merged through an alias", doc: binding("      <<: {endpoint_behavior: *none}\n"), wantErr: noValue},
		{name: "binding is an alias", doc: anchors + "bgp:\n  vrf_bindings:\n    - *nullbinding\n", wantErr: noValue},
		{name: "binding list is an alias", doc: anchors + "bgp:\n  vrf_bindings: *nulllist\n", wantErr: noValue},
		{name: "null-tagged binding with a null", doc: anchors + "bgp:\n  vrf_bindings:\n    - !!null {vrf_name: tenant-a, rd: \"65000:100\", endpoint_behavior: null}\n", wantErr: noValue},

		{name: "quoted hex", doc: value(`"0x8001"`), wantErr: notInteger},
		{name: "empty string", doc: value(`""`), wantErr: notInteger},
		{name: "str tag", doc: value("!!str 32769"), wantErr: notInteger},
		{name: "float tag", doc: value("!!float 32769"), wantErr: notInteger},
		{name: "custom tag", doc: value("!foo 0x8001"), wantErr: notInteger},
		{name: "fraction", doc: value("0.5"), wantErr: notInteger},
		{name: "fraction in range", doc: value("32768.5"), wantErr: notInteger},
		{name: "exponent", doc: value("3.2768e4"), wantErr: notInteger},
		{name: "bool", doc: value("true"), wantErr: notInteger},
		{name: "sequence", doc: value("[1]"), wantErr: notInteger},
		{name: "mapping", doc: value("{a: 1}"), wantErr: notInteger},
		{name: "negative", doc: value("-1"), wantErr: "endpoint_behavior"},
		{name: "too large for 32 bits", doc: value("0x100000000"), wantErr: "endpoint_behavior"},

		{name: "assigned codepoint", doc: value("1"), wantErr: outOfRange},
		{name: "End.DT4", doc: value("0x0013"), wantErr: outOfRange},
		{name: "below the range", doc: value("0x7FFF"), wantErr: outOfRange},
		{name: "opaque", doc: value("0xFFFF"), wantErr: outOfRange},
		{name: "above 16 bits", doc: value("0x10000"), wantErr: outOfRange},

		{name: "unknown key with a sequence as a map key", doc: binding("      x-costs: { [edge, core]: 10 }\n"), wantErr: "unknown key bgp.vrf_bindings[0].x-costs"},

		{name: "duplicate key", doc: binding("      endpoint_behavior: null\n      endpoint_behavior: 0x8001\n"), wantErr: "already defined"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := Load(tc.doc)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("Load = %v, want an error containing %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if len(cfg.BGP.VrfBindings) != 1 {
				t.Fatalf("%d bindings, want 1", len(cfg.BGP.VrfBindings))
			}
			if got := cfg.BGP.VrfBindings[0].EndpointBehavior; got != tc.want {
				t.Fatalf("EndpointBehavior = %#x, want %#x", got, tc.want)
			}
		})
	}
}

func TestValidatePeersAndAuth_DuplicateTrimmedKeychainName(t *testing.T) {
	cfg := BGPConfig{
		TcpAoKeychains: []BGPTcpAoKeychainConfig{
			{
				Name: "kc-core",
				Keys: []BGPTcpAoKeyConfig{{SendID: 1, ReceiveID: 1, Algorithm: "hmac-sha-1-96", MasterKeyRef: "env:K1"}},
			},
			{
				Name: " kc-core ",
				Keys: []BGPTcpAoKeyConfig{{SendID: 2, ReceiveID: 2, Algorithm: "hmac-sha-1-96", MasterKeyRef: "env:K2"}},
			},
		},
	}
	if err := cfg.ValidatePeersAndAuth(); err == nil || !strings.Contains(err.Error(), "duplicate keychain") {
		t.Fatalf("ValidatePeersAndAuth = %v, want duplicate keychain error", err)
	}
	for _, bad := range []string{"::ffff:0.0.0.0", "::ffff:224.0.0.1"} {
		if err := (&BGPPeerConfig{Neighbor: bad}).Validate(); err == nil {
			t.Fatalf("BGPPeerConfig(%s).Validate() = nil, want error", bad)
		}
	}
}

func TestEVPNDFWaitConfig(t *testing.T) {
	if err := (&Config{}).Validate(); err != nil {
		t.Fatalf("zero-value configuration: %v", err)
	}
	cfg, err := Load("bgp: {}")
	if err != nil || cfg.BGP.Global.EVPNDFWait != 3*time.Second {
		t.Fatalf("default DF wait: cfg=%v err=%v", cfg, err)
	}
	const prefix = "bgp:\n  global:\n    evpn_df_wait: "
	for value, want := range map[string]time.Duration{"200ms": 200 * time.Millisecond, "1ms": time.Millisecond, "3s": 3 * time.Second} {
		cfg, err := Load(prefix + value)
		if err != nil {
			t.Fatal(err)
		}
		if got := cfg.BGP.Global.EVPNDFWait; got != want {
			t.Errorf("wait %s did not load as %s", value, want)
		}
	}
	for _, bad := range []string{"0s", "-1s", "200", "never"} {
		if _, err := Load(prefix + bad); err == nil {
			t.Errorf("accepted evpn_df_wait %q", bad)
		}
	}
}
