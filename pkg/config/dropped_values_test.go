package config

import (
	"runtime"
	"strings"
	"testing"
)

// loadCase is a document and the substrings of the error Load gives for it;
// none means it loads. wantCount, when set, is the number of problems the
// error names.
type loadCase struct {
	name      string
	doc       string
	wantErr   []string
	wantCount int
}

func checkLoad(t *testing.T, cases []loadCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load(tc.doc)
			if len(tc.wantErr) == 0 {
				if err != nil {
					t.Fatalf("Load: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("Load = nil, want an error containing %q", tc.wantErr)
			}
			for _, want := range tc.wantErr {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("Load = %v, want an error containing %q", err, want)
				}
			}
			if got := strings.Count(err.Error(), "\n  "); tc.wantCount > 0 && got != tc.wantCount {
				t.Errorf("Load = %v, want %d problems, not %d", err, tc.wantCount, got)
			}
		})
	}
}

// TestLoadRefusesEmptyListItems checks that a list item without a value
// stops Load: the decoder leaves it out of the list and moves up the ones
// after it.
func TestLoadRefusesEmptyListItems(t *testing.T) {
	checkLoad(t, []loadCase{
		{name: "empty list", doc: "internal:\n  devices: []\n"},
		{name: "list without a value", doc: "bgp:\n  vrf_bindings:\n"},
		{name: "null binding", doc: "bgp:\n  vrf_bindings: [null, {vrf_name: a}]\n",
			wantErr: []string{"line 2: bgp.vrf_bindings[0] has no value"}},
		{name: "bare dash among bindings", doc: "bgp:\n  vrf_bindings:\n    - vrf_name: a\n    -\n",
			wantErr: []string{"bgp.vrf_bindings[1] has no value"}},
		{name: "null device", doc: "internal:\n  devices: [eth0, ~]\n",
			wantErr: []string{"line 2: internal.devices[1] has no value"}},
		{name: "alias to null", doc: "x-p: &p ~\nbgp:\n  peers: [*p]\n",
			wantErr: []string{"line 3: bgp.peers[0] has no value"}},
	})
}

// TestLoadNamesAtMostMaxReported checks that the error names the first
// maxReported problems and counts the rest, so a file with many of them,
// each under a long path, does not build an error far larger than itself.
func TestLoadNamesAtMostMaxReported(t *testing.T) {
	name := strings.Repeat("a", 4096)
	doc := "bgp:\n  global:\n    opaque_families:\n      - {name: &af " + name +
		", afi: 1, safi: 220, fixed_len: 16, has_rd: true}\n  vrf_bindings:\n    - vrf_name: a\n      families:\n        *af : {route_targets: [" +
		strings.TrimSuffix(strings.Repeat("~, ", 256), ", ") + "]}\n"
	_, err := Load(doc)
	if err == nil {
		t.Fatal("Load = nil, want an error")
	}
	msg := err.Error()
	if got := strings.Count(msg, "has no value"); got != maxReported {
		t.Errorf("Load names %d items, want %d", got, maxReported)
	}
	if want := "route_targets[19] has no value\n  and 236 more"; !strings.Contains(msg, want) {
		t.Errorf("Load = %.200q..., want it to end with %q", msg, want)
	}
	if limit := (maxReported + 1) * (len(name) + 100); len(msg) > limit {
		t.Errorf("error is %d bytes, want at most %d", len(msg), limit)
	}
}

// TestLoadCheckDoesNotCopyPaths checks that the check writes out a path
// only for an error it names: a long family name over many list items, or
// over many problems beyond maxReported, must not be copied once per item.
func TestLoadCheckDoesNotCopyPaths(t *testing.T) {
	allocated := func(name, value, wantErr string) uint64 {
		doc := "bgp:\n  global:\n    opaque_families:\n      - {name: &af " + name +
			", afi: 1, safi: 220, fixed_len: 16, has_rd: true}\n  vrf_bindings:\n    - vrf_name: a\n      families:\n        *af : " + value + "\n"
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		_, err := Load(doc)
		runtime.ReadMemStats(&after)
		if wantErr == "" && err != nil {
			t.Fatalf("Load: %v", err)
		}
		if wantErr != "" && (err == nil || !strings.Contains(err.Error(), wantErr)) {
			t.Fatalf("Load = %v, want an error containing %q", err, wantErr)
		}
		return after.TotalAlloc - before.TotalAlloc
	}
	list := func(item string) string {
		return strings.TrimSuffix(strings.Repeat(item+", ", 1024), ", ")
	}
	for _, tc := range []struct{ name, value, wantErr string }{
		{name: "route targets", value: "{route_targets: [" + list(`{rt: "65000:1"}`) + "]}"},
		{name: "merges of nothing", value: "{<<: [" + list("~") + "]}", wantErr: "and 1004 more"},
		{name: "keys that are not strings", value: "{" + list("[k]: 1") + "}", wantErr: "and 1004 more"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			name := strings.Repeat("a", 16384)
			short := allocated("a", tc.value, tc.wantErr)
			long := allocated(name, tc.value, tc.wantErr)
			// Less than half a copy of the name per item: the errors
			// named hold it, but the 1024 items must not.
			if limit := uint64(len(name)) * 1024 / 2; long > short+limit {
				t.Errorf("Load allocated %d bytes with a %d byte family name, %d with a 1 byte one", long, len(name), short)
			}
		})
	}
}

// TestLoadRefusesFractionsForIntegers checks that a fraction given to an
// integer field stops Load rather than being cut to a value the range checks
// then accept.
func TestLoadRefusesFractionsForIntegers(t *testing.T) {
	checkLoad(t, []loadCase{
		{name: "number for a string", doc: "bgp:\n  peers:\n    - neighbor: 1.5\n"},
		{name: "fraction below one", doc: "bgp:\n  peers:\n    - hold_time_sec: 0.5\n",
			wantErr: []string{"line 3: bgp.peers[0].hold_time_sec: 0.5 is not an integer it can hold"}},
		{name: "fraction above the range", doc: "bgp:\n  peers:\n    - hold_time_sec: 65535.5\n",
			wantErr: []string{"hold_time_sec: 65535.5 is not an integer it can hold"}},
		{name: "float that wraps", doc: "settings:\n  cplane_plugins:\n    quotas: {max_headend_entries: 9223372036854775807.5}\n",
			wantErr: []string{"max_headend_entries: 9223372036854775807.5 is not an integer it can hold"}},
		{name: "fraction a merge brings in but the peer overrides", doc: "x-p: &p {hold_time_sec: 0.5}\nbgp:\n  peers:\n    - {<<: *p, hold_time_sec: 90}\n"},
		{name: "fraction one of two peers overrides", doc: "x-p: &p {hold_time_sec: 0.5}\nbgp:\n  peers:\n    - {<<: *p, hold_time_sec: 90}\n    - {<<: *p}\n",
			wantErr: []string{"line 1: bgp.peers[1].hold_time_sec: 0.5"}},
		{name: "fraction in a list of merges that an earlier one overrides", doc: "bgp:\n  peers:\n    - <<: [{hold_time_sec: 9}, {hold_time_sec: 9.5}]\n"},
		{name: "fraction in the second of a list of merges", doc: "bgp:\n  peers:\n    - <<: [{peer_asn: 65001}, {hold_time_sec: 9.5}]\n",
			wantErr: []string{"line 3: bgp.peers[0].hold_time_sec: 9.5"}},
		{name: "smallest int64 as a float", doc: "settings:\n  cplane_plugins:\n    limits: {call_timeout_ms: -9223372036854775808.0}\n"},
		{name: "integer below the smallest int64", doc: "settings:\n  cplane_plugins:\n    limits: {call_timeout_ms: -9223372036854775809}\n",
			wantErr: []string{"line 3: settings.cplane_plugins.limits.call_timeout_ms: -9223372036854775809 is not an integer it can hold"}},
		{name: "float just beyond int64", doc: "settings:\n  cplane_plugins:\n    limits: {call_timeout_ms: 9223372036854775808.0}\n",
			wantErr: []string{"line 3: settings.cplane_plugins.limits.call_timeout_ms: 9223372036854775808.0 is not an integer it can hold"}},
		{name: "one fraction for a string and two integers", doc: "x-n: &n 9.5\ninternal: {devices: [*n]}\nsettings: {fdb_aging_seconds: *n}\nbgp: {peers: [{hold_time_sec: *n}]}\n",
			wantErr: []string{"line 1: settings.fdb_aging_seconds: 9.5 is not an integer it can hold"}, wantCount: 1},
		{name: "integer a float rounds", doc: "settings:\n  cplane_plugins:\n    limits: {call_timeout_ms: 9007199254740993.0}\n",
			wantErr: []string{"call_timeout_ms: 9007199254740993.0 is not an integer it can hold"}},
		{name: "whole float with underscores", doc: "settings:\n  cplane_plugins:\n    limits: {call_timeout_ms: 1_000.0}\n"},
		{name: "negative infinity", doc: "settings:\n  cplane_plugins:\n    limits: {call_timeout_ms: -.inf}\n",
			wantErr: []string{"call_timeout_ms: -.inf is not an integer it can hold"}},
		{name: "negative float for an unsigned field", doc: "bgp:\n  peers:\n    - hold_time_sec: -9.0\n",
			wantErr: []string{"hold_time_sec: -9.0 is not an integer it can hold"}},
		{name: "fraction float64 cannot hold", doc: "bgp:\n  peers:\n    - hold_time_sec: 1e-400\n",
			wantErr: []string{"hold_time_sec: 1e-400 is not an integer it can hold"}},
		{name: "fraction too small for float64 to read exactly", doc: "settings: {fdb_aging_seconds: 1e-1000001}\n",
			wantErr: []string{"line 1: settings.fdb_aging_seconds: 1e-1000001 is not an integer it can hold"}},
		{name: "octal with a float tag", doc: "settings: {fdb_aging_seconds: !!float 010}\n"},
		{name: "float beyond a uint8 that many merge", doc: "x-l: &l {block_len: 256.0}\nbgp:\n  locators: [{<<: *l}, {<<: *l}]\n",
			wantErr: []string{"line 1: bgp.locators[0].block_len: 256.0 is not an integer it can hold"}},
		{name: "largest uint8 as a float", doc: "bgp:\n  locators: [{block_len: 255.0}]\n"},
		{name: "smallest int32 as a float", doc: "bgp:\n  global: {listen_port: -2147483648.0}\n"},
		{name: "float below an int32", doc: "bgp:\n  global: {listen_port: -2147483649.0}\n",
			wantErr: []string{"line 2: bgp.global.listen_port: -2147483649.0 is not an integer it can hold"}},
		{name: "fraction for keepalive", doc: "bgp:\n  peers:\n    - {hold_time_sec: 9, keepalive_sec: 0.5}\n",
			wantErr: []string{"keepalive_sec: 0.5 is not an integer it can hold"}},
	})
}

// TestLoadRefusesFurtherDocuments checks that content after the first YAML
// document stops Load, which would not read it.
func TestLoadRefusesFurtherDocuments(t *testing.T) {
	checkLoad(t, []loadCase{
		{name: "one document between markers", doc: "---\nvrfs: {default_deny: true}\n---\n"},
		{name: "second document", doc: "internal: {devices: [eth0]}\n---\nvrfs: {default_deny: true}\n",
			wantErr: []string{"line 3: the file holds another YAML document"}},
		{name: "content after an empty document", doc: "---\n---\nvrfs: {default_deny: true}\n",
			wantErr: []string{"line 3: the file holds another YAML document"}},
		{name: "third document", doc: "internal: {}\n---\n---\nvrfs: {}\n",
			wantErr: []string{"line 4: the file holds another YAML document"}},
	})
}

// TestLoadKeepsWholeFloats checks that an integer written as a float loads
// with its value.
func TestLoadKeepsWholeFloats(t *testing.T) {
	cfg, err := Load("bgp:\n  peers:\n    - hold_time_sec: 1e3\n")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := cfg.BGP.Peers[0].HoldTimeSec; got != 1000 {
		t.Errorf("hold_time_sec = %d, want 1000", got)
	}
}

// TestLoadKeepsTheWinningMergedValue checks that a fraction a merge brings
// in but loses to another value leaves that value in place.
func TestLoadKeepsTheWinningMergedValue(t *testing.T) {
	for _, tc := range []struct {
		name, doc     string
		hold, keepals uint32
	}{
		{name: "overridden by the mapping", doc: "x-p: &p {hold_time_sec: 0.5}\nbgp:\n  peers:\n    - {<<: *p, hold_time_sec: 12}\n", hold: 12, keepals: 4},
		{name: "overridden by an earlier merge", doc: "bgp:\n  peers:\n    - <<: [{hold_time_sec: 9}, {hold_time_sec: 12.5}]\n", hold: 9, keepals: 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := Load(tc.doc)
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if p := cfg.BGP.Peers[0]; p.HoldTimeSec != tc.hold || p.KeepaliveSec != tc.keepals {
				t.Fatalf("hold_time_sec %d keepalive_sec %d, want %d and %d", p.HoldTimeSec, p.KeepaliveSec, tc.hold, tc.keepals)
			}
		})
	}
}

// TestLoadReadsSignedPrefixedFloats checks that a float written as a binary
// or octal integer with a sign after the prefix, which YAML reads, loads with
// its value, and is refused where the field cannot hold it.
func TestLoadReadsSignedPrefixedFloats(t *testing.T) {
	for _, tc := range []struct {
		doc  string
		want int
	}{
		{doc: "settings: {fdb_aging_seconds: !!float 0o+10}\n", want: 8},
		{doc: "settings: {fdb_aging_seconds: !!float 0b+100}\n", want: 4},
		{doc: "settings: {fdb_aging_seconds: !!float -0o10}\n", want: -8},
	} {
		cfg, err := Load(tc.doc)
		if err != nil {
			t.Fatalf("Load(%q): %v", tc.doc, err)
		}
		if got := cfg.Setting.FdbAgingSeconds; got != tc.want {
			t.Errorf("Load(%q): fdb_aging_seconds = %d, want %d", tc.doc, got, tc.want)
		}
	}
	_, err := Load("bgp:\n  peers:\n    - hold_time_sec: !!float 0o-10\n")
	if want := "line 3: bgp.peers[0].hold_time_sec: 0o-10 is not an integer it can hold"; err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("Load = %v, want an error containing %q", err, want)
	}
}

// TestLoadRefusesAnUnderflowCheaply checks that a fraction whose exponent is
// too small for float64 is refused without building the exact number, which
// for 1e-1000000 takes megabytes and tens of milliseconds per value.
func TestLoadRefusesAnUnderflowCheaply(t *testing.T) {
	allocated := func(doc string) uint64 {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		_, err := Load(doc)
		runtime.ReadMemStats(&after)
		if want := "is not an integer it can hold"; err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("Load(%q) = %v, want an error containing %q", doc, err, want)
		}
		return after.TotalAlloc - before.TotalAlloc
	}
	small := allocated("bgp:\n  peers:\n    - hold_time_sec: 0.5\n")
	tiny := allocated("bgp:\n  peers:\n    - hold_time_sec: 1e-1000000\n")
	if tiny > small+64<<10 {
		t.Errorf("Load of 1e-1000000 allocated %d bytes, of 0.5 %d", tiny, small)
	}
}
