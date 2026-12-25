package main

import (
	"testing"

	"github.com/takehaya/vinbero/pkg/config"
	"github.com/takehaya/vinbero/pkg/netresource"
)

// The automatic range of a config locator: the default of its behavior when
// neither bound is written, no automatic allocation for 0 and 0, and what is
// written otherwise, a bound unwritten or written as 0 taking 16 or 65534 as
// in earlier versions.
func TestConfigToLocator_FunctionAutoRange(t *testing.T) {
	const y = `
bgp:
  locators:
    - {name: U16, prefix: "fc00:0:b002::/48", block_len: 32, node_len: 16, function_len: 16, behavior: usid}
    - {name: U32, prefix: "fc00:0:b002:1::/64", block_len: 32, node_len: 32, function_len: 32, behavior: usid}
    - {name: C, prefix: "fd00:1:1::/48", block_len: 32, node_len: 16, function_len: 16, argument_len: 64}
    - {name: R, prefix: "fd00:2::/48", block_len: 32, node_len: 16, function_len: 16, behavior: replace_csid}
    - {name: EXPLICIT, prefix: "fc00:0:b003::/48", block_len: 32, node_len: 16, function_len: 16, behavior: usid,
       function_auto_start: 16, function_auto_end: 65534}
    - {name: START, prefix: "fc00:0:b004::/48", block_len: 32, node_len: 16, function_len: 16, behavior: usid,
       function_auto_start: 0xfe00}
    - {name: END, prefix: "fc00:0:b005::/48", block_len: 32, node_len: 16, function_len: 16, behavior: usid,
       function_auto_end: 0x100}
    - {name: MANUAL, prefix: "fd00:3::/48", block_len: 32, node_len: 16, function_len: 16, argument_len: 64,
       function_auto_start: 0, function_auto_end: 0}
    - {name: END0, prefix: "fd00:4::/48", block_len: 32, node_len: 16, function_len: 16, argument_len: 64,
       function_auto_end: 0}
    - {name: START0, prefix: "fd00:5::/48", block_len: 32, node_len: 16, function_len: 16, argument_len: 64,
       function_auto_start: 0, function_auto_end: 0x1000}
`
	cfg, err := config.Load(y)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	want := map[string][2]uint32{
		"U16":      {0xe000, 0xfdff},
		"U32":      {0xe0000000, 0xfdffffff},
		"C":        {0x10, 0xfffe},
		"R":        {0x10, 0xfffe},
		"EXPLICIT": {0x10, 0xfffe},
		"START":    {0xfe00, 0xfffe},
		"END":      {0x10, 0x100},
		"MANUAL":   {0, 0},
		// A 0 written for one bound reads as it did in earlier versions.
		"END0":   {0x10, 0xfffe},
		"START0": {0x10, 0x1000},
	}
	for _, lc := range cfg.BGP.Locators {
		loc, err := configToLocator(lc)
		if err != nil {
			t.Fatalf("%s: %v", lc.Name, err)
		}
		if err := loc.Validate(); err != nil {
			t.Errorf("%s: %v", lc.Name, err)
		}
		w := want[lc.Name]
		if loc.FunctionAutoStart != w[0] || loc.FunctionAutoEnd != w[1] {
			t.Errorf("%s: range %#x-%#x, want %#x-%#x", lc.Name, loc.FunctionAutoStart, loc.FunctionAutoEnd, w[0], w[1])
		}
	}
}

// A locator created over the API and saved keeps the range it was saved
// with, an earlier version's 0 and 0 or 16-65534 included: the default of
// the behavior applies only to a create that sets neither bound.
func TestRecordToLocator_KeepsTheSavedRange(t *testing.T) {
	for _, r := range [][2]uint32{{0, 0}, {0x10, 0xfffe}} {
		loc, err := recordToLocator(netresource.ManagedLocator{Name: "U", Prefix: "fc00:0:b002::/48", BlockLen: 32,
			NodeLen: 16, FunctionLen: 16, Behavior: "usid", FunctionAutoStart: r[0], FunctionAutoEnd: r[1]})
		if err != nil {
			t.Fatal(err)
		}
		if loc.FunctionAutoStart != r[0] || loc.FunctionAutoEnd != r[1] {
			t.Errorf("saved %#x-%#x restored as %#x-%#x", r[0], r[1], loc.FunctionAutoStart, loc.FunctionAutoEnd)
		}
	}
}
