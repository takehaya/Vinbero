package main

import (
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/takehaya/vinbero/pkg/config"
	"github.com/takehaya/vinbero/pkg/locator"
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

// The YAML that configuration.md gives a node that needs more than the LIB
// band, in both languages, loads into a range that still starts at 0xE000: a
// documented example that wrote only function_auto_end would read as 16 and
// hand out functions that equal node C-SIDs.
func TestConfigToLocator_DocumentedWiderRange(t *testing.T) {
	for _, doc := range []string{"../../docs/design/en/configuration.md", "../../docs/design/ja/configuration.md"} {
		y := documentedWiderRangeYAML(t, doc)
		cfg, err := config.Load(y)
		if err != nil {
			t.Fatalf("%s: Load: %v", doc, err)
		}
		if len(cfg.BGP.Locators) != 1 {
			t.Fatalf("%s: %d locators, want 1", doc, len(cfg.BGP.Locators))
		}
		loc, err := configToLocator(cfg.BGP.Locators[0])
		if err != nil {
			t.Fatalf("%s: configToLocator: %v", doc, err)
		}
		m := locator.NewManager()
		if err := m.Add(loc); err != nil {
			t.Fatalf("%s: Add: %v", doc, err)
		}
		sid, _, err := m.AllocateSID(loc.Name, nil)
		if err != nil {
			t.Fatalf("%s: AllocateSID: %v", doc, err)
		}
		if want := netip.MustParseAddr("fc00:0:b002:e000::"); sid != want {
			t.Errorf("%s: first automatic SID %s (range %#x-%#x), want %s",
				doc, sid, loc.FunctionAutoStart, loc.FunctionAutoEnd, want)
		}
		if loc.FunctionAutoEnd != 0xfffe {
			t.Errorf("%s: range ends at %#x, want 0xfffe", doc, loc.FunctionAutoEnd)
		}
	}
}

// documentedWiderRangeYAML returns the one yaml block of doc that writes
// function_auto_end.
func documentedWiderRangeYAML(t *testing.T, doc string) string {
	t.Helper()
	b, err := os.ReadFile(doc)
	if err != nil {
		t.Fatal(err)
	}
	var found []string
	for _, block := range strings.Split(string(b), "```yaml\n")[1:] {
		body, _, ok := strings.Cut(block, "```")
		if ok && strings.Contains(body, "function_auto_end:") {
			found = append(found, body)
		}
	}
	if len(found) != 1 {
		t.Fatalf("%s: %d yaml blocks write function_auto_end, want 1", doc, len(found))
	}
	return found[0]
}
