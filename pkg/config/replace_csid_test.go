package config

import "testing"

func TestLoadLocatorBehavior_ReplaceCSID(t *testing.T) {
	for _, behavior := range []string{"replace_csid", "replace-csid"} {
		doc := "bgp:\n  locators:\n    - name: LOC-REP\n      prefix: \"fd00:aabb:ccdd:1111::/64\"\n      block_len: 48\n      node_len: 16\n      function_len: 16\n      behavior: " + behavior + "\n"
		cfg, err := Load(doc)
		if err != nil {
			t.Fatalf("Load(behavior=%q): %v", behavior, err)
		}
		if len(cfg.BGP.Locators) != 1 || cfg.BGP.Locators[0].Behavior != behavior {
			t.Fatalf("loaded locator = %+v", cfg.BGP.Locators)
		}
	}
	if _, err := Load("bgp:\n  locators:\n    - name: BAD\n      behavior: bogus\n"); err == nil {
		t.Fatal("Load(behavior=bogus) succeeded, want error")
	}
}
