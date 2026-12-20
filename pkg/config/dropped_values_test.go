package config

import (
	"strings"
	"testing"
)

// loadCase is a document and the substrings of the error Load gives for it;
// none means it loads.
type loadCase struct {
	name    string
	doc     string
	wantErr []string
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
