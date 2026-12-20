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

// TestLoadRefusesFractionsForIntegers checks that a fraction given to an
// integer field stops Load rather than being cut to a value the range checks
// then accept.
func TestLoadRefusesFractionsForIntegers(t *testing.T) {
	checkLoad(t, []loadCase{
		{name: "whole float", doc: "bgp:\n  peers:\n    - hold_time_sec: 1e3\n"},
		{name: "number for a string", doc: "bgp:\n  peers:\n    - neighbor: 1.5\n"},
		{name: "fraction below one", doc: "bgp:\n  peers:\n    - hold_time_sec: 0.5\n",
			wantErr: []string{"line 3: bgp.peers[0].hold_time_sec: 0.5 is not an integer"}},
		{name: "fraction above the range", doc: "bgp:\n  peers:\n    - hold_time_sec: 65535.5\n",
			wantErr: []string{"hold_time_sec: 65535.5 is not an integer"}},
		{name: "fraction for keepalive", doc: "bgp:\n  peers:\n    - {hold_time_sec: 9, keepalive_sec: 0.5}\n",
			wantErr: []string{"keepalive_sec: 0.5 is not an integer"}},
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
