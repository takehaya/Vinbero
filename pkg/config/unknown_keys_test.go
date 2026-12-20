package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestLoadRefusesUnknownKeys checks that a key no field takes stops Load
// with its name and line, at the top level, in each section, under vrfs
// (which decodes through its own UnmarshalYAML) and through a merge, and
// that a top-level x- key is left alone so it can hold anchors.
func TestLoadRefusesUnknownKeys(t *testing.T) {
	cases := []struct {
		name    string
		doc     string
		wantErr []string // substrings; none means it loads
	}{
		{name: "empty file", doc: ""},
		{name: "comments only", doc: "# nothing set\n"},
		{name: "known keys", doc: "internal:\n  devices: [eth0]\nvrfs:\n  default_deny: true\n  entries:\n    - name: a\n      acs: [{interface: eth1, vlan: 10}]\n"},
		{name: "top-level extension holding anchors", doc: "x-acs: &acs [{interface: eth1}]\nvrfs:\n  entries:\n    - name: a\n      acs: *acs\n"},

		{name: "misspelled default_deny", doc: "vrfs:\n  default_denny: true\n",
			wantErr: []string{"line 2: field default_denny not found"}},
		{name: "misspelled graceful restart switch", doc: "settings:\n  pin_maps: {enabled: true}\n  graceful_restart:\n    enable: true\n",
			wantErr: []string{"line 4: field enable not found in type config.GracefulRestartConfig"}},
		{name: "misspelled section", doc: "internal:\n  devices: [eth0]\nvrf:\n  default_deny: true\n",
			wantErr: []string{"line 3: field vrf not found in type config.Config"}},
		{name: "unknown key under a VRF's AC", doc: "vrfs:\n  entries:\n    - name: a\n      acs:\n        - interface: eth1\n          vlan_id: 10\n",
			wantErr: []string{"line 6: field vlan_id not found in type config.VRFACConfig"}},
		{name: "unknown key under a VRF's bridge", doc: "vrfs:\n  entries:\n    - name: a\n      bridge: {name: br0, bdid: 10}\n",
			wantErr: []string{"line 4: field bdid not found in type config.VRFBridgeConfig"}},
		{name: "unknown key merged into vrfs", doc: "vrfs:\n  <<: {default_denny: true}\n",
			wantErr: []string{"field default_denny not found"}},
		{name: "unknown key merged into the top level", doc: "<<: {vrf: {default_deny: true}}\n",
			wantErr: []string{"line 1: field vrf not found in type config.Config"}},
		{name: "extension below the top level", doc: "vrfs:\n  x-note: 1\n",
			wantErr: []string{"line 2: field x-note not found"}},
		{name: "unknown key under a peer", doc: "bgp:\n  peers:\n    - neighbor: 192.0.2.1\n      peer_as: 65001\n",
			wantErr: []string{"line 4: field peer_as not found in type config.BGPPeerConfig"}},
		{name: "unknown key under a binding family", doc: "bgp:\n  vrf_bindings:\n    - vrf_name: a\n      families:\n        vpnv4:\n          route_target: [{rt: \"65000:1\"}]\n",
			wantErr: []string{"line 6: field route_target not found in type config.FamilyConfig"}},
		{name: "field set by the daemon, not the file", doc: "internal:\n  bpf:\n    fiblookuptbidoff: true\n",
			wantErr: []string{"line 3: field fiblookuptbidoff not found"}},
		{name: "fields set by Load", doc: "original: x\nconfigpath: /etc/x.yml\n",
			wantErr: []string{"line 1: field original not found", "line 2: field configpath not found"}},
		{name: "every unknown key at once", doc: "vrf: {}\nsettings:\n  enable_stat: true\nvrfs:\n  default_denny: true\n",
			wantErr: []string{"line 1: field vrf not found", "line 3: field enable_stat not found", "line 5: field default_denny not found"}},
	}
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

// TestLoadFileNamesTheFile checks that a load error says which file it is in.
func TestLoadFileNamesTheFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vinbero.yml")
	if err := os.WriteFile(path, []byte("vrfs:\n  default_denny: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := LoadFile(path)
	if err == nil || !strings.HasPrefix(err.Error(), path+": ") || !strings.Contains(err.Error(), "line 2: field default_denny") {
		t.Fatalf("LoadFile = %v, want an error naming %s and the key's line", err, path)
	}
}
