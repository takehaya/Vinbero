package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestLoadRefusesUnknownKeys checks that a key no field takes stops Load
// with its path and line, at the top level, in each section, under vrfs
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
			wantErr: []string{"line 2: unknown key vrfs.default_denny"}},
		{name: "misspelled graceful restart switch", doc: "settings:\n  pin_maps: {enabled: true}\n  graceful_restart:\n    enable: true\n",
			wantErr: []string{"line 4: unknown key settings.graceful_restart.enable"}},
		{name: "misspelled section", doc: "internal:\n  devices: [eth0]\nvrf:\n  default_deny: true\n",
			wantErr: []string{"line 3: unknown key vrf"}},
		{name: "unknown key under a VRF's AC", doc: "vrfs:\n  entries:\n    - name: a\n      acs:\n        - interface: eth1\n          vlan_id: 10\n",
			wantErr: []string{"line 6: unknown key vrfs.entries[0].acs[0].vlan_id"}},
		{name: "unknown key under a VRF's bridge", doc: "vrfs:\n  entries:\n    - name: a\n      bridge: {name: br0, bdid: 10}\n",
			wantErr: []string{"line 4: unknown key vrfs.entries[0].bridge.bdid"}},
		{name: "unknown key merged into vrfs", doc: "vrfs:\n  <<: {default_denny: true}\n",
			wantErr: []string{"line 2: unknown key vrfs.default_denny"}},
		{name: "unknown key merged into the top level", doc: "internal: {}\n<<:\n  vrf: {default_deny: true}\n",
			wantErr: []string{"line 3: unknown key vrf"}},
		{name: "extension below the top level", doc: "vrfs:\n  x-note: 1\n",
			wantErr: []string{"line 2: unknown key vrfs.x-note"}},
		{name: "unknown key under a peer", doc: "bgp:\n  peers:\n    - neighbor: 192.0.2.1\n      peer_as: 65001\n",
			wantErr: []string{"line 4: unknown key bgp.peers[0].peer_as"}},
		{name: "unknown key under a binding family", doc: "bgp:\n  vrf_bindings:\n    - vrf_name: a\n      families:\n        vpnv4:\n          route_target: [{rt: \"65000:1\"}]\n",
			wantErr: []string{"line 6: unknown key bgp.vrf_bindings[0].families.vpnv4.route_target"}},
		{name: "field set by the daemon, not the file", doc: "internal:\n  bpf:\n    fiblookuptbidoff: true\n",
			wantErr: []string{"line 3: unknown key internal.bpf.fiblookuptbidoff"}},
		{name: "fields set by Load", doc: "original: x\nconfigpath: /etc/x.yml\n",
			wantErr: []string{"line 1: unknown key original", "line 2: unknown key configpath"}},
		{name: "unknown key in an anchor used under vrfs", doc: "x-v: &v\n  default_denny: true\nvrfs: *v\n",
			wantErr: []string{"line 2: unknown key vrfs.default_denny"}},
		{name: "quoted merge key", doc: "vrfs:\n  \"<<\": true\n",
			wantErr: []string{"line 2: unknown key vrfs.<<"}},
		{name: "quoted merge key in a merged mapping", doc: "vrfs:\n  <<: {\"<<\": true}\n",
			wantErr: []string{"line 2: key vrfs.<< is not read: the merge key at line 2 hides it"}},
		{name: "quoted merge key after a merge key", doc: "bgp:\n  vrf_bindings:\n    - vrf_name: a\n      families:\n        <<: {vpnv4: {}}\n        \"<<\": {}\n",
			wantErr: []string{"line 6: mapping key \"<<\" already defined at line 5"}},
		{name: "family named << through an alias after a merge key", doc: "bgp:\n  global:\n    opaque_families:\n      - {name: &af \"<<\", afi: 1, safi: 220, fixed_len: 16, has_rd: true}\n  vrf_bindings:\n    - vrf_name: a\n      families:\n        <<: {vpnv4: {}}\n        *af : {}\n"},
		{name: "family named << in a merged mapping", doc: "bgp:\n  vrf_bindings:\n    - vrf_name: a\n      families:\n        <<: {\"<<\": {route_targets: [{rt: \"65000:1\"}]}}\n",
			wantErr: []string{"line 5: key bgp.vrf_bindings[0].families.<< is not read: the merge key at line 5 hides it"}},
		{name: "null key", doc: "vrfs:\n  null: true\nbgp:\n  peers:\n    - ~: 3\n",
			wantErr: []string{"line 2: a key under vrfs is not a string", "line 5: a key under bgp.peers[0] is not a string"}},
		{name: "list as a key beside a merge", doc: "? [a]\n: 1\n<<: {settings: {enable_stats: true}}\n",
			wantErr: []string{"line 1: a key under the top level is not a string"}},
		{name: "empty key", doc: "\"\": true\n",
			wantErr: []string{"line 1: unknown key \"\""}},
		{name: "key that reads as a path", doc: "vrfs.default_deny: true\nvrfs:\n  \"a]\": 1\n",
			wantErr: []string{"line 1: unknown key \"vrfs.default_deny\"", "line 3: unknown key vrfs.\"a]\""}},
		{name: "key with a newline", doc: "vrfs: {\"default_deny\\n\": true}\n",
			wantErr: []string{"line 1: unknown key vrfs.\"default_deny\\n\""}},
		{name: "family given again through an alias", doc: "bgp:\n  vrf_bindings:\n    - vrf_name: a\n      families:\n        &af vpnv4: {route_targets: [{rt: \"65000:1\"}]}\n        *af : {}\n",
			wantErr: []string{"line 6: key bgp.vrf_bindings[0].families.vpnv4 is already defined at line 5"}},
		{name: "key given again in a merged mapping", doc: "x-v: &v\n  &k default_deny: false\n  *k : true\nvrfs: {<<: *v, default_deny: false}\n",
			wantErr: []string{"line 3: key vrfs.default_deny is already defined at line 2"}},
		{name: "number as a key that a merge would replace", doc: "bgp:\n  vrf_bindings:\n    - vrf_name: a\n      families:\n        <<: {220: {}}\n        220: {route_targets: [{rt: \"65000:2\"}]}\n",
			wantErr: []string{"line 6: key bgp.vrf_bindings[0].families.220 would be replaced by the merged one at line 5; write it as a quoted string without a tag"}},
		{name: "tagged number as a key that a merge would replace", doc: "bgp:\n  vrf_bindings:\n    - vrf_name: a\n      families:\n        !!int \"220\": {route_targets: [{rt: \"65000:1\"}]}\n        <<: {220: {}}\n",
			wantErr: []string{"line 5: key bgp.vrf_bindings[0].families.220 would be replaced by the merged one at line 6; write it as a quoted string without a tag"}},
		{name: "number as a key beside a merged null", doc: "bgp:\n  vrf_bindings:\n    - vrf_name: a\n      families:\n        220: {}\n        <<: [{220: null}, {220: {route_targets: [{rt: \"65000:2\"}]}}]\n",
			wantErr: []string{"unknown family \"220\""}},
		{name: "tagged string key beside a merge", doc: "vrfs:\n  <<: {default_deny: true}\n  !key \"default_deny\": false\n"},
		{name: "merge of a null", doc: "vrfs:\n  <<: [null]\n",
			wantErr: []string{"line 2: a merge under vrfs takes a mapping"}},
		{name: "merge of itself", doc: "vrfs: &v\n  default_denny: true\n  <<: *v\n",
			wantErr: []string{"line 2: unknown key vrfs.default_denny"}},
		{name: "every unknown key at once", doc: "vrf: {}\nsettings:\n  enable_stat: true\nvrfs:\n  default_denny: true\n",
			wantErr: []string{"line 1: unknown key vrf", "line 3: unknown key settings.enable_stat", "line 5: unknown key vrfs.default_denny"}},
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
	if err == nil || !strings.HasPrefix(err.Error(), path+": ") || !strings.Contains(err.Error(), "line 2: unknown key vrfs.default_denny") {
		t.Fatalf("LoadFile = %v, want an error naming %s and the key's line", err, path)
	}
}

// TestLoadReportsASharedKeyOnce checks that an unknown key many mappings
// merge in is named once, not once for each.
func TestLoadReportsASharedKeyOnce(t *testing.T) {
	_, err := Load("x-p: &p {a: 1}\nbgp:\n  peers: [{<<: *p}, {<<: *p}]\n")
	if err == nil || strings.Count(err.Error(), "unknown key") != 1 {
		t.Fatalf("Load = %v, want one unknown key", err)
	}
}

// TestLoadKeepsANumberKeyBesideAMergedNull checks that a family written as
// a number loads with its own value when a merge gives the same name a null
// and then a value: the null leaves the family in place and keeps the later
// merge from replacing it.
func TestLoadKeepsANumberKeyBesideAMergedNull(t *testing.T) {
	cfg, err := Load("bgp:\n  global:\n    opaque_families:\n      - {name: \"220\", afi: 1, safi: 220, fixed_len: 16, has_rd: true}\n" +
		"  vrf_bindings:\n    - vrf_name: a\n      families:\n        220: {route_targets: [{rt: \"65000:1\"}]}\n" +
		"        <<: [{220: null}, {220: {route_targets: [{rt: \"65000:2\"}]}}]\n")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	rts := cfg.BGP.VrfBindings[0].Families["220"].RouteTargets
	if len(rts) != 1 || rts[0].RT != "65000:1" {
		t.Fatalf("families.220.route_targets = %+v, want 65000:1 alone", rts)
	}
}

// TestLoadKeepsAnchorsAndMerges checks that YAML the key check walks still
// decodes as it did: a section that is one large alias, and a merge whose
// value carries a null tag.
func TestLoadKeepsAnchorsAndMerges(t *testing.T) {
	doc := "x-v: &v\n  entries:\n"
	for i := range 200 {
		doc += fmt.Sprintf("    - name: v%d\n", i)
	}
	cfg, err := Load(doc + "vrfs: *v\n")
	if err != nil {
		t.Fatalf("aliased vrfs: %v", err)
	}
	if got := len(cfg.VRFs.Entries); got != 200 {
		t.Errorf("aliased vrfs: %d entries, want 200", got)
	}

	cfg, err = Load("<<: !!null {settings: {enable_stats: true}}\n")
	if err != nil {
		t.Fatalf("merge with a null tag: %v", err)
	}
	if !cfg.Setting.EnableStats {
		t.Error("merge with a null tag: enable_stats is off, want it on")
	}
}

// TestLoadKeepsTheKeyBesideAMerge checks that a key the mapping gives itself,
// which the checker accepts, keeps its value over a merged one.
func TestLoadKeepsTheKeyBesideAMerge(t *testing.T) {
	cfg, err := Load("vrfs:\n  <<: {default_deny: true}\n  !key \"default_deny\": false\n")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.VRFs.DefaultDeny || !cfg.VRFs.PolicyDeclared() {
		t.Errorf("default_deny %v, policy declared %v; want false and true", cfg.VRFs.DefaultDeny, cfg.VRFs.PolicyDeclared())
	}
	cfg, err = Load("bgp:\n  global:\n    opaque_families:\n      - {name: &af \"<<\", afi: 1, safi: 220, fixed_len: 16, has_rd: true}\n  vrf_bindings:\n    - vrf_name: a\n      families:\n        <<: {vpnv4: {}}\n        *af : {route_targets: [{rt: \"65000:1\"}]}\n")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	fams := cfg.BGP.VrfBindings[0].Families
	if _, ok := fams["vpnv4"]; !ok || len(fams["<<"].RouteTargets) != 1 {
		t.Errorf("families = %+v, want vpnv4 and << with one route target", fams)
	}
}
