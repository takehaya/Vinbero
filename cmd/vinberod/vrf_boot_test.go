package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/config"
	"github.com/takehaya/vinbero/pkg/netresource"
	"github.com/takehaya/vinbero/pkg/vrf"
	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

type recordingProg struct {
	mapping     map[bpf.IngressACKey]uint32
	enabled     bool
	deny        bool
	irbGateways map[bpf.BdIrbGwKey]bpf.BdIrbGwVal
	irbEnabled  bool
	// onWrite runs when ingress_vrf_map is written.
	onWrite func()
}

func (p *recordingProg) SetIngressVrf(m map[bpf.IngressACKey]uint32) error {
	p.mapping = m
	if p.onWrite != nil {
		p.onWrite()
	}
	return nil
}

func (p *recordingProg) SetIngressPolicy(enabled, defaultDeny bool, _ uint8) error {
	p.enabled, p.deny = enabled, defaultDeny
	return nil
}

func (p *recordingProg) SetIrbGateways(gws map[bpf.BdIrbGwKey]bpf.BdIrbGwVal) error {
	p.irbGateways = gws
	return nil
}

func (p *recordingProg) SetIrbPolicy(enabled bool) error {
	p.irbEnabled = enabled
	return nil
}

func resourceManagerWith(t *testing.T, state string) *netresource.ResourceManager {
	m, _ := resourceManagerAt(t, state)
	return m
}

func resourceManagerAt(t *testing.T, state string) (*netresource.ResourceManager, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(path, []byte(state), 0644); err != nil {
		t.Fatal(err)
	}
	m, err := netresource.NewResourceManager(path, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	return m, path
}

// savedIDs reads the vrf_ids the state file at path holds.
func savedIDs(t *testing.T, path string) map[string]uint32 {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var st struct {
		VrfObjects *struct {
			Entries []struct {
				Name  string `json:"name"`
				VrfID uint32 `json:"vrf_id"`
			} `json:"entries"`
		} `json:"vrf_objects"`
	}
	if err := json.Unmarshal(data, &st); err != nil {
		t.Fatal(err)
	}
	ids := map[string]uint32{}
	if st.VrfObjects != nil {
		for _, e := range st.VrfObjects.Entries {
			ids[e.Name] = e.VrfID
		}
	}
	return ids
}

const loIfindex = 1

// The classification a saved runtime AC gives is in the map before any device
// is attached, with the id it had before the restart.
func TestBringUpDataPlane_ClassifiesBeforeAttach(t *testing.T) {
	resMgr := resourceManagerWith(t, `{"vrfs":[],"bridges":[],"vrf_objects":{"next_vrf_id":8,"entries":[
		{"name":"tenant-a","vrf_id":7,"runtime_acs":[{"interface":"lo","vlan":0},{"interface":"vanished0","vlan":0}]}]}}`)
	mgr := vrf.NewManager()
	prog := &recordingProg{}
	attached := false
	err := bringUpDataPlane(func() error {
		return restoreVRFs(config.VRFsConfig{DefaultDeny: true}, nil, false, mgr, prog, nil, resMgr, zap.NewNop())
	}, func() error {
		attached = true
		if got := prog.mapping[bpf.IngressACKey{Ifindex: loIfindex}]; got != 7 {
			t.Errorf("at attach time lo -> %d (mapping %v), want 7", got, prog.mapping)
		}
		if !prog.enabled || !prog.deny {
			t.Errorf("at attach time enabled=%v deny=%v, want the policy written", prog.enabled, prog.deny)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("bringUpDataPlane: %v", err)
	}
	if !attached {
		t.Fatal("attach did not run")
	}
	if id := mustEnsure(t, mgr, "tenant-b").ID; id != 8 {
		t.Errorf("next allocated id = %d, want 8", id)
	}
}

// Nothing is attached when the classification cannot be programmed.
func TestBringUpDataPlane_NoAttachOnClassifyFailure(t *testing.T) {
	want := errors.New("boom")
	err := bringUpDataPlane(func() error { return want }, func() error {
		t.Error("attach ran after a failed classification")
		return nil
	})
	if !errors.Is(err, want) {
		t.Errorf("err = %v, want %v", err, want)
	}
}

// A state file that gives one id to two VRFs refuses the boot.
func TestRestoreVRFs_ContradictoryStateIsFatal(t *testing.T) {
	resMgr := resourceManagerWith(t, `{"vrfs":[],"bridges":[],"vrf_objects":{"next_vrf_id":2,"entries":[
		{"name":"a","vrf_id":1},{"name":"b","vrf_id":1}]}}`)
	if err := restoreVRFs(config.VRFsConfig{}, nil, false, vrf.NewManager(), &recordingProg{}, nil, resMgr, zap.NewNop()); err == nil {
		t.Fatal("restoreVRFs accepted a duplicated id")
	}
}

// A file from before identities were recorded boots: ids are assigned and the
// config's unresolved AC is still fatal.
func TestRestoreVRFs_OlderStateAndConfigACRules(t *testing.T) {
	older := `{"vrfs":[],"bridges":[]}`
	cfg := config.VRFsConfig{Entries: []config.VRFConfig{{Name: "a", ACs: []config.VRFACConfig{{Interface: "lo"}}}}}
	mgr := vrf.NewManager()
	prog := &recordingProg{}
	if err := restoreVRFs(cfg, nil, false, mgr, prog, nil, resourceManagerWith(t, older), zap.NewNop()); err != nil {
		t.Fatalf("older state: %v", err)
	}
	if id, ok := mgr.IDForName("a"); !ok || id == 0 || prog.mapping[bpf.IngressACKey{Ifindex: loIfindex}] != id {
		t.Errorf("a = %d,%v mapping %v", id, ok, prog.mapping)
	}

	bad := config.VRFsConfig{Entries: []config.VRFConfig{{Name: "a", ACs: []config.VRFACConfig{{Interface: "vanished0"}}}}}
	if err := restoreVRFs(bad, nil, false, vrf.NewManager(), &recordingProg{}, nil, resourceManagerWith(t, older), zap.NewNop()); err == nil {
		t.Error("an unresolved config-declared AC did not fail the boot")
	}

	// The same interface recorded as a runtime AC does not soften the config's rule.
	taken := `{"vrfs":[],"bridges":[],"vrf_objects":{"next_vrf_id":2,"entries":[
		{"name":"a","vrf_id":1,"runtime_acs":[{"interface":"vanished0","vlan":0}]}]}}`
	if err := restoreVRFs(bad, nil, false, vrf.NewManager(), &recordingProg{}, nil, resourceManagerWith(t, taken), zap.NewNop()); err == nil {
		t.Error("a config AC the state calls runtime was skipped instead of failing")
	}
}

// On a state file without saved ids, the ids come out in the order the daemon
// used before they were saved: the config's vrf_bindings first, then the
// state's device records, then vrfs.entries.
func TestRestoreVRFs_FirstBootKeepsTheAllocationOrder(t *testing.T) {
	older := `{"vrfs":[{"name":"dev-x","table_id":100,"members":null,"enable_l3mdev_rule":false,"ifindex":5}],"bridges":[]}`
	cfg := config.VRFsConfig{Entries: []config.VRFConfig{{Name: "entry-c", ACs: []config.VRFACConfig{{Interface: "lo"}}}}}

	mgr := vrf.NewManager()
	if err := restoreVRFs(cfg, []string{"bind-a", "bind-b"}, true, mgr, &recordingProg{}, nil, resourceManagerWith(t, older), zap.NewNop()); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]uint32{"bind-a": 1, "bind-b": 2, "dev-x": 3, "entry-c": 4} {
		if id, _ := mgr.IDForName(name); id != want {
			t.Errorf("%s = %d, want %d", name, id, want)
		}
	}

	// Without BGP the bindings are not loaded, as before.
	mgr = vrf.NewManager()
	if err := restoreVRFs(cfg, []string{"bind-a", "bind-b"}, false, mgr, &recordingProg{}, nil, resourceManagerWith(t, older), zap.NewNop()); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]uint32{"dev-x": 1, "entry-c": 2} {
		if id, _ := mgr.IDForName(name); id != want {
			t.Errorf("without BGP %s = %d, want %d", name, id, want)
		}
	}
	if _, ok := mgr.IDForName("bind-a"); ok {
		t.Error("binding VRF allocated without BGP")
	}
}

// The ids are in the state file before ingress_vrf_map is written.
func TestRestoreVRFs_SavesBeforeTheDataPlane(t *testing.T) {
	resMgr, path := resourceManagerAt(t, `{"vrfs":[],"bridges":[]}`)
	cfg := config.VRFsConfig{Entries: []config.VRFConfig{{Name: "a", ACs: []config.VRFACConfig{{Interface: "lo"}}}}}
	mgr := vrf.NewManager()
	var atWrite map[string]uint32
	prog := &recordingProg{onWrite: func() { atWrite = savedIDs(t, path) }}
	if err := restoreVRFs(cfg, []string{"b"}, true, mgr, prog, nil, resMgr, zap.NewNop()); err != nil {
		t.Fatal(err)
	}
	a, _ := mgr.IDForName("a")
	b, _ := mgr.IDForName("b")
	if atWrite["a"] != a || atWrite["b"] != b || a == 0 || b == 0 {
		t.Errorf("state file at the map write = %v, want a=%d b=%d", atWrite, a, b)
	}
}

// A VRF the config created and no longer declares, holding nothing, is not
// restored and its id is not handed out again. One created over the API is.
func TestRestoreVRFs_DropsUndeclaredConfigVRFs(t *testing.T) {
	resMgr, path := resourceManagerAt(t, `{"vrfs":[],"bridges":[],"vrf_objects":{"next_vrf_id":4,"entries":[
		{"name":"cfg-old","vrf_id":1,"config":true},
		{"name":"api","vrf_id":2},
		{"name":"cfg-kept","vrf_id":3,"config":true}]}}`)
	cfg := config.VRFsConfig{Entries: []config.VRFConfig{{Name: "cfg-kept"}}}
	mgr := vrf.NewManager()
	if err := restoreVRFs(cfg, nil, false, mgr, &recordingProg{}, nil, resMgr, zap.NewNop()); err != nil {
		t.Fatal(err)
	}
	if _, ok := mgr.Get("cfg-old"); ok {
		t.Error("undeclared config VRF restored")
	}
	if got := savedIDs(t, path); len(got) != 2 || got["api"] != 2 || got["cfg-kept"] != 3 {
		t.Errorf("saved %v, want api and cfg-kept only", got)
	}
	if id := mustEnsure(t, mgr, "new").ID; id != 4 {
		t.Errorf("new VRF id = %d, want 4", id)
	}
}

func TestSeedVrfBridgesWarnsOncePerSkippedFacet(t *testing.T) {
	res := resourceManagerWith(t, `{"bridges":[
		{"name":"br0","bd_id":0,"ifindex":10},
		{"name":"br1","bd_id":100,"ifindex":11},
		{"name":"br2","bd_id":200,"ifindex":12},
		{"name":"br3","bd_id":100,"ifindex":13}
	]}`)
	core, logs := observer.New(zap.WarnLevel)
	mgr := vrf.NewManager()
	if err := seedVrfBridges(res, mgr, config.VRFsConfig{}, zap.New(core)); err != nil {
		t.Fatal(err)
	}
	if got := mgr.List(); len(got) != 1 || got[0].Bridge == nil || got[0].Bridge.Name != "br2" {
		t.Fatalf("want only br2 restored as a VRF bridge facet, got %v", got)
	}
	if logs.Len() != 3 {
		t.Fatalf("want one warning per skipped bridge, got %v", logs.All())
	}
	for _, name := range []string{"br0", "br1", "br3"} {
		entries := logs.FilterField(zap.String("bridge", name)).All()
		if len(entries) != 1 {
			t.Errorf("want one warning for %s, got %v", name, entries)
			continue
		}
		entry := entries[0]
		want := []string{"VRF", "EVPN", "MAC", "state file"}
		if name != "br0" {
			if entry.ContextMap()["bd_id"] != uint16(100) {
				t.Errorf("warning for %s missing bd_id 100: %v", name, entry.ContextMap())
			}
			want = append(want, "watched", "one link lookup")
		}
		for _, part := range want {
			if !strings.Contains(entry.Message, part) {
				t.Errorf("warning for %s missing %q: %s", name, part, entry.Message)
			}
		}
	}
}

type registrar map[int]uint16

func (r registrar) RegisterBridge(ifindex int, bdID uint16) { r[ifindex] = bdID }

// Every bridge facet reaches the FDB watcher, and registering before the VRF
// objects are restored fails instead of watching nothing.
func TestWatchBridgeFacets(t *testing.T) {
	mgr := vrf.NewManager()
	if _, err := mgr.SetBridge("evi", vrf.Bridge{Name: "br100", BdID: 100, Ifindex: 42}); err != nil {
		t.Fatal(err)
	}
	if err := watchBridgeFacets(mgr, registrar{}); err == nil {
		t.Fatal("registration before the restore succeeded")
	}
	mgr.FinishRestore([]string{"evi"}, nil)
	r := registrar{}
	if err := watchBridgeFacets(mgr, r); err != nil {
		t.Fatal(err)
	}
	if r[42] != 100 || len(r) != 1 {
		t.Errorf("registered %v, want 42 -> 100", r)
	}
}

func mustEnsure(t *testing.T, m *vrf.Manager, name string) vrf.VRF {
	t.Helper()
	v, err := m.Ensure(name)
	if err != nil {
		t.Fatalf("Ensure(%q): %v", name, err)
	}
	return v
}

// A pod veth deleted while the daemon was down: its AC, saved as going with
// its interface, is gone after the boot, from the manager and from the state
// file. A runtime AC without the mark stays, skipped; one whose interface
// exists keeps working with its mark.
func TestRestoreVRFs_RemovesACsThatGoWithTheirInterface(t *testing.T) {
	resMgr, path := resourceManagerAt(t, `{"vrfs":[],"bridges":[],"vrf_objects":{"next_vrf_id":2,"entries":[
		{"name":"a","vrf_id":1,"runtime_acs":[
			{"interface":"lo","vlan":0,"remove_with_interface":true},
			{"interface":"vb-gone0","vlan":0,"remove_with_interface":true},
			{"interface":"vb-kept0","vlan":0}]}]}}`)
	mgr := vrf.NewManager()
	prog := &recordingProg{}
	if err := restoreVRFs(config.VRFsConfig{}, nil, false, mgr, prog, nil, resMgr, zap.NewNop()); err != nil {
		t.Fatal(err)
	}
	v, _ := mgr.Get("a")
	want := []vrf.AC{{Interface: "lo"}, {Interface: "vb-kept0"}}
	if len(v.ACs) != 2 || v.ACs[0] != want[0] || v.ACs[1] != want[1] {
		t.Errorf("ACs after the boot = %v, want %v", v.ACs, want)
	}
	if !mgr.RemovesWithInterface("a", vrf.AC{Interface: "lo"}) {
		t.Error("lo lost its mark")
	}
	if prog.mapping[bpf.IngressACKey{Ifindex: loIfindex}] != 1 || len(prog.mapping) != 1 {
		t.Errorf("mapping = %v, want only lo", prog.mapping)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var st struct {
		VrfObjects struct {
			Entries []struct {
				RuntimeACs []netresource.ManagedAC `json:"runtime_acs"`
			} `json:"entries"`
		} `json:"vrf_objects"`
	}
	if err := json.Unmarshal(data, &st); err != nil {
		t.Fatal(err)
	}
	saved := st.VrfObjects.Entries[0].RuntimeACs
	if len(saved) != 2 || saved[0] != (netresource.ManagedAC{Interface: "lo", RemoveWithInterface: true}) ||
		saved[1] != (netresource.ManagedAC{Interface: "vb-kept0"}) {
		t.Errorf("saved runtime_acs = %+v, want lo (marked) and vb-kept0", saved)
	}
}

func TestRestoreVRFs_SeedsPersistedIRBAndProgramsBeforeAttach(t *testing.T) {
	state := `{
		"vrfs": [{"name": "tenant-a", "table_id": 100, "members": [], "ifindex": 50}],
		"bridges": [{"name": "br100", "bd_id": 100, "members": [], "ifindex": 60, "vrf": "evi-100"}],
		"irbs": [{"bridge_name": "br100", "owner_vrf": "evi-100", "l3_vrf": "tenant-a", "anycast_mac": "02:00:00:00:01:00", "anycast_ipv4": "10.10.0.1/24"}]
	}`
	resMgr := resourceManagerWith(t, state)
	mgr := vrf.NewManager()
	prog := &recordingProg{}
	if err := restoreVRFs(config.VRFsConfig{}, nil, false, mgr, prog, nil, resMgr, zap.NewNop()); err != nil {
		t.Fatalf("restoreVRFs: %v", err)
	}
	v, ok := mgr.Get("evi-100")
	if !ok || v.IRB == nil || v.IRB.L3VRF != "tenant-a" || v.IRB.AnycastMAC != "02:00:00:00:01:00" {
		t.Fatalf("restored evi-100 IRB = %+v", v.IRB)
	}
	l3ID, _ := mgr.IDForName("tenant-a")
	wantKey := bpf.BdIrbGwKey{BdId: 100, Mac: [6]uint8{0x02, 0, 0, 0, 1, 0}}
	if !prog.irbEnabled || prog.irbGateways[wantKey] != (bpf.BdIrbGwVal{L3VrfId: l3ID, SviIfindex: 60, L3VrfIfindex: 50}) {
		t.Errorf("programmed IRB = enabled:%v gws:%+v", prog.irbEnabled, prog.irbGateways)
	}
}

func TestRestoreVRFs_SeedsPersistedAsymmetricIRB(t *testing.T) {
	state := `{
		"vrfs": [{"name": "tenant-a", "table_id": 100, "members": [], "ifindex": 50}],
		"bridges": [{"name": "br100", "bd_id": 100, "members": [], "ifindex": 60, "vrf": "evi-100"}],
		"irbs": [{"bridge_name": "br100", "owner_vrf": "evi-100", "l3_vrf": "tenant-a", "anycast_mac": "02:00:00:00:01:00", "anycast_ipv4": "10.10.0.1/24", "mode": "asymmetric", "arp_nd_suppression": true}]
	}`
	resMgr := resourceManagerWith(t, state)
	mgr := vrf.NewManager()
	prog := &recordingProg{}
	if err := restoreVRFs(config.VRFsConfig{}, nil, false, mgr, prog, nil, resMgr, zap.NewNop()); err != nil {
		t.Fatalf("restoreVRFs: %v", err)
	}
	v, ok := mgr.Get("evi-100")
	if !ok || v.IRB == nil || !v.IRB.IsAsymmetric() || !v.IRB.EffectiveArpNdSuppression() {
		t.Fatalf("restored asymmetric IRB = %+v", v.IRB)
	}
	l3ID, _ := mgr.IDForName("tenant-a")
	wantKey := bpf.BdIrbGwKey{BdId: 100, Mac: [6]uint8{0x02, 0, 0, 0, 1, 0}}
	wantVal := bpf.BdIrbGwVal{L3VrfId: l3ID, SviIfindex: 60, L3VrfIfindex: 50, Asymmetric: 1}
	if !prog.irbEnabled || prog.irbGateways[wantKey] != wantVal {
		t.Errorf("programmed asymmetric IRB = enabled:%v gws:%+v, want %+v", prog.irbEnabled, prog.irbGateways, wantVal)
	}
}

type fakeBootDeviceOps struct{}

func (fakeBootDeviceOps) CreateVrf(string, uint32, []string, *bool, bool) (uint32, error) {
	return 50, nil
}
func (fakeBootDeviceOps) DeleteVrf(string) error { return nil }
func (fakeBootDeviceOps) RecordedMembers() (map[string][]string, map[string][]string) {
	return nil, nil
}

type fakeBootBridgeOps struct{}

func (fakeBootBridgeOps) CreateBridge(string, uint16, []string, string) (uint32, error) {
	return 60, nil
}
func (fakeBootBridgeOps) DeleteBridge(string) error               { return nil }
func (fakeBootBridgeOps) AddBridgeMember(string, string) error    { return nil }
func (fakeBootBridgeOps) RemoveBridgeMember(string, string) error { return nil }
func (fakeBootBridgeOps) RecordedMembers() (map[string][]string, map[string][]string) {
	return nil, nil
}

type fakeBootIRBOps struct {
	calls int
	// err is the answer for the bridge errBridge, or for all when it is empty.
	err       error
	errBridge string
}

func (f *fakeBootIRBOps) ConfigureIRB(bridge, _, _, _, _, _, _ string, _ bool) error {
	f.calls++
	if f.errBridge == "" || bridge == f.errBridge {
		return f.err
	}
	return nil
}
func (f *fakeBootIRBOps) TeardownIRB(string) error { return nil }

// Config entries may declare the EVI (with irb.l3_vrf) before the L3 VRF entry.
func TestLoadVRFs_ForwardReferenceIRB(t *testing.T) {
	cfg := config.VRFsConfig{
		Entries: []config.VRFConfig{
			{
				Name:   "evi-100",
				Bridge: &config.VRFBridgeConfig{Name: "br100", BdID: 100},
				IRB:    &config.VRFIRBConfig{L3VRF: "tenant-a", AnycastMAC: "02:00:00:00:01:00", AnycastIPv4: "10.10.0.1/24"},
			},
			{
				Name:    "tenant-a",
				TableID: 100,
			},
		},
	}
	mgr := vrf.NewManager()
	irbOps := &fakeBootIRBOps{}
	if err := loadVRFs(cfg, mgr, fakeBootDeviceOps{}, fakeBootBridgeOps{}, irbOps, zap.NewNop()); err != nil {
		t.Fatalf("loadVRFs forward reference: %v", err)
	}
	if irbOps.calls != 1 {
		t.Errorf("ConfigureIRB calls = %d, want 1", irbOps.calls)
	}
	v, _ := mgr.Get("evi-100")
	if v.IRB == nil || v.IRB.L3VRF != "tenant-a" {
		t.Fatalf("evi-100 IRB = %+v", v.IRB)
	}
}

// An interface in the members of a VRF device and of a bridge does not stop the
// start: one warning names the interface and both lists.
func TestLoadVRFs_WarnsOfAnInterfaceInTwoMembersLists(t *testing.T) {
	cfg := config.VRFsConfig{Entries: []config.VRFConfig{
		{Name: "vrf-cust", TableID: 100, Members: []string{"eth2"}},
		{Name: "evi-100", Bridge: &config.VRFBridgeConfig{Name: "br100", BdID: 100, Members: []string{"eth2", "eth3"}}},
	}}
	core, logs := observer.New(zap.WarnLevel)
	if err := loadVRFs(cfg, vrf.NewManager(), fakeBootDeviceOps{}, fakeBootBridgeOps{}, &fakeBootIRBOps{}, zap.New(core)); err != nil {
		t.Fatalf("loadVRFs refused the config: %v", err)
	}
	if logs.Len() != 1 {
		t.Fatalf("%d warnings, want 1: %v", logs.Len(), logs.All())
	}
	got := fmt.Sprint(logs.All()[0].ContextMap())
	for _, want := range []string{"eth2", "vrfs.entries[0].members (vrf-cust)", "vrfs.entries[1].bridge.members (br100)"} {
		if !strings.Contains(got, want) {
			t.Errorf("the warning does not name %q: %s", want, got)
		}
	}
}

// The kernel accepts either name of a port. Listing it under an altname
// must not hide the move from the first bridge to the second at startup.
func TestLoadVRFs_WarnsOfSharedMemberByAltname(t *testing.T) {
	withBootNetns(t)
	port := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "ma-0"}}
	if err := netlink.LinkAdd(port); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkAddAltName(port, "ma-alternative-name"); err != nil {
		t.Skipf("altnames: %v", err)
	}
	cfg := config.VRFsConfig{Entries: []config.VRFConfig{
		{Name: "a", Bridge: &config.VRFBridgeConfig{Name: "br-a", BdID: 100, Members: []string{"ma-alternative-name"}}},
		{Name: "b", Bridge: &config.VRFBridgeConfig{Name: "br-b", BdID: 200, Members: []string{"ma-0"}}},
	}}
	core, logs := observer.New(zap.WarnLevel)
	res := resourceManagerWith(t, "{}")
	if err := loadVRFs(cfg, vrf.NewManager(), res, res, &fakeBootIRBOps{}, zap.New(core)); err != nil {
		t.Fatal(err)
	}
	if logs.Len() != 1 {
		t.Fatalf("want one warning, got %v", logs.All())
	}
	got := fmt.Sprint(logs.All()[0].ContextMap())
	for _, want := range []string{"ma-0", "ma-alternative-name", "vrfs.entries[0].bridge.members (br-a)", "vrfs.entries[1].bridge.members (br-b)"} {
		if !strings.Contains(got, want) {
			t.Errorf("the warning does not name %q: %s", want, got)
		}
	}
}

// A configured IRB whose bridge cannot carry a gateway (the bridge of a CNI
// L2 network) is left out with an error log that names it, and the rest of
// the config loads: such a bridge must not keep vinberod from starting.
func TestLoadVRFs_IRBOnClosedBridgeDoesNotStopTheStart(t *testing.T) {
	cfg := config.VRFsConfig{
		Entries: []config.VRFConfig{
			{Name: "tenant-a", TableID: 100},
			{
				Name:   "evi-100",
				Bridge: &config.VRFBridgeConfig{Name: "br100", BdID: 100},
				IRB:    &config.VRFIRBConfig{L3VRF: "tenant-a", AnycastMAC: "02:00:00:00:01:00", AnycastIPv4: "10.10.0.1/24"},
			},
			{
				Name:   "evi-200",
				Bridge: &config.VRFBridgeConfig{Name: "br200", BdID: 200},
				IRB:    &config.VRFIRBConfig{L3VRF: "tenant-a", AnycastMAC: "02:00:00:00:02:00", AnycastIPv4: "10.20.0.1/24"},
			},
		},
	}
	mgr := vrf.NewManager()
	irbOps := &fakeBootIRBOps{errBridge: "br100", err: fmt.Errorf("bridge br100 is the bridge of a vinbero CNI L2 network: %w", netresource.ErrIRBBridgeClosed)}
	core, logs := observer.New(zap.ErrorLevel)
	if err := loadVRFs(cfg, mgr, fakeBootDeviceOps{}, fakeBootBridgeOps{}, irbOps, zap.New(core)); err != nil {
		t.Fatalf("loadVRFs stopped at an IRB on a closed bridge: %v", err)
	}
	if irbOps.calls != 2 {
		t.Errorf("ConfigureIRB calls = %d, want 2 (the second IRB is still attached)", irbOps.calls)
	}
	if logs.FilterField(zap.String("vrf", "evi-100")).Len() == 0 {
		t.Errorf("no error log names evi-100: %v", logs.All())
	}
	if v, _ := mgr.Get("evi-100"); v.IRB != nil {
		t.Errorf("evi-100 has the IRB its bridge refused: %+v", v.IRB)
	}
	if v, _ := mgr.Get("evi-200"); v.IRB == nil {
		t.Error("evi-200 lost its IRB to the refusal on br100")
	}

	// Any other IRB failure still stops the start.
	irbOps = &fakeBootIRBOps{err: errors.New("boom")}
	if err := loadVRFs(cfg, vrf.NewManager(), fakeBootDeviceOps{}, fakeBootBridgeOps{}, irbOps, zap.NewNop()); err == nil {
		t.Fatal("loadVRFs went on past an IRB failure of another kind")
	}
}

// The config is applied after the records are restored. Both passes must
// allow a bridge whose MTU is too low for IPv6, even on the first attach.
func TestSeedAndLoadVRFs_IRBWithoutIPv6(t *testing.T) {
	withBootNetns(t)
	lg := zap.NewNop()
	path := filepath.Join(t.TempDir(), "state.json")
	cfg := config.VRFsConfig{Entries: []config.VRFConfig{{
		Name: "blue", TableID: 100,
		Bridge: &config.VRFBridgeConfig{Name: "br100", BdID: 100},
		IRB: &config.VRFIRBConfig{
			L3VRF: "blue", Mode: "symmetric", AnycastMAC: "02:00:00:00:01:00",
			AnycastIPv4: "10.10.0.1/24", AnycastIPv6: "2001:db8:10::1/64",
		},
	}}}
	br := &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "br100"}}
	if err := netlink.LinkAdd(br); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetMTU(br, 1000); err != nil {
		t.Fatal(err)
	}
	for _, boot := range []string{"config only", "record and config"} {
		res, err := netresource.NewResourceManager(path, lg)
		if err != nil {
			t.Fatal(err)
		}
		if err := res.Reconcile(); err != nil {
			t.Fatalf("%s: reconcile: %v", boot, err)
		}
		mgr := vrf.NewManager()
		if err := seedAndLoadVRFs(cfg, mgr, res, lg); err != nil {
			t.Fatalf("%s: seedAndLoadVRFs: %v", boot, err)
		}
		v, ok := mgr.Get("blue")
		if !ok || v.IRB == nil || v.IRB.AnycastIPv6 != cfg.Entries[0].IRB.AnycastIPv6 {
			t.Fatalf("%s: missing IRB or IPv6 address: %+v", boot, v.IRB)
		}
		addrs, err := netlink.AddrList(br, netlink.FAMILY_V4)
		if err != nil || len(addrs) != 1 || addrs[0].IPNet.String() != v.IRB.AnycastIPv4 {
			t.Fatalf("%s: IPv4 addresses %v, error %v", boot, addrs, err)
		}
		if _, err := mgr.AttachIRB("blue", *v.IRB, res); !errors.Is(err, vrf.ErrIRBConfigure) {
			t.Fatalf("%s: explicit attach: got %v, want an IPv6 configuration error", boot, err)
		}
	}
}
