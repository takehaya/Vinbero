package netresource

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

// A missing state file is a fresh install, not an error.
func TestLoadState_MissingFileStartsEmpty(t *testing.T) {
	core, logs := observer.New(zap.WarnLevel)
	m, err := NewResourceManager(filepath.Join(t.TempDir(), "state.json"), zap.New(core))
	if err != nil {
		t.Fatalf("NewResourceManager on a missing file: %v", err)
	}
	if len(m.ListVrfs()) != 0 || len(m.ListBridges()) != 0 {
		t.Errorf("fresh state not empty: vrfs=%v bridges=%v", m.ListVrfs(), m.ListBridges())
	}
	if logs.Len() != 0 {
		t.Errorf("unexpected warnings: %v", logs.All())
	}
}

func TestLoadState_RepeatedSections(t *testing.T) {
	for _, tc := range []struct {
		name, data string
		warnings   []string
	}{
		{"ordinary", `{"vrfs":[],"bridges":[]}`, nil},
		{"null state", `null`, nil},
		{"nested and unknown", `{"vrfs":[],"extra":{"vrfs":[],"vrfs":[]},"extra":"\"vrfs\":[]"}`, nil},
		{"arrays", `{"vrfs":[{"name":"old"},{"name":"other"}],"vrfs":[{"name":"new"}]}`, []string{"vrfs"}},
		{"three aliases", `{"VRFS":[{"name":"old"}],"v\u0072fs":[],"vrfs":[{"name":"new"}]}`, []string{"vrfs"}},
		{"first repeat order", `{"vrfs":[],"bridges":[],"bridges":null,"vrfs":null}`, []string{"bridges", "vrfs"}},
		{"disjoint maps", `{"sr_policy_ids":{"a":1},"sr_policy_ids":{"b":2}}`, []string{"sr_policy_ids"}},
		{"map collision", `{"sr_policy_ids":{"a":1,"b":2},"SR_POLICY_IDS":{"b":3}}`, []string{"sr_policy_ids"}},
		{"shared port", `{"vrfs":[{"name":"a","members":["p"]}],"bridges":[{"name":"b","members":["p"]}],"vrfs":[{"name":"a","members":["p"]}]}`, []string{"vrfs"}},
		{"empty then omitted", `{"vrfs":[{"name":"a","members":[]}],"vrfs":[{"name":"a"}]}`, []string{"vrfs"}},
		{"syntax error", `{"vrfs":[],"vrfs":[],`, nil},
		{"type error", `{"vrfs":[],"vrfs":123}`, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "state.json")
			if err := os.WriteFile(path, []byte(tc.data), 0o600); err != nil {
				t.Fatal(err)
			}
			// Keep the decoder's existing behavior, including map and slice reuse.
			var want ManagedState
			parseErr := json.Unmarshal([]byte(tc.data), &want)
			core, logs := observer.New(zap.WarnLevel)
			m, err := NewResourceManager(path, zap.New(core))
			if parseErr != nil {
				if err == nil || !strings.Contains(err.Error(), "parse state: "+parseErr.Error()) {
					t.Fatalf("load error = %v, want parse error %v", err, parseErr)
				}
			} else if err != nil || !reflect.DeepEqual(m.state, &want) {
				t.Fatalf("load = %+v, %v, want %+v", m, err, &want)
			}
			if logs.Len() != len(tc.warnings) {
				t.Fatalf("warnings = %v, want %v", logs.All(), tc.warnings)
			}
			for i, entry := range logs.All() {
				fields := map[string]any{"section": tc.warnings[i]}
				if entry.Level != zap.WarnLevel || entry.Message != "repeated section in state file" || !reflect.DeepEqual(entry.ContextMap(), fields) {
					t.Errorf("warning %d = %v, want only %v", i, entry, fields)
				}
			}
		})
	}
}

// A state file that exists but does not parse must refuse the boot with the
// path and a repair hint -- starting empty would silently abandon every
// managed device.
func TestNewResourceManager_CorruptStateFails(t *testing.T) {
	for name, content := range map[string]string{
		"empty":     "",
		"truncated": `{"vrfs": [{"name": "vrf1", "tab`,
		"garbage":   "not json at all",
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "state.json")
			if err := os.WriteFile(path, []byte(content), 0644); err != nil {
				t.Fatalf("write fixture: %v", err)
			}
			_, err := NewResourceManager(path, zap.NewNop())
			if err == nil {
				t.Fatal("corrupt state must fail NewResourceManager")
			}
			if !strings.Contains(err.Error(), path) {
				t.Errorf("error should name the file, got: %v", err)
			}
			if !strings.Contains(err.Error(), "repair") {
				t.Errorf("error should carry the repair hint, got: %v", err)
			}
		})
	}
}

// The atomic write leaves the exact content and no temp-file droppings.
func TestWriteFileAtomic_SuccessLeavesNoTemp(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	for _, content := range []string{`{"a":1}`, `{"a":2,"b":3}`} {
		if err := writeFileAtomic(path, []byte(content)); err != nil {
			t.Fatalf("writeFileAtomic: %v", err)
		}
		got, err := os.ReadFile(path)
		if err != nil || string(got) != content {
			t.Fatalf("content = %q (err %v), want %q", got, err, content)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "state.json" {
		t.Errorf("temp droppings left behind: %v", entries)
	}
}

// A failed write leaves the previous file byte-identical -- the property the
// temp+rename construction exists for. The old O_TRUNC write destroyed the
// file first and wrote second.
func TestWriteFileAtomic_FailurePreservesOldContent(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("permission-based failure injection is bypassed by root (CAP_DAC_OVERRIDE)")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	const old = `{"vrfs":[],"bridges":[]}`
	if err := writeFileAtomic(path, []byte(old)); err != nil {
		t.Fatalf("seed write: %v", err)
	}
	if err := os.Chmod(dir, 0555); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0755) })
	if err := writeFileAtomic(path, []byte(`{"new":true}`)); err == nil {
		t.Fatal("write into a read-only directory must fail")
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != old {
		t.Errorf("old content damaged by a failed write: %q (err %v)", got, err)
	}
}

// persist failures surface as errors (works under root too: renaming a file
// onto a directory fails regardless of privileges).
func TestPersist_FailurePropagates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	m, err := NewResourceManager(path, zap.NewNop())
	if err != nil {
		t.Fatalf("NewResourceManager: %v", err)
	}
	if err := m.persist(); err != nil {
		t.Fatalf("initial persist: %v", err)
	}
	// Replace the state file with a directory: the rename step cannot win.
	if err := os.Remove(path); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if err := os.Mkdir(path, 0755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := m.persist(); err == nil {
		t.Fatal("persist onto a directory must fail")
	}
}

// A deployment that uses no VRF/bridge features must keep booting even when
// the state directory is unwritable: Reconcile skips the persist when there
// is nothing to protect. With entries present a persist failure IS fatal.
func TestReconcile_EmptyStateSkipsPersist(t *testing.T) {
	// Failure injection that root cannot bypass: a directory occupying the
	// state path makes the atomic write's rename step fail. It also breaks
	// loadState (ReadFile hits EISDIR), so the manager is created while the
	// path is free and the blocker is installed afterwards.
	path := filepath.Join(t.TempDir(), "state.json")
	m, err := NewResourceManager(path, zap.NewNop())
	if err != nil {
		t.Fatalf("NewResourceManager: %v", err)
	}
	if err := os.Mkdir(path, 0755); err != nil {
		t.Fatalf("mkdir blocker: %v", err)
	}
	if err := m.Reconcile(); err != nil {
		t.Fatalf("empty-state Reconcile must not require a writable state dir: %v", err)
	}
	// With an entry the persist failure is fatal (the refreshed ifindex must
	// land). The entry uses a device-less seed so no netns/netlink is needed:
	// the lookup fails, the recreation fails on the missing member, and the
	// error surfaces before persist -- so drive the persist path directly.
	m.ensureBridgeInState("br-x", 1, memberPlan{}, 9, "")
	if err := m.persist(); err == nil {
		t.Fatal("persist into an unwritable state dir must fail")
	}
}

// VRF identities and runtime ACs round-trip through the file, next to the
// other records.
func TestVrfObjects_RoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	m, err := NewResourceManager(path, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	want := ManagedVrfObjects{NextVrfID: 9, Entries: []ManagedVrfObject{
		{Name: "global", VrfID: 0, RuntimeACs: []ManagedAC{{Interface: "eth0", VLAN: 0}}},
		{Name: "tenant-a", VrfID: 3, RuntimeACs: []ManagedAC{{Interface: "vb1", VLAN: 0, RemoveWithInterface: true}, {Interface: "vb2", VLAN: 100}}},
		{Name: "tenant-b", VrfID: 8, Config: true},
	}}
	if err := m.SaveVrfObjects(want); err != nil {
		t.Fatalf("SaveVrfObjects: %v", err)
	}
	m2, err := NewResourceManager(path, zap.NewNop())
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if got := m2.VrfObjects(); got == nil || !reflect.DeepEqual(*got, want) {
		t.Errorf("after reload = %+v\nwant %+v", got, want)
	}
	// No VRF at all is still a record: an empty list, not a missing one.
	if err := m2.SaveVrfObjects(ManagedVrfObjects{NextVrfID: 10}); err != nil {
		t.Fatal(err)
	}
	m3, err := NewResourceManager(path, zap.NewNop())
	if err != nil {
		t.Fatalf("reload of an empty record: %v", err)
	}
	if got := m3.VrfObjects(); got == nil || got.NextVrfID != 10 || len(got.Entries) != 0 {
		t.Errorf("empty record after reload = %+v", got)
	}
}

// A file from before VRF objects were recorded still loads, with the records
// it does have intact, and reads as no saved identities.
func TestVrfObjects_OlderFileWithoutTheFields(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	old := `{"vrfs":[{"name":"vrf1","table_id":100,"members":["eth1"],"enable_l3mdev_rule":true,"ifindex":5}],` +
		`"bridges":[{"name":"br1","bd_id":10,"members":null,"ifindex":6}],` +
		`"devices":[{"name":"vb1","mode":"generic"}]}`
	if err := os.WriteFile(path, []byte(old), 0644); err != nil {
		t.Fatal(err)
	}
	m, err := NewResourceManager(path, zap.NewNop())
	if err != nil {
		t.Fatalf("older state refused: %v", err)
	}
	if got := m.VrfObjects(); got != nil {
		t.Errorf("VrfObjects of an older file = %+v, want nil", got)
	}
	if err := m.SaveVrfObjects(ManagedVrfObjects{NextVrfID: 2, Entries: []ManagedVrfObject{{Name: "vrf1", VrfID: 1}}}); err != nil {
		t.Fatal(err)
	}
	m2, err := NewResourceManager(path, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	if len(m2.ListVrfs()) != 1 || len(m2.ListBridges()) != 1 || len(m2.ListDevices()) != 1 {
		t.Errorf("older records lost: vrfs=%v bridges=%v devices=%v", m2.ListVrfs(), m2.ListBridges(), m2.ListDevices())
	}
	if got := m2.VrfObjects(); got == nil || got.NextVrfID != 2 {
		t.Errorf("VrfObjects = %+v, want next 2", got)
	}
}

// A record that lost its watermark or its entries is refused: either would
// let the id of a deleted VRF be handed out again.
func TestVrfObjects_PartialRecordIsRefused(t *testing.T) {
	for name, objs := range map[string]string{
		"no watermark":   `{"entries":[{"name":"a","vrf_id":1}]}`,
		"zero watermark": `{"next_vrf_id":0,"entries":[]}`,
		"no entries":     `{"next_vrf_id":3}`,
		"null entries":   `{"next_vrf_id":3,"entries":null}`,
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "state.json")
			if err := os.WriteFile(path, []byte(`{"vrfs":[],"bridges":[],"vrf_objects":`+objs+`}`), 0644); err != nil {
				t.Fatal(err)
			}
			_, err := NewResourceManager(path, zap.NewNop())
			if err == nil || !strings.Contains(err.Error(), "vrf_objects") {
				t.Fatalf("NewResourceManager = %v, want a vrf_objects error", err)
			}
		})
	}
}

func TestSRPolicyIDs_PersistAndUpgradeFromOldState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	// Simulate an old state.json without sr_policy_ids.
	if err := os.WriteFile(path, []byte(`{"vrfs":[],"bridges":[]}`), 0644); err != nil {
		t.Fatal(err)
	}
	m, err := NewResourceManager(path, zap.NewNop())
	if err != nil {
		t.Fatalf("load old state.json: %v", err)
	}
	if got := m.SRPolicyIDs(); len(got) != 0 {
		t.Fatalf("old state SRPolicyIDs = %v, want empty", got)
	}

	want := map[string]uint32{
		"100/2001:db8::2": 7,
		"200/2001:db8::3": 42,
	}
	if err := m.SaveSRPolicyIDs(want); err != nil {
		t.Fatalf("SaveSRPolicyIDs: %v", err)
	}
	// Mutating the caller's map must not affect internal state.
	want["100/2001:db8::2"] = 999

	m2, err := NewResourceManager(path, zap.NewNop())
	if err != nil {
		t.Fatalf("reload state.json: %v", err)
	}
	got := m2.SRPolicyIDs()
	expected := map[string]uint32{
		"100/2001:db8::2": 7,
		"200/2001:db8::3": 42,
	}
	if !reflect.DeepEqual(got, expected) {
		t.Fatalf("reloaded SRPolicyIDs = %v, want %v", got, expected)
	}
}
