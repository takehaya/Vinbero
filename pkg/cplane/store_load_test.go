package cplane

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
)

// writeLoadManifest writes m as name's manifest directly, bypassing Save so a
// test can describe a manifest this daemon would not write.
func writeLoadManifest(t *testing.T, s *Store, name string, m manifest) {
	t.Helper()
	body, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("encode manifest: %v", err)
	}
	if err := os.WriteFile(s.manifestPath(name), body, 0o600); err != nil {
		t.Fatalf("write manifest: %v", err)
	}
}

// writeLoadModule writes body to the module file a manifest names.
func writeLoadModule(t *testing.T, s *Store, file string, body []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(s.Dir(), file), body, 0o600); err != nil {
		t.Fatalf("write module: %v", err)
	}
}

// loadableModuleName is a module name modulePathFor accepts for the plugin.
func loadableModuleName(name string) string {
	return name + "-0123456789abcdef.wasm"
}

// TestStoreLoadRefusesInvalidManifests pins which manifests load refuses and
// the reason it reports, one refusal per case.
func TestStoreLoadRefusesInvalidManifests(t *testing.T) {
	const name = "p"
	cases := []struct {
		name    string
		load    string
		setup   func(*testing.T, *Store)
		wantErr string
	}{
		{
			name:    "unsafe bundle name",
			load:    "../escape",
			wantErr: "cplane store: invalid plugin bundle name",
		},
		{
			name:    "manifest missing",
			load:    name,
			wantErr: `cplane store: read manifest for "p"`,
		},
		{
			name: "manifest is not JSON",
			setup: func(t *testing.T, s *Store) {
				if err := os.WriteFile(s.manifestPath(name), []byte("{not json"), 0o600); err != nil {
					t.Fatalf("write manifest: %v", err)
				}
			},
			load:    name,
			wantErr: `cplane store: decode manifest for "p"`,
		},
		{
			name: "unknown version",
			setup: func(t *testing.T, s *Store) {
				writeLoadManifest(t, s, name, manifest{Version: 99, Name: name})
			},
			load:    name,
			wantErr: `cplane store: manifest for "p" is version 99 and this daemon writes version 2`,
		},
		{
			name: "input policy with the store version",
			setup: func(t *testing.T, s *Store) {
				writeLoadManifest(t, s, name, manifest{Version: storeManifestVersion, Name: name, Input: &v1.CplaneInputPolicy{MaxPaths: 4}})
			},
			load:    name,
			wantErr: `cplane store: manifest for "p" is version 2 and this daemon writes version 2`,
		},
		{
			name: "version 4 without a native backend",
			setup: func(t *testing.T, s *Store) {
				writeLoadManifest(t, s, name, manifest{Version: nativeManifestVersion, Name: name, Backend: BackendWASM})
			},
			load:    name,
			wantErr: "cplane store: version 4 requires a native backend",
		},
		{
			name: "WASM manifest carrying a native identity",
			setup: func(t *testing.T, s *Store) {
				writeLoadManifest(t, s, name, manifest{Version: storeManifestVersion, Name: name, NativeID: "native.id"})
			},
			load:    name,
			wantErr: "cplane store: WASM manifest has native identity",
		},
		{
			name: "invalid native manifest",
			setup: func(t *testing.T, s *Store) {
				writeLoadManifest(t, s, name, manifest{
					Version: nativeManifestVersion, Name: name, Backend: BackendNative,
					NativeID: "native.id", NativeVersion: "1",
				})
			},
			load:    name,
			wantErr: "cplane store: invalid native manifest",
		},
		{
			name: "unknown backend",
			setup: func(t *testing.T, s *Store) {
				writeLoadManifest(t, s, name, manifest{Version: storeManifestVersion, Name: name, Backend: "elf"})
			},
			load:    name,
			wantErr: `cplane store: unknown backend "elf"`,
		},
		{
			name: "unknown family",
			setup: func(t *testing.T, s *Store) {
				writeLoadModule(t, s, loadableModuleName(name), []byte("module"))
				writeLoadManifest(t, s, name, manifest{
					Version: storeManifestVersion, Name: name,
					Module: loadableModuleName(name), Families: []string{"bogus"},
				})
			},
			load:    name,
			wantErr: `cplane store: manifest for "p": unknown BGP family "bogus"`,
		},
		{
			name: "unknown capability",
			setup: func(t *testing.T, s *Store) {
				writeLoadModule(t, s, loadableModuleName(name), []byte("module"))
				writeLoadManifest(t, s, name, manifest{
					Version: storeManifestVersion, Name: name,
					Module: loadableModuleName(name), Capabilities: []string{"root"},
				})
			},
			load:    name,
			wantErr: `cplane store: manifest for "p": wasm: module rejected: unknown capability "root"`,
		},
		{
			name: "invalid scope",
			setup: func(t *testing.T, s *Store) {
				writeLoadModule(t, s, loadableModuleName(name), []byte("module"))
				writeLoadManifest(t, s, name, manifest{
					Version: storeManifestVersion, Name: name, Module: loadableModuleName(name),
					Scope: &manifestScope{HeadendPrefixes: []string{"not-a-prefix"}},
				})
			},
			load:    name,
			wantErr: `cplane store: manifest for "p": cplane scope: headend prefix "not-a-prefix"`,
		},
		{
			name: "module file missing",
			setup: func(t *testing.T, s *Store) {
				writeLoadManifest(t, s, name, manifest{
					Version: storeManifestVersion, Name: name, Module: loadableModuleName(name),
				})
			},
			load:    name,
			wantErr: `cplane store: read module for "p"`,
		},
		{
			name: "module outside the store",
			setup: func(t *testing.T, s *Store) {
				writeLoadManifest(t, s, name, manifest{
					Version: storeManifestVersion, Name: name, Module: "../elsewhere.wasm",
				})
			},
			load:    name,
			wantErr: `cplane store: manifest for "p" names module "../elsewhere.wasm", which belongs to another plugin`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := newTestStore(t)
			if tc.setup != nil {
				tc.setup(t, s)
			}
			reg, err := s.load(tc.load)
			if err == nil {
				t.Fatalf("load accepted the manifest and returned %+v", reg)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %q, want %q", err, tc.wantErr)
			}
			if !reflect.DeepEqual(reg, Registration{}) {
				t.Errorf("failed load returned %+v, want the zero Registration", reg)
			}
		})
	}
}

// TestStoreLoadReportsTheFirstError pins the validation order: a manifest
// with several faults reports the one the earlier check finds.
func TestStoreLoadReportsTheFirstError(t *testing.T) {
	const name = "p"
	cases := []struct {
		name    string
		setup   func(*testing.T, *Store)
		wantErr string
	}{
		{
			name: "version is checked before the backend",
			setup: func(t *testing.T, s *Store) {
				writeLoadManifest(t, s, name, manifest{Version: 99, Name: name, Backend: "elf"})
			},
			wantErr: `is version 99`,
		},
		{
			name: "backend is checked before families",
			setup: func(t *testing.T, s *Store) {
				writeLoadManifest(t, s, name, manifest{
					Version: storeManifestVersion, Name: name, Backend: "elf",
					Families: []string{"bogus"}, Capabilities: []string{"root"},
				})
			},
			wantErr: `cplane store: unknown backend "elf"`,
		},
		{
			name: "the module is read before families are parsed",
			setup: func(t *testing.T, s *Store) {
				writeLoadManifest(t, s, name, manifest{
					Version: storeManifestVersion, Name: name, Module: loadableModuleName(name),
					Families: []string{"bogus"},
				})
			},
			wantErr: `cplane store: read module for "p"`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := newTestStore(t)
			tc.setup(t, s)
			if _, err := s.load(name); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %v, want %q", err, tc.wantErr)
			}
		})
	}
}

// TestStoreLoadRestoresNativeWithoutAModule pins that a valid native manifest
// restores its identity and needs no module file.
func TestStoreLoadRestoresNativeWithoutAModule(t *testing.T) {
	const name = "p"
	s := newTestStore(t)
	writeLoadManifest(t, s, name, manifest{
		Version: nativeManifestVersion, Name: name, Backend: BackendNative,
		NativeID: "native.id", NativeVersion: "1", NativeIdentity: "identity",
	})

	reg, err := s.load(name)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if reg.Backend != BackendNative || reg.NativeID != "native.id" ||
		reg.NativeVersion != "1" || reg.NativeIdentity != "identity" {
		t.Errorf("native identity = %+v, want the manifest's", reg)
	}
	if len(reg.Module) != 0 {
		t.Errorf("module = %q, want none for a native registration", reg.Module)
	}
}

// TestStoreLoadRestoresLegacyWASMDefaults pins how a manifest with no backend,
// no scope, and an empty module is restored, and that the persisted tick and
// limit units come back as durations and byte counts.
func TestStoreLoadRestoresLegacyWASMDefaults(t *testing.T) {
	const name = "p"
	s := newTestStore(t)
	writeLoadModule(t, s, loadableModuleName(name), nil)
	writeLoadManifest(t, s, name, manifest{
		Version:        storeManifestVersion,
		Name:           name,
		Module:         loadableModuleName(name),
		TickMillis:     1500,
		MaxModuleBytes: 4096,
		MaxMemoryPages: 3,
		CallTimeoutMs:  250,
		MaxBufferBytes: 1024,
		Families:       []string{string(bgp.FamilyVPNv4)},
		Capabilities:   []string{string(wasm.CapHeadend)},
	})

	reg, err := s.load(name)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if reg.Backend != BackendWASM {
		t.Errorf("backend = %q, want %q for a manifest with no backend", reg.Backend, BackendWASM)
	}
	if len(reg.Module) != 0 {
		t.Errorf("module = %q, want the empty module the manifest names", reg.Module)
	}
	if reg.TickInterval != 1500*time.Millisecond {
		t.Errorf("tick interval = %s, want 1.5s", reg.TickInterval)
	}
	wantLimits := wasm.Limits{
		MaxModuleBytes: 4096,
		MaxMemoryPages: 3,
		CallTimeout:    250 * time.Millisecond,
		MaxBufferBytes: 1024,
	}
	if reg.Limits != wantLimits {
		t.Errorf("limits = %+v, want %+v", reg.Limits, wantLimits)
	}
	if len(reg.Families) != 1 || reg.Families[0] != bgp.FamilyVPNv4 {
		t.Errorf("families = %v, want vpnv4", reg.Families)
	}
	if !reg.Capabilities.Has(wasm.CapHeadend) {
		t.Errorf("capabilities = %v, want headend", reg.Capabilities.Names())
	}
	// No scope block restores as the empty scope, which permits nothing.
	if err := reg.Scope.CheckHeadend(AFv4, "10.0.0.0/24", 16); err == nil {
		t.Error("a manifest with no scope restored a grant")
	}
}
