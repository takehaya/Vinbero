package demux

import (
	"fmt"
	"slices"
	"sync"
	"testing"
)

// Claims is what the control plane reports for a plugin. It must list every
// codepoint that plugin holds, and only those.
func TestClaimsListsThePluginsCodepoints(t *testing.T) {
	r := NewClaimRegistry(nil)
	if err := r.Claim("acl-prefix", []uint16{0x8001, 0x8002}); err != nil {
		t.Fatalf("claim acl-prefix: %v", err)
	}
	if err := r.Claim("other", []uint16{0x8003}); err != nil {
		t.Fatalf("claim other: %v", err)
	}
	for _, tc := range []struct {
		plugin string
		want   []uint16
	}{
		{"acl-prefix", []uint16{0x8001, 0x8002}},
		{"other", []uint16{0x8003}},
		{"never-claimed", nil},
	} {
		t.Run(tc.plugin, func(t *testing.T) {
			got := slices.Sorted(slices.Values(r.Claims(tc.plugin)))
			if !slices.Equal(got, tc.want) {
				t.Fatalf("Claims(%q) = %v, want %v", tc.plugin, got, tc.want)
			}
		})
	}
}

// An empty plugin name cannot hold a behavior and cannot be released by a
// later registration, so both mutators refuse it.
func TestClaimRegistryRejectsEmptyPluginName(t *testing.T) {
	r := NewClaimRegistry(nil)
	if err := r.Claim("", []uint16{0x8001}); err == nil {
		t.Error("Claim accepted an empty plugin name")
	}
	if err := r.Replace("", []uint16{0x8001}); err == nil {
		t.Error("Replace accepted an empty plugin name")
	}
	if r.IsClaimed(0x8001) {
		t.Error("a rejected claim took effect")
	}
}

// The registry is consulted from the subscription goroutine while plugins
// register, upgrade and release concurrently. Distinct codepoints must all
// be held at the end, and releasing one plugin must leave the others alone.
func TestClaimRegistryConcurrentUse(t *testing.T) {
	r := NewClaimRegistry(nil)
	const plugins = 8
	var wg sync.WaitGroup
	for i := 0; i < plugins; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			plugin := fmt.Sprintf("plugin-%d", i)
			cp := uint16(0x9000 + i)
			if err := r.Claim(plugin, []uint16{cp}); err != nil {
				t.Errorf("claim %s: %v", plugin, err)
				return
			}
			if holder, ok := r.HolderOf(cp); !ok || holder != plugin {
				t.Errorf("HolderOf(%#x) = (%q, %v), want %s", cp, holder, ok, plugin)
			}
			if got := r.Claims(plugin); len(got) != 1 || got[0] != cp {
				t.Errorf("Claims(%s) = %v, want [%#x]", plugin, got, cp)
			}
		}(i)
	}
	wg.Wait()
	for i := 0; i < plugins; i++ {
		if !r.IsClaimed(uint16(0x9000 + i)) {
			t.Fatalf("codepoint %#x was lost under concurrent claims", 0x9000+i)
		}
	}

	// Releasing one plugin must leave every other plugin's codepoints alone.
	r.Release("plugin-0")
	if r.IsClaimed(0x9000) {
		t.Fatal("codepoint 0x9000 survived its plugin's release")
	}
	for i := 1; i < plugins; i++ {
		if !r.IsClaimed(uint16(0x9000 + i)) {
			t.Fatalf("releasing plugin-0 took codepoint %#x from another plugin", 0x9000+i)
		}
	}

	for i := 1; i < plugins; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			r.Release(fmt.Sprintf("plugin-%d", i))
		}(i)
	}
	wg.Wait()
	for i := 0; i < plugins; i++ {
		if r.IsClaimed(uint16(0x9000 + i)) {
			t.Fatalf("codepoint %#x survived its plugin's release", 0x9000+i)
		}
	}
}
