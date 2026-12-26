package wasm

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/tetratelabs/wazero"
)

func TestBorrowedCompilationCacheKeepsInstancesIndependent(t *testing.T) {
	ctx := context.Background()
	cache := wazero.NewCompilationCache()
	// Registered first so all instance cleanups run before the cache closes.
	t.Cleanup(func() { _ = cache.Close(ctx) })
	first := mustInstantiate(t, "echo", Config{CompilationCache: cache, ConfigBlob: []byte("first"), NowMonotonic: func() int64 { return 111 }})
	second := mustInstantiate(t, "echo", Config{CompilationCache: cache, ConfigBlob: []byte("second config"), NowMonotonic: func() int64 { return 222 }})
	if !first.mod.Memory().Write(128, []byte{9}) {
		t.Fatal("write first memory")
	}
	value, ok := second.mod.Memory().ReadByte(128)
	if !ok || value != 0 {
		t.Fatal("cached code shared linear memory")
	}
	for _, tc := range []struct {
		inst             *Instance
		configLen, clock uint64
	}{{first, 5, 111}, {second, 13, 222}} {
		for name, want := range map[string]uint64{"config_len": tc.configLen, "read_clock": tc.clock} {
			got, err := tc.inst.mod.ExportedFunction(name).Call(ctx)
			if err != nil || len(got) != 1 || got[0] != want {
				t.Fatalf("%s = %v, %v; want %d", name, got, err, want)
			}
		}
	}
	if err := first.Close(ctx); err != nil {
		t.Fatal(err)
	}
	// Closing one runtime does not close its borrowed cache or another runtime.
	for _, inst := range []*Instance{second, mustInstantiate(t, "echo", Config{CompilationCache: cache})} {
		input := []byte("still independent")
		got, err := inst.HandleEvents(ctx, input)
		if err != nil || !bytes.Equal(got, input) {
			t.Fatalf("instance after close: %q %v", got, err)
		}
	}
}

func TestCompilationCacheStillAdmitsAndConfiguresEachInstance(t *testing.T) {
	ctx := context.Background()
	cache := wazero.NewCompilationCache()
	t.Cleanup(func() { _ = cache.Close(ctx) })
	first := mustInstantiate(t, "apply", Config{CompilationCache: cache, Capabilities: mustCaps(t, "headend")})
	for name, cfg := range map[string]Config{
		"ungranted":         {CompilationCache: cache, Capabilities: mustCaps(t)},
		"configure missing": {CompilationCache: cache, Capabilities: mustCaps(t, "headend"), ConfigBlob: []byte("not supported")},
	} {
		t.Run(name, func(t *testing.T) {
			inst, err := instantiate(t, "apply", cfg)
			if inst != nil {
				_ = inst.Close(ctx)
			}
			if !errors.Is(err, ErrAdmission) {
				t.Fatalf("cached module bypassed fresh admission/configure: %v", err)
			}
		})
	}
	if _, err := first.HandleEvents(ctx, []byte("still admitted")); err != nil {
		t.Fatalf("failed construction closed another runtime's cache: %v", err)
	}
	last := mustInstantiate(t, "apply", Config{CompilationCache: cache, Capabilities: mustCaps(t, "headend")})
	if _, err := last.HandleEvents(ctx, []byte("new host bindings")); err != nil {
		t.Fatal(err)
	}
}

// Compile admits a module as Instantiate does and leaves its code in the
// cache for an instance to run, without running any of it.
func TestCompileIntoTheCacheAnInstanceRuns(t *testing.T) {
	ctx := context.Background()
	cache := wazero.NewCompilationCache()
	t.Cleanup(func() { _ = cache.Close(ctx) })
	if err := Compile(ctx, Config{Module: fixture(t, "echo")}); err == nil {
		t.Fatal("Compile without a cache to keep the code in succeeded")
	}
	if err := Compile(ctx, Config{CompilationCache: cache}); !errors.Is(err, ErrAdmission) {
		t.Fatalf("Compile of an empty module = %v, want ErrAdmission", err)
	}
	if err := Compile(ctx, Config{CompilationCache: cache, Module: fixture(t, "echo"), Limits: Limits{MaxModuleBytes: 8}}); !errors.Is(err, ErrAdmission) {
		t.Fatalf("Compile of a module over its byte limit = %v, want ErrAdmission", err)
	}
	if err := Compile(ctx, Config{CompilationCache: cache, Module: fixture(t, "echo")}); err != nil {
		t.Fatalf("compile: %v", err)
	}
	inst := mustInstantiate(t, "echo", Config{CompilationCache: cache})
	input := []byte("compiled before")
	got, err := inst.HandleEvents(ctx, input)
	if err != nil || !bytes.Equal(got, input) {
		t.Fatalf("instance of a compiled module: %q %v", got, err)
	}
}

// An instance finds in the cache the code Compile left there and compiles
// nothing itself, so the compile a caller runs before its lock is the only
// one. The cache keeps its code in a directory too, which wazero writes
// only when it compiles: with the file removed after Compile, an
// instantiation that compiled again would write it back.
func TestInstantiateFindsWhatCompileLeftInTheCache(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	cache, err := wazero.NewCompilationCacheWithDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cache.Close(ctx) })
	if err := Compile(ctx, Config{CompilationCache: cache, Module: fixture(t, "echo")}); err != nil {
		t.Fatalf("compile: %v", err)
	}
	if n := removeCachedCode(t, dir); n != 1 {
		t.Fatalf("Compile left %d files of code, want 1", n)
	}
	inst := mustInstantiate(t, "echo", Config{CompilationCache: cache})
	if _, err := inst.HandleEvents(ctx, []byte("x")); err != nil {
		t.Fatalf("instance of a compiled module: %v", err)
	}
	if n := removeCachedCode(t, dir); n != 0 {
		t.Fatalf("an instance of a module Compile compiled compiled it again (%d files written)", n)
	}
	// The directory does show a compile: a module Compile never saw is
	// written when its instance compiles it.
	mustInstantiate(t, "apply", Config{CompilationCache: cache, Capabilities: mustCaps(t, "headend")})
	if n := removeCachedCode(t, dir); n != 1 {
		t.Fatalf("an instance that compiled its module wrote %d files, want 1", n)
	}
}

// removeCachedCode removes the files of compiled code under dir and
// reports how many there were.
func removeCachedCode(t *testing.T, dir string) int {
	t.Helper()
	n := 0
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		n++
		return os.Remove(path)
	})
	if err != nil {
		t.Fatal(err)
	}
	return n
}
