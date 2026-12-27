package cplane

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"sync"

	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	"github.com/tetratelabs/wazero"
	"go.uber.org/zap"
)

var errManagerClosed = errors.New("cplane: manager is closed")

// A cache holds only the current module of one registration name. A replacement
// borrows it while both generations exist; incompatible code keeps no history.
type compilationCacheOwner struct {
	mu    sync.Mutex
	cache wazero.CompilationCache
	refs  int
}

type compilationCacheLease struct {
	mu       sync.Mutex
	owner    *compilationCacheOwner
	released bool
}

func (l *compilationCacheLease) retain() *compilationCacheLease {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.released {
		return nil
	}
	l.owner.mu.Lock()
	defer l.owner.mu.Unlock()
	if l.owner.refs == 0 {
		return nil
	}
	l.owner.refs++
	return &compilationCacheLease{owner: l.owner}
}

func (l *compilationCacheLease) release(ctx context.Context) error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	if l.released {
		l.mu.Unlock()
		return nil
	}
	l.released = true
	l.mu.Unlock()
	l.owner.mu.Lock()
	l.owner.refs--
	last := l.owner.refs == 0
	l.owner.mu.Unlock()
	if last {
		return l.owner.cache.Close(ctx)
	}
	return nil
}

// compile compiles a WASM registration's module into the compilation cache
// its candidate will instantiate from, and returns the cache and the lease
// the candidate holds on it. A native registration has neither.
//
// It runs before registerMu, one registration at a time (compileSlot).
// wazero does not stop a compile when its context ends, so the compile runs
// on a goroutine and a caller whose context ends returns at once. The
// goroutine keeps the slot and the lease until the compile returns, so a
// registration given up on still counts against the one compile at a time.
func (m *Manager) compile(ctx context.Context, reg Registration) (wazero.CompilationCache, *compilationCacheLease, error) {
	if reg.Backend != BackendWASM {
		return nil, nil, nil
	}
	select {
	case m.compileSlot <- struct{}{}:
	case <-ctx.Done():
		return nil, nil, fmt.Errorf("cplane: compile plugin %q: %w", reg.Name, ctx.Err())
	}
	cache, lease := m.registrationCompilationCache(reg)
	done := make(chan error, 1)
	go func() {
		defer func() { <-m.compileSlot }()
		if m.beforeCompile != nil {
			m.beforeCompile()
		}
		done <- wasm.Compile(ctx, wasm.Config{
			Name: reg.Name, Module: reg.Module, Limits: reg.Limits, CompilationCache: cache,
		})
	}()
	select {
	case err := <-done:
		if err != nil {
			_ = lease.release(ctx)
			return nil, nil, err
		}
		return cache, lease, nil
	case <-ctx.Done():
		go func() {
			if err := <-done; err != nil {
				m.logger.Debug("the compile of a registration given up on failed",
					zap.String("plugin", reg.Name), zap.Error(err))
			}
			_ = lease.release(context.Background())
		}()
		return nil, nil, fmt.Errorf("cplane: compile plugin %q: %w", reg.Name, ctx.Err())
	}
}

// A lease keeps the cache open, so the caller need not hold registerMu: a
// borrowed cache stays open while the candidate is compiled and built, and a
// retired generation cannot issue a new lease.
func (m *Manager) registrationCompilationCache(reg Registration) (wazero.CompilationCache, *compilationCacheLease) {
	if reg.Backend != BackendWASM {
		return nil, nil
	}
	m.mu.Lock()
	if old := m.plugins[reg.Name]; sameCompilationAuthority(old, reg) {
		if lease := old.cacheLease.retain(); lease != nil {
			cache := old.compilationCache
			m.mu.Unlock()
			return cache, lease
		}
	}
	m.mu.Unlock()
	cache := wazero.NewCompilationCache()
	return cache, &compilationCacheLease{owner: &compilationCacheOwner{cache: cache, refs: 1}}
}

func sameCompilationAuthority(old *plugin, reg Registration) bool {
	return old != nil && !old.isDead() && old.reg.Backend == BackendWASM && reg.Backend == BackendWASM &&
		bytes.Equal(old.reg.Module, reg.Module) &&
		wasm.DefaultLimits().Merge(old.reg.Limits) == wasm.DefaultLimits().Merge(reg.Limits) &&
		sameInputPolicy(old.reg.Input, reg.Input) &&
		reflect.DeepEqual(old.reg.Families, reg.Families) &&
		reflect.DeepEqual(old.reg.Behaviors, reg.Behaviors) &&
		reflect.DeepEqual(old.reg.Capabilities, reg.Capabilities) && reflect.DeepEqual(old.reg.Scope, reg.Scope)
}

// Cache compatibility must compare owned authority, not caller-mutable slices.
// Input was already cloned by parseInputPolicy; Module and Config by Register.
func ownRegistrationAuthority(reg *Registration) {
	reg.Capabilities = maps.Clone(reg.Capabilities)
	reg.Families = slices.Clone(reg.Families)
	reg.Behaviors = slices.Clone(reg.Behaviors)
	reg.Scope.Locators = slices.Clone(reg.Scope.Locators)
	reg.Scope.VRFs = slices.Clone(reg.Scope.VRFs)
	reg.Scope.ProbeDestinations = slices.Clone(reg.Scope.ProbeDestinations)
	reg.Scope.HeadendPrefixes = slices.Clone(reg.Scope.HeadendPrefixes)
	reg.Scope.HeadendV4Slots = slices.Clone(reg.Scope.HeadendV4Slots)
	reg.Scope.HeadendV6Slots = slices.Clone(reg.Scope.HeadendV6Slots)
	reg.Scope.EndpointSlots = slices.Clone(reg.Scope.EndpointSlots)
	reg.Scope.PrefixSIDSubSubTLVs = slices.Clone(reg.Scope.PrefixSIDSubSubTLVs)
	reg.Scope.LargeCommunityAdmins = slices.Clone(reg.Scope.LargeCommunityAdmins)
	reg.Scope.OpaqueFamilies = slices.Clone(reg.Scope.OpaqueFamilies)
	reg.Scope.AdvertisePrefixes = slices.Clone(reg.Scope.AdvertisePrefixes)
	reg.Scope.Maps = slices.Clone(reg.Scope.Maps)
	reg.Scope.Observe = slices.Clone(reg.Scope.Observe)
	reg.Scope.SRPolicyColors = slices.Clone(reg.Scope.SRPolicyColors)
	reg.Scope.SRPolicyEndpoints = slices.Clone(reg.Scope.SRPolicyEndpoints)
}
