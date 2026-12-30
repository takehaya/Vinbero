package bpf

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
	"golang.org/x/sys/unix"
)

// releaseOps returns MapOperations whose clock the test moves, with a decap
// SID of a control-plane plugin at prefix: aux {1} at the returned index,
// granted VRF ifindex 7.
func releaseOps(t *testing.T, prefix string) (*MapOperations, uint32, func(time.Duration)) {
	t.Helper()
	m := auxTestOps(t)
	now := time.Unix(1000, 0)
	m.sidClock = func() time.Time { return now }
	entry := &SidFunctionEntry{Action: 33}
	if err := m.CreateSidFunction(prefix, entry, NewSidAuxPluginRaw([]byte{1}), releaseOwner); err != nil {
		t.Fatal(err)
	}
	idx := uint32(entry.AuxIndex)
	if err := m.PutEndtVRFGrant(idx, 7); err != nil {
		t.Fatal(err)
	}
	return m, idx, func(d time.Duration) { now = now.Add(d) }
}

var releaseOwner = OwnerPluginBundle("release")

// granted reports whether idx still has the grant releaseOps wrote. A
// failed read, or a grant for another VRF, fails the test: neither is the
// grant gone.
func granted(t *testing.T, m *MapOperations, idx uint32) bool {
	t.Helper()
	var g BpfPluginEndtVrf
	err := m.objs.PluginEndtVrfMap.Lookup(idx, &g)
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return false
	}
	if err != nil {
		t.Fatalf("read the grant of index %d: %v", idx, err)
	}
	if g.VrfIfindex != 7 {
		t.Fatalf("grant of index %d names VRF ifindex %d, want 7", idx, g.VrfIfindex)
	}
	return true
}

// The index an in-place change switched away from keeps its aux, its owner
// and its grant for AuxReleaseGrace, for packets that copied the old entry,
// and is then freed, grant first.
func TestInPlaceChange_KeepsTheOldIndexForTheGracePeriod(t *testing.T) {
	const prefix = "fd00:1:a14::1/128"
	m, idx, advance := releaseOps(t, prefix)
	if _, err := m.UpdateSidFunctionInPlace(prefix, releaseOwner, 33, NewSidAuxPluginRaw([]byte{2}), 7); err != nil {
		t.Fatal(err)
	}
	advance(AuxReleaseGrace - 1)
	m.ReleaseDueAux()
	if aux, err := m.GetSidAux(idx); err != nil || !SidAuxPluginRawEqual(aux, []byte{1}) ||
		m.AuxIndexOwner(idx) != AuxOwnerBuiltin || !granted(t, m, idx) {
		t.Fatalf("within the grace period: aux %v (%v), owner %q, granted %v; want all unchanged",
			aux, err, m.AuxIndexOwner(idx), granted(t, m, idx))
	}
	advance(1)
	if n := m.ReleaseDueAux(); n != 1 || m.AuxIndexOwner(idx) != "" || granted(t, m, idx) {
		t.Fatalf("after the grace period: released %d, owner %q, granted %v; want the index free without its grant",
			n, m.AuxIndexOwner(idx), granted(t, m, idx))
	}
}

// A release whose grant cannot be withdrawn keeps the index, is logged once
// with the index and the SID, also when each try fails with another error,
// and is tried again until it succeeds. A lost one would leave a grant that
// makes VrfDelete refuse until the next start. That holds for the old index
// of an in-place change, for the index of a held SID and for the index an
// upsert replaced alike.
func TestAuxRelease_RetriesAFailedRelease(t *testing.T) {
	const prefix = "fd00:1:a14::2/128"
	for name, change := range map[string]func(*MapOperations) error{
		"changed in place": func(m *MapOperations) error {
			_, err := m.UpdateSidFunctionInPlace(prefix, releaseOwner, 33, nil, 0)
			return err
		},
		"held": func(m *MapOperations) error { return m.DeleteSidFunction(prefix, releaseOwner) },
		"upserted": func(m *MapOperations) error {
			return m.CreateSidFunction(prefix, &SidFunctionEntry{Action: 33}, NewSidAuxPluginRaw([]byte{2}), releaseOwner)
		},
	} {
		t.Run(name, func(t *testing.T) {
			m, idx, advance := releaseOps(t, prefix)
			if err := m.OpenSidIdentities("", zap.NewNop()); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = m.CloseSidIdentities() })
			m.SetSidHoldTime(time.Hour)
			core, logs := observer.New(zap.WarnLevel)
			m.sidLogger = zap.New(core)
			tries := 0
			m.grantDeleteFault = func(uint32) error {
				tries++
				return fmt.Errorf("injected, try %d", tries)
			}
			if err := change(m); err != nil {
				t.Fatal(err)
			}
			for range 3 {
				advance(AuxReleaseGrace)
				if n := m.ReleaseDueAux(); n != 0 || m.AuxIndexOwner(idx) != AuxOwnerBuiltin {
					t.Fatalf("failing release: released %d, owner %q; want the index kept", n, m.AuxIndexOwner(idx))
				}
			}
			var released []observer.LoggedEntry
			for _, e := range logs.All() {
				if e.Message == "aux index of a changed or removed SID not released; trying again" {
					released = append(released, e)
				}
			}
			if len(released) != 1 {
				t.Fatalf("%d log lines of the failed release, want 1: %v", len(released), logs.All())
			}
			if f := released[0].ContextMap(); f["aux_index"] != idx || f["prefix"] != prefix {
				t.Errorf("logged %v, want index %d and %s", f, idx, prefix)
			}
			m.grantDeleteFault = nil
			if n := m.ReleaseDueAux(); n != 1 || m.AuxIndexOwner(idx) != "" || granted(t, m, idx) {
				t.Fatalf("retry: released %d, owner %q, granted %v; want the index free without its grant",
					n, m.AuxIndexOwner(idx), granted(t, m, idx))
			}
		})
	}
}

// A release that keeps failing logs again when it fails at another step:
// a log of the first step alone would hide why the grant stays.
func TestAuxRelease_LogsAFailureAtAnotherStep(t *testing.T) {
	const prefix = "fd00:1:a14::d/128"
	m, idx, advance := releaseOps(t, prefix)
	if _, err := m.UpdateSidFunctionInPlace(prefix, releaseOwner, 33, nil, 0); err != nil {
		t.Fatal(err)
	}
	core, logs := observer.New(zap.WarnLevel)
	m.sidLogger = zap.New(core)
	m.sidReadFault = func() error { return errors.New("injected read") }
	m.grantDeleteFault = func(uint32) error { return errors.New("injected grant delete") }
	advance(AuxReleaseGrace)
	m.ReleaseDueAux()
	m.sidReadFault = nil
	for range 3 {
		if n := m.ReleaseDueAux(); n != 0 || m.AuxIndexOwner(idx) != AuxOwnerBuiltin {
			t.Fatalf("failing release: released %d, owner %q; want the index kept", n, m.AuxIndexOwner(idx))
		}
	}
	var got []string
	for _, e := range logs.FilterMessage("aux index of a changed or removed SID not released; trying again").All() {
		got = append(got, e.ContextMap()["error"].(string))
	}
	if len(got) != 2 || !strings.Contains(got[0], "injected read") || !strings.Contains(got[1], "injected grant delete") {
		t.Fatalf("logged %q, want the failed read once and then the failed grant delete once", got)
	}
}

// H15: an index an entry refers to after all is not released when its
// time comes; it is left to that entry, aux, owner and grant alike.
func TestAuxRelease_LeavesAnIndexAnEntryRefersTo(t *testing.T) {
	const prefix = "fd00:1:a14::3/128"
	m, idx, advance := releaseOps(t, prefix)
	if _, err := m.UpdateSidFunctionInPlace(prefix, releaseOwner, 33, nil, 0); err != nil {
		t.Fatal(err)
	}
	key, err := buildLpmKeyV6("fd00:1:a14::4/128")
	if err != nil {
		t.Fatal(err)
	}
	if err := m.objs.SidFunctionMap.Put(key, &SidFunctionEntry{Action: 33, AuxIndex: uint16(idx)}); err != nil {
		t.Fatal(err)
	}
	advance(AuxReleaseGrace)
	if n := m.ReleaseDueAux(); n != 0 || m.AuxIndexOwner(idx) != AuxOwnerBuiltin || !granted(t, m, idx) || len(m.auxReleases) != 0 {
		t.Fatalf("released %d, owner %q, granted %v, %d waiting; want the index left to the entry",
			n, m.AuxIndexOwner(idx), granted(t, m, idx), len(m.auxReleases))
	}
}

// Only the host's indices wait for a retry. A plugin's index that a held SID
// referred to can be freed by its plugin and go to another SID at once; a
// retry left queued for it would then free that SID's index under it.
func TestAuxRelease_QueuesOnlyTheHostsIndices(t *testing.T) {
	const a, b = "fd00:1:a14::5/128", "fd00:1:a14::6/128"
	m, _, advance := releaseOps(t, "fd00:1:a14::7/128")
	if err := m.OpenSidIdentities("", zap.NewNop()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.CloseSidIdentities() })
	m.SetSidHoldTime(time.Hour)
	tag := AuxOwnerPluginTag(MapTypeEndpoint, EndpointPluginBase)
	idx := boundPluginAux(t, m, tag, a, 1)
	m.grantDeleteFault = func(uint32) error { return errors.New("injected") }
	if err := m.DeleteSidFunction(a, OwnerRPC); err != nil { // held
		t.Fatal(err)
	}
	m.grantDeleteFault = nil
	if err := m.FreePluginAux(idx, tag); err != nil {
		t.Fatal(err)
	}
	entry := &SidFunctionEntry{Action: 33}
	if err := m.CreateSidFunction(b, entry, NewSidAuxPluginRaw([]byte{1}), releaseOwner); err != nil {
		t.Fatal(err)
	}
	if uint32(entry.AuxIndex) != idx {
		t.Fatalf("%s got index %d, want the freed %d", b, entry.AuxIndex, idx)
	}
	if err := m.PutEndtVRFGrant(idx, 7); err != nil {
		t.Fatal(err)
	}
	if _, err := m.UpdateSidFunctionInPlace(b, releaseOwner, 33, NewSidAuxPluginRaw([]byte{2}), 7); err != nil {
		t.Fatal(err)
	}
	advance(AuxReleaseGrace / 2)
	m.ReleaseDueAux()
	if m.AuxIndexOwner(idx) != AuxOwnerBuiltin || !granted(t, m, idx) {
		t.Fatalf("index %d within the grace period of %s: owner %q, granted %v; want both kept",
			idx, b, m.AuxIndexOwner(idx), granted(t, m, idx))
	}
}

// A failed in-place switch releases the new index and its grant, also when
// the entry cannot be read right then: the release is tried again.
func TestAuxRelease_FailedInPlaceSwitchReleasesTheNewIndex(t *testing.T) {
	const prefix = "fd00:1:a14::8/128"
	m, old, _ := releaseOps(t, prefix)
	m.sidPutFault = func(*SidFunctionEntry) error {
		m.sidReadFault = func() error { return errors.New("injected read") }
		return errors.New("injected write")
	}
	if _, err := m.UpdateSidFunctionInPlace(prefix, releaseOwner, 33, NewSidAuxPluginRaw([]byte{2}), 7); err == nil {
		t.Fatal("the in-place change succeeded with a failing entry write")
	}
	m.sidPutFault, m.sidReadFault = nil, nil
	var fresh uint32
	for _, info := range m.ListAuxByOwner("", 0, false) {
		if info.Index != old {
			fresh = info.Index
		}
	}
	if fresh == 0 {
		t.Fatal("the failed change allocated no index, or freed it already")
	}
	m.ReleaseDueAux()
	if m.AuxIndexOwner(fresh) != "" || granted(t, m, fresh) {
		t.Fatalf("new index %d after the retry: owner %q, granted %v; want it free without its grant",
			fresh, m.AuxIndexOwner(fresh), granted(t, m, fresh))
	}
	if m.AuxIndexOwner(old) != AuxOwnerBuiltin || !granted(t, m, old) {
		t.Fatalf("the SID's own index %d: owner %q, granted %v; want both kept", old, m.AuxIndexOwner(old), granted(t, m, old))
	}
}

// An index a start cannot free, as its grant cannot be withdrawn, is tried
// again: that start has nothing else that would free it.
func TestCollectUnreferencedBuiltinAux_RetriesAFailedRelease(t *testing.T) {
	const prefix = "fd00:1:a14::9/128"
	m, idx, _ := releaseOps(t, prefix)
	key, err := buildLpmKeyV6(prefix)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.objs.SidFunctionMap.Delete(key); err != nil { // as a killed run leaves it
		t.Fatal(err)
	}
	m.grantDeleteFault = func(uint32) error { return errors.New("injected") }
	if n, err := m.CollectUnreferencedBuiltinAux(); n != 0 || err != nil || m.AuxIndexOwner(idx) != AuxOwnerBuiltin {
		t.Fatalf("collection with a failing grant delete = %d, %v, owner %q; want the index kept", n, err, m.AuxIndexOwner(idx))
	}
	m.grantDeleteFault = nil
	if n := m.ReleaseDueAux(); n != 1 || m.AuxIndexOwner(idx) != "" || granted(t, m, idx) {
		t.Fatalf("retry: released %d, owner %q, granted %v; want the index free without its grant", n, m.AuxIndexOwner(idx), granted(t, m, idx))
	}
}

// A start whose scan of sid_function_map fails frees nothing; ReleaseDueAux
// makes the scan again, as nothing else would free those indices before the
// next start.
func TestReleaseDueAux_CollectsAfterAFailedStartScan(t *testing.T) {
	const prefix = "fd00:1:a14::a/128"
	m, idx, _ := releaseOps(t, prefix)
	key, err := buildLpmKeyV6(prefix)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.objs.SidFunctionMap.Delete(key); err != nil { // as a killed run leaves it
		t.Fatal(err)
	}
	core, logs := observer.New(zap.WarnLevel)
	m.sidLogger = zap.New(core)
	m.sidReadFault = func() error { return errors.New("injected") }
	if _, err := m.CollectUnreferencedBuiltinAux(); err == nil || m.AuxIndexOwner(idx) != AuxOwnerBuiltin {
		t.Fatalf("collection with a failing scan = %v, owner %q; want an error and the index kept", err, m.AuxIndexOwner(idx))
	}
	for range 3 {
		if n := m.ReleaseDueAux(); n != 0 {
			t.Fatalf("released %d while the scan fails", n)
		}
	}
	// The start logs the failure it was given; the retries add nothing.
	if n := logs.FilterMessage("aux indices no SID refers to not collected; trying again").Len(); n != 0 {
		t.Fatalf("%d warnings from the retries of a start's failed scan, want 0", n)
	}
	m.sidReadFault = nil
	if n := m.ReleaseDueAux(); n != 1 || m.AuxIndexOwner(idx) != "" || granted(t, m, idx) {
		t.Fatalf("retry: released %d, owner %q, granted %v; want the index free without its grant", n, m.AuxIndexOwner(idx), granted(t, m, idx))
	}
}

// A create whose aux write fails keeps its new index when it cannot read the
// entry back (H15). ReleaseDueAux frees it once a read works, and leaves the
// old index of an in-place change to its grace period.
func TestReleaseDueAux_CollectsAnIndexAFailedReadKept(t *testing.T) {
	const changed = "fd00:1:a14::b/128"
	m, waiting, advance := releaseOps(t, changed)
	if _, err := m.UpdateSidFunctionInPlace(changed, releaseOwner, 33, NewSidAuxPluginRaw([]byte{2}), 7); err != nil {
		t.Fatal(err)
	}
	injected := errors.New("injected")
	m.auxPutFault = func(uint32) error {
		m.sidReadFault = func() error { return injected }
		return injected
	}
	entry := &SidFunctionEntry{Action: 33}
	if err := m.CreateSidFunction("fd00:1:a14::c/128", entry, NewSidAuxPluginRaw([]byte{3}), releaseOwner); !errors.Is(err, injected) {
		t.Fatalf("create = %v, want the injected failure", err)
	}
	kept := uint32(entry.AuxIndex)
	if kept == 0 || m.AuxIndexOwner(kept) != AuxOwnerBuiltin {
		t.Fatalf("index %d owner %q after the failed read, want it kept", kept, m.AuxIndexOwner(kept))
	}
	m.auxPutFault = nil
	core, logs := observer.New(zap.WarnLevel)
	m.sidLogger = zap.New(core)
	for range 3 {
		if n := m.ReleaseDueAux(); n != 0 || m.AuxIndexOwner(kept) != AuxOwnerBuiltin {
			t.Fatalf("released %d while the scan fails, owner of the kept index %q", n, m.AuxIndexOwner(kept))
		}
	}
	if n := logs.FilterMessage("aux indices no SID refers to not collected; trying again").Len(); n != 1 {
		t.Fatalf("%d warnings for a scan that keeps failing, want 1", n)
	}
	m.sidReadFault = nil
	if n := m.ReleaseDueAux(); n != 1 || m.AuxIndexOwner(kept) != "" {
		t.Fatalf("released %d, owner of the kept index %q; want it free", n, m.AuxIndexOwner(kept))
	}
	if m.AuxIndexOwner(waiting) != AuxOwnerBuiltin || !granted(t, m, waiting) {
		t.Fatal("the old index of the in-place change was freed within its grace period")
	}
	advance(AuxReleaseGrace)
	if n := m.ReleaseDueAux(); n != 1 || m.AuxIndexOwner(waiting) != "" {
		t.Fatalf("released %d after the grace period, owner %q; want the old index free", n, m.AuxIndexOwner(waiting))
	}
}

// A full trie on an older kernel can lose the old entry when both the
// replacement and the put-back fail. Only the old index needs a scan:
// the failed install has already released its new index.
func TestReleaseDueAux_FreesTheIndexOfAnEntryNotPutBack(t *testing.T) {
	const p = "fd00:1:100::a/128"
	m := holdOps(t, 0, 32)
	aux := NewSidAuxNexthop(nexthopBytes(t, "fd00:1:1::99"))
	old := &SidFunctionEntry{Action: actionEndX}
	if err := m.CreateSidFunctionAs(p, old, aux, OwnerRPC, idA); err != nil {
		t.Fatal(err)
	}
	failLPMWrites(m, m.objs.SidFunctionMap, unix.ENOSPC, unix.ENOMEM, unix.ENOMEM)
	entry := &SidFunctionEntry{Action: actionEndX}
	if err := m.CreateSidFunctionAs(p, entry, aux, OwnerRPC, idA); !errors.Is(err, unix.ENOMEM) {
		t.Fatalf("create = %v, want a failed put-back", err)
	}
	if n := m.ReleaseDueAux(); n != 1 || m.AuxIndexOwner(uint32(old.AuxIndex)) != "" || m.AuxIndexOwner(uint32(entry.AuxIndex)) != "" {
		t.Fatalf("released %d, owner of the old index %q, of the new %q; want both free",
			n, m.AuxIndexOwner(uint32(old.AuxIndex)), m.AuxIndexOwner(uint32(entry.AuxIndex)))
	}
}

// An upsert releases the builtin index of the entry it replaces as a
// removal does: the grant goes before the index is freed, so the next SID
// the index is handed to does not inherit the old decap VRF.
func TestCreateSidFunction_UpsertWithdrawsTheSupersededGrant(t *testing.T) {
	const prefix = "fd00:1:a14:17::1/128"
	m, idx, _ := releaseOps(t, prefix)
	entry := &SidFunctionEntry{Action: 33}
	if err := m.CreateSidFunction(prefix, entry, NewSidAuxPluginRaw([]byte{2}), releaseOwner); err != nil {
		t.Fatal(err)
	}
	if uint32(entry.AuxIndex) == idx {
		t.Fatalf("the upsert kept aux index %d", idx)
	}
	if m.AuxIndexOwner(idx) != "" || granted(t, m, idx) {
		t.Fatalf("superseded index %d: owner %q, granted %v; want it free without its grant",
			idx, m.AuxIndexOwner(idx), granted(t, m, idx))
	}
}

// An upsert that releases an index also drops the record of it an earlier
// release left queued: kept, the record would free the index once it was
// handed to another SID.
func TestCreateSidFunction_UpsertDropsAQueuedRecordOfTheIndex(t *testing.T) {
	const prefix = "fd00:1:a14:17::2/128"
	m, idx, _ := releaseOps(t, prefix)
	key, err := buildInstallLpmKeyV6(prefix)
	if err != nil {
		t.Fatal(err)
	}
	m.releaseAuxAt(key, idx, m.sidNow().Add(time.Hour))
	if err := m.CreateSidFunction(prefix, &SidFunctionEntry{Action: 33}, NewSidAuxPluginRaw([]byte{2}), releaseOwner); err != nil {
		t.Fatal(err)
	}
	if m.AuxIndexOwner(idx) != "" || granted(t, m, idx) {
		t.Fatalf("superseded index %d: owner %q, granted %v; want it free without its grant",
			idx, m.AuxIndexOwner(idx), granted(t, m, idx))
	}
	for _, r := range m.auxReleases {
		if r.idx == idx {
			t.Fatalf("a record of released index %d is still queued", idx)
		}
	}
}

// Fail either clear while preserving the real maps for a retry. An aux
// slot whose owner survived is never handed out again before cleanup.
func TestOwnerAuxClearFailure(t *testing.T) {
	for _, step := range []string{"data", "owner"} {
		t.Run(step, func(t *testing.T) {
			h := newXDPTestHelper(t)
			const prefix = "fd00:1:10::2/128"
			idx := builtinAuxSID(t, h, prefix)
			m := h.mapOps
			objs := *h.objs
			m.objs = &objs
			bad, err := objs.SidAuxMap.Clone()
			if err != nil {
				t.Fatal(err)
			}
			if err := bad.Close(); err != nil {
				t.Fatal(err)
			}
			if step == "data" {
				objs.SidAuxMap = bad
			} else {
				m.auxAlloc.ownerMap.m = bad
			}
			if err := m.DeleteSidFunction(prefix, OwnerBuiltin); err != nil {
				t.Fatal(err)
			}
			if m.AuxIndexOwner(idx) != AuxOwnerBuiltin {
				t.Fatal("released the index despite failed clear")
			}
			var data SidAuxEntry
			if err := h.objs.SidAuxMap.Lookup(idx, &data); err != nil || (data == SidAuxEntry{}) != (step == "owner") {
				t.Fatalf("unexpected aux contents after failed %s clear: %v", step, err)
			}
			now := time.Now()
			m.sidClock = func() time.Time { return now }
			if n := m.ReleaseDueAux(); n != 0 || len(m.auxReleases) != 1 {
				t.Fatalf("retry released %d, pending %d", n, len(m.auxReleases))
			}
			now = now.Add(AuxReleaseTick())
			m.sidReadFault = func() error {
				t.Fatal("repeated the full SID scan one tick after a failed clear")
				return nil
			}
			m.ReleaseDueAux()
			fresh := NewMapOperations(h.objs)
			if err := fresh.RecoverAuxIndices(); err != nil || fresh.AuxIndexOwner(idx) != AuxOwnerBuiltin {
				t.Fatalf("lost owner at restart: %v", err)
			}
			if n, err := fresh.CollectUnreferencedBuiltinAux(); err != nil || n != 1 || fresh.AuxIndexOwner(idx) != "" {
				t.Fatalf("restart released %d indices: %v", n, err)
			}
			if err := h.objs.SidAuxMap.Lookup(idx, &data); err != nil || data != (SidAuxEntry{}) {
				t.Fatalf("aux still populated: %v", err)
			}
		})
	}
}

func TestSidOwnerBeforeReplacement(t *testing.T) {
	h := newXDPTestHelper(t)
	m := h.mapOps
	const prefix = "fd00:1:10::1/128"
	key := mustKey(t, prefix)
	if err := h.objs.SidFunctionMap.Put(key, &SidFunctionEntry{Action: actionEnd}); err != nil {
		t.Fatal(err)
	}
	m.sidPutFault = func(*SidFunctionEntry) error {
		if got, ok, err := m.GetSidFunctionOwner(prefix); err != nil || !ok || got != OwnerRPC {
			t.Errorf("owner at SID write = %q, %v, %v", got, ok, err)
		}
		return unix.ENOMEM
	}
	entry := &SidFunctionEntry{Action: actionEndX}
	aux := NewSidAuxNexthop(nexthopBytes(t, "fd00:1:1::99"))
	if err := m.CreateSidFunction(prefix, entry, aux, OwnerRPC); !errors.Is(err, unix.ENOMEM) {
		t.Fatalf("SID replace error = %v", err)
	}
	idx := uint32(entry.AuxIndex)
	var got SidAuxEntry
	if err := h.objs.SidAuxMap.Lookup(idx, &got); err != nil || got != (SidAuxEntry{}) || m.AuxIndexOwner(idx) != "" {
		t.Errorf("aux %d not cleared before release, owner %q, err %v", idx, m.AuxIndexOwner(idx), err)
	}
}
