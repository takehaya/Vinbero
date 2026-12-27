package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/netresource"
)

func recordedRequest(mapType string, slot uint32, elf string) *v1.PluginRegisterRequest {
	return &v1.PluginRegisterRequest{MapType: mapType, Index: slot, Program: "prog", BpfElf: []byte(elf)}
}

// A registration is recorded per slot and read back whole, a later one
// for the same slot replaces it, and take removes it and returns what put
// writes back.
func TestPluginRecordsRoundTrip(t *testing.T) {
	s := &pluginRecords{dir: filepath.Join(t.TempDir(), "xdp-plugins")}
	if recs, errs := s.list(); len(recs) != 0 || len(errs) != 0 {
		t.Fatalf("a missing directory lists %v, %v", recs, errs)
	}
	for _, req := range []*v1.PluginRegisterRequest{
		recordedRequest(bpf.MapTypeHeadendV4, 17, "older"),
		recordedRequest(bpf.MapTypeEndpoint, 33, "elf33"),
		recordedRequest(bpf.MapTypeHeadendV4, 17, "elf17"),
	} {
		if err := s.save(req, true); err != nil {
			t.Fatal(err)
		}
	}
	recs, errs := s.list()
	if len(errs) != 0 || len(recs) != 2 {
		t.Fatalf("list = %+v, %v", recs, errs)
	}
	if recs[0].MapType != bpf.MapTypeEndpoint || string(recs[0].ELF) != "elf33" ||
		recs[1].MapType != bpf.MapTypeHeadendV4 || string(recs[1].ELF) != "elf17" {
		t.Fatalf("records %+v", recs)
	}
	sum := sha256.Sum256([]byte("elf33"))
	if recs[0].SHA256 != hex.EncodeToString(sum[:]) || recs[0].Program != "prog" || recs[0].Slot != 33 {
		t.Fatalf("record %+v", recs[0])
	}

	body, err := s.take(bpf.MapTypeEndpoint, 33)
	if err != nil || body == nil {
		t.Fatalf("take = %q, %v", body, err)
	}
	if recs, _ := s.list(); len(recs) != 1 {
		t.Fatalf("after take: %+v", recs)
	}
	if again, err := s.take(bpf.MapTypeEndpoint, 33); err != nil || again != nil {
		t.Fatalf("second take = %q, %v", again, err)
	}
	if err := s.put(bpf.MapTypeEndpoint, 33, body); err != nil {
		t.Fatal(err)
	}
	if recs, _ := s.list(); len(recs) != 2 {
		t.Fatalf("after put: %+v", recs)
	}

	var none *pluginRecords
	if err := none.save(recordedRequest(bpf.MapTypeEndpoint, 33, "x"), true); err != nil {
		t.Fatal(err)
	}
	if body, err := none.take(bpf.MapTypeEndpoint, 33); body != nil || err != nil {
		t.Fatal("a nil record store kept something")
	}
}

// A record that does not hold together is reported and skipped; the
// others are still read.
func TestPluginRecordsSkipBadRecords(t *testing.T) {
	s := &pluginRecords{dir: t.TempDir()}
	if err := s.save(recordedRequest(bpf.MapTypeEndpoint, 33, "good"), true); err != nil {
		t.Fatal(err)
	}
	valid := newPluginRecord(recordedRequest(bpf.MapTypeEndpoint, 34, "elf"), true)
	write := func(name string, v any) {
		t.Helper()
		body, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(s.dir, name), body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	tampered := valid
	tampered.ELF = []byte("other")
	write("endpoint-34.json", tampered)
	write("endpoint-35.json", valid)
	old := valid
	old.Version = 2
	write("endpoint-36.json", old)
	reserved := newPluginRecord(recordedRequest(bpf.MapTypeEndpoint, 5, "elf"), true)
	write("endpoint-5.json", reserved)
	write("endpoint-37.json", map[string]any{"version": 1, "extra": true})
	if err := os.WriteFile(filepath.Join(s.dir, "endpoint-38.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.dir, "notes.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	recs, errs := s.list()
	if len(recs) != 1 || recs[0].Slot != 33 || len(errs) != 6 {
		t.Fatalf("list = %+v, errors %v", recs, errs)
	}
}

// An unregister names its slot before anything is read or removed: a map
// type that is not one cannot reach a file outside the record directory.
func TestPluginUnregisterRefusesInvalidSlotBeforeTouchingRecords(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(dir, "outside-33.json")
	if err := os.WriteFile(outside, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := NewPluginServer(nil, nil, bpf.ROEnforceEnforce, zap.NewNop())
	s.SetRecordDir(filepath.Join(dir, "xdp-plugins"))
	for _, req := range []*v1.PluginUnregisterRequest{
		{MapType: "../outside", Index: 33},
		{MapType: bpf.MapTypeEndpoint, Index: 5},
	} {
		_, err := s.PluginUnregister(context.Background(), connect.NewRequest(req))
		if connect.CodeOf(err) != connect.CodeInvalidArgument {
			t.Fatalf("unregister %+v: %v", req, err)
		}
	}
	if _, err := os.Stat(outside); err != nil {
		t.Fatalf("a file outside the record directory was touched: %v", err)
	}
}

// A malformed ELF, or a slot that is not one, is refused as an invalid
// argument before any record is read or written: the slot's record stays
// as it was even when the record directory cannot be written.
func TestPluginRegisterRefusesBeforeRecording(t *testing.T) {
	s := NewPluginServer(nil, nil, bpf.ROEnforceEnforce, zap.NewNop())
	s.SetRecordDir(t.TempDir())
	if err := s.records.save(recordedRequest(bpf.MapTypeEndpoint, 33, "earlier"), true); err != nil {
		t.Fatal(err)
	}
	earlier, _ := s.records.peek(bpf.MapTypeEndpoint, 33)
	s.records.write = func(string, []byte) error { return errors.New("read-only file system") }
	for _, req := range []*v1.PluginRegisterRequest{
		recordedRequest(bpf.MapTypeEndpoint, 33, "not an ELF"),
		recordedRequest(bpf.MapTypeEndpoint, 5, "x"),
	} {
		_, err := s.PluginRegister(context.Background(), connect.NewRequest(req))
		if connect.CodeOf(err) != connect.CodeInvalidArgument {
			t.Fatalf("register %s %d: %v", req.MapType, req.Index, err)
		}
	}
	if now, _ := s.records.peek(bpf.MapTypeEndpoint, 33); string(now) != string(earlier) {
		t.Fatal("a refused registration changed the slot's record")
	}
}

// scriptedWrites makes the record writes behave as listed, one entry per
// write: "ok" writes, "fail" fails before anything is written, "after"
// writes (the rename is done) and then fails, as a directory fsync would.
func scriptedWrites(t *testing.T, script ...string) func(string, []byte) error {
	t.Helper()
	n := 0
	return func(path string, body []byte) error {
		step := "ok"
		if n < len(script) {
			step = script[n]
		}
		n++
		switch step {
		case "fail":
			return errors.New("write failed")
		case "after":
			if err := netresource.WriteFileAtomic(path, body); err != nil {
				return err
			}
			return errors.New("sync failed after the rename")
		}
		return netresource.WriteFileAtomic(path, body)
	}
}

// Every failure point of a registration that replaces program A with B,
// against the invariant: after the call returns, the next start loads into
// the slot exactly the program the slot holds, or loads nothing (an
// incomplete record, logged); it never loads a program the slot does not
// hold. The kernel slot is a map here, so this runs without root; the
// fixture is a real plugin ELF because the checks before any record is
// written parse and validate it.
func TestPluginRegisterFailurePointsKeepTheInvariant(t *testing.T) {
	elf, err := os.ReadFile(recordFixture)
	if errors.Is(err, os.ErrNotExist) {
		t.Skip("build the plugin fixture: make -C sdk/examples/plugin-end")
	}
	if err != nil {
		t.Fatal(err)
	}
	const slot = 33
	progA := &v1.PluginRegisterRequest{MapType: bpf.MapTypeEndpoint, Index: slot, Program: "plugin_end", BpfElf: elf}
	progB := &v1.PluginRegisterRequest{MapType: bpf.MapTypeEndpoint, Index: slot, Program: "plugin_end",
		BpfElf: append(append([]byte(nil), elf...), 0)} // the same program, other bytes: another sha256
	sum := func(r *v1.PluginRegisterRequest) string {
		h := sha256.Sum256(r.BpfElf)
		return hex.EncodeToString(h[:])
	}

	for _, tc := range []struct {
		name     string
		writes   []string // the record writes after A is registered
		loadFail bool
		wantErr  bool
		wantSlot *v1.PluginRegisterRequest // the slot after the call
		wantNext *v1.PluginRegisterRequest // what the next start loads; nil: nothing
	}{
		{"success", nil, false, false, progB, progB},
		{"incomplete write fails", []string{"fail"}, false, true, progA, progA},
		{"incomplete write renamed, sync fails", []string{"after"}, false, true, progA, progA},
		{"incomplete write renamed, sync fails, write-back fails", []string{"after", "fail"}, false, true, progA, nil},
		{"load fails", nil, true, true, progA, progA},
		{"load fails, write-back fails", []string{"ok", "fail"}, true, true, progA, nil},
		{"complete write fails", []string{"ok", "fail"}, false, true, progB, nil},
		{"complete write renamed, sync fails", []string{"ok", "after"}, false, true, progB, progB},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			kernel := map[uint32]string{}
			loadFail := false
			s := NewPluginServer(nil, nil, bpf.ROEnforceEnforce, zap.NewNop())
			s.SetRecordDir(dir)
			s.loadFn = func(msg *v1.PluginRegisterRequest, _ *preparedPlugin) error {
				if loadFail {
					return connect.NewError(connect.CodeInvalidArgument, errors.New("verifier refused"))
				}
				kernel[msg.Index] = sum(msg)
				return nil
			}
			if _, err := s.PluginRegister(context.Background(), connect.NewRequest(progA)); err != nil {
				t.Fatalf("register A: %v", err)
			}
			s.records.write = scriptedWrites(t, tc.writes...)
			loadFail = tc.loadFail
			_, err := s.PluginRegister(context.Background(), connect.NewRequest(progB))
			if (err != nil) != tc.wantErr {
				t.Fatalf("register B: %v, want error %v", err, tc.wantErr)
			}
			if kernel[slot] != sum(tc.wantSlot) {
				t.Fatalf("the slot holds %s, want %s", kernel[slot], sum(tc.wantSlot))
			}
			// When the slot holds B but its record could not be completed and
			// synced, the error must not promise an empty slot: a complete
			// record whose sync failed is normally loaded again.
			if err != nil && tc.wantSlot == progB && !strings.Contains(err.Error(), "if the record survived") {
				t.Fatalf("the error misstates what the next start does: %v", err)
			}

			// The next start, over the same records.
			restarted := map[uint32]string{}
			next := NewPluginServer(nil, nil, bpf.ROEnforceEnforce, zap.NewNop())
			next.SetRecordDir(dir)
			next.loadFn = func(msg *v1.PluginRegisterRequest, _ *preparedPlugin) error {
				restarted[msg.Index] = sum(msg)
				return nil
			}
			next.RestoreRecorded()
			loaded, ok := restarted[slot]
			if ok && loaded != kernel[slot] {
				t.Fatalf("the next start loads %s, but the slot held %s", loaded, kernel[slot])
			}
			if tc.wantNext == nil {
				if ok {
					t.Fatalf("the next start loads %s, want nothing", loaded)
				}
				return
			}
			if loaded != sum(tc.wantNext) {
				t.Fatalf("the next start loads %q, want %s", loaded, sum(tc.wantNext))
			}
		})
	}
}

// net/http recovers from a panic in a handler. A loader that panics before it
// changes the slot must leave the record as it was, like one that returns an
// error. From the change on, the slot may hold the new program, and neither
// record is right: the next start must load nothing.
func TestPluginRegisterPanicKeepsTheInvariant(t *testing.T) {
	elf, err := os.ReadFile(recordFixture)
	if errors.Is(err, os.ErrNotExist) {
		t.Skip("build the plugin fixture: make -C sdk/examples/plugin-end")
	}
	if err != nil {
		t.Fatal(err)
	}
	const slot = 32
	// A is in the slot, and registering B panics. B is A's ELF with a byte
	// more, which the parser ignores, so that the two have other digests.
	req := &v1.PluginRegisterRequest{MapType: bpf.MapTypeEndpoint, Index: slot, Program: "plugin_end", BpfElf: elf}
	reqB := &v1.PluginRegisterRequest{MapType: bpf.MapTypeEndpoint, Index: slot, Program: "plugin_end",
		BpfElf: append(slices.Clip(elf), 0)}
	for _, tc := range []struct {
		name        string
		slotWritten bool
		wantLoads   int
	}{
		{"before the slot changes", false, 1},
		{"while the slot changes", true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			s := NewPluginServer(nil, nil, bpf.ROEnforceEnforce, zap.NewNop())
			s.SetRecordDir(dir)
			// Registering A changes the slot, as load does, which leaves the
			// mark set: B's registration has to start from a clear one.
			s.loadFn = func(*v1.PluginRegisterRequest, *preparedPlugin) error {
				s.slotWritten = true
				return nil
			}
			if _, err := s.PluginRegister(context.Background(), connect.NewRequest(req)); err != nil {
				t.Fatal(err)
			}

			s.loadFn = func(*v1.PluginRegisterRequest, *preparedPlugin) error {
				if tc.slotWritten {
					s.slotWritten = true
				}
				panic("loader")
			}
			func() {
				defer func() {
					if recover() == nil {
						t.Error("the panic was swallowed")
					}
				}()
				_, _ = s.PluginRegister(context.Background(), connect.NewRequest(reqB))
			}()

			loads := 0
			next := NewPluginServer(nil, nil, bpf.ROEnforceEnforce, zap.NewNop())
			next.SetRecordDir(dir)
			next.loadFn = func(msg *v1.PluginRegisterRequest, _ *preparedPlugin) error {
				loads++
				if !bytes.Equal(msg.BpfElf, req.BpfElf) {
					t.Error("the next start loads B, which never was in the slot")
				}
				return nil
			}
			next.RestoreRecorded()
			if loads != tc.wantLoads {
				t.Errorf("the next start loads %d programs, want %d", loads, tc.wantLoads)
			}

			// The slot lock was released, and the slot can be registered again.
			s.loadFn = func(*v1.PluginRegisterRequest, *preparedPlugin) error { return nil }
			if _, err := s.PluginRegister(context.Background(), connect.NewRequest(req)); err != nil {
				t.Errorf("register after the panic: %v", err)
			}
		})
	}
}

// The same with the real loader: the hook that runs after the slot has changed
// panics, so the slot holds a program the old record does not name.
func TestPluginRegisterPanicAfterSlotChangeBPF(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root for BPF_PROG_LOAD")
	}
	elf, err := os.ReadFile(recordFixture)
	if errors.Is(err, os.ErrNotExist) {
		t.Skip("build the plugin fixture: make -C sdk/examples/plugin-end")
	}
	if err != nil {
		t.Fatal(err)
	}
	objs, err := bpf.ReadCollection(nil, nil)
	if err != nil {
		t.Fatalf("ReadCollection: %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	mapOps := bpf.NewMapOperations(objs)
	dir := t.TempDir()
	s := NewPluginServer(mapOps, nil, bpf.ROEnforceEnforce, zap.NewNop())
	s.SetRecordDir(dir)
	const slot = 34
	req := &v1.PluginRegisterRequest{MapType: bpf.MapTypeEndpoint, Index: slot, Program: "plugin_end", BpfElf: elf}
	if _, err := s.PluginRegister(context.Background(), connect.NewRequest(req)); err != nil {
		t.Fatalf("register: %v", err)
	}
	idA, err := slotProgram(objs, slot)
	if err != nil || idA == 0 {
		t.Fatalf("A is not in the slot: %d, %v", idA, err)
	}

	mapOps.SetEndpointSlotHooks(func(uint32) { panic("hook") }, nil)
	reqB := &v1.PluginRegisterRequest{MapType: bpf.MapTypeEndpoint, Index: slot, Program: "plugin_end",
		BpfElf: append(slices.Clip(elf), 0)}
	func() {
		defer func() {
			if r := recover(); r != "hook" {
				t.Errorf("recovered %v, want the hook's panic", r)
			}
		}()
		_, _ = s.PluginRegister(context.Background(), connect.NewRequest(reqB))
	}()
	if idB, err := slotProgram(objs, slot); err != nil || idB == 0 || idB == idA {
		t.Fatalf("the slot holds %d (A was %d), want B: %v", idB, idA, err)
	}
	// The slot holds B, which the registry never described: it must not go
	// on listing A, nor encode the slot's aux with A's type.
	for _, e := range s.SnapshotEntries(bpf.MapTypeEndpoint) {
		if e.Slot == slot {
			t.Errorf("the slot is still listed as %q after the panic", e.Program)
		}
	}

	next := NewPluginServer(nil, nil, bpf.ROEnforceEnforce, zap.NewNop())
	next.SetRecordDir(dir)
	next.loadFn = func(*v1.PluginRegisterRequest, *preparedPlugin) error {
		t.Error("the next start loads a program")
		return nil
	}
	next.RestoreRecorded()
}

// A recorded program that cannot be loaded leaves its slot empty and its
// record in place, so a later start tries again; the others load.
func TestRestoreRecordedSkipsUnloadable(t *testing.T) {
	s := NewPluginServer(nil, nil, bpf.ROEnforceEnforce, zap.NewNop())
	s.SetRecordDir(t.TempDir())
	if err := s.records.save(recordedRequest(bpf.MapTypeEndpoint, 33, "not an ELF"), true); err != nil {
		t.Fatal(err)
	}
	if n := s.RestoreRecorded(); n != 0 {
		t.Fatalf("loaded %d", n)
	}
	if recs, _ := s.records.list(); len(recs) != 1 {
		t.Fatal("the record of an unloadable program was dropped")
	}
	if len(s.SnapshotNames(bpf.MapTypeEndpoint)) != 0 {
		t.Fatal("an unloadable program was registered")
	}
}

const recordFixture = "../../sdk/examples/plugin-end/plugin.o"

// slotProgram returns the id of the program in an endpoint slot.
func slotProgram(objs *bpf.BpfObjects, slot uint32) (uint32, error) {
	var id uint32
	err := objs.SidEndpointProgs.Lookup(slot, &id)
	return id, err
}

// TestRestoreRecordedLoadsTheRegisteredProgramBPF registers a plugin over the
// RPC, then starts a second plugin service over a new collection, whose
// PROG_ARRAY slots are empty as after a restart, and has it load the record:
// the same program is in the same slot again. Unregistering removes the
// record; an unregister whose removal fails puts it back, and one of an
// already empty slot drops a stale record.
func TestRestoreRecordedLoadsTheRegisteredProgramBPF(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root for BPF_PROG_LOAD")
	}
	elf, err := os.ReadFile(recordFixture)
	if errors.Is(err, os.ErrNotExist) {
		t.Skip("build the plugin fixture: make -C sdk/examples/plugin-end")
	}
	if err != nil {
		t.Fatal(err)
	}
	// Exercise registration and restore with the original SDK declaration.
	spec, err := bpf.LoadPluginCollectionSpec(elf)
	if err != nil {
		t.Fatal(err)
	}
	if m := spec.Maps["sr_policy_map"]; m == nil || m.KeySize != 4 || m.ValueSize != 164 || spec.Maps["sr_policy_lists_map"] != nil {
		t.Fatal("plugin fixture must retain the single-list ABI")
	}
	dir := t.TempDir()
	start := func() (*PluginServer, *bpf.MapOperations, *bpf.BpfObjects) {
		t.Helper()
		objs, err := bpf.ReadCollection(nil, nil)
		if err != nil {
			t.Fatalf("ReadCollection: %v", err)
		}
		t.Cleanup(func() { _ = objs.Close() })
		mapOps := bpf.NewMapOperations(objs)
		s := NewPluginServer(mapOps, nil, bpf.ROEnforceEnforce, zap.NewNop())
		s.SetRecordDir(dir)
		return s, mapOps, objs
	}
	const slot = 33
	req := &v1.PluginRegisterRequest{MapType: bpf.MapTypeEndpoint, Index: slot, Program: "plugin_end", BpfElf: elf}
	ctx := context.Background()

	first, _, _ := start()
	if _, err := first.PluginRegister(ctx, connect.NewRequest(req)); err != nil {
		t.Fatalf("register: %v", err)
	}

	next, mapOps, objs := start()
	if ready, _ := mapOps.EndpointPluginReady(slot); ready {
		t.Fatal("a new collection started with the slot filled")
	}
	if n := next.RestoreRecorded(); n != 1 {
		t.Fatalf("loaded %d records", n)
	}
	if ready, err := mapOps.EndpointPluginReady(slot); !ready || err != nil {
		t.Fatalf("slot after restore: %v, %v", ready, err)
	}
	if next.SnapshotNames(bpf.MapTypeEndpoint)[slot] != "plugin_end" {
		t.Fatalf("registry after restore: %v", next.SnapshotNames(bpf.MapTypeEndpoint))
	}

	// A registration whose record cannot be written is refused: the slot
	// keeps its program and its record, so the next start loads what the
	// slot holds.
	before, err := slotProgram(objs, slot)
	if err != nil {
		t.Fatal(err)
	}
	recorded, _ := next.records.peek(bpf.MapTypeEndpoint, slot)
	next.records.write = func(string, []byte) error { return errors.New("read-only file system") }
	if _, err := next.PluginRegister(ctx, connect.NewRequest(req)); err == nil {
		t.Fatal("a registration whose record could not be written succeeded")
	}
	next.records.write = nil
	if after, err := slotProgram(objs, slot); err != nil || after != before {
		t.Fatalf("the slot changed from program %d to %d (%v)", before, after, err)
	}
	if now, _ := next.records.peek(bpf.MapTypeEndpoint, slot); string(now) != string(recorded) {
		t.Fatal("the slot's record changed")
	}

	unregister := connect.NewRequest(&v1.PluginUnregisterRequest{MapType: bpf.MapTypeEndpoint, Index: slot})
	mapOps.SetEndpointSlotHooks(nil, func(uint32) error { return errors.New("withdrawal failed") })
	if _, err := next.PluginUnregister(ctx, unregister); connect.CodeOf(err) != connect.CodeInternal {
		t.Fatalf("unregister whose hook failed = %v, want internal", err)
	}
	if recs, _ := next.records.list(); len(recs) != 1 {
		t.Fatal("a failed unregister lost the record")
	}
	mapOps.SetEndpointSlotHooks(nil, nil)
	if _, err := next.PluginUnregister(ctx, unregister); err != nil {
		t.Fatalf("unregister: %v", err)
	}
	if recs, _ := next.records.list(); len(recs) != 0 {
		t.Fatal("unregister left the record")
	}

	// A record whose program is not in its slot (a start could not load
	// it): unregister fails on the empty slot but drops the record.
	if err := next.records.save(req, true); err != nil {
		t.Fatal(err)
	}
	if _, err := next.PluginUnregister(ctx, unregister); connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("unregister of an empty slot = %v, want not found", err)
	}
	if recs, _ := next.records.list(); len(recs) != 0 {
		t.Fatal("unregister of an empty slot kept the stale record")
	}
}

// Every record write syncs the parent of the record directory, so the
// directory survives a crash with the record in it; a retry after a failed
// sync syncs it again rather than taking the existing directory as durable.
// Directories created above it (the state file's directory need not exist
// yet) have their parents synced too.
func TestPluginRecordsSyncTheRecordDirectoryParent(t *testing.T) {
	parent := t.TempDir()
	var synced []string
	failNext := true
	s := &pluginRecords{dir: filepath.Join(parent, "xdp-plugins"), sync: func(dir string) error {
		synced = append(synced, dir)
		if failNext {
			failNext = false
			return errors.New("sync failed")
		}
		return nil
	}}
	if err := s.save(recordedRequest(bpf.MapTypeEndpoint, 33, "a"), true); err == nil {
		t.Fatal("a save whose directory sync failed succeeded")
	}
	if err := s.save(recordedRequest(bpf.MapTypeEndpoint, 33, "a"), true); err != nil {
		t.Fatal(err)
	}
	if err := s.save(recordedRequest(bpf.MapTypeEndpoint, 34, "b"), true); err != nil {
		t.Fatal(err)
	}
	if want := []string{parent, parent, parent}; !slices.Equal(synced, want) {
		t.Fatalf("synced %v, want the parent on every write %v", synced, want)
	}

	synced = nil
	deep := &pluginRecords{dir: filepath.Join(parent, "a", "b", "xdp-plugins"),
		sync: func(dir string) error { synced = append(synced, dir); return nil }}
	if err := deep.save(recordedRequest(bpf.MapTypeEndpoint, 33, "a"), true); err != nil {
		t.Fatal(err)
	}
	want := []string{filepath.Join(parent, "a", "b"), filepath.Join(parent, "a"), parent}
	if !slices.Equal(synced, want) {
		t.Fatalf("synced %v, want each created level's parent %v", synced, want)
	}
}

// A registration whose new record directory cannot be synced is refused
// before the slot changes, and leaves no record.
func TestPluginRegisterRefusedWhenTheRecordDirectoryCannotBeSynced(t *testing.T) {
	elf, err := os.ReadFile(recordFixture)
	if errors.Is(err, os.ErrNotExist) {
		t.Skip("build the plugin fixture: make -C sdk/examples/plugin-end")
	}
	if err != nil {
		t.Fatal(err)
	}
	srv := NewPluginServer(nil, nil, bpf.ROEnforceEnforce, zap.NewNop())
	srv.SetRecordDir(filepath.Join(t.TempDir(), "xdp-plugins"))
	srv.records.sync = func(string) error { return errors.New("sync failed") }
	loaded := false
	srv.loadFn = func(*v1.PluginRegisterRequest, *preparedPlugin) error { loaded = true; return nil }
	req := &v1.PluginRegisterRequest{MapType: bpf.MapTypeEndpoint, Index: 33, Program: "plugin_end", BpfElf: elf}
	if _, err := srv.PluginRegister(context.Background(), connect.NewRequest(req)); err == nil || loaded {
		t.Fatalf("a registration whose record directory could not be synced: %v, loaded %v", err, loaded)
	}
	if recs, errs := srv.records.list(); len(recs) != 0 || len(errs) != 0 {
		t.Fatalf("records after the refused registration: %v, %v", recs, errs)
	}
	// The retry syncs the directory, which now exists, again and succeeds.
	var synced []string
	srv.records.sync = func(dir string) error { synced = append(synced, dir); return nil }
	if _, err := srv.PluginRegister(context.Background(), connect.NewRequest(req)); err != nil || !loaded {
		t.Fatalf("retry: %v, loaded %v", err, loaded)
	}
	if len(synced) == 0 || synced[0] != filepath.Dir(srv.records.dir) {
		t.Fatalf("the retry synced %v, want the record directory's parent first", synced)
	}
}

// An unregister whose record removal cannot be synced and whose record
// cannot be put back may have lost the record: the next start then leaves
// the slot empty without a word, so the unregister logs it as an error.
func TestPluginUnregisterLogsALostRecord(t *testing.T) {
	core, logs := observer.New(zapcore.ErrorLevel)
	s := NewPluginServer(nil, nil, bpf.ROEnforceEnforce, zap.New(core))
	s.SetRecordDir(t.TempDir())
	if err := s.records.save(recordedRequest(bpf.MapTypeEndpoint, 33, "a"), true); err != nil {
		t.Fatal(err)
	}
	s.records.sync = func(string) error { return errors.New("sync failed") }
	s.records.write = func(string, []byte) error { return errors.New("read-only file system") }
	_, err := s.PluginUnregister(context.Background(),
		connect.NewRequest(&v1.PluginUnregisterRequest{MapType: bpf.MapTypeEndpoint, Index: 33}))
	if connect.CodeOf(err) != connect.CodeInternal {
		t.Fatalf("unregister: %v", err)
	}
	entries := logs.FilterField(zap.Uint32("slot", 33)).All()
	if len(entries) != 1 || entries[0].Level != zapcore.ErrorLevel {
		t.Fatalf("error logs naming the slot: %v", entries)
	}
}
