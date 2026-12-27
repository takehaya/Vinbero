package server

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/cilium/ebpf"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/cplane"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
	"golang.org/x/sys/unix"
)

func TestControllerMapSlot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires BPF_PROG_LOAD")
	}
	elf, err := os.ReadFile("../../sdk/examples/plugin-l4lb/plugin.o")
	if errors.Is(err, os.ErrNotExist) {
		t.Skip("make -C sdk/examples/plugin-l4lb")
	}
	if err != nil {
		t.Fatal(err)
	}
	var fs unix.Statfs_t
	if unix.Statfs("/sys/fs/bpf", &fs) != nil || fs.Type != unix.BPF_FS_MAGIC {
		t.Skip("bpffs unavailable")
	}
	root, err := os.MkdirTemp("/sys/fs/bpf", "vinbero-l4lb-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	records := t.TempDir()
	objs, err := bpf.ReadCollection(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer objs.Close()
	core, warnings := observer.New(zap.WarnLevel)
	start := func() *PluginServer {
		s := NewPluginServer(bpf.NewMapOperations(objs), nil, bpf.ROEnforceEnforce, zap.New(core))
		s.SetRecordDir(records)
		if err := s.OpenMapPins(root, true); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(s.CloseMaps)
		return s
	}
	s := start()
	req := &v1.PluginRegisterRequest{MapType: bpf.MapTypeHeadendV4, Index: 16, Program: "plugin_l4lb", BpfElf: elf}
	ctx := context.Background()
	register := func() {
		if _, err := s.PluginRegister(ctx, connect.NewRequest(req)); err != nil {
			t.Fatal(err)
		}
	}
	register()
	const id = "headend_v4:16/maglev"
	if table := s.tables[id]; table == nil || table.Map != nil || table.kernelID == 0 {
		t.Fatalf("unbound map: %+v", table)
	}
	if warnings.Len() != 0 {
		t.Fatal("warned before binding", warnings.All())
	}
	h, fresh, err := s.BindMap("lb", id)
	if err != nil || !fresh {
		t.Fatalf("bind: %v %v", fresh, err)
	}
	if _, _, err := s.BindMap("second", id); err == nil {
		t.Fatal("two owners")
	}
	checkWarning := func() {
		t.Helper()
		if _, fresh, err := s.BindMap("lb", id); err != nil || fresh {
			t.Fatalf("repeat bind: %v %v", fresh, err)
		}
		logs := warnings.TakeAll()
		if len(logs) != 1 || logs[0].ContextMap()["map"] != id || logs[0].ContextMap()["controller"] != "lb" ||
			!strings.Contains(logs[0].Message, "lose data stored by the program") {
			t.Fatalf("want one warning per binding, got %v", logs)
		}
	}
	checkWarning()
	key := "\x01\x00\x00\x00"
	value := "123456" + strings.Repeat("\x00", 10)
	if err := h.Write(map[string]string{key: value}, nil); err != nil {
		t.Fatal(err)
	}
	info, err := h.(*bpf.ControllerMap).Info()
	if err != nil {
		t.Fatal(err)
	}
	mapID, ok := info.ID()
	if !ok {
		t.Fatal("no map ID")
	}
	check := func() {
		var prog *ebpf.Program
		if err := objs.HeadendV4Progs.Lookup(uint32(16), &prog); err != nil {
			t.Fatal(err)
		}
		defer prog.Close()
		info, err := prog.Info()
		if err != nil {
			t.Fatal(err)
		}
		ids, ok := info.MapIDs()
		if !ok || !slices.Contains(ids, mapID) {
			t.Fatalf("slot uses %v instead of %d", ids, mapID)
		}
		entries, err := h.Snapshot()
		if err != nil || entries[key] != value {
			t.Fatalf("lost contents: %v %v", entries, err)
		}
	}
	check()
	register()
	check()
	if warnings.Len() != 0 {
		t.Fatal("duplicate warning on program replacement", warnings.All())
	}
	spec, err := s.prepare(req)
	if err != nil {
		t.Fatal(err)
	}
	layout := spec.layouts["maglev"]
	layout.MaxEntries++
	spec.layouts["maglev"] = layout
	s.records.write = func(string, []byte) error {
		t.Fatal("wrote an incompatible program to the slot record")
		return nil
	}
	if err = s.registerRecorded(req, spec); connect.CodeOf(err) != connect.CodeFailedPrecondition || !strings.Contains(err.Error(), "lb") {
		t.Fatalf("shape change %v", err)
	}
	s.records.write = nil
	check()
	order := cplane.MapOrder{Names: []string{id}, Quota: 123}
	if err := s.SaveMapOrder("lb", order); err != nil {
		t.Fatal(err)
	}
	s.CloseMaps()
	s = start()
	if got, err := s.LoadMapOrder("lb"); err != nil || !slices.Equal(got.Names, order.Names) || got.Quota != order.Quota {
		t.Fatalf("reload order: %v %v", got, err)
	}
	if s.RestoreRecorded() != 1 {
		t.Fatal("reload")
	}
	h, fresh, err = s.BindMap("lb", id)
	if err != nil || fresh {
		t.Fatalf("reuse %v %v", fresh, err)
	}
	checkWarning()
	check()
	unregister := func() error {
		_, err := s.PluginUnregister(ctx, connect.NewRequest(&v1.PluginUnregisterRequest{MapType: bpf.MapTypeHeadendV4, Index: 16}))
		return err
	}
	if err := unregister(); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatal(err)
	}
	if err := s.ReleaseMap("lb", id); err != nil {
		t.Fatal(err)
	}
	if h.(*bpf.ControllerMap).FD() != -1 {
		t.Fatal("retained released descriptor")
	}
	h, fresh, err = s.BindMap("lb", id)
	if err != nil || !fresh {
		t.Fatalf("rebind: %v %v", fresh, err)
	}
	checkWarning()
	check()
	if err := s.ReleaseMap("lb", id); err != nil {
		t.Fatal(err)
	}
	if err := unregister(); err != nil {
		t.Fatal(err)
	}
}

func TestDisabledControllerMapPins(t *testing.T) {
	root := t.TempDir()
	dir := root + "/plugin_maps"
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	pin := "headend_v4:16-maglev-6c62-" + mapSignature(bpf.PluginMapShape{})
	for _, name := range []string{pin, "unrelated"} {
		if err := os.WriteFile(dir+"/"+name, nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	s := &PluginServer{}
	if err := s.OpenMapPins(root, false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir + "/" + pin); err != nil {
		t.Fatal("removed pin before startup succeeded")
	}
	if err := s.RemoveDisabledMapPins(root); err != nil {
		t.Fatal(err)
	}
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 1 || files[0].Name() != "unrelated" {
		t.Fatalf("remaining pins: %v %v", files, err)
	}
}

// A restored pin may already have a controller when an operator
// repairs the program that failed to load at startup.
func TestControllerMapDelayedWriter(t *testing.T) {
	const id = "headend_v4:16/maglev"
	core, logs := observer.New(zap.WarnLevel)
	s := &PluginServer{logger: zap.New(core), tables: map[string]*slotMap{id: {owner: "lb", ControllerMap: &bpf.ControllerMap{}}}}
	if _, _, err := s.BindMap("lb", id); err != nil {
		t.Fatal(err)
	}
	if logs.Len() != 0 {
		t.Fatal("warned without a program")
	}
	s.installMapsLocked("headend_v4:16/", map[string]*slotMap{id: {kernelID: 1, programWrites: true}})
	if logs.Len() != 1 {
		t.Fatalf("want warning on first writer, got %v", logs.All())
	}
}
