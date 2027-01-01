package vinbero

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/takehaya/vinbero/pkg/config"
	"github.com/takehaya/vinbero/pkg/netlinkwatch"
	"github.com/takehaya/vinbero/pkg/netresource"
	"go.uber.org/zap"
)

func TestStartFDBWatcherRegistersSharedBridgeDomains(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	state := `{"bridges":[
		{"name":"br0","bd_id":0,"ifindex":10},
		{"name":"br1","bd_id":100,"ifindex":11},
		{"name":"br2","bd_id":200,"ifindex":12},
		{"name":"br3","bd_id":100,"ifindex":13}
	]}`
	if err := os.WriteFile(path, []byte(state), 0600); err != nil {
		t.Fatal(err)
	}
	logger := zap.NewNop()
	rm, err := netresource.NewResourceManager(path, logger)
	if err != nil {
		t.Fatal(err)
	}
	v := &Vinbero{cfg: &config.Config{}, resMgr: rm, logger: logger}
	stop := errors.New("stop before opening the FDB event reader")
	err = v.StartFDBWatcher(t.Context(), func(w *netlinkwatch.FDBWatcher) error {
		// With no sinks, DumpBridge checks registration without netlink.
		if w.DumpBridge(10) == nil {
			t.Error("registered bridge with bd_id zero")
		}
		// Both bridges in BD 100 can hold MACs missing from fdb_map.
		if err := w.DumpBridge(11, 13); err != nil {
			t.Errorf("missing bridge in shared domain: %v", err)
		}
		w.RegisterBridge(14, 300)
		if err := w.DumpBridge(12, 14); err != nil {
			t.Errorf("missing persisted or configured bridge: %v", err)
		}
		return stop
	})
	if !errors.Is(err, stop) {
		t.Fatalf("startup returned %v", err)
	}
}
