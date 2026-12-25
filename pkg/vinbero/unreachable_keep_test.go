package vinbero

import (
	"context"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/takehaya/vinbero/pkg/netresource"
	"go.uber.org/zap"
)

// The daemon checks the VRF tables' unreachable defaults every interval
// with the resource manager it set up, until the check is stopped.
// Unprivileged: the check is replaced.
func TestStartUnreachableDefaultKeeper(t *testing.T) {
	m, err := netresource.NewResourceManager(filepath.Join(t.TempDir(), "state.json"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	oldKeep, oldInterval := keepUnreachableDefaults, unreachableKeepInterval
	t.Cleanup(func() { keepUnreachableDefaults, unreachableKeepInterval = oldKeep, oldInterval })
	keepUnreachableDefaults = func(got *netresource.ResourceManager) {
		if got != m {
			t.Error("the check got another resource manager")
		}
		calls.Add(1)
	}
	unreachableKeepInterval = time.Millisecond

	(&Vinbero{}).StartUnreachableDefaultKeeper(context.Background()) // no manager: nothing runs
	v := &Vinbero{resMgr: m, logger: zap.NewNop()}
	v.StartUnreachableDefaultKeeper(context.Background())
	deadline := time.Now().Add(5 * time.Second)
	for calls.Load() < 2 {
		if time.Now().After(deadline) {
			t.Fatalf("the check ran %d times in 5 s", calls.Load())
		}
		time.Sleep(time.Millisecond)
	}
	v.stopUnreachableKeep() // what Close calls
	after := calls.Load()
	time.Sleep(20 * time.Millisecond)
	if n := calls.Load(); n != after {
		t.Errorf("the check ran %d more times after it was stopped", n-after)
	}
}
