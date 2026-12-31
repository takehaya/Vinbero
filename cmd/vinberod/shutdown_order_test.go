package main

import (
	"os"
	"strings"
	"testing"
)

// The watchers write maps when their context ends, so a start that fails
// cancels it before vin.Close closes the maps. Deferred calls run last to
// first: the cancel is deferred after the close, and before the watchers start.
func TestWatchersCancelledBeforeMapsClose(t *testing.T) {
	body, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	_, run, ok := strings.Cut(string(body), "\nfunc run(")
	if !ok {
		t.Fatal("run not found in main.go")
	}
	_, afterClose, ok := strings.Cut(run, "vin.Close()")
	if !ok {
		t.Fatal("run does not close the data plane")
	}
	beforeWatchers, _, ok := strings.Cut(afterClose, "startDaemonWatchers(watchCtx,")
	if !ok {
		t.Fatal("run does not start the watchers after deferring the close")
	}
	if !strings.Contains(beforeWatchers, "\n\tdefer endWatchers()\n") {
		t.Error("run does not defer endWatchers() between the deferred vin.Close() and the watchers' start")
	}
}

// The daemon runs the aux index release: without it the old aux index of
// an in-place change, and a release that failed, would wait for the next
// start, and a VrfDelete would be refused until then.
func TestDaemonWatchersStartTheAuxRelease(t *testing.T) {
	body, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	_, watchers, ok := strings.Cut(string(body), "\nfunc startDaemonWatchers(")
	if !ok {
		t.Fatal("startDaemonWatchers not found in main.go")
	}
	watchers, _, _ = strings.Cut(watchers, "\n}\n")
	if !strings.Contains(watchers, "\n\tvin.StartAuxRelease(ctx)\n") {
		t.Error("startDaemonWatchers does not call vin.StartAuxRelease(ctx)")
	}
}

// startDaemonWatchers ties the VRF manager to the device side: runtime ACs
// follow a followed device rename, and an AC on a renamed interface keeps
// its port only while vinberod's XDP is on it.
func TestDaemonWatchersTieTheACsToTheDevices(t *testing.T) {
	body, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	_, watchers, ok := strings.Cut(string(body), "\nfunc startDaemonWatchers(")
	if !ok {
		t.Fatal("startDaemonWatchers not found in main.go")
	}
	watchers, _, _ = strings.Cut(watchers, "\n}\n")
	for _, call := range []string{"vin.SetACRenamer(vrfBgpMgr.VRF().RenameRuntimeACsLater)", "vrfBgpMgr.VRF().SetPortCheck(vin.HoldsPort)"} {
		if !strings.Contains(watchers, "\n\t"+call+"\n") {
			t.Errorf("startDaemonWatchers does not call %s", call)
		}
	}
}

// The VRF manager is set before the first attach: without it a device is
// attached without a look at its ACs.
func TestDevicesAttachWithTheVRFs(t *testing.T) {
	body, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	before, _, ok := strings.Cut(string(body), "vin.AttachConfigDevices()")
	if !ok {
		t.Fatal("main.go does not attach the config's devices")
	}
	if !strings.Contains(before, "\n\t\tvin.SetDeviceVRFs(vrfBgpMgr.VRF())\n") {
		t.Error("vin.SetDeviceVRFs(vrfBgpMgr.VRF()) does not come before vin.AttachConfigDevices()")
	}
}

// The members the start dropped leave the state file only when nothing can
// fail the start any more.
func TestStartIsCompleteAfterTheListener(t *testing.T) {
	body, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	_, after, ok := strings.Cut(string(body), "srv.StartAsync(); err != nil {")
	if !ok {
		t.Fatal("main.go does not start the RPC server")
	}
	if _, run, _ := strings.Cut(after, "\n\t}\n"); !strings.HasPrefix(run, "\tvin.GetResourceManager().StartComplete()\n") {
		t.Error("vin.GetResourceManager().StartComplete() does not follow srv.StartAsync()")
	}
}

// The daemon keeps the closed VRF tables' unreachable defaults: without the
// check a route flushed by hand would leave the table open until the next
// start.
func TestDaemonWatchersKeepTheUnreachableDefaults(t *testing.T) {
	body, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	_, watchers, ok := strings.Cut(string(body), "\nfunc startDaemonWatchers(")
	if !ok {
		t.Fatal("startDaemonWatchers not found in main.go")
	}
	watchers, _, _ = strings.Cut(watchers, "\n}\n")
	if !strings.Contains(watchers, "\n\tvin.StartUnreachableDefaultKeeper(ctx)\n") {
		t.Error("startDaemonWatchers does not call vin.StartUnreachableDefaultKeeper(ctx)")
	}
}

// startBGPRuntime starts the kernel main-table route watch unconditionally
// (so ipv6_unicast peers added or updated dynamically via BgpPeerService are
// covered too), registered after CleanupFIB and before routeDemux.Stop so
// LIFO teardown stops the watcher before CleanupFIB removes kernel routes.
func TestBGPRuntimeStartsKernelRouteWatchBeforeDemux(t *testing.T) {
	body, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	_, bgpRT, ok := strings.Cut(string(body), "\nfunc startBGPRuntime(")
	if !ok {
		t.Fatal("startBGPRuntime not found in main.go")
	}
	bgpRT, _, _ = strings.Cut(bgpRT, "\n}\n")
	_, afterCleanup, ok := strings.Cut(bgpRT, "bc.applier.CleanupFIB()")
	if !ok {
		t.Fatal("startBGPRuntime does not register CleanupFIB")
	}
	beforeDemux, _, ok := strings.Cut(afterCleanup, "routeDemux.Stop")
	if !ok {
		t.Fatal("startBGPRuntime does not register routeDemux.Stop after CleanupFIB")
	}
	if !strings.Contains(beforeDemux, "\n\tstopWatch, err := bc.applier.WatchKernelRoutes(ctx)\n") {
		t.Error("startBGPRuntime does not unconditionally start WatchKernelRoutes between CleanupFIB and routeDemux.Stop")
	}
}

// The start warns about the bridge-domain setups the data plane cannot
// serve once restoreVRFs has made the bridges of the state file and of the
// config: checked earlier, a VLAN device in a bridge the config creates
// would not be seen.
func TestDataPlaneBringUpChecksL2SetupsAfterRestoringVRFs(t *testing.T) {
	body, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	_, bringUp, ok := strings.Cut(string(body), "\nfunc bringUpDaemonDataPlane(")
	if !ok {
		t.Fatal("bringUpDaemonDataPlane not found in main.go")
	}
	bringUp, _, _ = strings.Cut(bringUp, "\n}\n")
	_, afterRestore, ok := strings.Cut(bringUp, "restoreVRFs(")
	if !ok {
		t.Fatal("bringUpDaemonDataPlane does not call restoreVRFs")
	}
	if !strings.Contains(afterRestore, ".CheckSetups()") {
		t.Error("bringUpDaemonDataPlane does not call CheckSetups after restoreVRFs")
	}
}
