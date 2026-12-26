package main

import (
	"os"
	"strings"
	"testing"
)

// The local prefix maps are not pinned, so the start fills them after the
// VRFs are restored and before its programs are attached; under a graceful
// restart the programs take over the devices later still.
func TestStartFillsLocalPrefixesBeforeTheAttach(t *testing.T) {
	body, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	_, bringUp, ok := strings.Cut(string(body), "\nfunc bringUpDaemonDataPlane(")
	if !ok {
		t.Fatal("bringUpDaemonDataPlane not found in main.go")
	}
	bringUp, _, _ = strings.Cut(bringUp, "\n}\n")
	restore := strings.Index(bringUp, "restoreVRFs(")
	local := strings.Index(bringUp, "return startLocal()")
	attach := strings.Index(bringUp, "vin.AttachConfigDevices()")
	if restore < 0 || local < restore || attach < local {
		t.Errorf("bringUpDaemonDataPlane does not run startLocal between restoreVRFs and the attach (at %d, %d, %d)", restore, local, attach)
	}
	_, run, _ := strings.Cut(string(body), "\nfunc run(")
	bringUpAt := strings.Index(run, "bringUpDaemonDataPlane(")
	takeOver := strings.Index(run, "vin.TakeOverPrograms()")
	if bringUpAt < 0 || takeOver < bringUpAt {
		t.Errorf("run does not bring the data plane up before TakeOverPrograms (at %d, %d)", bringUpAt, takeOver)
	}
}
