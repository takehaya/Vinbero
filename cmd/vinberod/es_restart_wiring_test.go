package main

import (
	"os"
	"strings"
	"testing"
)

// funcBody returns the body of the function of main.go whose declaration
// starts with decl.
func funcBody(t *testing.T, decl string) string {
	t.Helper()
	return funcBodyIn(t, "main.go", decl)
}

func funcBodyIn(t *testing.T, file, decl string) string {
	t.Helper()
	body, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	_, fn, ok := strings.Cut(string(body), "\nfunc "+decl)
	if !ok {
		t.Fatalf("%s not found in %s", decl, file)
	}
	fn, _, _ = strings.Cut(fn, "\n}\n")
	return fn
}

// A graceful restart keeps the earlier run's DF and Ethernet Segment
// members: the applier is told which segments' DF the restore kept before
// the session starts, the restored segments are elected without ending that
// hold, the first End-of-RIB for EVPN ends it, and a start without BGP keeps
// nothing.
func TestGracefulRestartKeepsTheEarlierDF(t *testing.T) {
	if !strings.Contains(funcBody(t, "initBGPControlPlane("), "bc.applier.KeepEarlierDF(es.KeptDF())") {
		t.Error("initBGPControlPlane does not hand the segments whose DF the restore kept to the applier")
	}
	if !strings.Contains(funcBody(t, "startBGPExporters("), "bc.resumeEthernetSegments(vin.GetResourceManager().EthernetSegments(),") {
		t.Error("startBGPExporters does not resume the restored segments")
	}
	if !strings.Contains(funcBodyIn(t, "runtime_state.go", "(bc *bgpComponents) resumeEthernetSegments("), "resumeSegments(recs, bc.applier.ElectRestoredDF,") {
		t.Error("the restored segments are not elected with ElectRestoredDF, which keeps the hold")
	}
	_, eor, ok := strings.Cut(funcBody(t, "startBGPRuntime("), "routeDemux.SetEndOfRIBHandler(")
	if !ok || !strings.Contains(eor[:min(len(eor), 400)], "bc.applier.EVPNEndOfRIB()") {
		t.Error("the End-of-RIB handler does not tell the applier of an End-of-RIB for EVPN")
	}
	run := funcBody(t, "run(")
	_, after, ok := strings.Cut(run, "if !bgpEnabled {")
	if !ok || !strings.Contains(after[:min(len(after), 300)], "vinbero.ForgetEarlierSegments()") {
		t.Error("a start without BGP does not ask NewVinbero to forget the earlier run's segment maps")
	}
}
