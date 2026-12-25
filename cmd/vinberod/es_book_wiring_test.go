package main

import (
	"os"
	"strings"
	"testing"
)

// DF election writes through the Ethernet Segment book and learns from it
// which segments advertise their RT4: initBGPControlPlane hands the book to
// the applier, after telling it whether EVPN auto-advertise is on.
func TestBGPControlPlaneHandsTheESBookToTheApplier(t *testing.T) {
	body, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	_, fn, ok := strings.Cut(string(body), "\nfunc initBGPControlPlane(")
	if !ok {
		t.Fatal("initBGPControlPlane not found in main.go")
	}
	fn, _, _ = strings.Cut(fn, "\n}\n")
	_, after, ok := strings.Cut(fn, "es.SetRT4AutoAdvertise(cfg.BGP.Global.EVPNAutoAdvertise)")
	if !ok {
		t.Fatal("initBGPControlPlane does not tell the Ethernet Segment book whether EVPN auto-advertise is on")
	}
	if !strings.Contains(after, "bc.applier.SetESBook(es)") {
		t.Error("initBGPControlPlane does not hand the Ethernet Segment book to the applier after SetRT4AutoAdvertise")
	}
}
