package main

import (
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/takehaya/vinbero/pkg/vrf"
)

// At start, with every VRF table open, a port XDP runs on that is enslaved
// to a managed VRF and has no AC is named: local SIDs take its packets, and
// their lookups follow the host's rules. The closed-table checks do not run.
func TestWarnVRFPortsNamesAnOpenVRFPort(t *testing.T) {
	m := vrf.NewManager()
	if _, err := m.SetDevice("vrf-open", vrf.Device{TableID: 200, Ifindex: 20, NoUnreachableDefault: true}); err != nil {
		t.Fatal(err)
	}
	m.SetTablesClosed(false)
	links := vrf.Links{
		9:  {Name: "eth9", XDP: true, Master: 20},
		20: {Name: "vrf-open", IsVrf: true, VrfTable: 200},
	}
	l2Ports := func() ([]uint32, error) {
		t.Error("the L2 circuits were listed with every table open")
		return nil, nil
	}
	core, logs := observer.New(zap.WarnLevel)
	warnVRFPortsOf(m, links, l2Ports, zap.New(core))
	got := logs.FilterMessageSnippet("is not an access circuit").All()
	if len(got) != 1 || got[0].ContextMap()["interface"] != "eth9" || got[0].ContextMap()["vrf"] != "vrf-open" {
		t.Errorf("warnings = %v, want eth9 in vrf-open", logs.All())
	}
}

// At start, a closed VRF whose device sits renamed at its stored ifindex
// gets one warning that its device is not found by name, and none of its
// ports is named under it.
func TestWarnVRFPortsNamesARenamedDevice(t *testing.T) {
	m := vrf.NewManager()
	if _, err := m.SetDevice("blue", vrf.Device{TableID: 100, Ifindex: 20}); err != nil {
		t.Fatal(err)
	}
	links := vrf.Links{
		9:  {Name: "eth9", XDP: true, Master: 20},
		20: {Name: "blue-renamed", IsVrf: true, VrfTable: 100},
	}
	core, logs := observer.New(zap.WarnLevel)
	warnVRFPortsOf(m, links, func() ([]uint32, error) { return nil, nil }, zap.New(core))
	dev := logs.FilterMessageSnippet("VRF device not found by name").All()
	if len(dev) != 1 || dev[0].ContextMap()["vrf"] != "blue" {
		t.Errorf("warnings = %v, want one that blue's device is not found by name", logs.All())
	}
	if n := logs.FilterMessageSnippet("is not an access circuit").Len(); n != 0 {
		t.Errorf("%d port warnings, want none: %v", n, logs.All())
	}
}
