package server

import (
	"errors"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
)

// A VRF device that cannot be read fails the create: it used to be taken
// as a device other than a VRF, so the SID silently looked its packets up
// through the ip rules. A readable device is marked when it is a VRF.
func TestProtoToEntryVrfDeviceReadFailure(t *testing.T) {
	s := newProtoToEntryServer()
	sf := func() *v1.SidFunction {
		// lo resolves to an ifindex without privileges; linkByIndex
		// decides what kind of device it is.
		return &v1.SidFunction{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT4, TriggerPrefix: "fc00:1::1/128", VrfName: "lo"}
	}
	orig := linkByIndex
	t.Cleanup(func() { linkByIndex = orig })

	linkByIndex = func(int) (netlink.Link, error) { return nil, errors.New("netlink busy") }
	if _, _, err := s.protoToEntry(sf()); err == nil || !strings.Contains(err.Error(), "netlink busy") {
		t.Fatalf("unreadable VRF device: %v, want the read error", err)
	}

	for _, tc := range []struct {
		link netlink.Link
		vrf  bool
	}{
		{&netlink.Vrf{}, true},
		{&netlink.Dummy{}, false},
	} {
		linkByIndex = func(int) (netlink.Link, error) { return tc.link, nil }
		_, aux, err := s.protoToEntry(sf())
		if err != nil {
			t.Fatalf("%s device: %v", tc.link.Type(), err)
		}
		if got := bpf.SidAuxVrfDevice(aux); got != tc.vrf {
			t.Errorf("%s device: VRF mark = %v, want %v", tc.link.Type(), got, tc.vrf)
		}
	}
}
