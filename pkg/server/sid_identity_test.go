package server

import (
	"testing"

	"google.golang.org/protobuf/proto"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/sidhold"
)

func dt4Request(vrf string) *v1.SidFunction {
	return &v1.SidFunction{
		Action:  v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT4,
		VrfName: vrf,
		Flavor:  v1.Srv6LocalFlavor_SRV6_LOCAL_FLAVOR_NONE,
	}
}

func mustOperatorIdentity(t *testing.T, sf *v1.SidFunction) sidhold.Identity {
	t.Helper()
	id, err := operatorIdentity(sf)
	if err != nil {
		t.Fatalf("operatorIdentity: %v", err)
	}
	return id
}

// The same request is the same identity whatever address it is installed at,
// and the identity does not depend on the address the caller chose.
func TestOperatorIdentityIgnoresTheAddress(t *testing.T) {
	base := mustOperatorIdentity(t, dt4Request("blue"))

	byPrefix := dt4Request("blue")
	byPrefix.TriggerPrefix = "fd00:1:1::10/128"
	byLocator := dt4Request("blue")
	byLocator.LocatorRef = &v1.LocatorRef{Name: "LOC1", Function: proto.Uint32(0x10)}
	for name, sf := range map[string]*v1.SidFunction{"trigger_prefix": byPrefix, "locator_ref": byLocator} {
		if got := mustOperatorIdentity(t, sf); got != base {
			t.Errorf("request with %s: identity %q, want %q", name, got, base)
		}
	}
	if byPrefix.TriggerPrefix == "" || byLocator.LocatorRef == nil {
		t.Fatal("operatorIdentity changed the caller's request")
	}
}

// A request that differs in anything but the address is another identity.
func TestOperatorIdentityTellsRequestsApart(t *testing.T) {
	base := mustOperatorIdentity(t, dt4Request("blue"))

	otherVRF := dt4Request("red")
	otherAction := dt4Request("blue")
	otherAction.Action = v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT6
	otherFlavor := dt4Request("blue")
	otherFlavor.Flavor = v1.Srv6LocalFlavor_SRV6_LOCAL_FLAVOR_USD
	for name, sf := range map[string]*v1.SidFunction{"vrf": otherVRF, "action": otherAction, "flavor": otherFlavor} {
		if got := mustOperatorIdentity(t, sf); got == base {
			t.Errorf("request with another %s has the same identity %q", name, got)
		}
	}
}

// The identity outlives the daemon (a SID removed before a restart keeps its
// address for the same request after it), so its encoding must not drift
// between versions. A change here breaks that for every operator SID. The
// value is SHA-256 of the wire encoding 08 08 30 01 52 04 "blue" (action 8,
// flavor 1, vrf_name), first 16 bytes.
func TestOperatorIdentityIsStable(t *testing.T) {
	const want = sidhold.Identity("rpc:c7739896f0261fc7a966fdfcb4349a19")
	if got := mustOperatorIdentity(t, dt4Request("blue")); got != want {
		t.Errorf("identity of an End.DT4 request for VRF blue = %q, want %q", got, want)
	}
}
