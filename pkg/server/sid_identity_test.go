package server

import (
	"testing"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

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
// value is SHA-256 of `1=8;6=1;10="blue";`, first 16 bytes.
func TestOperatorIdentityIsStable(t *testing.T) {
	const want = sidhold.Identity("rpc:b13a2cd1835727653096bf20e88c7f05")
	if got := mustOperatorIdentity(t, dt4Request("blue")); got != want {
		t.Errorf("identity of an End.DT4 request for VRF blue = %q, want %q", got, want)
	}
}

// Every kind of field SidFunction has is written in field-number order, the
// address fields are left out, and devices named by ifindex are named by
// their device name.
func TestOperatorIdentityCanonicalForm(t *testing.T) {
	stubInterfaceNames(t, map[uint32]string{7: "eth-out", 9: "eth-in"})
	sf := &v1.SidFunction{
		Action:        v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_AS,
		TriggerPrefix: "fd00::1/128",
		SrcAddr:       "fd00::a",
		Oif:           7,
		Segments:      []string{"fd00::2", "fd00::3"},
		PluginAuxRaw:  []byte{0xde, 0xad},
		LocatorRef:    &v1.LocatorRef{Name: "LOC1"},
		AuxIndex:      7, // output only: a Get result keeps the identity
		IfaceIn:       proto.Uint32(9),
		VlanIn:        proto.Uint32(0),
	}
	got, err := canonicalMessage(sf.ProtoReflect(), true)
	if err != nil {
		t.Fatal(err)
	}
	const want = `1=14;3="fd00::a";9=dev"eth-out";13=["fd00::2","fd00::3"];18=xdead;23=dev"eth-in";24=0;`
	if got != want {
		t.Errorf("canonical form\n got %s\nwant %s", got, want)
	}
}

// A device named by ifindex is identified by its name: the same name under
// another ifindex (the device made again) is the same identity, another
// device is another. An ifindex with no device is kept as a number.
func TestOperatorIdentityNamesDevices(t *testing.T) {
	names := map[uint32]string{7: "eth-out", 8: "eth-out", 9: "eth-other"}
	stubInterfaceNames(t, names)
	dx2 := func(oif uint32) *v1.SidFunction {
		return &v1.SidFunction{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DX2, Oif: oif}
	}
	first := mustOperatorIdentity(t, dx2(7))
	if got := mustOperatorIdentity(t, dx2(8)); got != first {
		t.Errorf("same device name under another ifindex: identity %q, want %q", got, first)
	}
	if got := mustOperatorIdentity(t, dx2(9)); got == first {
		t.Errorf("another device has the same identity %q", got)
	}
	gone, err := canonicalMessage(dx2(42).ProtoReflect(), true)
	if err != nil {
		t.Fatal(err)
	}
	if want := "1=4;9=ifindex42;"; gone != want {
		t.Errorf("ifindex without a device: %q, want %q", gone, want)
	}
}

// Fields this version does not know (sent by a newer client) install nothing
// and do not change the identity.
func TestOperatorIdentityIgnoresUnknownFields(t *testing.T) {
	base := mustOperatorIdentity(t, dt4Request("blue"))
	withUnknown := dt4Request("blue")
	// Field 900, varint 1.
	withUnknown.ProtoReflect().SetUnknown(protoreflect.RawFields{0xa0, 0x38, 0x01})
	if got := mustOperatorIdentity(t, withUnknown); got != base {
		t.Errorf("unknown field changed the identity: %q, want %q", got, base)
	}
}

func stubInterfaceNames(t *testing.T, names map[uint32]string) {
	t.Helper()
	orig := interfaceName
	interfaceName = func(idx uint32) (string, bool) {
		name, ok := names[idx]
		return name, ok
	}
	t.Cleanup(func() { interfaceName = orig })
}

// Strings are escaped above ASCII, independent of the Unicode tables of the
// Go release (see sidhold.Identity).
func TestOperatorIdentityEscapesNonASCII(t *testing.T) {
	got, err := canonicalMessage(dt4Request("caf\u00e9").ProtoReflect(), true)
	if err != nil {
		t.Fatal(err)
	}
	if want := `1=8;6=1;10="caf\u00e9";`; got != want {
		t.Errorf("canonical form %s, want %s", got, want)
	}
}
