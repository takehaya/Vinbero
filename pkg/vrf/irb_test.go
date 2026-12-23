package vrf

import (
	"errors"
	"strings"
	"testing"

	"github.com/takehaya/vinbero/pkg/bpf"
)

type fakeIRBOps struct {
	configureErr error
	teardownErr  error
	configured   []string
	tornDown     []string
}

func (f *fakeIRBOps) ConfigureIRB(bridgeName, l3VRFName, anycastMAC, anycastIPv4, anycastIPv6, ownerVRF, mode string, arpNdSuppression bool) error {
	if f.configureErr != nil {
		return f.configureErr
	}
	f.configured = append(f.configured, bridgeName+"->"+l3VRFName+":"+anycastMAC+":"+mode)
	return nil
}

func (f *fakeIRBOps) TeardownIRB(bridgeName string) error {
	if f.teardownErr != nil {
		return f.teardownErr
	}
	f.tornDown = append(f.tornDown, bridgeName)
	return nil
}

func TestValidateIRBParams(t *testing.T) {
	validCases := []struct {
		name           string
		mac, v4, v6    string
		wantMAC        string
		wantV4, wantV6 string
	}{
		{"dual-stack canonicalizes MAC", "02:AA:BB:CC:DD:EE", "10.10.0.1/24", "2001:db8:10::1/64", "02:aa:bb:cc:dd:ee", "10.10.0.1/24", "2001:db8:10::1/64"},
		{"ipv4 only /31", "02:00:00:00:01:00", "10.10.0.0/31", "", "02:00:00:00:01:00", "10.10.0.0/31", ""},
		{"ipv4 only /32", "02:00:00:00:01:00", "10.10.0.1/32", "", "02:00:00:00:01:00", "10.10.0.1/32", ""},
		{"ipv6 only", "02:00:00:00:01:00", "", "fd00:10::1/64", "02:00:00:00:01:00", "", "fd00:10::1/64"},
	}
	for _, tc := range validCases {
		t.Run(tc.name, func(t *testing.T) {
			mac, v4, v6, err := ValidateIRBParams(tc.mac, tc.v4, tc.v6)
			if err != nil {
				t.Fatalf("unexpected err: %v", err)
			}
			if mac != tc.wantMAC || v4 != tc.wantV4 || v6 != tc.wantV6 {
				t.Errorf("got (%q,%q,%q), want (%q,%q,%q)", mac, v4, v6, tc.wantMAC, tc.wantV4, tc.wantV6)
			}
		})
	}

	invalidCases := []struct {
		name        string
		mac, v4, v6 string
	}{
		{"empty mac", "", "10.10.0.1/24", ""},
		{"multicast mac", "01:00:5e:00:00:01", "10.10.0.1/24", ""},
		{"broadcast mac", "ff:ff:ff:ff:ff:ff", "10.10.0.1/24", ""},
		{"zero mac", "00:00:00:00:00:00", "10.10.0.1/24", ""},
		{"eui-64 mac", "02:00:00:00:00:00:00:01", "10.10.0.1/24", ""},
		{"neither v4 nor v6", "02:00:00:00:01:00", "", ""},
		{"v4 unspecified", "02:00:00:00:01:00", "0.0.0.0/24", ""},
		{"v4 multicast", "02:00:00:00:01:00", "224.0.0.1/24", ""},
		{"v4 link-local", "02:00:00:00:01:00", "169.254.1.1/16", ""},
		{"v4 loopback", "02:00:00:00:01:00", "127.0.0.1/8", ""},
		{"v4 network addr", "02:00:00:00:01:00", "10.10.0.0/24", ""},
		{"v4 broadcast addr", "02:00:00:00:01:00", "10.10.0.255/24", ""},
		{"v4 limited broadcast", "02:00:00:00:01:00", "255.255.255.255/32", ""},
		{"v4 /0", "02:00:00:00:01:00", "10.10.0.1/0", ""},
		{"v4 given ipv6", "02:00:00:00:01:00", "2001:db8::1/64", ""},
		{"v6 unspecified", "02:00:00:00:01:00", "", "::/64"},
		{"v6 multicast", "02:00:00:00:01:00", "", "ff02::1/64"},
		{"v6 link-local", "02:00:00:00:01:00", "", "fe80::1/64"},
		{"v6 loopback", "02:00:00:00:01:00", "", "::1/128"},
		{"v6 4-in-6", "02:00:00:00:01:00", "", "::ffff:10.10.0.1/120"},
		{"v6 /0", "02:00:00:00:01:00", "", "2001:db8::1/0"},
		{"v6 given ipv4", "02:00:00:00:01:00", "", "10.10.0.1/24"},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, _, err := ValidateIRBParams(tc.mac, tc.v4, tc.v6); err == nil {
				t.Errorf("expected error for (%q, %q, %q)", tc.mac, tc.v4, tc.v6)
			}
		})
	}
}

func TestManager_IRBLifecycleAndReconcile(t *testing.T) {
	m := NewManager()
	if _, err := m.SetDevice("tenant-a", Device{TableID: 100, Ifindex: 50}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.SetBridge("evi-100", Bridge{Name: "br100", BdID: 100, Ifindex: 60}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.SetBridge("evi-200", Bridge{Name: "br200", BdID: 200, Ifindex: 61}); err != nil {
		t.Fatal(err)
	}

	ops := &fakeIRBOps{}
	v, err := m.AttachIRB("evi-100", IRB{
		L3VRF:       "tenant-a",
		AnycastMAC:  "02:00:00:00:01:00",
		AnycastIPv4: "10.10.0.1/24",
	}, ops)
	if err != nil {
		t.Fatalf("AttachIRB(evi-100): %v", err)
	}
	if v.IRB == nil || v.IRB.L3VRF != "tenant-a" {
		t.Fatalf("attached IRB = %+v", v.IRB)
	}
	// Deep-copy check: mutating returned IRB must not mutate manager state.
	v.IRB.L3VRF = "mutated"
	if got, _ := m.Get("evi-100"); got.IRB.L3VRF != "tenant-a" {
		t.Fatalf("clone aliased IRB: %+v", got.IRB)
	}

	if _, err := m.AttachIRB("evi-200", IRB{
		L3VRF:       "tenant-a",
		AnycastMAC:  "02:00:00:00:02:00",
		AnycastIPv6: "2001:db8:20::1/64",
	}, ops); err != nil {
		t.Fatalf("AttachIRB(evi-200): %v", err)
	}
	refs := m.IRBReferencingL3VRF("tenant-a")
	if strings.Join(refs, ",") != "evi-100,evi-200" {
		t.Fatalf("IRBReferencingL3VRF = %v, want [evi-100 evi-200]", refs)
	}

	prog := &fakeProg{}
	if err := m.Reconcile(resolver(nil), prog); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if !prog.irbEnabled || len(prog.irbGateways) != 2 {
		t.Fatalf("Reconcile IRB state: enabled=%v gws=%+v", prog.irbEnabled, prog.irbGateways)
	}
	l3ID, _ := m.IDForName("tenant-a")
	wantKey := bpf.BdIrbGwKey{BdId: 100, Mac: [6]uint8{0x02, 0, 0, 0, 1, 0}}
	if got := prog.irbGateways[wantKey]; got != (bpf.BdIrbGwVal{L3VrfId: l3ID, SviIfindex: 60, L3VrfIfindex: 50}) {
		t.Errorf("bd_irb_gw_map[100] = %+v, want {L3VrfId:%d SviIfindex:60 L3VrfIfindex:50}", got, l3ID)
	}

	// DeleteIfBare refuses a VRF with IRB.
	if m.DeleteIfBare("evi-100", v.ID) {
		t.Error("DeleteIfBare deleted a VRF with an IRB facet")
	}

	// Default l3_vrf to self when VRF has both Bridge and Device.
	if _, err := m.SetDevice("combo", Device{TableID: 200, Ifindex: 70}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.SetBridge("combo", Bridge{Name: "br300", BdID: 300, Ifindex: 71}); err != nil {
		t.Fatal(err)
	}
	combo, err := m.AttachIRB("combo", IRB{AnycastMAC: "02:00:00:00:03:00", AnycastIPv4: "10.30.0.1/24"}, ops)
	if err != nil {
		t.Fatalf("AttachIRB(combo self l3_vrf): %v", err)
	}
	if combo.IRB.L3VRF != "combo" {
		t.Errorf("default l3_vrf = %q, want combo", combo.IRB.L3VRF)
	}

	// Detach all IRBs and verify Reconcile turns irb_policy off.
	for _, name := range []string{"evi-100", "evi-200", "combo"} {
		if err := m.DetachIRB(name, ops); err != nil {
			t.Fatalf("DetachIRB(%s): %v", name, err)
		}
	}
	if err := m.Reconcile(resolver(nil), prog); err != nil {
		t.Fatalf("Reconcile after detach: %v", err)
	}
	if prog.irbEnabled || len(prog.irbGateways) != 0 {
		t.Errorf("after detaching all: enabled=%v gws=%v", prog.irbEnabled, prog.irbGateways)
	}
}

func TestManager_IRBValidationErrors(t *testing.T) {
	m := NewManager()
	_, _ = m.Ensure("no-bridge")
	_, _ = m.Ensure("no-device")
	_, _ = m.SetBridge("evi-only", Bridge{Name: "br10", BdID: 10, Ifindex: 10})
	ops := &fakeIRBOps{}

	if _, err := m.AttachIRB("no-bridge", IRB{L3VRF: "no-bridge", AnycastMAC: "02:00:00:00:01:00", AnycastIPv4: "10.0.0.1/24"}, ops); !errors.Is(err, ErrIRBNoBridge) {
		t.Errorf("no-bridge err = %v, want ErrIRBNoBridge", err)
	}
	if _, err := m.AttachIRB("evi-only", IRB{L3VRF: "missing", AnycastMAC: "02:00:00:00:01:00", AnycastIPv4: "10.0.0.1/24"}, ops); !errors.Is(err, ErrIRBL3VRFNotFound) {
		t.Errorf("missing l3_vrf err = %v, want ErrIRBL3VRFNotFound", err)
	}
	if _, err := m.AttachIRB("evi-only", IRB{L3VRF: "no-device", AnycastMAC: "02:00:00:00:01:00", AnycastIPv4: "10.0.0.1/24"}, ops); !errors.Is(err, ErrIRBL3VRFNoDevice) {
		t.Errorf("deviceless l3_vrf err = %v, want ErrIRBL3VRFNoDevice", err)
	}
	if _, err := m.AttachIRB("evi-only", IRB{L3VRF: GlobalVRFName, AnycastMAC: "02:00:00:00:01:00", AnycastIPv4: "10.0.0.1/24"}, ops); err == nil {
		t.Error("expected global l3_vrf to be rejected")
	}
	if err := m.DetachIRB("evi-only", ops); !errors.Is(err, ErrIRBNotAttached) {
		t.Errorf("detach unattached err = %v, want ErrIRBNotAttached", err)
	}
	if _, err := m.SetDevice("l3-mode-test", Device{TableID: 120, Ifindex: 44}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.AttachIRB("evi-only", IRB{
		L3VRF: "l3-mode-test", AnycastMAC: "02:00:00:00:01:00", AnycastIPv4: "10.0.0.1/24", Mode: "invalid",
	}, ops); err == nil {
		t.Error("expected invalid mode to be rejected")
	}
}

func TestIRB_ModeAndAsymmetricReconcile(t *testing.T) {
	if got, err := NormalizeIRBMode(""); err != nil || got != IRBModeSymmetric {
		t.Fatalf("NormalizeIRBMode('') = (%q, %v), want symmetric", got, err)
	}
	if got, err := NormalizeIRBMode("ASYMMETRIC"); err != nil || got != IRBModeAsymmetric {
		t.Fatalf("NormalizeIRBMode('ASYMMETRIC') = (%q, %v), want asymmetric", got, err)
	}
	if _, err := NormalizeIRBMode("bogus"); err == nil {
		t.Fatal("expected error for invalid mode")
	}

	if (IRB{Mode: IRBModeSymmetric}).EffectiveArpNdSuppression() {
		t.Error("symmetric without flag should not suppress")
	}
	if !(IRB{Mode: IRBModeSymmetric, ArpNdSuppression: true}).EffectiveArpNdSuppression() {
		t.Error("symmetric with flag should suppress")
	}
	if !(IRB{Mode: IRBModeAsymmetric}).EffectiveArpNdSuppression() {
		t.Error("asymmetric without explicit flag must effectively suppress")
	}

	m := NewManager()
	// Leave Device.Ifindex == 0 to verify irbGatewaysSnapshot falls back to resolve(l3.Name).
	if _, err := m.SetDevice("tenant-asym", Device{TableID: 200}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.SetBridge("evi-200", Bridge{Name: "br200", BdID: 200, Ifindex: 88}); err != nil {
		t.Fatal(err)
	}
	ops := &fakeIRBOps{}
	if _, err := m.AttachIRB("evi-200", IRB{
		L3VRF: "tenant-asym", AnycastMAC: "02:00:00:00:02:00",
		AnycastIPv4: "10.20.0.1/24", Mode: "asymmetric",
	}, ops); err != nil {
		t.Fatalf("AttachIRB(asymmetric): %v", err)
	}
	if sviIdx, irb, ok := m.IRBInfoForBD(200); !ok || sviIdx != 88 || !irb.IsAsymmetric() || !irb.EffectiveArpNdSuppression() {
		t.Fatalf("IRBInfoForBD(200) = (%d, %+v, %v)", sviIdx, irb, ok)
	}
	if refs := m.SymmetricIRBReferencingL3VRF("tenant-asym"); len(refs) != 0 {
		t.Errorf("SymmetricIRBReferencingL3VRF = %v, want empty", refs)
	}

	prog := &fakeProg{}
	if err := m.Reconcile(resolver(map[string]uint32{"tenant-asym": 77}), prog); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	l3ID, _ := m.IDForName("tenant-asym")
	wantKey := bpf.BdIrbGwKey{BdId: 200, Mac: [6]uint8{0x02, 0, 0, 0, 2, 0}}
	wantVal := bpf.BdIrbGwVal{L3VrfId: l3ID, SviIfindex: 88, L3VrfIfindex: 77, Asymmetric: 1}
	if got := prog.irbGateways[wantKey]; got != wantVal {
		t.Errorf("bd_irb_gw_map[200] = %+v, want %+v", got, wantVal)
	}
}
