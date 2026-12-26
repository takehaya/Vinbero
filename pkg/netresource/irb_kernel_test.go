package netresource_test

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"connectrpc.com/connect"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/netresource"
	"github.com/takehaya/vinbero/pkg/server"
	"github.com/takehaya/vinbero/pkg/vrf"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"
)

func enterTestNetns(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("requires root (netns)")
	}
	runtime.LockOSThread()
	orig, err := netns.Get()
	if err != nil {
		runtime.UnlockOSThread()
		t.Fatalf("netns.Get: %v", err)
	}
	ns, err := netns.New()
	if err != nil {
		_ = orig.Close()
		runtime.UnlockOSThread()
		t.Fatalf("netns.New: %v", err)
	}
	t.Cleanup(func() {
		_ = netns.Set(orig)
		_ = orig.Close()
		_ = ns.Close()
		runtime.UnlockOSThread()
	})
}

type noopProg struct {
	gws     map[bpf.BdIrbGwKey]bpf.BdIrbGwVal
	enabled bool
}

func (p *noopProg) SetIngressVrf(map[bpf.IngressACKey]uint32) error { return nil }
func (p *noopProg) SetIngressPolicy(bool, bool, uint8) error        { return nil }
func (p *noopProg) SetIrbGateways(gws map[bpf.BdIrbGwKey]bpf.BdIrbGwVal) error {
	p.gws = gws
	return nil
}
func (p *noopProg) SetIrbPolicy(enabled bool) error {
	p.enabled = enabled
	return nil
}

type noopSids struct{}

func (noopSids) ListSidFunctions() (map[string]*bpf.SidFunctionEntry, error) { return nil, nil }
func (noopSids) GetSidAux(uint32) (*bpf.SidAuxEntry, error)                  { return nil, nil }
func (noopSids) EndtVRFGrantReferences(uint32) (uint32, bool, error)         { return 0, false, nil }
func (noopSids) HeadendVRFInUse(uint32) (bool, error)                        { return false, nil }
func (noopSids) HeadendVRFRefs(uint32) (bpf.HeadendVRFRefs, error)           { return bpf.HeadendVRFRefs{}, nil }
func (noopSids) PurgeHeadendVRFs(func(uint32) bool) (map[uint32]int, error)  { return nil, nil }

type noopBindings struct{}

func (noopBindings) Get(string) (vrfbgp.Binding, bool) { return vrfbgp.Binding{}, false }

type noopFdb struct{}

func (noopFdb) RegisterBridge(int, uint16)                         {}
func (noopFdb) UnregisterBridge(int)                               {}
func (noopFdb) ForgetBridgeDomain(uint16, func(uint32) bool) error { return nil }

func hasRouteInTable(t *testing.T, table int, family int, wantCIDR string) bool {
	t.Helper()
	_, wantNet, err := net.ParseCIDR(wantCIDR)
	if err != nil {
		t.Fatalf("ParseCIDR(%q): %v", wantCIDR, err)
	}
	routes, err := netlink.RouteListFiltered(family, &netlink.Route{Table: table}, netlink.RT_FILTER_TABLE)
	if err != nil {
		t.Fatalf("RouteListFiltered(table=%d, family=%d): %v", table, family, err)
	}
	for _, r := range routes {
		if r.Dst != nil && r.Dst.String() == wantNet.String() {
			return true
		}
	}
	return false
}

// TestEVPNIRB_Kernel verifies end-to-end kernel netlink mechanics for Symmetric
// EVPN IRB inside an isolated network namespace: N:1 EVIs -> L3 VRF, Anycast
// MAC + IPv4/IPv6 (IFA_F_NODAD), connected routes in the L3 VRF table,
// restart reconciliation, detach restoration, and N:1 delete refusal.
func TestEVPNIRB_Kernel(t *testing.T) {
	enterTestNetns(t)

	statePath := filepath.Join(t.TempDir(), "state.json")
	resMgr, err := netresource.NewResourceManager(statePath, zap.NewNop())
	if err != nil {
		t.Fatalf("NewResourceManager: %v", err)
	}
	mgr := vrf.NewManager()
	prog := &noopProg{}
	srv := server.NewVrfServer(mgr, prog, resMgr, noopSids{}, noopBindings{}, resMgr, noopFdb{}, nil, nil, nil, nil)
	ctx := context.Background()

	// Create L3 VRF tenant-a (table 100) and two EVI bridges (evi-100/br100, evi-200/br200).
	if resp, err := srv.VrfCreate(ctx, connect.NewRequest(&v1.VrfCreateRequest{
		Vrfs: []*v1.Vrf{{Name: "tenant-a", TableId: 100}},
	})); err != nil || len(resp.Msg.Errors) > 0 {
		t.Fatalf("VrfCreate(tenant-a): err=%v opErrs=%v", err, resp.Msg.GetErrors())
	}
	for _, b := range []struct {
		vrf, br string
		bd      uint32
	}{
		{"evi-100", "br100", 100},
		{"evi-200", "br200", 200},
	} {
		if _, err := srv.VrfBridgeAttach(ctx, connect.NewRequest(&v1.VrfBridgeAttachRequest{
			VrfName: b.vrf,
			Bridge:  &v1.Bridge{Name: b.br, BdId: b.bd},
		})); err != nil {
			t.Fatalf("VrfBridgeAttach(%s/%s): %v", b.vrf, b.br, err)
		}
	}

	origBr100, err := netlink.LinkByName("br100")
	if err != nil {
		t.Fatalf("LinkByName(br100): %v", err)
	}
	origMAC := origBr100.Attrs().HardwareAddr.String()

	// Attach IRB on both EVIs targeting tenant-a (N:1).
	if _, err := srv.VrfIrbAttach(ctx, connect.NewRequest(&v1.VrfIrbAttachRequest{
		VrfName: "evi-100",
		Irb: &v1.VrfIrb{
			L3Vrf:       "tenant-a",
			AnycastMac:  "02:00:00:00:01:00",
			AnycastIpv4: "10.10.0.1/24",
			AnycastIpv6: "2001:db8:10::1/64",
		},
	})); err != nil {
		t.Fatalf("VrfIrbAttach(evi-100): %v", err)
	}
	if _, err := srv.VrfIrbAttach(ctx, connect.NewRequest(&v1.VrfIrbAttachRequest{
		VrfName: "evi-200",
		Irb: &v1.VrfIrb{
			L3Vrf:       "tenant-a",
			AnycastMac:  "02:00:00:00:02:00",
			AnycastIpv4: "10.20.0.1/24",
			AnycastIpv6: "2001:db8:20::1/64",
		},
	})); err != nil {
		t.Fatalf("VrfIrbAttach(evi-200): %v", err)
	}

	// Verify kernel bridge state for br100.
	br100, err := netlink.LinkByName("br100")
	if err != nil {
		t.Fatalf("LinkByName(br100): %v", err)
	}
	vrfLink, err := netlink.LinkByName("tenant-a")
	if err != nil {
		t.Fatalf("LinkByName(tenant-a): %v", err)
	}
	if got := br100.Attrs().HardwareAddr.String(); got != "02:00:00:00:01:00" {
		t.Errorf("br100 MAC = %s, want 02:00:00:00:01:00", got)
	}
	if br100.Attrs().MasterIndex != vrfLink.Attrs().Index {
		t.Errorf("br100 MasterIndex = %d, want tenant-a %d", br100.Attrs().MasterIndex, vrfLink.Attrs().Index)
	}
	if br100.Attrs().Flags&net.FlagUp == 0 {
		t.Error("br100 is not UP")
	}

	// Verify IPv6 address has IFA_F_NODAD and is not tentative.
	v6Addrs, err := netlink.AddrList(br100, netlink.FAMILY_V6)
	if err != nil {
		t.Fatalf("AddrList v6: %v", err)
	}
	foundV6 := false
	for _, a := range v6Addrs {
		if a.IPNet.String() == "2001:db8:10::1/64" {
			foundV6 = true
			if a.Flags&unix.IFA_F_NODAD == 0 {
				t.Errorf("IPv6 address %s missing IFA_F_NODAD (flags=%#x)", a.IPNet, a.Flags)
			}
			if a.Flags&unix.IFA_F_TENTATIVE != 0 {
				t.Errorf("IPv6 address %s is tentative despite IFA_F_NODAD (flags=%#x)", a.IPNet, a.Flags)
			}
		}
	}
	if !foundV6 {
		t.Fatalf("Anycast IPv6 2001:db8:10::1/64 not found on br100: %+v", v6Addrs)
	}

	// Verify connected subnet routes exist in tenant-a's routing table (100).
	if !hasRouteInTable(t, 100, netlink.FAMILY_V4, "10.10.0.0/24") {
		t.Error("connected IPv4 route 10.10.0.0/24 missing from VRF table 100")
	}
	if !hasRouteInTable(t, 100, netlink.FAMILY_V4, "10.20.0.0/24") {
		t.Error("connected IPv4 route 10.20.0.0/24 missing from VRF table 100")
	}
	if !hasRouteInTable(t, 100, netlink.FAMILY_V6, "2001:db8:10::/64") {
		t.Error("connected IPv6 route 2001:db8:10::/64 missing from VRF table 100")
	}
	if !prog.enabled || len(prog.gws) != 2 {
		t.Errorf("programmer IRB state: enabled=%v len(gws)=%d, want true / 2", prog.enabled, len(prog.gws))
	}

	// N:1 L3 VRF delete refusal: tenant-a cannot be deleted while evi-100 & evi-200 reference it.
	delResp, err := srv.VrfDelete(ctx, connect.NewRequest(&v1.VrfDeleteRequest{Names: []string{"tenant-a"}}))
	if err != nil {
		t.Fatalf("VrfDelete RPC err: %v", err)
	}
	if len(delResp.Msg.Errors) != 1 || !strings.Contains(delResp.Msg.Errors[0].Reason, "evi-100") || !strings.Contains(delResp.Msg.Errors[0].Reason, "evi-200") {
		t.Fatalf("expected N:1 IRB delete refusal naming evi-100 and evi-200, got: %+v", delResp.Msg)
	}

	// Bridge detach refusal while IRB is attached.
	if _, err := srv.VrfBridgeDetach(ctx, connect.NewRequest(&v1.VrfBridgeDetachRequest{VrfName: "evi-100"})); err == nil {
		t.Fatal("VrfBridgeDetach succeeded while IRB is still attached")
	}

	// Simulate daemon restart reconciliation after out-of-band bridge unenslave.
	if err := netlink.LinkSetNoMaster(br100); err != nil {
		t.Fatalf("LinkSetNoMaster: %v", err)
	}
	resMgr2, err := netresource.NewResourceManager(statePath, zap.NewNop())
	if err != nil {
		t.Fatalf("reload ResourceManager: %v", err)
	}
	if err := resMgr2.Reconcile(); err != nil {
		t.Fatalf("resMgr2.Reconcile: %v", err)
	}
	br100, _ = netlink.LinkByName("br100")
	if br100.Attrs().MasterIndex != vrfLink.Attrs().Index {
		t.Errorf("after Reconcile: br100 MasterIndex = %d, want %d", br100.Attrs().MasterIndex, vrfLink.Attrs().Index)
	}

	// Detach evi-100 IRB and verify br100 is restored (no master, original MAC, Anycast IPs removed).
	if _, err := srv.VrfIrbDetach(ctx, connect.NewRequest(&v1.VrfIrbDetachRequest{VrfName: "evi-100"})); err != nil {
		t.Fatalf("VrfIrbDetach(evi-100): %v", err)
	}
	br100, _ = netlink.LinkByName("br100")
	if br100.Attrs().MasterIndex != 0 {
		t.Errorf("after detach: br100 MasterIndex = %d, want 0", br100.Attrs().MasterIndex)
	}
	if got := br100.Attrs().HardwareAddr.String(); got != origMAC {
		t.Errorf("after detach: br100 MAC = %s, want restored %s", got, origMAC)
	}
	if hasRouteInTable(t, 100, netlink.FAMILY_V4, "10.10.0.0/24") {
		t.Error("after detach: route 10.10.0.0/24 still present in VRF table 100")
	}

	// Detach evi-200 IRB as well; now tenant-a can be deleted and irb_policy becomes false.
	if _, err := srv.VrfIrbDetach(ctx, connect.NewRequest(&v1.VrfIrbDetachRequest{VrfName: "evi-200"})); err != nil {
		t.Fatalf("VrfIrbDetach(evi-200): %v", err)
	}
	if prog.enabled || len(prog.gws) != 0 {
		t.Errorf("after detaching all IRBs: enabled=%v gws=%v, want false / empty", prog.enabled, prog.gws)
	}
	delResp, err = srv.VrfDelete(ctx, connect.NewRequest(&v1.VrfDeleteRequest{Names: []string{"tenant-a"}}))
	if err != nil || len(delResp.Msg.Errors) > 0 || len(delResp.Msg.DeletedNames) != 1 {
		t.Fatalf("VrfDelete(tenant-a) after detaching all IRBs: err=%v resp=%+v", err, delResp.Msg)
	}
}
