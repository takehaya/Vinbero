package server

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"connectrpc.com/connect"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/config"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/netlinkwatch"
	"github.com/takehaya/vinbero/pkg/netresource"
	"github.com/takehaya/vinbero/pkg/vrf"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// A port of tenant-a's record was made again for tenant-b while the daemon
// runs. A repeated VrfCreate and VrfBridgeAttach of tenant-a succeed without
// it and say so, and one that names the port takes it.
func TestRepeatedCreateReportsDroppedMember(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
	for _, kind := range []string{"VRF device", "bridge"} {
		t.Run(kind, func(t *testing.T) {
			inServerNetns(t)
			resMgr, err := netresource.NewResourceManager(filepath.Join(t.TempDir(), "state.json"), zap.NewNop())
			if err != nil {
				t.Fatal(err)
			}
			s := NewServer(&config.Config{}, nil, resMgr, netlinkwatch.NewFDBWatcher(nil, zap.NewNop()), locator.NewManager(), vrfbgp.NewManager(), nil, nil, nil, nil, nil, nil, nil, nil, nil, zap.NewNop())
			s.Setup()
			s.vrfSrv.SetL2CircuitPorts(nil) // no maps
			resMgr.StartComplete()
			ctx := context.Background()
			create := func(members ...string) *v1.Vrf {
				t.Helper()
				if kind == "bridge" {
					resp, err := s.vrfSrv.VrfBridgeAttach(ctx, connect.NewRequest(&v1.VrfBridgeAttachRequest{
						VrfName: "tenant-a", Bridge: &v1.Bridge{Name: "br-a", BdId: 100, Members: members}}))
					if err != nil {
						t.Fatal(err)
					}
					return resp.Msg.Vrf
				}
				resp, err := s.vrfSrv.VrfCreate(ctx, connect.NewRequest(&v1.VrfCreateRequest{Vrfs: []*v1.Vrf{{Name: "tenant-a", TableId: 101, Members: members}}}))
				if err != nil || len(resp.Msg.Errors) != 0 || len(resp.Msg.Created) != 1 {
					t.Fatalf("VrfCreate: %v %v", err, resp)
				}
				return resp.Msg.Created[0]
			}
			master := func() int {
				t.Helper()
				l, err := netlink.LinkByName("sp0")
				if err != nil {
					t.Fatal(err)
				}
				return l.Attrs().MasterIndex
			}
			addServerDummy(t)
			if got := create("sp0"); len(got.DroppedMembers) != 0 || master() == 0 {
				t.Fatalf("the first create: %v, sp0 has master %d", got, master())
			}
			if l, err := netlink.LinkByName("sp0"); err != nil || netlink.LinkDel(l) != nil {
				t.Fatalf("delete sp0: %v", err)
			}
			addServerDummy(t)
			if _, err := s.vrfBgpMgr.VRF().AddAC("tenant-b", vrf.AC{Interface: "sp0"}); err != nil {
				t.Fatal(err)
			}
			got := create().DroppedMembers
			if len(got) != 1 || got[0].InterfaceName != "sp0" || got[0].Reason != "its AC is in VRF tenant-b" || master() != 0 {
				t.Errorf("the repeated create reports %v, sp0 has master %d", got, master())
			}
			if got := create("sp0"); len(got.DroppedMembers) != 0 || master() == 0 {
				t.Errorf("a create that names sp0: %v, sp0 has master %d", got, master())
			}
		})
	}
}

func addServerDummy(t *testing.T) {
	t.Helper()
	if err := netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "sp0"}}); err != nil {
		t.Fatal(err)
	}
}

// inServerNetns moves the test into a new network namespace.
func inServerNetns(t *testing.T) {
	t.Helper()
	runtime.LockOSThread()
	orig, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	ns, err := netns.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = ns.Close()
		if err := netns.Set(orig); err == nil {
			runtime.UnlockOSThread()
		}
		_ = orig.Close()
	})
}
