package cni

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// goneAfterLookup is a host-link lookup that finds the link and then
// deletes it, the first time only: what a DEL sees when the kernel removes
// the veth pair of a deleted pod namespace between the lookup and the
// request that names the link's ifindex.
func goneAfterLookup(t *testing.T) func(string) (netlink.Link, error) {
	t.Helper()
	done := false
	return func(name string) (netlink.Link, error) {
		l, err := netlink.LinkByName(name)
		if err != nil || done {
			return l, err
		}
		done = true
		if err := netlink.LinkDel(l); err != nil {
			t.Fatalf("delete %s after the lookup: %v", name, err)
		}
		return l, nil
	}
}

// hostWithRoute makes a pod's host veth in VRF tenant-a with its neighbour
// entry and host route in table 100, as ADD leaves them.
func hostWithRoute(t *testing.T) HostConfig {
	t.Helper()
	podNS := withHostAndPodNetns(t)
	if err := netlink.LinkAdd(&netlink.Vrf{LinkAttrs: netlink.LinkAttrs{Name: "tenant-a"}, Table: 100}); err != nil {
		t.Skipf("no VRF support: %v", err)
	}
	host, tmp := vethNames("gone-mid", "net1")
	veth, err := (kernelNetops{}).CreateVeth(podNS, "net1", host, tmp, 1436)
	if err != nil {
		t.Fatalf("CreateVeth: %v", err)
	}
	if err := (kernelNetops{}).EnslaveHost(host, "tenant-a", 100); err != nil {
		t.Fatalf("EnslaveHost: %v", err)
	}
	h := HostConfig{Veth: host, VRF: "tenant-a", TableID: 100, PodIP: netip.MustParseAddr("10.100.1.8"), PodMAC: veth.PodMAC}
	if err := (kernelNetops{}).AddHostRoute(h); err != nil {
		t.Fatalf("AddHostRoute: %v", err)
	}
	return h
}

// A teardown step whose host link goes after its lookup has nothing left
// to remove and succeeds; a lookup failing for another reason still fails
// the step.
func TestTeardownStepsHostLinkGoneMidway(t *testing.T) {
	t.Run("host_route", func(t *testing.T) {
		h := hostWithRoute(t)
		if err := (kernelNetops{linkByName: goneAfterLookup(t)}).DelHostRoute(h); err != nil {
			t.Fatalf("DelHostRoute with the veth gone after the lookup: %v", err)
		}
		assertHostLinkAbsent(t, h.Veth)
	})
	t.Run("static_fdb", func(t *testing.T) {
		h := hostWithRoute(t)
		br := &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "br-gone"}}
		if err := netlink.LinkAdd(br); err != nil {
			t.Fatalf("add bridge: %v", err)
		}
		hostLink, err := netlink.LinkByName(h.Veth)
		if err != nil {
			t.Fatal(err)
		}
		if err := netlink.LinkSetMaster(hostLink, br); err != nil {
			t.Fatalf("enslave: %v", err)
		}
		if err := (kernelNetops{}).AddStaticFDB(h.Veth, h.PodMAC); err != nil {
			t.Fatalf("AddStaticFDB: %v", err)
		}
		if err := (kernelNetops{linkByName: goneAfterLookup(t)}).DelStaticFDB(h.Veth, h.PodMAC); err != nil {
			t.Fatalf("DelStaticFDB with the port gone after the lookup: %v", err)
		}
	})
	t.Run("delete_veth", func(t *testing.T) {
		h := hostWithRoute(t)
		if err := (kernelNetops{linkByName: goneAfterLookup(t)}).DeleteVeth(h.Veth); err != nil {
			t.Fatalf("DeleteVeth with the veth gone after the lookup: %v", err)
		}
		assertHostLinkAbsent(t, h.Veth)
	})
	t.Run("other_errors_fail", func(t *testing.T) {
		h := hostWithRoute(t)
		failed := errors.New("lookup failed")
		k := kernelNetops{linkByName: func(string) (netlink.Link, error) { return nil, failed }}
		if err := k.DelHostRoute(h); !errors.Is(err, failed) {
			t.Errorf("DelHostRoute = %v, want the lookup error", err)
		}
		if err := k.DelStaticFDB(h.Veth, h.PodMAC); !errors.Is(err, failed) {
			t.Errorf("DelStaticFDB = %v, want the lookup error", err)
		}
		if err := k.DeleteVeth(h.Veth); !errors.Is(err, failed) {
			t.Errorf("DeleteVeth = %v, want the lookup error", err)
		}
	})
}

// The sequence seen in CI: ADD, then the host veth goes while DEL works on
// it (the pod namespace was deleted and the kernel removes the pair a moment
// later). DEL succeeds, drops the record and releases the address, and
// nothing of the attachment is left in the host.
func TestPluginDelHostVethGoneMidway(t *testing.T) {
	podNS := withHostAndPodNetns(t)
	if err := netlink.LinkAdd(&netlink.Vrf{LinkAttrs: netlink.LinkAttrs{Name: "tenant-a"}, Table: 100}); err != nil {
		t.Skipf("no VRF support: %v", err)
	}
	p, r, dir := newKernelTestPlugin(t, "10.100.1.7/16")
	args := testArgs("gone-mid-del", "tenant-a", 100, "")
	args.Netns = podNS
	if _, err := p.Add(args); err != nil {
		t.Fatalf("Plugin.Add: %v", err)
	}
	host, _ := vethNames("gone-mid-del", "net1")
	p.Net = kernelNetops{linkByName: goneAfterLookup(t)}
	if err := p.Del(args); err != nil {
		t.Fatalf("Plugin.Del with the host veth gone after its lookup: %v", err)
	}
	assertHostLinkAbsent(t, host)
	if _, ok, err := (&Store{Dir: dir}).Get("gone-mid-del", "net1"); err != nil || ok {
		t.Errorf("store record survived DEL: ok=%v err=%v", ok, err)
	}
	if len(r.ipamDels) != 1 {
		t.Errorf("ipamDels = %v, want 1 release", r.ipamDels)
	}
	routes, err := netlink.RouteListFiltered(unix.AF_INET, &netlink.Route{Table: 100}, netlink.RT_FILTER_TABLE)
	if err != nil {
		t.Fatalf("RouteListFiltered: %v", err)
	}
	if len(routes) != 0 {
		t.Errorf("routes left in table 100 after DEL = %v", routes)
	}
}

// ADD's own veth deletions follow the same rule as DEL: a veth that goes
// after the lookup counts as deleted.
func TestCreateVethCleanupHostLinkGoneMidway(t *testing.T) {
	t.Run("created_veth", func(t *testing.T) {
		// ADD created the pair, then failed (here: the host-side read),
		// and the pair went between the cleanup's lookup and its delete.
		podNS := withHostAndPodNetns(t)
		host, tmp := vethNames("gone-cleanup", "net1")
		failed := errors.New("injected host lookup failure")
		k := kernelNetops{
			linkByName: func(name string) (netlink.Link, error) {
				if name == host {
					return nil, failed
				}
				return netlink.LinkByName(name)
			},
			linkByIndex: func(ifindex int) (netlink.Link, error) {
				l, err := netlink.LinkByIndex(ifindex)
				if err != nil {
					return l, err
				}
				if err := netlink.LinkDel(l); err != nil {
					t.Fatalf("delete ifindex %d after the lookup: %v", ifindex, err)
				}
				return l, nil
			},
		}
		_, err := k.CreateVeth(podNS, "net1", host, tmp, 1436)
		var notCreated vethNotCreatedError
		if !errors.As(err, &notCreated) || !errors.Is(err, failed) {
			t.Fatalf("CreateVeth error = %v, want the failure as vethNotCreatedError (nothing left created)", err)
		}
		assertHostLinkAbsent(t, host)
	})
	t.Run("stale_legacy_pair", func(t *testing.T) {
		// A legacy stale pair that goes after the checks prove it stale:
		// it counts as removed and the create is retried.
		podNS := withHostAndPodNetns(t)
		host, tmp := vethNames("gone-stale", "net1")
		if err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: host}, PeerName: tmp}); err != nil {
			t.Fatalf("add stale legacy veth: %v", err)
		}
		k := kernelNetops{linkByName: func(name string) (netlink.Link, error) {
			l, err := netlink.LinkByName(name)
			if err == nil && name == tmp {
				if err := netlink.LinkDel(l); err != nil {
					t.Fatalf("delete the stale pair after the peer lookup: %v", err)
				}
			}
			return l, err
		}}
		if _, err := k.CreateVeth(podNS, "net1", host, tmp, 1436); err != nil {
			t.Fatalf("CreateVeth with the stale pair gone after the checks: %v", err)
		}
		if _, err := netlink.LinkByName(host); err != nil {
			t.Fatalf("host veth not created: %v", err)
		}
		assertHostLinkAbsent(t, tmp)
	})
}
