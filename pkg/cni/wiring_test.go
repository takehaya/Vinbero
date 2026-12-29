package cni

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/containernetworking/cni/pkg/skel"
	"github.com/containernetworking/cni/pkg/types"
	current "github.com/containernetworking/cni/pkg/types/100"
	"github.com/vishvananda/netlink"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
)

// recorder collects the calls of every fake in one ordered log. mu makes
// the fakes safe for commands that run at once; a test reads the fields
// once those commands are done.
type recorder struct {
	mu    sync.Mutex
	calls []string
	// fail makes the call whose log line starts with this prefix fail.
	fail string
	// down makes every vinberod RPC fail as an unreachable vinberod does;
	// upAfter, when set, ends that after so many more RPCs. hangFor makes
	// VRFReady, EnsureVRF, EnsureBridgeDomain, DeviceDetach and VrfAcRemove hang that
	// long (vinberod's RPC timeout), or until their context ends, and fail
	// with DeadlineExceeded.
	down    bool
	upAfter int
	hangFor time.Duration
	// hangOnly, when set, limits hangFor to the RPCs it names
	// ("vrf-show", "vrf-create", "bd-verify", "device-detach", "ac-remove").
	hangOnly map[string]bool
	// hangs counts the RPCs that hung; one whose context had ended before
	// it started did not.
	hangs int
	// links are the host veths the fake netlink has (CreateVeth adds,
	// DeleteVeth removes).
	links map[string]bool
	// linkByName lets a test replace a host veth between ADD and DEL.
	linkByName func(string) (netlink.Link, error)
	// vrfErr is what checking the VRF's device finds after vrfErrAfter
	// checks, and vrfPorts whether the VRF has ports.
	vrfErr                 error
	vrfErrAfter, vrfChecks int
	vrfPorts               bool
	// ipamDels are the owners IPAM DEL released, in order, and
	// ipamDelConfs the network configurations it read.
	ipamDels     []Owner
	ipamDelConfs []string
	// before runs outside mu so a test can hold concurrent calls open.
	before func(string) error
	// slow delays the calls whose log line starts with a key, outside mu,
	// so commands that run at once overlap there.
	slow map[string]time.Duration
}

// locked runs fn under mu.
func (r *recorder) locked(fn func()) {
	r.mu.Lock()
	defer r.mu.Unlock()
	fn()
}

func (r *recorder) do(format string, args ...any) error {
	call := fmt.Sprintf(format, args...)
	if r.before != nil {
		if err := r.before(call); err != nil {
			return err
		}
	}
	r.mu.Lock()
	var delay time.Duration
	for prefix, d := range r.slow {
		if strings.HasPrefix(call, prefix) {
			delay = d
		}
	}
	r.mu.Unlock()
	time.Sleep(delay)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, call)
	if r.down && strings.HasPrefix(call, "rpc ") {
		if r.upAfter > 0 {
			r.upAfter--
			if r.upAfter == 0 {
				r.down = false
			}
		}
		return connect.NewError(connect.CodeUnavailable, errors.New("dial tcp 127.0.0.1:8080: connect: connection refused"))
	}
	if r.fail != "" && strings.HasPrefix(call, r.fail) {
		return errors.New("injected failure: " + call)
	}
	return nil
}

const fakeHostIfindex = 7

var (
	hostMAC = net.HardwareAddr{0x02, 0, 0, 0, 0, 1}
	podMAC  = net.HardwareAddr{0x02, 0, 0, 0, 0, 2}
)

type fakeNet struct {
	r *recorder
}

func (f fakeNet) CreateVeth(ns, podIf, hostIf, tmpIf string, mtu int) (Veth, error) {
	if err := f.r.do("veth %s %s %s mtu=%d", ns, podIf, hostIf, mtu); err != nil {
		return Veth{}, err
	}
	f.r.locked(func() {
		if f.r.links == nil {
			f.r.links = map[string]bool{}
		}
		f.r.links[hostIf] = true
	})
	return Veth{HostIfindex: fakeHostIfindex, HostMAC: hostMAC, PodMAC: podMAC}, nil
}
func (f fakeNet) DisablePodTxChecksum(ns, podIf string) error {
	return f.r.do("pod-txcsum-off %s %s", ns, podIf)
}
func (f fakeNet) ConfigurePod(p PodConfig) error {
	return f.r.do("pod %s %s routes=%v gw=%s", p.IfName, p.Address, p.Routes, p.GwMAC)
}
func (f fakeNet) EnslaveHost(hostIf, vrf string, _ uint32) error {
	return f.r.do("enslave %s %s", hostIf, vrf)
}

// CheckVRF and HasPorts are not logged: most tests do not care.
func (f fakeNet) CheckVRF(_ string, _, ifindex uint32) (err error) {
	f.r.locked(func() {
		f.r.vrfChecks++
		if f.r.vrfErr != nil && f.r.vrfChecks > f.r.vrfErrAfter {
			err = f.r.vrfErr
		}
	})
	if ifindex != 7 {
		return fmt.Errorf("the VRF's device checked with ifindex %d, not the one vinberod has", ifindex)
	}
	return err
}
func (f fakeNet) HasPorts(string) (used bool, err error) {
	f.r.locked(func() { used = f.r.vrfPorts })
	return used, nil
}
func (f fakeNet) AddHostRoute(h HostConfig) error {
	return f.r.do("route-add %s table=%d %s lladdr=%s", h.Veth, h.TableID, h.PodIP, h.PodMAC)
}
func (f fakeNet) DelHostRoute(h HostConfig) error {
	return f.r.do("route-del %s table=%d %s", h.Veth, h.TableID, h.PodIP)
}
func (f fakeNet) DeleteVeth(hostIf string) error {
	if err := f.r.do("veth-del %s", hostIf); err != nil {
		return err
	}
	f.r.locked(func() { delete(f.r.links, hostIf) })
	return nil
}

// HostLinks is not logged: the sweep reads it, and most tests do not care.
func (f fakeNet) HostLinks() (map[string]struct{}, error) {
	out := map[string]struct{}{}
	f.r.locked(func() {
		for name := range f.r.links {
			out[name] = struct{}{}
		}
	})
	return out, nil
}
func (f fakeNet) HasHostLink(name string) (there bool, err error) {
	f.r.locked(func() { there = f.r.links[name] })
	return there, nil
}

func (f fakeNet) HostVeth(name string, ifindex int, mac string) (present, matches bool, err error) {
	lookup := f.r.linkByName
	if lookup == nil {
		lookup = func(name string) (netlink.Link, error) {
			if there, _ := f.HasHostLink(name); !there {
				return nil, netlink.LinkNotFoundError{}
			}
			return &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: name, Index: fakeHostIfindex, HardwareAddr: hostMAC}}, nil
		}
	}
	return kernelNetops{linkByName: lookup}.HostVeth(name, ifindex, mac)
}
func (f fakeNet) CheckPod(p PodConfig) error {
	return f.r.do("check-pod %s %s txcsum-off=%v", p.IfName, p.Address, p.TxChecksumOff)
}
func (f fakeNet) CheckHost(h HostConfig) error { return f.r.do("check-host %s %s", h.Veth, h.PodIP) }

func (f fakeNet) LinkUp(ifname string) error   { return f.r.do("link-up %s", ifname) }
func (f fakeNet) LinkDown(ifname string) error { return f.r.do("link-down %s", ifname) }
func (f fakeNet) ForwardReservedGroups(hostIf string) error {
	return f.r.do("fwd-groups %s", hostIf)
}
func (f fakeNet) ConfigurePodL2(p PodL2Config) error {
	return f.r.do("pod-l2 %s %s", p.IfName, p.Address)
}
func (f fakeNet) HardenBridge(bridge string, ifindex uint32) error {
	return f.r.do("harden %s%s", bridge, bridgeIndex(ifindex))
}
func (f fakeNet) CheckBridgeHardening(bridge string, ifindex uint32) error {
	return f.r.do("check-harden %s%s", bridge, bridgeIndex(ifindex))
}

// bridgeIndex is how the fakes record the ifindex of the bridge vinberod
// has: nothing for 0.
func bridgeIndex(ifindex uint32) string {
	if ifindex == 0 {
		return ""
	}
	return fmt.Sprintf(" ifindex %d", ifindex)
}
func (f fakeNet) AddStaticFDB(hostIf string, mac net.HardwareAddr) error {
	return f.r.do("fdb-add %s %s", hostIf, mac)
}
func (f fakeNet) DelStaticFDB(hostIf string, mac net.HardwareAddr) error {
	return f.r.do("fdb-del %s %s", hostIf, mac)
}
func (f fakeNet) CheckPodL2(p PodL2Config) error {
	return f.r.do("check-pod-l2 %s %s txcsum-off=%v", p.IfName, p.Address, p.TxChecksumOff)
}
func (f fakeNet) CheckL2Host(hostIf, bridge string) error {
	return f.r.do("check-l2host %s %s", hostIf, bridge)
}

type fakeIPAM struct {
	r        *recorder
	ip       string
	checkErr error
	// delay slows ADD down, as an IPAM plugin behind a busy API server;
	// delDelay slows DEL down.
	delay, delDelay time.Duration
}

func (f fakeIPAM) Add(_ context.Context, typ string, _ []byte) (*current.Result, error) {
	time.Sleep(f.delay)
	if err := f.r.do("ipam-add %s", typ); err != nil {
		return nil, err
	}
	_, ipn, _ := net.ParseCIDR(f.ip)
	ipn.IP, _, _ = net.ParseCIDR(f.ip)
	return &current.Result{IPs: []*current.IPConfig{{Address: *ipn}}}, nil
}
func (f fakeIPAM) Del(_ context.Context, typ string, conf []byte, owner Owner) error {
	time.Sleep(f.delDelay)
	if err := f.r.do("ipam-del %s", typ); err != nil {
		return err
	}
	f.r.locked(func() {
		f.r.ipamDels = append(f.r.ipamDels, owner)
		f.r.ipamDelConfs = append(f.r.ipamDelConfs, string(conf))
	})
	return nil
}
func (f fakeIPAM) Check(_ context.Context, typ string, _ []byte) error {
	if err := f.r.do("ipam-check %s", typ); err != nil {
		return err
	}
	return f.checkErr
}

type staticDNSIPAM struct{ fakeIPAM }

func (f staticDNSIPAM) Add(ctx context.Context, typ string, conf []byte) (*current.Result, error) {
	res, err := f.fakeIPAM.Add(ctx, typ, conf)
	if err == nil {
		res.DNS = types.DNS{Nameservers: []string{"10.0.0.53"}}
	}
	return res, err
}

type fakeDaemon struct {
	r        *recorder
	attached map[string]bool
	circuits map[string]uint32
	// keepsAC answers VrfAcAdd as a vinberod without remove_with_interface.
	keepsAC bool
	// ready: the VRF and its binding are there; known: the VRF is, without
	// a device.
	ready, known bool
	// ifindexOf, when set, finds the device EnsureVRF answers with, for tests
	// with a VRF in the kernel.
	ifindexOf func(vrf string) uint32
	// bindErr, when set, is EnsureBinding's answer, and otherBinding
	// BindingReady's.
	bindErr, otherBinding error
	// bridgeIfindex is the ifindex EnsureBridgeDomain answers with.
	bridgeIfindex uint32
}

// VRFReady and BindingReady find nothing, unless ready is set, so ADDs go on
// to EnsureVRF and EnsureBinding.
func (f *fakeDaemon) VRFReady(ctx context.Context, name string, _ uint32) (uint32, error) {
	if err := f.r.hang(ctx, "vrf-show"); err != nil {
		return 0, err
	}
	var ifindex uint32
	if f.ready {
		ifindex = 7
	}
	return ifindex, f.r.do("rpc vrf-show %s", name)
}
func (f *fakeDaemon) BindingReady(_ context.Context, b Binding) (bool, error) {
	if f.otherBinding != nil {
		return false, f.otherBinding
	}
	return f.ready, f.r.do("rpc vrf-bgp-list %s", b.VRF)
}
func (f *fakeDaemon) EnsureVRF(ctx context.Context, name string, table uint32) (uint32, bool, error) {
	if err := f.r.hang(ctx, "vrf-create"); err != nil {
		return 0, false, err
	}
	ifindex := uint32(7)
	if f.ifindexOf != nil {
		ifindex = f.ifindexOf(name)
	}
	return ifindex, !f.known, f.r.do("rpc vrf-create %s %d", name, table)
}
func (f *fakeDaemon) DeleteVRF(_ context.Context, name string) error {
	return f.r.do("rpc vrf-delete %s", name)
}
func (f *fakeDaemon) EnsureBinding(_ context.Context, b Binding) error {
	if f.bindErr != nil {
		return f.bindErr
	}
	return f.r.do("rpc vrf-bgp-bind %s %s %s", b.VRF, b.RD, b.Locator)
}
func (f *fakeDaemon) AddAC(_ context.Context, vrf, ifname string) (bool, error) {
	if err := f.r.do("rpc ac-add %s %s", vrf, ifname); err != nil {
		return false, err
	}
	return !f.keepsAC, nil
}
func (f *fakeDaemon) RemoveAC(ctx context.Context, vrf, ifname string) error {
	if err := f.r.hang(ctx, "ac-remove"); err != nil {
		return err
	}
	return f.r.do("rpc ac-remove %s %s", vrf, ifname)
}

func (r *recorder) hang(ctx context.Context, rpc string) error {
	if r.hangFor == 0 || (r.hangOnly != nil && !r.hangOnly[rpc]) {
		return nil
	}
	if ctx.Err() == nil {
		r.locked(func() { r.hangs++ })
	}
	select {
	case <-ctx.Done():
	case <-time.After(r.hangFor):
	}
	return connect.NewError(connect.CodeDeadlineExceeded, context.DeadlineExceeded)
}
func (f *fakeDaemon) AttachDevice(_ context.Context, ifname, mode string) error {
	if err := f.r.do("rpc device-attach %s %s", ifname, mode); err != nil {
		return err
	}
	f.r.locked(func() { f.attached[ifname] = true })
	return nil
}
func (f *fakeDaemon) DetachDevice(ctx context.Context, ifname string) error {
	if err := f.r.hang(ctx, "device-detach"); err != nil {
		return err
	}
	f.r.locked(func() { delete(f.attached, ifname) })
	return f.r.do("rpc device-detach %s", ifname)
}
func (f *fakeDaemon) DeviceAttached(_ context.Context, ifname string) (bool, error) {
	err := f.r.do("rpc device-list")
	var attached bool
	f.r.locked(func() { attached = f.attached[ifname] })
	return attached, err
}
func (f *fakeDaemon) EnsureBridgeDomain(ctx context.Context, vrf, bridge string, bdID uint32) (uint32, error) {
	if err := f.r.hang(ctx, "bd-verify"); err != nil {
		return 0, err
	}
	return f.bridgeIfindex, f.r.do("rpc bd-verify %s %s %d", vrf, bridge, bdID)
}
func (f *fakeDaemon) AddBridgeMember(_ context.Context, vrf, ifname string) error {
	return f.r.do("rpc bridge-member-add %s %s", vrf, ifname)
}
func (f *fakeDaemon) RemoveBridgeMember(_ context.Context, vrf, ifname string) error {
	return f.r.do("rpc bridge-member-remove %s %s", vrf, ifname)
}
func (f *fakeDaemon) CreateL2Circuit(_ context.Context, ifname string, bdID uint32) error {
	if err := f.r.do("rpc hl2-create %s bd=%d", ifname, bdID); err != nil {
		return err
	}
	f.r.locked(func() {
		if f.circuits == nil {
			f.circuits = map[string]uint32{}
		}
		f.circuits[ifname] = bdID
	})
	return nil
}
func (f *fakeDaemon) DeleteL2Circuit(_ context.Context, ifname string) error {
	f.r.locked(func() { delete(f.circuits, ifname) })
	return f.r.do("rpc hl2-delete %s", ifname)
}
func (f *fakeDaemon) L2CircuitPresent(_ context.Context, ifname string, bdID uint32) (bool, error) {
	err := f.r.do("rpc hl2-list")
	var present bool
	f.r.locked(func() { present = f.circuits[ifname] == bdID && bdID != 0 })
	return present, err
}

func newTestPlugin(t *testing.T, ip string) (*Plugin, *recorder, string) {
	t.Helper()
	r := &recorder{}
	dir := t.TempDir()
	d := &fakeDaemon{r: r, attached: map[string]bool{}}
	p := &Plugin{
		Net:    fakeNet{r: r},
		IPAM:   fakeIPAM{r: r, ip: ip},
		Daemon: func(string) Daemon { return d },
		Store:  func(string) *Store { return &Store{Dir: dir} },
	}
	return p, r, dir
}

func testArgs(containerID, vrf string, table uint32, extra string) *skel.CmdArgs {
	return &skel.CmdArgs{
		ContainerID: containerID,
		Netns:       "/var/run/netns/" + containerID,
		IfName:      "net1",
		StdinData: fmt.Appendf(nil, `{"cniVersion":"1.0.0","name":"net-%s","type":"vinbero","vrf":%q,"tableId":%d,"ipam":{"type":"host-local"}%s}`,
			vrf, vrf, table, extra),
	}
}

func TestAddWiresInOrder(t *testing.T) {
	p, r, dir := newTestPlugin(t, "10.100.1.5/16")
	args := testArgs("c1", "tenant-a", 100, `,"rd":"65000:100","rts":[{"family":"vpnv4","rt":"65000:100"}],"locator":"LOC1"`)
	res, err := p.Add(args)
	if err != nil {
		t.Fatal(err)
	}
	host, _ := vethNames("c1", "net1")
	want := []string{
		"ipam-add host-local",
		"veth /var/run/netns/c1 net1 " + host + " mtu=1436",
		"pod-txcsum-off /var/run/netns/c1 net1",
		"pod net1 10.100.1.5 routes=[10.100.0.0/16] gw=02:00:00:00:00:01",
		"rpc vrf-show tenant-a",
		"rpc vrf-create tenant-a 100",
		"rpc vrf-bgp-bind tenant-a 65000:100 LOC1",
		"enslave " + host + " tenant-a",
		"rpc ac-add tenant-a " + host,
		"rpc device-attach " + host + " generic",
		"route-add " + host + " table=100 10.100.1.5 lladdr=02:00:00:00:00:02",
	}
	if !slices.Equal(r.calls, want) {
		t.Errorf("calls:\n%s\nwant:\n%s", strings.Join(r.calls, "\n"), strings.Join(want, "\n"))
	}
	if len(res.IPs) != 1 || res.IPs[0].Address.String() != "10.100.1.5/32" || res.IPs[0].Gateway.String() != "169.254.1.1" {
		t.Errorf("result IPs = %v", res.IPs)
	}
	if len(res.Interfaces) != 2 || res.Interfaces[1].Sandbox != args.Netns || *res.IPs[0].Interface != 1 {
		t.Errorf("result interfaces = %v", res.Interfaces)
	}
	a, ok, err := (&Store{Dir: dir}).Get("c1", "net1")
	if err != nil || !ok {
		t.Fatalf("record: %v %v", ok, err)
	}
	if a.HostVeth != host || a.Address != netip.MustParsePrefix("10.100.1.5/16") || a.PodMAC != podMAC.String() || a.VRF != "tenant-a" {
		t.Errorf("record = %+v", a)
	}

	// CHECK reads the record and asks every layer.
	r.calls = nil
	if err := p.Check(args); err != nil {
		t.Fatalf("Check: %v", err)
	}
	if len(r.calls) != 4 {
		t.Errorf("check calls = %v", r.calls)
	}
}

// DNS comes from the network configuration, or else from IPAM.
func TestAddDNS(t *testing.T) {
	dnsIPAM := func(r *recorder) IPAM {
		return staticDNSIPAM{fakeIPAM{r: r, ip: "10.100.1.5/24"}}
	}
	p, r, _ := newTestPlugin(t, "10.100.1.5/24")
	p.IPAM = dnsIPAM(r)
	res, err := p.Add(testArgs("c1", "tenant-a", 100, ""))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(res.DNS.Nameservers, []string{"10.0.0.53"}) {
		t.Errorf("DNS without one in the configuration = %+v, want IPAM's", res.DNS)
	}
	p, r, _ = newTestPlugin(t, "10.100.1.5/24")
	p.IPAM = dnsIPAM(r)
	res, err = p.Add(testArgs("c2", "tenant-a", 100, `,"dns":{"nameservers":["10.9.9.9"]}`))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(res.DNS.Nameservers, []string{"10.9.9.9"}) {
		t.Errorf("DNS with one in the configuration = %+v", res.DNS)
	}
}

// whereabouts answers every CHECK with "not implemented"; a healthy pod on it
// must pass, while a real IPAM CHECK failure still fails.
func TestCheckToleratesIPAMWithoutCheck(t *testing.T) {
	p, r, _ := newTestPlugin(t, "10.100.1.5/24")
	args := testArgs("c1", "tenant-a", 100, "")
	if _, err := p.Add(args); err != nil {
		t.Fatal(err)
	}
	p.IPAM = fakeIPAM{r: r, ip: "10.100.1.5/24", checkErr: errors.New("CNI CHECK method is not implemented")}
	if err := p.Check(args); err != nil {
		t.Errorf("Check with an IPAM plugin without CHECK: %v", err)
	}
	p.IPAM = fakeIPAM{r: r, ip: "10.100.1.5/24", checkErr: errors.New("lease lost")}
	if err := p.Check(args); err == nil {
		t.Error("Check ignored a real IPAM failure")
	}
}

func TestAddWithoutBindingSkipsBind(t *testing.T) {
	p, r, _ := newTestPlugin(t, "10.100.1.5/24")
	if _, err := p.Add(testArgs("c1", "tenant-a", 100, "")); err != nil {
		t.Fatal(err)
	}
	for _, c := range r.calls {
		if strings.HasPrefix(c, "rpc vrf-bgp-bind") {
			t.Errorf("bound a VRF the configuration has no binding for: %v", r.calls)
		}
	}
}

func TestAddFailureUndoes(t *testing.T) {
	p, r, dir := newTestPlugin(t, "10.100.1.5/24")
	r.fail = "rpc device-attach"
	_, err := p.Add(testArgs("c1", "tenant-a", 100, ""))
	if err == nil || !strings.Contains(err.Error(), "injected") {
		t.Fatalf("Add = %v", err)
	}
	host, _ := vethNames("c1", "net1")
	tail := r.calls[len(r.calls)-5:]
	want := []string{
		"route-del " + host + " table=100 10.100.1.5",
		"rpc device-detach " + host,
		"rpc ac-remove tenant-a " + host,
		"veth-del " + host,
		"ipam-del host-local",
	}
	if !slices.Equal(tail, want) {
		t.Errorf("cleanup calls = %v, want %v", tail, want)
	}
	if _, ok, _ := (&Store{Dir: dir}).Get("c1", "net1"); ok {
		t.Error("record left after a cleaned-up ADD")
	}
}

func TestDelIsIdempotent(t *testing.T) {
	p, r, dir := newTestPlugin(t, "10.100.1.5/24")
	args := testArgs("c1", "tenant-a", 100, "")
	if _, err := p.Add(args); err != nil {
		t.Fatal(err)
	}
	host, _ := vethNames("c1", "net1")
	r.calls = nil
	if err := p.Del(args); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"route-del " + host + " table=100 10.100.1.5",
		"rpc device-detach " + host,
		"rpc ac-remove tenant-a " + host,
		"veth-del " + host,
		"ipam-del host-local",
	}
	if !slices.Equal(r.calls, want) {
		t.Errorf("DEL calls = %v, want %v", r.calls, want)
	}
	if _, ok, _ := (&Store{Dir: dir}).Get("c1", "net1"); ok {
		t.Error("record left after DEL")
	}

	// A second DEL (and a DEL without netns) has no record and finds no
	// veth: it releases the IPAM lease and asks vinberod once to forget
	// the veth.
	r.calls = nil
	args.Netns = ""
	if err := p.Del(args); err != nil {
		t.Fatal(err)
	}
	want = []string{
		"ipam-del host-local",
		"rpc device-detach " + host,
		"rpc ac-remove tenant-a " + host,
	}
	if !slices.Equal(r.calls, want) {
		t.Errorf("repeated DEL calls = %v, want %v", r.calls, want)
	}
	if err := p.Check(args); err == nil {
		t.Error("CHECK after DEL succeeded")
	}
}

func TestDelKeepsRecordOnError(t *testing.T) {
	p, r, dir := newTestPlugin(t, "10.100.1.5/24")
	args := testArgs("c1", "tenant-a", 100, "")
	if _, err := p.Add(args); err != nil {
		t.Fatal(err)
	}
	r.fail = "rpc ac-remove"
	if err := p.Del(args); err == nil {
		t.Fatal("DEL with an unreachable daemon succeeded")
	}
	// The veth and the lease stay until the AC is gone.
	for _, c := range r.calls {
		if strings.HasPrefix(c, "veth-del") || strings.HasPrefix(c, "ipam-del") {
			t.Errorf("%q ran although the AC could not be removed: %v", c, r.calls)
		}
	}
	if _, ok, _ := (&Store{Dir: dir}).Get("c1", "net1"); !ok {
		t.Error("record dropped although DEL failed; a retry could not find the route")
	}
	r.fail = ""
	r.calls = nil
	if err := p.Del(args); err != nil {
		t.Fatalf("retried DEL: %v", err)
	}
	if !slices.Contains(r.calls, "ipam-del host-local") {
		t.Errorf("retried DEL did not release the address: %v", r.calls)
	}
}

// Two VRFs may use the same subnet, and even the same address, on one node:
// each attachment keeps its own record, VRF table and host veth, and DEL of
// one leaves the other alone. Within one VRF the plugin leaves addresses to
// IPAM.
func TestOverlappingSubnetsAcrossVRFs(t *testing.T) {
	p, r, dir := newTestPlugin(t, "10.100.1.5/16")
	argsA := testArgs("ca", "tenant-a", 100, "")
	argsB := testArgs("cb", "tenant-b", 200, "")
	hostA, _ := vethNames("ca", "net1")
	hostB, _ := vethNames("cb", "net1")
	if _, err := p.Add(argsA); err != nil {
		t.Fatal(err)
	}
	r.calls = nil
	res, err := p.Add(argsB)
	if err != nil {
		t.Fatalf("ADD of the same address in another VRF: %v", err)
	}
	if res.IPs[0].Address.String() != "10.100.1.5/32" {
		t.Errorf("tenant-b address = %v", res.IPs[0].Address)
	}
	for _, want := range []string{
		"rpc vrf-create tenant-b 200",
		"enslave " + hostB + " tenant-b",
		"rpc ac-add tenant-b " + hostB,
		"route-add " + hostB + " table=200 10.100.1.5 lladdr=02:00:00:00:00:02",
	} {
		if !slices.Contains(r.calls, want) {
			t.Errorf("tenant-b ADD lacks %q: %v", want, r.calls)
		}
	}
	store := &Store{Dir: dir}
	for _, c := range []struct {
		id, vrf string
		table   uint32
		host    string
	}{{"ca", "tenant-a", 100, hostA}, {"cb", "tenant-b", 200, hostB}} {
		a, ok, err := store.Get(c.id, "net1")
		if err != nil || !ok {
			t.Fatalf("record %s: %v %v", c.id, ok, err)
		}
		if a.VRF != c.vrf || a.TableID != c.table || a.HostVeth != c.host || a.Address != netip.MustParsePrefix("10.100.1.5/16") {
			t.Errorf("record %s = %+v", c.id, a)
		}
	}

	// Within one VRF the plugin has no check of its own either: a second
	// pod of tenant-a in the same subnet is IPAM's business.
	p.IPAM = fakeIPAM{r: r, ip: "10.100.1.6/16"}
	if _, err := p.Add(testArgs("ca2", "tenant-a", 100, "")); err != nil {
		t.Fatalf("second pod in the same VRF: %v", err)
	}

	for _, args := range []*skel.CmdArgs{argsA, argsB} {
		if err := p.Check(args); err != nil {
			t.Errorf("CHECK %s: %v", args.ContainerID, err)
		}
	}

	// DEL of tenant-a's pod touches only its own table, veth and AC.
	r.calls = nil
	if err := p.Del(argsA); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"route-del " + hostA + " table=100 10.100.1.5",
		"rpc device-detach " + hostA,
		"rpc ac-remove tenant-a " + hostA,
		"veth-del " + hostA,
		"ipam-del host-local",
	}
	if !slices.Equal(r.calls, want) {
		t.Errorf("DEL tenant-a calls = %v, want %v", r.calls, want)
	}
	if _, ok, _ := store.Get("cb", "net1"); !ok {
		t.Fatal("DEL of tenant-a's pod dropped tenant-b's record")
	}
	if err := p.Check(argsB); err != nil {
		t.Errorf("CHECK tenant-b after tenant-a's DEL: %v", err)
	}
	r.calls = nil
	if err := p.Del(argsB); err != nil {
		t.Fatal(err)
	}
	want = []string{
		"route-del " + hostB + " table=200 10.100.1.5",
		"rpc device-detach " + hostB,
		"rpc ac-remove tenant-b " + hostB,
		"veth-del " + hostB,
		"ipam-del host-local",
	}
	if !slices.Equal(r.calls, want) {
		t.Errorf("DEL tenant-b calls = %v, want %v", r.calls, want)
	}
}

func TestAddAgainStartsOver(t *testing.T) {
	p, r, _ := newTestPlugin(t, "10.100.1.5/24")
	args := testArgs("c1", "tenant-a", 100, "")
	if _, err := p.Add(args); err != nil {
		t.Fatal(err)
	}
	r.calls = nil
	if _, err := p.Add(args); err != nil {
		t.Fatal(err)
	}
	if len(r.calls) < 6 || !strings.HasPrefix(r.calls[0], "route-del") || r.calls[4] != "ipam-del host-local" || r.calls[5] != "ipam-add host-local" {
		t.Errorf("second ADD did not undo the first: %v", r.calls)
	}
}

func TestPodAddress(t *testing.T) {
	mk := func(cidrs ...string) *current.Result {
		r := &current.Result{}
		for _, c := range cidrs {
			ip, ipn, _ := net.ParseCIDR(c)
			ipn.IP = ip
			r.IPs = append(r.IPs, &current.IPConfig{Address: *ipn})
		}
		return r
	}
	res := mk("10.1.2.3/16")
	_, extra, _ := net.ParseCIDR("172.16.0.0/16")
	_, same, _ := net.ParseCIDR("10.1.0.0/16")
	res.Routes = append(res.Routes, routeTo(*extra), routeTo(*same))
	addr, routes, err := podAddress(res)
	if err != nil {
		t.Fatal(err)
	}
	if addr != netip.MustParsePrefix("10.1.2.3/16") {
		t.Errorf("addr = %v", addr)
	}
	if !slices.Equal(routes, []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16"), netip.MustParsePrefix("172.16.0.0/16")}) {
		t.Errorf("routes = %v", routes)
	}
	_, def, _ := net.ParseCIDR("0.0.0.0/0")
	withDefault := mk("10.1.2.3/16")
	withDefault.Routes = []*types.Route{routeTo(*def)}
	for _, bad := range []*current.Result{mk(), mk("fd00::1/64"), mk("10.0.0.1/24", "10.0.0.2/24"), withDefault} {
		if _, _, err := podAddress(bad); err == nil {
			t.Errorf("podAddress(%v) accepted", bad.IPs)
		}
	}
}

func TestCheckBinding(t *testing.T) {
	want := Binding{VRF: "v", RD: "65000:1", Locator: "LOC1", Redistribute: []string{"static"}}
	ok := bindingProto("65000:1", "LOC1", "static")
	if err := checkBinding(ok, want); err != nil {
		t.Errorf("matching binding: %v", err)
	}
	withRTs := func(direction string) *v1.VrfBgpBinding {
		b := bindingProto("65000:1", "LOC1", "static")
		b.MaxPrefixes = 10
		b.Families = map[string]*v1.VrfBgpFamily{
			"vpnv4": {RouteTargets: []*v1.VrfBgpRouteTarget{{Rt: "65000:100", Direction: direction}}},
			"vpnv6": {RouteTargets: []*v1.VrfBgpRouteTarget{{Rt: "65000:999", Direction: "both"}}},
		}
		return b
	}
	wantRT := want
	wantRT.RTs = []RouteTarget{{Family: "vpnv4", RT: "65000:100"}}
	if err := checkBinding(withRTs("both"), wantRT); err != nil {
		t.Errorf("same route targets (empty direction means both): %v", err)
	}
	if err := checkBinding(withRTs("import"), wantRT); err == nil || !strings.Contains(err.Error(), "route targets") {
		t.Errorf("another direction: %v", err)
	}
	// vinberod answers 1.4464:1 as 70000:1.
	dotted := Binding{VRF: "v", RD: "1.4464:1", Locator: "LOC1", RTs: []RouteTarget{{Family: "vpnv4", RT: "1.4464:100"}}}
	decimal := bindingProto("70000:1", "LOC1", "static")
	decimal.Families = map[string]*v1.VrfBgpFamily{"vpnv4": {RouteTargets: []*v1.VrfBgpRouteTarget{{Rt: "70000:100", Direction: "both"}}}}
	if err := checkBinding(decimal, dotted); err != nil {
		t.Errorf("the same binding with a dotted 4-octet AS: %v", err)
	}
	other := wantRT
	other.RTs = []RouteTarget{{Family: "vpnv4", RT: "65000:200"}}
	if err := checkBinding(withRTs("both"), other); err == nil || !strings.Contains(err.Error(), "route targets") {
		t.Errorf("another route target: %v", err)
	}
	limited := wantRT
	limited.MaxPrefixes = 11
	if err := checkBinding(withRTs("both"), limited); err == nil || !strings.Contains(err.Error(), "maxPrefixes") {
		t.Errorf("another prefix limit: %v", err)
	}
	limited.MaxPrefixes = 10
	if err := checkBinding(withRTs("both"), limited); err != nil {
		t.Errorf("same prefix limit: %v", err)
	}

	for _, bad := range []struct {
		rd, loc, redist, want string
	}{
		{"65000:2", "LOC1", "static", "rd"},
		{"65000:1", "LOC2", "static", "locator"},
		{"65000:1", "LOC1", "connected", "redistribute"},
	} {
		err := checkBinding(bindingProto(bad.rd, bad.loc, bad.redist), want)
		if err == nil || !strings.Contains(err.Error(), bad.want) {
			t.Errorf("checkBinding(%v) = %v, want %q", bad, err, bad.want)
		}
	}
}

func TestVethNames(t *testing.T) {
	h1, t1 := vethNames("c1", "net1")
	h2, _ := vethNames("c1", "net2")
	if h1 == h2 || len(h1) > 15 || len(t1) > 15 || h1[2:] != t1[2:] {
		t.Errorf("names %q %q %q", h1, t1, h2)
	}
}

func routeTo(dst net.IPNet) *types.Route { return &types.Route{Dst: dst} }

func bindingProto(rd, locator, redistribute string) *v1.VrfBgpBinding {
	return &v1.VrfBgpBinding{VrfName: "v", Rd: rd, DefaultLocator: locator, Redistribute: []string{redistribute}}
}

// ADD turns TX checksum offload off on the pod end unless the network keeps
// it, in both modes, and CHECK asks for the same state.
func TestTxChecksumOffload(t *testing.T) {
	for _, tc := range []struct {
		name  string
		args  func(extra string) *skel.CmdArgs
		check string
	}{
		{"l3", func(extra string) *skel.CmdArgs { return testArgs("c1", "tenant-a", 100, extra) }, "check-pod net1 10.100.1.5"},
		{"l2", func(extra string) *skel.CmdArgs { return testArgsL2("c1", extra) }, "check-pod-l2 net1 10.200.1.5/24"},
	} {
		for _, keep := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/keep=%v", tc.name, keep), func(t *testing.T) {
				ip := "10.100.1.5/24"
				if tc.name == "l2" {
					ip = "10.200.1.5/24"
				}
				p, r, _ := newTestPlugin(t, ip)
				extra := ""
				if keep {
					extra = `,"txChecksumOffload":true`
				}
				args := tc.args(extra)
				if _, err := p.Add(args); err != nil {
					t.Fatal(err)
				}
				if err := p.Check(args); err != nil {
					t.Fatal(err)
				}
				off := slices.Contains(r.calls, "pod-txcsum-off /var/run/netns/c1 net1")
				if off == keep {
					t.Errorf("txChecksumOffload=%v: offload turned off = %v: %v", keep, off, r.calls)
				}
				wantCheck := fmt.Sprintf("%s txcsum-off=%v", tc.check, !keep)
				if !slices.Contains(r.calls, wantCheck) {
					t.Errorf("CHECK did not ask for %q: %v", wantCheck, r.calls)
				}
			})
		}
	}
}
