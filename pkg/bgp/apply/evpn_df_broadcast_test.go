package apply

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
)

// Inject a copy at each PE's uplink, then count only the numbered inner
// broadcasts captured on the far ends of the two attachment circuits.
func TestDFLinkBroadcast(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root for a network namespace and BPF")
	}
	// GoBGP runs on multiple threads. Put the whole test process in a
	// fresh namespace, including when CI runs go test under sudo.
	const parentNS = "VINBERO_DF_BROADCAST_PARENT_NS"
	self, err := os.Readlink("/proc/thread-self/ns/net")
	dfCheck(t, err)
	if parent := os.Getenv(parentNS); parent == "" {
		exe, err := os.Executable()
		dfCheck(t, err)
		cmd := exec.CommandContext(t.Context(), exe, "-test.run=^TestDFLinkBroadcast$", "-test.v")
		cmd.Env = append(os.Environ(), parentNS+"="+self)
		cmd.SysProcAttr = &syscall.SysProcAttr{Unshareflags: syscall.CLONE_NEWNET}
		output, err := cmd.CombinedOutput()
		t.Logf("%s", output)
		dfCheck(t, err)
		return
	} else if parent == self {
		t.Fatal("broadcast test still in the parent network namespace")
	}
	lo, err := netlink.LinkByName("lo")
	dfCheck(t, err)
	dfCheck(t, netlink.LinkSetUp(lo))
	var ports [2]dfPorts
	var ops []*bpf.MapOperations
	for i := range ports {
		ports[i] = newDFPorts(t, i)
		ops = append(ops, ports[i].maps)
	}
	p := newDFMesh(t, 2, ops)
	waitDFMesh(t, p, "both attached", 1, 2)
	check := func(step, owner int) {
		t.Helper()
		for k := range 4 {
			frame := append([]byte{255, 255, 255, 255, 255, 255, 2, 0, 0, 0, 0, 9, 0x88, 0xb5}, bytes.Repeat([]byte{byte(10*step + k)}, 46)...)
			for i, port := range ports {
				e, err := port.maps.GetEsi(dfWireID(k))
				dfCheck(t, err)
				ac := &bpf.HeadendEntry{BdId: 100, Mode: uint8(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2), NumSegments: 1, SrcAddr: e.LocalPeSrcAddr}
				dfCheck(t, port.maps.CreateHeadendL2WithDF(uint32(port.ac.Attrs().Index), 0, ac, dfWireID(k), 100))
				port.send(t, frame)
				want := 0
				if i == owner {
					want = 1
				}
				if got := port.count(t, frame); got != want {
					t.Fatalf("step %d segment %d PE%d got %d, want %d", step, k, i+1, got, want)
				}
			}
		}
		t.Logf("step %d: all four broadcasts reached only PE%d, once each", step, owner+1)
	}
	check(1, 0)
	dfCheck(t, netlink.LinkSetDown(ports[0].ac))
	p[0].links(false)
	waitDFMesh(t, p, "PE1 lost", 2)
	check(2, 1)
	dfCheck(t, netlink.LinkSetUp(ports[0].ac))
	p[0].links(true)
	waitDFMesh(t, p, "PE1 restored", 1, 2)
	check(3, 0)
}

func dfCheck(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

type dfPorts struct {
	maps           *bpf.MapOperations
	ac, up, source netlink.Link
	tx, rx         int
}

func newDFPorts(t *testing.T, i int) dfPorts {
	t.Helper()
	obj, err := bpf.ReadCollection(nil, nil)
	dfCheck(t, err)
	t.Cleanup(func() { _ = obj.Close() })
	p := dfPorts{maps: bpf.NewMapOperations(obj)}
	lookup := func(name string) netlink.Link {
		dev, err := netlink.LinkByName(name)
		dfCheck(t, err)
		dfCheck(t, netlink.LinkSetUp(dev))
		return dev
	}
	add := func(dev netlink.Link) netlink.Link {
		dfCheck(t, netlink.LinkAdd(dev))
		t.Cleanup(func() { _ = netlink.LinkDel(dev) })
		return lookup(dev.Attrs().Name)
	}
	veth := func(side string) (netlink.Link, netlink.Link) {
		name := fmt.Sprintf("df%d%s", i, side)
		return add(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: name}, PeerName: name + "p"}), lookup(name + "p")
	}
	br := add(&netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: fmt.Sprintf("df%dbr", i)}})
	p.up, p.source = veth("up")
	var ce netlink.Link
	p.ac, ce = veth("ac")
	dfCheck(t, netlink.LinkSetMaster(p.ac, br))
	bi := uint32(br.Attrs().Index)
	dfCheck(t, p.maps.SetRedirectTCWord(bi/64, 1<<(bi%64)))
	dfCheck(t, p.maps.CreateSidFunction("fd00:1::10/128", &bpf.SidFunctionEntry{Action: uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT2M)}, bpf.NewSidAuxL2(100, bi), bpf.OwnerRPC))
	x, err := link.AttachXDP(link.XDPOptions{Program: obj.VinberoMain, Interface: p.up.Attrs().Index, Flags: link.XDPGenericMode})
	dfCheck(t, err)
	t.Cleanup(func() { _ = x.Close() })
	tc, err := link.AttachTCX(link.TCXOptions{Program: obj.VinberoTcIngress, Attach: ebpf.AttachTCXIngress, Interface: p.up.Attrs().Index})
	dfCheck(t, err)
	t.Cleanup(func() { _ = tc.Close() })
	socket := func(dev netlink.Link) int {
		proto := binary.NativeEndian.Uint16([]byte{0, unix.ETH_P_ALL})
		fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_NONBLOCK, int(proto))
		dfCheck(t, err)
		t.Cleanup(func() { _ = unix.Close(fd) })
		dfCheck(t, unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: proto, Ifindex: dev.Attrs().Index}))
		return fd
	}
	p.tx, p.rx = socket(p.source), socket(ce)
	return p
}

func (p dfPorts) send(t *testing.T, frame []byte) {
	pkt := make([]byte, 54)
	copy(pkt, p.up.Attrs().HardwareAddr)
	copy(pkt[6:], p.source.Attrs().HardwareAddr)
	pkt[12], pkt[13], pkt[14] = 0x86, 0xdd, 0x60
	binary.BigEndian.PutUint16(pkt[18:], uint16(len(frame)))
	pkt[20], pkt[21] = 143, 64
	copy(pkt[22:], net.ParseIP("2001:db8::9"))
	copy(pkt[38:], net.ParseIP("fd00:1::10"))
	dfCheck(t, unix.Sendto(p.tx, append(pkt, frame...), 0, &unix.SockaddrLinklayer{Ifindex: p.source.Attrs().Index, Halen: 6}))
}

func (p dfPorts) count(t *testing.T, frame []byte) int {
	buf := make([]byte, 1600)
	count := 0
	for end := time.Now().Add(100 * time.Millisecond); time.Now().Before(end); {
		n, _, err := unix.Recvfrom(p.rx, buf, 0)
		if errors.Is(err, unix.EAGAIN) {
			time.Sleep(time.Millisecond)
			continue
		}
		dfCheck(t, err)
		if bytes.Equal(buf[:n], frame) {
			count++
		}
	}
	return count
}
