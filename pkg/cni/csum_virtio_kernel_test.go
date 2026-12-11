package cni

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"testing"
	"time"
	"unsafe"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const (
	tunFCsum         = 0x01 // TUN_F_CSUM
	vnetHdrLen       = 10   // struct virtio_net_hdr
	vnetFNeedsCsum   = 0x01 // VIRTIO_NET_HDR_F_NEEDS_CSUM
	csdpTapPeerV6    = "fd00:97::2"
	csdpTapNodeV6CID = "fd00:97::1/64"
)

// TestKernelEncapVirtioEgress sends the headend's output to a tap with a
// virtio-net header instead of a veth. The tap fills that header with the
// same kernel helper the virtio-net driver uses (virtio_net_hdr_from_skb),
// so what the test reads is what a hypervisor would get from a virtio-net
// NIC. With the pod's offload kept, the header asks the far end to finish
// the checksum at the inner transport header, and finishing it there gives
// a correct checksum. With the default, nothing is left to finish.
func TestKernelEncapVirtioEgress(t *testing.T) {
	for _, keep := range []bool{false, true} {
		t.Run(fmt.Sprintf("txChecksumOffload=%v", keep), func(t *testing.T) {
			env := newCsdpNode(t, keep)
			tap := openVnetTap(t, "csdp-tap")
			l := mustLink(t, nil, "csdp-tap")
			mustAddr(t, nil, l, csdpTapNodeV6CID)
			if err := netlink.LinkSetUp(l); err != nil {
				t.Fatal(err)
			}
			mustRoute(t, nil, &netlink.Route{LinkIndex: l.Attrs().Index, Dst: mustCIDR("fc00:2::/48"), Gw: net.ParseIP(csdpTapPeerV6)})
			mustNeigh(t, nil, l.Attrs().Index, csdpTapPeerV6, net.HardwareAddr{0x02, 0, 0, 0, 0x97, 2})

			const perTarget = 2
			for _, tg := range csdpTargets {
				env.sendUDPNoListener(t, tg.dst, perTarget)
			}
			want := perTarget * len(csdpTargets)
			frames := readVnetFrames(t, tap, want, 5*time.Second)
			if len(frames) != want {
				t.Fatalf("read %d encapsulated frames from the tap, want %d", len(frames), want)
			}
			counts := map[csdpKey]int{}
			for _, vf := range frames {
				if f, ok := checkVnetFrame(t, vf, keep); ok {
					counts[csdpKey{f.encap, f.family, f.proto}]++
				}
			}
			for _, tg := range csdpTargets {
				k := csdpKey{tg.encap, familyOf(tg.dst), "UDP"}
				if counts[k] != perTarget {
					t.Errorf("%v: read %d frames, want %d", k, counts[k], perTarget)
				}
			}
		})
	}
}

type vnetFrame struct {
	flags                 uint8
	csumStart, csumOffset uint16
	frame                 []byte
}

func checkVnetFrame(t *testing.T, vf vnetFrame, keep bool) (csdpFrame, bool) {
	t.Helper()
	f, ok := parseEncapFrame(vf.frame)
	if !ok {
		t.Errorf("unparsable frame of %d bytes", len(vf.frame))
		return f, false
	}
	needs := vf.flags&vnetFNeedsCsum != 0
	if !keep {
		if needs || !f.complete {
			t.Errorf("%s %s %s: needs_csum=%v complete=%v, want a finished checksum and nothing left to finish",
				f.encap, f.family, f.proto, needs, f.complete)
		}
		return f, true
	}
	if !needs || int(vf.csumStart) != f.l4Off {
		t.Errorf("%s %s %s: needs_csum=%v csum_start=%d, want the request at the inner L4 header (%d)",
			f.encap, f.family, f.proto, needs, vf.csumStart, f.l4Off)
		return f, true
	}
	// Finish it as the far end of a virtio-net NIC does: fold the sum from
	// csum_start to the end into the field at csum_start+csum_offset.
	b := append([]byte(nil), vf.frame...)
	field := int(vf.csumStart) + int(vf.csumOffset)
	sum := ^uint16(onesSum(b[vf.csumStart:], 0))
	if sum == 0 {
		sum = 0xffff
	}
	binary.BigEndian.PutUint16(b[field:], sum)
	if g, _ := parseEncapFrame(b); !g.complete {
		t.Errorf("%s %s %s: finishing at csum_start gave a wrong checksum", f.encap, f.family, f.proto)
	}
	return f, true
}

// sendUDPNoListener sends n datagrams to dst; nothing is behind the tap.
func (e *csdpEnv) sendUDPNoListener(t *testing.T, dst string, n int) {
	t.Helper()
	c, err := inNetns(e.podNS, func() (net.Conn, error) {
		return net.Dial("udp", net.JoinHostPort(dst, fmt.Sprint(csdpUDP)))
	})
	if err != nil {
		t.Fatalf("udp to %s: %v", dst, err)
	}
	defer func() { _ = c.Close() }()
	for range n {
		if _, err := c.Write(make([]byte, 64)); err != nil {
			t.Fatalf("udp to %s: %v", dst, err)
		}
	}
}

// openVnetTap makes a tap with a virtio-net header and checksum offload,
// which gives it NETIF_F_HW_CSUM as a virtio-net NIC has.
func openVnetTap(t *testing.T, name string) *os.File {
	t.Helper()
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Skipf("no /dev/net/tun: %v", err)
	}
	ifr, err := unix.NewIfreq(name)
	if err != nil {
		t.Fatal(err)
	}
	ifr.SetUint16(unix.IFF_TAP | unix.IFF_NO_PI | unix.IFF_VNET_HDR)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		_ = unix.Close(fd)
		t.Fatalf("TUNSETIFF: %v", err)
	}
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.TUNSETOFFLOAD, tunFCsum); errno != 0 {
		_ = unix.Close(fd)
		t.Fatalf("TUNSETOFFLOAD: %v", errno)
	}
	f := os.NewFile(uintptr(fd), name)
	t.Cleanup(func() { _ = f.Close() })
	return f
}

// readVnetFrames reads until want frames sent to the SIDs arrive or timeout
// elapses, draining any already-buffered frames on a deadline expiry.
func readVnetFrames(t *testing.T, f *os.File, want int, timeout time.Duration) []vnetFrame {
	t.Helper()
	var out []vnetFrame
	buf := make([]byte, 65536)
	_ = f.SetReadDeadline(time.Now().Add(timeout))
	for len(out) < want {
		n, err := f.Read(buf)
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return drainVnetFrames(t, f, out, want, buf)
		}
		if err != nil {
			t.Fatalf("read tap: %v", err)
		}
		if vf, ok := decodeVnetEncap(buf[:n]); ok {
			out = append(out, vf)
		}
	}
	return out
}

func drainVnetFrames(t *testing.T, f *os.File, out []vnetFrame, want int, buf []byte) []vnetFrame {
	t.Helper()
	_ = f.SetReadDeadline(time.Time{})
	rc, err := f.SyscallConn()
	if err != nil {
		return out
	}
	_ = rc.Control(func(fd uintptr) {
		for len(out) < want {
			n, err := unix.Read(int(fd), buf)
			if err != nil {
				if errors.Is(err, unix.EINTR) {
					continue
				}
				return
			}
			if vf, ok := decodeVnetEncap(buf[:n]); ok {
				out = append(out, vf)
			}
		}
	})
	return out
}

func decodeVnetEncap(raw []byte) (vnetFrame, bool) {
	if len(raw) < vnetHdrLen {
		return vnetFrame{}, false
	}
	vf := vnetFrame{
		flags:      raw[0],
		csumStart:  nativeUint16(raw[6:8]),
		csumOffset: nativeUint16(raw[8:10]),
		frame:      append([]byte(nil), raw[vnetHdrLen:]...),
	}
	if _, ok := parseEncapFrame(vf.frame); !ok {
		return vnetFrame{}, false
	}
	return vf, true
}

// nativeUint16 reads a virtio-net header field, which a tap writes in the
// host's byte order unless told otherwise.
func nativeUint16(b []byte) uint16 { return *(*uint16)(unsafe.Pointer(&b[0])) }
