package cni

import (
	"net/netip"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// The pod end starts with TX checksum offload on (the veth default).
// DisablePodTxChecksum turns it off in the pod's namespace, TSO goes with
// it, and CheckPod tells the two states apart.
func TestKernelDisablePodTxChecksum(t *testing.T) {
	podNS := withHostAndPodNetns(t)
	k := kernelNetops{}
	host, tmp := vethNames("c1", "net1")
	veth, err := k.CreateVeth(podNS, "net1", host, tmp, 1436)
	if err != nil {
		t.Fatalf("CreateVeth: %v", err)
	}
	pc := PodConfig{
		Netns: podNS, IfName: "net1", Address: netip.MustParseAddr("10.100.1.5"),
		Routes: []netip.Prefix{netip.MustParsePrefix("10.100.0.0/16")}, GwMAC: veth.HostMAC,
	}
	if err := k.ConfigurePod(pc); err != nil {
		t.Fatalf("ConfigurePod: %v", err)
	}
	if on, err := podTxChecksum(podNS, "net1"); err != nil || !on {
		t.Fatalf("tx checksum offload before = %v, %v; want on", on, err)
	}
	if err := k.CheckPod(pc); err != nil {
		t.Errorf("CheckPod without the offload check: %v", err)
	}
	pc.TxChecksumOff = true
	if err := k.CheckPod(pc); err == nil || !strings.Contains(err.Error(), "tx checksum offload on") {
		t.Errorf("CheckPod with offload on = %v, want an error", err)
	}

	if err := k.DisablePodTxChecksum(podNS, "net1"); err != nil {
		t.Fatalf("DisablePodTxChecksum: %v", err)
	}
	if on, err := podTxChecksum(podNS, "net1"); err != nil || on {
		t.Errorf("tx checksum offload after = %v, %v; want off", on, err)
	}
	if err := k.CheckPod(pc); err != nil {
		t.Errorf("CheckPod with offload off: %v", err)
	}
	fd, err := socketInNetns(podNS)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(fd) }()
	if tso, err := ethtoolTxCsum(fd, "net1", unix.ETHTOOL_GTSO, 0); err != nil || tso != 0 {
		t.Errorf("TSO after = %d, %v; want off", tso, err)
	}
	// The socket reaches only the pod namespace: the host end is not there.
	if on, err := ethtoolTxCsum(fd, host, unix.ETHTOOL_GTXCSUM, 0); err == nil {
		t.Errorf("host veth %s visible from the pod namespace (offload %d)", host, on)
	}
	if err := k.DisablePodTxChecksum(podNS, "nosuch0"); err == nil {
		t.Error("DisablePodTxChecksum on a missing interface succeeded")
	}
}
