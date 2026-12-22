package cni

import (
	"context"
	"slices"
	"strings"
	"testing"

	current "github.com/containernetworking/cni/pkg/types/100"
)

// probeIPAM runs probe when IPAM ADD starts, as a kill at that moment would
// find the node.
type probeIPAM struct {
	fakeIPAM
	probe func()
}

func (f probeIPAM) Add(ctx context.Context, typ string, conf []byte) (*current.Result, error) {
	f.probe()
	return f.fakeIPAM.Add(ctx, typ, conf)
}

// ADD records the attachment, with its network configuration and CNI_ARGS,
// before IPAM ADD: a kill or a crash once IPAM handed out the address
// leaves what DEL and the sweep release it with.
func TestAddRecordsBeforeIPAM(t *testing.T) {
	p, r, dir := newTestPlugin(t, "10.100.1.5/24")
	args := testArgs("c1", "tenant-a", 100, "")
	args.Args = "K8S_POD_NAMESPACE=ns1;K8S_POD_NAME=pod-a"
	var seen Attachment
	var ok bool
	p.IPAM = probeIPAM{fakeIPAM{r: r, ip: "10.100.1.5/24"}, func() {
		seen, ok, _ = (&Store{Dir: dir}).Get("c1", "net1")
	}}
	if _, err := p.Add(args); err != nil {
		t.Fatal(err)
	}
	host, _ := vethNames("c1", "net1")
	if !ok || string(seen.Conf) != string(args.StdinData) || seen.CNIArgs != args.Args || seen.HostVeth != host || seen.Address.IsValid() {
		t.Errorf("record at IPAM ADD = %+v (found %v), want the configuration and CNI_ARGS without an address", seen, ok)
	}

	// A failed IPAM ADD leaves no record behind.
	r.fail = "ipam-add"
	if _, err := p.Add(testArgs("c2", "tenant-a", 100, "")); err == nil {
		t.Fatal("ADD succeeded with IPAM ADD failing")
	}
	if _, ok, _ := (&Store{Dir: dir}).Get("c2", "net1"); ok {
		t.Error("a failed IPAM ADD left its record")
	}
}

// What a kill during IPAM ADD leaves, a record without an address or a
// veth, is undone by the sweep without waiting for vinberod, in either
// mode: IPAM DEL with the recorded configuration and CNI_ARGS, then the
// record goes.
func TestSweepReleasesLeaseOfKilledADD(t *testing.T) {
	sweepEvery(t, 0)
	for _, tc := range []struct {
		name string
		rec  Attachment
		conf []byte
	}{
		{"l3", Attachment{VRF: "tenant-a", TableID: 100}, testArgs("killed", "tenant-a", 100, `,"mtu":1400`).StdinData},
		{"l2", Attachment{Mode: ModeL2, VRF: "tenant-l2", Bridge: "br-l2", BdID: 100}, testArgsL2("killed", "").StdinData},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, r, dir := newTestPlugin(t, "10.100.1.5/24")
			s := &Store{Dir: dir}
			host, _ := vethNames("killed", "net1")
			a := tc.rec
			a.ContainerID, a.IfName, a.HostVeth = "killed", "net1", host
			a.Conf, a.CNIArgs = tc.conf, "K8S_POD_NAMESPACE=ns1;K8S_POD_NAME=pod-killed"
			if err := s.Put(a); err != nil {
				t.Fatal(err)
			}
			r.down = true
			_, _ = p.Add(testArgs("new", "tenant-a", 100, ""))
			if _, ok, _ := s.Get("killed", "net1"); ok {
				t.Errorf("the sweep left the record of the killed ADD:\n%s", strings.Join(r.calls, "\n"))
			}
			if !slices.Contains(r.ipamDelConfs, string(tc.conf)) {
				t.Errorf("IPAM DEL read %v, want the recorded configuration", r.ipamDelConfs)
			}
			want := Owner{ContainerID: "killed", IfName: "net1", Args: "K8S_POD_NAMESPACE=ns1;K8S_POD_NAME=pod-killed"}
			if !slices.Contains(r.ipamDels, want) {
				t.Errorf("IPAM DEL owners = %+v, want %+v", r.ipamDels, want)
			}
		})
	}
}
