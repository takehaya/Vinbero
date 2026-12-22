package cni

import "testing"

// The recorded CNI_ARGS are the ones IPAM DEL gets, also when the network
// configuration did not change since ADD.
func TestUndoReleasesWithRecordedCNIArgs(t *testing.T) {
	p, r, _ := newTestPlugin(t, "10.100.1.5/24")
	added := testArgs("c1", "tenant-a", 100, "")
	added.Args = "K8S_POD_NAMESPACE=ns1;K8S_POD_NAME=pod-a"
	for _, cmd := range []string{"DEL", "ADD"} {
		if _, err := p.Add(added); err != nil {
			t.Fatal(err)
		}
		again := testArgs("c1", "tenant-a", 100, "")
		r.ipamDels = nil
		var err error
		if cmd == "DEL" {
			err = p.Del(again)
		} else {
			_, err = p.Add(again)
		}
		if err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
		if len(r.ipamDels) != 1 || r.ipamDels[0].Args != added.Args {
			t.Errorf("%s: IPAM DEL owners = %+v, want CNI_ARGS %q", cmd, r.ipamDels, added.Args)
		}
		_ = p.Del(again)
	}
}
