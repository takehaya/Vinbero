package bpf

import (
	"errors"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
)

// A pin mismatch tells the operator to detach the links the earlier run left
// attached before removing the pin directory: with graceful_restart on, those
// links keep forwarding, and the pin directory holds them.
func TestIncompatiblePinErrorAdvisesDetachingTheLinks(t *testing.T) {
	const pinPath = "/sys/fs/bpf/vinbero"
	err := incompatiblePinError(&ebpf.CollectionSpec{Maps: map[string]*ebpf.MapSpec{}}, pinPath, errors.New("boom"))
	for _, want := range []string{"remove the pin directory", "start once with it off", pinPath + "/links"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error does not say %q: %v", want, err)
		}
	}
}
