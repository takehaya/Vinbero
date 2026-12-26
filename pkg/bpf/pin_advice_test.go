package bpf

import (
	"errors"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
)

func TestIncompatiblePinErrorPointsToPlannedRebuild(t *testing.T) {
	const pinPath = "/sys/fs/bpf/site-a"
	err := incompatiblePinError(&ebpf.CollectionSpec{Maps: map[string]*ebpf.MapSpec{}}, pinPath, errors.New("boom"))
	for _, want := range []string{pinPath, "forwarding interruption", "docs/design/en/persistence.md#rebuilding-pinned-maps"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error does not say %q: %v", want, err)
		}
	}
	if strings.Contains(err.Error(), "remove the pin directory") {
		t.Errorf("unsafe shortcut in %v", err)
	}
}
