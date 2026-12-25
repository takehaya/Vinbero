package vinbero

import (
	"fmt"
	"path/filepath"
	"slices"
	"testing"

	"github.com/takehaya/vinbero/pkg/netresource"
)

// Two attached interfaces swap names and one follow sees the result. Then
// one of them is deleted, and a detach names it as it was last called: the
// other, working one must stay attached, whichever attachment the follow
// took first, and the name of the deleted one answers for no attachment.
func TestSwapThenDeleteThenDetachKeepsTheOther(t *testing.T) {
	for _, tc := range []struct{ first, deleted int }{{10, 11}, {11, 11}, {10, 10}, {11, 10}} {
		t.Run(fmt.Sprintf("follow %d first, delete %d", tc.first, tc.deleted), func(t *testing.T) {
			ops := newFakeLinkOps("veth1", "veth2")
			v := newTestVinbero(t, ops, filepath.Join(t.TempDir(), "state.json"))
			if _, err := v.AttachDevice("veth1", "driver"); err != nil {
				t.Fatal(err)
			}
			if _, err := v.AttachDevice("veth2", "generic"); err != nil {
				t.Fatal(err)
			}
			ops.ifindexes["veth1"], ops.ifindexes["veth2"] = 11, 10

			v.devMu.Lock()
			f := newDeviceFollow(ops)
			if _, err := v.followLocked(v.byIfindex[tc.first], f); err != nil {
				v.devMu.Unlock()
				t.Fatal(err)
			}
			saved := v.saveFollowLocked(f)
			v.devMu.Unlock()
			saved()

			gone, kept, keptName := "veth1", 10, "veth2"
			if tc.deleted == 10 {
				gone, kept, keptName = "veth2", 11, "veth1"
			}
			delete(ops.ifindexes, gone)
			v.linkDeleted(tc.deleted)
			if idx, ok := v.AttachedIfindex(gone); ok {
				t.Errorf("AttachedIfindex(%s) = %d after its interface was deleted, want none", gone, idx)
			}
			if err := v.DetachDevice(gone); err != nil {
				t.Fatalf("DetachDevice(%s) = %v", gone, err)
			}
			if a, ok := v.byIfindex[kept]; !ok || a.Name != keptName || len(v.attached) != 1 {
				t.Fatalf("attachments = %v, want only ifindex %d as %s", v.attached, kept, keptName)
			}
			if ops.live() != 2 {
				t.Errorf("links %v, want the two of ifindex %d open", ops.open, kept)
			}
			mode := map[string]string{"veth1": "generic", "veth2": "driver"}[keptName]
			want := []netresource.ManagedDevice{{Name: keptName, Mode: mode}}
			if got := stateDevices(v); !slices.Equal(got, want) {
				t.Errorf("state devices = %v, want %v", got, want)
			}
		})
	}
}
