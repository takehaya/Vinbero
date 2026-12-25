package headend

import (
	"errors"
	"testing"

	"github.com/takehaya/vinbero/pkg/ownership"
)

// cappedMaps is a backend whose v4 map holds at most v4 entries.
type cappedMaps struct {
	*countedMaps
	v4 int
}

func (c *cappedMaps) HeadendV4Capacity() int { return c.v4 }
func (c *cappedMaps) HeadendV6Capacity() int { return 1024 }

// A set larger than its family's map is refused before anything is
// written, whatever the quota, through ApplySet and through ApplyDelta.
func TestASetLargerThanItsMapIsRefusedBeforeItIsWritten(t *testing.T) {
	maps := &cappedMaps{countedMaps: newCountedMaps(), v4: 3}
	r, _ := newRecordingReconciler(t, maps)
	var quota *ownership.QuotaError
	for _, q := range []int{4096, -1} {
		if _, err := r.ApplySet(ownerA, AFv4, declare(1, 2, 3, 4), q); !errors.As(err, &quota) || quota.Quota != 3 {
			t.Fatalf("quota %d: a set of 4 into a map of 3: %v", q, err)
		}
		if w := maps.takeWrites(); len(w) != 0 {
			t.Fatalf("quota %d: the refused set wrote %v", q, w)
		}
	}
	stamp := deltaStart(t, r, ownerA, declare(1, 2, 3))
	maps.takeWrites()
	var calls int
	if _, _, err := r.ApplyDelta(ownerA, stamp, []Change{put4("10.0.0.9/32", 9)}, -1, fullOf(nil, &calls)); !errors.As(err, &quota) {
		t.Fatalf("a delta past the map's capacity: %v", err)
	}
	if w := maps.takeWrites(); len(w) != 0 {
		t.Fatalf("the refused delta wrote %v", w)
	}
	if _, _, err := r.ApplyDelta(ownerA, stamp, []Change{drop4("10.0.0.1/32"), put4("10.0.0.9/32", 9)}, -1, fullOf(nil, &calls)); err != nil {
		t.Fatalf("a delta that stays within the map: %v", err)
	}
}
