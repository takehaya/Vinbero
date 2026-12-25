package cplane

import (
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
)

// A composition output's segment list follows the headend entry's rule:
// the first segment is the outer destination and must be a usable address,
// and a later one may be a packed REPLACE-C-SID container (RFC 9800
// Section 4.2), whose 128 bits can read as any address.
func TestOutputSegmentsTakeAPackedContainerAfterTheFirst(t *testing.T) {
	for _, tc := range []struct {
		name     string
		segments []string
		ok       bool
	}{
		{"addresses", []string{"fd00::1", "fd00::2"}, true},
		{"container ::1 after the first", []string{"fd00::1", "::1"}, true},
		{"container ff01: after the first", []string{"fd00::1", "ff01:8:7:6:5:4:3:2"}, true},
		{"container ::ffff:x:y after the first", []string{"fd00::1", "::ffff:0.3.0.2"}, true},
		{"container as the first", []string{"::1", "fd00::1"}, false},
		{"unspecified after the first", []string{"fd00::1", "::"}, false},
		{"IPv4 after the first", []string{"fd00::1", "192.0.2.1"}, false},
		{"zone after the first", []string{"fd00::1", "fd00::2%eth0"}, false},
	} {
		_, err := outputEntry(tc.segments, "fd00::99", 1)
		if (err == nil) != tc.ok {
			t.Errorf("%s: outputEntry = %v, want ok=%v", tc.name, err, tc.ok)
		}
		var serr error
		for i, s := range tc.segments {
			if _, serr = outputSegment(i, s); serr != nil {
				break
			}
		}
		if (serr == nil) != tc.ok {
			t.Errorf("%s: outputSegment = %v, want ok=%v", tc.name, serr, tc.ok)
		}
	}
}

// An EVPN forward output is a BD peer sent with H.Encaps.L2, which takes
// at most 9 segments (bpf.MaxHeadendSegments); an H.Encaps output takes 10.
func TestOutputEntrySegmentLimitByMode(t *testing.T) {
	ten := []string{"fd00::1", "fd00::2", "fd00::3", "fd00::4", "fd00::5", "fd00::6", "fd00::7", "fd00::8", "fd00::9", "fd00::a"}
	l2 := uint8(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2)
	l3 := uint8(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS)
	if _, err := outputEntry(ten[:9], "fd00::99", l2); err != nil {
		t.Errorf("H.Encaps.L2 with 9 segments: %v", err)
	}
	if _, err := outputEntry(ten, "fd00::99", l2); err == nil {
		t.Error("H.Encaps.L2 with 10 segments accepted")
	}
	if _, err := outputEntry(ten, "fd00::99", l3); err != nil {
		t.Errorf("H.Encaps with 10 segments: %v", err)
	}
}
