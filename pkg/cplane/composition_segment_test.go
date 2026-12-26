package cplane

import (
	"testing"

	"github.com/takehaya/vinbero/pkg/bpf"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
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

// A tc-mode bridge domain can flood to a peer with all ten segments.
// The XDP headroom limit must not prevent the composition from applying.
func TestCompositionEVPNTenSegmentsWarns(t *testing.T) {
	p, maps := compositionOps(t)
	core, logs := observer.New(zap.WarnLevel)
	p.logger = zap.New(core)
	ten := []string{"fd00::1", "fd00::2", "fd00::3", "fd00::4", "fd00::5", "fd00::6", "fd00::7", "fd00::8", "fd00::9", "fd00::a"}
	m := evpnUpdateSet(1, ten...)
	v := m.EvpnForwards[0]
	v.Mac, v.Flood = "", true
	if err := putComposition(p, m); err != nil {
		t.Fatal(err)
	}
	if len(maps.peerEntries) != 1 {
		t.Fatalf("want one flood peer, got %v", maps.peerEntries)
	}
	for _, entry := range maps.peerEntries {
		if entry.NumSegments != 10 || entry.Flags&bpf.HeadendFlagFloodExclude != 0 {
			t.Fatalf("want all ten segments on a flood peer, got %+v", entry)
		}
	}
	m.DesiredRevision++
	if err := putComposition(p, m); err != nil {
		t.Fatal(err)
	}
	if logs.FilterField(zap.Int("limit", 9)).Len() != 1 {
		t.Errorf("want one warning about XDP headroom, got %v", logs.All())
	}
	m.DesiredRevision++
	v.Mac, v.Flood = "02:00:00:00:00:01", false
	if err := putComposition(p, m); err != nil {
		t.Fatal(err)
	}
	if logs.FilterField(zap.Bool("output_flood", false)).Len() != 1 {
		t.Errorf("want a warning identifying the unicast-only output, got %v", logs.All())
	}
	// Two outputs can share a peer. The warning identifies the first
	// output even when a later output enables flooding for that peer.
	flood := evpnUpdateSet(1, ten...).EvpnForwards[0]
	flood.Mac, flood.Flood = "", true
	m.EvpnForwards = append(m.EvpnForwards, flood)
	for _, firstFlood := range []bool{false, true} {
		logs.TakeAll()
		m.DesiredRevision++
		if err := putComposition(p, m); err != nil {
			t.Fatal(err)
		}
		if logs.FilterField(zap.Int("evpn_forward_index", 0)).FilterField(zap.Bool("output_flood", firstFlood)).Len() != 1 {
			t.Errorf("want a warning identifying the first output, got %v", logs.All())
		}
		m.EvpnForwards[0], m.EvpnForwards[1] = m.EvpnForwards[1], m.EvpnForwards[0]
	}
	m.DesiredRevision++
	m.EvpnForwards = m.EvpnForwards[:1]
	v.Segments = append(ten, "fd00::b")
	if err := putComposition(p, m); err == nil {
		t.Error("accepted 11 segments")
	}
}
