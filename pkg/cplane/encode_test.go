package cplane

import (
	"net/netip"
	"strings"
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
)

// The mode indexes the headend PROG_ARRAY, so one with nothing behind it
// is an entry that looks installed and tail-calls into an empty slot: the
// packet goes on unencapsulated and nothing says why.
func TestHeadendModeMustHaveSomethingBehindIt(t *testing.T) {
	src := netip.MustParseAddr("fd00:1::1")
	entry := func(mode uint32) *v1.PluginHeadendEntry {
		return &v1.PluginHeadendEntry{
			TriggerPrefix: "10.0.0.0/24",
			Segments:      []string{"fd00:2::1"},
			Mode:          mode,
		}
	}

	// A behavior vinbero implements is fine, and so is a plugin slot.
	for _, mode := range []uint32{
		0, // the plugin-facing default
		uint32(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_RED),
		16, // the first headend plugin slot
		31, // the last
	} {
		if _, _, err := DecodeHeadendEntry(entry(mode), AFv4, src); err != nil {
			t.Errorf("mode %d was refused: %v", mode, err)
		}
	}

	// Neither a behavior nor a plugin slot.
	for _, mode := range []uint32{11, 15, 32, 200} {
		if _, _, err := DecodeHeadendEntry(entry(mode), AFv4, src); err == nil {
			t.Errorf("mode %d was accepted; nothing is dispatched from it", mode)
		}
	}
}

// A behavior counts for the family whose PROG_ARRAY has its program:
// H.Insert has none in headend_v4_progs, and the L2 behaviors and the
// other family's GTP behavior none in either L3 array.
func TestHeadendModeMustBelongToTheFamily(t *testing.T) {
	src := netip.MustParseAddr("fd00:1::1")
	for _, tc := range []struct {
		af     AddressFamily
		prefix string
		mode   v1.Srv6HeadendBehavior
		ok     bool
	}{
		{AFv4, "10.0.0.0/24", v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_INSERT, false},
		{AFv4, "10.0.0.0/24", v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_INSERT_RED, false},
		{AFv4, "10.0.0.0/24", v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2, false},
		{AFv4, "10.0.0.0/24", v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_M_GTP6_D, false},
		{AFv4, "10.0.0.0/24", v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_RED, true},
		{AFv6, "2001:db8::/32", v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_INSERT, true},
		{AFv6, "2001:db8::/32", v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2_RED, false},
		{AFv6, "2001:db8::/32", v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_M_GTP4_D, false},
	} {
		_, _, err := DecodeHeadendEntry(&v1.PluginHeadendEntry{
			TriggerPrefix: tc.prefix,
			Segments:      []string{"fd00:2::1"},
			Mode:          uint32(tc.mode),
		}, tc.af, src)
		if (err == nil) != tc.ok {
			t.Errorf("%s on %s: err = %v, want ok=%v", tc.mode, tc.prefix, err, tc.ok)
		}
	}
}

// H.M.GTP4.D and H.M.GTP6.D belong to their family but write
// Args.Mob.Session at an args_offset a plugin headend entry cannot set, so
// the entry would carry 0 and overwrite the last SID's locator: both are
// refused for that reason. The F-TEID modes stay accepted.
func TestHeadendModeNeedingArgsOffsetIsRefused(t *testing.T) {
	src := netip.MustParseAddr("fd00:1::1")
	for _, tc := range []struct {
		af     AddressFamily
		prefix string
		mode   v1.Srv6HeadendBehavior
		ok     bool
	}{
		{AFv4, "10.0.0.0/24", v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_M_GTP4_D, false},
		{AFv6, "2001:db8::/32", v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_M_GTP6_D, false},
		{AFv4, "10.0.0.0/24", v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_M_GTP4_D_TEID, true},
		{AFv6, "2001:db8::/32", v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_M_GTP6_D_TEID, true},
	} {
		_, _, err := DecodeHeadendEntry(&v1.PluginHeadendEntry{
			TriggerPrefix: tc.prefix,
			Segments:      []string{"fd00:2::1"},
			Mode:          uint32(tc.mode),
		}, tc.af, src)
		if tc.ok && err != nil {
			t.Errorf("%s: unexpected error %v", tc.mode, err)
		}
		if !tc.ok && (err == nil || !strings.Contains(err.Error(), "needs an args_offset")) {
			t.Errorf("%s: want the args_offset refusal, got %v", tc.mode, err)
		}
	}
}

// A segment or source that parses as IPv6 but names no SRv6 node, and an
// H.Insert list that leaves no room for the original destination in the
// SRH, are refused: the data plane would lose every packet of the entry.
func TestHeadendEntryAddressesMustBeUsable(t *testing.T) {
	ten := []string{"fd00::1", "fd00::2", "fd00::3", "fd00::4", "fd00::5", "fd00::6", "fd00::7", "fd00::8", "fd00::9", "fd00::a"}
	hInsert := uint32(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_INSERT)
	for _, tc := range []struct {
		name     string
		mode     uint32
		segments []string
		src      string
		ok       bool
	}{
		{"H.Encaps with 10 segments", 0, ten, "fd00::99", true},
		{"H.Insert with 9 segments", hInsert, ten[:9], "fd00::99", true},
		{"H.Insert with 10 segments", hInsert, ten, "fd00::99", false},
		{"unspecified segment", 0, []string{"::"}, "fd00::99", false},
		{"IPv4-mapped segment", 0, []string{"::ffff:192.0.2.1"}, "fd00::99", false},
		{"unspecified segment with a zone", 0, []string{"::%eth0"}, "fd00::99", false},
		{"loopback segment", 0, []string{"::1"}, "fd00::99", false},
		{"link-local segment", 0, []string{"fe80::1"}, "fd00::99", false},
		{"multicast segment", 0, []string{"ff02::1"}, "fd00::99", false},
		{"unspecified source", 0, ten[:1], "::", false},
		{"unspecified source with a zone", 0, ten[:1], "::%eth0", false},
		{"multicast source", 0, ten[:1], "ff02::1", false},
		{"IPv4-mapped source", 0, ten[:1], "::ffff:192.0.2.1", false},
		{"loopback source", 0, ten[:1], "::1", false},
		{"H.Insert keeps the packet's source", hInsert, ten[:1], "::1", true},
		{"H.Insert.Red keeps the packet's source", uint32(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_INSERT_RED), ten[:1], "::1", true},
		{"F-TEID takes the session's source", uint32(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_M_GTP6_D_TEID), ten[:1], "::1", true},
		{"H.Insert with an IPv4 source", hInsert, ten[:1], "192.0.2.1", false},
		// RFC 9800 Section 4.2: a later segment may be a packed REPLACE-C-SID
		// container, which can read as any address.
		{"container ::1 after the first", 0, []string{"fd00::1", "::1"}, "fd00::99", true},
		{"container ff01: after the first", 0, []string{"fd00::1", "ff01:8:7:6:5:4:3:2"}, "fd00::99", true},
		{"container ::ffff:x:y after the first", 0, []string{"fd00::1", "::ffff:0.3.0.2"}, "fd00::99", true},
		{"container as the first", 0, []string{"::1", "fd00::1"}, "fd00::99", false},
		{"unspecified after the first", 0, []string{"fd00::1", "::"}, "fd00::99", false},
		{"IPv4 after the first", 0, []string{"fd00::1", "192.0.2.1"}, "fd00::99", false},
	} {
		_, _, err := DecodeHeadendEntry(&v1.PluginHeadendEntry{
			TriggerPrefix: "2001:db8::/32", Segments: tc.segments, Mode: tc.mode, SrcAddr: tc.src,
		}, AFv6, netip.Addr{})
		if (err == nil) != tc.ok {
			t.Errorf("%s: err = %v, want ok=%v", tc.name, err, tc.ok)
		}
	}
}

// The headend maps are LPM tries: they store the masked network and report
// it back that way. A declaration spelled with host bits set has to become
// the same key the map will report, or the owner's next declaration does
// not recognize the entry it just wrote -- it prunes it, writes it again,
// and never releases the lease.
func TestTriggerPrefixIsMasked(t *testing.T) {
	prefix, _, err := DecodeHeadendEntry(&v1.PluginHeadendEntry{
		TriggerPrefix: "10.0.0.7/24",
		Segments:      []string{"fd00:2::1"},
	}, AFv4, netip.MustParseAddr("fd00:1::1"))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if prefix != "10.0.0.0/24" {
		t.Fatalf("trigger prefix = %q, want the masked network", prefix)
	}
}

// The transaction's kind picks the map, so a prefix of the other family is
// an entry that cannot be written. The reconcile prunes before it writes,
// so accepting it empties the owner's whole set in that family and then
// fails -- identically on every declaration, so nothing recovers it.
func TestTriggerPrefixMustMatchTheDeclaredFamily(t *testing.T) {
	src := netip.MustParseAddr("fd00:1::1")
	v6InV4 := &v1.PluginHeadendEntry{
		TriggerPrefix: "2001:db8::/32",
		Segments:      []string{"fd00:2::1"},
	}
	if _, _, err := DecodeHeadendEntry(v6InV4, AFv4, src); err == nil {
		t.Error("an IPv6 prefix was accepted into an IPv4 declaration")
	}
	v4InV6 := &v1.PluginHeadendEntry{
		TriggerPrefix: "10.0.0.0/24",
		Segments:      []string{"fd00:2::1"},
	}
	if _, _, err := DecodeHeadendEntry(v4InV6, AFv6, src); err == nil {
		t.Error("an IPv4 prefix was accepted into an IPv6 declaration")
	}
	// And each is fine in its own family.
	if _, _, err := DecodeHeadendEntry(v4InV6, AFv4, src); err != nil {
		t.Errorf("an IPv4 prefix was refused in an IPv4 declaration: %v", err)
	}
	if _, _, err := DecodeHeadendEntry(v6InV4, AFv6, src); err != nil {
		t.Errorf("an IPv6 prefix was refused in an IPv6 declaration: %v", err)
	}
}
