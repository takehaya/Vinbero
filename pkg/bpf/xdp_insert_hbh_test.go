package bpf

import (
	"bytes"
	"testing"

	vinberov1 "github.com/takehaya/vinbero/api/vinbero/v1"
)

// H.Insert and H.Insert.Red hand a packet with a Hop-by-Hop Options header
// to the kernel unchanged. The SRH may not go in front of that header (RFC
// 8200 Sec.4.1), and behind it the SIDs of this data plane would not find
// it. The hop the program spent is given back, as the kernel spends it.
func TestXDPProgHeadendV6InsertPassesHopByHop(t *testing.T) {
	const dst = "2001:db8:2::1"
	for _, tc := range []struct {
		name string
		mode vinberov1.Srv6HeadendBehavior
		segs []string
		exts []extHdr
	}{
		{"H.Insert, 8-byte Hop-by-Hop", vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_INSERT,
			[]string{"fc00::200", "fc00::300"}, []extHdr{{ip6HopByHop, 8}}},
		{"H.Insert.Red, 24-byte Hop-by-Hop", vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_INSERT_RED,
			[]string{"fc00::100", "fc00::200", "fc00::300"}, []extHdr{{ip6HopByHop, 24}}},
		{"H.Insert, Hop-by-Hop and Destination Options", vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_INSERT,
			[]string{"fc00::200"}, []extHdr{{ip6HopByHop, 16}, {ip6DstOpts, 8}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newXDPTestHelper(t)
			src, _ := ParseIPv6("fc00::1")
			segments, n, err := ParseSegments(tc.segs)
			if err != nil {
				t.Fatal(err)
			}
			h.createHeadendEntryWithMode("2001:db8::/32", src, [16]byte{}, segments, n, false, tc.mode)

			in := buildICMPv6BehindExts(t, dst, icmp6EchoRequest, tc.exts...)
			ret, out := h.run(in)
			if ret != XDP_PASS {
				t.Fatalf("expected XDP_PASS, got %d", ret)
			}
			if !bytes.Equal(out[:len(in)], in) {
				t.Errorf("the packet changed:\n got % x\nwant % x", out[:len(in)], in)
			}
		})
	}
}
