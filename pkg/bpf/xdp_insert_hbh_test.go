package bpf

import (
	"bytes"
	"testing"

	vinberov1 "github.com/takehaya/vinbero/api/vinbero/v1"
)

// Hop-by-Hop Options must not take a packet off the policy. The last
// policy SID pops the SRH so the options follow the IPv6 header again.
func TestXDPProgHeadendV6InsertHopByHopPSP(t *testing.T) {
	for _, tc := range []struct {
		name string
		mode vinberov1.Srv6HeadendBehavior
		segs []string
		exts []extHdr
	}{
		{"H.Insert", vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_INSERT,
			[]string{"fc00::200"}, []extHdr{{ip6HopByHop, 8}}},
		// With one segment H.Insert.Red falls back to H.Insert.
		{"H.Insert.Red", vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_INSERT_RED,
			[]string{"fc00::100", "fc00::200"}, []extHdr{{ip6HopByHop, 24}, {ip6DstOpts, 8}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newXDPTestHelper(t)
			src, _ := ParseIPv6("fc00::1")
			segments, n, err := ParseSegments(tc.segs)
			if err != nil {
				t.Fatal(err)
			}
			h.createHeadendEntryWithMode("2001:db8::/32", src, [16]byte{}, segments, n, false, tc.mode)
			in := buildICMPv6BehindExts(t, "2001:db8:2::1", icmp6EchoRequest, tc.exts...)
			ret, out := h.run(in)
			for i, sid := range tc.segs {
				const srh = ethHeaderLen + ipv6HeaderLen
				if ret != XDP_PASS || len(out) < srh+8 || out[ethHeaderLen+6] != 43 || out[srh] != ip6HopByHop {
					t.Fatalf("expected an SRH before Hop-by-Hop Options on the way to %s, action %d, packet % x", sid, ret, out)
				}
				if got := outPktDA(t, out).String(); got != sid {
					t.Fatalf("segment %d: destination %s, want %s", i, got, sid)
				}
				// Install only the next SID so each run handles one hop.
				if i == len(tc.segs)-1 {
					h.createSidFunctionWithFlavor(sid+"/128", actionEnd, flavorPSP)
				} else {
					h.createSidFunction(sid+"/128", actionEnd)
				}
				ret, out = h.run(out)
			}
			// Each XDP_PASS gives the hop back for the kernel to spend.
			if ret != XDP_PASS || !bytes.Equal(out, in) {
				t.Fatalf("End with PSP: action %d, packet\n got % x\nwant % x", ret, out, in)
			}
		})
	}
}
