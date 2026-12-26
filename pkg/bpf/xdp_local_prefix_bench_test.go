package bpf

import (
	"bytes"
	"fmt"
	"net"
	"net/netip"
	"testing"
)

// localPrefixBenchFill writes n local prefixes of the global VRF: half
// even-numbered /24s in 10.0.0.0/8 or /64s in 2001:db8::/48 and half the node's
// addresses in them (.1/32, ::1/128).
func localPrefixBenchFill(b *testing.B, h *xdpTestHelper, n int, v4 bool) {
	b.Helper()
	for i := range n {
		k := (i / 2) * 2
		var p netip.Prefix
		switch {
		case v4 && i%2 == 0:
			p = netip.MustParsePrefix(fmt.Sprintf("10.%d.%d.0/24", k>>8, k&0xff))
		case v4:
			p = netip.MustParsePrefix(fmt.Sprintf("10.%d.%d.1/32", k>>8, k&0xff))
		case i%2 == 0:
			p = netip.MustParsePrefix(fmt.Sprintf("2001:db8:0:%x::/64", k))
		default:
			p = netip.MustParsePrefix(fmt.Sprintf("2001:db8:0:%x::1/128", k))
		}
		if err := h.mapOps.PutLocalPrefix(0, p); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkXDPHeadendLocalPrefixes is the whole program run for an H.Encaps
// packet whose destination a covering headend entry (0.0.0.0/0, ::/0) takes
// and no local prefix holds, with n local prefixes in the VRF: the cost of
// the local prefix lookup that misses. The destination shares the local
// prefixes' first bits (10.0.1.1, 2001:db8:0:1::1), so the lookup
// walks as deep as it does for a near miss. Each run takes one packet
// (Repeat 1): the encapsulation changes the packet, which a repeat would run
// on again.
func BenchmarkXDPHeadendLocalPrefixes(b *testing.B) {
	src, _ := ParseIPv6("fc00::1")
	segs, num, _ := ParseSegments([]string{"fc00::200"})
	for _, fam := range []struct {
		name string
		v4   bool
	}{{"v4", true}, {"v6", false}} {
		for _, n := range []int{0, 10, 1000, 10000} {
			b.Run(fmt.Sprintf("%s/local=%d", fam.name, n), func(b *testing.B) {
				h := newXDPTestHelper(b)
				var pkt []byte
				if fam.v4 {
					h.createHeadendEntry("0.0.0.0/0", src, [16]byte{}, segs, num, true)
					var err error
					if pkt, err = buildSimpleIPv4Packet(net.ParseIP("192.0.2.1").To4(), net.ParseIP("10.0.1.1").To4()); err != nil {
						b.Fatal(err)
					}
				} else {
					h.createHeadendEntry("::/0", src, [16]byte{}, segs, num, false)
					var err error
					if pkt, err = buildSimpleIPv6Packet(net.ParseIP("2001:db8:1::1"), net.ParseIP("2001:db8:0:1::1")); err != nil {
						b.Fatal(err)
					}
				}
				localPrefixBenchFill(b, h, n, fam.v4)
				ret, out := h.run(pkt)
				outer := ethHeaderLen + 24 // the outer destination
				if ret != XDP_PASS || len(out) < outer+16 || !bytes.Equal(out[outer:outer+16], segs[0][:]) {
					b.Fatalf("warmup: ret=%d, not encapsulated", ret)
				}
				var total float64
				b.ResetTimer()
				for range b.N {
					_, d, err := h.objs.VinberoMain.Benchmark(pkt, 1, nil)
					if err != nil {
						b.Fatal(err)
					}
					total += float64(d.Nanoseconds())
				}
				b.StopTimer()
				b.ReportMetric(total/float64(b.N), "ns/pkt")
			})
		}
	}
}
