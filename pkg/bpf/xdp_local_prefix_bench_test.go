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
// packet to a non-local destination. The default route covers all local
// prefixes. The other route fits in the gap between two local subnets.
// The destination shares the local
// prefixes' first bits (10.0.1.1, 2001:db8:0:1::1), so the lookup
// walks as deep as it does for a near miss. Each run takes one packet
// (Repeat 1): the encapsulation changes the packet, which a repeat would run
// on again.
func BenchmarkXDPHeadendLocalPrefixes(b *testing.B) {
	src, _ := ParseIPv6("fc00::1")
	segs, _, _ := ParseSegments([]string{"fc00::200"})
	for _, fam := range []struct {
		name string
		v4   bool
	}{{"v4", true}, {"v6", false}} {
		for _, route := range []struct {
			name, v4, v6 string
		}{
			{"disjoint", "10.0.1.0/24", "2001:db8:0:1::/64"},
			{"default", "0.0.0.0/0", "::/0"},
		} {
			for _, n := range []int{0, 10, 1000, 10000} {
				b.Run(fmt.Sprintf("%s/%s/local=%d", fam.name, route.name, n), func(b *testing.B) {
					h := newXDPTestHelper(b)
					localPrefixBenchFill(b, h, n, fam.v4)
					var pkt []byte
					if fam.v4 {
						h.putHeadend(0, route.v4, src, segs, HeadendFlagYieldsLocal, 0)
						var err error
						if pkt, err = buildSimpleIPv4Packet(net.ParseIP("192.0.2.1").To4(), net.ParseIP("10.0.1.1").To4()); err != nil {
							b.Fatal(err)
						}
					} else {
						h.putHeadend(0, route.v6, src, segs, HeadendFlagYieldsLocal, 0)
						var err error
						if pkt, err = buildSimpleIPv6Packet(net.ParseIP("2001:db8:1::1"), net.ParseIP("2001:db8:0:1::1")); err != nil {
							b.Fatal(err)
						}
					}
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
}
