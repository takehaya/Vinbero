package apply

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
)

func mupAnchorT1ST(rd, prefix, gnb string, teid uint32) bgp.RouteEvent {
	return bgp.RouteEvent{Family: bgp.FamilyMUPIPv4, MUP: &bgp.MUPRoute{
		Type: bgp.MUPRouteTypeT1ST, RD: rd, Prefix: prefix, Endpoint: gnb,
		TEID: teid, TEIDLen: 32, QFI: 9, SRv6SID: "fd00:2:2:b::",
	}}
}

func mupAnchorT2ST(rd, upf string, teid uint32, teidLen uint8) bgp.RouteEvent {
	return bgp.RouteEvent{Family: bgp.FamilyMUPIPv4, MUP: &bgp.MUPRoute{
		Type: bgp.MUPRouteTypeT2ST, RD: rd, Endpoint: upf, TEID: teid, TEIDLen: teidLen,
		SRv6SID: "fd00:3:3:c::",
	}}
}

// An uplink evaluates only the downlinks whose GTP4 source anchor it
// changes: one that arrives evaluates the downlinks of its RD it anchors, and
// one advertised again none. To see which downlinks were evaluated, the
// binding's source prefix is changed without telling the applier: a
// downlink evaluated after that is written with the new prefix.
func TestApplyMUP_T2STEvaluatesOnlyTheDownlinksItAnchors(t *testing.T) {
	const (
		rd = "65000:100"
		n  = 64
	)
	fh := newFakeHeadend()
	a := newMUPApplierWithGTP4Src(t, fh, rd, "fd00:aa::/64")
	ue := func(i int) string { return fmt.Sprintf("10.1.%d.1/32", i) }
	for i := range n {
		a.Apply(mupAnchorT1ST(rd, ue(i), "203.0.113.5", uint32(i+1)))
	}
	for i := range n - 1 {
		a.Apply(mupAnchorT2ST(rd, fmt.Sprintf("172.16.0.%d", i+1), uint32(i+1), 32))
	}
	bindMUPGTP4Src(t, a.vrfBindings, "vrf-mup", rd, "fd00:bb::/64")
	rewritten := func() []string {
		var got []string
		for i := range n {
			if e := fh.v4created[ue(i)]; e != nil && e.SrcAddr[3] == 0xbb {
				got = append(got, ue(i))
			}
		}
		return got
	}

	a.Apply(mupAnchorT2ST(rd, "172.16.0.1", 1, 32)) // advertised again
	if got := rewritten(); len(got) != 0 {
		t.Fatalf("an uplink advertised again rewrote downlinks %v, want none", got)
	}
	a.Apply(mupAnchorT2ST(rd, "172.16.1.1", n, 32)) // anchors the last downlink
	if got := rewritten(); len(got) != 1 || got[0] != ue(n-1) {
		t.Fatalf("a new uplink rewrote downlinks %v, want only %s", got, ue(n-1))
	}
	a.Apply(mupAnchorT2ST(rd, "172.16.2.1", 2, 32)) // covers downlink 1, but 172.16.0.2 stays first
	if got := rewritten(); len(got) != 1 {
		t.Fatalf("an uplink that anchors nothing new rewrote downlinks %v", got)
	}
}

// A more specific prefix can win without changing the embedded address.
// Change the binding silently so any unnecessary evaluation is observable.
func TestApplyMUP_T2STSameAnchorAcrossPrefixLengths(t *testing.T) {
	const rd, upf = "65000:100", "172.16.0.1"
	fh := newFakeHeadend()
	a := newMUPApplierWithGTP4Src(t, fh, rd, "fd00:aa::/64")
	a.Apply(mupAnchorT2ST(rd, upf, 0, 0))
	for _, ue := range []string{"10.1.0.1/32", "10.1.0.2/32"} {
		a.Apply(mupAnchorT1ST(rd, ue, "203.0.113.5", 1))
	}
	bindMUPGTP4Src(t, a.vrfBindings, "vrf-mup", rd, "fd00:bb::/64")
	ev := mupAnchorT2ST(rd, upf, 1, 32)
	a.Apply(ev)
	ev.LLGRStale = true
	a.Apply(ev)
	ev.IsWithdraw = true
	a.Apply(ev)
	for _, ue := range []string{"10.1.0.1/32", "10.1.0.2/32"} {
		if e := fh.v4created[ue]; e == nil || e.SrcAddr[3] != 0xaa {
			t.Errorf("downlink %s changed while its anchor stayed %s", ue, upf)
		}
	}
}

// mupAnchorReference is the anchor choice computed from scratch: the IPv4
// endpoint of the T2ST of the RD, not withdrawn, whose TEID prefix covers
// teid, the longest prefix first, then fresh before LLGR_STALE, then the
// lowest endpoint.
func mupAnchorReference(a *Applier, rd string, teid uint32) (netip.Addr, bool) {
	var best netip.Addr
	bestStale := false
	bestLen := -1
	for key, st := range a.mupT2ST {
		if key.rd != rd || key.teidLen > 32 || st.withdrawn {
			continue
		}
		ep, err := netip.ParseAddr(key.endpoint)
		if err != nil || !ep.Is4() || maskMUPTEID(teid, key.teidLen) != maskMUPTEID(key.teid, key.teidLen) {
			continue
		}
		if int(key.teidLen) > bestLen || (int(key.teidLen) == bestLen &&
			(st.llgrStale != bestStale && !st.llgrStale || st.llgrStale == bestStale && ep.Less(best))) {
			best, bestStale, bestLen = ep, st.llgrStale, int(key.teidLen)
		}
	}
	return best, bestLen >= 0
}

// The incremental anchor choice gives what a full recompute gives, and every
// written downlink carries the source a full evaluation would write, over a
// random sequence of uplinks and downlinks that arrive, change and go, from
// two route sources, LLGR_STALE or not, across two RDs (one with the GTP4
// source embed), with failed uplink removals and binding changes.
func TestMUPGTP4AnchorMatchesFullRecompute(t *testing.T) {
	for seed := range uint64(40) {
		t.Run(fmt.Sprint(seed), func(t *testing.T) { checkMUPAnchorRandom(t, seed) })
	}
}

func checkMUPAnchorRandom(t *testing.T, seed uint64) {
	rng := rand.New(rand.NewPCG(seed, 0x6d7570))
	rds := []string{"65000:100", "65000:200"}
	const embedRD = "65000:100"
	fh := newFakeHeadend()
	a := newMUPApplierWithGTP4Src(t, fh, embedRD, "fd00:aa::/64")
	plain, err := a.encapSource()
	if err != nil {
		t.Fatal(err)
	}
	embedOn := true
	lens := []uint8{0, 4, 8, 30, 31, 32, 32, 32}
	teid := func() uint32 { return uint32(rng.IntN(8)) << 28 >> uint(rng.IntN(3)) }
	srcs := []bgp.PathSource{{}, {Peer: netip.MustParseAddr("192.0.2.2")}}
	for step := range 400 {
		rd := rds[rng.IntN(len(rds))]
		ev := bgp.RouteEvent{}
		switch op := rng.IntN(10); {
		case op < 4:
			gnb := "203.0.113.5"
			if rng.IntN(5) == 0 {
				gnb = "2001:db8::5"
			}
			ev = mupAnchorT1ST(rd, fmt.Sprintf("10.2.%d.1/32", rng.IntN(12)), gnb, teid())
			if rng.IntN(6) == 0 {
				ev.MUP.Source = "198.51.100.7" // the downlink's own anchor
			}
			ev.IsWithdraw = rng.IntN(5) == 0
		case op < 9:
			ev = mupAnchorT2ST(rd, fmt.Sprintf("172.16.0.%d", 1+rng.IntN(4)), teid(), lens[rng.IntN(len(lens))])
			if rng.IntN(8) == 0 {
				ev.MUP.Endpoint = "2001:db8:1::1" // no anchor
			}
			ev.IsWithdraw = rng.IntN(3) == 0
			if ev.IsWithdraw && rng.IntN(4) == 0 {
				fh.mupUplinkDelErr = errors.New("transient")
			}
		default:
			// The binding of embedRD loses or regains its prefix.
			embedOn = !embedOn
			pfx := "fd00:aa::/64"
			if !embedOn {
				pfx = ""
			}
			bindGTP4SrcOrNone(t, a, embedRD, pfx)
			a.ReconcileMUPGTP4SrcForRD(embedRD)
		}
		if ev.MUP != nil {
			ev.Source = srcs[rng.IntN(len(srcs))]
			ev.LLGRStale = !ev.IsWithdraw && rng.IntN(4) == 0
			a.Apply(ev)
			fh.mupUplinkDelErr = nil
		}
		if rng.IntN(10) == 0 {
			if err := a.ReconcileTracked(); err != nil {
				t.Fatalf("step %d: ReconcileTracked: %v", step, err)
			}
		}
		checkMUPAnchors(t, a, step, embedRD, embedOn, plain)
	}
}

func bindGTP4SrcOrNone(t *testing.T, a *Applier, rd, prefix string) {
	t.Helper()
	if prefix != "" {
		bindMUPGTP4Src(t, a.vrfBindings, "vrf-mup", rd, prefix)
		return
	}
	b, _ := a.vrfBindings.Get("vrf-mup")
	b.MupGTP4SourcePrefix = netip.Prefix{}
	if err := a.vrfBindings.Bind(b); err != nil {
		t.Fatalf("Bind: %v", err)
	}
}

func checkMUPAnchors(t *testing.T, a *Applier, step int, embedRD string, embedOn bool, plain [16]byte) {
	t.Helper()
	a.mupMu.Lock()
	defer a.mupMu.Unlock()
	for _, rd := range []string{"65000:100", "65000:200"} {
		for teid := uint32(0); teid < 16; teid++ {
			v := teid << 28
			got, gotOK := a.mupT2STAnchor(rd, v)
			want, wantOK := mupAnchorReference(a, rd, v)
			if got != want || gotOK != wantOK {
				t.Fatalf("step %d: anchor(%s, %#x) = %v %v, full recompute %v %v", step, rd, v, got, gotOK, want, wantOK)
			}
		}
	}
	pfx := netip.MustParsePrefix("fd00:aa::/64")
	for key, st := range a.mupT1ST {
		if st.installedSID == "" {
			continue
		}
		r := &st.route
		want := plain
		ep := netip.MustParseAddr(r.Endpoint)
		if ep.Is4() && key.rd == embedRD && embedOn {
			anchor, ok := mupT1STSourceV4(r)
			if !ok {
				anchor, ok = mupAnchorReference(a, key.rd, r.TEID)
			}
			if ok {
				want = embedV4AfterPrefix(pfx, anchor)
			}
		}
		if st.installedSrc != want {
			t.Fatalf("step %d: downlink %v (teid %#x) written with source %v, full evaluation gives %v",
				step, key, r.TEID, netip.AddrFrom16(st.installedSrc), netip.AddrFrom16(want))
		}
	}
}
