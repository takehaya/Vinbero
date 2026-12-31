package export

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
)

type segKind uint8

const (
	noSegment segKind = iota
	uncovered
	covered
)

func circuitFacts(s acState, k segKind, id esiID) acFacts {
	f := acFacts{state: s}
	if k != noSegment {
		f.segment, f.covered = id, k == covered
	}
	return f
}

// TestDecideRT2 states the output of decideRT2 for every combination of its
// inputs. Each combination matches exactly one row, so a changed row shows
// up here and nowhere else. A nil set matches any value.
func TestDecideRT2(t *testing.T) {
	at, last := esiID{0, 1}, esiID{0, 2}
	states := []acState{acNone, acUp, acDown, acGone, acMoved}
	kinds := []segKind{noSegment, uncovered, covered}
	fdb := []fdbRow{rowAbsent, rowRemote, rowLearned, rowStatic}
	bools := []bool{false, true}

	up, none, down := []acState{acUp}, []acState{acNone}, []acState{acDown}
	lost := []acState{acDown, acGone, acMoved}
	notUp := []acState{acNone, acDown, acGone, acMoved}
	elsewhere, here := []bool{false}, []bool{true}
	absent, learned, static := []fdbRow{rowAbsent}, []fdbRow{rowLearned}, []fdbRow{rowStatic}
	plain, onSegment := []segKind{noSegment}, []segKind{uncovered, covered}
	running, nowhere := []acState{acUp, acDown}, []acState{acNone, acGone, acMoved}

	withhold := func(m acMemory) rt2Decision { return rt2Decision{memory: m} }
	zero := func(m acMemory) rt2Decision { return rt2Decision{advertise: true, memory: m} }
	// Without A-D coverage, or for a pin, the ESI is zero and the host keeps
	// its sequence.
	noCover := func(m acMemory) rt2Decision { return rt2Decision{advertise: true, sequence: true, memory: m} }
	segment := func(id esiID, m acMemory) rt2Decision {
		return rt2Decision{advertise: true, esi: id, sequence: true, memory: m}
	}

	table := []struct {
		name     string
		off      bool // no automatic segment in the domain, nothing remembered
		row      []fdbRow
		here     []bool
		at       []acState
		atKind   []segKind
		last     []acState
		lastKind []segKind
		want     rt2Decision
		seen     int
	}{
		{name: "option off", off: true, want: zero(memoryKeep)},
		{name: "remote", row: []fdbRow{rowRemote}, want: withhold(memoryRelease)},

		{name: "absent, nothing remembered", row: absent, last: none, want: zero(memoryKeep)},
		{name: "absent, remembered up, opted out", row: absent, last: up, lastKind: plain, want: zero(memoryKeep)},
		{name: "absent, remembered up, no A-D", row: absent, last: up, lastKind: []segKind{uncovered}, want: noCover(memoryKeep)},
		{name: "absent, remembered up", row: absent, last: up, lastKind: []segKind{covered}, want: segment(last, memoryKeep)},
		{name: "absent, remembered lost", row: absent, last: lost, want: withhold(memoryKeep)},

		{name: "static here", row: static, here: here, last: up, lastKind: onSegment, want: noCover(memoryKeep)},
		{name: "static here, opted out", row: static, here: here, last: up, lastKind: plain, want: zero(memoryKeep)},
		{name: "static here, circuit down", row: static, here: here, last: down, want: withhold(memoryKeep)},
		{name: "static here, circuit gone", row: static, here: here, last: nowhere, want: zero(memoryRelease)},
		{name: "static elsewhere", row: static, here: elsewhere, want: zero(memoryRelease)},

		{name: "learned here, circuit lost", row: learned, here: here, last: notUp, want: withhold(memoryKeep)},
		{name: "learned here, opted out", row: learned, here: here, at: running, atKind: plain, last: up, lastKind: plain, want: zero(memoryKeep)},
		{name: "learned here", row: learned, here: here, at: up, atKind: []segKind{covered}, last: up, want: segment(at, memorySet)},
		{name: "learned here, no A-D", row: learned, here: here, at: up, atKind: []segKind{uncovered}, last: up, want: noCover(memorySet)},
		// The row and the memory name one circuit, so these cannot occur.
		{name: "learned here, one circuit with two segments", row: learned, here: here, at: running, atKind: plain, last: up, lastKind: onSegment, want: noCover(memoryKeep)},
		{name: "learned here, up and down", row: learned, here: here, at: down, atKind: onSegment, last: up, want: withhold(memorySet)},
		{name: "learned here, up and gone", row: learned, here: here, at: nowhere, last: up, lastKind: plain, want: zero(memoryKeep)},
		{name: "learned here, up and gone, on a segment", row: learned, here: here, at: nowhere, last: up, lastKind: onSegment, want: noCover(memoryKeep)},

		{name: "learned on no circuit of the domain", row: learned, here: elsewhere, at: nowhere, want: zero(memoryRelease)},
		{name: "learned elsewhere, no segment", row: learned, here: elsewhere, at: running, atKind: plain, want: zero(memoryRelease)},
		{name: "learned elsewhere, on a segment, circuit down", row: learned, here: elsewhere, at: down, atKind: onSegment, want: withhold(memorySet)},
		{name: "learned elsewhere, on a segment, no A-D", row: learned, here: elsewhere, at: up, atKind: []segKind{uncovered}, want: noCover(memorySet)},
		{name: "learned elsewhere, on a segment", row: learned, here: elsewhere, at: up, atKind: []segKind{covered}, want: segment(at, memorySet)},
	}
	combinations := 0
	check := func(f rt2Facts, atKind, lastKind segKind) {
		combinations++
		match := -1
		for i, r := range table {
			if r.off != (!f.auto && f.last.state == acNone) ||
				r.row != nil && !slices.Contains(r.row, f.row) ||
				r.here != nil && !slices.Contains(r.here, f.here) ||
				r.at != nil && !slices.Contains(r.at, f.at.state) ||
				r.atKind != nil && !slices.Contains(r.atKind, atKind) ||
				r.last != nil && !slices.Contains(r.last, f.last.state) ||
				r.lastKind != nil && !slices.Contains(r.lastKind, lastKind) {
				continue
			}
			if match >= 0 {
				t.Fatalf("%+v matches both %q and %q", f, table[match].name, r.name)
			}
			match = i
		}
		if match < 0 {
			t.Fatalf("no row for %+v", f)
		}
		table[match].seen++
		if got := decideRT2(f); got != table[match].want {
			t.Errorf("%s: %+v\n got %+v\nwant %+v", table[match].name, f, got, table[match].want)
		}
	}
	for _, auto := range bools {
		for _, row := range fdb {
			for _, h := range bools {
				for _, as := range states {
					for _, ak := range kinds {
						for _, ls := range states {
							for _, lk := range kinds {
								check(rt2Facts{auto: auto, row: row, here: h, at: circuitFacts(as, ak, at), last: circuitFacts(ls, lk, last)}, ak, lk)
							}
						}
					}
				}
			}
		}
	}
	for _, r := range table {
		if r.seen == 0 {
			t.Errorf("row %q matches nothing", r.name)
		}
	}
	if combinations != 2*4*2*15*15 {
		t.Errorf("checked %d combinations", combinations)
	}
}

// countingFDB counts reads of fdb_map rows.
type countingFDB struct {
	*fdbEntrySidOps
	reads int
}

func (c *countingFDB) GetFdb(bd uint16, mac net.HardwareAddr) (*bpf.FdbEntry, error) {
	c.reads++
	return c.fdbEntrySidOps.GetFdb(bd, mac)
}

// TestRT2Facts pins what decideRT2 is given for each situation of the FDB
// row, the circuits and the remembered circuit. The segment's circuit is
// 7.10. 7.20 and 9.10 are single-homed.
func TestRT2Facts(t *testing.T) {
	segment := acFacts{state: acUp, segment: adID, covered: true}
	static := func(oif uint32, vlan uint16) *bpf.FdbEntry {
		return &bpf.FdbEntry{Oif: oif, PeerIndex: vlan, IsStatic: 1}
	}
	dynamic := func(oif uint32, vlan uint16) *bpf.FdbEntry { return &bpf.FdbEntry{Oif: oif, PeerIndex: vlan} }
	detach := func(e *EVPNExporter) { e.CircuitChanged(7, 10, 0, esiID{}, false) }
	rebind := func(e *EVPNExporter) { e.CircuitChanged(7, 10, 101, adID, true) }
	down := func(e *EVPNExporter) { e.CircuitPortChanged(7, false) }
	second := func(e *EVPNExporter) { e.CircuitChanged(7, 20, 100, esiID{}, true) }
	untagged := []func(*EVPNExporter){func(e *EVPNExporter) { e.CircuitChanged(7, 0, 100, adID, true) }}
	optOut := func(e *EVPNExporter) {
		if err := e.EnableES(adID, adRD, testLocalPE); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name       string
		row        *bpf.FdbEntry
		remembered *bpf.HeadendL2Key
		setup      []func(*EVPNExporter)
		want       rt2Facts
		known      bool
	}{
		{"option off", dynamic(7, 10), nil, []func(*EVPNExporter){optOut}, rt2Facts{}, true},
		{"opted out, remembered", nil, &bpf.HeadendL2Key{Ifindex: 7, VlanId: 10}, []func(*EVPNExporter){optOut},
			rt2Facts{last: acFacts{state: acUp}}, true},
		{"learned", dynamic(7, 10), nil, nil, rt2Facts{auto: true, row: rowLearned, at: segment}, true},
		{"learned here", dynamic(7, 10), &bpf.HeadendL2Key{Ifindex: 7, VlanId: 10}, nil,
			rt2Facts{auto: true, row: rowLearned, at: segment, last: segment, here: true}, true},
		{"learned on another VLAN of the port", dynamic(7, 20), &bpf.HeadendL2Key{Ifindex: 7, VlanId: 10}, []func(*EVPNExporter){second},
			rt2Facts{auto: true, row: rowLearned, at: acFacts{state: acUp}, last: segment}, true},
		{"learned, circuit down", dynamic(7, 10), nil, []func(*EVPNExporter){down},
			rt2Facts{auto: true, row: rowLearned, at: acFacts{state: acDown, segment: adID}}, true},
		{"learned, circuit in another domain", dynamic(7, 10), nil, []func(*EVPNExporter){rebind, func(e *EVPNExporter) { e.CircuitChanged(8, 10, 100, adID, true) }},
			rt2Facts{auto: true, row: rowLearned, at: acFacts{state: acMoved}}, false},
		{"learned on a plain port", dynamic(6, 0), nil, nil, rt2Facts{auto: true, row: rowLearned, at: acFacts{state: acGone}}, false},
		{"learned on a port with two circuits", dynamic(7, 0), nil, []func(*EVPNExporter){func(e *EVPNExporter) { e.CircuitChanged(7, 0, 100, adID, true) }},
			rt2Facts{auto: true, row: rowLearned, at: acFacts{state: acUp}}, false},
		{"learned on the untagged circuit, another one on the port", dynamic(7, 0), &bpf.HeadendL2Key{Ifindex: 7}, untagged,
			rt2Facts{auto: true, row: rowLearned, at: segment, last: segment, here: true}, true},
		{"absent, another circuit on the port of the untagged one", nil, &bpf.HeadendL2Key{Ifindex: 7}, untagged,
			rt2Facts{auto: true, last: segment}, true},
		{"remote", &bpf.FdbEntry{IsRemote: 1, PeerIndex: 3}, &bpf.HeadendL2Key{Ifindex: 7, VlanId: 10}, nil,
			rt2Facts{auto: true, row: rowRemote, at: acFacts{state: acGone}, last: segment}, false},
		{"static here", static(7, 10), &bpf.HeadendL2Key{Ifindex: 7, VlanId: 10}, nil,
			rt2Facts{auto: true, row: rowStatic, at: segment, last: segment, here: true}, true},
		{"static on another VLAN of the port", static(7, 20), &bpf.HeadendL2Key{Ifindex: 7, VlanId: 10}, []func(*EVPNExporter){second},
			rt2Facts{auto: true, row: rowStatic, at: acFacts{state: acUp}, last: segment}, true},
		{"static names the port", static(7, 0), &bpf.HeadendL2Key{Ifindex: 7, VlanId: 10}, nil,
			rt2Facts{auto: true, row: rowStatic, at: acFacts{state: acGone}, last: segment, here: true}, true},
		{"static names the port, all down", static(7, 0), &bpf.HeadendL2Key{Ifindex: 7, VlanId: 10}, []func(*EVPNExporter){second, down},
			rt2Facts{auto: true, row: rowStatic, at: acFacts{state: acGone}, last: acFacts{state: acDown, segment: adID}, here: true}, true},
		{"static names the port, circuit removed", static(7, 0), &bpf.HeadendL2Key{Ifindex: 7, VlanId: 10}, []func(*EVPNExporter){second, detach},
			rt2Facts{row: rowStatic, at: acFacts{state: acGone}, last: acFacts{state: acGone}, here: true}, true},
		{"static names another port", static(6, 0), &bpf.HeadendL2Key{Ifindex: 7, VlanId: 10}, nil,
			rt2Facts{auto: true, row: rowStatic, at: acFacts{state: acGone}, last: segment}, true},
		{"static, nothing remembered", static(7, 0), nil, nil, rt2Facts{auto: true, row: rowStatic, at: acFacts{state: acGone}}, true},
		{"absent, up", nil, &bpf.HeadendL2Key{Ifindex: 7, VlanId: 10}, nil, rt2Facts{auto: true, last: segment}, true},
		{"absent, down", nil, &bpf.HeadendL2Key{Ifindex: 7, VlanId: 10}, []func(*EVPNExporter){down},
			rt2Facts{auto: true, last: acFacts{state: acDown, segment: adID}}, true},
		{"absent, removed", nil, &bpf.HeadendL2Key{Ifindex: 7, VlanId: 10}, []func(*EVPNExporter){detach}, rt2Facts{last: acFacts{state: acGone}}, false},
		{"absent, in another domain", nil, &bpf.HeadendL2Key{Ifindex: 7, VlanId: 10}, []func(*EVPNExporter){rebind}, rt2Facts{last: acFacts{state: acMoved}}, false},
		{"absent, nothing remembered", nil, nil, nil, rt2Facts{auto: true}, false},
		{"no port", dynamic(0, 0), &bpf.HeadendL2Key{Ifindex: 7, VlanId: 10}, nil, rt2Facts{auto: true, last: segment}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, _, _ := newADExporter(t)
			attachAD(t, e)
			e.CircuitChanged(7, 10, 100, adID, true)
			if err := e.EnableBD(evpnTestBinding(), 100, 10); err != nil {
				t.Fatal(err)
			}
			for _, f := range tc.setup {
				f(e)
			}
			ops := &countingFDB{fdbEntrySidOps: e.sidOps.(*fdbEntrySidOps)}
			e.sidOps = ops
			delete(ops.entries, adMAC.String())
			if tc.row != nil {
				ops.entries[adMAC.String()] = tc.row
			}
			st := e.bds[100]
			key := bgp.EVPNMACKey{RD: st.binding.RD, MAC: adMAC.String(), IPAddr: "192.0.2.9"}
			if tc.remembered != nil {
				st.learnedOn = map[bgp.EVPNMACKey]bpf.HeadendL2Key{key: *tc.remembered}
			}
			got, _, known := e.rt2FactsLocked(100, st, key)
			if got != tc.want || known != tc.known {
				t.Errorf("facts %+v (known %t)\nwant  %+v (known %t)", got, known, tc.want, tc.known)
			}
			if off := !tc.want.auto && tc.remembered == nil; off != (ops.reads == 0) {
				t.Errorf("%d FDB reads", ops.reads)
			}
		})
	}
}

// Without the A-D coverage of the domain, a remembered circuit supplies the
// sequence number and no segment.
func TestRT2FactsWithoutCoverage(t *testing.T) {
	e, a, _ := newADExporter(t)
	a.refused = true
	attachAD(t, e)
	e.CircuitChanged(7, 10, 100, adID, true)
	if err := e.EnableBD(evpnTestBinding(), 100, 10); err != nil {
		t.Fatal(err)
	}
	if got, known := e.acFactsLocked(100, bpf.HeadendL2Key{Ifindex: 7, VlanId: 10}); !known || got != (acFacts{state: acUp, segment: adID}) {
		t.Fatalf("facts %+v, known %t", got, known)
	}
}

// adHost is one PE with a segment on 7.10, IRB, and one host that was
// learned there as MAC and as MAC+IP.
type adHost struct {
	*EVPNExporter
	a       *adRecorder
	row     *bpf.FdbEntry
	entries map[string]*bpf.FdbEntry
	ip      netip.Addr
	mac, kv bgp.EVPNMACKey
}

func newADHost(t *testing.T, auto bool) *adHost {
	t.Helper()
	e, a, row := newADExporter(t)
	if auto {
		attachAD(t, e)
	}
	e.CircuitChanged(7, 10, 100, adID, true)
	e.SetBDIRB(100, &BDIRBExportConfig{Asymmetric: true})
	if err := e.EnableBD(evpnTestBinding(), 100, 10); err != nil {
		t.Fatal(err)
	}
	h := &adHost{EVPNExporter: e, a: a, row: row, entries: e.sidOps.(*fdbEntrySidOps).entries, ip: netip.MustParseAddr("192.0.2.9")}
	h.mac = bgp.EVPNMACKey{RD: e.bds[100].binding.RD, MAC: adMAC.String()}
	h.kv = h.mac
	h.kv.IPAddr = h.ip.String()
	return h
}

func (h *adHost) learn() {
	h.OnLocalMAC(100, adMAC, true)
	h.OnLocalNeigh(100, adMAC, h.ip, true)
}

func (h *adHost) want(t *testing.T, when string, id esiID) {
	t.Helper()
	st := h.bds[100]
	mac, okMAC := st.advertised[h.mac]
	host, okHost := st.advertisedHosts[h.kv]
	if !okMAC || !okHost || mac.esi != id || host.esi != id {
		t.Fatalf("%s: MAC %+v (%t), MAC+IP %+v (%t), want both with ESI %x: %v", when, mac, okMAC, host, okHost, id, h.a.events)
	}
}

// "fdb create" may pin a host on a port without a circuit of the domain, or
// with several. It sends no event, and the pin can be removed again while the
// SVI still knows the host.
func TestAutoESIStaticPinElsewhere(t *testing.T) {
	for _, tc := range []struct {
		name  string
		port  uint32
		setup func(*EVPNExporter)
	}{
		{"plain port", 99, func(*EVPNExporter) {}},
		{"port with two circuits", 8, func(e *EVPNExporter) {
			e.CircuitChanged(8, 10, 100, esiID{}, true)
			e.CircuitChanged(8, 20, 100, esiID{}, false)
		}},
		{"port whose circuits are down", 8, func(e *EVPNExporter) {
			e.CircuitChanged(8, 10, 100, esiID{}, false)
			e.CircuitChanged(8, 20, 100, esiID{}, false)
		}},
	} {
		pin := func(h *adHost) { h.row.IsStatic, h.row.Oif, h.row.PeerIndex = 1, tc.port, 0 }
		t.Run(tc.name+"/pinned first", func(t *testing.T) {
			h := newADHost(t, true)
			tc.setup(h.EVPNExporter)
			pin(h)
			h.learn()
			h.want(t, "pinned", esiID{})
		})
		t.Run(tc.name+"/option enabled later", func(t *testing.T) {
			h := newADHost(t, false)
			tc.setup(h.EVPNExporter)
			pin(h)
			h.learn()
			attachAD(t, h.EVPNExporter)
			h.want(t, "option on", esiID{})
			if len(h.a.withdrawn) != 0 {
				t.Fatalf("the option withdrew a pinned host: %v", h.a.events)
			}
		})
		t.Run(tc.name+"/learned first", func(t *testing.T) {
			h := newADHost(t, true)
			tc.setup(h.EVPNExporter)
			h.learn()
			h.want(t, "learned", adID)
			pin(h)
			h.WithdrawGoneMACs()
			h.want(t, "pinned", esiID{})
			if n := len(h.bds[100].learnedOn); n != 0 || len(h.a.withdrawn) != 0 {
				t.Fatalf("%d circuits remembered, events %v", n, h.a.events)
			}
			delete(h.entries, adMAC.String())
			h.OnLocalNeigh(100, adMAC, h.ip, true)
			if o := h.bds[100].advertisedHosts[h.kv]; o.esi != (esiID{}) {
				t.Fatalf("the removed pin brought back ESI %x", o.esi)
			}
		})
	}
}

// Without the option a host whose MAC turned remote stays until the FDB
// pass, and a full bridge domain gives its place to a queued host then.
func TestAutoESIOffLeavesRemoteHostToThePass(t *testing.T) {
	h := newADHost(t, false)
	b := evpnTestBinding()
	b.MaxPrefixes = 1
	if err := h.EnableBD(b, 100, 10); err != nil {
		t.Fatal(err)
	}
	other := net.HardwareAddr{2, 0, 0, 0, 0, 8}
	h.entries[other.String()] = &bpf.FdbEntry{Oif: 8}
	h.OnLocalNeigh(100, adMAC, h.ip, true)
	h.OnLocalNeigh(100, other, netip.MustParseAddr("192.0.2.8"), true)
	h.row.IsRemote = 1
	h.OnLocalNeigh(100, adMAC, h.ip, true)
	h.OnLocalMAC(100, adMAC, true)
	if len(h.a.withdrawn) != 0 || len(h.a.pushed) != 1 {
		t.Fatalf("an event acted on the remote row: %v", h.a.events)
	}
	h.WithdrawGoneMACs()
	if len(h.a.withdrawn) != 1 || len(h.a.pushed) != 2 {
		t.Fatalf("after the pass: %v", h.a.events)
	}
}

// Opt-out keeps the circuit of a host that was learned with the option on.
// Its loss still withdraws the host, although the row is gone.
func TestAutoESIOptOutKeepsCircuit(t *testing.T) {
	h := newADHost(t, true)
	h.learn()
	if err := h.EnableES(adID, adRD, testLocalPE); err != nil {
		t.Fatal(err)
	}
	h.want(t, "opted out", esiID{})
	delete(h.entries, adMAC.String())
	h.OnLocalNeigh(100, adMAC, h.ip, true)
	if o, ok := h.bds[100].advertisedHosts[h.kv]; !ok || o.esi != (esiID{}) {
		t.Fatalf("aged after opt-out: %+v (%t)", o, ok)
	}
	h.CircuitPortChanged(7, false)
	if _, ok := h.bds[100].advertisedHosts[h.kv]; ok {
		t.Fatal("still advertised on a lost circuit")
	}
}

// A pass takes back a host whose neighbour entry went while its withdrawal
// failed, and must not bring it back. After opt-out it still does while the
// domain remembers a circuit, here the one of the MAC.
func TestAutoESIRetriesNeighbourWithdrawal(t *testing.T) {
	for _, optOut := range []bool{false, true} {
		h := newADHost(t, true)
		h.learn()
		if optOut {
			if err := h.EnableES(adID, adRD, testLocalPE); err != nil {
				t.Fatal(err)
			}
		}
		h.a.withdrawErr = errors.New("busy")
		h.OnLocalNeigh(100, adMAC, h.ip, false)
		if _, ok := h.bds[100].advertisedHosts[h.kv]; !ok {
			t.Fatal("expected a failed withdrawal")
		}
		pushed := len(h.a.pushed)
		h.WithdrawGoneMACs()
		if len(h.bds[100].advertisedHosts) != 0 || len(h.a.pushed) != pushed || len(h.a.withdrawn) != 1 {
			t.Fatalf("opt-out %t: no retry: %v", optOut, h.a.events)
		}
	}
}

// Neither a MAC nor a host that left its table may be decided again by a
// pass: that would advertise it anew and remember a circuit without an owner.
func TestAutoESIPassSkipsForgottenKeys(t *testing.T) {
	h := newADHost(t, true)
	h.learn()
	h.a.stuckMAC = adMAC.String()
	h.OnLocalMAC(100, adMAC, false)
	h.OnLocalNeigh(100, adMAC, h.ip, false)
	h.a.pushErr = errors.New("busy")
	_ = h.EnableES(adID, adRD, testLocalPE)
	h.a.pushErr = nil
	pushed := len(h.a.pushed)
	h.WithdrawGoneMACs()
	if n := len(h.bds[100].learnedOn); n != 0 || len(h.a.pushed) != pushed {
		t.Fatalf("remembered %d circuits, pushed %v", n, h.a.pushed[pushed:])
	}
}

// A MAC+IP route carries the MAC's mobility sequence only while the host has
// a circuit on a segment with the option. The MAC-only route always does.
func TestAutoESISequence(t *testing.T) {
	h := newADHost(t, true)
	h.mobility = fakeMobility{adMAC.String(): 5}
	h.learn()
	want := func(when string, mac, host rt2Origin) {
		t.Helper()
		st := h.bds[100]
		if st.advertised[h.mac] != mac || st.advertisedHosts[h.kv] != host {
			t.Fatalf("%s: MAC %+v, MAC+IP %+v", when, st.advertised[h.mac], st.advertisedHosts[h.kv])
		}
	}
	want("on the segment", rt2Origin{esi: adID, seq: 5}, rt2Origin{esi: adID, seq: 5})
	h.row.IsStatic = 1
	h.WithdrawGoneMACs()
	want("pinned on the circuit", rt2Origin{seq: 5}, rt2Origin{seq: 5})
	h.row.Oif, h.row.PeerIndex = 99, 0
	h.WithdrawGoneMACs()
	want("pinned elsewhere", rt2Origin{seq: 5}, rt2Origin{})
}

// installedSeq reports the sequence GoBGP installs for a segment's RT2.
type installedSeq struct {
	*adRecorder
	seq uint32
}

func (s *installedSeq) PushSegmentMAC(r bgp.EVPNRoute) (uint32, error) {
	return s.seq, s.PushEVPNMac(context.Background(), r)
}

// An FDB pass that finds nothing new sends nothing, whatever sequence GoBGP
// installed for the last push.
func TestAutoESIPassIsQuiet(t *testing.T) {
	for _, tc := range []struct {
		name string
		pin  bpf.FdbEntry
	}{
		{"learned", bpf.FdbEntry{Oif: 7, PeerIndex: 10}},
		{"pinned on the circuit", bpf.FdbEntry{Oif: 7, PeerIndex: 10, IsStatic: 1}},
		{"pinned elsewhere", bpf.FdbEntry{Oif: 99, IsStatic: 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newADHost(t, true)
			h.mobility = fakeMobility{adMAC.String(): 5}
			h.evpn = &installedSeq{h.a, 5}
			h.learn()
			*h.row = tc.pin
			h.WithdrawGoneMACs()
			pushed := len(h.a.pushed)
			h.WithdrawGoneMACs()
			h.WithdrawGoneMACs()
			if len(h.a.pushed) != pushed || len(h.a.withdrawn) != 0 {
				t.Fatalf("a quiet pass sent %v", h.a.events)
			}
		})
	}
}

// With the option off a pass only withdraws. A sequence that changed waits
// for the event that announces it, as it did before the option existed.
func TestAutoESIOffPassOnlyWithdraws(t *testing.T) {
	h := newADHost(t, false)
	seqs := fakeMobility{adMAC.String(): 1}
	h.mobility = seqs
	h.learn()
	seqs[adMAC.String()] = 2
	pushed := len(h.a.pushed)
	h.WithdrawGoneMACs()
	if len(h.a.pushed) != pushed || len(h.a.withdrawn) != 0 {
		t.Fatalf("the pass sent %v", h.a.events)
	}
}

// The rewrite to ESI zero of a host pinned elsewhere is retried by the next
// pass, although its circuit is forgotten.
func TestAutoESIRetriesPinRewrite(t *testing.T) {
	h := newADHost(t, true)
	h.learn()
	h.row.IsStatic, h.row.Oif, h.row.PeerIndex = 1, 99, 0
	h.a.pushErr = errors.New("busy")
	h.WithdrawGoneMACs()
	h.want(t, "refused", adID)
	h.a.pushErr = nil
	h.WithdrawGoneMACs()
	h.want(t, "retried", esiID{})
}

// "fdb delete" and a new learn send the exporter nothing new to act on but
// the pass, which must return an unpinned host to its segment.
func TestAutoESIUnpinned(t *testing.T) {
	h := newADHost(t, true)
	h.learn()
	h.row.IsStatic = 1
	h.WithdrawGoneMACs()
	h.want(t, "pinned", esiID{})
	h.row.IsStatic = 0
	h.WithdrawGoneMACs()
	h.want(t, "unpinned", adID)
}

// The circuit remembered for a host was known when the host was learned. A
// second circuit on its port does not take the host off the segment while the
// row names that circuit. The MAC+IP route stays there through ageing too. The
// MAC-only route ends with its row, so a later learn on the port has nothing
// to tell the circuits apart and gets ESI zero.
func TestAutoESISecondCircuitOnPort(t *testing.T) {
	h := newADHost(t, true)
	h.CircuitChanged(7, 10, 0, esiID{}, false)
	h.CircuitChanged(7, 0, 100, adID, true)
	h.row.PeerIndex = 0
	h.learn()
	h.want(t, "learned", adID)
	pushed := len(h.a.pushed)
	h.CircuitChanged(7, 20, 100, esiID{}, true)
	h.learn()
	h.want(t, "second circuit", adID)
	if len(h.a.pushed) != pushed || len(h.a.withdrawn) != 0 {
		t.Fatalf("a second circuit moved the host: %v", h.a.events)
	}
	delete(h.entries, adMAC.String())
	h.WithdrawGoneMACs()
	h.OnLocalNeigh(100, adMAC, h.ip, true)
	st := h.bds[100]
	if _, ok := st.advertised[h.mac]; ok || st.advertisedHosts[h.kv].esi != adID || len(h.a.pushed) != pushed {
		t.Fatalf("aged: MAC %t, MAC+IP %+v, %v", ok, st.advertisedHosts[h.kv], h.a.events)
	}
	h.entries[adMAC.String()] = h.row
	h.learn()
	h.WithdrawGoneMACs()
	if mac, ok := st.advertised[h.mac]; !ok || mac.esi != (esiID{}) || st.advertisedHosts[h.kv].esi != adID || len(h.a.pushed) != pushed+1 {
		t.Fatalf("learned again: MAC %+v (%t), MAC+IP %+v, %v", mac, ok, st.advertisedHosts[h.kv], h.a.events)
	}
	h.CircuitPortChanged(7, false)
	if _, ok := h.bds[100].advertisedHosts[h.kv]; ok {
		t.Fatal("still advertised on a lost circuit")
	}
}

// A pin on the port of the last circuit is withheld while that circuit is
// down, and is an ordinary pin once the circuit is no longer in the domain.
func TestAutoESIPinAfterCircuitLoss(t *testing.T) {
	for _, vlan := range []uint16{0, 10} {
		for name, lose := range map[string]func(*EVPNExporter){
			"removed":        func(e *EVPNExporter) { e.CircuitChanged(7, 10, 0, esiID{}, false) },
			"another domain": func(e *EVPNExporter) { e.CircuitChanged(7, 10, 101, adID, true) },
		} {
			t.Run(fmt.Sprintf("%s/vlan %d", name, vlan), func(t *testing.T) {
				h := newADHost(t, true)
				h.learn()
				h.CircuitPortChanged(7, false)
				if n := h.bds[100].rt2Count(); n != 0 {
					t.Fatalf("%d routes on a lost circuit", n)
				}
				h.row.IsStatic, h.row.PeerIndex = 1, vlan
				h.learn()
				if n := h.bds[100].rt2Count(); n != 0 {
					t.Fatalf("pin on a circuit that is down: %d routes", n)
				}
				lose(h.EVPNExporter)
				h.learn()
				h.want(t, name, esiID{})
				if n := len(h.bds[100].learnedOn); n != 0 {
					t.Fatalf("%d circuits remembered", n)
				}
			})
		}
	}
}

// The warning says that a route went out with ESI zero, so a withheld one
// does not raise it.
func TestAutoESINoWarningWhenWithheld(t *testing.T) {
	h := newADHost(t, true)
	h.learn()
	delete(h.entries, adMAC.String())
	h.CircuitChanged(7, 10, 0, esiID{}, false)
	st := h.bds[100]
	if _, ok := st.advertisedHosts[h.kv]; ok || st.warnedAC {
		t.Fatalf("advertised %t, warned %t", ok, st.warnedAC)
	}
}
