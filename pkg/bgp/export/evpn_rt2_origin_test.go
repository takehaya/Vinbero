package export

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
)

// TestDecideRT2 states the output of decideRT2 for every combination of its
// inputs. Each combination matches exactly one row, so a changed row shows
// up here and nowhere else. A nil set matches any value.
func TestDecideRT2(t *testing.T) {
	id := esiID{0, 1}
	withhold := rt2Decision{}
	zero := rt2Decision{advertise: true}
	no, yes := []bool{false}, []bool{true}
	here := []fdbRow{rowAbsent, rowTied, rowLearned, rowStatic}

	table := []struct {
		name    string
		row     []fdbRow
		at      []attachment
		covered []bool
		want    rt2Decision
		seen    int
	}{
		{name: "remote", row: []fdbRow{rowRemote}, want: withhold},
		{name: "on no segment", row: here, at: []attachment{atPlain}, want: zero},
		// Only an absent row leaves the circuit unknown.
		{name: "unknown", row: here, at: []attachment{atUnknown}, want: rt2Decision{advertise: true, yield: true}},
		{name: "on a segment", row: here, at: []attachment{atUp}, covered: yes, want: rt2Decision{advertise: true, esi: id, segment: true}},
		{name: "on a segment, no A-D", row: here, at: []attachment{atUp}, covered: no, want: rt2Decision{advertise: true, segment: true}},
		{name: "perhaps on a segment", row: here, at: []attachment{atMaybe}, want: zero},
		{name: "circuit down", row: here, at: []attachment{atDown}, want: withhold},
		{name: "circuit left the domain", row: here, at: []attachment{atLost}, want: withhold},
	}
	combinations := 0
	check := func(f rt2Facts) {
		combinations++
		match := -1
		for i, r := range table {
			if r.row != nil && !slices.Contains(r.row, f.row) ||
				r.at != nil && !slices.Contains(r.at, f.at) ||
				r.covered != nil && !slices.Contains(r.covered, f.covered) {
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
	for _, row := range []fdbRow{rowAbsent, rowRemote, rowTied, rowLearned, rowStatic} {
		for _, at := range []attachment{atPlain, atUnknown, atUp, atMaybe, atDown, atLost} {
			for _, covered := range []bool{false, true} {
				check(rt2Facts{row: row, at: at, segment: id, covered: covered})
			}
		}
	}
	for _, r := range table {
		if r.seen == 0 {
			t.Errorf("row %q matches nothing", r.name)
		}
	}
	if combinations != 5*6*2 {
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
// row, the circuits and the last circuit. The segment's circuit is 7.10.
func TestRT2Facts(t *testing.T) {
	static := func(oif uint32, vlan uint16) *bpf.FdbEntry {
		return &bpf.FdbEntry{Oif: oif, PeerIndex: vlan, IsStatic: 1}
	}
	learned := func(oif uint32, vlan uint16) *bpf.FdbEntry { return &bpf.FdbEntry{Oif: oif, PeerIndex: vlan} }
	circ := func(oif uint32, vlan, bd uint16, id esiID) func(*EVPNExporter) {
		return func(e *EVPNExporter) { e.CircuitChanged(oif, vlan, bd, id, true) }
	}
	detach := func(oif uint32, vlan uint16) func(*EVPNExporter) {
		return func(e *EVPNExporter) { e.CircuitChanged(oif, vlan, 0, esiID{}, false) }
	}
	down := func(e *EVPNExporter) { e.CircuitPortChanged(7, false) }
	optOut := func(e *EVPNExporter) {
		if err := e.EnableES(adID, adRD, testLocalPE); err != nil {
			t.Fatal(err)
		}
	}
	type steps = []func(*EVPNExporter)
	on := func(oif uint32, vlan uint16) *lastCircuit {
		return &lastCircuit{at: bpf.HeadendL2Key{Ifindex: oif, VlanId: vlan}}
	}
	gone := func(oif uint32, vlan uint16) *lastCircuit {
		return &lastCircuit{at: bpf.HeadendL2Key{Ifindex: oif, VlanId: vlan}, rowGone: true}
	}
	other := esiID{0, 7}
	up := rt2Facts{at: atUp, segment: adID, covered: true}
	with := func(row fdbRow, f rt2Facts) rt2Facts { f.row = row; return f }
	at := func(a attachment) rt2Facts { return rt2Facts{at: a} }

	for _, tc := range []struct {
		name  string
		row   *bpf.FdbEntry
		last  *lastCircuit
		setup steps
		want  rt2Facts
		clear bool
	}{
		{"unknown", nil, nil, nil, at(atUnknown), false},
		{"unknown, circuit down", nil, nil, steps{down}, at(atUnknown), false},
		{"unknown, circuit removed", nil, nil, steps{detach(7, 10)}, at(atUnknown), false},
		{"unknown, opted out", nil, nil, steps{optOut}, at(atPlain), false},
		{"remote, unknown", &bpf.FdbEntry{IsRemote: 1}, nil, nil, with(rowRemote, at(atPlain)), false},
		{"remote", &bpf.FdbEntry{IsRemote: 1, PeerIndex: 3}, on(7, 10), nil, with(rowRemote, up), true},

		{"learned", learned(7, 10), nil, nil, with(rowLearned, up), true},
		{"learned, circuit down", learned(7, 10), nil, steps{down}, with(rowLearned, at(atDown)), true},
		{"learned, opted out before", learned(7, 10), nil, steps{optOut}, with(rowLearned, at(atPlain)), true},
		{"learned, opted out since", learned(7, 10), on(7, 10), steps{optOut}, with(rowLearned, at(atMaybe)), true},
		{"learned, opted out since, down", learned(7, 10), on(7, 10), steps{optOut, down}, with(rowLearned, at(atDown)), true},
		{"learned on another VLAN of the port", learned(7, 20), on(7, 10), steps{circ(7, 20, 100, esiID{})}, with(rowLearned, at(atPlain)), true},
		{"learned on a VLAN, only the port remembered", learned(7, 20), on(7, 0), steps{circ(7, 20, 100, esiID{})}, with(rowLearned, at(atPlain)), true},
		{"learned on a plain port", learned(6, 0), on(7, 10), nil, with(rowLearned, at(atPlain)), false},
		{"learned, circuit removed", learned(7, 10), on(7, 10), steps{detach(7, 10)}, with(rowLearned, at(atLost)), false},
		{"learned on a VLAN without a circuit, last on another one", learned(7, 20), on(7, 10), nil, with(rowLearned, at(atPlain)), false},
		{"learned, circuit in another domain", learned(7, 10), on(7, 10), steps{circ(7, 10, 101, adID)}, with(rowLearned, at(atLost)), false},
		{"learned on a removed circuit, last on another port", learned(7, 10), on(8, 10), steps{detach(7, 10)}, with(rowLearned, at(atPlain)), false},
		{"learned on a removed circuit, never on a segment", learned(7, 10), nil, steps{detach(7, 10)}, with(rowLearned, at(atPlain)), false},
		{"learned on a removed circuit, only the port remembered", learned(7, 20), on(7, 0), nil, with(rowLearned, at(atLost)), false},

		{"local row without a port", learned(0, 0), nil, nil, with(rowLearned, at(atPlain)), false},
		{"local row without a port, last on the segment", learned(0, 0), on(7, 10), nil, with(rowLearned, up), true},
		{"port only, one circuit", learned(7, 0), nil, nil, with(rowLearned, up), true},
		{"port only, all circuits on the segment", learned(7, 0), nil, steps{circ(7, 0, 100, adID), circ(7, 20, 100, adID)}, with(rowLearned, up), true},
		{"port only, another circuit on no segment", learned(7, 0), nil, steps{circ(7, 0, 100, adID), circ(7, 20, 100, esiID{})},
			with(rowLearned, at(atMaybe)), false},
		{"port only, last on the segment", learned(7, 0), on(7, 0), steps{circ(7, 0, 100, adID), circ(7, 20, 100, esiID{})},
			with(rowLearned, at(atMaybe)), false},
		{"port only, another circuit on another segment", learned(7, 0), nil, steps{circ(7, 20, 100, other)}, with(rowLearned, at(atMaybe)), false},
		{"port only, another circuit in another domain", learned(7, 0), nil, steps{circ(7, 0, 101, esiID{})}, with(rowLearned, up), true},
		{"port only, no circuit on a segment", learned(8, 0), nil, steps{circ(8, 10, 100, esiID{}), circ(8, 20, 100, esiID{})}, with(rowLearned, at(atPlain)), true},
		{"port only, segments without the option", learned(8, 0), nil, steps{circ(8, 10, 100, esiID{}), circ(8, 20, 100, other)}, with(rowLearned, at(atPlain)), false},
		{"port only, all circuits down", learned(7, 0), nil, steps{circ(7, 20, 100, adID), down}, with(rowLearned, at(atDown)), true},
		{"learned, circuit removed, row gone since", learned(7, 0), gone(7, 0), steps{circ(7, 0, 100, adID), detach(7, 0), detach(7, 10)}, with(rowLearned, at(atPlain)), false},
		{"learned on a circuit removed since, row gone before", learned(7, 10), gone(7, 10), steps{detach(7, 10)}, with(rowLearned, at(atLost)), false},
		{"learned on a circuit removed since, port only before", learned(7, 10), gone(7, 0), steps{detach(7, 10)}, with(rowLearned, at(atLost)), false},
		{"learned on a circuit removed since, another one before", learned(7, 20), gone(7, 10), steps{detach(7, 10)}, with(rowLearned, at(atPlain)), false},
		{"learned, opted out, row gone since", learned(7, 10), gone(7, 10), steps{optOut}, with(rowLearned, at(atPlain)), true},
		{"absent, circuit removed, row gone since", nil, gone(7, 10), steps{detach(7, 10)}, at(atLost), false},
		{"port only, learned after its circuit was removed", learned(7, 0), on(7, 10), steps{detach(7, 10)}, with(rowLearned, at(atPlain)), false},
		{"port only, circuits differ, down", learned(7, 0), nil, steps{circ(7, 20, 100, esiID{}), down}, with(rowLearned, at(atDown)), false},

		{"static", static(7, 10), nil, nil, with(rowStatic, up), true},
		{"static, port only", static(7, 0), on(7, 10), nil, with(rowStatic, up), true},
		{"static, port only, another circuit on no segment", static(7, 0), on(7, 10), steps{circ(7, 20, 100, esiID{})}, with(rowStatic, at(atMaybe)), false},
		{"static, circuit down", static(7, 10), on(7, 10), steps{down}, with(rowStatic, at(atDown)), true},
		{"static, circuit removed", static(7, 0), on(7, 10), steps{detach(7, 10)}, with(rowStatic, at(atPlain)), false},
		{"static, opted out since, down", static(7, 10), on(7, 10), steps{optOut, down}, with(rowStatic, at(atPlain)), true},
		{"static on another port", static(6, 0), on(7, 10), nil, with(rowStatic, at(atPlain)), false},

		{"absent", nil, on(7, 10), nil, up, true},
		{"absent, opted out", nil, on(7, 10), steps{optOut}, at(atMaybe), true},
		{"absent, circuit down", nil, on(7, 10), steps{down}, at(atDown), true},
		{"absent, circuit removed", nil, on(7, 10), steps{detach(7, 10)}, at(atLost), false},
		{"absent, circuit in another domain", nil, on(7, 10), steps{circ(7, 10, 101, adID)}, at(atLost), false},
		{"absent, port remembered, another circuit on no segment", nil, on(7, 0), steps{circ(7, 20, 100, esiID{})}, at(atMaybe), false},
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
			if tc.last != nil {
				st.onSegment[adMAC.String()] = *tc.last
			}
			got, _, clear := e.rt2FactsLocked(100, st, adMAC.String())
			if got != tc.want || clear != tc.clear {
				t.Errorf("facts %+v (clear %t)\nwant  %+v (clear %t)", got, clear, tc.want, tc.clear)
			}
			if ops.reads != 1 {
				t.Errorf("%d FDB reads", ops.reads)
			}
		})
	}
}

// A row the map operations return without an entry is no row.
func TestRT2FactsNilRow(t *testing.T) {
	e, _, _ := newADExporter(t)
	e.sidOps.(*fdbEntrySidOps).entries[adMAC.String()] = nil
	if row, at := e.fdbRowLocked(100, e.bds[100], adMAC.String()); row != rowAbsent || at != (bpf.HeadendL2Key{}) {
		t.Fatalf("row %d on %+v", row, at)
	}
}

// Without the A-D coverage of the domain, the segment supplies the sequence
// number and no ESI.
func TestRT2FactsWithoutCoverage(t *testing.T) {
	e, a, _ := newADExporter(t)
	a.refused = true
	attachAD(t, e)
	e.CircuitChanged(7, 10, 100, adID, true)
	if err := e.EnableBD(evpnTestBinding(), 100, 10); err != nil {
		t.Fatal(err)
	}
	want := rt2Facts{row: rowLearned, at: atUp, segment: adID}
	if got, _, clear := e.rt2FactsLocked(100, e.bds[100], adMAC.String()); !clear || got != want {
		t.Fatalf("facts %+v, clear %t", got, clear)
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
			if len(h.a.withdrawn) != 0 {
				t.Fatalf("the pin withdrew the host: %v", h.a.events)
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

// Opt-out keeps the circuit of a host that was seen with the option on. Its
// loss still withdraws the host, although the row is gone, until the host is
// seen elsewhere.
func TestAutoESIOptOutKeepsCircuit(t *testing.T) {
	h := newADHost(t, true)
	h.learn()
	if err := h.EnableES(adID, adRD, testLocalPE); err != nil {
		t.Fatal(err)
	}
	h.want(t, "opted out", esiID{})
	delete(h.entries, adMAC.String())
	h.OnLocalNeigh(100, adMAC, h.ip, true)
	st := h.bds[100]
	if o, ok := st.advertisedHosts[h.kv]; !ok || o.esi != (esiID{}) {
		t.Fatalf("aged after opt-out: %+v (%t)", o, ok)
	}
	h.CircuitPortChanged(7, false)
	if _, ok := st.advertisedHosts[h.kv]; ok {
		t.Fatal("still advertised on a lost circuit")
	}
	h.entries[adMAC.String()] = &bpf.FdbEntry{Oif: 8, PeerIndex: 10}
	h.OnLocalMAC(100, adMAC, true)
	h.want(t, "seen elsewhere", esiID{})
	if len(st.onSegment) != 0 || h.usesSegmentsLocked(100, st) {
		t.Fatalf("the domain still follows circuits: %+v", st.onSegment)
	}
}

// A pass takes back a host whose neighbour entry went while its withdrawal
// failed, and must not bring it back. After opt-out it still does while the
// domain remembers a circuit that was on a segment. In a domain with a segment
// it does for any host.
func TestAutoESIRetriesNeighbourWithdrawal(t *testing.T) {
	for _, when := range []string{"option on", "opted out", "host on no segment"} {
		h := newADHost(t, true)
		if when == "host on no segment" {
			h.row.Oif, h.row.PeerIndex = 8, 0
		}
		h.learn()
		if when == "opted out" {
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
			t.Fatalf("%s: no retry: %v", when, h.a.events)
		}
	}
}

// Neither a MAC nor a host that left its table may be decided again by a
// pass: that would advertise it anew.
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
	if len(h.a.pushed) != pushed {
		t.Fatalf("pushed %v", h.a.pushed[pushed:])
	}
	h.a.stuckMAC = ""
	h.WithdrawGoneMACs()
	h.none(t, "the segment's ESI stayed on a departed host")
}

// On a segment even a pin shares the MAC's sequence with its MAC+IP
// routes. Off the segment only learned takeovers do that.
func TestAutoESISequence(t *testing.T) {
	h := newADHost(t, true)
	seqs := fakeMobility{adMAC.String(): 4}
	h.mobility = seqs
	h.learn()
	want := func(when string, mac, host rt2Origin) {
		t.Helper()
		st := h.bds[100]
		if st.advertised[h.mac] != mac || st.advertisedHosts[h.kv] != host {
			t.Fatalf("%s: MAC %+v, MAC+IP %+v", when, st.advertised[h.mac], st.advertisedHosts[h.kv])
		}
	}
	want("on the segment", rt2Origin{esi: adID, seq: 4}, rt2Origin{esi: adID, seq: 4})
	seqs[adMAC.String()] = 5
	h.WithdrawGoneMACs()
	want("raised by a repair", rt2Origin{esi: adID, seq: 5}, rt2Origin{esi: adID, seq: 5})
	h.row.IsStatic = 1
	h.WithdrawGoneMACs()
	want("pinned on the circuit", rt2Origin{esi: adID, seq: 5}, rt2Origin{esi: adID, seq: 5})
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
	h.CircuitPortChanged(7, false)
	h.CircuitChanged(7, 10, 100, esiID{}, true)
	if len(h.a.pushed) != pushed || len(h.a.withdrawn) != 0 {
		t.Fatalf("a circuit change sent %v", h.a.events)
	}
	h.row.Oif = 6
	h.learn()
	if h.bds[100].warnedAC {
		t.Fatal("warned about a circuit that matters to no segment")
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

// "fdb create" may pin a host on its segment, by circuit or by port alone.
// The host stays on the segment, and so do its routes: ESI zero would be a
// move, for which the other PEs of the segment withdraw theirs. The pin is
// withheld while the circuit is down.
func TestAutoESIPinOnSegment(t *testing.T) {
	for _, vlan := range []uint16{0, 10} {
		h := newADHost(t, true)
		h.learn()
		pushed := len(h.a.pushed)
		h.row.IsStatic, h.row.PeerIndex = 1, vlan
		h.WithdrawGoneMACs()
		h.want(t, "pinned", adID)
		h.row.IsStatic, h.row.PeerIndex = 0, 10
		h.WithdrawGoneMACs()
		h.want(t, "unpinned", adID)
		if len(h.a.pushed) != pushed || len(h.a.withdrawn) != 0 {
			t.Fatalf("vlan %d: the pin sent %v", vlan, h.a.events)
		}
		h.row.IsStatic, h.row.PeerIndex = 1, vlan
		h.CircuitPortChanged(7, false)
		if n := h.bds[100].rt2Count(); n != 0 {
			t.Fatalf("vlan %d: %d routes on a circuit that is down", vlan, n)
		}
		h.CircuitPortChanged(7, true)
		h.want(t, "up again", adID)
	}
}

// A pin sends no event. The pass finds it also for a host that is held back,
// whose neighbour is all this PE has.
func TestAutoESIPinOfWithheldHost(t *testing.T) {
	h := newADHost(t, true)
	h.learn()
	delete(h.entries, adMAC.String())
	h.OnLocalMAC(100, adMAC, false)
	h.CircuitPortChanged(7, false)
	h.none(t, "circuit down")
	st := h.bds[100]
	h.entries[adMAC.String()] = &bpf.FdbEntry{Oif: 99, IsStatic: 1}
	h.WithdrawGoneMACs()
	if o, ok := st.advertisedHosts[h.kv]; !ok || o != (rt2Origin{}) {
		t.Fatalf("pinned: %+v (%t)", o, ok)
	}
	h.OnLocalNeigh(100, adMAC, h.ip, false)
	if len(st.unsettled) != 0 || st.rt2Count() != 0 || st.warnedAC {
		t.Fatalf("withheld %v, %d routes, warned %t", st.unsettled, st.rt2Count(), st.warnedAC)
	}
}

// "fdb delete" and "fdb create" send no event, and a neighbour is reported
// between them. As without the option, the MAC-only route survives the gap.
func TestAutoESIPinAfterUnseenGap(t *testing.T) {
	for _, tc := range []struct {
		name  string
		auto  bool
		setup func(*adHost)
	}{
		{"option off", false, func(h *adHost) { h.row.Oif, h.row.PeerIndex = 8, 0 }},
		{"unknown circuit", true, func(h *adHost) { h.row.Oif, h.row.PeerIndex = 8, 0 }},
		{"circuit removed", true, func(h *adHost) { h.CircuitChanged(7, 10, 0, esiID{}, false) }},
	} {
		h := newADHost(t, tc.auto)
		h.learn()
		tc.setup(h)
		h.OnLocalMAC(100, adMAC, true)
		delete(h.entries, adMAC.String())
		h.OnLocalNeigh(100, adMAC, h.ip, true)
		h.OnLocalNeigh(100, adMAC, h.ip, true)
		h.entries[adMAC.String()] = &bpf.FdbEntry{Oif: 99, IsStatic: 1}
		h.WithdrawGoneMACs()
		if _, ok := h.bds[100].advertised[h.mac]; !ok {
			t.Fatalf("%s: %v", tc.name, h.a.events)
		}
	}
}

// A new IRB configuration reaches a host whose withdrawal failed and that is
// up again by then, although its ESI and sequence are the same.
func TestAutoESIForcedPushOnChange(t *testing.T) {
	h := newADHost(t, true)
	h.CircuitChanged(8, 10, 100, adID, true)
	h.learn()
	h.a.stuckMAC = adMAC.String()
	h.CircuitPortChanged(7, false)
	h.want(t, "withdrawal failed", adID)
	h.a.stuckMAC, h.row.Oif = "", 8
	pushed := len(h.a.pushed)
	h.SetBDIRB(100, &BDIRBExportConfig{Asymmetric: true, RouterMAC: "02:00:00:00:00:01"})
	if len(h.a.pushed) != pushed+1 {
		t.Fatalf("pushed %+v", h.a.pushed[pushed:])
	}
}

// A host held back that leaves is forgotten by the next pass.
func TestAutoESIWithheldHostLeaves(t *testing.T) {
	h := newADHost(t, true)
	h.learn()
	delete(h.entries, adMAC.String())
	h.OnLocalMAC(100, adMAC, false)
	h.CircuitPortChanged(7, false)
	if n := len(h.bds[100].unsettled); n != 1 {
		t.Fatalf("%d MACs held back", n)
	}
	h.OnLocalNeigh(100, adMAC, h.ip, false)
	h.WithdrawGoneMACs()
	if n := len(h.bds[100].unsettled); n != 0 {
		t.Fatalf("%d MACs held back", n)
	}
	// "fdb delete" does not report the entry.
	h.entries[adMAC.String()] = h.row
	h.OnLocalMAC(100, adMAC, true)
	delete(h.entries, adMAC.String())
	h.WithdrawGoneMACs()
	h.WithdrawGoneMACs()
	if st := h.bds[100]; len(st.unsettled) != 0 || len(st.local) != 0 {
		t.Fatalf("held back %v, local %v", st.unsettled, st.local)
	}
}

// A host held back whose entry turns remote has moved. Its MAC is forgotten.
func TestAutoESIWithheldHostMoves(t *testing.T) {
	h := newADHost(t, true)
	h.CircuitPortChanged(7, false)
	h.OnLocalMAC(100, adMAC, true)
	st := h.bds[100]
	if len(st.unsettled) != 1 || len(st.local) != 1 {
		t.Fatalf("held back %v, local %v", st.unsettled, st.local)
	}
	h.entries[adMAC.String()] = &bpf.FdbEntry{IsRemote: 1}
	h.WithdrawGoneMACs()
	if len(st.unsettled) != 0 || len(st.local) != 0 {
		t.Fatalf("held back %v, local %v", st.unsettled, st.local)
	}
}

// The event that first finds a host on a circuit that is down withdraws all its
// routes, not only the one the event is about.
func TestAutoESIWithheldAtOnce(t *testing.T) {
	h := newADHost(t, true)
	h.CircuitChanged(8, 10, 100, adID, false)
	h.CircuitChanged(9, 10, 100, esiID{}, true)
	h.row.Oif = 9
	h.learn()
	h.want(t, "on no segment", esiID{})
	h.row.Oif = 8
	h.OnLocalNeigh(100, adMAC, netip.MustParseAddr("192.0.2.3"), true)
	h.none(t, "on a segment circuit that is down")
}

// A push that fails while a pass or an event brings the routes in line is
// reported, so that a refill stops for the retry.
func TestAutoESIReportsFailedChange(t *testing.T) {
	h := newADHost(t, true)
	h.learn()
	h.row.Oif, h.a.pushErr = 8, errors.New("busy")
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := h.advertiseLocked(100, h.bds[100], h.kv, &rt2Pass{}); err == nil {
		t.Fatal("no error")
	}
}

// A neighbour whose MAC had no FDB row yet is advertised with ESI zero, as
// without the option: it may be single-homed, and silent for long. Its first
// row tells.
func TestAutoESIUnseenHost(t *testing.T) {
	h, off := newADHost(t, true), newADHost(t, false)
	for _, h := range []*adHost{h, off} {
		h.CircuitPortChanged(7, false)
		delete(h.entries, adMAC.String())
		h.OnLocalNeigh(100, adMAC, h.ip, true)
		h.WithdrawGoneMACs()
	}
	if got := h.bds[100].advertisedHosts; len(got) != 1 || !maps.Equal(got, off.bds[100].advertisedHosts) || len(h.bds[100].onSegment) != 0 {
		t.Fatalf("advertised %v, without the option %v", got, off.bds[100].advertisedHosts)
	}
	h.CircuitPortChanged(7, true)
	h.entries[adMAC.String()] = &bpf.FdbEntry{Oif: 8}
	h.OnLocalMAC(100, adMAC, true)
	h.want(t, "learned on no segment", esiID{})
	h.entries[adMAC.String()] = h.row
	h.OnLocalMAC(100, adMAC, true)
	h.want(t, "learned on the segment", adID)
}

// claimRecorder refuses an RT2 whose MAC another PE advertises.
type claimRecorder struct {
	*adRecorder
	elsewhere string // the MAC, or "*" for every one
	refusals  int
}

func (c *claimRecorder) PushUnclaimedMAC(r bgp.EVPNRoute) error {
	if r.MAC == c.elsewhere || c.elsewhere == "*" {
		c.refusals++
		return bgp.ErrMACElsewhere
	}
	return c.PushEVPNMac(context.Background(), r)
}

// A host on an unknown circuit is left to another PE that advertises it, and
// the pass asks again. One that is advertised already is pushed as usual, and
// one that is learned here is taken over.
func TestAutoESIUnknownHostElsewhere(t *testing.T) {
	h := newADHost(t, true)
	c := &claimRecorder{h.a, adMAC.String(), 0}
	h.evpn = c
	delete(h.entries, adMAC.String())
	h.OnLocalNeigh(100, adMAC, h.ip, true)
	h.WithdrawGoneMACs()
	h.none(t, "another PE has the host")
	if c.refusals != 2 {
		t.Fatalf("%d refusals", c.refusals)
	}
	c.elsewhere = ""
	h.WithdrawGoneMACs()
	if o, ok := h.bds[100].advertisedHosts[h.kv]; !ok || o != (rt2Origin{}) {
		t.Fatalf("the other PE left: %+v (%t)", o, ok)
	}
	c.elsewhere = adMAC.String()
	pushed := len(h.a.pushed)
	h.SetBDIRB(100, &BDIRBExportConfig{Asymmetric: true, RouterMAC: "02:00:00:00:00:77"})
	if len(h.a.pushed) != pushed+1 || c.refusals != 2 {
		t.Fatalf("new IRB: %d pushes, %d refusals", len(h.a.pushed)-pushed, c.refusals)
	}
	h.entries[adMAC.String()] = &bpf.FdbEntry{IsRemote: 1, Esi: adID}
	h.SetBDIRB(100, &BDIRBExportConfig{Asymmetric: true, RouterMAC: "02:00:00:00:00:78"})
	h.none(t, "new IRB, and fdb_map has the host behind the other PE")
	if len(h.a.pushed) != pushed+1 {
		t.Fatalf("pushed %+v", h.a.pushed[pushed+1:])
	}
	for _, auto := range []bool{true, false} {
		h := newADHost(t, auto)
		h.evpn = &claimRecorder{h.a, adMAC.String(), 0}
		h.row.Oif, h.row.PeerIndex = 8, 0
		h.learn()
		h.want(t, "learned here", esiID{})
	}
}

// The repair worker advertises a host left to another PE soon after that PE
// withdrew, whether fdb_map had the host there in between or not. The host's
// bridge domain needs no circuit for that.
func TestAutoESIRetriesHostElsewhere(t *testing.T) {
	for name, row := range map[string]*bpf.FdbEntry{
		"no row":            nil,
		"row on no segment": {IsRemote: 1},
		"row on a segment":  {IsRemote: 1, Esi: adID},
	} {
		h := newADHost(t, true)
		b := evpnTestBinding()
		b.VRFName, b.VRFID, b.RD = "evi200", 4, "65000:200"
		h.SetBDIRB(200, &BDIRBExportConfig{Asymmetric: true})
		if err := h.EnableBD(b, 200, 20); err != nil {
			t.Fatal(err)
		}
		c := &claimRecorder{h.a, adMAC.String(), 0}
		h.evpn = c
		st := h.bds[200]
		v6 := netip.MustParseAddr("2001:db8::9")
		delete(h.entries, adMAC.String())
		h.OnLocalNeigh(200, adMAC, h.ip, true)
		if row != nil {
			h.entries[adMAC.String()] = row
			h.OnLocalNeigh(200, adMAC, v6, true)
			h.WithdrawGoneMACs()
			h.repairMACs(t.Context())
			delete(h.entries, adMAC.String())
		} else {
			h.OnLocalNeigh(200, adMAC, v6, true)
		}
		asked := c.refusals
		h.repairMACs(t.Context())
		if len(st.advertisedHosts) != 0 || c.refusals != asked+2 {
			t.Fatalf("%s: advertised %v, asked %d times", name, st.advertisedHosts, c.refusals-asked)
		}
		c.elsewhere = ""
		h.repairMACs(t.Context())
		if len(st.advertisedHosts) != 2 {
			t.Fatalf("%s: the other PE left: advertised %v", name, st.advertisedHosts)
		}
		if again, ok := st.unsettled[adMAC.String()]; again || !ok {
			t.Fatalf("%s: want the host left to the pass, got %t, %t", name, again, ok)
		}
		h.OnLocalNeigh(200, adMAC, h.ip, false)
		h.OnLocalNeigh(200, adMAC, v6, false)
		h.WithdrawGoneMACs()
		if len(st.unsettled) != 0 || st.rt2Count() != 0 {
			t.Fatalf("%s: the host left: %v, %d routes", name, st.unsettled, st.rt2Count())
		}
	}
}

// takenAddress is a claimRecorder where an operator's route has the address.
type takenAddress struct {
	*claimRecorder
	ip string
}

func (c takenAddress) PushUnclaimedMAC(r bgp.EVPNRoute) error {
	if r.IPAddr == c.ip {
		return bgp.ErrAdvertisedByAnotherProducer
	}
	return c.claimRecorder.PushUnclaimedMAC(r)
}

// The failure of one address of a host must not end the retries of another one
// that is left to another PE.
func TestAutoESIRetriesHostElsewhereBesideFailure(t *testing.T) {
	h := newADHost(t, true)
	c := takenAddress{&claimRecorder{h.a, adMAC.String(), 0}, "2001:db8::9"}
	h.evpn = c
	delete(h.entries, adMAC.String())
	h.OnLocalNeigh(100, adMAC, h.ip, true)
	h.OnLocalNeigh(100, adMAC, netip.MustParseAddr(c.ip), true)
	h.repairMACs(t.Context())
	h.none(t, "while another PE has the MAC")
	c.elsewhere = ""
	h.repairMACs(t.Context())
	if st := h.bds[100]; len(st.advertisedHosts) != 1 || st.advertisedHosts[h.kv] != (rt2Origin{}) {
		t.Fatalf("that PE withdrew: %v", st.advertisedHosts)
	}
}

// One run of the worker tries a bounded number of hosts again. That does not
// hold up a host of another domain that turned out to be behind another member.
func TestAutoESIRetriesAreBounded(t *testing.T) {
	h := newADHost(t, true)
	b := evpnTestBinding()
	b.VRFName, b.VRFID, b.RD = "evi200", 4, "65000:200"
	h.SetBDIRB(200, &BDIRBExportConfig{Asymmetric: true})
	if err := h.EnableBD(b, 200, 20); err != nil {
		t.Fatal(err)
	}
	c := &claimRecorder{h.a, "*", 0}
	h.evpn = c
	for i := range maxRetries + 20 {
		mac := net.HardwareAddr{2, 0, 0, 1, byte(i >> 8), byte(i)}
		bd := uint16(100)
		if i < 10 {
			bd = 200 // the bound is for both domains
		}
		h.OnLocalNeigh(bd, mac, netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)}), true)
	}
	asked := c.refusals
	h.repairMACs(t.Context())
	if n := c.refusals - asked; n != maxRetries {
		t.Fatalf("asked for %d hosts", n)
	}
	for range 8 { // the order of the domains varies
		delete(h.entries, adMAC.String())
		c.elsewhere = ""
		h.OnLocalNeigh(200, adMAC, h.ip, true)
		c.elsewhere = "*"
		h.entries[adMAC.String()] = &bpf.FdbEntry{IsRemote: 1, Esi: adID}
		h.repairMACs(t.Context())
		if n := len(h.bds[200].advertisedHosts); n != 0 {
			t.Fatalf("%d hosts of the other domain advertised", n)
		}
	}
	c.elsewhere = ""
	for _, want := range []int{maxRetries, maxRetries + 20} {
		h.repairMACs(t.Context())
		if n := len(h.bds[100].advertisedHosts) + len(h.bds[200].advertisedHosts); n != want {
			t.Fatalf("%d hosts advertised, want %d", n, want)
		}
	}
}

// tiedHost is a silent host of the segment whose routes this PE advertises.
type tiedHost struct {
	*adHost
	r *repairRecorder
}

func newTiedHost(t *testing.T) tiedHost {
	h := tiedHost{adHost: newADHost(t, true)}
	h.CircuitChanged(8, 10, 100, adID, true)
	h.r = &repairRecorder{adRecorder: h.a, live: true}
	h.evpn = h.r
	h.learn()
	delete(h.entries, adMAC.String())
	h.OnLocalMAC(100, adMAC, false)
	return h
}

func (h tiedHost) remote(id esiID) {
	h.entries[adMAC.String()] = &bpf.FdbEntry{IsRemote: 1, Esi: id}
}

func (h tiedHost) kept(t *testing.T, when string, want bool) {
	t.Helper()
	if o, ok := h.bds[100].advertisedHosts[h.kv]; ok != want || ok && o.esi != adID {
		t.Fatalf("%s: %+v (%t)", when, o, ok)
	}
}

// work runs the repair worker for d. The host must stay all that time.
func (h tiedHost) work(t *testing.T, when string, d time.Duration) {
	t.Helper()
	for ; d > 0; d -= repairPause {
		h.repairMACs(t.Context())
		h.kept(t, when, true)
		time.Sleep(repairPause)
	}
}

// Another member of the segment that restarts advertises a silent host with ESI
// zero until its worker finds the host behind this PE. As long as GoBGP has
// this PE's routes they stay, whatever looks at the host, but not for good.
func TestAutoESISilentHostTied(t *testing.T) {
	for name, look := range map[string]func(tiedHost){
		"pass":           func(h tiedHost) { h.WithdrawGoneMACs() },
		"neighbour":      func(h tiedHost) { h.OnLocalNeigh(100, adMAC, h.ip, true) },
		"second address": func(h tiedHost) { h.OnLocalNeigh(100, adMAC, netip.MustParseAddr("2001:db8::9"), true) },
		"other circuit":  func(h tiedHost) { h.CircuitPortChanged(8, false) },
		"IRB": func(h tiedHost) {
			h.SetBDIRB(100, &BDIRBExportConfig{Asymmetric: true, RouterMAC: "02:00:00:00:00:77"})
		},
	} {
		synctest.Test(t, func(t *testing.T) {
			h := newTiedHost(t)
			h.remote(esiID{})
			look(h)
			h.kept(t, name, true)
			h.repairMACs(t.Context())
			time.Sleep(tieWait - time.Nanosecond)
			look(h)
			h.kept(t, name+" again", true)
			time.Sleep(time.Nanosecond)
			look(h)
			h.WithdrawGoneMACs()
			h.kept(t, name+", it lasts", false)
		})
	}

	h := newTiedHost(t)
	h.remote(esiID{})
	h.r.live = false
	h.WithdrawGoneMACs()
	h.kept(t, "GoBGP withdrew the route for a move", false)

	// Such a host has ESI zero here too, so the other member would not find it
	// on the segment.
	p := newADHost(t, true)
	p.evpn = &repairRecorder{adRecorder: p.a, live: true}
	p.CircuitChanged(7, 20, 100, esiID{}, true)
	p.row.PeerIndex = 0
	p.learn()
	p.want(t, "perhaps on the segment", esiID{})
	delete(p.entries, adMAC.String())
	p.OnLocalMAC(100, adMAC, false)
	p.entries[adMAC.String()] = &bpf.FdbEntry{IsRemote: 1}
	p.WithdrawGoneMACs()
	p.none(t, "perhaps on the segment, and remote")

	h = newTiedHost(t)
	h.remote(adID)
	h.WithdrawGoneMACs()
	h.kept(t, "the other member knows the segment", false)

	h = newTiedHost(t)
	h.remote(esiID{})
	h.WithdrawGoneMACs()
	h.CircuitPortChanged(7, false)
	h.kept(t, "this member's link goes down", false)
}

// The repair worker alone withdraws a silent host whose remote row with ESI zero
// lasts, 15 to 20 seconds after the row appeared. Seeing a gap between rows
// starts a fresh wait for the next member.
func TestAutoESITieEnds(t *testing.T) {
	if tieWait != 15*time.Second {
		t.Fatalf("tie wait = %v, want 15s", tieWait)
	}
	synctest.Test(t, func(t *testing.T) {
		h := newTiedHost(t)
		h.work(t, "no row, which starts no wait", repairPause)
		for range 2 { // two members restart, one after the other
			h.remote(esiID{})
			h.work(t, "a member restarts", tieWait)
			delete(h.entries, adMAC.String())
			h.work(t, "it withdrew", time.Minute)
		}

		// The other member learned the host. This PE leaves its route to the
		// FDB pass, as each of two members could otherwise yield to the other.
		h.remote(esiID{})
		h.work(t, "a member restarts", 2*repairPause)
		h.remote(adID)
		h.work(t, "and learns the host", time.Minute)

		h.remote(esiID{})
		h.work(t, "the host moved", tieWait)
		h.a.withdrawErr = errors.New("busy")
		h.repairMACs(t.Context())
		h.kept(t, "failed withdrawal", true)
		h.a.withdrawErr = nil
		h.repairMACs(t.Context())
		h.kept(t, "the host moved", false)
		h.repairMACs(t.Context())
		delete(h.entries, adMAC.String())
		h.OnLocalNeigh(100, adMAC, h.ip, true)
		h.kept(t, "an event after the row went", true)
	})
}

// The time of a tie ends with the row, even if the worker did not see it go.
func TestAutoESITieStartsAgain(t *testing.T) {
	for name, between := range map[string]func(tiedHost){
		"neighbour": func(h tiedHost) { h.OnLocalNeigh(100, adMAC, h.ip, true) },
		"learned": func(h tiedHost) {
			h.entries[adMAC.String()] = h.row
			h.learn()
			delete(h.entries, adMAC.String())
			h.OnLocalMAC(100, adMAC, false)
		},
	} {
		synctest.Test(t, func(t *testing.T) {
			h := newTiedHost(t)
			h.remote(esiID{})
			h.work(t, name, tieWait)
			delete(h.entries, adMAC.String())
			between(h)
			h.remote(esiID{})
			h.work(t, name+", another member restarts", tieWait)
			h.repairMACs(t.Context())
			h.kept(t, name+", it lasts", false)
		})
	}
}

// After opt-out the remote row of a host is left to the pass, as for any host
// without the option.
func TestAutoESITieAfterOptOut(t *testing.T) {
	h := newTiedHost(t)
	h.remote(esiID{})
	h.repairMACs(t.Context())
	if err := h.EnableES(adID, adRD, testLocalPE); err != nil {
		t.Fatal(err)
	}
	h.repairMACs(t.Context())
	if o, ok := h.bds[100].advertisedHosts[h.kv]; !ok || o.esi != (esiID{}) {
		t.Fatalf("after opt-out: %+v (%t)", o, ok)
	}
	h.WithdrawGoneMACs()
	h.kept(t, "pass after opt-out", false)
}

// The worker reads fdb_map only for advertised hosts without a row of their own.
// One that moved or left stays in the domain's memory and must cost nothing. If
// it comes back, its next tie gets the full time.
func TestAutoESITieReads(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newTiedHost(t)
		fdb := &countingFDB{fdbEntrySidOps: h.sidOps.(*fdbEntrySidOps)}
		h.sidOps = fdb
		reads := func(when string, want int) {
			t.Helper()
			fdb.reads = 0
			h.settleHosts()
			if fdb.reads != want {
				t.Fatalf("%s: %d reads, want %d", when, fdb.reads, want)
			}
		}
		back := func() {
			h.r.live = true
			h.entries[adMAC.String()] = h.row
			h.learn()
			reads("own row", 0)
			delete(h.entries, adMAC.String())
			h.OnLocalMAC(100, adMAC, false)
			reads("silent", 1)
		}
		back()
		for range 2 {
			h.remote(esiID{})
			h.work(t, "remote row", tieWait)
			h.repairMACs(t.Context())
			h.kept(t, "moved", false)
			h.r.live = false
			reads("moved", 0)
			h.OnLocalNeigh(100, adMAC, h.ip, true)
			reads("moved, neighbour reported", 0)
			back()
		}
		h.OnLocalNeigh(100, adMAC, h.ip, false)
		if _, known := h.bds[100].onSegment[adMAC.String()]; !known {
			t.Fatal("the host's circuit is forgotten")
		}
		reads("departed", 0)
	})
}

// A move with a higher sequence number is no tie. It ends one at once, and is
// left to the next pass if there was none.
func TestAutoESITieTurnsIntoMove(t *testing.T) {
	h := newTiedHost(t)
	h.remote(esiID{})
	h.r.live = false
	h.repairMACs(t.Context())
	h.repairMACs(t.Context())
	h.kept(t, "a move", true)
	h.r.live = true
	h.repairMACs(t.Context())
	h.kept(t, "a tie", true)
	h.r.live = false
	h.repairMACs(t.Context())
	h.kept(t, "a tie that became a move", false)
}

// The place of a withdrawn host goes to one the cap holds back.
func TestAutoESITieEndsAtTheCap(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newTiedHost(t)
		b := evpnTestBinding()
		b.MaxPrefixes = 1
		if err := h.EnableBD(b, 100, 10); err != nil {
			t.Fatal(err)
		}
		next := net.HardwareAddr{2, 0, 0, 0, 0, 99}
		h.entries[next.String()] = &bpf.FdbEntry{Oif: 9}
		h.OnLocalNeigh(100, next, netip.MustParseAddr("192.0.2.99"), true)
		h.remote(esiID{})
		h.work(t, "the host moved", tieWait)
		h.repairMACs(t.Context())
		h.kept(t, "the host moved", false)
		if n := len(h.bds[100].advertisedHosts); n != 1 {
			t.Fatalf("%d hosts advertised", n)
		}
	})
}

// A host left to another PE does not hold up the hosts the cap holds back.
func TestAutoESIUnknownHostElsewhereAtTheCap(t *testing.T) {
	h := newADHost(t, true)
	b := evpnTestBinding()
	b.MaxPrefixes = 1
	if err := h.EnableBD(b, 100, 10); err != nil {
		t.Fatal(err)
	}
	h.evpn = &claimRecorder{h.a, adMAC.String(), 0}
	delete(h.entries, adMAC.String())
	first, last := net.HardwareAddr{2, 0, 0, 0, 0, 1}, net.HardwareAddr{2, 0, 0, 0, 0, 99}
	ip := func(i byte) netip.Addr { return netip.AddrFrom4([4]byte{192, 0, 2, i}) }
	h.OnLocalNeigh(100, first, ip(1), true)
	h.OnLocalNeigh(100, adMAC, h.ip, true)
	h.OnLocalNeigh(100, last, ip(99), true)
	h.OnLocalNeigh(100, first, ip(1), false)
	k := bgp.EVPNMACKey{RD: h.kv.RD, MAC: last.String(), IPAddr: ip(99).String()}
	if st := h.bds[100]; len(st.advertisedHosts) != 1 || st.advertisedHosts[k] != (rt2Origin{}) || st.waitingHosts.Len() != 0 {
		t.Fatalf("advertised %v, %d wait", st.advertisedHosts, st.waitingHosts.Len())
	}
}

// After a restart a neighbour is read before the other PEs' routes arrive. The
// repair worker withdraws it once another member of the segment has it, and
// gives its place to a host the cap held back. A PE that is not on the segment
// can know as little as this one, so its route waits for the pass.
func TestAutoESIUnknownHostTurnsRemote(t *testing.T) {
	e, r, ops := repairSetup(t)
	attachAD(t, e)
	r.live = true
	b := evpnTestBinding()
	b.MaxPrefixes = 1
	if err := e.EnableBD(b, 100, 10); err != nil {
		t.Fatal(err)
	}
	e.SetBDIRB(100, &BDIRBExportConfig{Asymmetric: true})
	delete(ops.entries, adMAC.String())
	macs := []net.HardwareAddr{adMAC, {2, 0, 0, 0, 0, 98}, {2, 0, 0, 0, 0, 99}}
	for i, mac := range macs {
		e.OnLocalNeigh(100, mac, netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)}), true)
	}
	st := e.bds[100]
	want := func(when string, mac net.HardwareAddr, withdrawn int) {
		t.Helper()
		e.repairMACs(t.Context())
		sent := slices.Collect(maps.Keys(st.advertisedHosts))
		if len(sent) != 1 || sent[0].MAC != mac.String() || len(r.withdrawn) != withdrawn {
			t.Fatalf("%s: advertised %v, withdrawn %v", when, sent, r.withdrawn)
		}
	}
	want("no entries", macs[0], 0)
	// XDP turns an entry local in place, so the ESI can be a left-over.
	ops.entries[macs[0].String()] = &bpf.FdbEntry{Oif: 7, PeerIndex: 10, Esi: adID}
	want("learned without an event", macs[0], 0)
	for k, o := range st.advertisedHosts {
		if o.esi != (esiID{}) {
			t.Fatalf("%v is not left to the pass: %+v", k, o)
		}
	}
	ops.entries[macs[0].String()] = &bpf.FdbEntry{IsRemote: 1}
	want("remote on no segment", macs[0], 0)
	remote := &bpf.FdbEntry{IsRemote: 1, Esi: adID}
	ops.entries[macs[1].String()] = remote
	want("a host held back is remote", macs[0], 0)
	ops.entries[macs[0].String()] = remote
	st.draining = true
	want("the domain goes away", macs[0], 0)
	st.draining = false
	want("remote", macs[2], 1)
	if _, marked := st.unsettled[macs[0].String()]; marked {
		t.Fatal("still marked")
	}
}

// Every address of a host has the ESI of its MAC, also one that the SVI
// learns while the FDB row is gone.
func TestAutoESISecondAddress(t *testing.T) {
	h := newADHost(t, true)
	h.learn()
	delete(h.entries, adMAC.String())
	h.OnLocalMAC(100, adMAC, false)
	v6 := netip.MustParseAddr("2001:db8::9")
	h.OnLocalNeigh(100, adMAC, v6, true)
	k := h.kv
	k.IPAddr = v6.String()
	st := h.bds[100]
	if a, b := st.advertisedHosts[h.kv], st.advertisedHosts[k]; a.esi != adID || b != a {
		t.Fatalf("IPv4 %+v, IPv6 %+v", a, b)
	}
}

// Without the option the exporter remembers no host, so one that is silent
// already when the option is enabled keeps ESI zero until its first row.
func TestAutoESIEnabledOverSilentHost(t *testing.T) {
	h := newADHost(t, false)
	h.learn()
	delete(h.entries, adMAC.String())
	h.OnLocalMAC(100, adMAC, false)
	if n := len(h.bds[100].onSegment); n != 0 {
		t.Fatalf("%d hosts remembered without the option", n)
	}
	attachAD(t, h.EVPNExporter)
	if o, ok := h.bds[100].advertisedHosts[h.kv]; !ok || o.esi != (esiID{}) || len(h.a.withdrawn) != 1 {
		t.Fatalf("%+v (%t), %v", o, ok, h.a.events)
	}
	h.entries[adMAC.String()] = h.row
	h.OnLocalMAC(100, adMAC, true)
	h.want(t, "learned", adID)
}

// none requires that neither route of the host is advertised.
func (h *adHost) none(t *testing.T, when string) {
	t.Helper()
	if st := h.bds[100]; len(st.advertised)+len(st.advertisedHosts) != 0 {
		t.Fatalf("%s: advertised %v and %v", when, st.advertised, st.advertisedHosts)
	}
}

// The port stays in the bridge after its circuit on the segment is removed,
// or its circuit leaves the segment. A host that is learned there again is an
// ordinary one.
func TestAutoESINextRowEndsMemory(t *testing.T) {
	age := func(h *adHost) {
		delete(h.entries, adMAC.String())
		h.OnLocalMAC(100, adMAC, false)
		h.WithdrawGoneMACs()
	}
	t.Run("tagged circuit removed", func(t *testing.T) {
		h := newADHost(t, true)
		h.learn()
		h.CircuitChanged(7, 10, 0, esiID{}, false)
		h.learn()
		h.none(t, "the row still names the circuit")
		h.row.PeerIndex = 0
		h.learn()
		h.want(t, "learned on the plain port", esiID{})
		h.WithdrawGoneMACs()
		h.want(t, "pass", esiID{})
	})
	t.Run("untagged circuit removed", func(t *testing.T) {
		h := newADHost(t, true)
		h.CircuitChanged(7, 10, 0, esiID{}, false)
		h.CircuitChanged(7, 0, 100, adID, true)
		h.row.PeerIndex = 0
		h.learn()
		h.want(t, "on the segment", adID)
		h.CircuitChanged(7, 0, 0, esiID{}, false)
		h.learn()
		h.none(t, "the row can be an old one")
		age(h)
		h.none(t, "aged")
		h.entries[adMAC.String()] = h.row
		h.learn()
		h.want(t, "learned again", esiID{})
	})
	for name, notice := range map[string]func(*adHost){
		"pass":      func(h *adHost) { h.WithdrawGoneMACs() },
		"neighbour": func(h *adHost) { h.OnLocalNeigh(100, adMAC, h.ip, true) },
	} {
		t.Run("untagged circuit removed, fdb delete, "+name, func(t *testing.T) {
			h := newADHost(t, true)
			h.CircuitChanged(7, 10, 0, esiID{}, false)
			h.CircuitChanged(7, 0, 100, adID, true)
			h.row.PeerIndex = 0
			h.OnLocalNeigh(100, adMAC, h.ip, true)
			h.CircuitChanged(7, 0, 0, esiID{}, false)
			delete(h.entries, adMAC.String())
			notice(h)
			h.none(t, "deleted")
			h.entries[adMAC.String()] = h.row
			h.learn()
			h.want(t, "learned again", esiID{})
		})
	}
	t.Run("untagged circuit removed, remote in between", func(t *testing.T) {
		h := newADHost(t, true)
		h.CircuitChanged(7, 10, 0, esiID{}, false)
		h.CircuitChanged(7, 0, 100, adID, true)
		h.row.PeerIndex = 0
		h.OnLocalNeigh(100, adMAC, h.ip, true)
		h.entries[adMAC.String()] = &bpf.FdbEntry{IsRemote: 1}
		h.OnLocalNeigh(100, adMAC, h.ip, true)
		h.CircuitChanged(7, 0, 0, esiID{}, false)
		h.entries[adMAC.String()] = h.row
		h.learn()
		h.want(t, "learned again", esiID{})
	})
	t.Run("circuit removed before the new row is known", func(t *testing.T) {
		h := newADHost(t, true)
		h.learn()
		age(h)
		h.entries[adMAC.String()] = h.row // learned by XDP, without an event
		h.CircuitChanged(7, 10, 0, esiID{}, false)
		h.WithdrawGoneMACs()
		h.none(t, "the row names the removed circuit")
	})
	t.Run("circuit leaves the segment", func(t *testing.T) {
		h := newADHost(t, true)
		h.learn()
		h.CircuitChanged(7, 10, 100, esiID{}, true)
		h.want(t, "old row", esiID{})
		h.CircuitPortChanged(7, false)
		h.none(t, "old row, circuit down")
		h.CircuitPortChanged(7, true)
		age(h)
		h.entries[adMAC.String()] = h.row
		h.learn()
		h.CircuitPortChanged(7, false)
		h.want(t, "new row, circuit down", esiID{})
	})
}

// The host was withdrawn for a circuit that is down, and then moved to
// another PE. The pass must not bring it back when the remote entry goes.
func TestAutoESIRemoteRowEndsHold(t *testing.T) {
	h := newADHost(t, true)
	h.learn()
	h.CircuitPortChanged(7, false)
	h.none(t, "circuit down")
	h.entries[adMAC.String()] = &bpf.FdbEntry{IsRemote: 1}
	h.WithdrawGoneMACs()
	h.CircuitPortChanged(7, true)
	delete(h.entries, adMAC.String())
	h.WithdrawGoneMACs()
	h.none(t, "remote entry gone")
	h.OnLocalNeigh(100, adMAC, h.ip, true)
	if got := h.bds[100].advertisedHosts[h.kv].esi; got != adID {
		t.Fatalf("neighbour event: ESI %x", got)
	}
}

// Without the option the pass does not repeat a failed push. The next event
// of the host does.
func TestAutoESIOffPassRepeatsNoPush(t *testing.T) {
	h := newADHost(t, false)
	h.a.pushErr = errors.New("write failed")
	h.learn()
	h.a.pushErr = nil
	h.WithdrawGoneMACs()
	h.none(t, "pass")
	h.learn()
	h.want(t, "event", esiID{})
}

// The withdrawal of the MAC-only route fails when the row goes, and an
// operator then pins the host. The pin does not bring that route back.
func TestAutoESIRetriesFailedWithdrawal(t *testing.T) {
	h := newADHost(t, true)
	h.learn()
	h.a.macErr = errors.New("write failed")
	delete(h.entries, adMAC.String())
	h.OnLocalMAC(100, adMAC, false)
	h.a.macErr = nil
	h.entries[adMAC.String()] = &bpf.FdbEntry{Oif: 9, IsStatic: 1}
	h.WithdrawGoneMACs()
	st := h.bds[100]
	if o := st.advertisedHosts[h.kv]; len(st.advertised) != 0 || len(st.advertisedHosts) != 1 || o.esi != (esiID{}) {
		t.Fatalf("advertised %v and %v", st.advertised, st.advertisedHosts)
	}
}

// The push for a host that moved to a port on no segment failed, and the data
// plane then sees the host on a circuit that is down. The next event of the
// host withdraws all its routes, not only the one the event is about.
func TestAutoESIWithholdsAfterFailedPush(t *testing.T) {
	h := newADHost(t, true)
	h.CircuitChanged(9, 10, 100, adID, false)
	h.learn()
	h.row.Oif, h.row.PeerIndex = 8, 0
	h.a.macErr = errors.New("write failed")
	h.OnLocalMAC(100, adMAC, true)
	h.want(t, "failed push", adID)
	h.a.macErr = nil
	h.row.Oif, h.row.PeerIndex = 9, 10
	h.OnLocalNeigh(100, adMAC, h.ip, true)
	h.none(t, "neighbour event")
}

// The withdrawal of a MAC+IP route fails while the IRB is not ready. The pass
// repeats it, or the route would keep its ESI when the MAC-only one changes.
func TestAutoESIRetriesWithdrawalWithoutIRB(t *testing.T) {
	h := newADHost(t, true)
	h.learn()
	h.a.hostErr = errors.New("busy")
	h.SetBDIRB(100, &BDIRBExportConfig{L3VRFName: "l3"})
	h.want(t, "failed withdrawal", adID)
	h.a.hostErr = nil
	h.WithdrawGoneMACs()
	if st := h.bds[100]; len(st.advertisedHosts) != 0 || len(st.advertised) != 1 {
		t.Fatalf("pass: advertised %v and %v", st.advertised, st.advertisedHosts)
	}
}

// Every update fails while the host moves to a port on no segment and then to
// another PE. When it is back on that port, the pass corrects the ESI its
// routes still carry.
func TestAutoESIRetriesFailedMove(t *testing.T) {
	h := newADHost(t, true)
	h.learn()
	h.want(t, "on the segment", adID)
	h.a.macErr = errors.New("write failed")
	plain := &bpf.FdbEntry{Oif: 9}
	h.entries[adMAC.String()] = plain
	h.learn()
	h.entries[adMAC.String()] = &bpf.FdbEntry{IsRemote: 1}
	h.OnLocalNeigh(100, adMAC, h.ip, true)
	h.a.macErr = nil
	h.entries[adMAC.String()] = plain
	h.WithdrawGoneMACs()
	h.want(t, "pass", esiID{})
}

// The withdrawal of a MAC+IP route fails when the neighbour leaves, when its
// circuit goes down, and when the neighbour is back. The pass repeats it.
func TestAutoESIRetriesHeldBackWithdrawal(t *testing.T) {
	h := newADHost(t, true)
	h.CircuitChanged(7, 20, 100, esiID{}, true)
	h.row.PeerIndex = 0
	h.learn()
	h.a.hostErr = errors.New("busy")
	h.OnLocalNeigh(100, adMAC, h.ip, false)
	h.CircuitPortChanged(7, false)
	h.OnLocalNeigh(100, adMAC, h.ip, true)
	if len(h.bds[100].advertisedHosts) != 1 {
		t.Fatal("expected a failed withdrawal")
	}
	h.a.hostErr = nil
	h.WithdrawGoneMACs()
	h.none(t, "pass")
}

// An operator's route takes the place of the MAC-only route. A change of the
// IRB still reaches the MAC+IP route of the host.
func TestAutoESIForcedPushDespiteRefusedMAC(t *testing.T) {
	h := newADHost(t, true)
	h.a.refuseMACOnly = true
	h.learn()
	pushed := len(h.a.pushed)
	h.SetBDIRB(100, &BDIRBExportConfig{Asymmetric: true, RouterMAC: "02:00:00:00:00:77"})
	if len(h.a.pushed) == pushed {
		t.Fatal("the MAC+IP route keeps the old IRB")
	}
}

// A host without an FDB row gets no further event when its circuit is up
// again, so the pass repeats a push that failed.
func TestAutoESIRetriesFailedRecovery(t *testing.T) {
	h := newADHost(t, true)
	h.learn()
	delete(h.entries, adMAC.String())
	h.OnLocalMAC(100, adMAC, false)
	h.CircuitPortChanged(7, false)
	h.none(t, "circuit down")
	h.a.macErr = errors.New("write failed")
	h.CircuitPortChanged(7, true)
	h.WithdrawGoneMACs()
	h.none(t, "failed push")
	h.a.macErr = nil
	h.WithdrawGoneMACs()
	if got := h.bds[100].advertisedHosts[h.kv].esi; got != adID {
		t.Fatalf("pass: ESI %x", got)
	}
	if n := len(h.bds[100].unsettled); n != 0 {
		t.Fatalf("%d hosts still wait for a retry", n)
	}
}

// A circuit change reconciles the domain. That withdraws both routes of a
// host that is at another PE at once.
func TestAutoESIReconcileDropsRemoteHost(t *testing.T) {
	h := newADHost(t, true)
	h.learn()
	h.entries[adMAC.String()] = &bpf.FdbEntry{IsRemote: 1}
	h.CircuitChanged(9, 10, 100, esiID{}, true)
	h.none(t, "remote")
}

// A reconcile frees the place of a host that is at another PE, without the
// option too.
func TestAutoESIOffReconcileDropsRemoteHost(t *testing.T) {
	h := newADHost(t, false)
	h.learn()
	h.entries[adMAC.String()] = &bpf.FdbEntry{IsRemote: 1}
	h.SetBDIRB(100, &BDIRBExportConfig{Asymmetric: true})
	if n := len(h.bds[100].advertisedHosts); n != 0 {
		t.Fatalf("%d MAC+IP routes for a remote host", n)
	}
}

// The memory of departed MACs is bounded, and present ones are never dropped.
func TestAutoESIBoundsDepartedHosts(t *testing.T) {
	h := newADHost(t, true)
	st := h.bds[100]
	const present = 500
	for i := range maxDeparted + 500 {
		st.onSegment[fmt.Sprintf("departed %d", i)] = lastCircuit{}
	}
	for i := range present {
		mac := fmt.Sprintf("present %d", i)
		st.onSegment[mac] = lastCircuit{}
		st.hostsByMAC[mac] = map[bgp.EVPNMACKey]struct{}{{MAC: mac}: {}}
	}
	h.WithdrawGoneMACs()
	if n := len(st.onSegment); n != maxDeparted+present {
		t.Fatalf("%d circuits remembered", n)
	}
	for mac := range st.hostsByMAC {
		if _, ok := st.onSegment[mac]; !ok {
			t.Fatal("dropped a present host")
		}
	}
}

// An FDB row with VLAN zero names only the port. The host is on the segment
// if and only if all circuits of the port in the domain are, whatever it was
// before, and its routes change together.
func TestAutoESISecondCircuitOnPort(t *testing.T) {
	h := newADHost(t, true)
	h.CircuitChanged(7, 10, 0, esiID{}, false)
	h.CircuitChanged(7, 0, 100, adID, true)
	h.row.PeerIndex = 0
	h.learn()
	h.want(t, "one circuit", adID)
	pushed := len(h.a.pushed)
	h.CircuitChanged(7, 20, 100, adID, true)
	h.learn()
	h.want(t, "two circuits on the segment", adID)
	if len(h.a.pushed) != pushed || len(h.a.withdrawn) != 0 {
		t.Fatalf("a second circuit on the segment moved the host: %v", h.a.events)
	}
	h.CircuitChanged(7, 20, 100, esiID{}, true)
	h.want(t, "second circuit on no segment", esiID{})
	// The answer does not depend on what the row went through.
	delete(h.entries, adMAC.String())
	h.OnLocalNeigh(100, adMAC, h.ip, true)
	if o := h.bds[100].advertisedHosts[h.kv]; o.esi != (esiID{}) {
		t.Fatalf("aged: %+v", o)
	}
	h.entries[adMAC.String()] = h.row
	h.learn()
	h.WithdrawGoneMACs()
	h.want(t, "learned again", esiID{})
	h.a.stuckMAC = adMAC.String()
	h.CircuitPortChanged(7, false)
	h.a.stuckMAC = ""
	h.WithdrawGoneMACs()
	if n := h.bds[100].rt2Count(); n != 0 {
		t.Fatalf("%d routes on a lost circuit that may be the host's", n)
	}
	h.CircuitPortChanged(7, true)
	h.want(t, "up again", esiID{})
	h.CircuitChanged(7, 20, 101, esiID{}, true)
	h.want(t, "second circuit in another domain", adID)
	h.CircuitChanged(7, 20, 100, adID, true)
	h.CircuitPortChanged(7, false)
	if n := h.bds[100].rt2Count(); n != 0 {
		t.Fatalf("%d routes on a lost circuit", n)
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
				delete(h.entries, adMAC.String())
				h.OnLocalNeigh(100, adMAC, h.ip, true)
				if o, ok := h.bds[100].advertisedHosts[h.kv]; !ok || o.esi != (esiID{}) {
					t.Fatalf("pin removed: %+v (%t)", o, ok)
				}
			})
		}
	}
}

// The warning says that a route went out with ESI zero, so a withheld one
// does not raise it.
func TestAutoESINoWarningWhenWithheld(t *testing.T) {
	h := newADHost(t, true)
	h.CircuitChanged(8, 10, 100, adID, true)
	h.learn()
	h.CircuitChanged(7, 10, 0, esiID{}, false)
	h.OnLocalMAC(100, adMAC, true)
	if st := h.bds[100]; st.rt2Count() != 0 || st.warnedAC {
		t.Fatalf("%d routes, warned %t", st.rt2Count(), st.warnedAC)
	}
}

// The peer advances while a second IP is being added to an existing
// takeover. The MAC and the first IP need one replacement each, even
// when no further MAC event follows.
func TestTakeoverRaisesEarlierRoutes(t *testing.T) {
	h := newADHost(t, false)
	seqs := fakeMobility{adMAC.String(): 1}
	h.mobility = seqs
	installer := &installedSeq{h.a, 1}
	h.evpn = installer
	h.learn()
	st := h.bds[100]
	v6 := netip.MustParseAddr("2001:db8::9")
	k6 := h.kv
	k6.IPAddr = v6.String()
	installer.seq = 2
	h.OnLocalNeigh(100, adMAC, v6, true)
	if len(h.a.pushed) != 5 || seqs[adMAC.String()] != 2 {
		t.Fatalf("got %d pushes, claims %v", len(h.a.pushed), seqs)
	}
	for i, r := range h.a.pushed {
		if r.ESI != (esiID{}) || r.AutoESIRoutes || r.MobilitySeq != []uint32{1, 1, 1, 2, 2}[i] {
			t.Fatalf("push %d: ESI %x, sequence %d", i, r.ESI, r.MobilitySeq)
		}
	}
	if st.advertised[h.mac].seq != 2 || st.advertisedHosts[h.kv].seq != 2 || st.advertisedHosts[k6].seq != 2 {
		t.Fatalf("stale RT2s: MAC %v, hosts %v", st.advertised, st.advertisedHosts)
	}
	h.learn()
	h.OnLocalNeigh(100, adMAC, v6, false)
	delete(seqs, adMAC.String())
	delete(h.entries, adMAC.String())
	h.OnLocalNeigh(100, adMAC, h.ip, true)
	h.WithdrawGoneMACs()
	if o, ok := st.advertisedHosts[h.kv]; !ok || o.seq != 0 {
		t.Fatalf("surviving neighbour after release: %v, present %t", o, ok)
	}
	if len(h.a.pushed) != 5 || !slices.Equal(h.a.withdrawn, []bgp.EVPNMACKey{k6, h.mac}) {
		t.Fatalf("unexpected updates: %v, withdrawals %v", h.a.events, h.a.withdrawn)
	}
}

func TestTakeoverRetry(t *testing.T) {
	h := newADHost(t, false)
	seqs := fakeMobility{adMAC.String(): 1}
	h.mobility = seqs
	h.evpn = &installedSeq{h.a, 2}
	h.a.macErr = errors.New("install refused")
	h.learn()
	st := h.bds[100]
	if seqs[adMAC.String()] != 1 || st.rt2Count() != 0 {
		t.Fatalf("failed push advanced claim %v or recorded %d keys", seqs, st.rt2Count())
	}
	h.a.macErr = nil
	h.OnLocalMAC(100, adMAC, true)
	if len(h.a.pushed) != 2 || h.a.pushed[0].MobilitySeq != 1 || h.a.pushed[1].MobilitySeq != 2 ||
		st.advertised[h.mac].seq != 2 || st.advertisedHosts[h.kv].seq != 2 {
		t.Fatalf("retry: %v, %v", st.advertised, st.advertisedHosts)
	}
}

type takeoverInstaller struct {
	*adRecorder
	during func()
}

func (s *takeoverInstaller) PushSegmentMAC(r bgp.EVPNRoute) (uint32, error) {
	s.during()
	return 2, s.PushEVPNMac(context.Background(), r)
}

func TestTakeoverClaimChangedDuringInstall(t *testing.T) {
	for _, next := range []uint32{0, 2, 4} {
		h := newADHost(t, false)
		seqs := fakeMobility{adMAC.String(): 1}
		h.mobility = seqs
		h.OnLocalMAC(100, adMAC, true)
		h.evpn = &takeoverInstaller{h.a, func() {
			if next == 0 {
				delete(seqs, adMAC.String())
			} else {
				seqs[adMAC.String()] = next
			}
		}}
		h.OnLocalNeigh(100, adMAC, h.ip, true)
		if got := seqs[adMAC.String()]; got != next || len(h.a.pushed) != 2 {
			t.Fatalf("claim changed to %d during install: got %d, pushes %d", next, got, len(h.a.pushed))
		}
	}
}

// A failed withdrawal can leave a host in the ledger through an IRB
// change. Rebuilding its attributes must not reuse a past takeover.
func TestTakeoverEndsBeforeIRBChange(t *testing.T) {
	h := newADHost(t, false)
	h.mobility = fakeMobility{adMAC.String(): 2}
	h.learn()
	h.row.IsRemote = 1
	h.a.stuckMAC = adMAC.String()
	h.SetBDIRB(100, &BDIRBExportConfig{Asymmetric: true, RouterMAC: "02:00:00:00:00:78"})
	if len(h.a.failedWithdraws) == 0 || len(h.a.pushed) != 3 || h.a.pushed[2].MobilitySeq != 0 {
		t.Fatalf("withdrawals %v, pushes %v", h.a.failedWithdraws, h.a.pushed)
	}
}

type renewedMobility struct {
	fakeMobility
	generation uint64
}

func (m *renewedMobility) LocalMACClaim(bd uint16, mac net.HardwareAddr) bgp.MACClaim {
	return bgp.MACClaim{Sequence: m.LocalMACSeq(bd, mac), Generation: m.generation}
}

func (m *renewedMobility) AdvanceLocalMACClaim(bd uint16, mac net.HardwareAddr, before bgp.MACClaim, seq uint32) bool {
	if before != m.LocalMACClaim(bd, mac) {
		return false
	}
	m.fakeMobility[mac.String()] = seq
	return true
}

type expiringMobility struct{ renewedMobility }

func (m *expiringMobility) LocalMACClaim(bd uint16, mac net.HardwareAddr) bgp.MACClaim {
	before := m.renewedMobility.LocalMACClaim(bd, mac)
	m.generation = 0
	return before
}

type displacingMobility struct{ fakeMobility }

func (m displacingMobility) LocalMACClaim(bd uint16, mac net.HardwareAddr) bgp.MACClaim {
	return bgp.MACClaim{Sequence: m.LocalMACSeq(bd, mac), Generation: 1, Displacing: true}
}

func TestTakeoverWaitsForRemoteWrite(t *testing.T) {
	h := newADHost(t, false)
	m := fakeMobility{adMAC.String(): 1}
	h.mobility = displacingMobility{m}
	h.learn()
	if len(h.a.pushed) != 0 {
		t.Fatal("started a local takeover during a remote write")
	}
	h.mobility = m
	h.OnLocalMAC(100, adMAC, true)
	h.want(t, "failed remote write", esiID{})
}

// A peer stands aside for the learn at zero and then withdraws between
// the batch's initial check and the forced replacement of this address.
func TestTakeoverRetryIRBOnClaimChange(t *testing.T) {
	h := newADHost(t, false)
	h.OnLocalNeigh(100, adMAC, h.ip, true)
	h.mobility = &expiringMobility{renewedMobility{fakeMobility{adMAC.String(): 0}, 1}}
	h.bds[100].unsettled[adMAC.String()] = false
	cfg := takeoverIRBConfig()
	h.SetBDIRB(100, cfg)
	if len(h.a.pushed) != 1 {
		t.Fatal("the old batch continued after release")
	}
	h.OnLocalNeigh(100, adMAC, h.ip, true)
	h.OnLocalNeigh(100, adMAC, h.ip, true)
	if len(h.a.pushed) != 2 || h.a.pushed[1].L3SRv6SID != cfg.L3Info.V4SID.String() {
		t.Fatalf("lost IRB change across claim release: %d pushes", len(h.a.pushed))
	}
}

func TestTakeoverStopsBatchOnSameNumberReclaim(t *testing.T) {
	h := newADHost(t, false)
	h.row.IsRemote = 1
	h.OnLocalNeigh(100, adMAC, h.ip, true)
	h.row.IsRemote = 0
	m := &renewedMobility{fakeMobility{adMAC.String(): 1}, 1}
	h.mobility = m
	h.evpn = &takeoverInstaller{h.a, func() { m.generation++ }}
	h.OnLocalMAC(100, adMAC, true)
	if len(h.a.pushed) != 1 || m.LocalMACSeq(100, adMAC) != 1 {
		t.Fatalf("old claim crossed a relearn: %d pushes, claim %v", len(h.a.pushed), m)
	}
}

func TestTakeoverStopsBatchOnClaimChange(t *testing.T) {
	for _, next := range []uint32{0, 2, 4} {
		h := newADHost(t, false)
		h.row.IsRemote = 1
		h.OnLocalNeigh(100, adMAC, h.ip, true)
		h.OnLocalNeigh(100, adMAC, netip.MustParseAddr("2001:db8::9"), true)
		h.row.IsRemote = 0
		seqs := fakeMobility{adMAC.String(): 1}
		h.mobility = seqs
		h.evpn = &takeoverInstaller{h.a, func() {
			if next == 0 {
				h.row.IsRemote = 1
				delete(seqs, adMAC.String())
			} else {
				seqs[adMAC.String()] = next
			}
		}}
		h.OnLocalMAC(100, adMAC, true)
		if len(h.a.pushed) != 1 || h.a.pushed[0].IPAddr != "" || seqs[adMAC.String()] != next {
			t.Fatalf("after claim changed to %d, sent %d routes, claim %v", next, len(h.a.pushed), seqs)
		}
	}
}

// Policy can refuse a replacement while leaving the old local route
// live. The next FDB announcement must retry the new IRB attributes
// even though neither the takeover sequence nor the ESI changed.
func TestTakeoverRetriesIRBReplacement(t *testing.T) {
	t.Run("learned", func(t *testing.T) { retryIRBReplacement(t, false, nil) })
	t.Run("neighbour outlives row", func(t *testing.T) { retryIRBReplacement(t, true, nil) })
	t.Run("neighbour returns after failed withdrawal", func(t *testing.T) {
		retryIRBReplacement(t, false, func(h *adHost) { h.OnLocalNeigh(100, adMAC, h.ip, false) })
	})
	t.Run("IRB returns after failed withdrawal", func(t *testing.T) {
		retryIRBReplacement(t, false, func(h *adHost) { h.ClearBDIRB(100) })
	})
}

// AddPath can report success on a policy withdrawal. Only the
// guarded methods report a refusal to the exporter.
type irbRetrySpeaker struct {
	*adRecorder
	reject     bool
	unclaimed  int
	restoreErr error
}

func (s *irbRetrySpeaker) PushSegmentMAC(r bgp.EVPNRoute) (uint32, error) {
	if s.reject {
		return 0, errors.New("policy refused replacement")
	}
	return r.MobilitySeq, s.PushEVPNMac(context.Background(), r)
}

func (s *irbRetrySpeaker) PushUnclaimedMAC(r bgp.EVPNRoute) error {
	s.unclaimed++
	if s.restoreErr != nil {
		return s.restoreErr
	}
	if s.reject {
		return bgp.ErrMACElsewhere
	}
	return s.PushEVPNMac(context.Background(), r)
}

func newIRBRetryHost(t *testing.T) (*adHost, *irbRetrySpeaker) {
	h := newADHost(t, false)
	h.mobility = fakeMobility{adMAC.String(): 2}
	speaker := &irbRetrySpeaker{adRecorder: h.a}
	h.evpn = speaker
	return h, speaker
}

func takeoverIRBConfig() *BDIRBExportConfig {
	return &BDIRBExportConfig{
		RouterMAC: "02:00:00:00:01:00",
		L3Info: L3IRBExportInfo{
			V4SID:       netip.MustParseAddr("fd00:1:1:101::"),
			L3ExportRTs: []string{"65000:200"}, Ready: true,
		},
	}
}

func TestTakeoverRejectedHostFreesSlot(t *testing.T) {
	h, speaker := newIRBRetryHost(t)
	st := h.bds[100]
	st.binding.MaxPrefixes = 1
	h.OnLocalNeigh(100, adMAC, h.ip, true)
	other := net.HardwareAddr{2, 0, 0, 0, 0, 10}
	h.entries[other.String()] = h.row
	h.OnLocalMAC(100, other, true)
	speaker.reject = true
	h.SetBDIRB(100, takeoverIRBConfig())
	if _, ok := st.advertisedHosts[h.kv]; !ok || st.waiting.Len() != 1 {
		t.Fatal("the old route must keep its slot while the learned row remains")
	}
	delete(h.entries, adMAC.String())
	h.mobility = fakeMobility{}
	h.a.hostErr = errors.New("withdrawal failed")
	h.OnLocalNeigh(100, adMAC, h.ip, true)
	if _, ok := st.advertisedHosts[h.kv]; !ok || st.waiting.Len() != 1 || speaker.unclaimed != 0 {
		t.Fatal("a failed withdrawal must keep the slot and defer the restore")
	}
	h.a.hostErr = nil
	h.OnLocalNeigh(100, adMAC, h.ip, true)
	if _, ok := st.advertised[st.macKey(other.String())]; !ok || len(st.advertisedHosts) != 0 {
		t.Fatalf("rejected restore blocked the waiting MAC: %v, hosts %v", st.advertised, st.advertisedHosts)
	}
	h.settleHosts()
	speaker.reject = false
	h.OnLocalMAC(100, other, false)
	if _, ok := st.advertisedHosts[h.kv]; !ok || speaker.unclaimed != 2 {
		t.Fatalf("lost the guarded retry: hosts %v, checks %d", st.advertisedHosts, speaker.unclaimed)
	}
}

// A full IRB reconciliation can visit a waiting neighbour before the
// rejected replacement frees its slot. Neither host has an FDB row left.
func TestTakeoverRefillAfterIRBReconcile(t *testing.T) {
	h, speaker := newIRBRetryHost(t)
	st := h.bds[100]
	st.binding.MaxPrefixes = 1
	h.OnLocalNeigh(100, adMAC, h.ip, true)
	first := net.HardwareAddr{2, 0, 0, 0, 0, 1}
	ip := netip.MustParseAddr("192.0.2.1")
	h.OnLocalNeigh(100, first, ip, true)
	speaker.reject = true
	cfg := takeoverIRBConfig()
	h.SetBDIRB(100, cfg)
	delete(h.entries, adMAC.String())
	h.mobility = fakeMobility{}
	h.SetBDIRB(100, cfg)
	key := st.macKey(first.String())
	key.IPAddr = ip.String()
	if _, ok := st.advertisedHosts[key]; !ok || st.waitingHosts.Len() != 0 || speaker.unclaimed != 1 {
		t.Fatalf("waiting neighbour missed its slot: hosts %v, checks %d", st.advertisedHosts, speaker.unclaimed)
	}
}

// NeighWatcher suppresses a refresh of the same binding. A surviving
// neighbour can have no more events after its learned row expires.
func TestTakeoverRetryWithoutNeighbourEvent(t *testing.T) {
	h, speaker := newIRBRetryHost(t)
	h.learn()
	speaker.reject = true
	cfg := takeoverIRBConfig()
	h.SetBDIRB(100, cfg)
	delete(h.entries, adMAC.String())
	h.mobility = fakeMobility{}
	speaker.reject = false
	h.WithdrawGoneMACs()
	h.WithdrawGoneMACs()
	if speaker.unclaimed != 1 || len(h.a.pushed) != 3 {
		t.Fatalf("expected one guarded retry, got %d checks and %d pushes", speaker.unclaimed, len(h.a.pushed))
	}
	if r := h.a.pushed[2]; r.L3SRv6SID != cfg.L3Info.V4SID.String() || r.MobilitySeq != 0 {
		t.Fatalf("replacement SID %q, sequence %d", r.L3SRv6SID, r.MobilitySeq)
	}
}

// One neighbour's retry can restore both addresses with the new IRB
// config. Forcing either through AddPath again would bypass the peer check.
func TestTakeoverGuardedIRBReconcile(t *testing.T) {
	h, speaker := newIRBRetryHost(t)
	h.OnLocalNeigh(100, adMAC, h.ip, true)
	h.OnLocalNeigh(100, adMAC, netip.MustParseAddr("2001:db8::9"), true)
	cfg := takeoverIRBConfig()
	cfg.L3Info.V6SID = netip.MustParseAddr("fd00:1:1:102::")
	speaker.reject = true
	h.SetBDIRB(100, cfg)
	delete(h.entries, adMAC.String())
	h.mobility = fakeMobility{}
	h.WithdrawGoneMACs()
	if len(h.bds[100].advertisedHosts) != 0 || len(h.a.pushed) != 2 {
		t.Fatal("expected both guarded retries to be refused")
	}
	speaker.reject = false
	speaker.unclaimed = 0
	cfg.L3Info.L3ExportRTs = []string{"65000:201"}
	h.SetBDIRB(100, cfg)
	if speaker.unclaimed != 2 || len(h.a.pushed) != 4 {
		t.Fatalf("expected two guarded updates only, got %d checks and %d updates", speaker.unclaimed, len(h.a.pushed)-2)
	}
}

func TestTakeoverIRBRetryOnRememberedSegment(t *testing.T) {
	for _, covered := range []bool{true, false} {
		h := newADHost(t, true)
		if !covered {
			h.ad.segments[adID].covered[100] = false
		}
		h.mobility = fakeMobility{adMAC.String(): 2}
		speaker := &irbRetrySpeaker{adRecorder: h.a}
		h.evpn = speaker
		h.learn()
		speaker.reject = true
		h.SetBDIRB(100, takeoverIRBConfig())
		delete(h.entries, adMAC.String())
		// The FDB pass runs before the applier releases sequence 2.
		speaker.reject = false
		h.OnLocalNeigh(100, adMAC, h.ip, true)
		h.mobility = fakeMobility{}
		h.OnLocalNeigh(100, adMAC, h.ip, true)
		if speaker.unclaimed != 1 || len(h.a.pushed) != 3 {
			t.Fatalf("covered=%v: got %d checks and %d pushes", covered, speaker.unclaimed, len(h.a.pushed))
		}
		if r := h.a.pushed[2]; r.MobilitySeq != 0 || (r.ESI == adID) != covered {
			t.Fatalf("covered=%v: replacement with sequence %d, ESI %x", covered, r.MobilitySeq, r.ESI)
		}
	}
}

type movingHostSpeaker struct {
	*adRecorder
	row *bpf.FdbEntry
}

func (s movingHostSpeaker) PushEVPNMac(ctx context.Context, r bgp.EVPNRoute) error {
	s.row.IsRemote = 1
	return s.adRecorder.PushEVPNMac(ctx, r)
}

func TestIRBReconcileRechecksRowBetweenAddresses(t *testing.T) {
	h := newADHost(t, false)
	h.SetBDIRB(100, &BDIRBExportConfig{})
	h.OnLocalNeigh(100, adMAC, h.ip, true)
	h.OnLocalNeigh(100, adMAC, netip.MustParseAddr("192.0.2.10"), true)
	h.evpn = movingHostSpeaker{h.a, h.row}
	h.SetBDIRB(100, takeoverIRBConfig())
	if len(h.a.pushed) != 1 {
		t.Fatalf("sent %d routes after a peer took the first learn", len(h.a.pushed))
	}
}

func TestTakeoverBoundsRejectedHostRetries(t *testing.T) {
	const addresses = 12
	h, speaker := newIRBRetryHost(t)
	for i := range addresses {
		h.OnLocalNeigh(100, adMAC, netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)}), true)
	}
	cfg := takeoverIRBConfig()
	speaker.reject = true
	h.SetBDIRB(100, cfg)
	delete(h.entries, adMAC.String())
	h.mobility = fakeMobility{}
	check := func(pass string) {
		t.Helper()
		if n := speaker.unclaimed; n < addresses || n > 2*addresses {
			t.Errorf("%s: %d guarded attempts for %d addresses", pass, n, addresses)
		}
		speaker.unclaimed = 0
	}
	h.WithdrawGoneMACs()
	check("FDB pass")
	cfg.L3Info.L3ExportRTs = []string{"65000:201"}
	h.SetBDIRB(100, cfg)
	check("new IRB config")
	speaker.reject = false
	h.settleHosts()
	if len(h.bds[100].advertisedHosts) != addresses || speaker.unclaimed != addresses {
		t.Fatal("lost a retry after the refusal ended")
	}
}

func TestTakeoverRetryAfterRestoreError(t *testing.T) {
	h, speaker := newIRBRetryHost(t)
	h.learn()
	speaker.reject = true
	h.SetBDIRB(100, takeoverIRBConfig())
	delete(h.entries, adMAC.String())
	h.mobility = fakeMobility{}
	speaker.reject = false
	speaker.restoreErr = errors.New("session unavailable")
	h.WithdrawGoneMACs()
	if _, held := h.bds[100].advertisedHosts[h.kv]; held {
		t.Fatal("claimed a failed restore")
	}
	speaker.restoreErr = nil
	h.WithdrawGoneMACs()
	if _, held := h.bds[100].advertisedHosts[h.kv]; !held || len(h.a.pushed) != 3 {
		t.Fatal("lost the retry after withdrawing the previous publication")
	}
}

func retryIRBReplacement(t *testing.T, aged bool, remove func(*adHost)) {
	h, speaker := newIRBRetryHost(t)
	cfg := takeoverIRBConfig()
	cfg.L3Info.V4SID = netip.MustParseAddr("fd00:1:1:100::")
	h.SetBDIRB(100, cfg)
	h.learn()
	speaker.reject = true
	cfg.L3Info.V4SID = netip.MustParseAddr("fd00:1:1:101::")
	h.SetBDIRB(100, cfg)
	if len(h.a.pushed) != 2 || h.bds[100].advertisedHosts[h.kv].seq != 2 {
		t.Fatal("failed replacement lost the previous advertisement")
	}
	want := uint32(2)
	if aged {
		delete(h.entries, adMAC.String())
		h.mobility = fakeMobility{}
		h.OnLocalNeigh(100, adMAC, h.ip, true)
		if _, held := h.bds[100].advertisedHosts[h.kv]; held || !h.bds[100].retryIRB[h.kv] {
			t.Fatal("second refusal lost the retry or retained the old publication")
		}
		speaker.reject = false
		h.OnLocalNeigh(100, adMAC, h.ip, true)
		h.OnLocalNeigh(100, adMAC, h.ip, true)
		want = 0
	} else if remove != nil {
		h.a.hostErr = errors.New("withdrawal failed")
		remove(h)
		h.SetBDIRB(100, cfg)
		h.a.hostErr = nil
		speaker.reject = false
		h.OnLocalNeigh(100, adMAC, h.ip, true)
		h.OnLocalMAC(100, adMAC, true)
	} else {
		speaker.reject = false
		h.OnLocalMAC(100, adMAC, true)
		h.OnLocalMAC(100, adMAC, true)
	}
	if aged && speaker.unclaimed != 2 {
		t.Fatalf("got %d peer checks after aging, want two", speaker.unclaimed)
	}
	if len(h.a.pushed) != 3 {
		t.Fatalf("got %d successful pushes, want MAC, host and one replacement", len(h.a.pushed))
	}
	if r := h.a.pushed[2]; r.L3SRv6SID != cfg.L3Info.V4SID.String() || r.MobilitySeq != want {
		t.Fatalf("replacement SID %q, sequence %d", r.L3SRv6SID, r.MobilitySeq)
	}
}

// A policy that replaces all extended communities can retain the
// route targets but remove the requested mobility number.
func TestTakeoverRetriesLowerInstalledSequence(t *testing.T) {
	h := newADHost(t, false)
	seqs := fakeMobility{adMAC.String(): 1}
	h.mobility = seqs
	installer := &installedSeq{h.a, 0}
	h.evpn = installer
	h.OnLocalNeigh(100, adMAC, h.ip, true)
	if got, ok := h.bds[100].advertisedHosts[h.kv]; !ok || got.seq != 0 || seqs[adMAC.String()] != 1 {
		t.Fatalf("publication %+v, present %t, claims %v", got, ok, seqs)
	}
	installer.seq = 1
	h.OnLocalMAC(100, adMAC, true)
	h.OnLocalMAC(100, adMAC, true)
	if len(h.a.pushed) != 3 || h.a.pushed[2].IPAddr != h.kv.IPAddr || h.bds[100].advertisedHosts[h.kv].seq != 1 {
		t.Fatalf("expected one correction, got %d pushes and hosts %v", len(h.a.pushed), h.bds[100].advertisedHosts)
	}
}
