package apply

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cilium/ebpf"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/netresource"
	"github.com/takehaya/vinbero/pkg/vinbero"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

// sharedEsiMap is esi_map in memory, shared by the applier and the
// Ethernet Segment book. SetEsiDfPe reads and writes the entry in two steps,
// as bpf.MapOperations does, and calls between once, between the two.
type sharedEsiMap struct {
	mu      sync.Mutex
	m       map[[bpf.ESILen]byte]bpf.EsiEntry
	between func()
	fail    string
}

func (s *sharedEsiMap) CreateEsi(esi [bpf.ESILen]byte, e *bpf.EsiEntry) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail == "replay write" {
		s.fail = ""
		return errors.New("write failed")
	}
	s.m[esi] = *e
	return nil
}

func (s *sharedEsiMap) DeleteEsi(esi [bpf.ESILen]byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.m[esi]; !ok {
		return fmt.Errorf("delete esi: %w", ebpf.ErrKeyNotExist)
	}
	delete(s.m, esi)
	return nil
}

func (s *sharedEsiMap) GetEsi(esi [bpf.ESILen]byte) (*bpf.EsiEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail == "read outage" {
		return nil, errors.New("map unavailable")
	}
	if s.fail == "replay read" {
		s.fail = ""
		return nil, errors.New("read failed")
	}
	e, ok := s.m[esi]
	if !ok {
		return nil, fmt.Errorf("lookup esi: %w", ebpf.ErrKeyNotExist)
	}
	return &e, nil
}

func (s *sharedEsiMap) SetEsiDfPe(esi [bpf.ESILen]byte, df [bpf.IPv6AddrLen]byte) (*bpf.EsiEntry, error) {
	e, err := s.GetEsi(esi)
	if err != nil {
		return nil, err
	}
	if f := s.between; f != nil {
		s.between = nil
		f()
	}
	e.DfPeSrcAddr = df
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail == "replay write" {
		s.fail = ""
		return nil, errors.New("write failed")
	}
	s.m[esi] = *e
	return e, nil
}

// headendOnSharedEsi is fakeHeadend with esi_map replaced by a sharedEsiMap.
type headendOnSharedEsi struct {
	*fakeHeadend
	esi *sharedEsiMap
}

func (h headendOnSharedEsi) GetEsi(esi [bpf.ESILen]byte) (*bpf.EsiEntry, error) {
	return h.esi.GetEsi(esi)
}

func (h headendOnSharedEsi) SetEsiDfPe(esi [bpf.ESILen]byte, df [bpf.IPv6AddrLen]byte) (*bpf.EsiEntry, error) {
	return h.esi.SetEsiDfPe(esi, df)
}

// An RT4 that elects a DF while `es delete` removes the segment must not
// write the deleted entry back: election writes through the Ethernet
// Segment book, under the lock its deletes take, so the delete waits for
// the write and removes the entry after it.
func TestApplier_EVPNDFWriteDoesNotRestoreDeletedSegment(t *testing.T) {
	fh := newFakeHeadend()
	shared := &sharedEsiMap{m: map[[bpf.ESILen]byte]bpf.EsiEntry{}}
	book := vinbero.NewEthernetSegments(shared, nil, nil)
	if err := book.Create(testESI, &bpf.EsiEntry{
		LocalAttached:  1,
		LocalPeSrcAddr: netip.MustParseAddr("fd00:1:1::").As16(),
	}, ""); err != nil {
		t.Fatal(err)
	}
	a := NewApplier(headendOnSharedEsi{fh, shared}, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	a.SetESBook(book)

	deleted := make(chan error, 1)
	shared.between = func() {
		go func() {
			_, err := book.Delete(testESI)
			deleted <- err
		}()
		// Without the book's lock the delete finishes here, before the
		// election writes the entry it read.
		select {
		case err := <-deleted:
			deleted <- err
		case <-time.After(200 * time.Millisecond):
		}
	}
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt4(testESI, "fc00::1")})
	if err := <-deleted; err != nil {
		t.Fatalf("delete: %v", err)
	}
	if e, err := shared.GetEsi(testESI); !errors.Is(err, ebpf.ErrKeyNotExist) {
		t.Fatalf("the deleted segment is back in esi_map: %+v, %v", e, err)
	}
}

// fakeDFBook is an Ethernet Segment book over fakeHeadend's esi_map that
// holds the DF the operator gave.
type fakeDFBook struct {
	advertised bool // an auto-advertised RT4 leaves the DF to election
	fh         *fakeHeadend
	operator   map[[bpf.ESILen]byte][bpf.IPv6AddrLen]byte
}

func (b *fakeDFBook) WriteDF(esi [bpf.ESILen]byte, _, df [16]byte, _ bool) ([16]byte, error) {
	_, err := b.fh.SetEsiDfPe(esi, df)
	return [16]byte{}, err
}

func (*fakeDFBook) BeginOperatorWrite([bpf.ESILen]byte) func() ([16]byte, [16]byte) { return nil }

func (b *fakeDFBook) DFLocalPE(esi [bpf.ESILen]byte) (netip.Addr, bool) {
	if e := b.fh.esis[esi]; e != nil && e.IsLocalAttached() && e.DfMode != bpf.DFRFC7432 {
		return netip.AddrFrom16(e.LocalPeSrcAddr), true
	}
	return netip.Addr{}, true
}

type dfBookMaps struct{ *fakeHeadend }

func (m dfBookMaps) GetEsi(id [bpf.ESILen]byte) (*bpf.EsiEntry, error) {
	e, err := m.fakeHeadend.GetEsi(id)
	if err != nil {
		return nil, err
	}
	copy := *e
	return &copy, nil
}

func (m dfBookMaps) CreateEsi(id [bpf.ESILen]byte, entry *bpf.EsiEntry) error {
	m.esis[id] = entry
	return nil
}

func (m dfBookMaps) DeleteEsi(id [bpf.ESILen]byte) error {
	delete(m.esis, id)
	return nil
}

func useDFBook(t *testing.T, a *Applier, f *fakeHeadend, advertised bool) *vinbero.EthernetSegments {
	t.Helper()
	book := vinbero.NewEthernetSegments(dfBookMaps{f}, nil, nil)
	book.SetRT4AutoAdvertise(advertised)
	if err := book.Create(testESI, f.esis[testESI], "10.0.0.1:1"); err != nil {
		t.Fatal(err)
	}
	a.SetESBook(book)
	return book
}

func displaced(book *vinbero.EthernetSegments) [16]byte {
	_, mark := book.ReplyEntry(testESI)
	return mark
}

func (b *fakeDFBook) OperatorDF(esi [bpf.ESILen]byte) ([bpf.IPv6AddrLen]byte, bool) {
	df, ok := b.operator[esi]
	return df, ok && !b.advertised
}

func TestLegacyDFReplacementFlaps(t *testing.T) {
	a, f := evpnApplier(t)
	seedLocalEsi(f, testESI, "2001:db8::2")
	e := f.esis[testESI]
	book := useDFBook(t, a, f, true)
	core, logs := observer.New(zap.InfoLevel)
	a.logger = zap.New(core)
	peer := bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt4(testESI, "2001:db8::1")}
	// Reissuing the same choice permits exactly one more replacement.
	for want := 1; want <= 2; want++ {
		if err := a.WriteOperatorDF(testESI, func() error {
			_, err := book.SetDF(testESI, e.LocalPeSrcAddr)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		for range 3 {
			peer.IsWithdraw = false
			a.Apply(peer)
			if dfAddr(f, testESI) != "2001:db8::1" {
				t.Fatal("peer did not take over")
			}
			peer.IsWithdraw = true
			a.Apply(peer)
			if e.DfPeSrcAddr != e.LocalPeSrcAddr || logs.FilterMessage("EVPN election replaced manual DF").Len() != want {
				t.Fatalf("want %d replacements across flaps, got %v", want, logs.All())
			}
		}
	}
}

func TestLegacyDFReplacementRestart(t *testing.T) {
	for range 2 {
		a, f := evpnApplier(t)
		seedLocalEsi(f, testESI, "2001:db8::1")
		e := f.esis[testESI]
		e.DfPeSrcAddr = netip.MustParseAddr("2001:db8::2").As16()
		useDFBook(t, a, f, true)
		core, logs := observer.New(zap.InfoLevel)
		a.logger = zap.New(core)
		a.ElectRestoredDF(testESI)
		if e.DfPeSrcAddr != e.LocalPeSrcAddr || logs.FilterMessage("EVPN election replaced manual DF").Len() != 0 {
			t.Fatalf("restore should silently elect the local PE: %v", logs.All())
		}
	}
}

func TestLegacyDFReplacementDuringSave(t *testing.T) {
	a, f := evpnApplier(t)
	seedLocalEsi(f, testESI, "2001:db8::2")
	e := f.esis[testESI]
	book := useDFBook(t, a, f, true)
	core, logs := observer.New(zap.InfoLevel)
	a.logger = zap.New(core)
	// Renew an active choice. The peer arrives while the save is pending.
	for _, overlap := range []bool{false, true} {
		err := a.WriteOperatorDF(testESI, func() error {
			if _, err := book.SetDF(testESI, e.LocalPeSrcAddr); err != nil {
				return err
			}
			if overlap {
				a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt4(testESI, "2001:db8::1")})
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if dfAddr(f, testESI) != "2001:db8::1" || displaced(book) != e.LocalPeSrcAddr ||
		logs.FilterMessage("EVPN election replaced manual DF").Len() != 0 {
		t.Fatalf("expected only the response to report replacement: %v", logs.All())
	}
}

func TestLegacyDFReplacementPrevious(t *testing.T) {
	a, f := evpnApplier(t)
	seedLocalEsi(f, testESI, "2001:db8::1")
	e := f.esis[testESI]
	manual := netip.MustParseAddr("2001:db8::2").As16()
	book := useDFBook(t, a, f, true)
	if err := a.WriteOperatorDF(testESI, func() error { _, err := book.SetDF(testESI, manual); return err }); err != nil {
		t.Fatal(err)
	}
	// The map already held another DF when this election read it.
	e.DfPeSrcAddr = netip.MustParseAddr("2001:db8::3").As16()
	core, logs := observer.New(zap.InfoLevel)
	a.logger = zap.New(core)
	a.LegacyRT4Changed(testESI, netip.AddrFrom16(e.LocalPeSrcAddr))
	if e.DfPeSrcAddr != e.LocalPeSrcAddr || logs.FilterMessage("EVPN election replaced manual DF").Len() != 0 {
		t.Fatalf("the previous DF was not the operator's choice: %v", logs.All())
	}
}

func TestLegacyDFReplacementLog(t *testing.T) {
	for _, local := range []bool{true, false} {
		p := newESISpeaker(t, 1, false)
		e := p.esis[testESI]
		manual := netip.MustParseAddr("2001:db8::2").As16()
		e.DfPeSrcAddr = manual
		book := useDFBook(t, p.a, p.fakeHeadend, false)
		peer := bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt4(testESI, "2001:db8::2")}
		// The applier already knows a peer when the operator sets the DF.
		p.a.Apply(peer)
		if err := p.a.WriteOperatorDF(testESI, func() error { _, err := book.SetDF(testESI, manual); return err }); err != nil {
			t.Fatal(err)
		}
		core, logs := observer.New(zap.InfoLevel)
		p.a.logger = zap.New(core)
		if local {
			p.exp.CircuitPortChanged(7, false)
			p.exp.CircuitPortChanged(7, true)
		} else {
			peer.IsWithdraw = true
			p.a.Apply(peer)
			p.a.Apply(peer)
		}
		replaced := logs.FilterField(zap.String("esi", bpf.FormatESI(testESI))).
			FilterField(zap.String("operator_df", "2001:db8::2")).
			FilterField(zap.String("elected_df", "2001:db8::1"))
		if replaced.Len() != 1 {
			t.Errorf("local=%t: expected one replacement, got %v", local, logs.All())
		}
	}
}

// A DF the operator gave stays while no other PE's RT4 of the segment is
// there, as on a PE whose BGP carries no EVPN: electing itself, every PE of
// the segment would forward BUM. An RT4 hands the DF to election, and once
// its RT4s are gone election elects this PE, as before (the operator's DF
// may be the PE that went away), until the operator writes the segment
// again.
func TestApplier_EVPNDFKeepsOperatorDFUntilRT4(t *testing.T) {
	a, fh := evpnApplier(t)
	seedLocalEsi(fh, testESI, "fd00:1:1::")
	a.SetESBook(&fakeDFBook{fh: fh, operator: map[[bpf.ESILen]byte][bpf.IPv6AddrLen]byte{
		testESI: netip.MustParseAddr("fd00:9:9::").As16(),
	}})

	a.ReelectDF(testESI) // es create --df-pe fd00:9:9::
	if got := dfAddr(fh, testESI); got != "fd00:9:9::" {
		t.Fatalf("DF = %s without RT4s, want the operator's fd00:9:9::", got)
	}
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt4(testESI, "fd00:2:2::")})
	if got := dfAddr(fh, testESI); got != "fd00:1:1::" {
		t.Errorf("DF = %s with an RT4, want the elected fd00:1:1::", got)
	}
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: rt4(testESI, "fd00:2:2::")})
	if got := dfAddr(fh, testESI); got != "fd00:1:1::" {
		t.Errorf("DF = %s after the RT4 is withdrawn, want this PE fd00:1:1::", got)
	}
	a.ReelectDF(testESI) // es create again
	if got := dfAddr(fh, testESI); got != "fd00:9:9::" {
		t.Errorf("DF = %s after the operator writes the segment again, want fd00:9:9::", got)
	}
}

// A kept DF that is another PE is logged at Warn: when that PE is down, no
// PE forwards BUM to the segment. One that is this PE is not.
func TestApplier_EVPNDFWarnsWhenKeptDFIsAnotherPE(t *testing.T) {
	for _, tc := range []struct {
		operator string
		warns    int
	}{{"fd00:9:9::", 1}, {"fd00:1:1::", 0}} {
		a, fh := evpnApplier(t)
		core, logs := observer.New(zap.WarnLevel)
		a.logger = zap.New(core)
		seedLocalEsi(fh, testESI, "fd00:1:1::")
		a.SetESBook(&fakeDFBook{fh: fh, operator: map[[bpf.ESILen]byte][bpf.IPv6AddrLen]byte{
			testESI: netip.MustParseAddr(tc.operator).As16(),
		}})
		a.ReelectDF(testESI)
		if got := logs.FilterMessageSnippet("EVPN DF kept").Len(); got != tc.warns {
			t.Errorf("operator DF %s: %d warnings, want %d", tc.operator, got, tc.warns)
		}
	}
}

// Without a DF from the operator, a PE with no RT4 to elect from elects
// itself, as before.
func TestApplier_EVPNDFWithoutOperatorDFElectsLocal(t *testing.T) {
	a, fh := evpnApplier(t)
	seedLocalEsi(fh, testESI, "fd00:1:1::")
	a.SetESBook(&fakeDFBook{fh: fh})
	a.ReelectDF(testESI)
	if got := dfAddr(fh, testESI); got != "fd00:1:1::" {
		t.Errorf("DF = %s, want this PE fd00:1:1::", got)
	}
}

// es df-set after RT4s came and went gives the DF to the operator again: a
// later RT4 event with no other PE to elect from keeps it.
func TestApplier_EVPNDFOperatorSetAfterRT4sWentKeepsIt(t *testing.T) {
	a, fh := evpnApplier(t)
	seedLocalEsi(fh, testESI, "fd00:1:1::")
	book := &fakeDFBook{fh: fh, operator: map[[bpf.ESILen]byte][bpf.IPv6AddrLen]byte{}}
	a.SetESBook(book)
	a.ReelectDF(testESI)
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt4(testESI, "fc00::1")})
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: rt4(testESI, "fc00::1")})
	if got := dfAddr(fh, testESI); got != "fd00:1:1::" {
		t.Fatalf("precondition: DF = %s, want this PE", got)
	}
	op := netip.MustParseAddr("fd00:9:9::").As16()
	if err := a.WriteOperatorDF(testESI, func() error { // es df-set fd00:9:9::
		book.operator[testESI] = op
		_, err := fh.SetEsiDfPe(testESI, op)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	// Another event of the segment with no other PE: the withdraw of a
	// path that is gone already.
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: rt4(testESI, "fc00::1")})
	if got := dfAddr(fh, testESI); got != "fd00:9:9::" {
		t.Errorf("DF = %s after df-set, want the operator's fd00:9:9::", got)
	}
}

// The operator's writes wait for the state file, so they run outside the
// election lock: an RT4 of any segment, this one included, is applied while
// one is in flight.
func TestApplier_EVPNDFOperatorWriteDoesNotHoldElection(t *testing.T) {
	for name, run := range map[string]func(*Applier, [bpf.ESILen]byte, func() error) error{
		"es create or delete": (*Applier).WriteOperatorES,
		"es df-set":           (*Applier).WriteOperatorDF,
	} {
		t.Run(name, func(t *testing.T) {
			a, fh := evpnApplier(t)
			seedLocalEsi(fh, testESI, "fd00:1:1::")
			a.SetESBook(&fakeDFBook{fh: fh})
			applied := make(chan struct{})
			err := run(a, testESI, func() error { // waits for the disk
				go func() {
					a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt4(testESI, "fd00:0:1::")})
					close(applied)
				}()
				select {
				case <-applied:
				case <-time.After(5 * time.Second):
					t.Error("the RT4 waited for the operator's write")
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			<-applied
		})
	}
}

// An RT4 elected while es create's write was in flight, and the write
// failed and put the previous entry back, DF included: election runs again,
// so the DF follows the RT4 and not the entry put back. The same after a
// failed es delete, while whose write the RT4 found no entry to elect for.
func TestApplier_EVPNDFElectsAgainAfterAFailedWrite(t *testing.T) {
	for name, deleted := range map[string]bool{"es create": false, "es delete": true} {
		t.Run(name, func(t *testing.T) {
			a, fh := evpnApplier(t)
			seedLocalEsi(fh, testESI, "fd00:1:1::")
			a.SetESBook(&fakeDFBook{fh: fh})
			a.ReelectDF(testESI)
			prev := *fh.esis[testESI]
			err := a.WriteOperatorES(testESI, func() error {
				if deleted {
					delete(fh.esis, testESI)
				}
				a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt4(testESI, "fd00:0:1::")})
				fh.esis[testESI] = &prev // the save failed: the entry goes back
				return errors.New("the state file is not written")
			})
			if err == nil {
				t.Fatal("the failed write's error is lost")
			}
			if got := dfAddr(fh, testESI); got != "fd00:0:1::" {
				t.Errorf("DF = %s after the failed write, want fd00:0:1:: elected from the RT4", got)
			}
		})
	}
}

// es df-set after RT4s came and went, while an event of the segment
// elects: it read the old DF, so election runs again once the operator's
// DF is written, and keeps it.
func TestApplier_EVPNDFOperatorSetKeepsItOverAnElectionMeanwhile(t *testing.T) {
	a, fh := evpnApplier(t)
	seedLocalEsi(fh, testESI, "fd00:1:1::")
	book := &fakeDFBook{fh: fh, operator: map[[bpf.ESILen]byte][bpf.IPv6AddrLen]byte{}}
	a.SetESBook(book)
	a.ReelectDF(testESI)
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt4(testESI, "fc00::1")})
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: rt4(testESI, "fc00::1")})
	op := netip.MustParseAddr("fd00:9:9::").As16()
	if err := a.WriteOperatorDF(testESI, func() error { // es df-set fd00:9:9::
		book.operator[testESI] = op
		if _, err := fh.SetEsiDfPe(testESI, op); err != nil {
			return err
		}
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: rt4(testESI, "fc00::1")})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if got := dfAddr(fh, testESI); got != "fd00:9:9::" {
		t.Errorf("DF = %s after df-set, want the operator's fd00:9:9::", got)
	}
}

// The operator's writes run one at a time: a second write that begins while
// the first is in flight does not take over its record of the elections
// meanwhile, so when the first fails it still elects again for the RT4 that
// came during it.
func TestApplier_EVPNDFOperatorWritesRunOneAtATime(t *testing.T) {
	a, fh := evpnApplier(t)
	seedLocalEsi(fh, testESI, "fd00:1:1::")
	a.SetESBook(&fakeDFBook{fh: fh})
	a.ReelectDF(testESI)
	prev := *fh.esis[testESI]
	other := [bpf.ESILen]byte{0x01, 9}
	firstDone, secondDone := make(chan struct{}), make(chan error)
	err := a.WriteOperatorES(testESI, func() error {
		go func() {
			secondDone <- a.WriteOperatorES(other, func() error {
				<-firstDone // its save waits for the first one's
				return nil
			})
		}()
		time.Sleep(50 * time.Millisecond) // the second one begins meanwhile
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt4(testESI, "fd00:0:1::")})
		fh.esis[testESI] = &prev // the save failed: the entry goes back
		return errors.New("the state file is not written")
	})
	close(firstDone)
	if err == nil {
		t.Fatal("the failed write's error is lost")
	}
	if err := <-secondDone; err != nil {
		t.Fatal(err)
	}
	if got := dfAddr(fh, testESI); got != "fd00:0:1::" {
		t.Errorf("DF = %s after the failed write, want fd00:0:1:: elected from the RT4", got)
	}
}

// Two es df-set of one segment at once: the first one's elections, its
// own follow-up included, are not the second one's, so the second's DF is
// not elected over at once.
func TestApplier_EVPNDFOverlappingOperatorWritesKeepTheirOwnElections(t *testing.T) {
	a, fh := evpnApplier(t)
	seedLocalEsi(fh, testESI, "fd00:1:1::")
	book := &fakeDFBook{fh: fh, operator: map[[bpf.ESILen]byte][bpf.IPv6AddrLen]byte{}}
	a.SetESBook(book)
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt4(testESI, "fd00:2:2::")})
	aDone, bDone := make(chan struct{}), make(chan error)
	y := netip.MustParseAddr("fd00:2:2::").As16()
	if err := a.WriteOperatorDF(testESI, func() error { // an es df-set whose write elects
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt4(testESI, "fd00:2:2::")})
		go func() {
			bDone <- a.WriteOperatorDF(testESI, func() error { // es df-set fd00:2:2::
				<-aDone // its save waits for the first one's
				book.operator[testESI] = y
				_, err := fh.SetEsiDfPe(testESI, y)
				return err
			})
		}()
		time.Sleep(50 * time.Millisecond) // the second one begins meanwhile
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	close(aDone)
	if err := <-bDone; err != nil {
		t.Fatal(err)
	}
	if got := dfAddr(fh, testESI); got != "fd00:2:2::" {
		t.Errorf("DF = %s after the second df-set, want its fd00:2:2:: until the next RT4", got)
	}
}

// es create's write elects again once it succeeded, inside the write, so an
// es df-set that follows is not elected over by it: the DF the df-set gives
// holds until the next RT4.
func TestApplier_EVPNDFCreateElectsBeforeTheNextOperatorWrite(t *testing.T) {
	a, fh := evpnApplier(t)
	book := &fakeDFBook{fh: fh, operator: map[[bpf.ESILen]byte][bpf.IPv6AddrLen]byte{}}
	a.SetESBook(book)
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt4(testESI, "fd00:0:2::")})
	if err := a.WriteOperatorES(testESI, func() error { // es create
		seedLocalEsi(fh, testESI, "fd00:1:1::")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if got := dfAddr(fh, testESI); got != "fd00:0:2::" {
		t.Fatalf("DF = %s after the create, want fd00:0:2:: elected from the RT4 that came before it", got)
	}
}

// An RT4 that elects while es create gives the segment another
// local_pe_src_addr must not write the old entry back: the create waits for
// the election's write and its entry stays.
func TestApplier_EVPNDFWriteDoesNotRevertCreate(t *testing.T) {
	fh := newFakeHeadend()
	shared := &sharedEsiMap{m: map[[bpf.ESILen]byte]bpf.EsiEntry{}}
	book := vinbero.NewEthernetSegments(shared, nil, nil)
	entry := func(local string) *bpf.EsiEntry {
		return &bpf.EsiEntry{LocalAttached: 1, LocalPeSrcAddr: netip.MustParseAddr(local).As16()}
	}
	if err := book.Create(testESI, entry("fd00:1:1::"), ""); err != nil {
		t.Fatal(err)
	}
	a := NewApplier(headendOnSharedEsi{fh, shared}, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	a.SetESBook(book)

	created := make(chan error, 1)
	shared.between = func() {
		go func() { created <- book.Create(testESI, entry("fd00:1:5::"), "") }()
		select {
		case err := <-created:
			created <- err
		case <-time.After(200 * time.Millisecond):
		}
	}
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt4(testESI, "fc00::1")})
	if err := <-created; err != nil {
		t.Fatalf("create: %v", err)
	}
	e, err := shared.GetEsi(testESI)
	if err != nil || e.LocalPeSrcAddr != netip.MustParseAddr("fd00:1:5::").As16() {
		t.Fatalf("entry after the create = %+v, %v; want local_pe_src_addr fd00:1:5::", e, err)
	}
}

// es df-set while RT4s of other PEs are there leaves the DF to election:
// when they are withdrawn it elects this PE, as the operator's DF may be
// the PE that went away.
func TestApplier_EVPNDFOperatorSetWithRT4sLeavesElection(t *testing.T) {
	a, fh := evpnApplier(t)
	seedLocalEsi(fh, testESI, "fd00:1:1::")
	book := &fakeDFBook{fh: fh, operator: map[[bpf.ESILen]byte][bpf.IPv6AddrLen]byte{}}
	a.SetESBook(book)
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt4(testESI, "fd00:2:2::")})
	op := netip.MustParseAddr("fd00:2:2::").As16()
	if err := a.WriteOperatorDF(testESI, func() error { // es df-set fd00:2:2::
		book.operator[testESI] = op
		_, err := fh.SetEsiDfPe(testESI, op)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: rt4(testESI, "fd00:2:2::")})
	if got := dfAddr(fh, testESI); got != "fd00:1:1::" {
		t.Errorf("DF = %s after the RT4 of the operator's DF is withdrawn, want this PE fd00:1:1::", got)
	}
}

// A failed es create that gave the segment another local_pe_src_addr: an
// RT4 during its save counted this PE's own address as another PE against
// the entry it wrote. Once the entry is put back the operator's DF still
// holds, as no RT4 of another PE came.
func TestApplier_EVPNDFFailedCreateKeepsTheOperatorDF(t *testing.T) {
	a, fh := evpnApplier(t)
	seedLocalEsi(fh, testESI, "fd00:1:1::")
	op := netip.MustParseAddr("fd00:9:9::").As16()
	a.SetESBook(&fakeDFBook{fh: fh, operator: map[[bpf.ESILen]byte][bpf.IPv6AddrLen]byte{testESI: op}})
	a.ReelectDF(testESI)
	// This PE's own RT4, reflected back: not another PE.
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt4(testESI, "fd00:1:1::")})
	if got := dfAddr(fh, testESI); got != "fd00:9:9::" {
		t.Fatalf("DF = %s before the create, want the operator's fd00:9:9::", got)
	}
	prev := *fh.esis[testESI]
	for _, failRead := range []bool{false, true} {
		err := a.WriteOperatorES(testESI, func() error { // es create --local-pe-src-addr fd00:2:2::
			next := prev
			next.LocalPeSrcAddr = netip.MustParseAddr("fd00:2:2::").As16()
			fh.esis[testESI] = &next
			a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt4(testESI, "fd00:1:1::")})
			restored := prev
			fh.esis[testESI] = &restored // the save failed: the entry goes back
			if failRead {
				fh.esiGetErr = errors.New("read failed")
			}
			return errors.New("the state file is not written")
		})
		if err == nil {
			t.Fatal("the failed write's error is lost")
		}
		if failRead {
			fh.esiGetErr = nil
			a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt4(testESI, "fd00:1:1::")})
		}
		if got := dfAddr(fh, testESI); got != "fd00:9:9::" {
			t.Errorf("DF = %s after the failed create, want the operator's fd00:9:9::", got)
		}
	}
}

// Another PE's RT4 came and went during a failed es create or es delete:
// as with no write, election makes this PE the DF, since the operator's DF
// may be the PE that went away.
func TestApplier_EVPNDFFailedWriteKeepsAnElectionFromAnotherPE(t *testing.T) {
	for name, deleted := range map[string]bool{"es create": false, "es delete": true} {
		t.Run(name, func(t *testing.T) {
			a, fh := evpnApplier(t)
			seedLocalEsi(fh, testESI, "fd00:1:1::")
			op := netip.MustParseAddr("fd00:9:9::").As16()
			a.SetESBook(&fakeDFBook{fh: fh, operator: map[[bpf.ESILen]byte][bpf.IPv6AddrLen]byte{testESI: op}})
			a.ReelectDF(testESI)
			prev := *fh.esis[testESI]
			err := a.WriteOperatorES(testESI, func() error {
				if deleted {
					delete(fh.esis, testESI)
				} else { // es create --local-pe-src-addr fd00:2:2::
					next := prev
					next.LocalPeSrcAddr = netip.MustParseAddr("fd00:2:2::").As16()
					fh.esis[testESI] = &next
				}
				a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt4(testESI, "fc00::2")})
				a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: rt4(testESI, "fc00::2")})
				restored := prev
				fh.esis[testESI] = &restored // the save failed: the entry goes back
				return errors.New("the state file is not written")
			})
			if err == nil {
				t.Fatal("the failed write's error is lost")
			}
			if got := dfAddr(fh, testESI); got != "fd00:1:1::" {
				t.Errorf("DF = %s after the failed write, want this PE fd00:1:1::", got)
			}
		})
	}
}

// The segment was elected from another PE's RT4 before a write that
// failed, and the entry could not be read once it was put back: the record
// stays, so the next RT4 still makes this PE the DF, not the operator's.
func TestApplier_EVPNDFFailedWriteKeepsTheElectionFromBefore(t *testing.T) {
	a, fh := evpnApplier(t)
	seedLocalEsi(fh, testESI, "fd00:1:1::")
	op := netip.MustParseAddr("fd00:9:9::").As16()
	a.SetESBook(&fakeDFBook{fh: fh, operator: map[[bpf.ESILen]byte][bpf.IPv6AddrLen]byte{testESI: op}})
	a.ReelectDF(testESI)
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt4(testESI, "fc00::1")})
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: rt4(testESI, "fc00::1")})
	if got := dfAddr(fh, testESI); got != "fd00:1:1::" {
		t.Fatalf("DF = %s before the write, want this PE fd00:1:1::", got)
	}
	err := a.WriteOperatorDF(testESI, func() error { // es df-set fd00:8:8::
		before := fh.esis[testESI].DfPeSrcAddr
		if _, err := fh.SetEsiDfPe(testESI, netip.MustParseAddr("fd00:8:8::").As16()); err != nil {
			return err
		}
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: rt4(testESI, "fc00::1")})
		if _, err := fh.SetEsiDfPe(testESI, before); err != nil { // the save failed: the DF goes back
			return err
		}
		fh.esiGetErr = errors.New("transient")
		return errors.New("the state file is not written")
	})
	fh.esiGetErr = nil
	if err == nil {
		t.Fatal("the failed write's error is lost")
	}
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: rt4(testESI, "fc00::1")})
	if got := dfAddr(fh, testESI); got != "fd00:1:1::" {
		t.Errorf("DF = %s at the next RT4, want this PE fd00:1:1::", got)
	}
}

func (b *fakeDFBook) WriteDFRank(esi [bpf.ESILen]byte, e *bpf.EsiEntry) error {
	return b.fh.WriteDFRank(esi, e)
}
func (f *fakeHeadend) WriteDFRank(esi [bpf.ESILen]byte, e *bpf.EsiEntry) error {
	cur, err := f.GetEsi(esi)
	if err == nil {
		*cur = *e
	}
	return err
}

type dfSaveStore struct {
	records []netresource.ManagedEthernetSegment
	save    func() error
}

func (s *dfSaveStore) EthernetSegments() []netresource.ManagedEthernetSegment {
	return slices.Clone(s.records)
}

func (s *dfSaveStore) SaveEthernetSegments(records []netresource.ManagedEthernetSegment) error {
	if s.save != nil {
		if err := s.save(); err != nil {
			return err
		}
	}
	s.records = records
	return nil
}

func TestLegacyDFReplacementAfterSave(t *testing.T) {
	for _, fault := range []string{"rollback", "rollback then outage", "rollback failed", "replay read", "replay write", "read outage"} {
		t.Run(fault, func(t *testing.T) {
			shared := &sharedEsiMap{m: map[[bpf.ESILen]byte]bpf.EsiEntry{}}
			store := &dfSaveStore{}
			book := vinbero.NewEthernetSegments(shared, store, nil)
			book.SetRT4AutoAdvertise(true)
			core, logs := observer.New(zap.InfoLevel)
			a := NewApplier(headendOnSharedEsi{newFakeHeadend(), shared}, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.New(core))
			a.SetESBook(book)
			local := netip.MustParseAddr("2001:db8::4").As16()
			manual := netip.MustParseAddr("2001:db8::5").As16()
			if err := a.WriteOperatorES(testESI, func() error {
				return book.Create(testESI, &bpf.EsiEntry{LocalAttached: 1, LocalPeSrcAddr: local}, "10.0.0.1:1")
			}); err != nil {
				t.Fatal(err)
			}
			set := func(df [16]byte) error {
				_, err := book.SetDF(testESI, df)
				return err
			}
			peer := bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt4(testESI, "2001:db8::2")}
			failure := errors.New("save failed")
			wantLogs := 0
			if fault == "rollback" || fault == "rollback then outage" || fault == "rollback failed" {
				if err := a.WriteOperatorDF(testESI, func() error { return set(manual) }); err != nil {
					t.Fatal(err)
				}
				store.save = func() error {
					if fault == "rollback failed" {
						// The peer cannot elect, and the book cannot undo the command.
						shared.fail = "read outage"
						a.Apply(peer)
					}
					return failure
				}
				err := a.WriteOperatorDF(testESI, func() error {
					if fault != "rollback failed" {
						// The peer wins before SetDF reads the value it will put back.
						a.Apply(peer)
					}
					err := set(local)
					if fault == "rollback then outage" {
						shared.fail = "read outage"
					}
					return err
				})
				shared.fail = ""
				if !errors.Is(err, failure) {
					t.Fatalf("expected rollback, got %v", err)
				}
				if fault == "rollback failed" {
					if displaced(book) != ([16]byte{}) || logs.FilterMessage("EVPN election replaced manual DF").Len() != 0 {
						t.Fatal("reported the uncommitted operator write as a successful election")
					}
					return
				}
				wantLogs = 1
			} else {
				store.save = func() error {
					a.Apply(peer)
					shared.fail = fault
					return nil
				}
				if err := a.WriteOperatorDF(testESI, func() error { return set(manual) }); err != nil {
					t.Fatal(err)
				}
				if fault == "read outage" {
					shared.fail = ""
				}
				if shared.fail != "" {
					t.Fatal("missed replay failure")
				}
			}
			for _, df := range []string{"2001:db8::2", "2001:db8::1"} {
				entry, err := shared.GetEsi(testESI)
				if err != nil || entry.DfPeSrcAddr != netip.MustParseAddr(df).As16() || displaced(book) != manual ||
					logs.FilterMessage("EVPN election replaced manual DF").Len() != wantLogs {
					t.Fatalf("want elected %s, replaced %x, %d logs, got %+v %v %x %v", df, manual, wantLogs, entry, err, displaced(book), logs.All())
				}
				a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt4(testESI, "2001:db8::1")})
			}
		})
	}
}

func TestLegacyDFReplacementSameAddressAndClear(t *testing.T) {
	for _, remove := range []bool{false, true} {
		p := newESISpeaker(t, 1, false)
		e := p.esis[testESI]
		book := useDFBook(t, p.a, p.fakeHeadend, true)
		if err := p.a.WriteOperatorDF(testESI, func() error { _, err := book.SetDF(testESI, e.LocalPeSrcAddr); return err }); err != nil {
			t.Fatal(err)
		}
		p.a.LegacyRT4Changed(testESI, netip.AddrFrom16(e.LocalPeSrcAddr))
		if displaced(book) != ([16]byte{}) {
			t.Fatal("electing the manual DF reported a replacement")
		}
		write := p.a.WriteOperatorDF
		if remove {
			write = p.a.WriteOperatorES
		}
		if err := write(testESI, func() error {
			if remove {
				_, err := book.Delete(testESI)
				return err
			}
			_, err := book.SetDF(testESI, [16]byte{})
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if book.RecordedDF(testESI) != ([16]byte{}) || displaced(book) != ([16]byte{}) {
			t.Fatalf("replacement log still armed after clearing the manual DF (delete=%v)", remove)
		}
	}
}

// End-of-RIB can restore the manual rule either before the book takes
// its rollback copy or afterwards. Only a surviving restoration clears
// the displacement when the map cannot be read at replay.
func testLegacyDFManualRestoration(t *testing.T) {
	for _, when := range []string{"before set", "before set then same address", "during save"} {
		t.Run(when, func(t *testing.T) {
			shared := &sharedEsiMap{m: map[[bpf.ESILen]byte]bpf.EsiEntry{}}
			store := &dfSaveStore{}
			book := vinbero.NewEthernetSegments(shared, store, nil)
			local := netip.MustParseAddr("fd00:9:9::").As16()
			manual := netip.MustParseAddr("fd00:2:2::").As16()
			if err := book.Create(testESI, &bpf.EsiEntry{LocalAttached: 1, LocalPeSrcAddr: local, DfPeSrcAddr: manual}, ""); err != nil {
				t.Fatal(err)
			}
			if _, err := book.WriteDF(testESI, manual, local, false); err != nil {
				t.Fatal(err)
			}
			a := NewApplier(headendOnSharedEsi{newFakeHeadend(), shared}, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop(), WithGracefulRestart())
			a.SetESBook(book)
			a.KeepEarlierDF([][bpf.ESILen]byte{testESI})
			a.ElectRestoredDF(testESI)
			if displaced(book) != manual {
				t.Fatal("expected a displaced manual choice before the command")
			}
			restore := func() {
				a.EVPNEndOfRIB()
				if e, err := shared.GetEsi(testESI); err != nil || e.DfPeSrcAddr != manual {
					t.Fatalf("manual choice was not restored: %+v %v", e, err)
				}
			}
			store.save = func() error {
				restore()
				return errors.New("save failed")
			}
			wantDF, wantMark := local, manual
			err := a.WriteOperatorDF(testESI, func() error {
				if when != "during save" {
					restore()
					if when == "before set then same address" {
						a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt4(testESI, "fd00:2:2::")})
					}
					wantDF, wantMark = manual, [16]byte{}
					shared.fail = "read outage"
				}
				_, err := book.SetDF(testESI, netip.MustParseAddr("fd00:3:3::").As16())
				shared.fail = "replay read"
				return err
			})
			e, readErr := shared.GetEsi(testESI)
			if err == nil || readErr != nil || e.DfPeSrcAddr != wantDF || displaced(book) != wantMark {
				t.Fatalf("want DF %x and displaced %x after rollback, got %v %+v %v %x", wantDF, wantMark, err, e, readErr, displaced(book))
			}
		})
	}
}

// A new choice on a segment without an RD starts with the peers present
// at commit. A duplicate withdrawal must not undo that choice.
func TestLegacyDFWithdrawnBeforeCommit(t *testing.T) {
	local := netip.MustParseAddr("2001:db8::9")
	peer := netip.MustParseAddr("2001:db8::2")
	other := netip.MustParseAddr("2001:db8::6")
	for _, tc := range []struct {
		name, op        string
		choice          netip.Addr
		during, reflect bool
	}{
		{"set peer", "set", peer, false, false},
		{"create", "create", peer, false, false},
		{"reelect", "reelect", peer, false, false},
		{"set another DF", "set", other, false, false},
		{"withdraw during save", "set", other, true, false},
		{"reflected RT4", "set", other, false, true},
		{"reflected RT4 at restore", "restore", other, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			shared := &sharedEsiMap{m: map[[bpf.ESILen]byte]bpf.EsiEntry{}}
			store := &dfSaveStore{}
			book := vinbero.NewEthernetSegments(shared, store, nil)
			core, logs := observer.New(zap.InfoLevel)
			a := NewApplier(headendOnSharedEsi{newFakeHeadend(), shared}, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.New(core))
			defer a.Close()
			a.SetESBook(book)
			create := func(df netip.Addr) error {
				return book.Create(testESI, &bpf.EsiEntry{LocalAttached: 1, LocalPeSrcAddr: local.As16(), DfPeSrcAddr: df.As16()}, "")
			}
			if err := create(netip.MustParseAddr("2001:db8::5")); err != nil {
				t.Fatal(err)
			}
			route := bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt4(testESI, peer.String())}
			a.Apply(route)
			route.IsWithdraw = true
			if !tc.during {
				a.Apply(route)
			}
			if tc.reflect {
				a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt4(testESI, local.String())})
			}
			logs.TakeAll()
			store.save = func() error {
				if tc.during {
					a.Apply(route)
				}
				shared.fail = "replay read"
				return nil
			}
			set := func() error {
				_, err := book.SetDF(testESI, tc.choice.As16())
				return err
			}
			var err error
			switch tc.op {
			case "create":
				err = a.WriteOperatorES(testESI, func() error { return create(tc.choice) })
			case "reelect":
				err = set()
				a.ReelectDF(testESI)
			case "restore":
				err = set()
				a.ElectRestoredDF(testESI)
			default:
				err = a.WriteOperatorDF(testESI, set)
			}
			if err != nil || shared.fail != "" {
				t.Fatalf("write failed or missed lookup fault: %v %q", err, shared.fail)
			}
			a.Apply(route)
			e, err := shared.GetEsi(testESI)
			n := logs.FilterMessage("EVPN election replaced manual DF").Len()
			if err != nil || e.DfPeSrcAddr != tc.choice.As16() || n != 0 || displaced(book) != ([16]byte{}) {
				t.Fatalf("want manual DF %s and no replacement, got %+v, %v, %d logs", tc.choice, e, err, n)
			}
		})
	}
}

// A peer still present at commit must not remain DF after it withdraws.
func TestLegacyDFPeerWithdrawalAfterReadFailure(t *testing.T) {
	for _, when := range []string{
		"set", "during save", "rollback", "create", "first create", "reelect", "restore",
		"rejected create", "unknown attachment", "create rollback", "create undo failed", "delete rollback",
		"reelect after undo failure",
	} {
		t.Run(when, func(t *testing.T) {
			shared := &sharedEsiMap{m: map[[bpf.ESILen]byte]bpf.EsiEntry{}}
			store := &dfSaveStore{}
			book := vinbero.NewEthernetSegments(shared, store, nil)
			a := NewApplier(headendOnSharedEsi{newFakeHeadend(), shared}, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
			defer a.Close()
			a.SetESBook(book)
			local := netip.MustParseAddr("2001:db8::1").As16()
			remote := netip.MustParseAddr("2001:db8::2")
			peer := bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt4(testESI, remote.String())}
			attach := func(addr [16]byte) error {
				return book.Create(testESI, &bpf.EsiEntry{LocalAttached: 1, LocalPeSrcAddr: addr, DfPeSrcAddr: remote.As16()}, "")
			}
			create := func() error { return attach(local) }
			if when != "first create" {
				initial := create
				if when == "create undo failed" || when == "reelect after undo failure" {
					// The old local address becomes a peer of the surviving attachment.
					initial = func() error { return attach(remote.As16()) }
				}
				if err := a.WriteOperatorES(testESI, initial); err != nil {
					t.Fatal(err)
				}
			}
			switch when {
			case "set", "create", "first create", "reelect", "restore":
				a.Apply(peer)
			}
			store.save = func() error {
				if when == "during save" {
					a.Apply(peer)
				}
				shared.fail = "replay read"
				return nil
			}
			failure := errors.New("save failed")
			var err error
			switch when {
			case "reelect after undo failure":
				store.save = func() error {
					shared.fail = "replay write"
					return failure
				}
				if err := a.WriteOperatorES(testESI, create); !errors.Is(err, failure) || shared.fail != "" {
					t.Fatalf("expected failed save and undo, got %v, pending fault %q", err, shared.fail)
				}
				a.Apply(peer)
				store.save = nil
				_, err = book.SetDF(testESI, remote.As16())
				shared.fail = "replay read"
				a.ReelectDF(testESI)
			case "rejected create", "unknown attachment":
				if when == "unknown attachment" {
					shared.fail = "replay read" // no initial snapshot
				}
				err = a.WriteOperatorES(testESI, func() error {
					if when == "unknown attachment" {
						shared.fail = "replay write" // the peer is known even if its election cannot write
					}
					a.Apply(peer)
					if shared.fail != "" {
						t.Fatal("the election did not try to write the DF")
					}
					shared.fail = "read outage"
					return create()
				})
				if err == nil {
					t.Fatal("create succeeded without reading the old entry")
				}
				err, shared.fail = nil, ""
			case "rollback", "create rollback", "create undo failed", "delete rollback":
				store.save = func() error {
					if when == "create undo failed" {
						// Only the upsert can supply the attachment when the
						// election write, undo and subsequent read all fail.
						shared.fail = "replay write"
					}
					a.Apply(peer)
					if when == "create undo failed" {
						if shared.fail != "" {
							t.Fatal("election missed the write failure")
						}
						shared.fail = "replay write"
					}
					return failure
				}
				write := a.WriteOperatorES
				if when == "rollback" {
					write = a.WriteOperatorDF
				}
				err = write(testESI, func() error {
					var err error
					switch when {
					case "create rollback", "create undo failed":
						err = create()
					case "delete rollback":
						_, err = book.Delete(testESI)
					default:
						_, err = book.SetDF(testESI, local)
					}
					if shared.fail != "" {
						t.Fatalf("undo missed the injected failure: %s", shared.fail)
					}
					shared.fail = "replay read"
					return err
				})
				if !errors.Is(err, failure) {
					t.Fatalf("expected rollback, got %v", err)
				}
				err = nil
			case "restore":
				shared.fail = "replay read"
				a.ElectRestoredDF(testESI)
			case "reelect":
				shared.fail = "replay read"
				a.ReelectDF(testESI)
			case "create", "first create":
				err = a.WriteOperatorES(testESI, create)
			default:
				err = a.WriteOperatorDF(testESI, func() error {
					_, err := book.SetDF(testESI, remote.As16())
					return err
				})
			}
			if err != nil || shared.fail != "" {
				t.Fatalf("expected the read after the write to fail, got %v, pending fault %q", err, shared.fail)
			}
			peer.IsWithdraw = true
			a.Apply(peer)
			if e, err := shared.GetEsi(testESI); err != nil || e.DfPeSrcAddr != local {
				t.Fatalf("want local DF after peer withdrawal, got %+v, %v", e, err)
			}
		})
	}
}

// A legacy election can read the old attachment before an upsert and
// reach the book after it. If the upsert survives a failed save and undo,
// that write cannot displace a manual choice on a different kind of segment.
func TestLegacyDFStaleElectionAfterUpsert(t *testing.T) {
	for name, next := range map[string]*bpf.EsiEntry{
		"detached": {},
		"RFC":      {LocalAttached: 1, DfMode: bpf.DFRFC7432, LocalPeSrcAddr: netip.MustParseAddr("2001:db8::1").As16()},
	} {
		t.Run(name, func(t *testing.T) {
			shared := &sharedEsiMap{m: map[[bpf.ESILen]byte]bpf.EsiEntry{}}
			store := &dfSaveStore{}
			book := vinbero.NewEthernetSegments(shared, store, nil)
			local := netip.MustParseAddr("2001:db8::1").As16()
			manual := netip.MustParseAddr("2001:db8::2").As16()
			if err := book.Create(testESI, &bpf.EsiEntry{LocalAttached: 1, LocalPeSrcAddr: local, DfPeSrcAddr: manual}, ""); err != nil {
				t.Fatal(err)
			}
			failure := errors.New("save failed")
			store.save = func() error {
				if _, err := book.WriteDF(testESI, manual, local, false); err != nil {
					t.Fatal(err)
				}
				shared.fail = "replay write"
				return failure
			}
			finish := book.BeginOperatorWrite(testESI)
			err := book.Create(testESI, next, "")
			finish()
			if !errors.Is(err, failure) || shared.fail != "" || displaced(book) != ([16]byte{}) {
				t.Fatalf("unexpected displacement after failed undo: %v, fault %q, mark %x", err, shared.fail, displaced(book))
			}
		})
	}
}

// Each timing can leave a different write in the map. Only a surviving
// election can displace a choice. On success the reply is the report.
func TestLegacyDFProvenance(t *testing.T) {
	run := func(start, event, op string) {
		for _, save := range []string{"commit", "rollback", "undo failed"} {
			for _, replay := range []string{"ok", "replay read", "replay write"} {
				t.Run(start+"/"+event+"/"+op+"/"+save+"/"+replay, func(t *testing.T) {
					synctest.Test(t, func(t *testing.T) {
						checkDFProvenance(t, start, event, op, save, replay)
					})
				})
			}
		}
	}
	peers := []string{"none", "peer before", "peer after", "peer both"}
	for _, event := range peers {
		run("unset", event, "set")
	}
	events := append(peers, "link", "end before", "end after")
	for _, start := range []string{"armed", "replaced", "restored", "held"} {
		for _, event := range events {
			for _, op := range []string{"set", "clear", "create", "delete"} {
				run(start, event, op)
			}
		}
	}
	run("armed", "link", "advertised")
	t.Run("same address after undo failure", func(t *testing.T) {
		checkDFProvenance(t, "armed", "none", "same address", "undo failed", "ok")
	})
	t.Run("hold", testLegacyDFManualRestoration)
}

func checkDFProvenance(t *testing.T, start, event, op, save, replay string) {
	shared := &sharedEsiMap{m: map[[bpf.ESILen]byte]bpf.EsiEntry{}}
	store := &dfSaveStore{}
	book := vinbero.NewEthernetSegments(shared, store, nil)
	core, logs := observer.New(zap.InfoLevel)
	var opts []Option
	if start == "held" {
		opts = append(opts, WithGracefulRestart())
	}
	a := NewApplier(headendOnSharedEsi{newFakeHeadend(), shared}, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.New(core), opts...)
	defer a.Close()
	a.SetESBook(book)
	local := netip.MustParseAddr("2001:db8::9")
	peer := netip.MustParseAddr("2001:db8::1")
	old := netip.MustParseAddr("2001:db8::5").As16()
	next := netip.MustParseAddr("2001:db8::3").As16()
	rd := ""
	if op == "clear" || op == "delete" {
		next = [16]byte{}
	}
	if op == "advertised" {
		rd = "10.0.0.1:1"
		book.SetRT4AutoAdvertise(true)
	}
	create := func(df [16]byte) error {
		return book.Create(testESI, &bpf.EsiEntry{LocalAttached: 1, LocalPeSrcAddr: local.As16(), DfPeSrcAddr: df}, rd)
	}
	var initial [16]byte
	if start == "held" || start == "restored" {
		initial = old // restoring a choice does not enable replacement logging
	}
	if err := create(initial); err != nil {
		t.Fatal(err)
	}
	set := func(df [16]byte) error {
		_, err := book.SetDF(testESI, df)
		return err
	}
	elect := func() {
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt4(testESI, peer.String())})
	}
	switch start {
	case "unset":
		old = [16]byte{}
	case "held", "restored":
		if start == "held" {
			// The previous run elected the local PE over the saved choice.
			if _, err := shared.SetEsiDfPe(testESI, local.As16()); err != nil {
				t.Fatal(err)
			}
			a.KeepEarlierDF([][bpf.ESILen]byte{testESI})
		}
		a.ElectRestoredDF(testESI)
	default:
		if err := a.WriteOperatorDF(testESI, func() error { return set(old) }); err != nil {
			t.Fatal(err)
		}
	}
	const msg = "EVPN election replaced manual DF"
	if start == "replaced" {
		elect()
		if logs.FilterMessage(msg).Len() != 1 {
			t.Fatal("initial choice was not displaced")
		}
		logs.TakeAll()
	}

	fire := func(when string) {
		switch {
		case event == "peer "+when || event == "peer both":
			elect()
		case event == "link" && when == "after":
			a.LegacyRT4Changed(testESI, local)
		case event == "end "+when:
			a.EVPNEndOfRIB()
		}
	}
	failed := errors.New("save failed")
	store.save = func() error {
		fire("after")
		if save == "commit" {
			return nil
		}
		if save == "undo failed" {
			shared.fail = "replay write"
		}
		return failed
	}
	write := a.WriteOperatorDF
	if op == "create" || op == "delete" {
		write = a.WriteOperatorES
	}
	err := write(testESI, func() error {
		fire("before")
		var err error
		switch op {
		case "create":
			err = create(next)
		case "delete":
			_, err = book.Delete(testESI)
		default:
			err = set(next)
		}
		if shared.fail != "" {
			t.Fatalf("undo missed the injected failure: %s", shared.fail)
		}
		if replay != "ok" {
			shared.fail = replay
		}
		return err
	})
	shared.fail = ""
	if save == "commit" && err != nil || save != "commit" && !errors.Is(err, failed) {
		t.Fatalf("unexpected save outcome: %v", err)
	}
	recorded := old
	if save == "commit" {
		recorded = next
	}
	if op == "delete" && save != "rollback" {
		if save == "commit" && displaced(book) != ([16]byte{}) {
			t.Fatal("delete retained the replacement mark")
		}
		for i := range 3 {
			if i > 0 {
				elect()
			}
			if _, err := shared.GetEsi(testESI); !errors.Is(err, ebpf.ErrKeyNotExist) || book.RecordedDF(testESI) != recorded || logs.FilterMessage(msg).Len() != 0 {
				t.Fatal("deleted choice survived or logged a replacement")
			}
		}
		return
	}

	// First identify the surviving map write, independently of the log.
	// A successful undo restores the DF just before the operator's change.
	before := event == "peer before" || event == "peer both"
	after := event == "peer after" || event == "peer both"
	end := start == "held" && (event == "end before" || event == "end after")
	want := next
	switch {
	case save == "rollback":
		want = old
		if before || start == "replaced" {
			want = peer.As16()
		} else if start == "held" && event != "end before" {
			want = local.As16()
		}
	case after:
		want = peer.As16()
	case end && event == "end after":
		want = old
	}

	// A replay supersedes that write. The peer wins if present. With no
	// peer, the manual rule or the restart hold determines the DF.
	replayDue := before || after || end || event == "link" || op == "create" && save == "commit"
	if replayDue && replay == "ok" {
		switch {
		case before || after || start == "replaced":
			want = peer.As16()
		case op == "advertised" || recorded == ([16]byte{}) || start == "held" && !end && save != "commit":
			want = local.As16()
		default:
			want = recorded
		}
	}

	// A surviving uncommitted command is not itself an election. An old
	// mark can still be visible until the manual rule has been restored.
	wantLogs, mark := 0, [16]byte{}
	uncommitted := save == "undo failed" && want == next
	alreadyReplaced := start == "replaced" || start == "held" && event != "end before"
	if want != recorded && (!uncommitted || alreadyReplaced) {
		mark = recorded
		if start == "armed" && save != "commit" {
			wantLogs = 1
		}
	}
	check := func() {
		t.Helper()
		entry, err := shared.GetEsi(testESI)
		if err != nil || entry.DfPeSrcAddr != want || book.RecordedDF(testESI) != recorded || displaced(book) != mark || logs.FilterMessage(msg).Len() != wantLogs {
			t.Fatalf("want DF %x record %x displaced %x logs %d, got %+v %x %x %v", want, recorded, mark, wantLogs, entry, book.RecordedDF(testESI), displaced(book), logs.All())
		}
	}
	check()
	if op == "same address" {
		// The first election restores the recorded address, so the
		// replacement is owed only when that peer withdraws.
		route := bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt4(testESI, netip.AddrFrom16(old).String())}
		a.Apply(route)
		want = old
		check()
		route.IsWithdraw = true
		a.Apply(route)
		want, mark, wantLogs = local.As16(), old, 1
		check()
	}
	// Even after both save and undo failed, the next real election
	// must report the original choice once. A replay cannot log twice.
	newChoice := save == "commit" && recorded != ([16]byte{}) && want == recorded
	if newChoice || save != "commit" && start == "armed" {
		wantLogs = 1
	}
	want, mark = peer.As16(), recorded
	elect()
	elect()
	check()
}
