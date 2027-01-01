package vinbero

import (
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/netresource"
	"go.uber.org/zap"
)

// syncEsiMap is fakeEsiMap safe for the goroutines of a test.
type syncEsiMap struct {
	mu sync.Mutex
	m  fakeEsiMap
}

func (s *syncEsiMap) CreateEsi(esi [bpf.ESILen]byte, e *bpf.EsiEntry) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.m.CreateEsi(esi, e)
}

func (s *syncEsiMap) DeleteEsi(esi [bpf.ESILen]byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.m.DeleteEsi(esi)
}

func (s *syncEsiMap) GetEsi(esi [bpf.ESILen]byte) (*bpf.EsiEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.m.GetEsi(esi)
}

func (s *syncEsiMap) SetEsiDfPe(esi [bpf.ESILen]byte, df [bpf.IPv6AddrLen]byte) (*bpf.EsiEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.m.SetEsiDfPe(esi, df)
}

// gatedStore is a state file whose writes wait until the test lets them
// through: each write sends on saving and then waits on release.
type gatedStore struct {
	mu      sync.Mutex
	recs    []netresource.ManagedEthernetSegment
	saving  chan struct{}
	release chan struct{}
}

func newGatedStore() *gatedStore {
	return &gatedStore{saving: make(chan struct{}), release: make(chan struct{})}
}

func (g *gatedStore) EthernetSegments() []netresource.ManagedEthernetSegment {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.Clone(g.recs)
}

func (g *gatedStore) SaveEthernetSegments(recs []netresource.ManagedEthernetSegment) error {
	g.saving <- struct{}{}
	<-g.release
	g.mu.Lock()
	defer g.mu.Unlock()
	g.recs = slices.Clone(recs)
	return nil
}

// within fails the test unless f returns within a few seconds.
func within(t *testing.T, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		f()
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("%s waited for a state file write of another segment", what)
	}
}

// DF election (WriteDF, OperatorDF) runs under the lock every EVPN route
// apply holds, so it must not wait while es create, es delete or es df-set
// of another segment writes the state file.
func TestEthernetSegmentsElectionDoesNotWaitForTheStateFile(t *testing.T) {
	for _, tc := range []struct {
		name string
		op   func(s *EthernetSegments) error
	}{
		{"create", func(s *EthernetSegments) error { return s.Create(esi2, esEntry(true, 2, "fc00:1::1", ""), "") }},
		{"delete", func(s *EthernetSegments) error { _, err := s.Delete(esi2); return err }},
		{"df-set", func(s *EthernetSegments) error {
			df, _ := bpf.ParseIPv6("fc00:2::2")
			_, err := s.SetDF(esi2, df)
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := &syncEsiMap{m: fakeEsiMap{}}
			store := newGatedStore()
			s := NewEthernetSegments(m, store, zap.NewNop())
			opDF, _ := bpf.ParseIPv6("fc00:9::9")
			for _, esi := range [][bpf.ESILen]byte{esi1, esi2} {
				go func() { <-store.saving; store.release <- struct{}{} }()
				if err := s.Create(esi, esEntry(true, 2, "fc00:1::1", "fc00:9::9"), ""); err != nil {
					t.Fatal(err)
				}
			}

			opErr := make(chan error, 1)
			go func() { opErr <- tc.op(s) }()
			<-store.saving // the state file write of esi2 is in flight
			within(t, "WriteDF", func() {
				df, _ := bpf.ParseIPv6("fc00:1::1")
				if _, err := s.WriteDF(esi1, opDF, df, false); err != nil {
					t.Error(err)
				}
			})
			within(t, "OperatorDF", func() {
				if df, ok := s.OperatorDF(esi1); !ok || df != opDF {
					t.Errorf("OperatorDF = %v, %v", df, ok)
				}
			})
			store.release <- struct{}{}
			if err := <-opErr; err != nil {
				t.Fatal(err)
			}
		})
	}
}

// Two changes of the operator write the state file one after the other,
// each from the records the one before saved: the second must not store a
// list without the first one's segment.
func TestEthernetSegmentsWritersDoNotSaveOverEachOther(t *testing.T) {
	m := &syncEsiMap{m: fakeEsiMap{}}
	store := newGatedStore()
	s := NewEthernetSegments(m, store, zap.NewNop())
	first := make(chan error, 1)
	go func() { first <- s.Create(esi1, esEntry(true, 2, "fc00:1::1", ""), "") }()
	<-store.saving // the first create's write is in flight
	second := make(chan error, 1)
	go func() { second <- s.Create(esi2, esEntry(true, 2, "fc00:1::1", ""), "") }()
	select {
	case <-store.saving:
		t.Fatal("the second create wrote the state file while the first one's write was in flight")
	case <-time.After(100 * time.Millisecond):
	}
	store.release <- struct{}{}
	if err := <-first; err != nil {
		t.Fatal(err)
	}
	<-store.saving
	store.release <- struct{}{}
	if err := <-second; err != nil {
		t.Fatal(err)
	}
	if recs := store.EthernetSegments(); len(recs) != 2 {
		t.Errorf("records = %+v, want both segments", recs)
	}
}
