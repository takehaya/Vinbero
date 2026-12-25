package apply

import (
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/vinbero"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
	"go.uber.org/zap"
)

// sharedEsiMap is esi_map in memory, shared by the applier and the
// Ethernet Segment book. SetEsiDfPe reads and writes the entry in two steps,
// as bpf.MapOperations does, and calls between once, between the two.
type sharedEsiMap struct {
	mu      sync.Mutex
	m       map[[bpf.ESILen]byte]bpf.EsiEntry
	between func()
}

func (s *sharedEsiMap) CreateEsi(esi [bpf.ESILen]byte, e *bpf.EsiEntry) error {
	s.mu.Lock()
	defer s.mu.Unlock()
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
