package server

import (
	"context"
	"net/netip"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/netresource"
	"github.com/takehaya/vinbero/pkg/vinbero"
)

// holdingES holds its first EnableES until release is closed and records the
// local PE address of the last EnableES.
type holdingES struct {
	recordingES
	entered, release chan struct{}
	mu               sync.Mutex
	calls            int
	last             [bpf.IPv6AddrLen]byte
}

func (h *holdingES) ConfigureESLinks(_ [bpf.ESILen]byte, _ string, localPE [bpf.IPv6AddrLen]byte, _, _ bool, _ string) error {
	h.mu.Lock()
	h.calls++
	first := h.calls == 1
	h.mu.Unlock()
	if first {
		close(h.entered)
		<-h.release
	}
	h.mu.Lock()
	h.last = localPE
	h.mu.Unlock()
	return nil
}
func (h *holdingES) DisableES([bpf.ESILen]byte)               {}
func (h *holdingES) RDForESI([bpf.ESILen]byte) (string, bool) { return "", false }

// Two creates of one segment with different local PE addresses: the RT4 left
// advertised must name the address esi_map ends with, which DF election uses.
// Without one step from the map write to the hook, the second create writes
// its address and advertises it while the first is still on its way to the
// hook, and the first then advertises the address esi_map no longer holds.
func TestEthernetSegmentServer_CreateAdvertisesTheAddressItWrote(t *testing.T) {
	res, err := netresource.NewResourceManager(filepath.Join(t.TempDir(), "state.json"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	m := memEsiMap{}
	hook := &holdingES{entered: make(chan struct{}), release: make(chan struct{})}
	s := NewEthernetSegmentServer(nil, nil, hook, zap.NewNop())
	s.SetSegments(vinbero.NewEthernetSegments(m, res, zap.NewNop()))
	const esiStr = "01:00:00:00:00:00:00:00:01:00"
	create := func(localPE string) <-chan struct{} {
		done := make(chan struct{})
		go func() {
			defer close(done)
			resp, err := s.EsCreate(context.Background(), connect.NewRequest(&v1.EsCreateRequest{Entries: []*v1.EthernetSegment{{
				Esi: esiStr, LocalAttached: true, LocalPeSrcAddr: localPE, Rd: "65000:1",
				RedundancyMode: v1.EsiRedundancyMode_ESI_REDUNDANCY_MODE_ALL_ACTIVE,
			}}}))
			if err != nil || len(resp.Msg.Errors) != 0 {
				t.Errorf("create %s: %v %+v", localPE, err, resp)
			}
		}()
		return done
	}

	doneA := create("fc00:1::1")
	<-hook.entered
	doneB := create("fc00:1::2")
	select {
	case <-doneB: // only possible when the second create does not wait for the first
	case <-time.After(200 * time.Millisecond):
	}
	close(hook.release)
	<-doneA
	<-doneB

	esi, err := bpf.ParseESI(esiStr)
	if err != nil {
		t.Fatal(err)
	}
	inMap := netip.AddrFrom16(m[esi].LocalPeSrcAddr)
	hook.mu.Lock()
	advertised := netip.AddrFrom16(hook.last)
	hook.mu.Unlock()
	if advertised != inMap {
		t.Errorf("RT4 advertised from %s, but esi_map holds local_pe_src_addr %s", advertised, inMap)
	}
}

// Every write of a segment reaches the applier, after the map is written: the
// applier writes the RT4 members of attached segments only to esi_peer_map,
// so it must learn of a detach (an upsert to local_attached=false, a delete)
// as well as of an attach.
func TestEthernetSegmentServer_EveryWriteReachesTheApplier(t *testing.T) {
	res, err := netresource.NewResourceManager(filepath.Join(t.TempDir(), "state.json"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	m := memEsiMap{}
	const esiStr = "01:00:00:00:00:00:00:00:02:00"
	esi, err := bpf.ParseESI(esiStr)
	if err != nil {
		t.Fatal(err)
	}
	var seen []bool // whether esi_map said attached when the applier was called
	reElect := func(got [bpf.ESILen]byte) {
		if got != esi {
			t.Errorf("reElect(%x), want %x", got, esi)
		}
		e, ok := m[got]
		seen = append(seen, ok && e.LocalAttached != 0)
	}
	s := NewEthernetSegmentServer(nil, reElect, nil, zap.NewNop())
	s.SetSegments(vinbero.NewEthernetSegments(m, res, zap.NewNop()))
	create := func(attached bool) {
		e := &v1.EthernetSegment{Esi: esiStr, LocalAttached: attached,
			RedundancyMode: v1.EsiRedundancyMode_ESI_REDUNDANCY_MODE_ALL_ACTIVE}
		if attached {
			e.LocalPeSrcAddr = "fc00:1::1"
		}
		resp, err := s.EsCreate(context.Background(), connect.NewRequest(&v1.EsCreateRequest{Entries: []*v1.EthernetSegment{e}}))
		if err != nil || len(resp.Msg.Errors) != 0 {
			t.Fatalf("create attached=%v: %v %+v", attached, err, resp)
		}
	}
	del := func() {
		if _, err := s.EsDelete(context.Background(), connect.NewRequest(&v1.EsDeleteRequest{Esis: []string{esiStr}})); err != nil {
			t.Fatal(err)
		}
	}
	create(true)
	create(false)
	create(true)
	del()
	del() // nothing to delete: nothing changed, no call
	want := []bool{true, false, true, false}
	if len(seen) != len(want) {
		t.Fatalf("applier called %d times (%v), want %d (%v)", len(seen), seen, len(want), want)
	}
	for i := range want {
		if seen[i] != want[i] {
			t.Errorf("call %d saw attached=%v, want %v", i, seen[i], want[i])
		}
	}
}
