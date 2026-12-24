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
	entered, release chan struct{}
	mu               sync.Mutex
	calls            int
	last             [bpf.IPv6AddrLen]byte
}

func (h *holdingES) EnableES(_ [bpf.ESILen]byte, _ string, localPE [bpf.IPv6AddrLen]byte) error {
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
