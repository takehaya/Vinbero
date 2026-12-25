package server

import (
	"context"
	"net"
	"testing"

	"connectrpc.com/connect"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
)

// Deleting and flushing operator peers removes the remote MACs the data
// plane learned behind them: left there, they send known unicast to
// whichever peer takes the slot next. Entries an owner wrote, static ones
// and those learned behind the peer of another bridge domain are kept.
func TestBdPeerDeleteAndFlushRemoveTheMACsLearnedBehindThem(t *testing.T) {
	ctx := context.Background()
	objs, err := bpf.ReadCollection(nil, nil)
	if err != nil {
		t.Skipf("BPF collection load failed (needs sudo): %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	m := bpf.NewMapOperations(objs)
	s := NewBdPeerServer(m)
	peers := []*v1.BdPeer{
		{BdId: 100, SrcAddr: "fc00:1::1", RemoteSrcAddr: "fc00:3::3", Segments: []string{"fc00:3::3"}, Mode: v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2},
		{BdId: 200, SrcAddr: "fc00:1::1", RemoteSrcAddr: "fc00:4::4", Segments: []string{"fc00:4::4"}, Mode: v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2},
	}
	if resp, err := s.BdPeerCreate(ctx, connect.NewRequest(&v1.BdPeerCreateRequest{Peers: peers})); err != nil || len(resp.Msg.Errors) != 0 {
		t.Fatalf("create: %v %v", resp, err)
	}
	listed, err := m.ListBdPeers()
	if err != nil || len(listed) != 2 {
		t.Fatalf("peers %v, %v; want 2", listed, err)
	}
	var idx100, idx200 uint16
	for k := range listed {
		if k.BdId == 100 {
			idx100 = k.Index
		} else {
			idx200 = k.Index
		}
	}
	mac := func(last byte) net.HardwareAddr { return net.HardwareAddr{0x02, 0, 0, 0, 0, last} }
	put := func(bd uint16, last byte, e bpf.FdbEntry) {
		t.Helper()
		k := bpf.FdbKey{BdId: bd}
		copy(k.Mac[:], mac(last))
		e.BdId = bd
		if err := objs.FdbMap.Put(&k, &e); err != nil {
			t.Fatal(err)
		}
	}
	put(100, 1, bpf.FdbEntry{IsRemote: 1, PeerIndex: idx100})              // learned behind the peer of BD 100
	put(100, 2, bpf.FdbEntry{IsRemote: 1, IsStatic: 1, PeerIndex: idx100}) // static
	put(200, 3, bpf.FdbEntry{IsRemote: 1, PeerIndex: idx200})              // behind the peer of BD 200
	put(100, 5, bpf.FdbEntry{IsRemote: 1, PeerIndex: 20})                  // behind a slot an earlier run freed
	if err := m.CreateFdb(100, mac(4), &bpf.FdbEntry{IsRemote: 1, PeerIndex: idx100}); err != nil {
		t.Fatal(err) // the operator's own entry
	}
	has := func(bd uint16, last byte) bool {
		entries, err := m.ListFdb()
		if err != nil {
			t.Fatal(err)
		}
		k := bpf.FdbKey{BdId: bd}
		copy(k.Mac[:], mac(last))
		_, ok := entries[k]
		return ok
	}

	resp, err := s.BdPeerDelete(ctx, connect.NewRequest(&v1.BdPeerDeleteRequest{BdIds: []uint32{100}}))
	if err != nil || len(resp.Msg.Errors) != 0 {
		t.Fatalf("delete: %v %v", resp, err)
	}
	if has(100, 1) {
		t.Error("the MAC learned behind the deleted peer of BD 100 is still there")
	}
	if has(100, 5) {
		t.Error("the MAC learned behind a flood slot without a peer is still there")
	}
	if !has(100, 2) || !has(100, 4) || !has(200, 3) {
		t.Errorf("the delete removed a static entry, an owned one or one behind another peer: %v %v %v", has(100, 2), has(100, 4), has(200, 3))
	}

	if n, err := m.FlushBdPeers(0); err != nil || n != 1 {
		t.Fatalf("flush removed %d peers, %v; want 1", n, err)
	}
	if has(200, 3) {
		t.Error("the MAC learned behind the flushed peer of BD 200 is still there")
	}
}
