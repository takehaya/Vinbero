package server

import (
	"context"
	"net"
	"testing"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
	"google.golang.org/protobuf/proto"
)

// age_ns is measured against the given clock of the daemon's host, and is
// absent for the entries that never age out. last_seen stays the raw value.
func TestFdbEntryToProtoAge(t *testing.T) {
	const now = uint64(time.Hour)
	for _, tc := range []struct {
		name  string
		entry bpf.FdbEntry
		want  *v1.FdbEntry // without bd_id and mac
	}{
		{"local", bpf.FdbEntry{Oif: 7, LastSeen: now - uint64(5*time.Second)},
			&v1.FdbEntry{Oif: 7, LastSeen: now - uint64(5*time.Second), AgeNs: proto.Uint64(uint64(5 * time.Second))}},
		{"remote", bpf.FdbEntry{IsRemote: 1, LastSeen: 1, Esi: [10]uint8{9: 0x99}},
			&v1.FdbEntry{IsRemote: true, LastSeen: 1, AgeNs: proto.Uint64(now - 1), Esi: "00:00:00:00:00:00:00:00:00:99"}},
		{"seen at now", bpf.FdbEntry{LastSeen: now}, &v1.FdbEntry{LastSeen: now, AgeNs: proto.Uint64(0)}},
		{"ahead of the clock", bpf.FdbEntry{LastSeen: now + 1}, &v1.FdbEntry{LastSeen: now + 1, AgeNs: proto.Uint64(0)}},
		{"never seen", bpf.FdbEntry{}, &v1.FdbEntry{}},
		{"static", bpf.FdbEntry{IsStatic: 1, LastSeen: 1}, &v1.FdbEntry{IsStatic: true, LastSeen: 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.want.BdId, tc.want.Mac = 10, "aa:bb:cc:dd:ee:01"
			key := bpf.FdbKey{BdId: 10, Mac: [6]uint8{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01}}
			if got := fdbEntryToProto(key, &tc.entry, now); !proto.Equal(got, tc.want) {
				t.Errorf("fdbEntryToProto = %v, want %v", got, tc.want)
			}
		})
	}
}

// With the real map: FdbList measures the age on the clock last_seen is
// taken from, at the time of the call.
func TestFdbListReportsAge(t *testing.T) {
	objs, err := bpf.ReadCollection(nil, nil)
	if err != nil {
		t.Skipf("BPF collection load failed (needs sudo): %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	ops := bpf.NewMapOperations(objs)
	// Last seen half of this host's uptime ago.
	lastSeen := bpf.CurrentKtimeNs() / 2
	mac := net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01}
	if err := ops.CreateFdb(10, mac, &bpf.FdbEntry{Oif: 7, LastSeen: lastSeen}); err != nil {
		t.Fatal(err)
	}
	before := bpf.CurrentKtimeNs()
	resp, err := NewFdbServer(ops).FdbList(context.Background(), connect.NewRequest(&v1.FdbListRequest{}))
	after := bpf.CurrentKtimeNs()
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Msg.Entries) != 1 {
		t.Fatalf("listed %d entries, want 1: %v", len(resp.Msg.Entries), resp.Msg.Entries)
	}
	e := resp.Msg.Entries[0]
	if e.LastSeen != lastSeen || e.AgeNs == nil || *e.AgeNs < before-lastSeen || *e.AgeNs > after-lastSeen {
		t.Errorf("entry = %v, want last_seen %d and age_ns in [%d, %d]", e, lastSeen, before-lastSeen, after-lastSeen)
	}
}

// A static entry for a group MAC is accepted, as before, but warned about:
// the data plane floods a group destination and never steers it by the entry.
func TestFdbCreateWarnsAboutAGroupMAC(t *testing.T) {
	objs, err := bpf.ReadCollection(nil, nil)
	if err != nil {
		t.Skipf("BPF collection load failed (needs sudo): %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	s := NewFdbServer(bpf.NewMapOperations(objs))
	core, observed := observer.New(zap.WarnLevel)
	s.logger = zap.New(core)
	if _, err := s.FdbCreate(context.Background(), connect.NewRequest(&v1.FdbCreateRequest{
		BdId: 10, Mac: "01:00:5e:00:00:01", Oif: 1,
	})); err != nil {
		t.Fatalf("FdbCreate: %v", err)
	}
	if observed.FilterMessageSnippet("group MAC").Len() == 0 {
		t.Error("a group MAC was accepted without a warning")
	}
}
