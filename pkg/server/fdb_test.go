package server

import (
	"context"
	"net"
	"testing"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
	"google.golang.org/protobuf/proto"
)

// age_ns is measured against the given clock of the daemon's host, and is
// absent for the entries that never age out. last_seen stays the raw value.
func TestFdbEntryToProtoAge(t *testing.T) {
	const now = uint64(time.Hour)
	for _, tc := range []struct {
		name  string
		entry bpf.FdbEntry
		want  *uint64
	}{
		{"local", bpf.FdbEntry{LastSeen: now - uint64(5*time.Second)}, proto.Uint64(uint64(5 * time.Second))},
		{"remote", bpf.FdbEntry{IsRemote: 1, LastSeen: 1}, proto.Uint64(now - 1)},
		{"seen at now", bpf.FdbEntry{LastSeen: now}, proto.Uint64(0)},
		{"ahead of the clock", bpf.FdbEntry{LastSeen: now + 1}, proto.Uint64(0)},
		{"never seen", bpf.FdbEntry{}, nil},
		{"static", bpf.FdbEntry{IsStatic: 1, LastSeen: 1}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := fdbEntryToProto(bpf.FdbKey{BdId: 10}, &tc.entry, now)
			want := &v1.FdbEntry{
				BdId: 10, Mac: "00:00:00:00:00:00",
				IsRemote: tc.entry.IsRemote != 0, IsStatic: tc.entry.IsStatic != 0,
				LastSeen: tc.entry.LastSeen, AgeNs: tc.want,
				Esi: got.Esi,
			}
			if !proto.Equal(got, want) {
				t.Errorf("fdbEntryToProto = %v, want %v", got, want)
			}
		})
	}
}

// With the real map: FdbList measures the age on the clock last_seen is
// taken from.
func TestFdbListReportsAge(t *testing.T) {
	objs, err := bpf.ReadCollection(nil, nil)
	if err != nil {
		t.Skipf("BPF collection load failed (needs sudo): %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	ops := bpf.NewMapOperations(objs)
	lastSeen := bpf.CurrentKtimeNs()
	mac := net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01}
	if err := ops.CreateFdb(10, mac, &bpf.FdbEntry{Oif: 7, LastSeen: lastSeen}); err != nil {
		t.Fatal(err)
	}
	resp, err := NewFdbServer(ops).FdbList(context.Background(), connect.NewRequest(&v1.FdbListRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	elapsed := bpf.CurrentKtimeNs() - lastSeen
	if len(resp.Msg.Entries) != 1 {
		t.Fatalf("listed %d entries, want 1: %v", len(resp.Msg.Entries), resp.Msg.Entries)
	}
	e := resp.Msg.Entries[0]
	if e.LastSeen != lastSeen || e.AgeNs == nil || *e.AgeNs == 0 || *e.AgeNs > elapsed {
		t.Errorf("entry = %v, want last_seen %d and an age_ns in (0, %d]", e, lastSeen, elapsed)
	}
}
