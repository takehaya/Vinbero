package server

import (
	"testing"

	"google.golang.org/protobuf/proto"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
)

// A stored End.AN name that is not UTF-8 does not make List unencodable.
func TestServiceNameIsReportedAsUTF8(t *testing.T) {
	s := newProtoToEntryServer()
	sf := &v1.SidFunction{}
	s.populateSidProtoFromAux(sf, "fc00::1/128", v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_AN, bpf.NewSidAuxPluginRaw([]byte{'a', 0xff}))
	if _, err := proto.Marshal(sf); err != nil || sf.GetServiceName() == "" {
		t.Errorf("service name %q: %v", sf.GetServiceName(), err)
	}
}

// The static cache of an End.AS SID is read from its return circuit after the
// SID itself. A circuit another SID has taken by then is not reported as its.
func TestEndASCacheOfAnotherSidIsNotReported(t *testing.T) {
	s, mapOps := newLiveSidServer(t)
	const first, second = "fc00:2::1/128", "fc00:2::2/128"
	createSid(t, s, endASFunction(first, 5, "fc00:3::a"))
	snap, ok, err := mapOps.GetSidSnapshot(first)
	if err != nil || !ok {
		t.Fatalf("snapshot of %s: ok=%v err=%v", first, ok, err)
	}
	if got := s.snapshotToProto(first, snap); len(got.Segments) != 1 || got.Segments[0] != "fc00:3::a" {
		t.Errorf("segments of %s = %v, want its own", first, got.Segments)
	}
	if got, err := getSid(s, "fc00:2::1"); err != nil || len(got.Segments) != 1 || got.TriggerPrefix != first {
		t.Errorf("Get by the bare address: %v, %v, want %s with its segment", got, err, first)
	}
	if err := s.deleteOneSidFunction(first); err != nil {
		t.Fatal(err)
	}
	createSid(t, s, endASFunction(second, 5, "fc00:3::b"))
	if got := s.snapshotToProto(first, snap); len(got.Segments) != 0 {
		t.Errorf("%s reported with the segments %v of %s", first, got.Segments, second)
	}
}
