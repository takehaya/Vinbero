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
