package server

import (
	"strings"
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
)

// A SID whose action has no data-plane program tail-calls an empty slot,
// and its packets go to the kernel undecapsulated. An update that forgot
// its action used to overwrite a live SID with action 0 that way.
func TestProtoToEntryRefusesActionWithoutProgram(t *testing.T) {
	s := newProtoToEntryServer()
	for _, a := range []v1.Srv6LocalAction{
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_UNSPECIFIED,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_BM,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_S,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_BPF,
		31, 64, 99, 105, 255,
	} {
		sf := &v1.SidFunction{Action: a, TriggerPrefix: "fc00:1::1/128"}
		if _, _, err := s.protoToEntry(sf); err == nil || !strings.Contains(err.Error(), "no data-plane program") {
			t.Errorf("action %d: %v, want a no-program error", a, err)
		}
	}
	for _, a := range []v1.Srv6LocalAction{
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT6,
		pluginAction(),
		63,
	} {
		sf := &v1.SidFunction{Action: a, TriggerPrefix: "fc00:1::1/128"}
		if _, _, err := s.protoToEntry(sf); err != nil {
			t.Errorf("action %d: %v", a, err)
		}
	}
}
