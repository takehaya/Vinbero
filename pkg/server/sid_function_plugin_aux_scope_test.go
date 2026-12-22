package server

import (
	"strings"
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
)

// plugin_aux_raw and plugin_aux_json are a plugin's aux. On a built-in
// action they used to become the aux the built-in program reads, skipping
// the checks of its own fields: END_B6 with a policy of 200 segments, or
// END_DT4 decapsulating into an unresolved ifindex.
func TestProtoToEntryRefusesPluginAuxOnBuiltinAction(t *testing.T) {
	s := newProtoToEntryServer()
	for _, sf := range []*v1.SidFunction{
		{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_B6, PluginAuxRaw: []byte{0x00, 0xc8}},
		{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT4, PluginAuxRaw: []byte{7, 0, 0, 0, 1}},
		{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END, PluginAuxJson: `{"x":1}`},
		{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_T_REPLACE, PluginAuxRaw: []byte{1}},
	} {
		_, _, err := s.protoToEntry(sf)
		if err == nil || !strings.Contains(err.Error(), "plugin range") {
			t.Errorf("%v with plugin aux: %v, want a plugin range error", sf.Action, err)
		}
	}
	if _, aux, err := s.protoToEntry(&v1.SidFunction{Action: pluginAction(), PluginAuxRaw: []byte{1}}); err != nil || aux == nil {
		t.Errorf("plugin action with plugin_aux_raw: aux=%v err=%v", aux, err)
	}
}
