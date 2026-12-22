package server

import (
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
)

// The aux stores bd_id as a uint16. A larger value was cut down onto
// another bridge domain (65636 to 100, whose FDB and peers the SID then
// used) or onto 0 (65536, which turns remote MAC learning and split
// horizon off), while the response repeated the value asked for.
func TestEndDT2BdIDRange(t *testing.T) {
	for _, tc := range []struct {
		bdID uint32
		ok   bool
	}{
		{0, true},
		{100, true},
		{65535, true},
		{65536, false},
		{65636, false},
	} {
		for _, action := range []v1.Srv6LocalAction{
			v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT2,
			v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT2M,
		} {
			aux, err := (&SidFunctionServer{}).buildActionAux(action, &v1.SidFunction{Action: action, BdId: tc.bdID}, &bpf.SidFunctionEntry{}, 0)
			if (err == nil) != tc.ok {
				t.Errorf("%s bd_id %d: err = %v, want ok=%v", action, tc.bdID, err, tc.ok)
				continue
			}
			if err == nil {
				if got, _ := bpf.SidAuxL2Data(aux); uint32(got) != tc.bdID {
					t.Errorf("%s bd_id %d: aux holds %d", action, tc.bdID, got)
				}
			}
		}
	}
}
