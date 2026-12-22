package server

import (
	"context"
	"slices"
	"testing"

	"connectrpc.com/connect"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/vinbero"
)

// A vlan_id no tag carries, or a bd_id past the uint16 the entry stores, is
// refused instead of being cut down onto another circuit or bridge domain.
func TestHeadendL2CreateIDRange(t *testing.T) {
	for _, tc := range []struct {
		name string
		hl2  *v1.HeadendL2
		ok   bool
	}{
		{"bd_id 65535", &v1.HeadendL2{BdId: 65535}, true},
		{"bd_id 65636 wraps to 100", &v1.HeadendL2{BdId: 65636}, false},
		{"vlan_id 4095", &v1.HeadendL2{VlanId: 4095, BdId: 1}, true},
		{"vlan_id 4196 matches no tag", &v1.HeadendL2{VlanId: 4196, BdId: 1}, false},
		{"vlan_id 65636 wraps to 100", &v1.HeadendL2{VlanId: 65636, BdId: 1}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := NewHeadendL2Server(nil)
			s.lookupLink = lookupLo
			s.circuits = &fakeBook{create: func(c vinbero.L2Circuit) error {
				if uint32(c.Entry.BdId) != tc.hl2.BdId || uint32(c.VLAN) != tc.hl2.VlanId {
					t.Errorf("wrote bd %d vlan %d for %v", c.Entry.BdId, c.VLAN, tc.hl2)
				}
				return nil
			}}
			tc.hl2.InterfaceName, tc.hl2.SrcAddr, tc.hl2.Segments = "lo", "fc00::9", []string{"fc00::1"}
			resp, err := s.HeadendL2Create(context.Background(),
				connect.NewRequest(&v1.HeadendL2CreateRequest{HeadendL2S: []*v1.HeadendL2{tc.hl2}}))
			if err != nil {
				t.Fatal(err)
			}
			if got := len(resp.Msg.Created) == 1; got != tc.ok {
				t.Errorf("created=%v (errors %v), want %v", got, resp.Msg.Errors, tc.ok)
			}
		})
	}
}

// Get and Delete refuse a VLAN ID the uint16 key would wrap onto another
// circuit's (65636 is VLAN 100's key) before they touch it. Delete still
// reaches a circuit saved above 4095, which Create no longer makes.
func TestHeadendL2VLANRangeOnGetAndDelete(t *testing.T) {
	s := NewHeadendL2Server(nil)
	s.lookupLink = lookupLo
	var deleted []uint16
	s.circuits = &fakeBook{del: func(_ uint32, vlan uint16) error {
		deleted = append(deleted, vlan)
		return nil
	}}
	resp, err := s.HeadendL2Delete(context.Background(), connect.NewRequest(&v1.HeadendL2DeleteRequest{
		Targets: []*v1.HeadendL2DeleteTarget{{InterfaceName: "lo", VlanId: 65636}, {InterfaceName: "lo", VlanId: 4196}},
	}))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(deleted, []uint16{4196}) || len(resp.Msg.Deleted) != 1 || len(resp.Msg.Errors) != 1 {
		t.Errorf("deleted VLANs %v, got %+v; want 4196 deleted and 65636 refused", deleted, resp.Msg)
	}
	_, err = s.HeadendL2Get(context.Background(), connect.NewRequest(&v1.HeadendL2GetRequest{InterfaceName: "lo", VlanId: 65636}))
	if connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Errorf("get: err = %v, want InvalidArgument", err)
	}
}
