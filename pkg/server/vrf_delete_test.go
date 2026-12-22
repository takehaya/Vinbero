package server

import (
	"context"
	"errors"
	"slices"
	"testing"

	"connectrpc.com/connect"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/vrf"
)

// recordingSidTable is a fakeSidTable that records the reference checks and
// the headend purge a delete makes, in order, and can fail the grant check
// and the purge.
type recordingSidTable struct {
	*fakeSidTable
	calls    *[]string
	grantErr error
	purgeErr error
}

func (r *recordingSidTable) ListSidFunctions() (map[string]*bpf.SidFunctionEntry, error) {
	*r.calls = append(*r.calls, "list")
	return r.fakeSidTable.ListSidFunctions()
}

func (r *recordingSidTable) EndtVRFGrantReferences(ifindex uint32) (uint32, bool, error) {
	*r.calls = append(*r.calls, "grants")
	if r.grantErr != nil {
		return 0, false, r.grantErr
	}
	return r.fakeSidTable.EndtVRFGrantReferences(ifindex)
}

func (r *recordingSidTable) PurgeHeadendVRFs(keep func(uint32) bool) (map[uint32]int, error) {
	*r.calls = append(*r.calls, "purge")
	if r.purgeErr != nil {
		return nil, r.purgeErr
	}
	return r.fakeSidTable.PurgeHeadendVRFs(keep)
}

// deleteOne refuses with a reason naming what stopped it, and runs the
// reference checks, the device teardown and the headend purge in that
// order, each only when the one before passed. A refusal after StartDelete
// gives the VRF back (its name resolves again); during the teardown the
// name does not resolve. A deviceless VRF is checked by the ifindex its name
// resolves to, and skips the checks when it resolves to none.
func TestVrfServer_DeleteOneReasonsAndOrder(t *testing.T) {
	boom := errors.New("boom")
	type tc struct {
		name      string
		vrf       string
		device    bool // created with a kernel device, else deviceless
		ac        bool // an AC left on the VRF
		bound     bool
		sids      fakeSidTable
		grantErr  error
		purgeErr  error
		deleteErr error
		deleted   bool
		reason    string
		calls     []string
		kept      bool // the VRF is still in the manager
	}
	cases := []tc{
		{name: "empty name", vrf: "", reason: "vrf name is required"},
		{name: "global", vrf: vrf.GlobalVRFName, reason: "the reserved global VRF cannot be deleted"},
		{name: "unknown", vrf: "ghost", reason: "unknown VRF (a raw kernel device is not managed here; adopt it via VrfCreate first)"},
		{name: "ac", vrf: "vrf-a", device: true, ac: true, kept: true,
			reason: "1 ingress AC(s) remain; remove them first (vrf ac-remove)"},
		{name: "binding", vrf: "vrf-a", device: true, bound: true, kept: true,
			reason: "a vrf-bgp binding references this VRF; unbind it first (vrf-bgp unbind)"},
		{name: "sid ref", vrf: "vrf-a", device: true, sids: fakeSidTable{refs: map[string]uint32{"fd00::/64": 100}}, kept: true,
			reason: "VRF is referenced by SID fd00::/64", calls: []string{"list"}},
		{name: "aux error", vrf: "vrf-a", device: true, sids: fakeSidTable{refs: map[string]uint32{"fd00::/64": 7}, auxErr: boom}, kept: true,
			reason: "failed to check SID references: read aux 1 of SID fd00::/64: boom", calls: []string{"list"}},
		{name: "grant error", vrf: "vrf-a", device: true, grantErr: boom, kept: true,
			reason: "failed to check plugin decap-VRF grants: boom", calls: []string{"list", "grants"}},
		{name: "grant ref", vrf: "vrf-a", device: true, sids: fakeSidTable{grantRefs: map[uint32]uint32{7: 100}}, kept: true,
			reason: "VRF is referenced by a plugin decap-VRF grant (aux index 7); " +
				"the grant of a SID that was just changed in place is withdrawn about a second later, and retried if that fails, so retry if no SID uses this VRF", calls: []string{"list", "grants"}},
		{name: "device delete error", vrf: "vrf-a", device: true, deleteErr: boom, kept: true,
			reason: "delete kernel device: boom", calls: []string{"list", "grants", "delete"}},
		{name: "purge error", vrf: "vrf-a", device: true, purgeErr: boom, kept: true,
			reason: "remove the headend records left in this VRF: boom", calls: []string{"list", "grants", "delete", "purge"}},
		{name: "device ok", vrf: "vrf-a", device: true, deleted: true, calls: []string{"list", "grants", "delete", "purge"}},
		{name: "deviceless resolved, referenced", vrf: "eth0", sids: fakeSidTable{refs: map[string]uint32{"fd00::/64": 10}}, kept: true,
			reason: "VRF is referenced by SID fd00::/64", calls: []string{"list"}},
		{name: "deviceless resolved, ok", vrf: "eth0", deleted: true, calls: []string{"list", "grants", "purge"}},
		{name: "deviceless unresolved", vrf: "mup-vrf", sids: fakeSidTable{refs: map[string]uint32{"fd00::/64": 0}}, deleted: true,
			calls: []string{"purge"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s, _, dev := newTestVrfServerFull()
			ctx := context.Background()
			if c.device {
				if _, err := s.VrfCreate(ctx, connect.NewRequest(&v1.VrfCreateRequest{Vrfs: []*v1.Vrf{{Name: c.vrf, TableId: 100}}})); err != nil {
					t.Fatal(err)
				}
			} else if c.vrf == "eth0" || c.vrf == "mup-vrf" {
				ac := &v1.VrfAc{InterfaceName: "eth1"}
				if _, err := s.VrfAcAdd(ctx, connect.NewRequest(&v1.VrfAcAddRequest{Name: c.vrf, Ac: ac})); err != nil {
					t.Fatal(err)
				}
				if _, err := s.VrfAcRemove(ctx, connect.NewRequest(&v1.VrfAcRemoveRequest{Name: c.vrf, Ac: ac})); err != nil {
					t.Fatal(err)
				}
			}
			if c.ac {
				if _, err := s.VrfAcAdd(ctx, connect.NewRequest(&v1.VrfAcAddRequest{Name: c.vrf, Ac: &v1.VrfAc{InterfaceName: "eth0"}})); err != nil {
					t.Fatal(err)
				}
			}
			if c.bound {
				s.bindings.(*fakeBindings).names = map[string]bool{c.vrf: true}
			}
			var calls []string
			sids := c.sids
			s.sids = &recordingSidTable{fakeSidTable: &sids, calls: &calls, grantErr: c.grantErr, purgeErr: c.purgeErr}
			dev.deleteErr = c.deleteErr
			dev.deleteHook = func() {
				calls = append(calls, "delete")
				if _, err := s.mgr.LookupID(c.vrf); err == nil {
					t.Error("the VRF's name resolves during the device teardown")
				}
			}

			s.mu.Lock()
			deleted, opErr := s.deleteOne(c.vrf)
			s.mu.Unlock()

			if deleted != c.deleted {
				t.Errorf("deleted = %v, want %v", deleted, c.deleted)
			}
			reason := ""
			if opErr != nil {
				reason = opErr.Reason
				if opErr.TriggerPrefix != c.vrf {
					t.Errorf("TriggerPrefix = %q, want %q", opErr.TriggerPrefix, c.vrf)
				}
			}
			if reason != c.reason {
				t.Errorf("reason = %q, want %q", reason, c.reason)
			}
			if !slices.Equal(calls, c.calls) {
				t.Errorf("calls = %v, want %v", calls, c.calls)
			}
			if _, ok := s.mgr.Get(c.vrf); ok != c.kept {
				t.Errorf("VRF in the manager = %v, want %v", ok, c.kept)
			}
			if c.kept {
				if _, err := s.mgr.LookupID(c.vrf); err != nil {
					t.Errorf("the refused delete left the VRF unresolvable: %v", err)
				}
			}
		})
	}
}
