package server

import (
	"context"
	"testing"

	"connectrpc.com/connect"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/vinbero"
)

// An L2 circuit takes H.Encaps.L2 and H.Encaps.L2.Red only. Any other mode
// made the dispatcher treat the port as having no circuit (a plugin slot or
// an L3 mode) or was saved as a number the next start could not read back
// (16), and a mode or ID past its field was cut down onto another value.
func TestHeadendL2CreateChecks(t *testing.T) {
	for _, tc := range []struct {
		name string
		hl2  *v1.HeadendL2
		ok   bool
	}{
		{"default mode", &v1.HeadendL2{Segments: segs("fc00::1")}, true},
		{"H.Encaps.L2", &v1.HeadendL2{Mode: hEncapsL2, Segments: segs("fc00::1")}, true},
		{"reduced", &v1.HeadendL2{Mode: hEncapsL2R, Segments: segs("fc00::1")}, true},
		{"plugin slot", &v1.HeadendL2{Mode: pluginSlot, Segments: segs("fc00::1")}, false},
		{"L3 mode", &v1.HeadendL2{Mode: hEncaps, Segments: segs("fc00::1")}, false},
		{"mode 259 wraps to H.Encaps.L2", &v1.HeadendL2{Mode: 259, Segments: segs("fc00::1")}, false},
		{"mode 256 wraps to UNSPECIFIED", &v1.HeadendL2{Mode: 256, Segments: segs("fc00::1")}, false},
		{"no BD without segments", &v1.HeadendL2{}, false},
		{"BD without segments", &v1.HeadendL2{BdId: 100}, true},
		{"IPv4 segment", &v1.HeadendL2{Segments: segs("192.0.2.1")}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			created := 0
			s := NewHeadendL2Server(nil)
			s.lookupLink = lookupLo
			s.circuits = &fakeBook{create: func(c vinbero.L2Circuit) error {
				created++
				want := tc.hl2.Mode
				if want == hUnspec {
					want = hEncapsL2
				}
				if c.Entry.Mode != uint8(want) || uint32(c.Entry.BdId) != tc.hl2.BdId || uint32(c.VLAN) != tc.hl2.VlanId {
					t.Errorf("wrote mode %d bd %d vlan %d for %v", c.Entry.Mode, c.Entry.BdId, c.VLAN, tc.hl2)
				}
				return nil
			}}
			tc.hl2.InterfaceName = "lo"
			tc.hl2.SrcAddr = "fc00::9"
			resp, err := s.HeadendL2Create(context.Background(),
				connect.NewRequest(&v1.HeadendL2CreateRequest{HeadendL2S: []*v1.HeadendL2{tc.hl2}}))
			if err != nil {
				t.Fatal(err)
			}
			want, wantErrs := 0, 1
			if tc.ok {
				want, wantErrs = 1, 0
			}
			if created != want || len(resp.Msg.Created) != want || len(resp.Msg.Errors) != wantErrs {
				t.Errorf("book writes %d, created %v, errors %v; want ok=%v", created, resp.Msg.Created, resp.Msg.Errors, tc.ok)
			}
		})
	}
}

// The source and segments of an L2 entry must name SRv6 nodes only where
// the data plane sends with them: a BD peer and a circuit without a bridge
// domain. A circuit in a bridge domain sends with its peers' and keeps
// taking what it took before.
func TestL2EntryAddressesOnlyWhereRead(t *testing.T) {
	for _, tc := range []struct {
		name string
		hl2  *v1.HeadendL2
		ok   bool
	}{
		{"no BD, loopback source", &v1.HeadendL2{SrcAddr: "::1", Segments: segs("fc00::1")}, false},
		{"no BD, loopback segment", &v1.HeadendL2{SrcAddr: "fc00::9", Segments: segs("::1")}, false},
		{"BD, loopback source", &v1.HeadendL2{BdId: 100, SrcAddr: "::1", Segments: segs("fc00::1")}, true},
		{"BD, loopback segment", &v1.HeadendL2{BdId: 100, SrcAddr: "fc00::9", Segments: segs("::1")}, true},
		{"BD, unparsable source", &v1.HeadendL2{BdId: 100, SrcAddr: "nope"}, false},
		{"no BD, container after the first", &v1.HeadendL2{SrcAddr: "fc00::9", Segments: segs("fc00::1 ::1")}, true},
	} {
		if _, err := circuitEntry(tc.hl2); (err == nil) != tc.ok {
			t.Errorf("%s: circuitEntry = %v, want ok=%v", tc.name, err, tc.ok)
		}
	}
	if _, err := bdPeerEntry(&v1.BdPeer{BdId: 100, SrcAddr: "::1", Segments: segs("fc00::1")}); err == nil {
		t.Error("bdPeerEntry took a loopback source")
	}
	if _, err := bdPeerEntry(&v1.BdPeer{BdId: 100, SrcAddr: "fc00::9", Segments: segs("fc00::1 ff01:8:7:6:5:4:3:2")}); err != nil {
		t.Errorf("bdPeerEntry refused a packed C-SID container after the first segment: %v", err)
	}
	if _, err := bdPeerEntry(&v1.BdPeer{BdId: 100, SrcAddr: "fc00::9", Segments: segs("::1 fc00::1")}); err == nil {
		t.Error("bdPeerEntry took a loopback outer destination")
	}
}

// A BD peer needs a bridge domain that looks peers up (1-65535), a segment
// for its BUM copies, and a mode headend_l2_progs runs; a plugin slot is
// how a headend_l2 plugin is selected, so it is accepted here.
func TestBdPeerEntryChecks(t *testing.T) {
	for _, tc := range []struct {
		name string
		peer *v1.BdPeer
		mode uint8 // of the entry; 0 = refused
	}{
		{"default", &v1.BdPeer{BdId: 100, Segments: segs("fc00::1")}, uint8(hEncapsL2)},
		{"plugin slot", &v1.BdPeer{BdId: 100, Mode: pluginSlot, Segments: segs("fc00::1")}, uint8(pluginSlot)},
		{"reduced", &v1.BdPeer{BdId: 100, Mode: hEncapsL2R, Segments: segs("fc00::1")}, uint8(hEncapsL2R)},
		{"L3 mode", &v1.BdPeer{BdId: 100, Mode: hEncaps, Segments: segs("fc00::1")}, 0},
		{"mode 272 wraps to the slot", &v1.BdPeer{BdId: 100, Mode: 272, Segments: segs("fc00::1")}, 0},
		{"BD 0", &v1.BdPeer{Segments: segs("fc00::1")}, 0},
		{"bd_id 65636", &v1.BdPeer{BdId: 65636, Segments: segs("fc00::1")}, 0},
		{"no segments", &v1.BdPeer{BdId: 100}, 0},
		{"IPv4 segment", &v1.BdPeer{BdId: 100, Segments: segs("192.0.2.1")}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			entry, err := bdPeerEntry(tc.peer)
			if tc.mode == 0 {
				if err == nil {
					t.Errorf("accepted as %+v", entry)
				}
				return
			}
			if err != nil || entry.Mode != tc.mode || entry.BdId != 100 || entry.NumSegments != 1 {
				t.Errorf("bdPeerEntry = %+v, %v; want mode %d in BD 100", entry, err, tc.mode)
			}
		})
	}
}
