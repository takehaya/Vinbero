package server

import (
	"errors"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/locator"
)

// newProtoToEntryServer builds a SidFunctionServer with nil deps. protoToEntry
// only reads s.pluginAux on the plugin_aux_json branch, and never touches
// s.mapOps; tests that exercise raw / index / range-check paths can therefore
// share this minimal server without spinning up real BPF maps.
func newProtoToEntryServer() *SidFunctionServer {
	return NewSidFunctionServer(nil, nil, nil, nil)
}

// pluginAction returns a v1.Srv6LocalAction value inside the endpoint plugin
// slot range so plugin_aux_index validation succeeds. Action 32 corresponds
// to EndpointPluginBase.
func pluginAction() v1.Srv6LocalAction {
	return v1.Srv6LocalAction(bpf.EndpointPluginBase)
}

// TestProtoToEntry_3WayExclusive verifies that plugin_aux_raw,
// plugin_aux_json and plugin_aux_index cannot be combined on the same
// SidFunction. Single-field combinations that don't require pluginAux
// wiring (raw alone, index alone, none) are also asserted to succeed.
func TestProtoToEntry_3WayExclusive(t *testing.T) {
	s := newProtoToEntryServer()

	cases := []struct {
		name       string
		raw        []byte
		jsonStr    string
		index      uint32
		action     v1.Srv6LocalAction
		wantErr    bool
		wantAuxNil bool // only meaningful when wantErr == false
		wantAuxIdx uint16
	}{
		{
			name:       "raw only",
			raw:        []byte{1, 2, 3},
			action:     pluginAction(),
			wantErr:    false,
			wantAuxNil: false,
		},
		{
			name:       "index only",
			index:      1,
			action:     pluginAction(),
			wantErr:    false,
			wantAuxNil: true, // index path returns aux == nil
			wantAuxIdx: 1,
		},
		{
			name:       "all zero",
			action:     pluginAction(),
			wantErr:    false,
			wantAuxNil: true,
		},
		{
			name:    "raw + json",
			raw:     []byte{1},
			jsonStr: "{}",
			wantErr: true,
		},
		{
			name:    "json + index",
			jsonStr: "{}",
			index:   1,
			action:  pluginAction(),
			wantErr: true,
		},
		{
			name:    "raw + index",
			raw:     []byte{1},
			index:   1,
			action:  pluginAction(),
			wantErr: true,
		},
		{
			name:    "all three",
			raw:     []byte{1},
			jsonStr: "{}",
			index:   1,
			action:  pluginAction(),
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sf := &v1.SidFunction{
				Action:         tc.action,
				PluginAuxRaw:   tc.raw,
				PluginAuxJson:  tc.jsonStr,
				PluginAuxIndex: tc.index,
			}
			entry, aux, err := s.protoToEntry(sf)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got entry=%+v aux=%+v", entry, aux)
				}
				if !strings.Contains(err.Error(), "mutually exclusive") {
					t.Fatalf("expected 'mutually exclusive' in error, got %q", err.Error())
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if entry == nil {
				t.Fatalf("expected non-nil entry")
			}
			if tc.wantAuxNil && aux != nil {
				t.Fatalf("expected aux to be nil, got %+v", aux)
			}
			if !tc.wantAuxNil && aux == nil {
				t.Fatalf("expected non-nil aux")
			}
			if tc.wantAuxIdx != 0 && entry.AuxIndex != tc.wantAuxIdx {
				t.Fatalf("expected entry.AuxIndex=%d, got %d", tc.wantAuxIdx, entry.AuxIndex)
			}
		})
	}
}

// TestProtoToEntry_PluginAuxIndexValidation covers the action-range and
// uint16 boundary checks on the plugin_aux_index branch.
func TestProtoToEntry_PluginAuxIndexValidation(t *testing.T) {
	s := newProtoToEntryServer()

	cases := []struct {
		name      string
		action    v1.Srv6LocalAction
		index     uint32
		wantErr   bool
		errSubstr string
		wantIdx   uint16
	}{
		{
			name:      "action below plugin range",
			action:    v1.Srv6LocalAction(bpf.EndpointPluginBase - 17), // 15
			index:     1,
			wantErr:   true,
			errSubstr: "plugin_aux_index requires action",
		},
		{
			name:      "action at EndpointProgMax (out of range)",
			action:    v1.Srv6LocalAction(bpf.EndpointProgMax), // 64
			index:     1,
			wantErr:   true,
			errSubstr: "plugin_aux_index requires action",
		},
		{
			name:      "index exceeds uint16",
			action:    pluginAction(),
			index:     0x10000,
			wantErr:   true,
			errSubstr: "uint16",
		},
		{
			name:    "valid plugin index",
			action:  pluginAction(),
			index:   1,
			wantErr: false,
			wantIdx: 1,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sf := &v1.SidFunction{
				Action:         tc.action,
				PluginAuxIndex: tc.index,
			}
			entry, aux, err := s.protoToEntry(sf)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got entry=%+v aux=%+v", entry, aux)
				}
				if tc.errSubstr != "" && !strings.Contains(err.Error(), tc.errSubstr) {
					t.Fatalf("expected error containing %q, got %q", tc.errSubstr, err.Error())
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if entry == nil {
				t.Fatalf("expected non-nil entry")
			}
			if entry.AuxIndex != tc.wantIdx {
				t.Fatalf("expected entry.AuxIndex=%d, got %d", tc.wantIdx, entry.AuxIndex)
			}
			// index path must not produce a built-in aux entry.
			if aux != nil {
				t.Fatalf("expected aux=nil on index path, got %+v", aux)
			}
		})
	}
}

// TestProtoToEntry_ActionUint8Range guards against silent uint8 truncation.
// Action values outside [0, 255] must be rejected before the entry is built,
// otherwise the stored entry.Action and the action used to derive the plugin
// owner tag would diverge by multiples of 256.
func TestProtoToEntry_ActionUint8Range(t *testing.T) {
	s := newProtoToEntryServer()

	t.Run("action 256 rejected", func(t *testing.T) {
		sf := &v1.SidFunction{
			Action: v1.Srv6LocalAction(256),
		}
		_, _, err := s.protoToEntry(sf)
		if err == nil {
			t.Fatalf("expected error for action 256")
		}
		if !strings.Contains(err.Error(), "uint8") {
			t.Fatalf("expected error mentioning uint8, got %q", err.Error())
		}
	})

	t.Run("negative action rejected", func(t *testing.T) {
		sf := &v1.SidFunction{
			Action: v1.Srv6LocalAction(-1),
		}
		_, _, err := s.protoToEntry(sf)
		if err == nil {
			t.Fatalf("expected error for negative action")
		}
		if !strings.Contains(err.Error(), "uint8") {
			t.Fatalf("expected error mentioning uint8, got %q", err.Error())
		}
	})

	// action=255 is in uint8 range: it passes that check and is refused
	// for carrying plugin bytes outside the plugin action range.
	t.Run("action 255 passes the uint8 check", func(t *testing.T) {
		sf := &v1.SidFunction{
			Action:       v1.Srv6LocalAction(255),
			PluginAuxRaw: []byte{0xab},
		}
		_, _, err := s.protoToEntry(sf)
		if err == nil || strings.Contains(err.Error(), "uint8") {
			t.Fatalf("err = %v, want a refusal that is not the uint8 range", err)
		}
	})
}

// TestProtoToEntry_Gtp4eSrcConfig verifies the END_M_GTP4_E source rules:
// exactly one of gtp_v4_src_addr / gtp_v4_src_position must be set, the
// position is bounded at 96 (32 bits of the outer IPv6 SA must remain), and
// position 0 is accepted (presence lives in proto3 optional, not in a zero
// sentinel).
func TestProtoToEntry_Gtp4eSrcConfig(t *testing.T) {
	s := newProtoToEntryServer()
	pos := func(v uint32) *uint32 { return &v }

	cases := []struct {
		name    string
		addr    string
		pos     *uint32
		wantErr string // substring; empty = expect success
	}{
		{name: "addr only", addr: "172.16.0.254"},
		{name: "position only", pos: pos(64)},
		{name: "position zero", pos: pos(0)},
		{name: "position max", pos: pos(96)},
		{name: "neither", wantErr: "requires gtp_v4_src_addr or gtp_v4_src_position"},
		{name: "both", addr: "172.16.0.254", pos: pos(64), wantErr: "mutually exclusive"},
		{name: "position out of range", pos: pos(97), wantErr: "out of range"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sf := &v1.SidFunction{
				Action:           v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_M_GTP4_E,
				TriggerPrefix:    "fc00:1::/56",
				ArgsOffset:       7,
				GtpV4SrcAddr:     tc.addr,
				GtpV4SrcPosition: tc.pos,
			}
			_, aux, err := s.protoToEntry(sf)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("want error containing %q, got %v", tc.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			gotOff, gotSrc, fromOuter, gotPos := bpf.SidAuxGtp4eData(aux)
			if gotOff != 7 {
				t.Errorf("args_offset: got %d, want 7", gotOff)
			}
			if tc.pos != nil {
				if !fromOuter || uint32(gotPos) != *tc.pos {
					t.Errorf("v4src: got fromOuter=%v pos=%d, want true %d", fromOuter, gotPos, *tc.pos)
				}
			} else {
				if fromOuter {
					t.Errorf("v4src: got fromOuter=true, want false for static addr")
				}
				if got := bpf.FormatIPv4Optional(gotSrc); got != tc.addr {
					t.Errorf("gtp_v4_src_addr: got %q, want %q", got, tc.addr)
				}
			}
		})
	}
}

// TestProtoToEntry_GtpArgsOffset pins the args_offset bounds of the GTP
// behaviors: the Args.Mob.Session (9 bytes for GTP4, 5 for GTP6) must fit
// the 16-byte SID, the uint32 is checked before it narrows to the aux byte
// (263 must not wrap to 7), and End.M.GTP4.E / End.M.GTP6.E refuse a
// trigger prefix longer than args_offset*8, which would cover argument bits.
// End.M.GTP6.D writes the arguments into the last SID, so its /128 stays,
// and it refuses offset 0, which would overwrite that SID's locator.
// End.M.GTP6.D.Di never reads the offset and keeps 0.
func TestProtoToEntry_GtpArgsOffset(t *testing.T) {
	s := newProtoToEntryServer()
	const (
		gtp4e  = v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_M_GTP4_E
		gtp6d  = v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_M_GTP6_D
		gtp6di = v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_M_GTP6_D_DI
		gtp6e  = v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_M_GTP6_E
	)
	cases := []struct {
		name    string
		action  v1.Srv6LocalAction
		prefix  string
		offset  uint32
		wantErr string // substring; empty = expect success
	}{
		{"GTP4.E offset 0 /0", gtp4e, "::/0", 0, ""},
		{"GTP4.E offset 8", gtp4e, "fc00:1::/56", 8, "args_offset 8 out of range (0..7)"},
		{"GTP4.E offset 263", gtp4e, "fc00:1::/56", 263, "args_offset 263 out of range (0..7)"},
		{"GTP4.E /56 at offset 7", gtp4e, "fc00:1::/56", 7, ""},
		{"GTP4.E /57 at offset 7", gtp4e, "fc00:1::/57", 7, "trigger_prefix /57 covers the Args.Mob.Session at args_offset 7 (must be /56 or shorter)"},
		{"GTP4.E /128 at offset 7", gtp4e, "fc00:1::1/128", 7, "must be /56 or shorter"},
		{"GTP6.E offset 11", gtp6e, "fc00:1::/64", 11, ""},
		{"GTP6.E offset 12", gtp6e, "fc00:1::/64", 12, "args_offset 12 out of range (0..11)"},
		{"GTP6.E offset 263", gtp6e, "fc00:1::/56", 263, "args_offset 263 out of range (0..11)"},
		{"GTP6.E /64 at offset 8", gtp6e, "fc00:1::/64", 8, ""},
		{"GTP6.E /65 at offset 8", gtp6e, "fc00:1::/65", 8, "must be /64 or shorter"},
		{"GTP6.E /128 at offset 8", gtp6e, "fc00:1::1/128", 8, "must be /64 or shorter"},
		{"GTP6.D offset 0", gtp6d, "fc00:1::1/128", 0, "END_M_GTP6_D requires args_offset"},
		{"GTP6.D /128 offset 1", gtp6d, "fc00:1::1/128", 1, ""},
		{"GTP6.D /128 offset 11", gtp6d, "fc00:1::1/128", 11, ""},
		{"GTP6.D offset 12", gtp6d, "fc00:1::1/128", 12, "args_offset 12 out of range (1..11)"},
		{"GTP6.D offset 263", gtp6d, "fc00:1::1/128", 263, "args_offset 263 out of range (1..11)"},
		{"GTP6.D.Di offset 0", gtp6di, "fc00:1::1/128", 0, ""},
		{"GTP6.D.Di /128 offset 11", gtp6di, "fc00:1::1/128", 11, ""},
		{"GTP6.D.Di offset 12", gtp6di, "fc00:1::1/128", 12, "args_offset 12 out of range (0..11)"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sf := &v1.SidFunction{
				Action:        tc.action,
				TriggerPrefix: tc.prefix,
				ArgsOffset:    tc.offset,
			}
			switch tc.action {
			case gtp4e:
				sf.GtpV4SrcAddr = "10.0.0.1"
			case gtp6e:
				sf.SrcAddr = "2001:db8::1"
				sf.DstAddr = "2001:db8::2"
			}
			_, aux, err := s.protoToEntry(sf)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("want error containing %q, got %v", tc.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			// All three aux variants keep args_offset in the first byte.
			if got := aux.Nexthop.Nexthop[0]; uint32(got) != tc.offset {
				t.Errorf("stored args_offset = %d, want %d", got, tc.offset)
			}
		})
	}
}

// TestHeadendv4ArgsOffsetBounds: H.M.GTP4.D writes the 9-byte GTP4
// Args.Mob.Session into the last SID, so the headend accepts offsets 1..7
// only: the data plane drops a larger one, and 0 overwrites the SID's
// locator.
func TestHeadendv4ArgsOffsetBounds(t *testing.T) {
	s := NewHeadendv4Server(nil, nil)
	for _, tc := range []struct {
		offset uint32
		errSub string // empty: accepted
	}{
		{0, "H_M_GTP4_D requires args_offset"},
		{1, ""},
		{7, ""},
		{8, "args_offset must be 1-7"},
		{15, "args_offset must be 1-7"},
		{263, "args_offset must be 1-7"},
	} {
		_, err := s.protoToEntry(&v1.Headendv4{
			Mode:          v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_M_GTP4_D,
			TriggerPrefix: "10.0.0.0/24",
			SrcAddr:       "fc00:1::1",
			Segments:      []string{"fc00:3::3"},
			ArgsOffset:    tc.offset,
		})
		if tc.errSub == "" && err != nil {
			t.Errorf("args_offset %d: unexpected error %v", tc.offset, err)
		}
		if tc.errSub != "" && (err == nil || !strings.Contains(err.Error(), tc.errSub)) {
			t.Errorf("args_offset %d: want an error containing %q, got %v", tc.offset, tc.errSub, err)
		}
	}
}

// TestHeadendv6ArgsOffsetBounds: H.M.GTP6.D writes the 5-byte GTP6
// Args.Mob.Session into the last SID, so it accepts offsets 1..11; 0 would
// overwrite that SID's locator. The modes that do not write the arguments
// keep 0.
func TestHeadendv6ArgsOffsetBounds(t *testing.T) {
	const (
		encaps    = v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS
		gtp6d     = v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_M_GTP6_D
		gtp6dTEID = v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_M_GTP6_D_TEID
	)
	s := NewHeadendv6Server(nil, nil)
	for _, tc := range []struct {
		mode   v1.Srv6HeadendBehavior
		offset uint32
		errSub string // empty: accepted
	}{
		{gtp6d, 0, "H_M_GTP6_D requires args_offset"},
		{gtp6d, 1, ""},
		{gtp6d, 11, ""},
		{gtp6d, 12, "args_offset must be 1-11 for H_M_GTP6_D"},
		{encaps, 0, ""},
		{encaps, 12, "args_offset must be 0-11"},
		{gtp6dTEID, 0, ""},
	} {
		h := &v1.Headendv6{
			Mode:          tc.mode,
			TriggerPrefix: "2001:db8::/64",
			SrcAddr:       "fc00:1::1",
			Segments:      []string{"fc00:3::3"},
			ArgsOffset:    tc.offset,
		}
		if tc.mode == gtp6dTEID {
			h.Segments = nil
		}
		_, err := s.protoToEntry(h)
		if tc.errSub == "" && err != nil {
			t.Errorf("%s args_offset %d: unexpected error %v", tc.mode, tc.offset, err)
		}
		if tc.errSub != "" && (err == nil || !strings.Contains(err.Error(), tc.errSub)) {
			t.Errorf("%s args_offset %d: want an error containing %q, got %v", tc.mode, tc.offset, tc.errSub, err)
		}
	}
}

// TestProtoToEntry_EndASValidation covers the proxy forward-direction
// validation and the aux layout round trip for END_AS.
func TestProtoToEntry_EndASValidation(t *testing.T) {
	s := newProtoToEntryServer()
	ifaceIn := uint32(42)
	base := func() *v1.SidFunction {
		in := ifaceIn
		return &v1.SidFunction{
			Action:        v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_AS,
			TriggerPrefix: "fc00:2::100/128",
			Oif:           7,
			IfaceIn:       &in,
			InnerType:     v1.Srv6ProxyInnerType_SRV6_PROXY_INNER_TYPE_IPV4,
		}
	}

	t.Run("valid FIB mode", func(t *testing.T) {
		entry, aux, err := s.protoToEntry(base())
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if entry.Action != uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_AS) {
			t.Fatalf("action = %d", entry.Action)
		}
		svc := bpf.SidAuxServiceData(aux)
		if svc.IfaceOut != 7 || svc.IfaceIn != 42 || svc.InnerType != bpf.SvcInnerIPv4 || svc.Flags != 0 {
			t.Fatalf("aux round trip mismatch: %+v", svc)
		}
	})

	t.Run("missing oif", func(t *testing.T) {
		sf := base()
		sf.Oif = 0
		if _, _, err := s.protoToEntry(sf); err == nil {
			t.Fatal("expected error for missing oif")
		}
	})

	t.Run("missing iface_in", func(t *testing.T) {
		sf := base()
		sf.IfaceIn = nil
		if _, _, err := s.protoToEntry(sf); err == nil {
			t.Fatal("expected error for missing iface_in")
		}
	})

	t.Run("missing inner_type", func(t *testing.T) {
		sf := base()
		sf.InnerType = v1.Srv6ProxyInnerType_SRV6_PROXY_INNER_TYPE_UNSPECIFIED
		if _, _, err := s.protoToEntry(sf); err == nil {
			t.Fatal("expected error for missing inner_type")
		}
	})

	t.Run("service_mac on Ethernet inner", func(t *testing.T) {
		sf := base()
		sf.InnerType = v1.Srv6ProxyInnerType_SRV6_PROXY_INNER_TYPE_ETHERNET
		mac := "02:00:00:00:00:01"
		sf.ServiceMac = &mac
		if _, _, err := s.protoToEntry(sf); err == nil {
			t.Fatal("expected error for service_mac with Ethernet inner")
		}
	})

	t.Run("invalid service_mac", func(t *testing.T) {
		sf := base()
		mac := "not-a-mac"
		sf.ServiceMac = &mac
		if _, _, err := s.protoToEntry(sf); err == nil {
			t.Fatal("expected error for invalid service_mac")
		}
	})
}

// TestBuildServiceIngress_EndAS covers the static CACHE validation.
func TestBuildServiceIngress_EndAS(t *testing.T) {
	s := newProtoToEntryServer()
	ifaceIn := uint32(42)
	base := func() *v1.SidFunction {
		in := ifaceIn
		return &v1.SidFunction{
			Action:        v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_AS,
			TriggerPrefix: "fc00:2::100/128",
			Oif:           7,
			IfaceIn:       &in,
			InnerType:     v1.Srv6ProxyInnerType_SRV6_PROXY_INNER_TYPE_IPV4,
			SrcAddr:       "fc00:2::1",
			Segments:      []string{"fc00:3::3", "fc00:4::4"},
		}
	}

	t.Run("valid", func(t *testing.T) {
		ing, err := s.buildServiceIngress(base())
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if ing.Behavior != bpf.SvcRetAS || ing.InnerTypeMask != bpf.SvcInnerIPv4 {
			t.Fatalf("unexpected entry: %+v", ing)
		}
		if ing.Encap.NumSegments != 2 {
			t.Fatalf("num segments = %d", ing.Encap.NumSegments)
		}
		if ing.Sid[0] != 0xfc {
			t.Fatalf("owning sid not captured: % x", ing.Sid)
		}
	})

	t.Run("missing segments", func(t *testing.T) {
		sf := base()
		sf.Segments = nil
		if _, err := s.buildServiceIngress(sf); err == nil {
			t.Fatal("expected error for missing segments")
		}
	})

	t.Run("missing src_addr", func(t *testing.T) {
		sf := base()
		sf.SrcAddr = ""
		if _, err := s.buildServiceIngress(sf); err == nil {
			t.Fatal("expected error for missing src_addr")
		}
	})

	t.Run("non-/128 trigger prefix", func(t *testing.T) {
		sf := base()
		sf.TriggerPrefix = "fc00:2::/64"
		if _, err := s.buildServiceIngress(sf); err == nil {
			t.Fatal("expected error for non-/128 prefix")
		}
	})
}

// TestBuildServiceIngress_EndAD covers the dynamic-proxy variant: no
// static CACHE is accepted, and the binding carries the AD behavior.
func TestBuildServiceIngress_EndAD(t *testing.T) {
	s := newProtoToEntryServer()
	ifaceIn := uint32(42)
	base := func() *v1.SidFunction {
		in := ifaceIn
		return &v1.SidFunction{
			Action:        v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_AD,
			TriggerPrefix: "fc00:2::200/128",
			Oif:           7,
			IfaceIn:       &in,
			InnerType:     v1.Srv6ProxyInnerType_SRV6_PROXY_INNER_TYPE_IPV4,
		}
	}

	t.Run("valid", func(t *testing.T) {
		ing, err := s.buildServiceIngress(base())
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if ing.Behavior != bpf.SvcRetAD {
			t.Fatalf("behavior = %d, want SvcRetAD", ing.Behavior)
		}
		if ing.Encap.NumSegments != 0 {
			t.Fatalf("dynamic proxy must not embed a static CACHE: %+v", ing.Encap)
		}
	})

	t.Run("static CACHE rejected", func(t *testing.T) {
		sf := base()
		sf.Segments = []string{"fc00:3::3"}
		if _, err := s.buildServiceIngress(sf); err == nil {
			t.Fatal("expected error for segments on END_AD")
		}
	})

	t.Run("hop_limit_margin round trip", func(t *testing.T) {
		sf := base()
		margin := uint32(4)
		sf.HopLimitMargin = &margin
		_, aux, err := s.protoToEntry(sf)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got := bpf.SidAuxServiceData(aux).HopLimitMargin; got != 4 {
			t.Fatalf("hop_limit_margin = %d, want 4", got)
		}
	})

	t.Run("hop_limit_margin out of range", func(t *testing.T) {
		sf := base()
		margin := uint32(300)
		sf.HopLimitMargin = &margin
		if _, _, err := s.protoToEntry(sf); err == nil {
			t.Fatal("expected error for margin > 255")
		}
	})
}

// TestProtoToEntry_EndAMValidation covers the masquerading-proxy rules:
// static MAC delivery is mandatory and the circuit carries the SR packet
// itself (inner_type IPV6).
func TestProtoToEntry_EndAMValidation(t *testing.T) {
	s := newProtoToEntryServer()
	ifaceIn := uint32(42)
	mac := "02:00:00:00:00:01"
	base := func() *v1.SidFunction {
		in := ifaceIn
		m := mac
		return &v1.SidFunction{
			Action:        v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_AM,
			TriggerPrefix: "fc00:2::150/128",
			Oif:           1, // lo: has no MAC, so swap in a MAC-bearing oif when needed
			IfaceIn:       &in,
			InnerType:     v1.Srv6ProxyInnerType_SRV6_PROXY_INNER_TYPE_IPV6,
			ServiceMac:    &m,
		}
	}

	t.Run("service_mac required", func(t *testing.T) {
		sf := base()
		sf.ServiceMac = nil
		_, _, err := s.protoToEntry(sf)
		if err == nil || !strings.Contains(err.Error(), "requires service_mac") {
			t.Fatalf("expected the service_mac validation error, got %v", err)
		}
	})

	t.Run("inner_type must be IPV6", func(t *testing.T) {
		sf := base()
		sf.InnerType = v1.Srv6ProxyInnerType_SRV6_PROXY_INNER_TYPE_IPV4
		_, _, err := s.protoToEntry(sf)
		if err == nil || !strings.Contains(err.Error(), "requires inner_type IPV6") {
			t.Fatalf("expected the inner_type validation error, got %v", err)
		}
	})

	t.Run("static CACHE rejected", func(t *testing.T) {
		sf := base()
		sf.Segments = []string{"fc00:3::3"}
		if _, err := s.buildServiceIngress(sf); err == nil {
			t.Fatal("expected error for segments on END_AM")
		}
	})

	t.Run("ingress binding carries AM behavior", func(t *testing.T) {
		ing, err := s.buildServiceIngress(base())
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if ing.Behavior != bpf.SvcRetAM || ing.InnerTypeMask != bpf.SvcInnerIPv6 {
			t.Fatalf("unexpected binding: %+v", ing)
		}
	})
}

// TestProtoToEntry_EndAN covers the SR-aware native behavior: plain End
// processing with optional NF-catalog metadata in the aux.
func TestProtoToEntry_EndAN(t *testing.T) {
	s := newProtoToEntryServer()

	t.Run("name round trip", func(t *testing.T) {
		name := "demo-fw"
		entry, aux, err := s.protoToEntry(&v1.SidFunction{
			Action:        v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_AN,
			TriggerPrefix: "fc00:a1::1/128",
			ServiceName:   &name,
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if entry.Action != uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_AN) {
			t.Fatalf("action = %d", entry.Action)
		}
		if got := bpf.SidAuxServiceNameData(aux); got != "demo-fw" {
			t.Fatalf("service_name round trip: %q", got)
		}
	})

	t.Run("no metadata means no aux", func(t *testing.T) {
		_, aux, err := s.protoToEntry(&v1.SidFunction{
			Action:        v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_AN,
			TriggerPrefix: "fc00:a1::2/128",
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if aux != nil {
			t.Fatalf("expected no aux without metadata, got %+v", aux)
		}
	})

	t.Run("non-ASCII and NUL rejected", func(t *testing.T) {
		for _, bad := range []string{"demo\x00fw", "デモfw", "demo\tfw"} {
			name := bad
			_, _, err := s.protoToEntry(&v1.SidFunction{
				Action:        v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_AN,
				TriggerPrefix: "fc00:a1::4/128",
				ServiceName:   &name,
			})
			if err == nil || !strings.Contains(err.Error(), "printable ASCII") {
				t.Fatalf("%q: expected the printable-ASCII error, got %v", bad, err)
			}
		}
	})

	t.Run("name too long", func(t *testing.T) {
		name := strings.Repeat("x", 64)
		_, _, err := s.protoToEntry(&v1.SidFunction{
			Action:        v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_AN,
			TriggerPrefix: "fc00:a1::3/128",
			ServiceName:   &name,
		})
		if err == nil || !strings.Contains(err.Error(), "service_name") {
			t.Fatalf("expected the service_name length error, got %v", err)
		}
	})
}

// TestProtoToEntry_ProxyFieldScope covers validateProxyFieldScope: a
// behavior-specific field set on the wrong action must be rejected, not
// silently accepted and dropped (the protoToEntry/entryToProto asymmetry
// the project forbids).
func TestProtoToEntry_ProxyFieldScope(t *testing.T) {
	s := newProtoToEntryServer()

	t.Run("hop_limit_margin on non-AD rejected", func(t *testing.T) {
		margin := uint32(4)
		_, _, err := s.protoToEntry(&v1.SidFunction{
			Action:         v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT4,
			TriggerPrefix:  "fc00:1::1/128",
			HopLimitMargin: &margin,
		})
		if err == nil || !strings.Contains(err.Error(), "hop_limit_margin applies to END_AD only") {
			t.Fatalf("expected the hop_limit_margin scope error, got %v", err)
		}
	})

	t.Run("service_name on non-AN rejected", func(t *testing.T) {
		name := "demo"
		_, _, err := s.protoToEntry(&v1.SidFunction{
			Action:        v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END,
			TriggerPrefix: "fc00:1::1/128",
			ServiceName:   &name,
		})
		if err == nil || !strings.Contains(err.Error(), "service_name applies to END_AN only") {
			t.Fatalf("expected the service_name scope error, got %v", err)
		}
	})

	t.Run("inner_type on non-proxy rejected", func(t *testing.T) {
		_, _, err := s.protoToEntry(&v1.SidFunction{
			Action:        v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT4,
			TriggerPrefix: "fc00:1::1/128",
			InnerType:     v1.Srv6ProxyInnerType_SRV6_PROXY_INNER_TYPE_IPV4,
		})
		if err == nil || !strings.Contains(err.Error(), "inner_type applies to the proxy actions") {
			t.Fatalf("expected the inner_type scope error, got %v", err)
		}
	})

	t.Run("inner_type on a proxy action is allowed", func(t *testing.T) {
		in := uint32(1)
		_, _, err := s.protoToEntry(&v1.SidFunction{
			Action:        v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_AD,
			TriggerPrefix: "fc00:2::1/128",
			Oif:           1,
			IfaceIn:       &in,
			InnerType:     v1.Srv6ProxyInnerType_SRV6_PROXY_INNER_TYPE_IPV4,
		})
		if err != nil {
			t.Fatalf("unexpected error for a valid END_AD: %v", err)
		}
	})
}

// TestProtoToEntry_Replace verifies the END_REPLACE / END_X_REPLACE API
// contract: block/csid geometry, prefix width, C-SID zero reservation,
// nexthop requirements, and field scoping.
func TestProtoToEntry_Replace(t *testing.T) {
	s := newProtoToEntryServer()
	u32 := func(v uint32) *uint32 { return &v }

	tests := []struct {
		name    string
		sf      *v1.SidFunction
		wantErr string // empty = success
	}{
		{"End(REP) /80 with block 48", &v1.SidFunction{
			Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_REPLACE, TriggerPrefix: "fd00:aabb:ccdd:1111:2222::/80", UsidBlockLen: u32(48)}, ""},
		{"End(REP) csid 16", &v1.SidFunction{
			Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_REPLACE, TriggerPrefix: "fd00:aabb:ccdd:1111::/64", UsidBlockLen: u32(48), CsidLen: u32(16)}, ""},
		{"End(REP) requires block len", &v1.SidFunction{
			Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_REPLACE, TriggerPrefix: "fd00:aabb:ccdd:1111:2222::/80"}, "requires usid_block_len"},
		{"End(REP) wrong prefix width", &v1.SidFunction{
			Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_REPLACE, TriggerPrefix: "fd00:aabb:ccdd:1111:2222::/96", UsidBlockLen: u32(48)}, "must be /80"},
		{"End(REP) rejects zero C-SID", &v1.SidFunction{
			Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_REPLACE, TriggerPrefix: "fd00:aabb:ccdd::/80", UsidBlockLen: u32(48)}, "must be non-zero"},
		{"End(REP) rejects odd csid len", &v1.SidFunction{
			Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_REPLACE, TriggerPrefix: "fd00:aabb:ccdd:1111:2222::/80", UsidBlockLen: u32(48), CsidLen: u32(24)}, "not supported"},
		{"End(REP) rejects unaligned block", &v1.SidFunction{
			Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_REPLACE, TriggerPrefix: "fd00:aabb:ccdd:1111:2222::/76", UsidBlockLen: u32(44)}, "byte-aligned"},
		{"End(REP) rejects oversized geometry", &v1.SidFunction{
			Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_REPLACE, TriggerPrefix: "fd00:aabb:ccdd:1111:2222:3333:4444:0/128", UsidBlockLen: u32(96)}, "byte-aligned, block + csid_len <= 120"},
		{"End(REP) rejects nexthop", &v1.SidFunction{
			Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_REPLACE, TriggerPrefix: "fd00:aabb:ccdd:1111:2222::/80", UsidBlockLen: u32(48), Nexthop: "fc00:23::1"}, "do not take a nexthop"},
		{"End.X(REP) with nexthop", &v1.SidFunction{
			Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_X_REPLACE, TriggerPrefix: "fd00:aabb:ccdd:1111:2222::/80", UsidBlockLen: u32(48), Nexthop: "fc00:23::1"}, ""},
		{"End.X(REP) missing nexthop", &v1.SidFunction{
			Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_X_REPLACE, TriggerPrefix: "fd00:aabb:ccdd:1111:2222::/80", UsidBlockLen: u32(48)}, "requires an IPv6 nexthop"},
		{"csid_len on wrong action", &v1.SidFunction{
			Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END, TriggerPrefix: "fd00:1::1/128", CsidLen: u32(32)}, "only valid for END_UN"},
		{"rejects vrf_name", &v1.SidFunction{
			Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_REPLACE, TriggerPrefix: "fd00:aabb:ccdd:1111:2222::/80", UsidBlockLen: u32(48), VrfName: "lo"}, "do not take a vrf_name"},
		{"End.T(REP) requires vrf_name", &v1.SidFunction{
			Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_T_REPLACE, TriggerPrefix: "fd00:aabb:ccdd:1111:2222::/80", UsidBlockLen: u32(48)}, "requires a vrf_name"},
		{"End.T(REP) rejects a non-VRF device", &v1.SidFunction{
			Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_T_REPLACE, TriggerPrefix: "fd00:aabb:ccdd:1111:2222::/80", UsidBlockLen: u32(48), VrfName: "lo"}, "not a vrf"},
		{"End.T(REP) rejects nexthop", &v1.SidFunction{
			Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_T_REPLACE, TriggerPrefix: "fd00:aabb:ccdd:1111:2222::/80", UsidBlockLen: u32(48), VrfName: "lo", Nexthop: "fc00:23::1"}, "do not take a nexthop"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			entry, aux, err := s.protoToEntry(tt.sf)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			wantAction := tt.sf.Action
			if wantAction == v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_T_REPLACE {
				// The T variant is stored as END_REPLACE with the VRF in
				// the aux (List maps it back from the non-zero leading
				// word).
				wantAction = v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_REPLACE
			}
			if entry.Action != uint8(wantAction) {
				t.Errorf("action = %d, want %d", entry.Action, wantAction)
			}
			nexthop, blockLenBytes, csidLenBytes := bpf.SidAuxReplaceData(aux)
			if blockLenBytes != 6 {
				t.Errorf("block_len_bytes = %d, want 6", blockLenBytes)
			}
			wantCsid := uint8(4)
			if tt.sf.CsidLen != nil {
				wantCsid = uint8(*tt.sf.CsidLen / 8)
			}
			if csidLenBytes != wantCsid {
				t.Errorf("csid_len_bytes = %d, want %d", csidLenBytes, wantCsid)
			}
			want := netip.IPv6Unspecified()
			if tt.sf.Nexthop != "" {
				want = netip.MustParseAddr(tt.sf.Nexthop)
			}
			if got := netip.AddrFrom16(nexthop); got != want {
				t.Errorf("aux nexthop = %v, want %v", got, want)
			}
		})
	}
}

// TestBuildReplaceAux_ErrorPrecedence pins which error buildReplaceAux
// returns when a request breaks several rules at once: the checks run in a
// fixed order and the first failing check wins.
func TestBuildReplaceAux_ErrorPrecedence(t *testing.T) {
	u32 := func(v uint32) *uint32 { return &v }
	const (
		endReplace  = v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_REPLACE
		endXReplace = v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_X_REPLACE
		endTReplace = v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_T_REPLACE
	)
	const (
		valid80 = "fd00:aabb:ccdd:1111:2222::/80"
		zero80  = "fd00:aabb:ccdd::/80"
	)
	tests := []struct {
		name    string
		action  v1.Srv6LocalAction
		sf      *v1.SidFunction
		wantErr string
	}{
		{
			name:    "T_REPLACE rejects nexthop before requiring vrf_name",
			action:  endTReplace,
			sf:      &v1.SidFunction{TriggerPrefix: valid80, UsidBlockLen: u32(48), Nexthop: "fc00:23::1"},
			wantErr: "do not take a nexthop",
		},
		{
			name:    "END_REPLACE rejects vrf_name before nexthop and block len",
			action:  endReplace,
			sf:      &v1.SidFunction{TriggerPrefix: valid80, VrfName: "lo", Nexthop: "fc00:23::1"},
			wantErr: "do not take a vrf_name",
		},
		{
			name:    "missing usid_block_len precedes a bad trigger_prefix",
			action:  endReplace,
			sf:      &v1.SidFunction{TriggerPrefix: "not-a-prefix"},
			wantErr: "requires usid_block_len",
		},
		{
			name:    "unsupported csid_len precedes bad block geometry",
			action:  endReplace,
			sf:      &v1.SidFunction{TriggerPrefix: valid80, UsidBlockLen: u32(44), CsidLen: u32(24)},
			wantErr: "not supported",
		},
		{
			name:    "block geometry precedes a bad trigger_prefix",
			action:  endReplace,
			sf:      &v1.SidFunction{TriggerPrefix: "not-a-prefix", UsidBlockLen: u32(44)},
			wantErr: "byte-aligned",
		},
		{
			name:    "unparsable trigger_prefix is reported",
			action:  endReplace,
			sf:      &v1.SidFunction{TriggerPrefix: "not-a-prefix", UsidBlockLen: u32(48)},
			wantErr: "trigger_prefix:",
		},
		{
			name:    "wrong prefix width precedes zero C-SID",
			action:  endReplace,
			sf:      &v1.SidFunction{TriggerPrefix: "fd00:aabb:ccdd::/64", UsidBlockLen: u32(48)},
			wantErr: "must be /80",
		},
		{
			name:    "zero C-SID precedes a forbidden nexthop",
			action:  endReplace,
			sf:      &v1.SidFunction{TriggerPrefix: zero80, UsidBlockLen: u32(48), Nexthop: "fc00:23::1"},
			wantErr: "must be non-zero",
		},
		{
			name:    "zero C-SID precedes nexthop parsing",
			action:  endXReplace,
			sf:      &v1.SidFunction{TriggerPrefix: zero80, UsidBlockLen: u32(48), Nexthop: "not-an-ip"},
			wantErr: "must be non-zero",
		},
		{
			name:    "X_REPLACE parses a bad nexthop after the C-SID check",
			action:  endXReplace,
			sf:      &v1.SidFunction{TriggerPrefix: valid80, UsidBlockLen: u32(48), Nexthop: "not-an-ip"},
			wantErr: "requires an IPv6 nexthop",
		},
		{
			name:    "END_REPLACE rejects a nexthop after the C-SID check",
			action:  endReplace,
			sf:      &v1.SidFunction{TriggerPrefix: valid80, UsidBlockLen: u32(48), Nexthop: "fc00:23::1"},
			wantErr: "do not take a nexthop",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, _, err := newProtoToEntryServer().buildReplaceAux(tt.action, tt.sf, 0)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("err = %v, want containing %q", err, tt.wantErr)
			}
		})
	}
}

// TestProtoToEntry_Lbs verifies the End.LBS/End.XLBS mapping: the API
// action maps onto the base behavior with the target block in the aux,
// and the target geometry is validated against the base shape.
func TestProtoToEntry_Lbs(t *testing.T) {
	s := newProtoToEntryServer()
	u32 := func(v uint32) *uint32 { return &v }
	str := func(v string) *string { return &v }

	tests := []struct {
		name       string
		sf         *v1.SidFunction
		wantErr    string
		baseAction v1.Srv6LocalAction
	}{
		{"End.LBS maps to uN", &v1.SidFunction{
			Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_LBS, TriggerPrefix: "fd00:aaaa:b002::/48",
			TargetBlock: str("fd77:7777:7777::/48")}, "", v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UN},
		{"End.XLBS maps to uA", &v1.SidFunction{
			Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_XLBS, TriggerPrefix: "fd00:aaaa:b002:c001::/64",
			Nexthop: "fc00:23::1", TargetBlock: str("fd77:7777:7777:7777::/64")}, "", v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UA},
		{"End.LBS(REP) maps to END_REPLACE", &v1.SidFunction{
			Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_LBS_REPLACE, TriggerPrefix: "fd00:aabb:ccdd:1111:2222::/80",
			UsidBlockLen: u32(48), TargetBlock: str("fd77:7777:7777::/48")}, "", v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_REPLACE},
		{"End.XLBS(REP) maps to END_X_REPLACE", &v1.SidFunction{
			Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_XLBS_REPLACE, TriggerPrefix: "fd00:aabb:ccdd:1111:2222::/80",
			UsidBlockLen: u32(48), Nexthop: "fc00:23::1", TargetBlock: str("fd77:7777:7777::/48")}, "", v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_X_REPLACE},
		{"missing target rejected", &v1.SidFunction{
			Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_LBS, TriggerPrefix: "fd00:aaaa:b002::/48"},
			"require target_block", 0},
		{"target on wrong action rejected", &v1.SidFunction{
			Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UN, TriggerPrefix: "fd00:aaaa:b002::/48",
			TargetBlock: str("fd77:7777:7777::/48")}, "only valid for the LBS behaviors", 0},
		{"empty target on wrong action rejected", &v1.SidFunction{
			Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UN, TriggerPrefix: "fd00:aaaa:b002::/48",
			TargetBlock: str("")}, "only valid for the LBS behaviors", 0},
		{"unaligned target rejected", &v1.SidFunction{
			Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_LBS, TriggerPrefix: "fd00:aaaa:b002::/48",
			TargetBlock: str("fd77:7777:7777::/44")}, "multiple of 8", 0},
		{"target with stray bits rejected", &v1.SidFunction{
			Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_LBS, TriggerPrefix: "fd00:aaaa:b002::/48",
			TargetBlock: str("fd77:7777:7777:1::/48")}, "non-zero bits", 0},
		{"IPv4 target rejected", &v1.SidFunction{
			Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_LBS, TriggerPrefix: "fd00:aaaa:b002::/48",
			TargetBlock: str("10.0.0.0/8")}, "must be an IPv6 prefix", 0},
		{"self-block target rejected", &v1.SidFunction{
			Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_LBS, TriggerPrefix: "fd00:aaaa:b002::/48",
			TargetBlock: str("fd00:aaaa:b002::/48")}, "loop on itself", 0},
		{"longer target sharing the trigger's bytes rejected", &v1.SidFunction{
			Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_LBS_REPLACE, TriggerPrefix: "fd00:aabb:ccdd:1111:2222::/80",
			UsidBlockLen: u32(48),
			TargetBlock:  str("fd00:aabb:ccdd:1111:2222:7700::/88")}, "loop on itself", 0},
		{"oversized target for uN rejected", &v1.SidFunction{
			Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_LBS, TriggerPrefix: "fd00:aaaa:b002::/48",
			TargetBlock: str("fd77:7777:7777:7777::/64")}, "no room", 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			entry, aux, err := s.protoToEntry(tt.sf)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if entry.Action != uint8(tt.baseAction) {
				t.Errorf("entry action = %d, want base %d", entry.Action, tt.baseAction)
			}
			tgt, tgtLen := bpf.SidAuxUsidTargetData(aux)
			if tgtLen == 0 {
				t.Fatalf("aux target block missing")
			}
			wantPrefix := netip.MustParsePrefix(*tt.sf.TargetBlock)
			if got := netip.AddrFrom16(tgt); got != wantPrefix.Addr() {
				t.Errorf("target = %v, want %v", got, wantPrefix.Addr())
			}
			if int(tgtLen)*8 != wantPrefix.Bits() {
				t.Errorf("target len = %d bits, want %d", tgtLen*8, wantPrefix.Bits())
			}
			// The request must not have been mutated by the mapping.
			if tt.sf.Action == tt.baseAction {
				t.Errorf("caller's action was mutated to the base")
			}
		})
	}

	t.Run("entryToProto reports the LBS action back", func(t *testing.T) {
		// The inverse mapping: a listed entry whose aux carries a target
		// reports the LBS action, the target block, and (for the X
		// shapes) the nexthop.
		for _, apiAction := range []v1.Srv6LocalAction{
			v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_LBS,
			v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_XLBS,
			v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_LBS_REPLACE,
			v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_XLBS_REPLACE,
		} {
			sf := &v1.SidFunction{Action: apiAction, TargetBlock: str("fd77:7777:7777::/48")}
			switch apiAction {
			case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_LBS:
				sf.TriggerPrefix = "fd00:aaaa:b002::/48"
			case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_XLBS:
				sf.TriggerPrefix = "fd00:aaaa:b002:c001::/64"
				sf.Nexthop = "fc00:23::1"
			case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_LBS_REPLACE:
				sf.TriggerPrefix = "fd00:aabb:ccdd:1111:2222::/80"
				sf.UsidBlockLen = u32(48)
			case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_XLBS_REPLACE:
				sf.TriggerPrefix = "fd00:aabb:ccdd:1111:2222::/80"
				sf.UsidBlockLen = u32(48)
				sf.Nexthop = "fc00:23::1"
			}
			entry, aux, err := s.protoToEntry(sf)
			if err != nil {
				t.Fatalf("%v: %v", apiAction, err)
			}
			got := &v1.SidFunction{Action: v1.Srv6LocalAction(entry.Action)}
			base := v1.Srv6LocalAction(entry.Action)
			switch base {
			case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UA:
				nexthop, _, _ := bpf.SidAuxUsidData(aux)
				got.Nexthop = bpf.FormatIPv6(nexthop)
			case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_X_REPLACE:
				nexthop, _, _ := bpf.SidAuxReplaceData(aux)
				got.Nexthop = bpf.FormatIPv6(nexthop)
			}
			tgt, tgtLen := bpf.SidAuxUsidTargetData(aux)
			reportLbs(got, base, tgt, tgtLen)
			if got.Action != apiAction {
				t.Errorf("reported action = %v, want %v", got.Action, apiAction)
			}
			if got.TargetBlock == nil || *got.TargetBlock != *sf.TargetBlock {
				t.Errorf("%v: reported target = %v, want %v", apiAction, got.TargetBlock, *sf.TargetBlock)
			}
			if sf.Nexthop != "" && base == v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_X_REPLACE && got.Nexthop != sf.Nexthop {
				t.Errorf("%v: reported nexthop = %q, want %q", apiAction, got.Nexthop, sf.Nexthop)
			}
		}
	})

	t.Run("XLBS engages the allocator claim", func(t *testing.T) {
		mgr := usidLocator(t, "loc1", "fd00:aaaa:b002::/48")
		srv := NewSidFunctionServer(nil, nil, mgr, nil)
		sf := &v1.SidFunction{
			Action:        v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_XLBS,
			TriggerPrefix: "fd00:aaaa:b002:c001::/64", Nexthop: "fc00:23::1",
			TargetBlock: str("fd77:7777:7777:7777::/64"),
		}
		release, err := srv.claimLocatorFunction(sf)
		if err != nil {
			t.Fatalf("claim: %v", err)
		}
		fn := uint32(0xc001)
		if _, _, err := mgr.AllocateSID("loc1", &fn); !errors.Is(err, locator.ErrFunctionInUse) {
			t.Fatalf("service SID allocation of the claimed CSID: err = %v, want ErrFunctionInUse", err)
		}
		release()
	})
}

// An out-of-range flavor must not alias to a known one through the u8
// cast (260 % 256 == 4 == USD, which would enable decap unexpectedly).
func TestProtoToEntryRejectsUnknownFlavor(t *testing.T) {
	s := newProtoToEntryServer()
	_, _, err := s.protoToEntry(&v1.SidFunction{
		Action:        v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END,
		TriggerPrefix: "fd00:1::1/128",
		Flavor:        v1.Srv6LocalFlavor(260),
	})
	if err == nil || !strings.Contains(err.Error(), "unknown flavor") {
		t.Fatalf("err = %v, want unknown flavor rejection", err)
	}
}

// TestProtoToEntry_USID verifies the uN/uA API contract: prefix shapes,
// nexthop requirements, block length bounds, and field scoping.
func TestProtoToEntry_USID(t *testing.T) {
	s := newProtoToEntryServer()
	u32 := func(v uint32) *uint32 { return &v }

	tests := []struct {
		name      string
		sf        *v1.SidFunction
		wantErr   string // empty = success
		wantBlock uint8
		wantCsid  uint8
	}{
		{"uN /48 default block", &v1.SidFunction{
			Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UN, TriggerPrefix: "fd00:aaaa:b002::/48"}, "", 4, 2},
		{"uN explicit block 32", &v1.SidFunction{
			Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UN, TriggerPrefix: "fd00:aaaa:b002::/48", UsidBlockLen: u32(32)}, "", 4, 2},
		{"uN F4816 /64", &v1.SidFunction{
			Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UN, TriggerPrefix: "fc00:0001:0002:0100::/64", UsidBlockLen: u32(48)}, "", 6, 2},
		{"uN F3232 /64", &v1.SidFunction{
			Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UN, TriggerPrefix: "fc00:0000:0001:0001::/64", UsidBlockLen: u32(32), CsidLen: u32(32)}, "", 4, 4},
		{"uN unsupported block 64 rejected", &v1.SidFunction{
			Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UN, TriggerPrefix: "fd00:aaaa:b002::/48", UsidBlockLen: u32(64)}, "not supported", 0, 0},
		{"uN unsupported 48/32 rejected", &v1.SidFunction{
			Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UN, TriggerPrefix: "fc00:0001:0002:0001:0001::/80", UsidBlockLen: u32(48), CsidLen: u32(32)}, "not supported", 0, 0},
		{"uN wrong prefix width", &v1.SidFunction{
			Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UN, TriggerPrefix: "fd00:aaaa:b002::/64"}, "must be /48", 0, 0},
		{"uN F4816 wrong prefix width", &v1.SidFunction{
			Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UN, TriggerPrefix: "fc00:0001:0002:0100::/48", UsidBlockLen: u32(48)}, "must be /64", 0, 0},
		{"uN rejects nexthop", &v1.SidFunction{
			Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UN, TriggerPrefix: "fd00:aaaa:b002::/48", Nexthop: "fc00:23::1"}, "do not take a nexthop", 0, 0},
		{"uA /64 with nexthop", &v1.SidFunction{
			Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UA, TriggerPrefix: "fd00:aaaa:b002:c001::/64", Nexthop: "fc00:23::1"}, "", 4, 2},
		{"uA F4816 /80 with nexthop", &v1.SidFunction{
			Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UA, TriggerPrefix: "fc00:0001:0002:0100:a001::/80", UsidBlockLen: u32(48), Nexthop: "fc00:23::1"}, "", 6, 2},
		{"uA F3232 /96 with nexthop", &v1.SidFunction{
			Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UA, TriggerPrefix: "fc00:0000:0001:0001:0002:0002::/96", UsidBlockLen: u32(32), CsidLen: u32(32), Nexthop: "fc00:23::1"}, "", 4, 4},
		{"uA wrong prefix width", &v1.SidFunction{
			Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UA, TriggerPrefix: "fd00:aaaa:b002::/48", Nexthop: "fc00:23::1"}, "must be /64", 0, 0},
		{"uA missing nexthop", &v1.SidFunction{
			Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UA, TriggerPrefix: "fd00:aaaa:b002:c001::/64"}, "requires an IPv6 nexthop", 0, 0},
		{"uN rejects zero node CSID", &v1.SidFunction{
			Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UN, TriggerPrefix: "fd00:aaaa:0000::/48"}, "node CSID must be non-zero", 0, 0},
		{"uN F4816 rejects zero node CSID", &v1.SidFunction{
			Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UN, TriggerPrefix: "fc00:0001:0002:0000::/64", UsidBlockLen: u32(48)}, "node CSID must be non-zero", 0, 0},
		{"uN F3232 rejects zero node CSID", &v1.SidFunction{
			Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UN, TriggerPrefix: "fc00:0000:0000:0000::/64", UsidBlockLen: u32(32), CsidLen: u32(32)}, "node CSID must be non-zero", 0, 0},
		{"uA rejects zero node CSID", &v1.SidFunction{
			Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UA, TriggerPrefix: "fd00:aaaa:0000:c001::/64", Nexthop: "fc00:23::1"}, "node CSID must be non-zero", 0, 0},
		{"uA rejects zero function CSID", &v1.SidFunction{
			Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UA, TriggerPrefix: "fd00:aaaa:b002::/64", Nexthop: "fc00:23::1"}, "function CSID must be non-zero", 0, 0},
		{"uA F3232 rejects zero function CSID", &v1.SidFunction{
			Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UA, TriggerPrefix: "fc00:0000:0001:0001::/96", UsidBlockLen: u32(32), CsidLen: u32(32), Nexthop: "fc00:23::1"}, "function CSID must be non-zero", 0, 0},
		{"uA rejects unspecified nexthop", &v1.SidFunction{
			Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UA, TriggerPrefix: "fd00:aaaa:b002:c001::/64", Nexthop: "::"}, "requires an IPv6 nexthop", 0, 0},
		{"uA rejects IPv4 nexthop", &v1.SidFunction{
			Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UA, TriggerPrefix: "fd00:aaaa:b002:c001::/64", Nexthop: "192.0.2.1"}, "requires an IPv6 nexthop", 0, 0},
		{"usid_block_len on wrong action", &v1.SidFunction{
			Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END, TriggerPrefix: "fd00:1::1/128", UsidBlockLen: u32(32)}, "only valid for END_UN / END_UA", 0, 0},
		{"uT without VRF rejected", &v1.SidFunction{
			Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UT, TriggerPrefix: "fd00:aaaa:b004::/48"}, "requires a vrf_name", 0, 0},
		{"uN rejects vrf_name", &v1.SidFunction{
			Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UN, TriggerPrefix: "fd00:aaaa:b002::/48", VrfName: "lo"}, "do not take a vrf_name", 0, 0},
		{"uT wrong prefix width", &v1.SidFunction{
			Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UT, TriggerPrefix: "fd00:aaaa:b004::/64"}, "must be /48", 0, 0},
		{"uT rejects nexthop", &v1.SidFunction{
			Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UT, TriggerPrefix: "fd00:aaaa:b004::/48", Nexthop: "fc00:23::1"}, "do not take a nexthop", 0, 0},
		{"uT rejects zero node CSID", &v1.SidFunction{
			Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UT, TriggerPrefix: "fd00:aaaa:0000::/48"}, "node CSID must be non-zero", 0, 0},
		{"uT unsupported block 64 rejected", &v1.SidFunction{
			Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UT, TriggerPrefix: "fd00:aaaa:b004::/48", VrfName: "lo", UsidBlockLen: u32(64)}, "not supported", 0, 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			entry, aux, err := s.protoToEntry(tt.sf)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if entry.Action != uint8(tt.sf.Action) {
				t.Errorf("action = %d, want %d", entry.Action, tt.sf.Action)
			}
			if aux == nil {
				t.Fatalf("uN/uA must carry a usid aux entry")
			}
			nexthop, blockLenBytes, csidLenBytes := bpf.SidAuxUsidData(aux)
			if blockLenBytes != tt.wantBlock || csidLenBytes != tt.wantCsid {
				t.Errorf("geometry = (%d, %d), want (%d, %d)", blockLenBytes, csidLenBytes, tt.wantBlock, tt.wantCsid)
			}
			// Round-trip populateUsidProto preserves both UsidBlockLen and CsidLen.
			gotProto := &v1.SidFunction{Action: tt.sf.Action}
			populateUsidProto(gotProto, tt.sf.Action, aux)
			if gotProto.UsidBlockLen == nil || *gotProto.UsidBlockLen != uint32(tt.wantBlock)*8 {
				t.Errorf("populateUsidProto UsidBlockLen = %v, want %d", gotProto.UsidBlockLen, uint32(tt.wantBlock)*8)
			}
			if gotProto.CsidLen == nil || *gotProto.CsidLen != uint32(tt.wantCsid)*8 {
				t.Errorf("populateUsidProto CsidLen = %v, want %d", gotProto.CsidLen, uint32(tt.wantCsid)*8)
			}
			// The data plane forwards uA over this address; nothing else in
			// the test suite observes it, so assert the round trip here.
			want := netip.IPv6Unspecified()
			if tt.sf.Nexthop != "" {
				want = netip.MustParseAddr(tt.sf.Nexthop)
			}
			if got := netip.AddrFrom16(nexthop); got != want {
				t.Errorf("aux nexthop = %v, want %v", got, want)
			}
		})
	}

	t.Run("End.LBS and End.XLBS target_block limits for F4816 and F3232", func(t *testing.T) {
		str := func(v string) *string { return &v }
		// F4816 uN arg_off = 8 (/64 max), uA arg_off = 10 (/80 max).
		if _, _, err := s.protoToEntry(&v1.SidFunction{
			Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_LBS, TriggerPrefix: "fc00:0001:0002:0100::/64",
			UsidBlockLen: u32(48), TargetBlock: str("fd77:7777:7777:7777::/64"),
		}); err != nil {
			t.Errorf("F4816 End.LBS /64 target should pass: %v", err)
		}
		if _, _, err := s.protoToEntry(&v1.SidFunction{
			Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_LBS, TriggerPrefix: "fc00:0001:0002:0100::/64",
			UsidBlockLen: u32(48), TargetBlock: str("fd77:7777:7777:7777:7777::/80"),
		}); err == nil || !strings.Contains(err.Error(), "max /64") {
			t.Errorf("F4816 End.LBS /80 target: err = %v, want max /64", err)
		}
		// F3232 uA arg_off = 12 (/96 max).
		if _, _, err := s.protoToEntry(&v1.SidFunction{
			Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_XLBS, TriggerPrefix: "fc00:0000:0001:0001:0002:0002::/96",
			UsidBlockLen: u32(32), CsidLen: u32(32), Nexthop: "fc00:23::1",
			TargetBlock: str("fd77:7777:7777:7777:7777:7777::/96"),
		}); err != nil {
			t.Errorf("F3232 End.XLBS /96 target should pass: %v", err)
		}
		if _, _, err := s.protoToEntry(&v1.SidFunction{
			Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_XLBS, TriggerPrefix: "fc00:0000:0001:0001:0002:0002::/96",
			UsidBlockLen: u32(32), CsidLen: u32(32), Nexthop: "fc00:23::1",
			TargetBlock: str("fd77:7777:7777:7777:7777:7777:7777::/112"),
		}); err == nil || !strings.Contains(err.Error(), "max /96") {
			t.Errorf("F3232 End.XLBS /112 target: err = %v, want max /96", err)
		}
	})

	t.Run("populateUsidProto defaults legacy csid_len_bytes 0 to 16 bits", func(t *testing.T) {
		legacyAux := bpf.NewSidAuxUsid([16]uint8{}, 4)
		sf := &v1.SidFunction{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UN}
		populateUsidProto(sf, v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UN, legacyAux)
		if sf.UsidBlockLen == nil || *sf.UsidBlockLen != 32 {
			t.Errorf("UsidBlockLen = %v, want 32", sf.UsidBlockLen)
		}
		if sf.CsidLen == nil || *sf.CsidLen != 16 {
			t.Errorf("CsidLen = %v, want 16", sf.CsidLen)
		}
	})

	t.Run("End.T and End.DT4/DT6/DT46 do not mark a non-VRF device", func(t *testing.T) {
		// "lo" is not a VRF: the SID is accepted and keeps the lookup
		// through the ip rules (an unmarked aux).
		for _, action := range []v1.Srv6LocalAction{
			v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_T,
			v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT4,
			v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT6,
			v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT46,
		} {
			_, aux, err := s.protoToEntry(&v1.SidFunction{Action: action, TriggerPrefix: "fd00:aaaa:b005::1/128", VrfName: "lo"})
			if err != nil {
				t.Fatalf("%v: %v", action, err)
			}
			if bpf.SidAuxL3VrfData(aux) == 0 || bpf.SidAuxVrfDevice(aux) {
				t.Errorf("%v: aux ifindex %d, marked %v; want lo's ifindex, not marked", action, bpf.SidAuxL3VrfData(aux), bpf.SidAuxVrfDevice(aux))
			}
		}
	})

	t.Run("uT rejects a non-VRF device", func(t *testing.T) {
		// "lo" resolves but is not a VRF: binding uT to it would run the
		// lookup in the ingress context, the exact degradation the
		// vrf_name requirement exists to prevent.
		_, _, err := s.protoToEntry(&v1.SidFunction{
			Action:        v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UT,
			TriggerPrefix: "fd00:aaaa:b004::/48", VrfName: "lo"})
		if err == nil || !strings.Contains(err.Error(), "not a vrf") {
			t.Fatalf("err = %v, want non-VRF rejection", err)
		}
	})

	t.Run("uT carries the resolved VRF ifindex in the aux", func(t *testing.T) {
		// Creating a VRF device needs CAP_NET_ADMIN; the negative case
		// above runs everywhere, this positive one only under root.
		if os.Geteuid() != 0 {
			t.Skip("requires root to create a VRF device")
		}
		vrfDev := &netlink.Vrf{LinkAttrs: netlink.LinkAttrs{Name: "utp2e-vrf0"}, Table: 1043}
		if err := netlink.LinkAdd(vrfDev); err != nil {
			t.Fatalf("vrf add: %v", err)
		}
		defer func() { _ = netlink.LinkDel(vrfDev) }()
		_, aux, err := s.protoToEntry(&v1.SidFunction{
			Action:        v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UT,
			TriggerPrefix: "fd00:aaaa:b004::/48", VrfName: "utp2e-vrf0"})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got := bpf.SidAuxL3VrfData(aux); got != uint32(vrfDev.Attrs().Index) {
			t.Errorf("vrf ifindex = %d, want %d", got, vrfDev.Attrs().Index)
		}
		if _, blockLenBytes, csidLenBytes := bpf.SidAuxUsidData(aux); blockLenBytes != 4 || csidLenBytes != 2 {
			t.Errorf("geometry = (%d, %d), want (4, 2)", blockLenBytes, csidLenBytes)
		}
		if !bpf.SidAuxVrfDevice(aux) {
			t.Error("uT aux not marked as bound to a VRF device")
		}
		// End.T and End.DT4/DT6/DT46 mark a VRF device too.
		for _, action := range []v1.Srv6LocalAction{
			v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_T,
			v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT4,
			v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT6,
			v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT46,
		} {
			_, aux, err := s.protoToEntry(&v1.SidFunction{Action: action, TriggerPrefix: "fd00:aaaa:b005::1/128", VrfName: "utp2e-vrf0"})
			if err != nil {
				t.Fatalf("%v: %v", action, err)
			}
			if !bpf.SidAuxVrfDevice(aux) || bpf.SidAuxL3VrfData(aux) != uint32(vrfDev.Attrs().Index) {
				t.Errorf("%v: aux ifindex %d, marked %v; want the VRF's ifindex, marked", action, bpf.SidAuxL3VrfData(aux), bpf.SidAuxVrfDevice(aux))
			}
		}
	})
}

// TestProtoToEntry_EndTReplaceVrf covers the root-only positive path: the
// VRF resolves, the entry is stored as END_REPLACE, and the aux carries the
// ifindex (l3vrf view) alongside the REPLACE geometry (usid view).
func TestProtoToEntry_EndTReplaceVrf(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root to create a VRF device")
	}
	s := newProtoToEntryServer()
	u32 := func(v uint32) *uint32 { return &v }
	vrfDev := &netlink.Vrf{LinkAttrs: netlink.LinkAttrs{Name: "trp2e-vrf0"}, Table: 1044}
	if err := netlink.LinkAdd(vrfDev); err != nil {
		t.Fatalf("vrf add: %v", err)
	}
	defer func() { _ = netlink.LinkDel(vrfDev) }()

	entry, aux, err := s.protoToEntry(&v1.SidFunction{
		Action:        v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_T_REPLACE,
		TriggerPrefix: "fd00:aabb:ccdd:1111:2222::/80",
		UsidBlockLen:  u32(48), VrfName: "trp2e-vrf0"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if entry.Action != uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_REPLACE) {
		t.Errorf("stored action = %d, want END_REPLACE", entry.Action)
	}
	if got := bpf.SidAuxL3VrfData(aux); got != uint32(vrfDev.Attrs().Index) {
		t.Errorf("vrf ifindex = %d, want %d", got, vrfDev.Attrs().Index)
	}
	if _, blockLenBytes, csidLenBytes := bpf.SidAuxReplaceData(aux); blockLenBytes != 6 || csidLenBytes != 4 {
		t.Errorf("geometry = %d/%d bytes, want 6/4", blockLenBytes, csidLenBytes)
	}
	if !bpf.SidAuxVrfDevice(aux) {
		t.Error("End.T(REP) aux not marked as bound to a VRF device")
	}
}

// usidLocator builds an F3216 uSID locator for the claim tests.
func usidLocator(t *testing.T, name, prefix string) *locator.Manager {
	t.Helper()
	mgr := locator.NewManager()
	loc := &locator.Locator{
		Name:              name,
		Prefix:            netip.MustParsePrefix(prefix),
		BlockLen:          32,
		NodeLen:           16,
		FunctionLen:       16,
		Behavior:          locator.BehaviorUSID,
		FunctionAutoStart: 1,
		FunctionAutoEnd:   0xffff,
	}
	if err := mgr.Add(loc); err != nil {
		t.Fatalf("locator Add: %v", err)
	}
	return mgr
}

func uaSidFunction(prefix string) *v1.SidFunction {
	return &v1.SidFunction{
		Action:        v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UA,
		TriggerPrefix: prefix,
		Nexthop:       "fc00:23::1",
	}
}

// A uA consumes a function CSID out of its locator. Without the claim the
// allocator would hand the same CSID to a service SID, whose /128 wins the
// LPM match over the uA /64 and silently replaces the uA's terminal
// behavior.
func TestClaimLocatorFunction_BlocksServiceSIDCollision(t *testing.T) {
	mgr := usidLocator(t, "loc1", "fd00:aaaa:b002::/48")
	s := NewSidFunctionServer(nil, nil, mgr, nil)

	release, err := s.claimLocatorFunction(uaSidFunction("fd00:aaaa:b002:c001::/64"))
	if err != nil {
		t.Fatalf("claim: %v", err)
	}

	fn := uint32(0xc001)
	if _, _, err := mgr.AllocateSID("loc1", &fn); !errors.Is(err, locator.ErrFunctionInUse) {
		t.Fatalf("service SID allocation of the claimed CSID: err = %v, want ErrFunctionInUse", err)
	}

	// The rollback path returns it, and a neighbouring CSID was never taken.
	release()
	if _, _, err := mgr.AllocateSID("loc1", &fn); err != nil {
		t.Fatalf("after release: %v", err)
	}
}

func TestClaimLocatorFunction_RejectsCSIDTakenByServiceSID(t *testing.T) {
	mgr := usidLocator(t, "loc1", "fd00:aaaa:b002::/48")
	s := NewSidFunctionServer(nil, nil, mgr, nil)

	fn := uint32(0xc001)
	if _, _, err := mgr.AllocateSID("loc1", &fn); err != nil {
		t.Fatalf("service SID allocation: %v", err)
	}
	if _, err := s.claimLocatorFunction(uaSidFunction("fd00:aaaa:b002:c001::/64")); err == nil {
		t.Fatal("uA registration on a CSID already held by a service SID must fail")
	}
}

// SidFunctionCreate is an upsert, so re-creating the same uA must not
// collide with its own claim. Needs the real map: the re-create is told
// apart from a foreign SID by the entry already sitting at that prefix.
func TestSidFunctionCreate_UAReclaimIsIdempotent(t *testing.T) {
	objs, err := bpf.ReadCollection(nil, nil)
	if err != nil {
		t.Skipf("BPF collection load failed (needs sudo): %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	mgr := usidLocator(t, "loc1", "fd00:aaaa:b002::/48")
	s := NewSidFunctionServer(bpf.NewMapOperations(objs), nil, mgr, nil)

	const prefix = "fd00:aaaa:b002:c001::/64"
	if err := s.createOneSidFunction(uaSidFunction(prefix)); err != nil {
		t.Fatalf("first create: %v", err)
	}
	t.Cleanup(func() { _ = s.deleteOneSidFunction(prefix) })
	if err := s.createOneSidFunction(uaSidFunction(prefix)); err != nil {
		t.Fatalf("re-create: %v", err)
	}

	// The claim survives the re-create, and delete gives it back.
	fn := uint32(0xc001)
	if _, _, err := mgr.AllocateSID("loc1", &fn); !errors.Is(err, locator.ErrFunctionInUse) {
		t.Fatalf("CSID after re-create: err = %v, want ErrFunctionInUse", err)
	}
	if err := s.deleteOneSidFunction(prefix); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, _, err := mgr.AllocateSID("loc1", &fn); err != nil {
		t.Fatalf("CSID was not released on delete: %v", err)
	}
}

// The /64-shaped REPLACE behaviors sit on the same LPM shadowing hazard
// as uA: a locator-ref service SID minted at the same function value is
// a /128 inside their prefix. The claim must cover them end to end --
// collision blocked, re-create idempotent, released on delete.
func TestClaimLocatorFunction_ReplaceActions(t *testing.T) {
	u32 := func(v uint32) *uint32 { return &v }
	replaceSid := func(action v1.Srv6LocalAction, nexthop string) *v1.SidFunction {
		sf := &v1.SidFunction{
			Action:        action,
			TriggerPrefix: "fd00:aaaa:b002:d004::/64",
			UsidBlockLen:  u32(32),
			Nexthop:       nexthop,
		}
		return sf
	}

	t.Run("End(REP) claim blocks a service SID", func(t *testing.T) {
		mgr := usidLocator(t, "loc1", "fd00:aaaa:b002::/48")
		s := NewSidFunctionServer(nil, nil, mgr, nil)
		release, err := s.claimLocatorFunction(replaceSid(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_REPLACE, ""))
		if err != nil {
			t.Fatalf("claim: %v", err)
		}
		fn := uint32(0xd004)
		if _, _, err := mgr.AllocateSID("loc1", &fn); !errors.Is(err, locator.ErrFunctionInUse) {
			t.Fatalf("service SID allocation of the claimed CSID: err = %v, want ErrFunctionInUse", err)
		}
		release()
		if _, _, err := mgr.AllocateSID("loc1", &fn); err != nil {
			t.Fatalf("after release: %v", err)
		}
	})

	t.Run("End.T(REP) claim blocks a service SID", func(t *testing.T) {
		// The virtual action must claim exactly like its stored base --
		// a /64 END_T_REPLACE that skipped the claim could collide with
		// a locator-allocated service SID.
		mgr := usidLocator(t, "loc1", "fd00:aaaa:b002::/48")
		s := NewSidFunctionServer(nil, nil, mgr, nil)
		release, err := s.claimLocatorFunction(replaceSid(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_T_REPLACE, ""))
		if err != nil {
			t.Fatalf("claim: %v", err)
		}
		fn := uint32(0xd004)
		if _, _, err := mgr.AllocateSID("loc1", &fn); !errors.Is(err, locator.ErrFunctionInUse) {
			t.Fatalf("service SID allocation of the claimed CSID: err = %v, want ErrFunctionInUse", err)
		}
		release()
	})

	t.Run("End.X(REP) rejects a CSID taken by a service SID", func(t *testing.T) {
		mgr := usidLocator(t, "loc1", "fd00:aaaa:b002::/48")
		s := NewSidFunctionServer(nil, nil, mgr, nil)
		fn := uint32(0xd004)
		if _, _, err := mgr.AllocateSID("loc1", &fn); err != nil {
			t.Fatalf("service SID allocation: %v", err)
		}
		if _, err := s.claimLocatorFunction(replaceSid(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_X_REPLACE, "fc00:23::1")); err == nil {
			t.Fatal("registration on a CSID already held by a service SID must fail")
		}
	})

	t.Run("create and delete round-trip the claim", func(t *testing.T) {
		objs, err := bpf.ReadCollection(nil, nil)
		if err != nil {
			t.Skipf("BPF collection load failed (needs sudo): %v", err)
		}
		t.Cleanup(func() { _ = objs.Close() })
		mgr := usidLocator(t, "loc1", "fd00:aaaa:b002::/48")
		s := NewSidFunctionServer(bpf.NewMapOperations(objs), nil, mgr, nil)

		const prefix = "fd00:aaaa:b002:d004::/64"
		sf := replaceSid(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_REPLACE, "")
		if err := s.createOneSidFunction(sf); err != nil {
			t.Fatalf("first create: %v", err)
		}
		t.Cleanup(func() { _ = s.deleteOneSidFunction(prefix) })
		if err := s.createOneSidFunction(sf); err != nil {
			t.Fatalf("re-create: %v", err)
		}
		fn := uint32(0xd004)
		if _, _, err := mgr.AllocateSID("loc1", &fn); !errors.Is(err, locator.ErrFunctionInUse) {
			t.Fatalf("CSID after re-create: err = %v, want ErrFunctionInUse", err)
		}
		if err := s.deleteOneSidFunction(prefix); err != nil {
			t.Fatalf("delete: %v", err)
		}
		if _, _, err := mgr.AllocateSID("loc1", &fn); err != nil {
			t.Fatalf("CSID was not released on delete: %v", err)
		}
	})

	t.Run("reconcile claims an installed REPLACE entry", func(t *testing.T) {
		objs, err := bpf.ReadCollection(nil, nil)
		if err != nil {
			t.Skipf("BPF collection load failed (needs sudo): %v", err)
		}
		t.Cleanup(func() { _ = objs.Close() })
		// Install first with no locator manager wired, then attach the
		// locator: AddLocatorAndClaim must pick the entry up.
		mapOps := bpf.NewMapOperations(objs)
		s := NewSidFunctionServer(mapOps, nil, locator.NewManager(), nil)
		sf := replaceSid(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_REPLACE, "")
		if err := s.createOneSidFunction(sf); err != nil {
			t.Fatalf("create: %v", err)
		}
		t.Cleanup(func() { _ = s.deleteOneSidFunction("fd00:aaaa:b002:d004::/64") })

		loc := &locator.Locator{
			Name:     "loc1",
			Prefix:   netip.MustParsePrefix("fd00:aaaa:b002::/48"),
			BlockLen: 32, NodeLen: 16, FunctionLen: 16,
			Behavior:          locator.BehaviorUSID,
			FunctionAutoStart: 1, FunctionAutoEnd: 0xffff,
		}
		if err := s.AddLocatorAndClaim(loc); err != nil {
			t.Fatalf("AddLocatorAndClaim: %v", err)
		}
		fn := uint32(0xd004)
		if _, _, err := s.locatorMgr.AllocateSID("loc1", &fn); !errors.Is(err, locator.ErrFunctionInUse) {
			t.Fatalf("CSID after reconcile: err = %v, want ErrFunctionInUse", err)
		}
	})
}

// uN carries no function, and a uA outside every uSID locator has no
// allocator to collide with. Both are silent no-ops.
func TestClaimLocatorFunction_NoOpCases(t *testing.T) {
	mgr := usidLocator(t, "loc1", "fd00:aaaa:b002::/48")
	s := NewSidFunctionServer(nil, nil, mgr, nil)

	un := &v1.SidFunction{
		Action:        v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UN,
		TriggerPrefix: "fd00:aaaa:b002::/48",
	}
	if _, err := s.claimLocatorFunction(un); err != nil {
		t.Fatalf("uN claim: %v", err)
	}
	if _, err := s.claimLocatorFunction(uaSidFunction("fd00:bbbb:b002:c001::/64")); err != nil {
		t.Fatalf("uA outside any locator: %v", err)
	}
	// Neither took a function out of loc1.
	fn := uint32(0xc001)
	if _, _, err := mgr.AllocateSID("loc1", &fn); err != nil {
		t.Fatalf("loc1 pool was touched: %v", err)
	}
}

// Deleting some other entry that happens to sit on the same base address as
// a locator-minted service SID must not hand that SID's function back to the
// allocator: the SID is still live, and the CSID would be reissued.
func TestDeleteSidFunction_KeepsForeignLocatorClaim(t *testing.T) {
	objs, err := bpf.ReadCollection(nil, nil)
	if err != nil {
		t.Skipf("BPF collection load failed (needs sudo): %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	mgr := usidLocator(t, "loc1", "fd00:aaaa:b002::/48")
	s := NewSidFunctionServer(bpf.NewMapOperations(objs), nil, mgr, nil)

	// A service SID claims CSID 0xc001 through the locator.
	fn := uint32(0xc001)
	if _, _, err := mgr.AllocateSID("loc1", &fn); err != nil {
		t.Fatalf("service SID allocation: %v", err)
	}

	// An unrelated non-uA entry whose /64 masks to the same address.
	const prefix = "fd00:aaaa:b002:c001::/64"
	other := &v1.SidFunction{
		Action:        v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END,
		TriggerPrefix: prefix,
	}
	if err := s.createOneSidFunction(other); err != nil {
		t.Fatalf("create: %v", err)
	}
	if err := s.deleteOneSidFunction(prefix); err != nil {
		t.Fatalf("delete: %v", err)
	}

	if _, _, err := mgr.AllocateSID("loc1", &fn); !errors.Is(err, locator.ErrFunctionInUse) {
		t.Fatalf("the service SID's CSID was released by an unrelated delete: err = %v, want ErrFunctionInUse", err)
	}
}

// Replacing a uA with another action is an upsert at the same prefix: the
// function stays with the entry, because the replacement holds the address
// just as the uA did and releasing it would let a service SID be minted
// there and shadow it. Deleting the entry releases it.
func TestSidFunctionCreate_ReplacingAUAKeepsItsFunction(t *testing.T) {
	objs, err := bpf.ReadCollection(nil, nil)
	if err != nil {
		t.Skipf("BPF collection load failed (needs sudo): %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	mgr := usidLocator(t, "loc1", "fd00:aaaa:b002::/48")
	s := NewSidFunctionServer(bpf.NewMapOperations(objs), nil, mgr, nil)

	const prefix = "fd00:aaaa:b002:c001::/64"
	if err := s.createOneSidFunction(uaSidFunction(prefix)); err != nil {
		t.Fatalf("create uA: %v", err)
	}
	if err := s.createOneSidFunction(&v1.SidFunction{
		Action:        v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END,
		TriggerPrefix: prefix,
	}); err != nil {
		t.Fatalf("replace with END: %v", err)
	}

	fn := uint32(0xc001)
	if _, _, err := mgr.AllocateSID("loc1", &fn); !errors.Is(err, locator.ErrFunctionInUse) {
		t.Fatalf("the function of the SID at %s was released while the entry is installed: err = %v", prefix, err)
	}
	if err := s.deleteOneSidFunction(prefix); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, _, err := mgr.AllocateSID("loc1", &fn); err != nil {
		t.Fatalf("the function was not released when the entry was deleted: %v", err)
	}
}

// Locators may nest. A classic locator inside a uSID one wins the
// behavior-agnostic longest match, so the claim has to pick the enclosing
// uSID locator itself -- otherwise it silently skips and that allocator
// reissues the CSID as a service SID.
func TestClaimLocatorFunction_PicksTheUsidLocatorUnderNesting(t *testing.T) {
	mgr := usidLocator(t, "usid", "fd00:aaaa:b002::/48")
	classic := &locator.Locator{
		Name:              "classic",
		Prefix:            netip.MustParsePrefix("fd00:aaaa:b002:c001::/64"),
		BlockLen:          40,
		NodeLen:           24,
		FunctionLen:       16,
		ArgumentLen:       48,
		Behavior:          locator.BehaviorClassic,
		FunctionAutoStart: 1,
		FunctionAutoEnd:   0xffff,
	}
	if err := mgr.Add(classic); err != nil {
		t.Fatalf("nested classic locator Add: %v", err)
	}
	s := NewSidFunctionServer(nil, nil, mgr, nil)

	if _, err := s.claimLocatorFunction(uaSidFunction("fd00:aaaa:b002:c001::/64")); err != nil {
		t.Fatalf("claim: %v", err)
	}
	fn := uint32(0xc001)
	if _, _, err := mgr.AllocateSID("usid", &fn); !errors.Is(err, locator.ErrFunctionInUse) {
		t.Fatalf("the uSID allocator can still reissue the CSID: err = %v, want ErrFunctionInUse", err)
	}
}

// sid_function_map is an LPM trie, so a lookup for a /128 under a uA /64
// answers with that uA. Creating or deleting the /128 must not be mistaken
// for touching the uA, or its CSID claim is released while it is still live.
func TestSidFunction_MoreSpecificEntryUnderUALeavesTheClaim(t *testing.T) {
	objs, err := bpf.ReadCollection(nil, nil)
	if err != nil {
		t.Skipf("BPF collection load failed (needs sudo): %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	mgr := usidLocator(t, "loc1", "fd00:aaaa:b002::/48")
	s := NewSidFunctionServer(bpf.NewMapOperations(objs), nil, mgr, nil)

	const uaPrefix = "fd00:aaaa:b002:c001::/64"
	if err := s.createOneSidFunction(uaSidFunction(uaPrefix)); err != nil {
		t.Fatalf("create uA: %v", err)
	}
	t.Cleanup(func() { _ = s.deleteOneSidFunction(uaPrefix) })

	// A /128 at the uA's own base address: the LPM lookup answers with the
	// uA, and the release key would be the very address the claim is under.
	const inner = "fd00:aaaa:b002:c001::/128"
	if err := s.createOneSidFunction(&v1.SidFunction{
		Action:        v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END,
		TriggerPrefix: inner,
	}); err != nil {
		t.Fatalf("create the more specific entry: %v", err)
	}
	if err := s.deleteOneSidFunction(inner); err != nil {
		t.Fatalf("delete the more specific entry: %v", err)
	}

	fn := uint32(0xc001)
	if _, _, err := mgr.AllocateSID("loc1", &fn); !errors.Is(err, locator.ErrFunctionInUse) {
		t.Fatalf("the live uA's CSID was released: err = %v, want ErrFunctionInUse", err)
	}
}

// uN and uA are registered by explicit trigger_prefix, so a uA can exist
// before the locator covering its block. LocatorCreate reconciles those
// claims; without it the new locator would happily reissue the CSID.
func TestReconcileUsidClaims_ClaimsPreexistingUA(t *testing.T) {
	objs, err := bpf.ReadCollection(nil, nil)
	if err != nil {
		t.Skipf("BPF collection load failed (needs sudo): %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	mgr := locator.NewManager()
	s := NewSidFunctionServer(bpf.NewMapOperations(objs), nil, mgr, nil)

	// uA first, with no locator registered yet.
	const prefix = "fd00:aaaa:b002:c001::/64"
	if err := s.createOneSidFunction(uaSidFunction(prefix)); err != nil {
		t.Fatalf("create uA: %v", err)
	}
	t.Cleanup(func() { _ = s.deleteOneSidFunction(prefix) })

	loc := &locator.Locator{
		Name:              "loc1",
		Prefix:            netip.MustParsePrefix("fd00:aaaa:b002::/48"),
		BlockLen:          32,
		NodeLen:           16,
		FunctionLen:       16,
		Behavior:          locator.BehaviorUSID,
		FunctionAutoStart: 1,
		FunctionAutoEnd:   0xffff,
	}
	if err := s.AddLocatorAndClaim(loc); err != nil {
		t.Fatalf("AddLocatorAndClaim: %v", err)
	}

	fn := uint32(0xc001)
	if _, _, err := mgr.AllocateSID("loc1", &fn); !errors.Is(err, locator.ErrFunctionInUse) {
		t.Fatalf("the pre-existing uA's CSID is still free: err = %v, want ErrFunctionInUse", err)
	}
}

// Claims taken by a reconcile must not outlive the locator: a forced
// delete drops them, and the partial-failure path unwinds the ones it took,
// so the same locator can always be created again.
func TestAddLocatorAndClaim_ClaimsDoNotOutliveTheLocator(t *testing.T) {
	objs, err := bpf.ReadCollection(nil, nil)
	if err != nil {
		t.Skipf("BPF collection load failed (needs sudo): %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	mgr := locator.NewManager()
	s := NewSidFunctionServer(bpf.NewMapOperations(objs), nil, mgr, nil)

	// Two uA entries inside the locator, so the reconcile records two
	// bindings and both have to disappear with it.
	for _, p := range []string{"fd00:aaaa:b002:c001::/64", "fd00:aaaa:b002:c002::/64"} {
		if err := s.createOneSidFunction(uaSidFunction(p)); err != nil {
			t.Fatalf("create uA %s: %v", p, err)
		}
		defer func(p string) { _ = s.deleteOneSidFunction(p) }(p)
	}

	loc := &locator.Locator{
		Name:              "loc1",
		Prefix:            netip.MustParsePrefix("fd00:aaaa:b002::/48"),
		BlockLen:          32,
		NodeLen:           16,
		FunctionLen:       16,
		Behavior:          locator.BehaviorUSID,
		FunctionAutoStart: 1,
		FunctionAutoEnd:   0xffff,
	}
	if err := s.AddLocatorAndClaim(loc); err != nil {
		t.Fatalf("first AddLocatorAndClaim: %v", err)
	}
	if err := mgr.Delete("loc1", true); err != nil {
		t.Fatalf("locator Delete: %v", err)
	}

	// Re-adding must not trip over bindings left by the first pass.
	if err := s.AddLocatorAndClaim(loc); err != nil {
		t.Fatalf("re-add after the locator was deleted: %v", err)
	}
}

func TestAddLocatorAndClaim_ClaimsPreexistingCanonicalSIDs(t *testing.T) {
	objs, err := bpf.ReadCollection(nil, nil)
	if err != nil {
		t.Skipf("BPF collection load failed (needs sudo): %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	mgr := locator.NewManager()
	s := NewSidFunctionServer(bpf.NewMapOperations(objs), nil, mgr, nil)

	const (
		classicSID = "fd00:1:1:10::/128"
		argSID     = "fd00:1:1:11::1/128"
		usidSID    = "fd00:aaaa:b002:c010::/128"
	)
	for _, prefix := range []string{classicSID, argSID, usidSID} {
		if err := s.createOneSidFunction(&v1.SidFunction{
			Action:        v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END,
			TriggerPrefix: prefix,
		}); err != nil {
			t.Fatalf("create %s: %v", prefix, err)
		}
		defer func(p string) { _ = s.deleteOneSidFunction(p) }(prefix)
	}

	classicLoc := &locator.Locator{
		Name:              "classic1",
		Prefix:            netip.MustParsePrefix("fd00:1:1::/48"),
		BlockLen:          32,
		NodeLen:           16,
		FunctionLen:       16,
		ArgumentLen:       64,
		Behavior:          locator.BehaviorClassic,
		FunctionAutoStart: 0x10,
		FunctionAutoEnd:   0xfffe,
	}
	if err := s.AddLocatorAndClaim(classicLoc); err != nil {
		t.Fatalf("AddLocatorAndClaim(classic): %v", err)
	}
	fn10 := uint32(0x10)
	if _, _, err := mgr.AllocateSID("classic1", &fn10); !errors.Is(err, locator.ErrFunctionInUse) {
		t.Fatalf("canonical classic SID 0x10 not claimed: err = %v", err)
	}
	fn11 := uint32(0x11)
	if _, _, err := mgr.AllocateSID("classic1", &fn11); err != nil {
		t.Fatalf("non-canonical argument SID 0x11::1 should not be claimed: err = %v", err)
	}

	usidLoc := &locator.Locator{
		Name:              "usid1",
		Prefix:            netip.MustParsePrefix("fd00:aaaa:b002::/48"),
		BlockLen:          32,
		NodeLen:           16,
		FunctionLen:       16,
		Behavior:          locator.BehaviorUSID,
		FunctionAutoStart: 1,
		FunctionAutoEnd:   0xffff,
	}
	if err := s.AddLocatorAndClaim(usidLoc); err != nil {
		t.Fatalf("AddLocatorAndClaim(usid): %v", err)
	}
	fnC010 := uint32(0xc010)
	if _, _, err := mgr.AllocateSID("usid1", &fnC010); !errors.Is(err, locator.ErrFunctionInUse) {
		t.Fatalf("canonical uSID /128 0xc010 not claimed: err = %v", err)
	}

	// A non-claiming entry shorter than /128 holds the function through a
	// binding of its own prefix, which its delete releases.
	if err := s.createOneSidFunction(&v1.SidFunction{
		Action:        v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END,
		TriggerPrefix: "fd00:2:2:20::/64",
	}); err != nil {
		t.Fatalf("create /64 END: %v", err)
	}
	shortLoc := &locator.Locator{
		Name:              "short1",
		Prefix:            netip.MustParsePrefix("fd00:2:2::/48"),
		BlockLen:          32,
		NodeLen:           16,
		FunctionLen:       16,
		ArgumentLen:       64,
		Behavior:          locator.BehaviorClassic,
		FunctionAutoStart: 0x10,
		FunctionAutoEnd:   0xfffe,
	}
	if err := s.AddLocatorAndClaim(shortLoc); err != nil {
		t.Fatalf("AddLocatorAndClaim(short1): %v", err)
	}
	fn20 := uint32(0x20)
	if _, _, err := mgr.AllocateSID("short1", &fn20); !errors.Is(err, locator.ErrFunctionInUse) {
		t.Fatalf("canonical /64 END function 0x20 not occupied: err = %v", err)
	}
	if err := s.deleteOneSidFunction("fd00:2:2:20::/64"); err != nil {
		t.Fatalf("delete /64 END: %v", err)
	}
	if err := s.DeleteLocatorGuarded("short1", false); err != nil {
		t.Fatalf("DeleteLocatorGuarded(short1, false) wedged by /64 END claim: %v", err)
	}
}

func TestAddLocatorAndClaim_NestedNonCanonicalDoesNotStealCanonicalOwner(t *testing.T) {
	objs, err := bpf.ReadCollection(nil, nil)
	if err != nil {
		t.Skipf("BPF collection load failed (needs sudo): %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	mgr := locator.NewManager()
	s := NewSidFunctionServer(bpf.NewMapOperations(objs), nil, mgr, nil)

	// More-specific /56 locator (function_len=8, bits 56..63) cannot canonically
	// reproduce fd00:3:3:1:200::/128 (non-zero bits 64..71 in its argument space).
	subLoc := &locator.Locator{
		Name:              "sub56",
		Prefix:            netip.MustParsePrefix("fd00:3:3:0100::/56"),
		BlockLen:          40,
		NodeLen:           16,
		FunctionLen:       8,
		ArgumentLen:       64,
		Behavior:          locator.BehaviorClassic,
		FunctionAutoStart: 1,
		FunctionAutoEnd:   0xfe,
	}
	if err := s.AddLocatorAndClaim(subLoc); err != nil {
		t.Fatalf("AddLocatorAndClaim(sub56): %v", err)
	}

	const sidPrefix = "fd00:3:3:0100:0200::/128"
	if err := s.createOneSidFunction(&v1.SidFunction{
		Action:        v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END,
		TriggerPrefix: sidPrefix,
	}); err != nil {
		t.Fatalf("create %s: %v", sidPrefix, err)
	}

	// Enclosing /48 locator (function_len=24, bits 48..71) CAN canonically
	// reproduce sidPrefix (fn = 0x010002), so BindingOf must report it.
	parentLoc := &locator.Locator{
		Name:              "parent48",
		Prefix:            netip.MustParsePrefix("fd00:3:3::/48"),
		BlockLen:          32,
		NodeLen:           16,
		FunctionLen:       24,
		ArgumentLen:       56,
		Behavior:          locator.BehaviorClassic,
		FunctionAutoStart: 1,
		FunctionAutoEnd:   0xfffffe,
	}
	if err := s.AddLocatorAndClaim(parentLoc); err != nil {
		t.Fatalf("AddLocatorAndClaim(parent48): %v", err)
	}
	fn := uint32(0x010002)
	if _, _, err := mgr.AllocateSID("parent48", &fn); !errors.Is(err, locator.ErrFunctionInUse) {
		t.Fatalf("expected parent48 fn 0x%x in use before delete, got %v", fn, err)
	}
	if err := s.deleteOneSidFunction(sidPrefix); err != nil {
		t.Fatalf("delete %s: %v", sidPrefix, err)
	}
	if _, _, err := mgr.AllocateSID("parent48", &fn); err != nil {
		t.Fatalf("parent48 fn 0x%x not released after deleting SID: %v", fn, err)
	}
}

func TestAddLocatorAndClaim_InvokesOnClaimedSID(t *testing.T) {
	objs, err := bpf.ReadCollection(nil, nil)
	if err != nil {
		t.Skipf("BPF collection load failed (needs sudo): %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })

	mapOps := bpf.NewMapOperations(objs)
	mgr := locator.NewManager()
	s := NewSidFunctionServer(mapOps, nil, mgr, nil)

	const sidPrefix = "fd00:4:4:10::/128"
	if err := s.createOneSidFunction(&v1.SidFunction{
		Action:        v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END,
		TriggerPrefix: sidPrefix,
	}); err != nil {
		t.Fatalf("create %s: %v", sidPrefix, err)
	}

	var claimed []netip.Addr
	s.SetOnClaimedSID(func(sid netip.Addr) {
		claimed = append(claimed, sid)
	})
	loc := &locator.Locator{
		Name:              "claim48",
		Prefix:            netip.MustParsePrefix("fd00:4:4::/48"),
		BlockLen:          32,
		NodeLen:           16,
		FunctionLen:       16,
		ArgumentLen:       64,
		Behavior:          locator.BehaviorClassic,
		FunctionAutoStart: 1,
		FunctionAutoEnd:   0xfffe,
	}
	if err := s.AddLocatorAndClaim(loc); err != nil {
		t.Fatalf("AddLocatorAndClaim: %v", err)
	}
	want := netip.MustParseAddr("fd00:4:4:10::")
	if len(claimed) != 1 || claimed[0] != want {
		t.Fatalf("onClaimedSID got %v, want [%s]", claimed, want)
	}

	// uSID uA (/64) must report the canonical bound SID (BuildSID(fn)) so
	// rollback and ClaimOrphan match BindingTable.
	if err := s.createOneSidFunction(&v1.SidFunction{
		Action:        v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UA,
		TriggerPrefix: "fd00:5:5:e010::/64",
		Nexthop:       "fc00:23::1",
		Oif:           1,
	}); err != nil {
		t.Fatalf("create uA SID: %v", err)
	}
	claimed = nil
	usidLoc := &locator.Locator{
		Name:              "usidClaim",
		Prefix:            netip.MustParsePrefix("fd00:5:5::/48"),
		BlockLen:          32,
		NodeLen:           16,
		FunctionLen:       16,
		Behavior:          locator.BehaviorUSID,
		FunctionAutoStart: 1,
		FunctionAutoEnd:   0xfffe,
	}
	if err := s.AddLocatorAndClaim(usidLoc); err != nil {
		t.Fatalf("AddLocatorAndClaim(usidClaim): %v", err)
	}
	wantUSID := netip.MustParseAddr("fd00:5:5:e010::")
	if len(claimed) != 1 || claimed[0] != wantUSID {
		t.Fatalf("uSID onClaimedSID got %v, want [%s]", claimed, wantUSID)
	}
}

func TestAddLocatorAndClaimReplaceServicePrefix(t *testing.T) {
	objs, err := bpf.ReadCollection(nil, nil)
	if err != nil {
		t.Skipf("BPF collection load failed (needs sudo): %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	m := locator.NewManager()
	ops := bpf.NewMapOperations(objs)
	s := NewSidFunctionServer(ops, nil, m, nil)
	for prefix, owner := range map[string]bpf.OwnerTag{"fd00:1:1:10::/64": bpf.OwnerBuiltin, "fd00:1:1:11::/64": bpf.OwnerRPC} {
		if err := ops.CreateSidFunction(prefix, &bpf.SidFunctionEntry{Action: uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT4)}, bpf.NewSidAuxL3Vrf(10), owner); err != nil {
			t.Fatal(err)
		}
	}
	var claimed []netip.Addr
	s.SetOnClaimedSID(func(sid netip.Addr) { claimed = append(claimed, sid) })
	if err := s.AddLocatorAndClaim(&locator.Locator{Name: "r", Prefix: netip.MustParsePrefix("fd00:1:1::/48"), BlockLen: 32, NodeLen: 16, FunctionLen: 16, Behavior: locator.BehaviorReplaceCSID, FunctionAutoStart: 0x10, FunctionAutoEnd: 0xfffe}); err != nil {
		t.Fatal(err)
	}
	slices.SortFunc(claimed, netip.Addr.Compare)
	if len(claimed) != 2 || claimed[0].String() != "fd00:1:1:10::" || claimed[1].String() != "fd00:1:1:11::" {
		t.Fatalf("claimed %v", claimed)
	}
}
