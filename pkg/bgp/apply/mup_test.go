package apply

import (
	"encoding/binary"
	"net/netip"
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/vrf"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

func newMUPApplier(t *testing.T, fh *fakeHeadend) *Applier {
	t.Helper()
	return NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
}

// bindMUPGTP4Src registers a binding carrying rd and the RFC 9433 §6.6 GTP4
// downlink source prefix on vm. The binding declares no families, so the
// MUP import filter stays default-allow and only the source embed is bound.
func bindMUPGTP4Src(t *testing.T, vm *vrfbgp.Manager, vrf, rd, prefix string) {
	t.Helper()
	pfx, err := vrfbgp.ParseMUPGTP4SourcePrefix(prefix, rd)
	if err != nil {
		t.Fatalf("ParseMUPGTP4SourcePrefix(%q): %v", prefix, err)
	}
	if err := vm.Bind(vrfbgp.Binding{VRFName: vrf, RD: rd, MupGTP4SourcePrefix: pfx}); err != nil {
		t.Fatalf("Bind: %v", err)
	}
}

// newMUPApplierWithGTP4Src is newMUPApplier plus a binding that turns on the
// GTP4 downlink source embed for rd.
func newMUPApplierWithGTP4Src(t *testing.T, fh *fakeHeadend, rd, prefix string) *Applier {
	t.Helper()
	vm := vrfbgp.NewManager()
	bindMUPGTP4Src(t, vm, "vrf-mup", rd, prefix)
	return NewApplier(fh, testLocatorManager(t), vm, &fakeFib{}, "LOC1", 65000, zap.NewNop())
}

// T1ST installs a downlink H.Encaps headend on the UE prefix whose destination
// SID carries Args.Mob.Session(gNB endpoint, TEID, QFI) at offset 7.
func TestApplyMUP_T1ST_Downlink(t *testing.T) {
	fh := newFakeHeadend()
	a := newMUPApplier(t, fh)

	const (
		uePrefix = "10.0.0.1/32"
		gnb      = "203.0.113.5"
		base     = "fd00:2:2:b::" // remote interwork segment locator:function
		teid     = uint32(0x12345678)
		qfi      = uint8(9)
	)
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyMUPIPv4, MUP: &bgp.MUPRoute{
		Type: bgp.MUPRouteTypeT1ST, RD: "65000:100",
		Prefix: uePrefix, Endpoint: gnb, TEID: teid, TEIDLen: 32, QFI: qfi,
		SRv6SID: base,
	}})

	entry, ok := fh.v4created[uePrefix]
	if !ok {
		t.Fatalf("CreateHeadendV4 not called for UE prefix; v4created=%v", fh.v4created)
	}
	if entry.Mode != uint8(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS) {
		t.Errorf("mode = %d, want H_ENCAPS", entry.Mode)
	}
	// Args.Mob.Session at offset 7 in the destination SID (RFC 9433 §6.1:
	// [gNB(4)][QFI<<2|RQI<<1(1)][TEID(4)]).
	da := entry.DstAddr
	const off = mupDefaultArgsOffset
	if got := netip.AddrFrom4([4]byte(da[off : off+4])); got != netip.MustParseAddr(gnb) {
		t.Errorf("gNB in SID = %s, want %s", got, gnb)
	}
	if got := (da[off+4] >> 2) & 0x3F; got != qfi {
		t.Errorf("QFI in SID = %d, want %d", got, qfi)
	}
	if got := binary.BigEndian.Uint32(da[off+5 : off+9]); got != teid {
		t.Errorf("TEID in SID = 0x%08X, want 0x%08X", got, teid)
	}
	// Locator:function (bytes before the args window) preserved from base.
	wantBase := netip.MustParseAddr(base).As16()
	for i := 0; i < off; i++ {
		if da[i] != wantBase[i] {
			t.Errorf("SID byte %d = 0x%02X, want base 0x%02X", i, da[i], wantBase[i])
		}
	}

	// Withdraw removes the headend.
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyMUPIPv4, IsWithdraw: true, MUP: &bgp.MUPRoute{
		Type: bgp.MUPRouteTypeT1ST, RD: "65000:100", Prefix: uePrefix, Endpoint: gnb, TEID: teid, TEIDLen: 32, SRv6SID: base,
	}})
	if len(fh.v4deleted) != 1 || fh.v4deleted[0] != uePrefix {
		t.Errorf("withdraw deleted = %v, want [%s]", fh.v4deleted, uePrefix)
	}
}

// T1ST over GTP6 (IPv6 gNB endpoint + IPv6 UE prefix) installs an H.Encaps entry
// in the v6 headend map whose SID carries a 5-byte GTP6 Args.Mob.Session
// (TEID+QFI only; the gNB IPv6 is not in the SID).
func TestApplyMUP_T1ST_Downlink_GTP6(t *testing.T) {
	fh := newFakeHeadend()
	a := newMUPApplier(t, fh)

	const (
		uePrefix = "2001:db8:a::1/128"
		gnb      = "2001:db8:b::1" // IPv6 endpoint => GTP6
		base     = "fd00:6:6:b::"
		teid     = uint32(0x12345678)
		qfi      = uint8(5)
	)
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyMUPIPv6, MUP: &bgp.MUPRoute{
		Type: bgp.MUPRouteTypeT1ST, RD: "65000:100",
		Prefix: uePrefix, Endpoint: gnb, TEID: teid, TEIDLen: 32, QFI: qfi, SRv6SID: base,
	}})

	// IPv6 UE prefix => v6 headend map.
	entry, ok := fh.v6created[uePrefix]
	if !ok {
		t.Fatalf("CreateHeadendV6 not called for v6 UE prefix; v6created=%v", fh.v6created)
	}
	da := entry.DstAddr
	const off = mupDefaultArgsOffset
	// GTP6 Args.Mob.Session (RFC 9433 §6.1): [QFI<<2|RQI<<1(1)][TEID(4)].
	if got := (da[off] >> 2) & 0x3F; got != qfi {
		t.Errorf("QFI in SID = %d, want %d", got, qfi)
	}
	if got := binary.BigEndian.Uint32(da[off+1 : off+5]); got != teid {
		t.Errorf("TEID in SID = 0x%08X, want 0x%08X", got, teid)
	}
}

// T2ST over GTP6 (IPv6 endpoint) installs an uplink F-TEID entry plus an
// H.M.GTP6.D_TEID gate on the endpoint /128 in the v6 headend map.
func TestApplyMUP_T2ST_Uplink_GTP6(t *testing.T) {
	fh := newFakeHeadend()
	a := newMUPApplier(t, fh)

	const (
		endpoint = "2001:db8::1"
		teid     = uint32(0xAB000000)
		teidLen  = uint8(8)
	)
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyMUPIPv6, MUP: &bgp.MUPRoute{
		Type: bgp.MUPRouteTypeT2ST, RD: "65000:100",
		Endpoint: endpoint, TEID: teid, TEIDLen: teidLen, SRv6SID: "fd00:6:6:c::",
	}})

	ue, ok := fh.mupUplink[mupUplinkKey{0, endpoint, teid, teidLen}]
	if !ok {
		t.Fatalf("CreateMupUplinkV6 not called; mupUplink=%v", fh.mupUplink)
	}
	if ue.ArgsOffset != bpf.MupArgsOffsetNone {
		t.Errorf("uplink ArgsOffset = %d, want MupArgsOffsetNone", ue.ArgsOffset)
	}
	gate, ok := fh.v6created[endpoint+"/128"]
	if !ok {
		t.Fatalf("v6 gate not installed; v6created=%v", fh.v6created)
	}
	if gate.Mode != uint8(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_M_GTP6_D_TEID) {
		t.Errorf("gate mode = %d, want H_M_GTP6_D_TEID", gate.Mode)
	}
}

// T2ST installs an uplink F-TEID entry (no Args.Mob.Session patch) plus a gate.
func TestApplyMUP_T2ST_Uplink(t *testing.T) {
	fh := newFakeHeadend()
	a := newMUPApplier(t, fh)

	const (
		endpoint = "192.0.2.100"
		direct   = "fd00:3:3:c::" // remote direct segment (End.DT4)
		teid     = uint32(0xAB000000)
		teidLen  = uint8(8) // /8 TEID prefix
	)
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyMUPIPv4, MUP: &bgp.MUPRoute{
		Type: bgp.MUPRouteTypeT2ST, RD: "65000:100",
		Endpoint: endpoint, TEID: teid, TEIDLen: teidLen, SRv6SID: direct,
	}})

	// F-TEID uplink entry.
	ue, ok := fh.mupUplink[mupUplinkKey{0, endpoint, teid, teidLen}]
	if !ok {
		t.Fatalf("CreateMupUplinkV4 not called; mupUplink=%v", fh.mupUplink)
	}
	if ue.ArgsOffset != bpf.MupArgsOffsetNone {
		t.Errorf("uplink ArgsOffset = %d, want MupArgsOffsetNone (no patch)", ue.ArgsOffset)
	}
	if got := netip.AddrFrom16(ue.DstAddr); got != netip.MustParseAddr(direct) {
		t.Errorf("uplink direct SID = %s, want %s", got, direct)
	}
	// Gate on the endpoint /32 with the F-TEID behavior.
	gate, ok := fh.v4created[endpoint+"/32"]
	if !ok {
		t.Fatalf("gate not installed; v4created=%v", fh.v4created)
	}
	if gate.Mode != uint8(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_M_GTP4_D_TEID) {
		t.Errorf("gate mode = %d, want H_M_GTP4_D_TEID", gate.Mode)
	}
}

// Two T2ST routes from DIFFERENT RDs on the same endpoint (different TEIDs)
// share one gate: the gate is created once and removed only when the last
// session withdraws. The gate owner is RD-independent (OwnerBGPMUPGate), so a
// withdraw from the second RD releases it cleanly (the regression the OCR review
// flagged: an RD-scoped gate owner would fail the cross-owner delete and leak).
func TestApplyMUP_T2ST_MultiRD_SharedGate(t *testing.T) {
	fh := newFakeHeadend()
	a := newMUPApplier(t, fh)

	const endpoint = "192.0.2.100"
	mk := func(rd string, teid uint32, withdraw bool) bgp.RouteEvent {
		return bgp.RouteEvent{Family: bgp.FamilyMUPIPv4, IsWithdraw: withdraw, MUP: &bgp.MUPRoute{
			Type: bgp.MUPRouteTypeT2ST, RD: rd, Endpoint: endpoint, TEID: teid, TEIDLen: 32, SRv6SID: "fd00:3:3:c::",
		}}
	}

	a.Apply(mk("65000:1", 0x100, false)) // RD-A
	a.Apply(mk("65000:2", 0x200, false)) // RD-B, same endpoint, different TEID

	if _, ok := fh.v4created[endpoint+"/32"]; !ok {
		t.Fatal("gate not installed")
	}
	if len(fh.mupUplink) != 2 {
		t.Errorf("want 2 F-TEID entries (one per RD/TEID), got %d", len(fh.mupUplink))
	}

	a.Apply(mk("65000:1", 0x100, true)) // RD-A withdraws
	if len(fh.v4deleted) != 0 {
		t.Errorf("gate removed too early after RD-A withdraw: %v", fh.v4deleted)
	}
	a.Apply(mk("65000:2", 0x200, true)) // RD-B withdraws (last)
	if len(fh.v4deleted) != 1 || fh.v4deleted[0] != endpoint+"/32" {
		t.Errorf("gate not removed once after last withdraw; deleted=%v", fh.v4deleted)
	}
}

// A re-advertise of the SAME T2ST (BGP refresh / replay) must not inflate the
// gate ref-count: one logical session holds exactly one reference, so a single
// withdraw removes the gate. (Regression for the round-2 finding.)
func TestApplyMUP_T2ST_IdempotentReadvertise(t *testing.T) {
	fh := newFakeHeadend()
	a := newMUPApplier(t, fh)

	ev := bgp.RouteEvent{Family: bgp.FamilyMUPIPv4, MUP: &bgp.MUPRoute{
		Type: bgp.MUPRouteTypeT2ST, RD: "65000:1", Endpoint: "192.0.2.100",
		TEID: 0x100, TEIDLen: 32, SRv6SID: "fd00:3:3:c::",
	}}
	a.Apply(ev) // advertise
	a.Apply(ev) // identical re-advertise (must NOT bump the gate ref-count)

	wd := ev
	wd.IsWithdraw = true
	a.Apply(wd) // single withdraw must release the gate

	if len(fh.v4deleted) != 1 || fh.v4deleted[0] != "192.0.2.100/32" {
		t.Errorf("re-advertise inflated the gate ref-count; single withdraw left it stranded: deleted=%v", fh.v4deleted)
	}
	if len(fh.mupUplink) != 0 {
		t.Errorf("uplink entry not removed after withdraw: %v", fh.mupUplink)
	}
}

// Two sessions on one endpoint share a single gate; the gate is removed only
// when the last session withdraws.
func TestApplyMUP_T2ST_GateRefCount(t *testing.T) {
	fh := newFakeHeadend()
	a := newMUPApplier(t, fh)

	const endpoint = "192.0.2.100"
	mk := func(teid uint32) bgp.RouteEvent {
		return bgp.RouteEvent{Family: bgp.FamilyMUPIPv4, MUP: &bgp.MUPRoute{
			Type: bgp.MUPRouteTypeT2ST, RD: "65000:100",
			Endpoint: endpoint, TEID: teid, TEIDLen: 32, SRv6SID: "fd00:3:3:c::",
		}}
	}
	wd := func(teid uint32) bgp.RouteEvent {
		ev := mk(teid)
		ev.IsWithdraw = true
		return ev
	}

	a.Apply(mk(0x100))
	a.Apply(mk(0x200))
	if _, ok := fh.v4created[endpoint+"/32"]; !ok {
		t.Fatal("gate missing after two installs")
	}

	// First withdraw: gate must remain (one session still references it).
	a.Apply(wd(0x100))
	if len(fh.v4deleted) != 0 {
		t.Errorf("gate deleted too early after first withdraw: %v", fh.v4deleted)
	}
	// Second withdraw: gate goes away.
	a.Apply(wd(0x200))
	if len(fh.v4deleted) != 1 || fh.v4deleted[0] != endpoint+"/32" {
		t.Errorf("gate not removed after last withdraw; deleted=%v", fh.v4deleted)
	}
	if len(fh.mupUplink) != 0 {
		t.Errorf("uplink entries remain after withdraw: %v", fh.mupUplink)
	}
}

// Resolution helpers: a T1ST/T2ST that carries no SID of its own resolves its
// interwork/direct SID from the gateways' ISD/DSD segment-discovery routes
// (RFC 9433 §3) -- the draft-faithful model where a controller advertises only
// session state and the gateways advertise their segments.

// Route-targets shared by the resolution-test helpers so a discovery route and
// the session it resolves land in the same VPN (resolution is RT-scoped). The
// interwork pair (ISD <-> T1ST) and the direct pair (DSD <-> T2ST) use distinct
// RTs; the RDs may differ, mirroring an interworking gateway that advertises
// under its own RD.
const (
	testRTInterwork = "100:2000"
	testRTDirect    = "100:6000"
)

func mupT1ST(rd, uePrefix, gnb string, teid uint32, qfi uint8, ownSID string) bgp.RouteEvent {
	return bgp.RouteEvent{Family: bgp.FamilyMUPIPv4, MUP: &bgp.MUPRoute{
		Type: bgp.MUPRouteTypeT1ST, RD: rd, Prefix: uePrefix, RTs: []string{testRTInterwork},
		Endpoint: gnb, TEID: teid, TEIDLen: 32, QFI: qfi, SRv6SID: ownSID,
	}}
}

// mupISD builds an ISD advertisement whose SID carries the SID Structure st
// (the zero value: none signalled) and no endpoint behavior.
func mupISD(rd, prefix, sid string, st bgp.SIDStructure) bgp.RouteEvent {
	return bgp.RouteEvent{Family: bgp.FamilyMUPIPv4, MUP: &bgp.MUPRoute{
		Type: bgp.MUPRouteTypeISD, RD: rd, Prefix: prefix, RTs: []string{testRTInterwork},
		SRv6SID: sid, SIDStructure: st,
	}}
}

func mupT2ST(rd, endpoint string, teid uint32, teidLen uint8, segID2 uint16, segID4 uint32, ownSID string) bgp.RouteEvent {
	return bgp.RouteEvent{Family: bgp.FamilyMUPIPv4, MUP: &bgp.MUPRoute{
		Type: bgp.MUPRouteTypeT2ST, RD: rd, Endpoint: endpoint, TEID: teid, TEIDLen: teidLen,
		RTs: []string{testRTDirect}, SegmentID2: segID2, SegmentID4: segID4, SRv6SID: ownSID,
	}}
}

func mupDSD(rd, address string, segID2 uint16, segID4 uint32, sid string) bgp.RouteEvent {
	return bgp.RouteEvent{Family: bgp.FamilyMUPIPv4, MUP: &bgp.MUPRoute{
		Type: bgp.MUPRouteTypeDSD, RD: rd, Address: address,
		RTs: []string{testRTDirect}, SegmentID2: segID2, SegmentID4: segID4, SRv6SID: sid,
	}}
}

// assertT1STBase checks the downlink headend's destination SID was composed onto
// `base` (the locator:function bytes before the offset-7 args window).
func assertT1STBase(t *testing.T, fh *fakeHeadend, uePrefix, base string) {
	t.Helper()
	entry, ok := fh.v4created[uePrefix]
	if !ok {
		t.Fatalf("downlink headend not installed for %s; v4created=%v", uePrefix, fh.v4created)
	}
	want := netip.MustParseAddr(base).As16()
	for i := 0; i < mupDefaultArgsOffset; i++ {
		if entry.DstAddr[i] != want[i] {
			t.Fatalf("SID base byte %d = 0x%02X, want 0x%02X (resolution used the wrong SID)", i, entry.DstAddr[i], want[i])
		}
	}
}

// A T1ST carrying no SID of its own resolves its interwork SID from the ISD
// whose prefix contains the gNB endpoint -- regardless of arrival order, and
// withdrawing the ISD tears the deferred-again session back down.
func TestApplyMUP_T1ST_ResolvesViaISD(t *testing.T) {
	const (
		rd   = "65100:1"
		ue   = "10.1.0.1/32"
		gnb  = "172.16.0.1"
		isdP = "172.16.0.0/24"
		isid = "fd00:a:0:1::" // interwork SID advertised by the access gateway
	)

	t.Run("ISD before T1ST", func(t *testing.T) {
		fh := newFakeHeadend()
		a := newMUPApplier(t, fh)
		a.Apply(mupISD(rd, isdP, isid, bgp.SIDStructure{}))
		a.Apply(mupT1ST(rd, ue, gnb, 256, 9, "")) // no own SID
		assertT1STBase(t, fh, ue, isid)
	})

	t.Run("T1ST before ISD (deferred)", func(t *testing.T) {
		fh := newFakeHeadend()
		a := newMUPApplier(t, fh)
		a.Apply(mupT1ST(rd, ue, gnb, 256, 9, "")) // no ISD yet -> deferred
		if _, ok := fh.v4created[ue]; ok {
			t.Fatal("downlink installed before its ISD arrived; should be deferred")
		}
		a.Apply(mupISD(rd, isdP, isid, bgp.SIDStructure{})) // ISD arrives -> reconcile installs it
		assertT1STBase(t, fh, ue, isid)
	})

	t.Run("ISD withdraw tears down", func(t *testing.T) {
		fh := newFakeHeadend()
		a := newMUPApplier(t, fh)
		a.Apply(mupISD(rd, isdP, isid, bgp.SIDStructure{}))
		a.Apply(mupT1ST(rd, ue, gnb, 256, 9, ""))
		wd := mupISD(rd, isdP, isid, bgp.SIDStructure{})
		wd.IsWithdraw = true
		a.Apply(wd)
		if len(fh.v4deleted) != 1 || fh.v4deleted[0] != ue {
			t.Errorf("withdrawing the ISD did not tear down the deferred T1ST; deleted=%v", fh.v4deleted)
		}
	})
}

// A T2ST carrying no SID of its own resolves its direct SID from the DSD that
// carries the same MUP segment id, and the gate appears only once the session
// resolves (a deferred T2ST installs no gate).
func TestApplyMUP_T2ST_ResolvesViaDSD(t *testing.T) {
	const (
		rd       = "65100:1"
		endpoint = "192.0.2.100"
		dsdAddr  = "10.0.0.1"
		seg2     = uint16(1)
		seg4     = uint32(2)
		direct   = "fd00:d:0:1::" // direct SID advertised by the data gateway
	)

	t.Run("DSD before T2ST", func(t *testing.T) {
		fh := newFakeHeadend()
		a := newMUPApplier(t, fh)
		a.Apply(mupDSD(rd, dsdAddr, seg2, seg4, direct))
		a.Apply(mupT2ST(rd, endpoint, 0x100, 32, seg2, seg4, "")) // no own SID
		ue, ok := fh.mupUplink[mupUplinkKey{0, endpoint, 0x100, 32}]
		if !ok {
			t.Fatalf("uplink entry not installed; mupUplink=%v", fh.mupUplink)
		}
		if got := netip.AddrFrom16(ue.DstAddr); got != netip.MustParseAddr(direct) {
			t.Errorf("uplink direct SID = %s, want %s (DSD resolution)", got, direct)
		}
	})

	t.Run("T2ST before DSD (deferred, no gate)", func(t *testing.T) {
		fh := newFakeHeadend()
		a := newMUPApplier(t, fh)
		a.Apply(mupT2ST(rd, endpoint, 0x100, 32, seg2, seg4, "")) // no DSD yet
		if len(fh.mupUplink) != 0 {
			t.Errorf("uplink installed before its DSD; should be deferred: %v", fh.mupUplink)
		}
		if _, ok := fh.v4created[endpoint+"/32"]; ok {
			t.Error("gate installed for a deferred T2ST; gate must wait for resolution")
		}
		a.Apply(mupDSD(rd, dsdAddr, seg2, seg4, direct)) // DSD arrives -> install
		if _, ok := fh.mupUplink[mupUplinkKey{0, endpoint, 0x100, 32}]; !ok {
			t.Errorf("uplink not installed after its DSD arrived; mupUplink=%v", fh.mupUplink)
		}
		if _, ok := fh.v4created[endpoint+"/32"]; !ok {
			t.Error("gate not installed after the T2ST resolved")
		}
	})

	t.Run("DSD withdraw releases gate", func(t *testing.T) {
		fh := newFakeHeadend()
		a := newMUPApplier(t, fh)
		a.Apply(mupDSD(rd, dsdAddr, seg2, seg4, direct))
		a.Apply(mupT2ST(rd, endpoint, 0x100, 32, seg2, seg4, ""))
		wd := mupDSD(rd, dsdAddr, seg2, seg4, direct)
		wd.IsWithdraw = true
		a.Apply(wd)
		if len(fh.mupUplink) != 0 {
			t.Errorf("uplink survived its DSD withdraw: %v", fh.mupUplink)
		}
		if len(fh.v4deleted) != 1 || fh.v4deleted[0] != endpoint+"/32" {
			t.Errorf("gate not released when the DSD withdrew; deleted=%v", fh.v4deleted)
		}
	})
}

// A T2ST resolves through the DSD whose Direct Segment Identifier has its
// sub-type and its value (draft-ietf-bess-mup-safi-01 §3.2, §3.3.12): the
// sub-type gives the value's format, so the same six octets in another form
// are another segment.
func TestApplyMUP_T2ST_ResolvesViaDSDOfTheSameSegmentIDForm(t *testing.T) {
	const (
		rd       = "65100:1"
		endpoint = "192.0.2.100"
		direct   = "fd00:d:0:1::"
	)
	// 4199995073:7 in the 4-octet AS form and 250.86.214.193:7 in the IPv4
	// form have the same six octets.
	const seg2, seg4 = uint16(0xfa56), uint32(0xd6c10007)
	for _, tc := range []struct {
		name        string
		dsd, t2st   uint8
		wantInstall bool
	}{
		{"2-octet AS", bgp.MUPSegmentID2OctetAS, bgp.MUPSegmentID2OctetAS, true},
		{"IPv4 address", bgp.MUPSegmentIDIPv4Address, bgp.MUPSegmentIDIPv4Address, true},
		{"4-octet AS", bgp.MUPSegmentID4OctetAS, bgp.MUPSegmentID4OctetAS, true},
		{"4-octet AS against IPv4 address", bgp.MUPSegmentIDIPv4Address, bgp.MUPSegmentID4OctetAS, false},
		{"2-octet AS against 4-octet AS", bgp.MUPSegmentID4OctetAS, bgp.MUPSegmentID2OctetAS, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fh := newFakeHeadend()
			a := newMUPApplier(t, fh)
			dsd := mupDSD(rd, "10.0.0.1", seg2, seg4, direct)
			dsd.MUP.SegmentIDType = tc.dsd
			a.Apply(dsd)
			t2st := mupT2ST(rd, endpoint, 0x100, 32, seg2, seg4, "") // no own SID
			t2st.MUP.SegmentIDType = tc.t2st
			a.Apply(t2st)
			_, installed := fh.mupUplink[mupUplinkKey{0, endpoint, 0x100, 32}]
			if installed != tc.wantInstall {
				t.Errorf("uplink installed = %v, want %v", installed, tc.wantInstall)
			}
		})
	}
}

// When a discovery route is updated in place (same table key, new SID), the
// dependent session must re-resolve and re-Put the data-plane entry with the new
// SID -- and for T2ST the gate must NOT be churned (its ref-count is unchanged).
// This exercises reconcile's "installedSID != ” && != sid" branch, the headline
// transition of the resolution feature.
func TestApplyMUP_SIDChangeReResolution(t *testing.T) {
	t.Run("T2ST re-Puts F-TEID, gate untouched", func(t *testing.T) {
		const (
			rd       = "65100:1"
			endpoint = "192.0.2.100"
			dsdAddr  = "10.0.0.1"
			seg2     = uint16(1)
			seg4     = uint32(2)
			sidA     = "fd00:d:0:1::"
			sidB     = "fd00:d:0:2::"
		)
		fh := newFakeHeadend()
		a := newMUPApplier(t, fh)
		a.Apply(mupDSD(rd, dsdAddr, seg2, seg4, sidA))
		a.Apply(mupT2ST(rd, endpoint, 0x100, 32, seg2, seg4, "")) // installs via sidA
		if got := netip.AddrFrom16(fh.mupUplink[mupUplinkKey{0, endpoint, 0x100, 32}].DstAddr); got != netip.MustParseAddr(sidA) {
			t.Fatalf("initial uplink SID = %s, want %s", got, sidA)
		}
		// Same DSD key, new SID -> re-resolution.
		a.Apply(mupDSD(rd, dsdAddr, seg2, seg4, sidB))
		if got := netip.AddrFrom16(fh.mupUplink[mupUplinkKey{0, endpoint, 0x100, 32}].DstAddr); got != netip.MustParseAddr(sidB) {
			t.Errorf("uplink SID after re-resolution = %s, want %s (re-Put branch)", got, sidB)
		}
		if len(fh.v4deleted) != 0 {
			t.Errorf("gate was churned on a SID change; deleted=%v (must be untouched)", fh.v4deleted)
		}
	})

	t.Run("T1ST re-composes headend onto the new interwork SID", func(t *testing.T) {
		const (
			rd   = "65100:1"
			ue   = "10.1.0.1/32"
			gnb  = "172.16.0.1"
			isdP = "172.16.0.0/24"
			sidA = "fd00:a:0:1::"
			sidB = "fd00:a:0:2::"
		)
		fh := newFakeHeadend()
		a := newMUPApplier(t, fh)
		a.Apply(mupISD(rd, isdP, sidA, bgp.SIDStructure{}))
		a.Apply(mupT1ST(rd, ue, gnb, 256, 9, "")) // installs via sidA
		assertT1STBase(t, fh, ue, sidA)
		a.Apply(mupISD(rd, isdP, sidB, bgp.SIDStructure{})) // same ISD key, new SID -> re-resolution
		assertT1STBase(t, fh, ue, sidB)
	})
}

// Resolution is scoped to the session's VPN by route-target: a discovery route
// whose RTs do not intersect the session's must NOT resolve it, even if it would
// otherwise match (covering prefix / same segment id). This is the cross-VPN-
// hijack guard, and it is RT-scoped rather than RD-scoped because an interworking
// gateway (e.g. a third-party MUP gateway) advertises its ISD under its own RD, distinct from the
// controller's T1ST RD -- an RD-scoped match would never resolve across vendors.
func TestApplyMUP_ResolutionIsRTScoped(t *testing.T) {
	const (
		ue   = "10.1.0.1/32"
		gnb  = "172.16.0.1"
		isdP = "172.16.0.0/24"
		isid = "fd00:a:0:1::"
	)
	fh := newFakeHeadend()
	a := newMUPApplier(t, fh)

	// ISD with a non-intersecting RT (and a different RD): must not resolve.
	isdOtherVPN := mupISD("65100:999", isdP, isid, bgp.SIDStructure{})
	isdOtherVPN.MUP.RTs = []string{"100:9999"}
	a.Apply(isdOtherVPN)
	a.Apply(mupT1ST("65100:1", ue, gnb, 256, 9, "")) // RT testRTInterwork
	if _, ok := fh.v4created[ue]; ok {
		t.Fatal("T1ST resolved against an ISD in a different VPN (cross-VPN hijack not prevented)")
	}

	// ISD under yet another RD but an intersecting RT (the interworking-gateway
	// case): resolves despite the RD mismatch -- the cross-vendor interop path.
	a.Apply(mupISD("65100:50002", isdP, isid, bgp.SIDStructure{})) // RT testRTInterwork, RD != T1ST RD
	assertT1STBase(t, fh, ue, isid)
}

// Two same-RD DSDs advertising the same segment id for different SIDs make the
// direct SID ambiguous; resolution must pick deterministically (the lowest SID),
// not flap with Go map iteration order.
func TestApplyMUP_DSD_SegmentIDCollisionDeterministic(t *testing.T) {
	const (
		rd       = "65100:1"
		endpoint = "192.0.2.100"
		seg2     = uint16(1)
		seg4     = uint32(2)
		sidLo    = "fd00:d:0:1::"
		sidHi    = "fd00:d:0:2::"
	)
	fh := newFakeHeadend()
	a := newMUPApplier(t, fh)
	// Insert the higher SID first; the lower one must still win deterministically.
	a.Apply(mupDSD(rd, "10.0.0.9", seg2, seg4, sidHi))
	a.Apply(mupDSD(rd, "10.0.0.1", seg2, seg4, sidLo))
	a.Apply(mupT2ST(rd, endpoint, 0x100, 32, seg2, seg4, ""))
	if got := netip.AddrFrom16(fh.mupUplink[mupUplinkKey{0, endpoint, 0x100, 32}].DstAddr); got != netip.MustParseAddr(sidLo) {
		t.Errorf("colliding-segment-id resolution = %s, want the deterministic lowest %s", got, sidLo)
	}
}

// A T1ST's NLRI key is {RD, prefix}, so a withdraw from the path the session
// came from removes it whatever TEID the withdraw carries: GoBGP sends one with
// the new TEID when its import policy refuses a re-advertisement, and nothing
// else would remove the downlink afterwards. A withdraw from another path,
// whatever its TEID, is for that path only, and must not tear down the
// downlink of a path it did not send.
func TestApplyMUP_T1ST_WithdrawFromOwnPathIgnoresTEID(t *testing.T) {
	const (
		rd   = "65100:1"
		ue   = "10.1.0.1/32"
		gnb  = "172.16.0.1"
		isdP = "172.16.0.0/24"
		isid = "fd00:a:0:1::"
	)
	peer1 := bgp.PathSource{Peer: netip.MustParseAddr("2001:db8::1")}
	peer2 := bgp.PathSource{Peer: netip.MustParseAddr("2001:db8::2")}
	for _, tc := range []struct {
		name    string
		teid    uint32
		from    bgp.PathSource
		removed bool
	}{
		{"same path, the installed TEID", 0x200, peer1, true},
		{"same path, another TEID", 0x100, peer1, true},
		{"local path, another TEID", 0x100, bgp.PathSource{}, false},
		{"other peer, another TEID", 0x100, peer2, false},
		{"other peer, the installed TEID", 0x200, peer2, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fh := newFakeHeadend()
			a := newMUPApplier(t, fh)
			a.Apply(mupISD(rd, isdP, isid, bgp.SIDStructure{}))
			for _, teid := range []uint32{0x100, 0x200} { // 0x200 replaces 0x100
				adv := mupT1ST(rd, ue, gnb, teid, 9, "")
				adv.Source = peer1
				a.Apply(adv)
			}
			wd := mupT1ST(rd, ue, gnb, tc.teid, 9, "")
			wd.Source = tc.from
			wd.IsWithdraw = true
			a.Apply(wd)
			_, tracked := a.mupT1ST[mupT1STKey{rd: rd, prefix: ue}]
			deleted := len(fh.v4deleted) == 1 && fh.v4deleted[0] == ue
			if tracked == tc.removed || deleted != tc.removed {
				t.Errorf("tracked=%v deleted=%v (v4deleted=%v), want removed=%v", tracked, deleted, fh.v4deleted, tc.removed)
			}
		})
	}
}

// Two uplink sessions on one endpoint that both resolve via the same DSD share a
// single gate, acquired once when the DSD arrives (both deferred until then) and
// released once when it withdraws -- exercising the shared-gate ref-count through
// the resolution path, not just inline SIDs.
func TestApplyMUP_T2ST_SharedGateViaDSD(t *testing.T) {
	const (
		rd       = "65100:1"
		endpoint = "192.0.2.100"
		dsdAddr  = "10.0.0.1"
		seg2     = uint16(1)
		seg4     = uint32(2)
		direct   = "fd00:d:0:1::"
	)
	fh := newFakeHeadend()
	a := newMUPApplier(t, fh)
	a.Apply(mupT2ST(rd, endpoint, 0x100, 32, seg2, seg4, "")) // both deferred (no DSD)
	a.Apply(mupT2ST(rd, endpoint, 0x200, 32, seg2, seg4, ""))
	if _, ok := fh.v4created[endpoint+"/32"]; ok {
		t.Fatal("gate installed while both T2STs were deferred")
	}
	a.Apply(mupDSD(rd, dsdAddr, seg2, seg4, direct)) // resolves both
	if len(fh.mupUplink) != 2 {
		t.Errorf("want 2 F-TEID entries after DSD, got %d", len(fh.mupUplink))
	}
	if _, ok := fh.v4created[endpoint+"/32"]; !ok {
		t.Fatal("shared gate not installed after resolution")
	}
	wd := mupDSD(rd, dsdAddr, seg2, seg4, direct)
	wd.IsWithdraw = true
	a.Apply(wd) // tears both down
	if len(fh.mupUplink) != 0 {
		t.Errorf("uplink entries survived DSD withdraw: %v", fh.mupUplink)
	}
	if len(fh.v4deleted) != 1 || fh.v4deleted[0] != endpoint+"/32" {
		t.Errorf("shared gate not released exactly once after DSD withdraw; deleted=%v", fh.v4deleted)
	}
}

// TestApplyMUP_ImportRTFilterDefaultAllow pins MUP keeps its historical
// default-allow when no binding under mup_ipv4 / mup_ipv6 exists.
func TestApplyMUP_ImportRTFilterDefaultAllow(t *testing.T) {
	fh := newFakeHeadend()
	vm := vrfbgp.NewManager()
	// Bind only a vpnv4 family: the MUP family stays "empty" so default-allow holds.
	if err := vm.Bind(vrfbgp.Binding{
		VRFName: "vrf-v4",
		Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyVPNv4: {RouteTargets: []vrfbgp.RouteTarget{
				{RT: "65000:1", Direction: vrfbgp.DirectionImport},
			}},
		},
	}); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	a := NewApplier(fh, testLocatorManager(t), vm, &fakeFib{}, "LOC1", 65000, zap.NewNop())
	a.Apply(mupISD("65000:200", "10.0.0.0/24", "fd00:2:2:b::", bgp.SIDStructure{}))
	if len(a.mupISD) != 1 {
		t.Errorf("MUP must stay default-allow when no MUP-family binding exists, got %d ISD entries", len(a.mupISD))
	}
}

// TestApplyMUP_ImportRTFilterDropsUnmatched pins that once a MUP-family
// binding exists, a SESSION route (T1ST/T2ST) whose RT is not imported is
// dropped before it reaches the resolution tables. ISD/DSD discovery routes
// bypass the filter because they carry the controller/gateway's own RTs and
// feed cross-VRF resolution. A re-advertise of the same route under a
// matched RT is then accepted (the filter does not leave a poison cache).
func TestApplyMUP_ImportRTFilterDropsUnmatched(t *testing.T) {
	fh := newFakeHeadend()
	vm := vrfbgp.NewManager()
	if err := vm.Bind(vrfbgp.Binding{
		VRFName: "vrf-mup",
		Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyMUPIPv4: {RouteTargets: []vrfbgp.RouteTarget{
				{RT: testRTInterwork, Direction: vrfbgp.DirectionImport},
			}},
		},
	}); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	a := NewApplier(fh, testLocatorManager(t), vm, &fakeFib{}, "LOC1", 65000, zap.NewNop())

	// ISD with an unmatched RT must STILL be accepted (discovery bypasses the
	// session-RT filter). This guards against the regression where a narrow
	// session-RT binding silently dropped the discovery feed that T1ST/T2ST
	// resolution depends on.
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyMUPIPv4, MUP: &bgp.MUPRoute{
		Type: bgp.MUPRouteTypeISD, RD: "65000:200", Prefix: "10.0.0.0/24",
		RTs: []string{testRTDirect}, SRv6SID: "fd00:2:2:b::",
	}})
	if len(a.mupISD) != 1 {
		t.Errorf("ISD must bypass the session-RT filter; got %d entries", len(a.mupISD))
	}

	// T1ST is a SESSION route, so the filter applies: an unmatched RT must
	// not install a session entry.
	notImported := mupT1ST("65000:200", "10.1.0.1/32", "192.0.2.1", 256, 9, "")
	notImported.MUP.RTs = []string{testRTDirect}
	a.Apply(notImported)
	if len(a.mupT1ST) != 0 {
		t.Errorf("T1ST with unmatched RT must not enter mupT1ST; got %v", a.mupT1ST)
	}

	// Same T1ST re-advertised with the imported RT is accepted.
	a.Apply(mupT1ST("65000:200", "10.1.0.1/32", "192.0.2.1", 256, 9, ""))
	if len(a.mupT1ST) != 1 {
		t.Errorf("T1ST with matched RT must be accepted; got %d entries", len(a.mupT1ST))
	}

	// Withdraw bypasses the filter even when the RTs no longer match a
	// binding's import set: a route accepted earlier must still be torn down.
	wd := mupT1ST("65000:200", "10.1.0.1/32", "192.0.2.1", 256, 9, "")
	wd.IsWithdraw = true
	wd.MUP.RTs = []string{testRTDirect} // withdraw NLRI may lose the RT path attr
	a.Apply(wd)
	if len(a.mupT1ST) != 0 {
		t.Errorf("withdraw must bypass the filter and remove the entry; got %v", a.mupT1ST)
	}
}

// SetMUPDefaultAllow=true is the escape hatch for the asymmetric-expansion
// edge case: one binding declares mup_ipv* via the new form, but legacy
// bindings (whose ImportRTs do not auto-expand into MUP) must keep receiving
// their MUP traffic. With the knob on, the filter is bypassed even when a
// MUP-family binding exists.
func TestApplyMUP_DefaultAllowKnobBypassesFilter(t *testing.T) {
	fh := newFakeHeadend()
	vm := vrfbgp.NewManager()
	if err := vm.Bind(vrfbgp.Binding{
		VRFName: "vrf-mup",
		Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyMUPIPv4: {RouteTargets: []vrfbgp.RouteTarget{
				{RT: testRTInterwork, Direction: vrfbgp.DirectionImport},
			}},
		},
	}); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	a := NewApplier(fh, testLocatorManager(t), vm, &fakeFib{}, "LOC1", 65000, zap.NewNop())
	a.SetMUPDefaultAllow(true)

	// T1ST with an RT the binding does NOT import must still install (the
	// knob force-allows even though the family-bound filter would drop).
	notImported := mupT1ST("65000:200", "10.1.0.1/32", "192.0.2.1", 256, 9, "")
	notImported.MUP.RTs = []string{testRTDirect}
	a.Apply(notImported)
	if len(a.mupT1ST) != 1 {
		t.Errorf("default-allow knob must bypass the filter; got %d T1ST entries", len(a.mupT1ST))
	}
}

// With a binding carrying mup_gtp4_source_prefix for the session's RD, the
// downlink outer source embeds the session's UPF IPv4 anchor (the same-RD
// T2ST endpoint) right after the configured prefix bits (RFC 9433 §6.6),
// and follows the T2ST through arrive-after-install and withdraw.
func TestApplyMUP_T1ST_GTP4SourceEmbed(t *testing.T) {
	fh := newFakeHeadend()
	const (
		rd       = "65000:100"
		uePrefix = "10.1.0.1/32"
		gnb      = "172.16.0.1"
		upf      = "172.16.0.254"
		teid     = uint32(0x100)
	)
	t1st := bgp.RouteEvent{Family: bgp.FamilyMUPIPv4, MUP: &bgp.MUPRoute{
		Type: bgp.MUPRouteTypeT1ST, RD: rd,
		Prefix: uePrefix, Endpoint: gnb, TEID: teid, TEIDLen: 32, QFI: 9,
		SRv6SID: "fd00:2:2:b::",
	}}
	t2st := bgp.RouteEvent{Family: bgp.FamilyMUPIPv4, MUP: &bgp.MUPRoute{
		Type: bgp.MUPRouteTypeT2ST, RD: rd,
		Endpoint: upf, TEID: teid, TEIDLen: 32,
	}}
	a := newMUPApplierWithGTP4Src(t, fh, rd, "::/0")

	// T1ST before any T2ST: no anchor known yet, plain encap source (LOC1).
	a.Apply(t1st)
	entry := fh.v4created[uePrefix]
	if entry == nil {
		t.Fatalf("CreateHeadendV4 not called for UE prefix")
	}
	plainSrc := netip.MustParsePrefix("fd00:1:1::/48").Masked().Addr().As16()
	if entry.SrcAddr != plainSrc {
		t.Fatalf("src before T2ST = %v, want plain encap source %v",
			netip.AddrFrom16(entry.SrcAddr), netip.AddrFrom16(plainSrc))
	}

	// The T2ST arriving re-reconciles the downlink with the embedded source:
	// prefix ::/0 puts the anchor in the first 32 bits (ac10:fe::).
	a.Apply(t2st)
	entry = fh.v4created[uePrefix]
	embedded := netip.MustParseAddr("ac10:fe::").As16()
	if entry.SrcAddr != embedded {
		t.Fatalf("src after T2ST = %v, want embedded %v",
			netip.AddrFrom16(entry.SrcAddr), netip.AddrFrom16(embedded))
	}

	// Withdrawing the T2ST reverts the downlink to the plain encap source.
	w := *t2st.MUP
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyMUPIPv4, IsWithdraw: true, MUP: &w})
	entry = fh.v4created[uePrefix]
	if entry.SrcAddr != plainSrc {
		t.Errorf("src after T2ST withdraw = %v, want plain encap source %v",
			netip.AddrFrom16(entry.SrcAddr), netip.AddrFrom16(plainSrc))
	}
}

// A T1ST's own IPv4 Source Address is the anchor the GTP4 embed uses
// (draft-ietf-bess-mup-safi-01 §3.3.9, §3.1.5.3): the gNB's TEID of the
// downlink and the UPF's TEID of the uplink usually differ, so no T2ST
// matches it. Without a usable IPv4 Source the same-RD T2ST that covers the
// TEID still gives the anchor, and an IPv6 Source is not used.
func TestApplyMUP_T1ST_GTP4SourceEmbedFromT1STSource(t *testing.T) {
	const (
		rd       = "65000:100"
		uePrefix = "10.1.0.1/32"
		gnb      = "172.16.0.1"
	)
	plainSrc := netip.MustParsePrefix("fd00:1:1::/48").Masked().Addr().As16()
	for _, tc := range []struct {
		name   string
		source string
		t2st   []bgp.MUPRoute
		want   [16]byte
	}{
		{"own source, no T2ST", "192.0.2.7", nil, netip.MustParseAddr("2001:cafe:0:1:c000:207::").As16()},
		{"own source over a T2ST with the same TEID", "192.0.2.7",
			[]bgp.MUPRoute{{Endpoint: "172.16.0.254", TEID: 0x100, TEIDLen: 32}},
			netip.MustParseAddr("2001:cafe:0:1:c000:207::").As16()},
		{"own source, two UPFs aggregate the TEID", "172.16.0.9",
			[]bgp.MUPRoute{{Endpoint: "172.16.0.5", TEID: 0, TEIDLen: 0}, {Endpoint: "172.16.0.9", TEID: 0, TEIDLen: 0}},
			netip.MustParseAddr("2001:cafe:0:1:ac10:9::").As16()},
		{"no source, T2ST with another TEID", "",
			[]bgp.MUPRoute{{Endpoint: "172.16.0.254", TEID: 0x9000, TEIDLen: 32}}, plainSrc},
		{"no source, T2ST covering the TEID", "",
			[]bgp.MUPRoute{{Endpoint: "172.16.0.254", TEID: 0x100, TEIDLen: 32}},
			netip.MustParseAddr("2001:cafe:0:1:ac10:fe::").As16()},
		{"IPv6 source falls back to the T2ST", "2001:db8::7",
			[]bgp.MUPRoute{{Endpoint: "172.16.0.254", TEID: 0x100, TEIDLen: 32}},
			netip.MustParseAddr("2001:cafe:0:1:ac10:fe::").As16()},
		{"unspecified source falls back to the T2ST", "0.0.0.0",
			[]bgp.MUPRoute{{Endpoint: "172.16.0.254", TEID: 0x100, TEIDLen: 32}},
			netip.MustParseAddr("2001:cafe:0:1:ac10:fe::").As16()},
		{"loopback source falls back to the T2ST", "127.0.0.1",
			[]bgp.MUPRoute{{Endpoint: "172.16.0.254", TEID: 0x100, TEIDLen: 32}},
			netip.MustParseAddr("2001:cafe:0:1:ac10:fe::").As16()},
		{"link-local source falls back to the T2ST", "169.254.0.7",
			[]bgp.MUPRoute{{Endpoint: "172.16.0.254", TEID: 0x100, TEIDLen: 32}},
			netip.MustParseAddr("2001:cafe:0:1:ac10:fe::").As16()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fh := newFakeHeadend()
			a := newMUPApplierWithGTP4Src(t, fh, rd, "2001:cafe:0:1::/64")
			for _, r := range tc.t2st {
				r.Type, r.RD = bgp.MUPRouteTypeT2ST, rd
				a.Apply(bgp.RouteEvent{Family: bgp.FamilyMUPIPv4, MUP: &r})
			}
			a.Apply(bgp.RouteEvent{Family: bgp.FamilyMUPIPv4, MUP: &bgp.MUPRoute{
				Type: bgp.MUPRouteTypeT1ST, RD: rd, Prefix: uePrefix, Endpoint: gnb,
				TEID: 0x100, TEIDLen: 32, QFI: 9, Source: tc.source, SRv6SID: "fd00:2:2:b::",
			}})
			entry := fh.v4created[uePrefix]
			if entry == nil {
				t.Fatal("downlink not installed")
			}
			if entry.SrcAddr != tc.want {
				t.Errorf("src = %v, want %v", netip.AddrFrom16(entry.SrcAddr), netip.AddrFrom16(tc.want))
			}
		})
	}
}

// A downlink installed with the embedded source keeps the source locator's
// address, so that it is rewritten when the embed goes away while the
// locator is missing: a re-advertisement with another TEID and no Source
// Address must not leave the entry of the old TEID in place.
func TestApplyMUP_T1ST_GTP4EmbedLosesSourceWhileLocatorMissing(t *testing.T) {
	const (
		rd       = "65000:100"
		uePrefix = "10.1.0.1/32"
	)
	fh := newFakeHeadend()
	vm := vrfbgp.NewManager()
	bindMUPGTP4Src(t, vm, "vrf-mup", rd, "2001:cafe:0:1::/64")
	lm := testLocatorManager(t)
	a := NewApplier(fh, lm, vm, &fakeFib{}, "LOC1", 65000, zap.NewNop())
	t1st := func(teid uint32, source string) bgp.RouteEvent {
		return bgp.RouteEvent{Family: bgp.FamilyMUPIPv4, MUP: &bgp.MUPRoute{
			Type: bgp.MUPRouteTypeT1ST, RD: rd, Prefix: uePrefix, Endpoint: "172.16.0.1",
			TEID: teid, TEIDLen: 32, QFI: 9, Source: source, SRv6SID: "fd00:2:2:b::",
		}}
	}
	a.Apply(t1st(0x100, "192.0.2.7"))
	before := fh.v4created[uePrefix]
	if before == nil {
		t.Fatal("downlink not installed")
	}
	if embed := netip.MustParseAddr("2001:cafe:0:1:c000:207::").As16(); before.SrcAddr != embed {
		t.Fatalf("src = %v, want the embed %v", netip.AddrFrom16(before.SrcAddr), netip.AddrFrom16(embed))
	}
	if err := lm.Delete("LOC1", true); err != nil {
		t.Fatalf("delete locator: %v", err)
	}
	a.Apply(t1st(0x200, ""))
	after := fh.v4created[uePrefix]
	if after == nil || after.DstAddr == before.DstAddr {
		t.Fatal("the downlink kept the SID of the old TEID")
	}
	if want := netip.MustParsePrefix("fd00:1:1::/48").Masked().Addr().As16(); after.SrcAddr != want {
		t.Errorf("src = %v, want the locator's %v", netip.AddrFrom16(after.SrcAddr), netip.AddrFrom16(want))
	}
}

// The same holds for a downlink installed with the embed before the source
// locator was registered: the locator seen by a later reconcile that leaves
// the entry as it is, or, if there never was one, the embedded source the
// entry holds, carries the rewrite.
func TestApplyMUP_T1ST_GTP4EmbedInstalledWithoutLocatorLosesSource(t *testing.T) {
	const (
		rd       = "65000:100"
		uePrefix = "10.1.0.1/32"
	)
	locSrc := netip.MustParsePrefix("fd00:1:1::/48").Masked().Addr().As16()
	t1st := func(teid uint32, source string) bgp.RouteEvent {
		return bgp.RouteEvent{Family: bgp.FamilyMUPIPv4, MUP: &bgp.MUPRoute{
			Type: bgp.MUPRouteTypeT1ST, RD: rd, Prefix: uePrefix, Endpoint: "172.16.0.1",
			TEID: teid, TEIDLen: 32, QFI: 9, Source: source, SRv6SID: "fd00:2:2:b::",
		}}
	}
	for _, tc := range []struct {
		name     string
		register bool // register the locator, reconcile, then delete it
	}{
		{"locator seen in between", true},
		{"locator never registered", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fh := newFakeHeadend()
			vm := vrfbgp.NewManager()
			bindMUPGTP4Src(t, vm, "vrf-mup", rd, "2001:cafe:0:1::/64")
			lm := locator.NewManager()
			a := NewApplier(fh, lm, vm, &fakeFib{}, "LOC1", 65000, zap.NewNop())
			a.Apply(t1st(0x100, "192.0.2.7"))
			before := fh.v4created[uePrefix]
			if before == nil {
				t.Fatal("downlink not installed with the embed alone")
			}
			want := before.SrcAddr
			if tc.register {
				loc, _ := testLocatorManager(t).Get("LOC1")
				if err := lm.Add(&loc); err != nil {
					t.Fatalf("add locator: %v", err)
				}
				if err := a.ReconcileTracked(); err != nil {
					t.Fatalf("ReconcileTracked: %v", err)
				}
				if err := lm.Delete("LOC1", true); err != nil {
					t.Fatalf("delete locator: %v", err)
				}
				want = locSrc
			}
			a.Apply(t1st(0x200, ""))
			after := fh.v4created[uePrefix]
			if after == nil || after.DstAddr == before.DstAddr {
				t.Fatal("the downlink kept the SID of the old TEID")
			}
			if after.SrcAddr != want {
				t.Errorf("src = %v, want %v", netip.AddrFrom16(after.SrcAddr), netip.AddrFrom16(want))
			}
		})
	}
}

// The embed honors a non-zero source-prefix: with a /64 prefix the anchor
// occupies bits 64..95 (v4src_position 64 on the peer GW).
func TestApplyMUP_T1ST_GTP4SourceEmbed_Position64(t *testing.T) {
	fh := newFakeHeadend()
	const rd = "65000:100"
	a := newMUPApplierWithGTP4Src(t, fh, rd, "2001:cafe:0:1::/64")
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyMUPIPv4, MUP: &bgp.MUPRoute{
		Type: bgp.MUPRouteTypeT2ST, RD: rd, Endpoint: "172.16.0.254",
		TEID: 0x100, TEIDLen: 32,
	}})
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyMUPIPv4, MUP: &bgp.MUPRoute{
		Type: bgp.MUPRouteTypeT1ST, RD: rd,
		Prefix: "10.1.0.1/32", Endpoint: "172.16.0.1", TEID: 0x100, TEIDLen: 32, QFI: 9,
		SRv6SID: "fd00:2:2:b::",
	}})

	entry := fh.v4created["10.1.0.1/32"]
	if entry == nil {
		t.Fatalf("CreateHeadendV4 not called")
	}
	want := netip.MustParseAddr("2001:cafe:0:1:ac10:fe::").As16()
	if entry.SrcAddr != want {
		t.Errorf("src = %v, want %v",
			netip.AddrFrom16(entry.SrcAddr), netip.AddrFrom16(want))
	}
}

// A GTP6 downlink (IPv6 endpoint) is exempt from the GTP4 source embed even
// when the RD's binding carries a prefix and an anchor exists.
func TestApplyMUP_T1ST_GTP4SourceEmbed_GTP6Exempt(t *testing.T) {
	fh := newFakeHeadend()
	const rd = "65000:100"
	a := newMUPApplierWithGTP4Src(t, fh, rd, "::/0")
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyMUPIPv4, MUP: &bgp.MUPRoute{
		Type: bgp.MUPRouteTypeT2ST, RD: rd, Endpoint: "172.16.0.254",
		TEID: 0x100, TEIDLen: 32,
	}})
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyMUPIPv6, MUP: &bgp.MUPRoute{
		Type: bgp.MUPRouteTypeT1ST, RD: rd,
		Prefix: "2001:db8:a::1/128", Endpoint: "2001:db8:b::1",
		TEID: 0x100, TEIDLen: 32, QFI: 5, SRv6SID: "fd00:6:6:b::",
	}})

	entry := fh.v6created["2001:db8:a::1/128"]
	if entry == nil {
		t.Fatalf("CreateHeadendV6 not called")
	}
	plainSrc := netip.MustParsePrefix("fd00:1:1::/48").Masked().Addr().As16()
	if entry.SrcAddr != plainSrc {
		t.Errorf("GTP6 src = %v, want plain encap source %v",
			netip.AddrFrom16(entry.SrcAddr), netip.AddrFrom16(plainSrc))
	}
}

// The embed is scoped to the RD whose binding carries the prefix: a session
// under a different RD keeps the plain encap source even when its own T2ST
// anchor exists. This pins the per-VRF semantics of mup_gtp4_source_prefix.
func TestApplyMUP_T1ST_GTP4SourceEmbed_RDScoped(t *testing.T) {
	fh := newFakeHeadend()
	a := newMUPApplierWithGTP4Src(t, fh, "65000:100", "::/0")

	const otherRD = "65000:200"
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyMUPIPv4, MUP: &bgp.MUPRoute{
		Type: bgp.MUPRouteTypeT2ST, RD: otherRD, Endpoint: "172.16.0.254",
		TEID: 0x100, TEIDLen: 32,
	}})
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyMUPIPv4, MUP: &bgp.MUPRoute{
		Type: bgp.MUPRouteTypeT1ST, RD: otherRD,
		Prefix: "10.1.0.1/32", Endpoint: "172.16.0.1", TEID: 0x100, TEIDLen: 32, QFI: 9,
		SRv6SID: "fd00:2:2:b::",
	}})

	entry := fh.v4created["10.1.0.1/32"]
	if entry == nil {
		t.Fatalf("CreateHeadendV4 not called")
	}
	plainSrc := netip.MustParsePrefix("fd00:1:1::/48").Masked().Addr().As16()
	if entry.SrcAddr != plainSrc {
		t.Errorf("other-RD src = %v, want plain encap source %v",
			netip.AddrFrom16(entry.SrcAddr), netip.AddrFrom16(plainSrc))
	}
}

// A runtime binding mutation (VrfBgpService) drives ReconcileMUPGTP4SrcForRD:
// a changed prefix re-embeds the installed downlink's outer source, and a
// removed prefix reverts it to the plain encap source — the hook does not
// gate on a prefix being present, unlike the T2ST-driven internal path.
func TestApplyMUP_GTP4SourceEmbed_RuntimeReconcile(t *testing.T) {
	fh := newFakeHeadend()
	const rd = "65000:100"
	vm := vrfbgp.NewManager()
	bindMUPGTP4Src(t, vm, "vrf-mup", rd, "::/0")
	a := NewApplier(fh, testLocatorManager(t), vm, &fakeFib{}, "LOC1", 65000, zap.NewNop())

	a.Apply(bgp.RouteEvent{Family: bgp.FamilyMUPIPv4, MUP: &bgp.MUPRoute{
		Type: bgp.MUPRouteTypeT2ST, RD: rd, Endpoint: "172.16.0.254",
		TEID: 0x100, TEIDLen: 32,
	}})
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyMUPIPv4, MUP: &bgp.MUPRoute{
		Type: bgp.MUPRouteTypeT1ST, RD: rd,
		Prefix: "10.1.0.1/32", Endpoint: "172.16.0.1", TEID: 0x100, TEIDLen: 32, QFI: 9,
		SRv6SID: "fd00:2:2:b::",
	}})
	if got, want := fh.v4created["10.1.0.1/32"].SrcAddr, netip.MustParseAddr("ac10:fe::").As16(); got != want {
		t.Fatalf("src = %v, want embedded %v", netip.AddrFrom16(got), netip.AddrFrom16(want))
	}

	// Re-bind with a different prefix and drive the hook: the install follows.
	bindMUPGTP4Src(t, vm, "vrf-mup", rd, "2001:cafe:0:1::/64")
	a.ReconcileMUPGTP4SrcForRD(rd)
	if got, want := fh.v4created["10.1.0.1/32"].SrcAddr, netip.MustParseAddr("2001:cafe:0:1:ac10:fe::").As16(); got != want {
		t.Fatalf("src after prefix change = %v, want %v", netip.AddrFrom16(got), netip.AddrFrom16(want))
	}

	// Re-bind without a prefix and drive the hook: the install reverts.
	if err := vm.Bind(vrfbgp.Binding{VRFName: "vrf-mup", RD: rd}); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	a.ReconcileMUPGTP4SrcForRD(rd)
	plainSrc := netip.MustParsePrefix("fd00:1:1::/48").Masked().Addr().As16()
	if got := fh.v4created["10.1.0.1/32"].SrcAddr; got != plainSrc {
		t.Errorf("src after prefix removal = %v, want plain encap source %v",
			netip.AddrFrom16(got), netip.AddrFrom16(plainSrc))
	}
}

// A T2ST whose RTs match a VRF binding installs its F-TEID entry under that
// VRF's vrf_id, and the binding-mutation reconcile re-keys it when the
// resolved VRF changes (here: unbind drops the match, so the session falls
// back to the global VRF, id 0). The route carries its own SID so resolution
// does not depend on a DSD.
func TestApplyMUP_T2ST_UplinkInstanceScoping(t *testing.T) {
	fh := newFakeHeadend()
	vm := vrfbgp.NewManager()
	if err := vm.Bind(vrfbgp.Binding{
		VRFName: "vrf-a",
		Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyMUPIPv4: {RouteTargets: []vrfbgp.RouteTarget{{RT: "100:1", Direction: vrfbgp.DirectionImport}}},
		},
	}); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	// Bind Ensures the VRF object, which allocates a non-zero vrf_id (0 is the
	// global VRF). The T2ST's F-TEID entry keys under that id.
	inst, ok := vm.VRF().IDForName("vrf-a")
	if !ok || inst == vrf.GlobalVRFID {
		t.Fatalf("VRF vrf-a got id %d (ok=%v), want a non-global id", inst, ok)
	}
	a := NewApplier(fh, testLocatorManager(t), vm, &fakeFib{}, "LOC1", 65000, zap.NewNop())

	const (
		endpoint = "192.0.2.100"
		direct   = "fd00:3:3:c::"
		teid     = uint32(0x100)
	)
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyMUPIPv4, MUP: &bgp.MUPRoute{
		Type: bgp.MUPRouteTypeT2ST, RD: "65000:100", RTs: []string{"100:1"},
		Endpoint: endpoint, TEID: teid, TEIDLen: 32, SRv6SID: direct,
	}})

	if _, ok := fh.mupUplink[mupUplinkKey{inst, endpoint, teid, 32}]; !ok {
		t.Fatalf("uplink entry not keyed under vrf_id %d; mupUplink=%v", inst, fh.mupUplink)
	}

	// Unbind drops the RT match; the reconcile re-keys the session back to the
	// global VRF (id 0), since no binding now claims the route.
	if err := vm.Unbind("vrf-a"); err != nil {
		t.Fatalf("Unbind: %v", err)
	}
	a.ReconcileMUPUplinkInstances()
	if _, ok := fh.mupUplink[mupUplinkKey{inst, endpoint, teid, 32}]; ok {
		t.Errorf("old vrf_id key still installed after re-key; mupUplink=%v", fh.mupUplink)
	}
	if _, ok := fh.mupUplink[mupUplinkKey{vrf.GlobalVRFID, endpoint, teid, 32}]; !ok {
		t.Errorf("session not re-keyed to the global VRF; mupUplink=%v", fh.mupUplink)
	}
	// The re-key must move only the F-TEID entry: deleting the shared gate —
	// even transiently — would let GTP-U pass unprocessed.
	for _, p := range fh.v4deleted {
		if p == endpoint+"/32" {
			t.Errorf("re-key deleted the endpoint gate; v4deleted=%v", fh.v4deleted)
		}
	}
}

// Downlink argument offset derived from the interwork SID's SID Structure.

// sidSt is a SID Structure with the given block, node, function and
// argument lengths.
func sidSt(lbl, lnl, fl, al uint8) bgp.SIDStructure {
	return bgp.SIDStructure{LocatorBlockLen: lbl, LocatorNodeLen: lnl, FunctionLen: fl, ArgumentLen: al}
}

// mupArgsSession is one downlink session for the args-offset tests: a GTP4
// (IPv4 gNB) or GTP6 (IPv6 gNB) T1ST and the ISD prefix that covers its gNB.
type mupArgsSession struct {
	ue, gnb, isdPrefix string
}

var (
	mupArgsGTP4 = mupArgsSession{ue: "10.1.0.1/32", gnb: "172.16.0.1", isdPrefix: "172.16.0.0/24"}
	mupArgsGTP6 = mupArgsSession{ue: "2001:db8:a::1/128", gnb: "2001:db8:b::1", isdPrefix: "2001:db8:b::/64"}
)

const (
	mupArgsRD   = "65100:1"
	mupArgsBase = "fd00:a:0:100::" // 48-bit locator, function byte 01, zero argument
	mupArgsTEID = uint32(0x100)
	mupArgsQFI  = uint8(9)

	behaviorGTP4E = 0x0048 // End.M.GTP4.E
	behaviorGTP6E = 0x0047 // End.M.GTP6.E
	behaviorDT4   = 0x0013 // End.DT4
)

func (s mupArgsSession) t1st(ownSID string) bgp.RouteEvent {
	ev := mupT1ST(mupArgsRD, s.ue, s.gnb, mupArgsTEID, mupArgsQFI, ownSID)
	if netip.MustParseAddr(s.gnb).Is6() {
		ev.Family = bgp.FamilyMUPIPv6
	}
	return ev
}

func (s mupArgsSession) isd(st bgp.SIDStructure, behavior uint16) bgp.RouteEvent {
	ev := mupISD(mupArgsRD, s.isdPrefix, mupArgsBase, st)
	ev.MUP.EndpointBehavior = behavior
	if netip.MustParsePrefix(s.isdPrefix).Addr().Is6() {
		ev.Family = bgp.FamilyMUPIPv6
	}
	return ev
}

// downlink returns the headend installed for the session's UE prefix.
func (s mupArgsSession) downlink(fh *fakeHeadend) (*bpf.HeadendEntry, bool) {
	if netip.MustParsePrefix(s.ue).Addr().Is6() {
		e, ok := fh.v6created[s.ue]
		return e, ok
	}
	e, ok := fh.v4created[s.ue]
	return e, ok
}

// assertArgsAt checks that the session's downlink carries its arguments at
// byte off of the base SID: the gNB IPv4 (GTP4 only), the QFI byte and the
// TEID, with the base bytes before off kept.
func (s mupArgsSession) assertArgsAt(t *testing.T, fh *fakeHeadend, off int) {
	t.Helper()
	entry, ok := s.downlink(fh)
	if !ok {
		t.Fatalf("no downlink installed for %s, want arguments at byte %d", s.ue, off)
	}
	da := entry.DstAddr
	sid := netip.AddrFrom16(da)
	want := netip.MustParseAddr(mupArgsBase).As16()
	for i := 0; i < off; i++ {
		if da[i] != want[i] {
			t.Fatalf("SID %s: byte %d = 0x%02x, want base 0x%02x (arguments not at byte %d)", sid, i, da[i], want[i], off)
		}
	}
	i := off
	if gnb := netip.MustParseAddr(s.gnb); gnb.Is4() {
		if got := netip.AddrFrom4([4]byte(da[i : i+4])); got != gnb {
			t.Fatalf("SID %s: gNB at byte %d = %s, want %s", sid, i, got, gnb)
		}
		i += 4
	}
	if got := da[i] >> 2; got != mupArgsQFI {
		t.Errorf("SID %s: QFI at byte %d = %d, want %d", sid, i, got, mupArgsQFI)
	}
	if got := binary.BigEndian.Uint32(da[i+1 : i+5]); got != mupArgsTEID {
		t.Errorf("SID %s: TEID at byte %d = 0x%x, want 0x%x", sid, i+1, got, mupArgsTEID)
	}
}

func (s mupArgsSession) assertNoDownlink(t *testing.T, fh *fakeHeadend) {
	t.Helper()
	if e, ok := s.downlink(fh); ok {
		t.Fatalf("downlink installed for %s with SID %s, want none", s.ue, netip.AddrFrom16(e.DstAddr))
	}
}

// The downlink arguments go where the ISD's SID Structure puts them (the
// end of block+node+function); an ISD without a structure keeps offset 7.
// A structure that cannot carry the session's argument area, or an endpoint
// behavior of the other family, installs nothing.
func TestApplyMUP_T1ST_ArgsOffsetFromISDStructure(t *testing.T) {
	cases := []struct {
		name     string
		s        mupArgsSession
		st       bgp.SIDStructure
		behavior uint16
		want     int // byte offset of the arguments; -1: no downlink
	}{
		{"gtp4 32/16/8/72", mupArgsGTP4, sidSt(32, 16, 8, 72), behaviorGTP4E, 7},
		{"gtp4 32/16/8/0 argument length not signalled", mupArgsGTP4, sidSt(32, 16, 8, 0), behaviorGTP4E, 7},
		{"gtp4 no structure", mupArgsGTP4, bgp.SIDStructure{}, 0, 7},
		{"gtp4 32/8/8/72", mupArgsGTP4, sidSt(32, 8, 8, 72), behaviorGTP4E, 6},
		{"gtp4 behavior not signalled", mupArgsGTP4, sidSt(32, 16, 8, 72), 0, 7},
		{"gtp4 behavior Opaque", mupArgsGTP4, sidSt(32, 16, 8, 72), 0xFFFF, 7},
		{"gtp4 32/16/16/64 arguments past byte 7", mupArgsGTP4, sidSt(32, 16, 16, 64), behaviorGTP4E, -1},
		{"gtp4 32/16/12/68 function not byte aligned", mupArgsGTP4, sidSt(32, 16, 12, 68), behaviorGTP4E, -1},
		{"gtp4 32/16/8/64 argument shorter than 72 bits", mupArgsGTP4, sidSt(32, 16, 8, 64), behaviorGTP4E, -1},
		{"gtp4 32/24/0/72 no function", mupArgsGTP4, sidSt(32, 24, 0, 72), behaviorGTP4E, -1},
		{"gtp4 transposition", mupArgsGTP4, bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 8, ArgumentLen: 72, TranspositionLen: 8, TranspositionOffset: 48}, behaviorGTP4E, -1},
		{"gtp4 behavior End.M.GTP6.E", mupArgsGTP4, sidSt(32, 16, 8, 72), behaviorGTP6E, -1},
		{"gtp4 behavior End.DT4", mupArgsGTP4, sidSt(32, 16, 8, 72), behaviorDT4, -1},
		{"gtp6 32/16/16/64", mupArgsGTP6, sidSt(32, 16, 16, 64), behaviorGTP6E, 8},
		{"gtp6 32/16/8/40", mupArgsGTP6, sidSt(32, 16, 8, 40), behaviorGTP6E, 7},
		{"gtp6 no structure", mupArgsGTP6, bgp.SIDStructure{}, 0, 7},
		{"gtp6 32/16/8/32 argument shorter than 40 bits", mupArgsGTP6, sidSt(32, 16, 8, 32), behaviorGTP6E, -1},
		{"gtp6 32/64/8/24 arguments past byte 11", mupArgsGTP6, sidSt(32, 64, 8, 24), behaviorGTP6E, -1},
		{"gtp6 behavior End.M.GTP4.E", mupArgsGTP6, sidSt(32, 16, 16, 64), behaviorGTP4E, -1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fh := newFakeHeadend()
			a := newMUPApplier(t, fh)
			a.Apply(tc.s.isd(tc.st, tc.behavior))
			a.Apply(tc.s.t1st(""))
			if tc.want < 0 {
				tc.s.assertNoDownlink(t, fh)
				return
			}
			tc.s.assertArgsAt(t, fh, tc.want)
		})
	}
}

// A re-advertised ISD that changes only its SID Structure re-composes the
// installed downlink at the new offset; one that changes to a structure or
// behavior the session cannot use removes the downlink, and an ISD event
// that does not change the outcome leaves the data plane alone.
func TestApplyMUP_T1ST_ISDStructureChange(t *testing.T) {
	s := mupArgsGTP4

	t.Run("structure only re-composes", func(t *testing.T) {
		fh := newFakeHeadend()
		a := newMUPApplier(t, fh)
		a.Apply(s.isd(sidSt(32, 8, 8, 72), behaviorGTP4E))
		a.Apply(s.t1st(""))
		s.assertArgsAt(t, fh, 6)
		a.Apply(s.isd(sidSt(32, 16, 8, 72), behaviorGTP4E)) // same key, same SID
		s.assertArgsAt(t, fh, 7)
	})

	t.Run("valid to invalid removes the downlink", func(t *testing.T) {
		fh := newFakeHeadend()
		a := newMUPApplier(t, fh)
		a.Apply(s.isd(sidSt(32, 16, 8, 72), behaviorGTP4E))
		a.Apply(s.t1st(""))
		s.assertArgsAt(t, fh, 7)

		a.Apply(s.isd(sidSt(32, 16, 16, 64), behaviorGTP4E)) // GTP4 arguments cannot start at byte 8
		s.assertNoDownlink(t, fh)
		if len(fh.v4deleted) != 1 || fh.v4deleted[0] != s.ue {
			t.Fatalf("deleted = %v, want [%s]", fh.v4deleted, s.ue)
		}

		// An unrelated ISD re-reconciles the session: nothing more to delete.
		a.Apply(mupISD("65100:2", "198.51.100.0/24", "fd00:b:0:100::", bgp.SIDStructure{}))
		if len(fh.v4deleted) != 1 {
			t.Errorf("deleted = %v after an unrelated ISD, want one delete", fh.v4deleted)
		}

		a.Apply(s.isd(sidSt(32, 16, 8, 72), behaviorGTP4E)) // valid again
		s.assertArgsAt(t, fh, 7)
	})

	t.Run("behavior change to the other family removes the downlink", func(t *testing.T) {
		fh := newFakeHeadend()
		a := newMUPApplier(t, fh)
		a.Apply(s.isd(sidSt(32, 16, 8, 72), behaviorGTP4E))
		a.Apply(s.t1st(""))
		s.assertArgsAt(t, fh, 7)
		a.Apply(s.isd(sidSt(32, 16, 8, 72), behaviorGTP6E))
		s.assertNoDownlink(t, fh)
	})

	t.Run("rejected longest match is not bypassed", func(t *testing.T) {
		// A rejected /24 ISD does not let a covering /16 ISD or the
		// session's own SID install a downlink in its place.
		fh := newFakeHeadend()
		a := newMUPApplier(t, fh)
		a.Apply(mupISD(mupArgsRD, "172.16.0.0/16", mupArgsBase, sidSt(32, 16, 8, 72)))
		a.Apply(s.isd(sidSt(32, 16, 16, 64), behaviorGTP4E))
		a.Apply(s.t1st(mupArgsBase))
		s.assertNoDownlink(t, fh)
	})
}

// The ISD's derived offset and its source are logged once per ISD
// advertisement, and a rejection once per advertisement too: the sweeps that
// later ISD and T1ST events run do not repeat either.
func TestApplyMUP_ISDArgsOffsetLog(t *testing.T) {
	const (
		offsetMsg = "MUP ISD downlink args offset"
		rejectMsg = "MUP ISD SID cannot carry the downlink arguments; sessions it resolves are not installed"
	)
	s := mupArgsGTP4
	core, logs := observer.New(zap.InfoLevel)
	fh := newFakeHeadend()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.New(core))

	a.Apply(s.isd(sidSt(32, 16, 8, 72), behaviorGTP4E))
	a.Apply(s.t1st(""))
	a.Apply(mupT1ST(mupArgsRD, "10.1.0.2/32", s.gnb, 0x200, 9, ""))
	offsets := logs.FilterMessage(offsetMsg).All()
	if len(offsets) != 1 {
		t.Fatalf("got %d offset log lines, want 1", len(offsets))
	}
	if f := offsets[0].ContextMap(); f["args_offset"] != uint8(7) || f["source"] != "SID structure 32/16/8/72" {
		t.Errorf("offset log fields = %v, want args_offset 7 from SID structure 32/16/8/72", f)
	}

	a.Apply(mupISD("65100:2", "198.51.100.0/24", "fd00:b:0:100::", bgp.SIDStructure{}))
	offsets = logs.FilterMessage(offsetMsg).All()
	if len(offsets) != 2 || offsets[1].ContextMap()["source"] != "no SID structure, default 7" {
		t.Errorf("offset log lines = %v, want a second one for the structureless ISD", offsets)
	}

	a.Apply(s.isd(sidSt(32, 16, 16, 64), behaviorGTP4E))
	a.Apply(mupISD("65100:3", "198.51.101.0/24", "fd00:c:0:100::", bgp.SIDStructure{}))
	a.Apply(mupT1ST(mupArgsRD, "10.1.0.3/32", s.gnb, 0x300, 9, ""))
	a.Apply(s.t1st(""))
	if n := logs.FilterMessage(rejectMsg).Len(); n != 1 {
		t.Errorf("got %d rejection log lines, want 1 for the one rejected advertisement", n)
	}
}

// Without an ISD, a T1ST that carries its own SID composes onto it at the
// offset its own SID Structure gives; a covering ISD takes precedence, and an
// own SID whose structure is rejected installs nothing (and removes a
// downlink an earlier advertisement installed).
func TestApplyMUP_T1ST_OwnSIDArgsOffset(t *testing.T) {
	s := mupArgsGTP4
	own := func(st bgp.SIDStructure, behavior uint16) bgp.RouteEvent {
		ev := s.t1st(mupArgsBase)
		ev.MUP.SIDStructure, ev.MUP.EndpointBehavior = st, behavior
		return ev
	}

	t.Run("own structure", func(t *testing.T) {
		fh := newFakeHeadend()
		a := newMUPApplier(t, fh)
		a.Apply(own(sidSt(32, 8, 8, 72), behaviorGTP4E))
		s.assertArgsAt(t, fh, 6)
	})

	t.Run("own SID without structure", func(t *testing.T) {
		fh := newFakeHeadend()
		a := newMUPApplier(t, fh)
		a.Apply(own(bgp.SIDStructure{}, 0))
		s.assertArgsAt(t, fh, 7)
	})

	t.Run("ISD takes precedence", func(t *testing.T) {
		fh := newFakeHeadend()
		a := newMUPApplier(t, fh)
		a.Apply(s.isd(bgp.SIDStructure{}, 0))
		a.Apply(own(sidSt(32, 8, 8, 72), behaviorGTP4E))
		s.assertArgsAt(t, fh, 7)
	})

	t.Run("rejected own structure removes the downlink", func(t *testing.T) {
		fh := newFakeHeadend()
		a := newMUPApplier(t, fh)
		a.Apply(own(sidSt(32, 16, 8, 72), behaviorGTP4E))
		s.assertArgsAt(t, fh, 7)
		a.Apply(own(sidSt(32, 16, 16, 64), behaviorGTP4E))
		s.assertNoDownlink(t, fh)
	})

	t.Run("own behavior of the other family", func(t *testing.T) {
		fh := newFakeHeadend()
		a := newMUPApplier(t, fh)
		a.Apply(own(sidSt(32, 16, 8, 72), behaviorGTP6E))
		s.assertNoDownlink(t, fh)
	})
}

// draft-mpmz-bess-mup-safi: a T1ST whose TEID is 0 is malformed and handled
// as treat-as-withdraw. It installs no session, and an advertisement of the
// UE prefix in that form removes the session an earlier one installed.
func TestApplyMUP_T1ST_ZeroTEIDIsTreatedAsWithdraw(t *testing.T) {
	const (
		rd   = "65100:1"
		ue   = "10.1.0.1/32"
		ue2  = "10.1.0.2/32"
		gnb  = "172.16.0.1"
		isdP = "172.16.0.0/24"
		isid = "fd00:a:0:1::"
	)
	fh := newFakeHeadend()
	a := newMUPApplier(t, fh)
	a.Apply(mupISD(rd, isdP, isid, bgp.SIDStructure{}))

	a.Apply(mupT1ST(rd, ue2, gnb, 0, 9, ""))
	if _, ok := fh.v4created[ue2]; ok {
		t.Error("a T1ST with TEID 0 installed a downlink")
	}

	a.Apply(mupT1ST(rd, ue, gnb, 0x100, 9, ""))
	if _, ok := fh.v4created[ue]; !ok {
		t.Fatal("downlink not installed")
	}
	a.Apply(mupT1ST(rd, ue, gnb, 0, 9, ""))
	if len(fh.v4deleted) != 1 || fh.v4deleted[0] != ue {
		t.Errorf("a TEID 0 re-advertisement left the session; deleted=%v", fh.v4deleted)
	}
	if n := len(a.mupT1ST); n != 0 {
		t.Errorf("%d sessions tracked, want none", n)
	}
}

// A TEID 0 re-advertisement whose RT no binding imports still removes the
// session: the import filter would otherwise turn it into a withdraw for
// TEID 0, which the superseded-withdraw check ignores.
func TestApplyMUP_T1ST_ZeroTEIDWithUnimportedRTRemovesSession(t *testing.T) {
	const (
		rd   = "65100:1"
		ue   = "10.1.0.1/32"
		gnb  = "172.16.0.1"
		isdP = "172.16.0.0/24"
		isid = "fd00:a:0:1::"
	)
	fh := newFakeHeadend()
	vm := vrfbgp.NewManager()
	if err := vm.Bind(vrfbgp.Binding{
		VRFName: "vrf-mup",
		Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyMUPIPv4: {RouteTargets: []vrfbgp.RouteTarget{
				{RT: testRTInterwork, Direction: vrfbgp.DirectionImport},
			}},
		},
	}); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	a := NewApplier(fh, testLocatorManager(t), vm, &fakeFib{}, "LOC1", 65000, zap.NewNop())
	a.Apply(mupISD(rd, isdP, isid, bgp.SIDStructure{}))
	a.Apply(mupT1ST(rd, ue, gnb, 0x100, 9, ""))
	if len(a.mupT1ST) != 1 {
		t.Fatalf("session not tracked: %v", a.mupT1ST)
	}
	zero := mupT1ST(rd, ue, gnb, 0, 9, "")
	zero.MUP.RTs = []string{testRTDirect}
	a.Apply(zero)
	if n := len(a.mupT1ST); n != 0 {
		t.Errorf("%d sessions tracked after a TEID 0 re-advertisement, want none", n)
	}
}

// An ISD refused for its transposition keeps blocking a shorter ISD: the
// sessions of its prefix must not move to the shorter one's gateway.
func TestApplyMUP_TransposedISDBlocksShorterISD(t *testing.T) {
	const (
		rd  = "65100:1"
		ue  = "10.1.0.1/32"
		gnb = "172.16.0.1"
	)
	fh := newFakeHeadend()
	a := newMUPApplier(t, fh)
	a.Apply(mupISD(rd, "172.16.0.0/16", "fd00:b:0:1::", bgp.SIDStructure{}))
	transposed := bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 8, ArgumentLen: 72, TranspositionLen: 8, TranspositionOffset: 48}
	a.Apply(mupISD(rd, "172.16.0.0/24", "fd00:a::", transposed))
	a.Apply(mupT1ST(rd, ue, gnb, 0x100, 9, ""))
	if h, ok := fh.v4created[ue]; ok {
		t.Errorf("downlink installed toward the shorter ISD: %+v", h)
	}
}

// A T1ST's NLRI key is {RD, prefix}, so an advertisement the applier does not
// install (no VRF imports it, or its TEID is 0) replaces what the same path
// advertised before, whatever TEID that had. Another path (a different peer or
// path ID) did not send the session's route, so it leaves it, whatever its TEID.
func TestApplyMUP_T1ST_RefusedReadvertisementReplacesOwnSessionOnly(t *testing.T) {
	const (
		rd  = "65100:1"
		ue  = "10.1.0.1/32"
		gnb = "172.16.0.1"
	)
	peer1 := bgp.PathSource{Peer: netip.MustParseAddr("2001:db8::1")}
	peer2 := bgp.PathSource{Peer: netip.MustParseAddr("2001:db8::2")}
	peer1Path2 := bgp.PathSource{Peer: peer1.Peer, PathID: 2}
	for _, tc := range []struct {
		name string
		teid uint32
		rt   string
		from bgp.PathSource
		want int
	}{
		{"unimported with a new TEID, same path", 0x200, testRTDirect, peer1, 0},
		{"unimported with a new TEID, other peer", 0x200, testRTDirect, peer2, 1},
		{"unimported with a new TEID, other path ID", 0x200, testRTDirect, peer1Path2, 1},
		{"unimported with the same TEID, other peer", 0x100, testRTDirect, peer2, 1},
		{"TEID 0, same path", 0, testRTInterwork, peer1, 0},
		{"TEID 0, other peer", 0, testRTInterwork, peer2, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fh := newFakeHeadend()
			vm := vrfbgp.NewManager()
			if err := vm.Bind(vrfbgp.Binding{
				VRFName: "vrf-mup",
				Families: map[bgp.Family]vrfbgp.FamilyPolicy{
					bgp.FamilyMUPIPv4: {RouteTargets: []vrfbgp.RouteTarget{
						{RT: testRTInterwork, Direction: vrfbgp.DirectionImport},
					}},
				},
			}); err != nil {
				t.Fatalf("Bind: %v", err)
			}
			a := NewApplier(fh, testLocatorManager(t), vm, &fakeFib{}, "LOC1", 65000, zap.NewNop())
			a.Apply(mupISD(rd, "172.16.0.0/24", "fd00:a:0:1::", bgp.SIDStructure{}))
			first := mupT1ST(rd, ue, gnb, 0x100, 9, "")
			first.Source = peer1
			a.Apply(first)
			if len(a.mupT1ST) != 1 {
				t.Fatalf("session not tracked: %v", a.mupT1ST)
			}
			next := mupT1ST(rd, ue, gnb, tc.teid, 9, "")
			next.Source = tc.from
			next.MUP.RTs = []string{tc.rt}
			a.Apply(next)
			if n := len(a.mupT1ST); n != tc.want {
				t.Errorf("%d sessions tracked, want %d", n, tc.want)
			}
		})
	}
}

// A T2ST whose endpoint is the unspecified address names no UPF: it is not
// an uplink the data plane can key (so no write is tried and retried) and not
// an anchor for the GTP4 source embed, which would otherwise embed 0.0.0.0
// ahead of a real endpoint.
func TestApplyMUP_T2ST_UnspecifiedEndpointIgnored(t *testing.T) {
	const rd = "65000:100"
	for _, ep := range []string{"0.0.0.0", "::"} {
		t.Run(ep, func(t *testing.T) {
			fh := newFakeHeadend()
			a := newMUPApplierWithGTP4Src(t, fh, rd, "::/0")
			retries := 0
			a.SetTrackedRetry(func() { retries++ })
			a.Apply(bgp.RouteEvent{Family: bgp.FamilyMUPIPv4, MUP: &bgp.MUPRoute{
				Type: bgp.MUPRouteTypeT2ST, RD: rd, Endpoint: ep, TEID: 0x100, TEIDLen: 24,
				SRv6SID: "fd00:3:3:c::",
			}})
			a.Apply(bgp.RouteEvent{Family: bgp.FamilyMUPIPv4, MUP: &bgp.MUPRoute{
				Type: bgp.MUPRouteTypeT1ST, RD: rd, Prefix: "10.1.0.1/32", Endpoint: "172.16.0.1",
				TEID: 0x100, TEIDLen: 32, QFI: 9, SRv6SID: "fd00:2:2:b::",
			}})
			if len(a.mupT2ST) != 0 {
				t.Errorf("T2ST with endpoint %s tracked", ep)
			}
			if retries != 0 {
				t.Errorf("a retry was asked for %d times", retries)
			}
			entry := fh.v4created["10.1.0.1/32"]
			if entry == nil {
				t.Fatal("downlink not installed")
			}
			if want := netip.MustParsePrefix("fd00:1:1::/48").Masked().Addr().As16(); entry.SrcAddr != want {
				t.Errorf("src = %v, want the locator's %v", netip.AddrFrom16(entry.SrcAddr), netip.AddrFrom16(want))
			}
		})
	}
}

// A T1ST whose gNB endpoint is the unspecified address or does not parse
// names no gNB: it installs no downlink, and as a re-advertisement it
// removes the downlink of the earlier T1ST it replaces on the same path.
func TestApplyMUP_T1ST_UnusableEndpointReplacesSession(t *testing.T) {
	const (
		rd = "65100:1"
		ue = "10.1.0.1/32"
	)
	peer := bgp.PathSource{Peer: netip.MustParseAddr("2001:db8::1")}
	for _, ep := range []string{"0.0.0.0", "::", "not-an-address"} {
		t.Run(ep, func(t *testing.T) {
			fh := newFakeHeadend()
			a := newMUPApplier(t, fh)
			a.Apply(mupISD(rd, "0.0.0.0/0", "fd00:a:0:1::", bgp.SIDStructure{}))
			fresh := mupT1ST(rd, "10.1.0.2/32", ep, 0x100, 9, "fd00:2:2:b::")
			a.Apply(fresh)
			if fh.v4created["10.1.0.2/32"] != nil {
				t.Errorf("downlink installed toward gNB %s", ep)
			}
			first := mupT1ST(rd, ue, "172.16.0.1", 0x100, 9, "")
			first.Source = peer
			a.Apply(first)
			if fh.v4created[ue] == nil {
				t.Fatal("downlink not installed")
			}
			next := mupT1ST(rd, ue, ep, 0x200, 9, "")
			next.Source = peer
			a.Apply(next)
			if fh.v4created[ue] != nil || len(a.mupT1ST) != 0 {
				t.Errorf("the replaced downlink stayed (sessions %d)", len(a.mupT1ST))
			}
		})
	}
}
