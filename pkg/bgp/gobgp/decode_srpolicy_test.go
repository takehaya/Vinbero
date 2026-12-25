package gobgp

import (
	"errors"
	"net/netip"
	"slices"
	"testing"

	"github.com/osrg/gobgp/v4/pkg/apiutil"
	gobgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// srPolicyPath builds a received IPv6 SR Policy path with the given
// distinguisher/color/endpoint and SR Policy tunnel sub-TLVs.
func srPolicyPath(t *testing.T, dist, color uint32, endpoint string, subTLVs ...gobgppkt.TunnelEncapSubTLVInterface) *apiutil.Path {
	t.Helper()
	ep := netip.MustParseAddr(endpoint)
	nlri, err := gobgppkt.NewSRPolicy(gobgppkt.RF_SR_POLICY_IPv6, gobgppkt.SRPolicyIPv6NLRILen, dist, color, ep.AsSlice())
	if err != nil {
		t.Fatalf("NewSRPolicy: %v", err)
	}
	var attrs []gobgppkt.PathAttributeInterface
	if len(subTLVs) > 0 {
		attrs = []gobgppkt.PathAttributeInterface{
			&gobgppkt.PathAttributeTunnelEncap{
				Value: []*gobgppkt.TunnelEncapTLV{{
					Type:  gobgppkt.TUNNEL_TYPE_SR_POLICY,
					Value: subTLVs,
				}},
			},
		}
	}
	return &apiutil.Path{Family: gobgppkt.RF_SR_POLICY_IPv6, Nlri: nlri, Attrs: attrs}
}

func typeB(t *testing.T, sid string) *gobgppkt.SegmentTypeB {
	t.Helper()
	return &gobgppkt.SegmentTypeB{SID: netip.MustParseAddr(sid).AsSlice()}
}

func TestDecodeSRPolicy(t *testing.T) {
	p := srPolicyPath(t, 1, 100, "2001:db8::2",
		gobgppkt.NewTunnelEncapSubTLVSRPreference(0, 200),
		&gobgppkt.TunnelEncapSubTLVSRSegmentList{
			Segments: []gobgppkt.TunnelEncapSubTLVInterface{
				typeB(t, "fd00:200:0:1::"),
				typeB(t, "fd00:200:0:2::"),
			},
		},
	)
	got := decodeSRPolicy(p)
	if got == nil {
		t.Fatal("decodeSRPolicy returned nil")
	}
	if got.Color != 100 || got.Endpoint != netip.MustParseAddr("2001:db8::2") {
		t.Errorf("key = {%d, %s}, want {100, 2001:db8::2}", got.Color, got.Endpoint)
	}
	if len(got.Candidates) != 1 {
		t.Fatalf("candidates = %d, want 1", len(got.Candidates))
	}
	cp := got.Candidates[0]
	if cp.Origin != bgp.OriginBGP || cp.Distinguisher != 1 || cp.Preference != 200 {
		t.Errorf("candidate meta = {%s, %d, %d}, want {bgp, 1, 200}", cp.Origin, cp.Distinguisher, cp.Preference)
	}
	want := []netip.Addr{netip.MustParseAddr("fd00:200:0:1::"), netip.MustParseAddr("fd00:200:0:2::")}
	if len(cp.SegmentList) != len(want) {
		t.Fatalf("segments = %v, want %v", cp.SegmentList, want)
	}
	for i := range want {
		if cp.SegmentList[i] != want[i] {
			t.Errorf("segment[%d] = %s, want %s", i, cp.SegmentList[i], want[i])
		}
	}
}

// Absent Preference sub-TLV -> RFC default of 100.
func TestDecodeSRPolicy_DefaultPreference(t *testing.T) {
	p := srPolicyPath(t, 7, 50, "2001:db8::9",
		&gobgppkt.TunnelEncapSubTLVSRSegmentList{
			Segments: []gobgppkt.TunnelEncapSubTLVInterface{typeB(t, "fd00:300::")},
		},
	)
	got := decodeSRPolicy(p)
	if got == nil || len(got.Candidates) != 1 {
		t.Fatalf("decodeSRPolicy = %+v", got)
	}
	if got.Candidates[0].Preference != bgp.SRPolicyDefaultPreference {
		t.Errorf("preference = %d, want %d", got.Candidates[0].Preference, bgp.SRPolicyDefaultPreference)
	}
}

// A segment Vinbero cannot use as an SRv6 SID makes its whole Segment List
// invalid (RFC 9256 Section 5.1). Dropping only that segment would install
// <P1, PE> for <P1, X, PE>, steering off the path the sender asked for.
func TestDecodeSRPolicy_UnusableSegmentInvalidatesItsList(t *testing.T) {
	typeA := &gobgppkt.SegmentTypeA{Label: 16000}
	p := srPolicyPath(t, 1, 100, "2001:db8::2",
		&gobgppkt.TunnelEncapSubTLVSRSegmentList{
			Segments: []gobgppkt.TunnelEncapSubTLVInterface{
				typeB(t, "fd00:200:0:1::"),
				typeA,
				typeB(t, "fd00:200:0:9::"),
			},
		},
	)
	cp := decodeSRPolicy(p).Candidates[0]
	if len(cp.SegmentList) != 0 || len(cp.SegmentLists) != 0 {
		t.Fatalf("segments = %v, lists = %v, want none: the list is invalid", cp.SegmentList, cp.SegmentLists)
	}
	want := []bgp.InvalidSegmentList{{Index: 1, Reason: "segment 2 is of Type A, an SR-MPLS label, which an SRv6 headend cannot carry"}}
	if !slices.Equal(cp.InvalidSegmentLists, want) {
		t.Errorf("invalid lists = %v, want %v", cp.InvalidSegmentLists, want)
	}
}

// unknownSegment stands for a segment type the decoder does not know, here
// Type I (14).
type unknownSegment struct{ gobgppkt.SegmentTypeA }

func (u *unknownSegment) Serialize() ([]byte, error) { return []byte{14, 0}, nil }

// The candidate path goes on with its other lists, the first valid one
// leading; each refused list is recorded by its position with why.
func TestDecodeSRPolicy_InvalidListsAreRefusedAndTheRestKept(t *testing.T) {
	mixed := segList(t, 0, "fd00:1::1", "fd00:1::2")
	mixed.Segments = slices.Insert(mixed.Segments, 1, gobgppkt.TunnelEncapSubTLVInterface(&gobgppkt.SegmentTypeA{Label: 16001}))
	unknown := segList(t, 0, "fd00:3::1")
	unknown.Segments = append(unknown.Segments, &unknownSegment{})
	p := srPolicyPath(t, 1, 100, "2001:db8::2",
		mixed,
		segListExplicitWeight(t, 0, "fd00:4::1"),
		segList(t, 2, "fd00:2::1", "fd00:2::2"),
		unknown,
		&gobgppkt.TunnelEncapSubTLVSRSegmentList{},
	)
	cp := decodeSRPolicy(p).Candidates[0]
	if len(cp.SegmentLists) != 1 || cp.SegmentLists[0].Weight != 2 {
		t.Fatalf("lists = %v, want only the third, of weight 2", cp.SegmentLists)
	}
	if !slices.Equal(cp.SegmentList, []netip.Addr{netip.MustParseAddr("fd00:2::1"), netip.MustParseAddr("fd00:2::2")}) {
		t.Errorf("SegmentList = %v, want the valid list", cp.SegmentList)
	}
	want := []bgp.InvalidSegmentList{
		{Index: 1, Reason: "segment 2 is of Type A, an SR-MPLS label, which an SRv6 headend cannot carry"},
		{Index: 2, Reason: "its weight is 0"},
		{Index: 4, Reason: "segment 2 is of segment type 14, which names no SRv6 SID Vinbero can use"},
		{Index: 5, Reason: "it carries no segment"},
	}
	if !slices.Equal(cp.InvalidSegmentLists, want) {
		t.Errorf("invalid lists =\n%v\nwant\n%v", cp.InvalidSegmentLists, want)
	}
}

// A list of Type B segments only is used as before and refuses nothing.
func TestDecodeSRPolicy_TypeBListsRefuseNothing(t *testing.T) {
	cp := decodeSRPolicy(srPolicyPath(t, 1, 100, "2001:db8::2",
		segList(t, 0, "fd00:1::1", "fd00:1::2"))).Candidates[0]
	if len(cp.InvalidSegmentLists) != 0 || len(cp.SegmentList) != 2 {
		t.Errorf("candidate = %+v, want the list used and nothing refused", cp)
	}
}

// A path without the SR Policy tunnel, or with a tunnel of no Segment List,
// is recorded as invalid as a whole (Index 0). A withdrawal is not judged.
func TestDecodeSRPolicy_NoTunnelIsRecorded(t *testing.T) {
	cp := decodeSRPolicy(srPolicyPath(t, 1, 100, "2001:db8::2")).Candidates[0]
	if len(cp.InvalidSegmentLists) != 1 || cp.InvalidSegmentLists[0].Index != 0 {
		t.Errorf("invalid lists = %v, want one entry for the path", cp.InvalidSegmentLists)
	}
	cp = decodeSRPolicy(srPolicyPath(t, 1, 100, "2001:db8::2", gobgppkt.NewTunnelEncapSubTLVSRPreference(0, 200))).Candidates[0]
	want := []bgp.InvalidSegmentList{{Reason: "the SR Policy tunnel carries no Segment List"}}
	if !slices.Equal(cp.InvalidSegmentLists, want) {
		t.Errorf("invalid lists = %v, want %v", cp.InvalidSegmentLists, want)
	}
	w := srPolicyPath(t, 1, 100, "2001:db8::2")
	w.Withdrawal = true
	if got := decodeSRPolicy(w).Candidates[0].InvalidSegmentLists; got != nil {
		t.Errorf("withdrawal invalid lists = %v, want none", got)
	}
}

// typeJ is a Type J segment as RFC 9831 Section 2.8 puts it on the wire with
// its SRv6 SID: an IPv6 link-local adjacency (interface IDs and node
// addresses of both ends) and the SID, 58 octets of value.
type typeJ struct {
	gobgppkt.TunnelEncapSubTLV
	sid netip.Addr
}

func (j *typeJ) Serialize() ([]byte, error) {
	v := make([]byte, 58)
	v[0] = 0x20 // S-flag: the SRv6 SID is present
	copy(v[6:22], netip.MustParseAddr("fe80::1").AsSlice())
	copy(v[26:42], netip.MustParseAddr("fe80::2").AsSlice())
	copy(v[42:58], j.sid.AsSlice())
	return append([]byte{byte(gobgppkt.TypeJ), byte(len(v))}, v...), nil
}
func (j *typeJ) DecodeFromBytes([]byte) error { return errors.New("not decoded") }
func (j *typeJ) Len() int                     { return 60 }
func (j *typeJ) String() string               { return "Type J" }
func (j *typeJ) MarshalJSON() ([]byte, error) { return []byte(`"Type J"`), nil }

// GoBGP does not decode segments of Type C to K. With RFC 7606 error
// handling, which GoBGP turns on for every neighbor by default (TreatAsWithdraw
// in SetDefaultNeighborConfigValues; Vinbero leaves it so), it discards
// the Tunnel Encapsulation attribute that carries one and keeps the session
// and the NLRI. The path then reaches Vinbero without a tunnel and its
// candidate is invalid, never installed with the Type J segment left out.
// The segment here is a well-formed Type J with its SRv6 SID; should GoBGP
// start handing such segments over, this test fails and decodeSegment has to
// learn them.
func TestDecodeSRPolicy_TypeJOnTheWireLeavesTheCandidateInvalid(t *testing.T) {
	p, err := encodeSRPolicyPath(bgp.SRPolicy{
		Color:            100,
		Endpoint:         netip.MustParseAddr("2001:db8::2"),
		AdvertiseNextHop: netip.MustParseAddr("2001:db8::1"),
		Candidates: []bgp.CandidatePath{{
			Origin: bgp.OriginLocal, Distinguisher: 1,
			SegmentList: []netip.Addr{netip.MustParseAddr("fd00:1::1"), netip.MustParseAddr("fd00:1::2")},
		}},
	})
	if err != nil {
		t.Fatalf("encodeSRPolicyPath: %v", err)
	}
	// Put the Type J between the two Type B segments of the UPDATE Vinbero
	// itself sends for the policy (ORIGIN, NO_ADVERTISE, Tunnel
	// Encapsulation, MP_REACH_NLRI).
	tlvs, _ := findSRPolicyTunnel(p.Attrs)
	var list *gobgppkt.TunnelEncapSubTLVSRSegmentList
	for _, tlv := range tlvs {
		if l, ok := tlv.(*gobgppkt.TunnelEncapSubTLVSRSegmentList); ok {
			list = l
		}
	}
	if list == nil || len(list.Segments) != 2 {
		t.Fatalf("encoded tunnel = %v, want one list of two segments", tlvs)
	}
	list.Segments = slices.Insert(list.Segments, 1, gobgppkt.TunnelEncapSubTLVInterface(&typeJ{sid: netip.MustParseAddr("fd00:5::e")}))
	raw, err := gobgppkt.NewBGPUpdateMessage(nil, p.Attrs, nil).Serialize()
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}
	msg, err := gobgppkt.ParseBGPMessage(raw)
	var me *gobgppkt.MessageError
	if !errors.As(err, &me) || me.ErrorHandling != gobgppkt.ERROR_HANDLING_ATTRIBUTE_DISCARD {
		t.Fatalf("parse error = %v, want an attribute discard", err)
	}
	upd := msg.Body.(*gobgppkt.BGPUpdate)
	var nlri gobgppkt.NLRI
	for _, a := range upd.PathAttributes {
		if mp, ok := a.(*gobgppkt.PathAttributeMpReachNLRI); ok && len(mp.Value) == 1 {
			nlri = mp.Value[0].NLRI
		}
	}
	if nlri == nil {
		t.Fatalf("parsed UPDATE kept no SR Policy NLRI: %v", upd.PathAttributes)
	}
	got := &apiutil.Path{Family: gobgppkt.RF_SR_POLICY_IPv6, Nlri: nlri, Attrs: upd.PathAttributes}
	pol := decodeSRPolicy(got)
	if pol == nil || pol.Color != 100 || pol.Endpoint != netip.MustParseAddr("2001:db8::2") {
		t.Fatalf("decodeSRPolicy = %+v, want the policy of color 100 to 2001:db8::2", pol)
	}
	cp := pol.Candidates[0]
	if len(cp.SegmentList) != 0 || len(cp.SegmentLists) != 0 {
		t.Errorf("segments = %v, want none", cp.SegmentList)
	}
	if len(cp.InvalidSegmentLists) != 1 || cp.InvalidSegmentLists[0].Index != 0 {
		t.Errorf("invalid lists = %v, want the missing tunnel", cp.InvalidSegmentLists)
	}
}

// A non-IPv6 (IPv4) transport SID makes the whole segment list unusable: the
// candidate must end up with empty segments so it is ineligible rather than
// installed with a wrong path.
func TestDecodeSRPolicy_RejectsNonIPv6SID(t *testing.T) {
	p := srPolicyPath(t, 1, 100, "2001:db8::2",
		&gobgppkt.TunnelEncapSubTLVSRSegmentList{
			Segments: []gobgppkt.TunnelEncapSubTLVInterface{
				typeB(t, "fd00:200:0:1::"),
				typeB(t, "10.0.0.1"), // IPv4 SID -> invalidates the list
			},
		},
	)
	got := decodeSRPolicy(p)
	if got == nil || len(got.Candidates) != 1 {
		t.Fatalf("decodeSRPolicy = %+v", got)
	}
	if segs := got.Candidates[0].SegmentList; len(segs) != 0 {
		t.Errorf("segments = %v, want empty (ineligible candidate)", segs)
	}
}

// The single-list view is the FIRST list, not an arbitrary one: it is what
// gets programmed today, so which list it names is observable. The other
// lists are no longer discarded (see the weighted tests below) -- this pins
// only which one leads.
func TestDecodeSRPolicy_FirstSegmentListLeads(t *testing.T) {
	p := srPolicyPath(t, 1, 100, "2001:db8::2",
		&gobgppkt.TunnelEncapSubTLVSRSegmentList{
			Segments: []gobgppkt.TunnelEncapSubTLVInterface{typeB(t, "fd00:200:0:1::")},
		},
		&gobgppkt.TunnelEncapSubTLVSRSegmentList{
			Segments: []gobgppkt.TunnelEncapSubTLVInterface{typeB(t, "fd00:200:0:99::")},
		},
	)
	got := decodeSRPolicy(p)
	if got == nil || len(got.Candidates) != 1 {
		t.Fatalf("decodeSRPolicy = %+v", got)
	}
	segs := got.Candidates[0].SegmentList
	if len(segs) != 1 || segs[0] != netip.MustParseAddr("fd00:200:0:1::") {
		t.Errorf("segments = %v, want the first list [fd00:200:0:1::]", segs)
	}
	if n := len(got.Candidates[0].SegmentLists); n != 2 {
		t.Errorf("decoded %d lists, want both retained", n)
	}
}

// A non-SR-Policy NLRI yields nil so the caller skips it.
func TestDecodeSRPolicy_NotSRPolicyNLRI(t *testing.T) {
	nlri, err := gobgppkt.NewIPAddrPrefix(netip.MustParsePrefix("10.0.0.0/24"))
	if err != nil {
		t.Fatalf("NewIPAddrPrefix: %v", err)
	}
	p := &apiutil.Path{Family: gobgppkt.RF_SR_POLICY_IPv6, Nlri: nlri}
	if got := decodeSRPolicy(p); got != nil {
		t.Errorf("decodeSRPolicy(non-SR-Policy NLRI) = %+v, want nil", got)
	}
}

// An IPv4 endpoint on the IPv6 SR Policy family is rejected: it could
// never match the always-IPv6 VPN next hop, so the policy must not decode.
// GoBGP's constructor and decoder refuse such an NLRI, so the test shortens
// the endpoint of a valid one.
func TestDecodeSRPolicy_RejectsIPv4Endpoint(t *testing.T) {
	nlri, err := gobgppkt.NewSRPolicy(gobgppkt.RF_SR_POLICY_IPv6, gobgppkt.SRPolicyIPv6NLRILen, 1, 100, netip.MustParseAddr("2001:db8::2").AsSlice())
	if err != nil {
		t.Fatalf("NewSRPolicy: %v", err)
	}
	nlri.Endpoint = []byte{10, 0, 0, 1}
	p := &apiutil.Path{Family: gobgppkt.RF_SR_POLICY_IPv6, Nlri: nlri}
	if got := decodeSRPolicy(p); got != nil {
		t.Errorf("decodeSRPolicy(IPv4 endpoint) = %+v, want nil", got)
	}
}

// A withdrawal carries the NLRI key but no attributes: the candidate
// comes back with the default preference and no segments, enough for the
// applier to remove it by {color, endpoint, distinguisher}.
func TestDecodeSRPolicy_Withdraw(t *testing.T) {
	p := srPolicyPath(t, 3, 100, "2001:db8::2") // no sub-TLVs
	got := decodeSRPolicy(p)
	if got == nil || len(got.Candidates) != 1 {
		t.Fatalf("decodeSRPolicy = %+v", got)
	}
	if got.Candidates[0].Distinguisher != 3 || len(got.Candidates[0].SegmentList) != 0 {
		t.Errorf("withdraw candidate = %+v, want dist 3 and no segments", got.Candidates[0])
	}
}

// segList builds a Segment List sub-TLV. weight 0 means "no Weight sub-TLV
// at all"; use segListExplicitWeight to emit one carrying a given value,
// including 0, which is a different thing on the wire.
func segList(t *testing.T, weight uint32, sids ...string) *gobgppkt.TunnelEncapSubTLVSRSegmentList {
	t.Helper()
	sl := &gobgppkt.TunnelEncapSubTLVSRSegmentList{}
	for _, sid := range sids {
		sl.Segments = append(sl.Segments, typeB(t, sid))
	}
	if weight != 0 {
		sl.Weight = &gobgppkt.SegmentListWeight{Weight: weight}
	}
	return sl
}

func segListExplicitWeight(t *testing.T, weight uint32, sids ...string) *gobgppkt.TunnelEncapSubTLVSRSegmentList {
	t.Helper()
	sl := segList(t, 0, sids...)
	sl.Weight = &gobgppkt.SegmentListWeight{Weight: weight}
	return sl
}

// A candidate path may carry several Segment Lists, which together form a
// weighted ECMP set (RFC 9256 2.2). The decoder used to keep only the first
// and discard the rest.
func TestDecodeSRPolicy_MultipleWeightedSegmentLists(t *testing.T) {
	p := srPolicyPath(t, 1, 100, "2001:db8::2",
		segList(t, 1, "fd00:1::1"),
		segList(t, 3, "fd00:2::1", "fd00:2::2"),
	)
	got := decodeSRPolicy(p)
	if got == nil {
		t.Fatal("decodeSRPolicy returned nil")
	}
	cp := got.Candidates[0]
	if len(cp.SegmentLists) != 2 {
		t.Fatalf("decoded %d lists, want 2", len(cp.SegmentLists))
	}
	if cp.SegmentLists[0].Weight != 1 || cp.SegmentLists[1].Weight != 3 {
		t.Errorf("weights = %d,%d want 1,3",
			cp.SegmentLists[0].Weight, cp.SegmentLists[1].Weight)
	}
	if len(cp.SegmentLists[1].Segments) != 2 {
		t.Errorf("second list segments = %v", cp.SegmentLists[1].Segments)
	}
	// The single-list view stays the first list, which is what is programmed
	// until the data plane selects over the set.
	if len(cp.SegmentList) != 1 || cp.SegmentList[0].String() != "fd00:1::1" {
		t.Errorf("SegmentList = %v, want the first list", cp.SegmentList)
	}
}

// RFC 9256 leaves an absent Weight sub-TLV to the implementation. Reading it
// as zero would retire the list from the ECMP set, which is the opposite of
// what every deployment means by omitting it.
func TestDecodeSRPolicy_AbsentWeightIsAnEqualShare(t *testing.T) {
	p := srPolicyPath(t, 1, 100, "2001:db8::2",
		segList(t, 0, "fd00:1::1"),
		segList(t, 0, "fd00:2::1"),
	)
	cp := decodeSRPolicy(p).Candidates[0]
	if len(cp.SegmentLists) != 2 {
		t.Fatalf("decoded %d lists, want 2", len(cp.SegmentLists))
	}
	for i, l := range cp.SegmentLists {
		if l.Weight != bgp.SRPolicyDefaultWeight {
			t.Errorf("list %d weight = %d, want the default %d",
				i, l.Weight, bgp.SRPolicyDefaultWeight)
		}
	}
}

// One bad list must not take the usable ones with it: they are independent
// statements about how to reach the same endpoint.
func TestDecodeSRPolicy_MalformedListDropsOnlyItself(t *testing.T) {
	bad := &gobgppkt.TunnelEncapSubTLVSRSegmentList{
		Segments: []gobgppkt.TunnelEncapSubTLVInterface{
			// An IPv4 SID cannot be an SRv6 transport SID.
			&gobgppkt.SegmentTypeB{SID: netip.MustParseAddr("10.0.0.1").AsSlice()},
		},
	}
	p := srPolicyPath(t, 1, 100, "2001:db8::2", bad, segList(t, 2, "fd00:2::1"))
	cp := decodeSRPolicy(p).Candidates[0]
	if len(cp.SegmentLists) != 1 {
		t.Fatalf("decoded %d lists, want only the usable one", len(cp.SegmentLists))
	}
	if cp.SegmentLists[0].Weight != 2 {
		t.Errorf("surviving list weight = %d, want 2", cp.SegmentLists[0].Weight)
	}
	if len(cp.SegmentList) != 1 {
		t.Errorf("SegmentList = %v, want the surviving list", cp.SegmentList)
	}
}

// With every list unusable the candidate must still come out ineligible,
// which is the behaviour the single-list decoder had.
func TestDecodeSRPolicy_AllListsUnusableLeavesNoSegments(t *testing.T) {
	bad := &gobgppkt.TunnelEncapSubTLVSRSegmentList{
		Segments: []gobgppkt.TunnelEncapSubTLVInterface{
			&gobgppkt.SegmentTypeB{SID: netip.MustParseAddr("10.0.0.1").AsSlice()},
		},
	}
	cp := decodeSRPolicy(srPolicyPath(t, 1, 100, "2001:db8::2", bad)).Candidates[0]
	if len(cp.SegmentLists) != 0 || len(cp.SegmentList) != 0 {
		t.Errorf("expected no usable segments, got lists=%v single=%v",
			cp.SegmentLists, cp.SegmentList)
	}
}

// A list naming no usable segment carries no path. Treating it as an
// empty-but-valid list would install a policy that encapsulates to nothing.
func TestDecodeSRPolicy_EmptyListIsNotUsable(t *testing.T) {
	empty := &gobgppkt.TunnelEncapSubTLVSRSegmentList{}
	cp := decodeSRPolicy(srPolicyPath(t, 1, 100, "2001:db8::2", empty, segList(t, 1, "fd00:2::1"))).Candidates[0]
	if len(cp.SegmentLists) != 1 {
		t.Fatalf("decoded %d lists, want only the non-empty one", len(cp.SegmentLists))
	}
}

// RFC 9256 declares a segment list invalid when "its weight is 0", which is
// the advertiser withdrawing that list from the ECMP set. It is NOT the same
// as omitting the Weight sub-TLV, where the default of 1 applies. Reading an
// explicit 0 as the default would put a list the sender disabled back into
// service -- and if it came first, that is the list actually programmed.
func TestDecodeSRPolicy_ExplicitZeroWeightInvalidatesTheList(t *testing.T) {
	t.Run("zero-weight list is dropped", func(t *testing.T) {
		p := srPolicyPath(t, 1, 100, "2001:db8::2",
			segListExplicitWeight(t, 0, "fd00:1::1"),
			segList(t, 2, "fd00:2::1"),
		)
		cp := decodeSRPolicy(p).Candidates[0]
		if len(cp.SegmentLists) != 1 {
			t.Fatalf("decoded %d lists, want only the non-zero-weight one", len(cp.SegmentLists))
		}
		if cp.SegmentLists[0].Weight != 2 {
			t.Errorf("surviving weight = %d, want 2", cp.SegmentLists[0].Weight)
		}
		// The disabled list came first, so this is what would have been
		// programmed had the zero been read as a default.
		if len(cp.SegmentList) != 1 || cp.SegmentList[0].String() != "fd00:2::1" {
			t.Errorf("SegmentList = %v, want the enabled list", cp.SegmentList)
		}
	})

	t.Run("an absent sub-TLV still means an equal share", func(t *testing.T) {
		cp := decodeSRPolicy(srPolicyPath(t, 1, 100, "2001:db8::2",
			segList(t, 0, "fd00:1::1"))).Candidates[0]
		if len(cp.SegmentLists) != 1 {
			t.Fatalf("decoded %d lists, want the list kept", len(cp.SegmentLists))
		}
		if cp.SegmentLists[0].Weight != bgp.SRPolicyDefaultWeight {
			t.Errorf("weight = %d, want the default %d",
				cp.SegmentLists[0].Weight, bgp.SRPolicyDefaultWeight)
		}
	})

	t.Run("every list disabled leaves the candidate ineligible", func(t *testing.T) {
		cp := decodeSRPolicy(srPolicyPath(t, 1, 100, "2001:db8::2",
			segListExplicitWeight(t, 0, "fd00:1::1"))).Candidates[0]
		if len(cp.SegmentLists) != 0 || len(cp.SegmentList) != 0 {
			t.Errorf("expected no usable segments, got lists=%v single=%v",
				cp.SegmentLists, cp.SegmentList)
		}
	})
}

// The originator is what RFC 9830 Section 2.1 has BGP supply: the origin AS,
// and the address of the Route Origin community, the ORIGINATOR_ID or the
// peer's Router ID, in that order.
func TestDecodeSRPolicy_Originator(t *testing.T) {
	community := func(sub gobgppkt.ExtendedCommunityAttrSubType, addr string, transitive bool) gobgppkt.ExtendedCommunityInterface {
		t.Helper()
		c, err := gobgppkt.NewIPv4AddressSpecificExtended(sub, netip.MustParseAddr(addr), 1, transitive)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	communities := func(cs ...gobgppkt.ExtendedCommunityInterface) gobgppkt.PathAttributeInterface {
		return gobgppkt.NewPathAttributeExtendedCommunities(cs)
	}
	originatorID, err := gobgppkt.NewPathAttributeOriginatorId(netip.MustParseAddr("192.0.2.2"))
	if err != nil {
		t.Fatal(err)
	}
	asPath := func(segments ...gobgppkt.AsPathParamInterface) gobgppkt.PathAttributeInterface {
		return gobgppkt.NewPathAttributeAsPath(segments)
	}
	seq := gobgppkt.NewAs4PathParam(gobgppkt.BGP_ASPATH_ATTR_TYPE_SEQ, []uint32{65010, 4200000001})
	set := gobgppkt.NewAs4PathParam(gobgppkt.BGP_ASPATH_ATTR_TYPE_SET, []uint32{65030, 65020, 65040})
	confed := gobgppkt.NewAs4PathParam(gobgppkt.BGP_ASPATH_ATTR_TYPE_CONFED_SEQ, []uint32{64600})

	for _, tc := range []struct {
		name  string
		attrs []gobgppkt.PathAttributeInterface
		want  bgp.Originator
	}{
		{"peer alone", nil, bgp.Originator{ASN: 65001, Node: netip.MustParseAddr("192.0.2.1")}},
		{"empty AS_PATH", []gobgppkt.PathAttributeInterface{asPath()},
			bgp.Originator{ASN: 65001, Node: netip.MustParseAddr("192.0.2.1")}},
		{"AS_PATH", []gobgppkt.PathAttributeInterface{asPath(seq)},
			bgp.Originator{ASN: 4200000001, Node: netip.MustParseAddr("192.0.2.1")}},
		{"confederation segment only", []gobgppkt.PathAttributeInterface{asPath(confed)},
			bgp.Originator{ASN: 65001, Node: netip.MustParseAddr("192.0.2.1")}},
		{"confederation segment ahead of the AS_PATH", []gobgppkt.PathAttributeInterface{asPath(confed, seq)},
			bgp.Originator{ASN: 4200000001, Node: netip.MustParseAddr("192.0.2.1")}},
		{"AS_SET at the end of the AS_PATH", []gobgppkt.PathAttributeInterface{asPath(seq, set)},
			bgp.Originator{ASN: 65020, Node: netip.MustParseAddr("192.0.2.1")}},
		{"several Route Origins", []gobgppkt.PathAttributeInterface{communities(
			community(gobgppkt.EC_SUBTYPE_ROUTE_ORIGIN, "192.0.2.5", true),
			community(gobgppkt.EC_SUBTYPE_ROUTE_ORIGIN, "192.0.2.4", true),
			community(gobgppkt.EC_SUBTYPE_ROUTE_ORIGIN, "192.0.2.6", true))},
			bgp.Originator{ASN: 65001, Node: netip.MustParseAddr("192.0.2.4")}},
		{"ORIGINATOR_ID", []gobgppkt.PathAttributeInterface{originatorID},
			bgp.Originator{ASN: 65001, Node: netip.MustParseAddr("192.0.2.2")}},
		{"Route Origin over ORIGINATOR_ID", []gobgppkt.PathAttributeInterface{
			originatorID,
			communities(
				community(gobgppkt.EC_SUBTYPE_ROUTE_TARGET, "192.0.2.8", true),
				community(gobgppkt.EC_SUBTYPE_ROUTE_ORIGIN, "192.0.2.3", true)),
		}, bgp.Originator{ASN: 65001, Node: netip.MustParseAddr("192.0.2.3")}},
		{"Route Origin ahead of ORIGINATOR_ID", []gobgppkt.PathAttributeInterface{
			communities(community(gobgppkt.EC_SUBTYPE_ROUTE_ORIGIN, "192.0.2.3", true)),
			originatorID,
		}, bgp.Originator{ASN: 65001, Node: netip.MustParseAddr("192.0.2.3")}},
		{"communities that name no origin address", []gobgppkt.PathAttributeInterface{
			communities(
				community(gobgppkt.EC_SUBTYPE_ROUTE_TARGET, "192.0.2.8", true),
				community(gobgppkt.EC_SUBTYPE_ROUTE_ORIGIN, "192.0.2.9", false),
				gobgppkt.NewTwoOctetAsSpecificExtended(gobgppkt.EC_SUBTYPE_ROUTE_ORIGIN, 65001, 7, true)),
			originatorID,
		}, bgp.Originator{ASN: 65001, Node: netip.MustParseAddr("192.0.2.2")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := srPolicyPath(t, 1, 100, "2001:db8::2", segList(t, 1, "fd00:1::"))
			p.PeerASN, p.PeerID = 65001, netip.MustParseAddr("192.0.2.1")
			p.Attrs = append(p.Attrs, tc.attrs...)
			if got := decodeSRPolicy(p).Candidates[0].Originator; got != tc.want {
				t.Errorf("originator = %+v, want %+v", got, tc.want)
			}
		})
	}
}

// The route targets a received SR Policy names its headends by are its
// transitive IPv4-address-specific Route Targets; one of another format or a
// non-transitive one cannot name a BGP Identifier. NO_ADVERTISE is read too.
// A candidate is for this headend when its route targets name the speaker's
// BGP Identifier or it has none (RFC 9830 Section 4.2.2).
func TestDecodeSRPolicy_RouteTargetsAndNoAdvertise(t *testing.T) {
	ip4 := func(sub gobgppkt.ExtendedCommunityAttrSubType, addr string, transitive bool) gobgppkt.ExtendedCommunityInterface {
		t.Helper()
		c, err := gobgppkt.NewIPv4AddressSpecificExtended(sub, netip.MustParseAddr(addr), 7, transitive)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	p := srPolicyPath(t, 1, 100, "2001:db8::2", segList(t, 1, "fd00::1"))
	p.Attrs = append(p.Attrs,
		gobgppkt.NewPathAttributeExtendedCommunities([]gobgppkt.ExtendedCommunityInterface{
			ip4(gobgppkt.EC_SUBTYPE_ROUTE_TARGET, "192.0.2.12", true),
			ip4(gobgppkt.EC_SUBTYPE_ROUTE_TARGET, "192.0.2.11", true),
			ip4(gobgppkt.EC_SUBTYPE_ROUTE_TARGET, "192.0.2.13", false),
			ip4(gobgppkt.EC_SUBTYPE_ROUTE_ORIGIN, "192.0.2.14", true),
			gobgppkt.NewTwoOctetAsSpecificExtended(gobgppkt.EC_SUBTYPE_ROUTE_TARGET, 65000, 100, true),
		}),
		gobgppkt.NewPathAttributeCommunities([]uint32{0xfde80001, uint32(gobgppkt.COMMUNITY_NO_ADVERTISE)}),
	)
	got := decodeSRPolicy(p)
	if got == nil || len(got.Candidates) != 1 {
		t.Fatalf("decodeSRPolicy = %+v", got)
	}
	cp := got.Candidates[0]
	want := []netip.Addr{netip.MustParseAddr("192.0.2.11"), netip.MustParseAddr("192.0.2.12")}
	if !slices.Equal(cp.RouteTargets, want) || !cp.NoAdvertise {
		t.Errorf("route targets %v, NO_ADVERTISE %v; want %v and true", cp.RouteTargets, cp.NoAdvertise, want)
	}

	for _, tc := range []struct {
		id    string
		other bool
	}{{"192.0.2.12", false}, {"192.0.2.13", true}, {"192.0.2.14", true}} {
		pol := *got
		pol.Candidates = slices.Clone(got.Candidates)
		markSRPolicyHeadend(&pol, netip.MustParseAddr(tc.id))
		if pol.Candidates[0].NotForThisHeadend != tc.other {
			t.Errorf("speaker %s: NotForThisHeadend = %v, want %v", tc.id, pol.Candidates[0].NotForThisHeadend, tc.other)
		}
	}

	bare := decodeSRPolicy(srPolicyPath(t, 1, 100, "2001:db8::2", segList(t, 1, "fd00::1")))
	markSRPolicyHeadend(bare, netip.MustParseAddr("192.0.2.12"))
	if c := bare.Candidates[0]; c.RouteTargets != nil || c.NoAdvertise || c.NotForThisHeadend {
		t.Errorf("without route targets or NO_ADVERTISE: %+v, want usable here", c)
	}
}

// A Route Target of another format than IPv4 address (in the Extended
// Communities or the IPv6 Address Specific Extended Community attribute)
// names no BGP
// Identifier, but a path that carries one has route targets, so it is not
// for this headend unless an IPv4-address one names it (RFC 9830 Section
// 4.2.2). A non-transitive community of the same sub-type is no Route
// Target.
func TestDecodeSRPolicy_OtherFormatRouteTargetIsNotForThisHeadend(t *testing.T) {
	id := netip.MustParseAddr("192.0.2.12")
	nonTransitive, err := gobgppkt.NewIPv4AddressSpecificExtended(gobgppkt.EC_SUBTYPE_ROUTE_TARGET, id, 0, false)
	if err != nil {
		t.Fatal(err)
	}
	ip6RT, err := gobgppkt.NewIPv6AddressSpecificExtended(gobgppkt.EC_SUBTYPE_ROUTE_TARGET, netip.MustParseAddr("2001:db8::12"), 0, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		ec    gobgppkt.ExtendedCommunityInterface
		other bool
	}{
		{"two-octet AS", gobgppkt.NewTwoOctetAsSpecificExtended(gobgppkt.EC_SUBTYPE_ROUTE_TARGET, 65000, 100, true), true},
		{"four-octet AS", gobgppkt.NewFourOctetAsSpecificExtended(gobgppkt.EC_SUBTYPE_ROUTE_TARGET, 4200000001, 100, true), true},
		{"non-transitive IPv4 address", nonTransitive, false},
		{"IPv6 address", ip6RT, true},
	} {
		p := srPolicyPath(t, 1, 100, "2001:db8::2", segList(t, 1, "fd00::1"))
		ecs := gobgppkt.PathAttributeInterface(gobgppkt.NewPathAttributeExtendedCommunities([]gobgppkt.ExtendedCommunityInterface{tc.ec}))
		if tc.ec == ip6RT {
			ecs = gobgppkt.NewPathAttributeIP6ExtendedCommunities([]gobgppkt.ExtendedCommunityInterface{tc.ec})
		}
		p.Attrs = append(p.Attrs, ecs,
			gobgppkt.NewPathAttributeCommunities([]uint32{uint32(gobgppkt.COMMUNITY_NO_ADVERTISE)}),
		)
		got := decodeSRPolicy(p)
		markSRPolicyHeadend(got, id)
		c := got.Candidates[0]
		if c.OtherRouteTargets != tc.other || c.NotForThisHeadend != tc.other || c.RouteTargets != nil {
			t.Errorf("%s: OtherRouteTargets=%v NotForThisHeadend=%v RouteTargets=%v, want %v %v none",
				tc.name, c.OtherRouteTargets, c.NotForThisHeadend, c.RouteTargets, tc.other, tc.other)
		}
	}
}
