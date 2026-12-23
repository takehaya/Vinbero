package apply

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

func replaceHop32(csid uint32) (netip.Addr, bgp.SRPolicySegmentMeta) {
	var raw [16]byte
	copy(raw[:6], []byte{0xfd, 0x00, 0xaa, 0xbb, 0xcc, 0xdd})
	binary.BigEndian.PutUint32(raw[6:10], csid)
	return netip.AddrFrom16(raw), bgp.SRPolicySegmentMeta{
		EndpointBehavior: bgp.BehaviorEndReplaceCSID,
		Structure:        bgp.SIDStructure{LocatorBlockLen: 48, LocatorNodeLen: 16, FunctionLen: 16, ArgumentLen: 48},
	}
}

func makeReplaceCandidate(dist, pref uint32, csids ...uint32) bgp.CandidatePath {
	segs := make([]netip.Addr, len(csids))
	meta := make([]bgp.SRPolicySegmentMeta, len(csids))
	for i, c := range csids {
		segs[i], meta[i] = replaceHop32(c)
	}
	return bgp.CandidatePath{
		Origin:        bgp.OriginBGP,
		Distinguisher: dist,
		Preference:    pref,
		SegmentList:   segs,
		SegmentMeta:   meta,
	}
}

func packedContainer32(p0, p1, p2, p3 uint32) netip.Addr {
	var raw [16]byte
	binary.BigEndian.PutUint32(raw[0:4], p0)
	binary.BigEndian.PutUint32(raw[4:8], p1)
	binary.BigEndian.PutUint32(raw[8:12], p2)
	binary.BigEndian.PutUint32(raw[12:16], p3)
	return netip.AddrFrom16(raw)
}

func TestSRPolicyReplaceCSID_PackAndInstall(t *testing.T) {
	t.Run("1-hop REPLACE-C-SID packs with :: terminator", func(t *testing.T) {
		tbl, fm := newTestTable()
		c := makeReplaceCandidate(1, 100, 0x11110001)
		tbl.apply(policy(100, "2001:db8::2", c), testSource, false)

		id := tbl.idOf(100, netip.MustParseAddr("2001:db8::2"))
		want := []netip.Addr{c.SegmentList[0], netip.IPv6Unspecified()}
		if got := fm.current[id]; !slices.Equal(got, want) {
			t.Fatalf("installed = %v, want %v", got, want)
		}
	})

	t.Run("5-hop REPLACE-C-SID packs [H0, C0, ::]", func(t *testing.T) {
		tbl, fm := newTestTable()
		c := makeReplaceCandidate(1, 100, 0x11110001, 0x11110002, 0x11110003, 0x11110004, 0x11110005)
		tbl.apply(policy(100, "2001:db8::2", c), testSource, false)

		id := tbl.idOf(100, netip.MustParseAddr("2001:db8::2"))
		want := []netip.Addr{
			c.SegmentList[0],
			packedContainer32(0x11110005, 0x11110004, 0x11110003, 0x11110002),
			netip.IPv6Unspecified(),
		}
		if got := fm.current[id]; !slices.Equal(got, want) {
			t.Fatalf("installed = %v, want %v", got, want)
		}
	})

	t.Run("12-hop REPLACE-C-SID compresses below MaxSegments and installs", func(t *testing.T) {
		tbl, fm := newTestTable()
		csids := make([]uint32, 12)
		for i := range csids {
			csids[i] = 0x20000001 + uint32(i)
		}
		c := makeReplaceCandidate(1, 100, csids...)
		tbl.apply(policy(100, "2001:db8::2", c), testSource, false)

		id := tbl.idOf(100, netip.MustParseAddr("2001:db8::2"))
		// 12 hops => H0 + ceil(11/4)=3 containers = 4 segments (<= 9).
		if got := fm.current[id]; len(got) != 4 {
			t.Fatalf("len(installed) = %d, want 4: %v", len(got), got)
		}
	})

	t.Run("malformed REPLACE-C-SID candidate is ineligible so valid lower-pref wins", func(t *testing.T) {
		tbl, fm := newTestTable()
		// Zero C-SID in high-preference candidate -> fails PackSegments -> ineligible.
		bad := makeReplaceCandidate(1, 200, 0x0)
		good := makeReplaceCandidate(2, 100, 0x33330001, 0x33330002)
		tbl.apply(policy(100, "2001:db8::2", bad), testSource, false)
		tbl.apply(policy(100, "2001:db8::2", good), testSource, false)

		id := tbl.idOf(100, netip.MustParseAddr("2001:db8::2"))
		want := []netip.Addr{
			good.SegmentList[0],
			packedContainer32(0, 0, 0, 0x33330002),
		}
		if got := fm.current[id]; !slices.Equal(got, want) {
			t.Fatalf("installed = %v, want %v", got, want)
		}
	})
}

func TestSRPolicyReplaceCSID_ProberDoesNotSliceContainers(t *testing.T) {
	endpoint := netip.MustParseAddr("fd00::2")
	cases := []struct {
		name      string
		csids     []uint32
		wantProbe func(segs []netip.Addr) []netip.Addr
	}{
		{
			name:  "1-hop REPLACE probes endpoint directly",
			csids: []uint32{0x11110001},
			wantProbe: func([]netip.Addr) []netip.Addr {
				return nil
			},
		},
		{
			name:  "2-hop REPLACE probes via [H0, ::]",
			csids: []uint32{0x11110001, 0x11110002},
			wantProbe: func(segs []netip.Addr) []netip.Addr {
				return []netip.Addr{segs[0], netip.IPv6Unspecified()}
			},
		},
		{
			name:  "3-hop REPLACE probes via [H0, C(H1)]",
			csids: []uint32{0x11110001, 0x11110002, 0x11110003},
			wantProbe: func(segs []netip.Addr) []netip.Addr {
				return []netip.Addr{segs[0], packedContainer32(0, 0, 0, 0x11110002)}
			},
		},
		{
			name:  "6-hop REPLACE probes via [H0, C(H1..H4), ::]",
			csids: []uint32{0x11110001, 0x11110002, 0x11110003, 0x11110004, 0x11110005, 0x11110006},
			wantProbe: func(segs []netip.Addr) []netip.Addr {
				return []netip.Addr{
					segs[0],
					packedContainer32(0x11110005, 0x11110004, 0x11110003, 0x11110002),
					netip.IPv6Unspecified(),
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fh := newFakeHeadend()
			a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
			fp := newFakeProber()
			a.SetProber(fp)

			c := makeReplaceCandidate(1, 100, tc.csids...)
			a.Apply(bgp.RouteEvent{SRPolicy: &bgp.SRPolicy{
				Color:      100,
				Endpoint:   endpoint,
				Candidates: []bgp.CandidatePath{c},
			}})
			a.Apply(coloredVPNEvent("10.0.0.0/24", "65000:1", "fd00:1:1:a::", endpoint.String(), 100))

			trigger := fh.v4created["10.0.0.0/24"]
			targets := fp.registered[trigger.GroupId]
			if len(targets) != 1 {
				t.Fatalf("targets = %+v, want 1 target", targets)
			}
			want := tc.wantProbe(c.SegmentList)
			if !slices.Equal(targets[0].Segments, want) {
				t.Fatalf("probe Segments =\n  %v\nwant:\n  %v", targets[0].Segments, want)
			}
			if targets[0].Dst != endpoint {
				t.Fatalf("probe Dst = %v, want %v", targets[0].Dst, endpoint)
			}
		})
	}
}

func TestVPNAndEVPNRT5ReplaceCSID_NotFalselyReduced(t *testing.T) {
	f3216 := bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16}

	t.Run("VPNv4 REPLACE-CSID with 32/16/16/0 stays H.Encaps", func(t *testing.T) {
		fh := newFakeHeadend()
		a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
		a.Apply(bgp.RouteEvent{
			Family:           bgp.FamilyVPNv4,
			EndpointBehavior: bgp.BehaviorEndDT4ReplaceCSID,
			VPN: &bgp.VPNRoute{
				Family:           bgp.FamilyVPNv4,
				Prefix:           "10.10.0.0/24",
				RD:               "65000:1",
				SRv6SID:          "fd00:1:1:a::",
				SIDStructure:     f3216,
				EndpointBehavior: bgp.BehaviorEndDT4ReplaceCSID,
				NextHop:          "fd00::2",
			},
		})
		entry, ok := fh.v4created["10.10.0.0/24"]
		if !ok {
			t.Fatal("headend v4 entry was not created")
		}
		if entry.Mode != uint8(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS) {
			t.Errorf("mode = %d, want H.Encaps (%d) -- REPLACE-C-SID must not falsely flip H.Encaps.Red",
				entry.Mode, v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS)
		}
	})

	t.Run("EVPN RT5 REPLACE-CSID with 32/16/16/0 stays H.Encaps", func(t *testing.T) {
		fh := newFakeHeadend()
		bindings := vrfbgp.NewManager()
		if err := bindings.Bind(vrfbgp.Binding{
			VRFName:   "vrf1",
			VRFID:     1,
			ImportRTs: []string{"65000:100"},
			Families: map[bgp.Family]vrfbgp.FamilyPolicy{
				bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:100", Direction: vrfbgp.DirectionImport}}},
			},
		}); err != nil {
			t.Fatalf("bind vrf: %v", err)
		}
		a := NewApplier(fh, testLocatorManager(t), bindings, &fakeFib{}, "LOC1", 65000, zap.NewNop())
		a.Apply(bgp.RouteEvent{
			Family:           bgp.FamilyEVPN,
			EndpointBehavior: bgp.BehaviorEndDT4ReplaceCSID,
			EVPN: &bgp.EVPNRoute{
				Type:               bgp.EVPNRouteTypeIPPrefix,
				RD:                 "65000:100",
				RTs:                []string{"65000:100"},
				Prefix:             "10.20.0.0/24",
				L3SRv6SID:          "fd00:1:1:b::",
				L3SIDStructure:     f3216,
				L3EndpointBehavior: bgp.BehaviorEndDT4ReplaceCSID,
				NextHop:            "fd00::2",
			},
		})
		entry, ok := fh.v4created["vrf 1 10.20.0.0/24"]
		if !ok {
			t.Fatal("headend v4 entry was not created for EVPN RT5")
		}
		if entry.Mode != uint8(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS) {
			t.Errorf("mode = %d, want H.Encaps (%d) -- REPLACE-C-SID RT5 must not falsely flip H.Encaps.Red",
				entry.Mode, v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS)
		}
		if g := fh.ecmpGroups[entry.GroupId]; len(g) != 1 || g[0].Entry.Mode != uint8(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS) {
			t.Errorf("ecmp member mode = %+v, want H.Encaps", g)
		}
	})
}

func TestSRPolicyReplaceCSID_LogsUninstallableOnce(t *testing.T) {
	core, logs := observer.New(zapcore.WarnLevel)
	fm := newFakePolicyMap()
	tbl := newSRPolicyTable(fm, zap.New(core))

	bad := makeReplaceCandidate(1, 200, 0x0) // zero C-SID fails PackSegments
	tbl.apply(policy(100, "2001:db8::2", bad), testSource, false)

	warns := logs.FilterMessage("SR Policy candidate path is not installable").All()
	if len(warns) != 1 {
		t.Fatalf("expected 1 warn log on arrival, got %d: %+v", len(warns), warns)
	}
	// Repeated read-only list() must not re-log.
	_ = tbl.list()
	_ = tbl.list()
	if got := logs.FilterMessage("SR Policy candidate path is not installable").Len(); got != 1 {
		t.Fatalf("list() should not re-log rejected candidate: got %d warns", got)
	}
}
