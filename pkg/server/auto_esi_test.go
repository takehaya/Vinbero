package server

import (
	"bytes"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/netresource"
	"github.com/takehaya/vinbero/pkg/vinbero"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
	"google.golang.org/protobuf/proto"
)

func TestAutoESIOption(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	res, err := netresource.NewResourceManager(path, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	m := memEsiMap{}
	s := NewEthernetSegmentServer(nil, func([10]byte) {}, nil, zap.NewNop())
	s.SetSegments(vinbero.NewEthernetSegments(m, res, zap.NewNop()))
	req := &v1.EthernetSegment{Esi: "00:11:22:33:44:55:66:77:88:99", LocalAttached: true, LocalPeSrcAddr: "fd00:1::", Rd: "10.0.0.1:100", RedundancyMode: v1.EsiRedundancyMode_ESI_REDUNDANCY_MODE_ALL_ACTIVE, AutoEsiRoutes: proto.Bool(true)}
	if _, err := s.createOne(req); err == nil {
		t.Fatal("enabled without auto-advertise")
	}
	hook := &recordingES{conflict: errors.New("RD conflict"), reason: "retry"}
	s.evpn = hook
	if _, err := s.createOne(proto.CloneOf(req)); !errors.Is(err, hook.conflict) || len(m) != 0 || len(res.EthernetSegments()) != 0 || hook.enabled != 0 {
		t.Fatalf("conflict changed segment: %v", err)
	}
	hook.conflict = nil
	for _, change := range []func(*v1.EthernetSegment){
		func(r *v1.EthernetSegment) { r.Rd = "" },
		func(r *v1.EthernetSegment) { r.Rd = "65000:7" },
		func(r *v1.EthernetSegment) { r.Esi = "00:00:00:00:00:00:00:00:00:00" },
		func(r *v1.EthernetSegment) { r.Esi = "ff:ff:ff:ff:ff:ff:ff:ff:ff:ff" },
		func(r *v1.EthernetSegment) { r.RedundancyMode = v1.EsiRedundancyMode_ESI_REDUNDANCY_MODE_SINGLE_ACTIVE },
		func(r *v1.EthernetSegment) { r.LocalAttached = false },
	} {
		r := proto.CloneOf(req)
		change(r)
		if _, err := s.createOne(r); err == nil || len(m) != 0 || len(res.EthernetSegments()) > 0 {
			t.Fatalf("accepted or persisted %+v", r)
		}
	}
	for _, tc := range []struct {
		value *bool
		want  bool
	}{{nil, false}, {proto.Bool(true), true}, {nil, true}, {proto.Bool(false), false}, {nil, false}} {
		r := proto.CloneOf(req)
		r.AutoEsiRoutes = tc.value
		got, err := s.createOne(r)
		if err != nil || got.GetAutoEsiRoutes() != tc.want {
			t.Fatalf("create %+v: %v", got, err)
		}
		saved, err := os.ReadFile(path)
		if err != nil || bytes.Contains(saved, []byte("auto_esi_routes")) != tc.want {
			t.Fatalf("saved %q: %v", saved, err)
		}
		id, entry, err := vinbero.SegmentEntry(res.EthernetSegments()[0])
		if err != nil || entry.AutoESIRoutes() != tc.want || s.entryToProto(id, entry, &offlineLinks{}).GetAutoEsiRoutes() != tc.want {
			t.Fatalf("restore %+v: %v", entry, err)
		}
		if tc.want && s.entryToProto(id, entry, &offlineLinks{}).GetAutoEsiRoutesError() != "retry" {
			t.Fatal("missing publication error")
		}
		if id == ([bpf.ESILen]byte{}) {
			t.Fatal("lost ESI")
		}
	}
}

// The operator restore runs after the exporter installs the SID. Both saved
// paths need that entry to derive the REPLACE-C-SID argument length.
func TestAutoESIServiceSIDAtRestore(t *testing.T) {
	locs := locator.NewManager()
	if err := locs.Add(&locator.Locator{
		Name: "LOC", Prefix: netip.MustParsePrefix("fd00:aabb:ccdd:1111::/64"),
		BlockLen: 48, NodeLen: 16, FunctionLen: 16, ArgumentLen: 48, Behavior: locator.BehaviorReplaceCSID, FunctionAutoStart: 16, FunctionAutoEnd: 65534,
	}); err != nil {
		t.Fatal(err)
	}
	adv := &fakeEvpnAdv{}
	s := NewBgpRouteServer(nil, nil, adv, nil, nil, locs)
	const sid = "fd00:aabb:ccdd:1111:10::"
	saved := &netresource.ManagedBgpRoutes{
		EvpnMac: []netresource.ManagedBgpEvpnMac{{RD: "65000:100", MAC: "aa:bb:cc:00:00:01", SID: sid, NextHop: "2001:db8::1"}},
		EvpnAd:  []netresource.ManagedBgpEvpnAd{{RD: "65000:100", ESI: "00:11:22:33:44:55:66:77:88:99", SID: sid, NextHop: "2001:db8::1"}},
	}
	s.SetSidFunctionReader(&fakeSidFunctions{entries: map[netip.Prefix]bpf.SidFunctionEntry{
		netip.MustParsePrefix(sid + "/80"): {Action: uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT2)},
	}}, zap.NewNop())
	if err := s.Restore(t.Context(), saved); err != nil {
		t.Fatal(err)
	}
	if len(adv.pushed) != 1 || len(adv.adPushed) != 1 || adv.pushed[0].SIDStructure.ArgumentLen != 48 || adv.adPushed[0].SIDStructure.ArgumentLen != 48 {
		t.Fatalf("saved routes lost argument length: %+v", adv)
	}
}

func TestLegacyRT4FailureWarning(t *testing.T) {
	core, logs := observer.New(zap.WarnLevel)
	failure := errors.New("RT4 refresh refused")
	s := NewEthernetSegmentServer(nil, nil, &recordingES{fail: failure}, zap.New(core))
	s.SetSegments(vinbero.NewEthernetSegments(memEsiMap{}, nil, zap.NewNop()))
	req := &v1.EthernetSegment{Esi: "00:11:22:33:44:55:66:77:88:99", LocalAttached: true, LocalPeSrcAddr: "fd00:1::", Rd: "10.0.0.1:100"}
	if _, err := s.createOne(req); err != nil {
		t.Fatal(err)
	}
	if logs.FilterField(zap.String("esi", req.Esi)).FilterField(zap.Error(failure)).Len() != 1 {
		t.Fatalf("expected one warning with ESI and cause: %v", logs.All())
	}
}

func TestAutoESIRT4FailureMessage(t *testing.T) {
	res, err := netresource.NewResourceManager(filepath.Join(t.TempDir(), "state.json"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	m := memEsiMap{}
	s := NewEthernetSegmentServer(nil, func([10]byte) {}, nil, zap.NewNop())
	s.SetSegments(vinbero.NewEthernetSegments(m, res, zap.NewNop()))
	s.evpn = &recordingES{fail: errors.New("BGP unavailable")}
	s.df = noopDF{}

	base := &v1.EthernetSegment{
		Esi:            "00:11:22:33:44:55:66:77:88:99",
		LocalAttached:  true,
		LocalPeSrcAddr: "fd00:1::",
		Rd:             "10.0.0.1:100",
		RedundancyMode: v1.EsiRedundancyMode_ESI_REDUNDANCY_MODE_ALL_ACTIVE,
		DfElection:     v1.DfElection_DF_ELECTION_RFC7432,
	}

	auto := proto.CloneOf(base)
	auto.AutoEsiRoutes = proto.Bool(true)
	_, err = s.createOne(auto)
	if err == nil || !strings.Contains(err.Error(), "retry automatically") || strings.Contains(err.Error(), "repeat es create") {
		t.Fatalf("automatic segment error = %v", err)
	}

	manual := proto.CloneOf(base)
	manual.AutoEsiRoutes = proto.Bool(false)
	s.evpn = &recordingES{fail: errors.New("clear rank failed")}
	_, err = s.createOne(manual)
	if err == nil || !strings.Contains(err.Error(), "retry automatically") || !strings.Contains(err.Error(), "clear rank failed") ||
		strings.Contains(err.Error(), "non-DF") || strings.Contains(err.Error(), "advertisement failed") {
		t.Fatalf("ordinary segment error = %v", err)
	}
}

type noopDF struct{}

func (d noopDF) WithDFReplacements(read func(func([bpf.ESILen]byte) [16]byte)) {
	read(d.ReplacedDF)
}

func (noopDF) ReplacedDF([bpf.ESILen]byte) [16]byte { return [16]byte{} }

func (noopDF) RT4Sent([bpf.ESILen]byte)         {}
func (noopDF) RT4Failed([bpf.ESILen]byte) error { return nil }
func (noopDF) DFOrigins([bpf.ESILen]byte, *bpf.EsiEntry) ([]netip.Addr, bool, string) {
	return nil, false, ""
}

func TestDFLinkTrackingUpdates(t *testing.T) {
	store := &hookedESStore{}
	s := NewEthernetSegmentServer(nil, func([10]byte) {}, nil, zap.NewNop())
	s.SetSegments(vinbero.NewEthernetSegments(memEsiMap{}, store, zap.NewNop()))
	r := &recordingES{}
	s.evpn = r
	req := &v1.EthernetSegment{Esi: "00:11:22:33:44:55:66:77:88:99", LocalAttached: true, LocalPeSrcAddr: "fd00:1::", RedundancyMode: v1.EsiRedundancyMode_ESI_REDUNDANCY_MODE_ALL_ACTIVE}
	create := func(policy string, automatic *bool, want string) {
		t.Helper()
		req.DfLinkTracking = nil
		if policy != "" {
			req.DfLinkTracking = &policy
		}
		req.AutoEsiRoutes = automatic
		got, err := s.createOne(req)
		if want == "reject" {
			if err == nil || !strings.Contains(err.Error(), "df-link-tracking") {
				t.Fatalf("expected policy rejection: %v %v", got, err)
			}
			return
		}
		if err != nil || got.GetDfLinkTracking() != want {
			t.Fatalf("want %s: %v %v", want, got, err)
		}
		if req.Rd == "" && (r.enabled != 0 || got.DfLinkTracked || !strings.Contains(got.DfLinkReason, "RD missing")) {
			t.Fatalf("operator RT4: %v", got)
		}
	}
	create("", nil, "auto")
	req.Rd = "10.0.0.1:7"
	create("off", proto.Bool(true), "reject")
	create("invalid", nil, "reject")
	create("off", nil, "off")
	create("", proto.Bool(true), "reject")
	create("", nil, "off")
	create("on", proto.Bool(true), "on")
	create("off", nil, "reject")
	create("", nil, "on")
	create("auto", proto.Bool(false), "auto")
}
