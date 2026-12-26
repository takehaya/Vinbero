package server

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/netresource"
	"github.com/takehaya/vinbero/pkg/vinbero"
)

// Addresses no remote PE can name in an RT4: IPv4, IPv4-mapped, unspecified,
// loopback, link-local and multicast; and one with a zone, which the wire
// does not carry.
var nonElectingAddrs = []string{"10.0.0.1", "::ffff:10.0.0.1", "::", "::1", "fe80::1", "ff02::1", "2001:db8::1%eth0"}

// Of those, the ones a segment takes without BGP, where the static DF check
// compares bytes only (a zone does not parse, and an attached segment needs
// a local address that is not ::).
var bytesOnlyAddrs = []string{"10.0.0.1", "::ffff:10.0.0.1", "::1", "fe80::1", "ff02::1"}

// addrTestServer is a server with the BGP speaker on: DF election (counted
// in elected) and RT4 auto-advertise (hook).
func addrTestServer(t *testing.T, m memEsiMap) (*EthernetSegmentServer, *recordingES, *netresource.ResourceManager, *int) {
	t.Helper()
	res := addrTestStore(t)
	hook := &recordingES{}
	elected := new(int)
	s := NewEthernetSegmentServer(nil, func([bpf.ESILen]byte) { *elected++ }, hook, zap.NewNop())
	s.SetSegments(vinbero.NewEthernetSegments(m, res, zap.NewNop()))
	return s, hook, res, elected
}

// addrTestServerNoBGP is a server with the BGP speaker off.
func addrTestServerNoBGP(t *testing.T, m memEsiMap) *EthernetSegmentServer {
	t.Helper()
	s := NewEthernetSegmentServer(nil, nil, nil, zap.NewNop())
	s.SetSegments(vinbero.NewEthernetSegments(m, addrTestStore(t), zap.NewNop()))
	return s
}

func addrTestStore(t *testing.T) *netresource.ResourceManager {
	t.Helper()
	res, err := netresource.NewResourceManager(filepath.Join(t.TempDir(), "state.json"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// With the BGP speaker on, es create refuses an attached segment whose local_pe_src_addr cannot
// elect, and a DF that is no PE's address, before anything is written: no
// map entry, no record, no RT4, no election.
func TestEthernetSegmentServer_CreateRefusesAddressThatCannotElect(t *testing.T) {
	type tc struct{ name, local, df string }
	var cases []tc
	cases = append(cases, tc{"local empty", "", ""})
	for _, a := range nonElectingAddrs {
		cases = append(cases, tc{"local " + a, a, ""}, tc{"df " + a, "fc00:1::1", a})
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m := memEsiMap{}
			s, hook, res, elected := addrTestServer(t, m)
			resp, err := s.EsCreate(context.Background(), connect.NewRequest(&v1.EsCreateRequest{Entries: []*v1.EthernetSegment{{
				Esi: "01:00:00:00:00:00:00:00:01:00", LocalAttached: true, LocalPeSrcAddr: c.local, DfPeSrcAddr: c.df,
				RedundancyMode: v1.EsiRedundancyMode_ESI_REDUNDANCY_MODE_ALL_ACTIVE, Rd: "65000:1",
			}}}))
			if err != nil {
				t.Fatal(err)
			}
			if len(resp.Msg.Errors) != 1 || len(resp.Msg.Created) != 0 {
				t.Fatalf("errors=%v created=%v, want one error", resp.Msg.Errors, resp.Msg.Created)
			}
			field := "local_pe_src_addr"
			if c.df != "" {
				field = "df_pe_src_addr"
			}
			if r := resp.Msg.Errors[0].Reason; !strings.Contains(r, field) {
				t.Errorf("reason %q does not name %s", r, field)
			}
			if len(m) != 0 || len(res.EthernetSegments()) != 0 || hook.enabled != 0 || *elected != 0 {
				t.Errorf("map=%v records=%v enabled=%d elected=%d, want nothing written", m, res.EthernetSegments(), hook.enabled, *elected)
			}
		})
	}
}

// What stays allowed: a routable local address with no DF, and a segment
// that is not attached, whose local_pe_src_addr nothing elects with.
func TestEthernetSegmentServer_CreateKeepsAddressesThatCanElect(t *testing.T) {
	for _, e := range []*v1.EthernetSegment{
		{Esi: "01:00:00:00:00:00:00:00:01:00", LocalAttached: true, LocalPeSrcAddr: "fc00:1::1"},
		{Esi: "01:00:00:00:00:00:00:00:01:00", LocalAttached: true, LocalPeSrcAddr: "2001:db8::1", DfPeSrcAddr: "2001:db8::2"},
		{Esi: "01:00:00:00:00:00:00:00:01:00"},
		{Esi: "01:00:00:00:00:00:00:00:01:00", LocalPeSrcAddr: "::1"},
	} {
		m := memEsiMap{}
		s, _, _, _ := addrTestServer(t, m)
		resp, err := s.EsCreate(context.Background(), connect.NewRequest(&v1.EsCreateRequest{Entries: []*v1.EthernetSegment{e}}))
		if err != nil {
			t.Fatal(err)
		}
		if len(resp.Msg.Errors) != 0 || len(resp.Msg.Created) != 1 || len(m) != 1 {
			t.Errorf("%+v: errors=%v created=%d map=%d", e, resp.Msg.Errors, len(resp.Msg.Created), len(m))
		}
	}
}

// With the BGP speaker on, es df-set refuses "", :: and any address that is
// no PE's, with InvalidArgument, and leaves the DF as it was. es df-clear clears.
func TestEthernetSegmentServer_SetDfRefusesAddressThatCannotElect(t *testing.T) {
	esi, _ := bpf.ParseESI("01:00:00:00:00:00:00:00:01:00")
	local, _ := bpf.ParseIPv6("fc00:1::1")
	df, _ := bpf.ParseIPv6("fc00:2::2")
	for _, a := range append([]string{""}, nonElectingAddrs...) {
		m := memEsiMap{esi: {LocalAttached: 1, LocalPeSrcAddr: local, DfPeSrcAddr: df}}
		s, _, _, _ := addrTestServer(t, m)
		calls := 0
		s.SetOperatorDFWrite(func(_ [bpf.ESILen]byte, write func() error) error { calls++; return write() })
		_, err := s.EsSetDf(context.Background(), connect.NewRequest(&v1.EsSetDfRequest{Esi: bpf.FormatESI(esi), DfPeSrcAddr: a}))
		var ce *connect.Error
		if !errors.As(err, &ce) || ce.Code() != connect.CodeInvalidArgument || !strings.Contains(ce.Message(), "df_pe_src_addr") {
			t.Errorf("df-set %q: err = %v, want invalid_argument naming df_pe_src_addr", a, err)
		}
		if m[esi].DfPeSrcAddr != df || calls != 0 {
			t.Errorf("df-set %q: DF = %v, applier calls = %d, want the DF unchanged", a, m[esi].DfPeSrcAddr, calls)
		}
	}
}

// Without BGP nothing elects and no RT4 goes out: the static DF check
// compares bytes only, so es create takes these addresses as it did, both
// as an attached segment's local_pe_src_addr and as its DF.
func TestEthernetSegmentServer_CreateWithoutBGPKeepsAddressesCompared(t *testing.T) {
	esi, _ := bpf.ParseESI("01:00:00:00:00:00:00:00:01:00")
	for _, a := range bytesOnlyAddrs {
		for _, e := range []*v1.EthernetSegment{
			{Esi: bpf.FormatESI(esi), LocalAttached: true, LocalPeSrcAddr: a},
			{Esi: bpf.FormatESI(esi), LocalAttached: true, LocalPeSrcAddr: "fc00:1::1", DfPeSrcAddr: a},
		} {
			m := memEsiMap{}
			s := addrTestServerNoBGP(t, m)
			resp, err := s.EsCreate(context.Background(), connect.NewRequest(&v1.EsCreateRequest{Entries: []*v1.EthernetSegment{e}}))
			if err != nil {
				t.Fatal(err)
			}
			want, _ := bpf.ParseIPv6(a)
			got := m[esi].LocalPeSrcAddr
			if e.DfPeSrcAddr != "" {
				got = m[esi].DfPeSrcAddr
			}
			if len(resp.Msg.Errors) != 0 || got != want {
				t.Errorf("%+v: errors=%v stored=%v, want %v", e, resp.Msg.Errors, got, want)
			}
		}
	}
}

// Without BGP es df-set takes the same addresses, and "" and :: as before
// (they write no DF, as es df-clear does); a zone still does not parse.
func TestEthernetSegmentServer_SetDfWithoutBGPKeepsAddressesCompared(t *testing.T) {
	esi, _ := bpf.ParseESI("01:00:00:00:00:00:00:00:01:00")
	local, _ := bpf.ParseIPv6("fc00:1::1")
	df, _ := bpf.ParseIPv6("fc00:2::2")
	for _, a := range append([]string{"", "::"}, bytesOnlyAddrs...) {
		m := memEsiMap{esi: {LocalAttached: 1, LocalPeSrcAddr: local, DfPeSrcAddr: df}}
		s := addrTestServerNoBGP(t, m)
		if _, err := s.EsSetDf(context.Background(), connect.NewRequest(&v1.EsSetDfRequest{Esi: bpf.FormatESI(esi), DfPeSrcAddr: a})); err != nil {
			t.Errorf("df-set %q: %v", a, err)
		}
		if want, _ := bpf.ParseIPv6(a); m[esi].DfPeSrcAddr != want {
			t.Errorf("df-set %q: DF = %v, want %v", a, m[esi].DfPeSrcAddr, want)
		}
	}
	m := memEsiMap{esi: {LocalAttached: 1, LocalPeSrcAddr: local, DfPeSrcAddr: df}}
	s := addrTestServerNoBGP(t, m)
	if _, err := s.EsSetDf(context.Background(), connect.NewRequest(&v1.EsSetDfRequest{Esi: bpf.FormatESI(esi), DfPeSrcAddr: "2001:db8::1%eth0"})); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Errorf("df-set with a zone: err = %v, want invalid_argument", err)
	}
}
