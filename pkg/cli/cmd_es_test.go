package cli

import (
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/api/vinbero/v1/vinberov1connect"
)

func TestEthernetSegmentCommands(t *testing.T) {
	const esi = "01:aa:bb:cc:00:00:01:00:05:00"
	create := &rpc[v1.EsCreateRequest, v1.EsCreateResponse]{procedure: vinberov1connect.EthernetSegmentServiceEsCreateProcedure}
	del := &rpc[v1.EsDeleteRequest, v1.EsDeleteResponse]{procedure: vinberov1connect.EthernetSegmentServiceEsDeleteProcedure}
	list := &rpc[v1.EsListRequest, v1.EsListResponse]{procedure: vinberov1connect.EthernetSegmentServiceEsListProcedure}
	setDf := &rpc[v1.EsSetDfRequest, v1.EsSetDfResponse]{procedure: vinberov1connect.EthernetSegmentServiceEsSetDfProcedure}
	clearDf := &rpc[v1.EsClearDfRequest, v1.EsClearDfResponse]{procedure: vinberov1connect.EthernetSegmentServiceEsClearDfProcedure}
	rpcs := []fakeRPC{create, del, list, setDf, clearDf}
	// df-set and df-clear print the entry the server returns.
	setDf.resp = &v1.EsSetDfResponse{Updated: &v1.EthernetSegment{}}
	clearDf.resp = &v1.EsClearDfResponse{Updated: &v1.EthernetSegment{}}
	list.resp = &v1.EsListResponse{SupportsAutoEsiRoutes: true}
	checkRequests(t, rpcs, []requestCase{
		// --mode defaults to ALL_ACTIVE.
		{name: "create remote ES", rpc: create, args: []string{"es", "create", "--esi", esi},
			want: &v1.EsCreateRequest{Entries: []*v1.EthernetSegment{{Esi: esi, RedundancyMode: v1.EsiRedundancyMode_ESI_REDUNDANCY_MODE_ALL_ACTIVE}}}},
		{name: "enable automatic segment routes", rpc: create,
			args: []string{"es", "create", "--esi", esi, "--local-attached", "--local-pe", "fc00:1::1", "--rd", "10.0.0.1:7", "--auto-esi-routes"},
			want: &v1.EsCreateRequest{Entries: []*v1.EthernetSegment{{Esi: esi, LocalAttached: true, LocalPeSrcAddr: "fc00:1::1", Rd: "10.0.0.1:7", RedundancyMode: v1.EsiRedundancyMode_ESI_REDUNDANCY_MODE_ALL_ACTIVE, AutoEsiRoutes: proto.Bool(true)}}}},
		{name: "explicitly disable automatic segment routes", rpc: create,
			args: []string{"es", "create", "--esi", esi, "--auto-esi-routes=false"},
			want: &v1.EsCreateRequest{Entries: []*v1.EthernetSegment{{Esi: esi, RedundancyMode: v1.EsiRedundancyMode_ESI_REDUNDANCY_MODE_ALL_ACTIVE, AutoEsiRoutes: proto.Bool(false)}}}},
		{name: "create attached single-active ES", rpc: create,
			args: []string{"ethernet-segment", "create", "--esi", esi, "--local-attached", "--local-pe", "fc00:1::1", "--df-pe", "fc00:2::1", "--mode", "SINGLE_ACTIVE", "--rd", "65000:1"},
			want: &v1.EsCreateRequest{Entries: []*v1.EthernetSegment{{Esi: esi, LocalAttached: true, LocalPeSrcAddr: "fc00:1::1", DfPeSrcAddr: "fc00:2::1", RedundancyMode: v1.EsiRedundancyMode_ESI_REDUNDANCY_MODE_SINGLE_ACTIVE, Rd: "65000:1"}}}},
		{name: "delete", rpc: del, args: []string{"es", "delete", "--esi", esi}, want: &v1.EsDeleteRequest{Esis: []string{esi}}},
		{name: "df-set", rpc: setDf, args: []string{"es", "df-set", "--esi", esi, "--pe", "fc00:2::1"}, want: &v1.EsSetDfRequest{Esi: esi, DfPeSrcAddr: "fc00:2::1"}},
		{name: "df-clear", rpc: clearDf, args: []string{"es", "df-clear", "--esi", esi}, want: &v1.EsClearDfRequest{Esi: esi}},
	})
	checkRejected(t, create, []rejectCase{
		{name: "unknown mode", args: []string{"es", "create", "--esi", esi, "--mode", "ACTIVE_STANDBY"}, wantErr: "unknown value: ACTIVE_STANDBY"},
		{name: "ESI is required", args: []string{"es", "create"}, wantErr: `"esi"`},
	})

	entries := []*v1.EthernetSegment{
		{Esi: esi, LocalAttached: true, LocalPeSrcAddr: "fc00:1::1", DfPeSrcAddr: "fc00:2::1", RedundancyMode: v1.EsiRedundancyMode_ESI_REDUNDANCY_MODE_SINGLE_ACTIVE, Rd: "65000:1"},
		{Esi: "00:11:22:33:44:55:66:77:88:99", RedundancyMode: v1.EsiRedundancyMode_ESI_REDUNDANCY_MODE_SINGLE_HOMING},
	}
	create.resp = &v1.EsCreateResponse{Created: entries[:1]}
	del.resp = &v1.EsDeleteResponse{Deleted: []string{esi}}
	list.resp = &v1.EsListResponse{Entries: entries}
	setDf.resp = &v1.EsSetDfResponse{Updated: entries[0]}
	clearDf.resp = &v1.EsClearDfResponse{Updated: &v1.EthernetSegment{Esi: esi}}
	run := vinberoCLI(t, rpcs...)
	checkOutputs(t, run, []outputCase{
		{[]string{"es", "create", "--esi", esi}, "Ethernet Segment created: 1\n"},
		{[]string{"es", "delete", "--esi", esi}, "Deleted ES " + esi + "\n"},
		{[]string{"es", "df-set", "--esi", esi, "--pe", "fc00:2::1"}, "DF set: esi=" + esi + " df_pe=fc00:2::1\n"},
		{[]string{"es", "df-clear", "--esi", esi}, "DF cleared: esi=" + esi + "\n"},
	})

	// A per-ESI error is printed and fails the command instead of exiting 0.
	del.resp = &v1.EsDeleteResponse{Errors: []*v1.OperationError{{TriggerPrefix: esi, Reason: "refused"}}}
	refusedOut, errOut, refusedErr := run("es", "delete", "--esi", esi)
	if refusedErr == nil {
		t.Errorf("refused delete exited 0: stdout=%q stderr=%q", refusedOut, errOut)
	}
	if refusedOut != "" || errOut != "Error ["+esi+"]: refused\n" {
		t.Errorf("refused delete: stdout=%q stderr=%q", refusedOut, errOut)
	}
	out, _, err := run("es", "list")
	if err != nil {
		t.Fatal(err)
	}
	checkRows(t, out, []map[string]string{
		{"ESI": esi, "LOCAL_ATTACHED": "true", "LOCAL_PE": "fc00:1::1", "DF_PE": "fc00:2::1", "MODE": "SINGLE_ACTIVE", "RD": "65000:1", "AUTO_ESI_ROUTES": "false"},
		{"ESI": "00:11:22:33:44:55:66:77:88:99", "LOCAL_ATTACHED": "false", "LOCAL_PE": "", "DF_PE": "", "MODE": "SINGLE_HOMING", "RD": ""},
	})
	checkJSON(t, run, entries, "es", "list")
}

func TestEsDfCommandsFailOnMissingUpdatedEntry(t *testing.T) {
	const esi = "01:aa:bb:cc:00:00:01:00:05:00"
	setDf := &rpc[v1.EsSetDfRequest, v1.EsSetDfResponse]{procedure: vinberov1connect.EthernetSegmentServiceEsSetDfProcedure}
	clearDf := &rpc[v1.EsClearDfRequest, v1.EsClearDfResponse]{procedure: vinberov1connect.EthernetSegmentServiceEsClearDfProcedure}
	// A reply without the updated entry must fail the command, not panic.
	setDf.resp = &v1.EsSetDfResponse{}
	clearDf.resp = &v1.EsClearDfResponse{}
	run := vinberoCLI(t, setDf, clearDf)
	for _, tc := range []struct {
		name string
		args []string
	}{
		{name: "df-set", args: []string{"es", "df-set", "--esi", esi, "--pe", "fc00:2::1"}},
		{name: "df-clear", args: []string{"es", "df-clear", "--esi", esi}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, _, err := run(tc.args...)
			if err == nil || !strings.Contains(err.Error(), "server returned no updated entry") {
				t.Fatalf("%v: err = %v, want one containing %q", tc.args, err, "server returned no updated entry")
			}
			if out != "" {
				t.Errorf("%v printed %q, want nothing", tc.args, out)
			}
		})
	}
}

func TestDFOptions(t *testing.T) {
	const esi = "01:aa:bb:cc:00:00:01:00:05:00"
	create := &rpc[v1.EsCreateRequest, v1.EsCreateResponse]{procedure: vinberov1connect.EthernetSegmentServiceEsCreateProcedure}
	hl2 := &rpc[v1.HeadendL2CreateRequest, v1.HeadendL2CreateResponse]{procedure: vinberov1connect.HeadendL2ServiceHeadendL2CreateProcedure}
	list := &rpc[v1.EsListRequest, v1.EsListResponse]{procedure: vinberov1connect.EthernetSegmentServiceEsListProcedure}
	run := vinberoCLI(t, create, hl2, list)
	for _, flag := range []string{"--auto-esi-routes", "--auto-esi-routes=false", "--df-link-tracking=on", "--df-link-tracking=auto", "--df-link-tracking=off"} {
		if _, _, err := run("es", "create", "--esi", esi, flag); err == nil || !strings.Contains(err.Error(), "upgrade vinberod") || create.calls != 0 {
			t.Fatalf("old daemon accepted %s: %v", flag, err)
		}
	}
	args := []string{"es", "create", "--esi", esi, "--df-election", "rfc7432"}
	if _, _, err := run(args...); err == nil || create.calls != 0 {
		t.Fatal("sent to an old daemon")
	}
	list.resp = &v1.EsListResponse{SupportsDfElection: true, Entries: []*v1.EthernetSegment{{Esi: esi, DfElection: v1.DfElection_DF_ELECTION_RFC7432, DfCount: 2, DfRank: 1, DfReady: true, Origins: []string{"fd00::1", "fd00::2"}, DomainDfs: []*v1.DomainDf{{BdId: 4, DfId: 100}, {BdId: 5, DfId: 70101, ExplicitId: true, LocalDf: true}}}}}
	if _, _, err := run(args...); err != nil || create.got.Entries[0].DfElection != v1.DfElection_DF_ELECTION_RFC7432 {
		t.Fatalf("mode %v %v", err, create.got)
	}
	for _, id := range []string{"auto", "70101", "0", "4294967295", "-1"} {
		_, _, err := run("hl2", "create", "--interface", "ac1", "--vlan-id", "0", "--src-addr", "fd00::2", "--bd-id", "5", "--esi", esi, "--df-id", id)
		if id != "auto" && id != "70101" {
			if err == nil {
				t.Errorf("accepted %s", id)
			}
			continue
		}
		if err != nil || hl2.got.HeadendL2S[0].DfId == nil || dfIDString(*hl2.got.HeadendL2S[0].DfId) != id {
			t.Fatalf("ID %s, %v %v", id, err, hl2.got)
		}
	}
	out, _, err := run("es", "list")
	if err != nil {
		t.Fatal(err)
	}
	checkRows(t, out, []map[string]string{{"N": "2", "RANK": "1", "BD": "4", "V": "100", "SOURCE": "vlan", "ROLE": "non-DF"}, {"V": "70101", "SOURCE": "--df-id", "ROLE": "DF"}})
	checkJSON(t, run, list.resp.Entries, "es", "list")
}

func TestDFStatus(t *testing.T) {
	list := &rpc[v1.EsListRequest, v1.EsListResponse]{procedure: vinberov1connect.EthernetSegmentServiceEsListProcedure}
	run := vinberoCLI(t, list)
	for _, reason := range []string{"waiting", "RT4 not advertised", "map write failed"} {
		entry := &v1.EthernetSegment{Esi: "01:aa:bb:cc:00:00:01:00:05:00", LocalAttached: true, DfElection: v1.DfElection_DF_ELECTION_RFC7432, DfNotReadyReason: reason, AutoEsiRoutes: proto.Bool(true), AutoEsiRoutesError: "RT1 failed"}
		list.resp = &v1.EsListResponse{Entries: []*v1.EthernetSegment{entry}}
		for _, domains := range [][]*v1.DomainDf{nil, {{BdId: 1, DfId: 101}}} {
			entry.DomainDfs = domains
			out, _, err := run("es", "list")
			if err != nil || strings.Index(out, "AUTO_ESI_ROUTES") <= strings.Index(out, "DF_STATUS") || !strings.Contains(out, "true (RT1 failed)") || !strings.Contains(out, reason) {
				t.Fatalf("reason=%q: %s %v", reason, out, err)
			}
		}
	}
}

func TestDFListReplacedManualDF(t *testing.T) {
	list := &rpc[v1.EsListRequest, v1.EsListResponse]{procedure: vinberov1connect.EthernetSegmentServiceEsListProcedure}
	run := vinberoCLI(t, list)
	entry := &v1.EthernetSegment{Esi: "01:aa:bb:cc:00:00:01:00:05:00", LocalAttached: true, DfPeSrcAddr: "fc00::1", ReplacedDfPeSrcAddr: "fc00::2"}
	list.resp = &v1.EsListResponse{Entries: []*v1.EthernetSegment{entry}}
	out, _, err := run("es", "list")
	if err != nil {
		t.Fatal(err)
	}
	checkRows(t, out, []map[string]string{{"DF_PE": "fc00::1", "DF_STATUS": "replaced fc00::2"}})
	checkJSON(t, run, list.resp.Entries, "es", "list")
}

func TestDFStatusDuringRestart(t *testing.T) {
	list := &rpc[v1.EsListRequest, v1.EsListResponse]{procedure: vinberov1connect.EthernetSegmentServiceEsListProcedure}
	run := vinberoCLI(t, list)
	entry := &v1.EthernetSegment{DfElection: v1.DfElection_DF_ELECTION_RFC7432, DfHeld: true}
	list.resp = &v1.EsListResponse{Entries: []*v1.EthernetSegment{entry}}
	for _, status := range []string{"RT4 not advertised", "waiting", "waiting for graceful restart", "RT4 withdrawal pending", "map reset failed", "held"} {
		entry.DfNotReadyReason = status
		entry.DfReady = status == "held" || status == "map reset failed"
		if status == "held" {
			entry.DfNotReadyReason = ""
		}
		out, _, err := run("es", "list")
		if err != nil {
			t.Fatal(err)
		}
		checkRows(t, out, []map[string]string{{"DF_STATUS": status}})
	}
}

func TestAutoESICreateWarning(t *testing.T) {
	const esi = "01:aa:bb:cc:00:00:01:00:05:00"
	create := &rpc[v1.EsCreateRequest, v1.EsCreateResponse]{procedure: vinberov1connect.EthernetSegmentServiceEsCreateProcedure, resp: &v1.EsCreateResponse{Created: []*v1.EthernetSegment{{Esi: esi, AutoEsiRoutesError: "RT1 failed"}}}}
	list := &rpc[v1.EsListRequest, v1.EsListResponse]{procedure: vinberov1connect.EthernetSegmentServiceEsListProcedure, resp: &v1.EsListResponse{SupportsAutoEsiRoutes: true}}
	out, warn, err := vinberoCLI(t, create, list)("es", "create", "--esi", esi, "--auto-esi-routes")
	if err != nil || !strings.Contains(warn, "RT1 failed") || !strings.Contains(out, "created: 1") {
		t.Fatalf("%q %q %v", out, warn, err)
	}
}

func TestDFLinkTrackingCLI(t *testing.T) {
	const esi = "01:aa:bb:cc:00:00:01:00:05:00"
	create := &rpc[v1.EsCreateRequest, v1.EsCreateResponse]{procedure: vinberov1connect.EthernetSegmentServiceEsCreateProcedure}
	entry := &v1.EthernetSegment{Esi: esi, LocalAttached: true, DfLinkTracking: proto.String("on"), DfLinkTracked: true, BridgeCircuits: 2, RunningBridgeCircuits: 1, Rt4Pending: "add 65000:1: unavailable"}
	list := &rpc[v1.EsListRequest, v1.EsListResponse]{procedure: vinberov1connect.EthernetSegmentServiceEsListProcedure, resp: &v1.EsListResponse{SupportsDfLinkTracking: true, Entries: []*v1.EthernetSegment{entry}}}
	run := vinberoCLI(t, create, list)
	for _, p := range []string{"auto", "on", "off"} {
		if _, _, err := run("es", "create", "--esi", esi, "--df-link-tracking", p); err != nil || create.got.Entries[0].GetDfLinkTracking() != p {
			t.Fatalf("%s: %v %v", p, create.got, err)
		}
	}
	if _, _, err := run("es", "create", "--esi", esi, "--df-link-tracking=bad"); err == nil {
		t.Fatal("invalid policy accepted")
	}
	out, _, err := run("es", "list")
	if err != nil || !strings.Contains(out, "1/2") || !strings.Contains(out, entry.Rt4Pending) || !strings.Contains(out, "DF_LINK_TRACKING") {
		t.Fatalf("table: %v %s", err, out)
	}
	out, _, err = run("--json", "es", "list")
	if err != nil || !strings.Contains(out, `"df_link_tracking": "on"`) || !strings.Contains(out, `"rt4_advertised": false`) || !strings.Contains(out, entry.Rt4Pending) {
		t.Fatalf("json: %v %s", err, out)
	}
}
