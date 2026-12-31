package cli

import (
	"errors"
	"strings"
	"testing"
	"time"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/api/vinbero/v1/vinberov1connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestCplanePluginListAndMutationCommands(t *testing.T) {
	list := &rpc[v1.CplanePluginListRequest, v1.CplanePluginListResponse]{procedure: vinberov1connect.PluginServiceCplanePluginListProcedure}
	unregister := &rpc[v1.CplanePluginUnregisterRequest, v1.CplanePluginUnregisterResponse]{procedure: vinberov1connect.PluginServiceCplanePluginUnregisterProcedure}
	forget := &rpc[v1.CplanePluginForgetRequest, v1.CplanePluginForgetResponse]{procedure: vinberov1connect.PluginServiceCplanePluginForgetProcedure}
	rpcs := []fakeRPC{list, unregister, forget}

	checkRequests(t, rpcs, []requestCase{
		{name: "unregister", rpc: unregister, args: []string{"plugin", "cplane", "unregister", "--name", "bgp-observer"},
			want: &v1.CplanePluginUnregisterRequest{Name: "bgp-observer"}},
		{name: "forget", rpc: forget, args: []string{"plugin", "cplane", "forget", "--name", "bgp-observer"},
			want: &v1.CplanePluginForgetRequest{Name: "bgp-observer"}},
		{name: "force forget", rpc: forget, args: []string{"plugin", "cplane", "forget", "--name", "bgp-observer", "--force"},
			want: &v1.CplanePluginForgetRequest{Name: "bgp-observer", Force: proto.Bool(true)}},
	})

	run := vinberoCLI(t, rpcs...)
	checkOutputs(t, run, []outputCase{
		{[]string{"--json", "plugin", "cplane", "list"}, "[]\n"},
		{[]string{"plugin", "cplane", "unregister", "--name", "bgp-observer"}, "Unregistered control-plane plugin \"bgp-observer\"\n"},
		{[]string{"plugin", "cplane", "forget", "--name", "bgp-observer"}, "Forgot control-plane plugin \"bgp-observer\"\n"},
	})
	out, _, err := run("plugin", "cplane", "list")
	if err != nil {
		t.Fatal(err)
	}
	if out != "No control-plane plugins registered\n" {
		t.Errorf("empty list = %q", out)
	}

	list.resp = &v1.CplanePluginListResponse{Plugins: []*v1.CplanePluginInfo{{Name: "plugin-a"}, {Name: "plugin-b"}}}
	checkJSON(t, run, list.resp.Plugins, "plugin", "cplane", "list")
	out, _, err = run("plugin", "cplane", "list")
	if err != nil {
		t.Fatal(err)
	}
	checkRows(t, out, []map[string]string{{"NAME": "plugin-a"}, {"NAME": "plugin-b"}})

	// A name the daemon refuses fails the command instead of exiting 0.
	unregister.err = errors.New("unregister refused")
	checkFails(t, run, unregister.err, [][]string{{"plugin", "cplane", "unregister", "--name", "plugin-a"}})
}

func TestCplanePluginStatsEmpty(t *testing.T) {
	stats := &rpc[v1.CplanePluginStatsRequest, v1.CplanePluginStatsResponse]{procedure: vinberov1connect.PluginServiceCplanePluginStatsProcedure,
		resp: &v1.CplanePluginStatsResponse{}}
	run := vinberoCLI(t, stats)
	checkOutputs(t, run, []outputCase{
		{[]string{"--json", "plugin", "cplane", "stats"}, `{
  "plugins": [],
  "unrestored": []
}
`},
	})
	out, _, err := run("plugin", "cplane", "stats")
	if err != nil {
		t.Fatal(err)
	}
	if out != "No control-plane plugins registered\n" {
		t.Errorf("empty stats = %q", out)
	}
}

func TestCplanePluginStatsReport(t *testing.T) {
	const up = 2*time.Hour + 45*time.Second
	since := time.Now().Add(-up).Round(0)
	stats := &rpc[v1.CplanePluginStatsRequest, v1.CplanePluginStatsResponse]{procedure: vinberov1connect.PluginServiceCplanePluginStatsProcedure,
		resp: &v1.CplanePluginStatsResponse{
			Plugins: []*v1.CplanePluginStat{
				{
					Name:                "p1",
					Backend:             "wasm",
					Capabilities:        []string{"headend", "advertise"},
					EndpointBehaviors:   []uint32{0x8001},
					DroppedEvents:       5,
					Restarts:            2,
					QuarantinedEvents:   1,
					Snapshots:           3,
					PendingDeclarations: 4, SuppressedRoutes: 6,
					HeadendEntries:      10,
					MaxHeadendEntries:   20,
					AdvertisedRoutes:    30,
					MaxAdvertisedRoutes: 40,
					LocalSids:           50,
					MaxLocalSids:        60,
					MemoryPages:         7,
					MemoryPeakPages:     8,
					MemoryMaxPages:      9,
					Families:            []string{"vpnv4"},
					DeliveryIdle:        true,
					Scope:               &v1.CplanePluginScope{Locators: []string{"loc1"}, Vrfs: []string{"va"}, HeadendPrefixes: []string{"10.0.0.0/24"}, HeadendV4Slots: []uint32{16, 17}, HeadendV6Slots: []uint32{18}, EndpointSlots: []uint32{32}, PrefixSidSubSubTlvs: []uint32{2}, LargeCommunityAdmins: []uint32{65000}, OpaqueFamilies: []string{"foo"}},
					Input:               &v1.CplaneInputPolicy{Version: 1},
					InputReady:          true,
					AppliedRevision:     3,
					DesiredRevision:     3,
				},
				// A plugin with nothing granted or claimed still gets a row;
				// the empty list-valued columns read "-" and the family
				// subscription reads "all".
				{Name: "p2", Backend: "native", NativeId: "impl", NativeVersion: "3", NativeIdentity: "impl-build", Dead: true, CleanupPending: true},
				{Name: "p3", Since: timestamppb.New(since)},
			},
			Unrestored: []*v1.UnrestoredCplanePlugin{{Name: "dead", EndpointBehaviors: []uint32{0x8002}, Reason: "locator missing"}},
		}}
	rpcs := []fakeRPC{stats}

	checkRequests(t, rpcs, []requestCase{
		{name: "one plugin", args: []string{"plugin", "cplane", "stats", "--name", "p1"},
			want: &v1.CplanePluginStatsRequest{Name: "p1"}},
		{name: "every plugin", args: []string{"plugin", "cplane", "stats"},
			want: &v1.CplanePluginStatsRequest{}},
	})

	run := vinberoCLI(t, rpcs...)
	checkJSON(t, run, stats.resp, "plugin", "cplane", "stats")
	out, _, err := run("plugin", "cplane", "stats")
	if err != nil {
		t.Fatal(err)
	}
	mainTable, _, _ := strings.Cut(out, "\n\n")
	checkRows(t, mainTable, []map[string]string{
		{
			"NAME": "p1", "BACKEND": "wasm", "IMPLEMENTATION": "-", "CAPABILITIES": "headend,advertise",
			"BEHAVIORS": "0x8001", "STATE": "running", "SINCE": "-", "DROPPED": "5", "RESTARTS": "2",
			"QUARANTINED": "1", "SNAPSHOTS": "3", "PENDING": "4", "SUPPRESSED": "6", "HEADEND": "10/20", "ADVERTISED": "30/40",
			"SIDS": "50/60", "MEM_PAGES": "7/8/9", "FAMILIES": "vpnv4", "DELIVERY_IDLE": "true",
		},
		{
			"NAME": "p2", "BACKEND": "native", "IMPLEMENTATION": "impl@3", "CAPABILITIES": "-", "BEHAVIORS": "-",
			"STATE": "stopped", "SINCE": "-", "MEM_PAGES": "-", "FAMILIES": "all", "DELIVERY_IDLE": "false",
		},
		{"NAME": "p3", "STATE": "running"},
	})
	checkSince(t, tableRows(t, mainTable)[2]["SINCE"], since, up)
	wantLines(t, out,
		"Scopes:",
		"loc1", "va", "10.0.0.0/24", "16,17", "18", "32", "65000", "foo",
		"p1 input_ready=true revision=3/3 cleanup_pending=false",
		"Plugins that could not be restored (state and claims still held):",
		"dead", "0x8002", "locator missing",
	)
	// A plugin with no scope has no row in the scope block.
	if rows := scopeRows(t, out); len(rows) != 1 || rows[0]["NAME"] != "p1" {
		t.Errorf("scope block lists %v, want only p1", rows)
	}
}

func TestCplanePluginStatsUnrestoredOnly(t *testing.T) {
	stats := &rpc[v1.CplanePluginStatsRequest, v1.CplanePluginStatsResponse]{procedure: vinberov1connect.PluginServiceCplanePluginStatsProcedure,
		resp: &v1.CplanePluginStatsResponse{Unrestored: []*v1.UnrestoredCplanePlugin{{
			Name: "dead", Reason: "trap",
			WaitingDrains: []*v1.WaitingLocalSID{{Name: "local", Sid: "2001:db8::1", Phase: "held"}},
		}}}}
	run := vinberoCLI(t, stats)
	checkJSON(t, run, stats.resp, "plugin", "cplane", "stats", "--name", "dead")
	out, _, err := run("plugin", "cplane", "stats")
	if err != nil {
		t.Fatal(err)
	}
	wantLines(t, out, "Plugins that could not be restored", "dead", "trap")
	if strings.Contains(out, "BACKEND") || strings.Contains(out, "Scopes:") {
		t.Errorf("unrestored-only report printed a running table:\n%s", out)
	}
}

func TestCplaneRegisterRequest(t *testing.T) {
	register := &rpc[v1.CplanePluginRegisterRequest, v1.CplanePluginRegisterResponse]{procedure: vinberov1connect.PluginServiceCplanePluginRegisterProcedure}
	cfg := writeTemp(t, "config.json", `{"threshold":1}`)
	policy := writeTemp(t, "input.json", `{"version":2,"maxPaths":5}`)
	wasm := writeTemp(t, "module.wasm", "module bytes")

	checkRequests(t, []fakeRPC{register}, []requestCase{
		{name: "native with every scope flag", rpc: register,
			args: []string{"plugin", "cplane", "register", "--name", "p1", "--native", "impl", "--native-version", "3",
				"--config", cfg, "--input-policy", policy,
				"--family", "vpnv4", "--family", "evpn",
				"--capability", "headend", "--capability", "advertise",
				"--locator", "loc1", "--vrf", "va", "--headend-prefix", "10.0.0.0/24",
				"--headend-v4-slot", "16", "--headend-v6-slot", "18", "--endpoint-slot", "32",
				"--prefix-sid-sub-sub-tlv", "2", "--large-community-admin", "65000", "--opaque-family", "foo",
				"--advertise-prefix", "2001:db8::1/128", "--observe", "link:svc0", "--observe", "route:global:192.0.2.1/32",
				"--tick-ms", "250", "--behavior", "0x8001"},
			want: &v1.CplanePluginRegisterRequest{
				Name:              "p1",
				Backend:           "native",
				NativeId:          "impl",
				NativeVersion:     "3",
				Config:            []byte(`{"threshold":1}`),
				Input:             &v1.CplaneInputPolicy{Version: 2, MaxPaths: 5},
				Families:          []string{"vpnv4", "evpn"},
				Capabilities:      []string{"headend", "advertise"},
				EndpointBehaviors: []uint32{0x8001},
				TickIntervalMs:    250,
				Scope: &v1.CplanePluginScope{
					Locators:             []string{"loc1"},
					Vrfs:                 []string{"va"},
					HeadendPrefixes:      []string{"10.0.0.0/24"},
					HeadendV4Slots:       []uint32{16},
					HeadendV6Slots:       []uint32{18},
					EndpointSlots:        []uint32{32},
					PrefixSidSubSubTlvs:  []uint32{2},
					LargeCommunityAdmins: []uint32{65000},
					OpaqueFamilies:       []string{"foo"},
					AdvertisePrefixes:    []string{"2001:db8::1/128"},
					Observe:              []string{"link:svc0", "route:global:192.0.2.1/32"},
				},
			}},
		{name: "wasm module", rpc: register,
			args: []string{"plugin", "cplane", "register", "--name", "p2", "--wasm", wasm},
			want: &v1.CplanePluginRegisterRequest{
				Name:    "p2",
				Backend: "wasm",
				Wasm:    []byte("module bytes"),
				Scope:   &v1.CplanePluginScope{},
			}},
	})

	checkRejected(t, register, []rejectCase{
		{name: "missing module", args: []string{"plugin", "cplane", "register", "--name", "p", "--wasm", wasm + ".missing"}, wantErr: "read module"},
		{name: "missing config", args: []string{"plugin", "cplane", "register", "--name", "p", "--config", cfg + ".missing"}, wantErr: "read config"},
		{name: "missing input policy", args: []string{"plugin", "cplane", "register", "--name", "p", "--input-policy", policy + ".missing"}, wantErr: "read input policy: open " + policy + ".missing: no such file"},
		{name: "unparsable input policy", args: []string{"plugin", "cplane", "register", "--name", "p", "--input-policy", writeTemp(t, "bad.json", "{")}, wantErr: "input policy"},
		{name: "tick past 32 bits", args: []string{"plugin", "cplane", "register", "--name", "p", "--tick-ms", "4294967296"}, wantErr: "--tick-ms"},
		// The flag parser itself refuses this one; the error names the flag.
		{name: "slot wider than the request field", args: []string{"plugin", "cplane", "register", "--name", "p", "--endpoint-slot", "4294967328"}, wantErr: `for flag -endpoint-slot: strconv.ParseUint: parsing "4294967328": value out of range`},
		{name: "behavior outside 16 bits", args: []string{"plugin", "cplane", "register", "--name", "p", "--behavior", "0x10000"}, wantErr: "endpoint behavior"},
	})
}

// A registration that replaced a running plugin says so instead of claiming
// a new instance was started.
func TestCplaneRegisterReportsReplacement(t *testing.T) {
	register := &rpc[v1.CplanePluginRegisterRequest, v1.CplanePluginRegisterResponse]{procedure: vinberov1connect.PluginServiceCplanePluginRegisterProcedure}
	run := vinberoCLI(t, register)
	checkOutputs(t, run, []outputCase{
		{[]string{"plugin", "cplane", "register", "--name", "p"}, "Registered control-plane plugin \"p\"\n"},
	})
	register.resp = &v1.CplanePluginRegisterResponse{Replaced: true}
	checkOutputs(t, run, []outputCase{
		{[]string{"plugin", "cplane", "register", "--name", "p"}, "Upgraded control-plane plugin \"p\"\n"},
	})
}

func TestHasCplaneScope(t *testing.T) {
	for _, tc := range []struct {
		name  string
		scope *v1.CplanePluginScope
		want  bool
	}{
		{"none", nil, false},
		{"empty", &v1.CplanePluginScope{}, false},
		{"locators", &v1.CplanePluginScope{Locators: []string{"loc"}}, true},
		{"vrfs", &v1.CplanePluginScope{Vrfs: []string{"vrf"}}, true},
		{"headend prefixes", &v1.CplanePluginScope{HeadendPrefixes: []string{"10.0.0.0/24"}}, true},
		{"headend v4 slots", &v1.CplanePluginScope{HeadendV4Slots: []uint32{16}}, true},
		{"headend v6 slots", &v1.CplanePluginScope{HeadendV6Slots: []uint32{16}}, true},
		{"endpoint slots", &v1.CplanePluginScope{EndpointSlots: []uint32{32}}, true},
		{"prefix-sid sub-sub-tlvs", &v1.CplanePluginScope{PrefixSidSubSubTlvs: []uint32{2}}, true},
		{"large community admins", &v1.CplanePluginScope{LargeCommunityAdmins: []uint32{65000}}, true},
		{"opaque families", &v1.CplanePluginScope{OpaqueFamilies: []string{"foo"}}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := hasCplaneScope(tc.scope); got != tc.want {
				t.Errorf("hasCplaneScope = %t, want %t", got, tc.want)
			}
		})
	}
}

func TestCplanePluginStateLabel(t *testing.T) {
	input := &v1.CplaneInputPolicy{}
	for _, tc := range []struct {
		name string
		stat *v1.CplanePluginStat
		want string
	}{
		{"no input", &v1.CplanePluginStat{}, "running"},
		{"input replayed", &v1.CplanePluginStat{Input: input, InputReady: true}, "running"},
		{"input replaying", &v1.CplanePluginStat{Input: input}, "replaying"},
		{"input fault without an input", &v1.CplanePluginStat{InputFault: "unknown locator"}, "input-incomplete"},
		{"cleanup pending", &v1.CplanePluginStat{CleanupPending: true}, "cleanup-pending"},
		// Of several conditions the label names one: an input fault explains
		// why a replay has not finished, and a pending cleanup outranks both.
		{"input fault while replaying", &v1.CplanePluginStat{Input: input, InputFault: "unknown locator"}, "input-incomplete"},
		{"cleanup pending with an input fault", &v1.CplanePluginStat{Input: input, InputFault: "unknown locator", CleanupPending: true}, "cleanup-pending"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := cplanePluginStateLabel(tc.stat); got != tc.want {
				t.Errorf("cplanePluginStateLabel = %q, want %q", got, tc.want)
			}
		})
	}

	// A dead plugin is reported as stopped whatever else is pending: nothing
	// feeds it any more.
	for _, input := range []*v1.CplaneInputPolicy{nil, input} {
		for _, ready := range []bool{false, true} {
			for _, fault := range []string{"", "boom"} {
				for _, cleanup := range []bool{false, true} {
					stat := &v1.CplanePluginStat{Dead: true, Input: input, InputReady: ready, InputFault: fault, CleanupPending: cleanup}
					if got := cplanePluginStateLabel(stat); got != "stopped" {
						t.Errorf("cplanePluginStateLabel(%v) = %q, want stopped", stat, got)
					}
				}
			}
		}
	}
}

func TestNativeImplementationLabel(t *testing.T) {
	if got := nativeImplementationLabel(&v1.CplanePluginStat{}); got != "-" {
		t.Errorf("nativeImplementationLabel = %q, want -", got)
	}
	got := nativeImplementationLabel(&v1.CplanePluginStat{NativeId: "mup-composition", NativeVersion: "2"})
	if got != "mup-composition@2" {
		t.Errorf("nativeImplementationLabel = %q", got)
	}
}

func TestFormatSlotsAndBehaviors(t *testing.T) {
	if got := formatSlots([]uint32{16, 32, 63}); strings.Join(got, ",") != "16,32,63" {
		t.Errorf("formatSlots = %v", got)
	}
	if got := formatSlots(nil); len(got) != 0 {
		t.Errorf("formatSlots(nil) = %v", got)
	}
	if got := formatBehaviors(nil); got != "-" {
		t.Errorf("formatBehaviors(nil) = %q, want -", got)
	}
	if got := formatBehaviors([]uint32{0x8001, 0x13}); got != "0x8001,0x0013" {
		t.Errorf("formatBehaviors = %q, want hex codepoints", got)
	}
}

func TestFormatSince(t *testing.T) {
	if got := formatSince(time.Time{}, false); got != "-" {
		t.Errorf("formatSince(unset) = %q, want -", got)
	}
	if got := formatSince(time.Time{}, true); got != "-" {
		t.Errorf("formatSince(zero) = %q, want -", got)
	}
	// A timestamp ahead of the local clock must not render as a negative
	// duration.
	if got := formatSince(time.Now().Add(time.Hour), true); got != "0s" {
		t.Errorf("formatSince(future) = %q, want 0s", got)
	}
	for _, tc := range []struct {
		name      string
		ago, want time.Duration
	}{
		{"seconds", 30 * time.Second, 30 * time.Second},
		{"rounded up", 30*time.Second + 600*time.Millisecond, 31 * time.Second},
		{"minutes", 90 * time.Second, 90 * time.Second},
		{"hours", 2*time.Hour + 30*time.Minute + 45*time.Second, 2*time.Hour + 30*time.Minute + 45*time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			since := time.Now().Add(-tc.ago).Round(0)
			checkSince(t, formatSince(since, true), since, tc.want)
		})
	}
}

// checkSince checks an uptime just rendered for since: whole seconds, no less
// than want, what it was when the test picked since, and no more than the
// nearest second by now. since carries no monotonic reading (Round(0)), as a
// protobuf timestamp does not, so both sides follow the wall clock.
func checkSince(t *testing.T, got string, since time.Time, want time.Duration) {
	t.Helper()
	limit := time.Since(since).Round(time.Second)
	age, err := time.ParseDuration(got)
	if err != nil || age%time.Second != 0 || age < want || age > limit {
		t.Errorf("uptime = %q (err %v), want whole seconds between %v and %v", got, err, want, limit)
	}
}

func TestPrintCplanePluginInputs(t *testing.T) {
	out, err := captureStdout(t, func() error {
		printCplanePluginInputs([]*v1.CplanePluginStat{
			// No input policy: nothing to report.
			{Name: "plain"},
			{Name: "p1", Input: &v1.CplaneInputPolicy{}, InputReady: true, AppliedRevision: 3, DesiredRevision: 3},
			{Name: "p2", Input: &v1.CplaneInputPolicy{}, AppliedRevision: 3, DesiredRevision: 4, InputFault: "unknown VRF", OutputFailure: "write failed", CleanupPending: true},
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	want := "p1 input_ready=true revision=3/3 cleanup_pending=false\n" +
		"p2 input_ready=false revision=3/4 cleanup_pending=true\n" +
		"  input: unknown VRF\n  output: write failed\n"
	if out != want {
		t.Errorf("inputs output:\n%q\nwant:\n%q", out, want)
	}
}

func TestPrintCplaneScopes(t *testing.T) {
	out, err := captureStdout(t, func() error {
		return printCplaneScopes([]*v1.CplanePluginStat{
			{Name: "plain"},
			{Name: "p1", Scope: &v1.CplanePluginScope{
				Locators: []string{"loc1", "loc2"}, Vrfs: []string{"va"},
				HeadendPrefixes: []string{"10.0.0.0/24"}, HeadendV4Slots: []uint32{16},
				HeadendV6Slots: []uint32{17}, EndpointSlots: []uint32{32},
				PrefixSidSubSubTlvs: []uint32{2}, LargeCommunityAdmins: []uint32{65000},
				OpaqueFamilies:    []string{"foo"},
				AdvertisePrefixes: []string{"2001:db8::1/128"}, Observe: []string{"link:svc0"},
			}},
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	rows := scopeRows(t, out)
	if len(rows) != 1 {
		t.Fatalf("scope block has %d rows, want only the scoped plugin:\n%s", len(rows), out)
	}
	want := map[string]string{
		"NAME": "p1", "LOCATORS": "loc1,loc2", "VRFS": "va", "HEADEND PREFIXES": "10.0.0.0/24",
		"HEADEND V4 SLOTS": "16", "HEADEND V6 SLOTS": "17", "ENDPOINT SLOTS": "32",
		"PREFIX-SID SUB-SUB-TLVS": "2", "LARGE COMMUNITY ADMINS": "65000", "OPAQUE FAMILIES": "foo",
		"ADVERTISE PREFIXES": "2001:db8::1/128", "OBSERVE": "link:svc0",
	}
	for col, w := range want {
		if rows[0][col] != w {
			t.Errorf("%s = %q, want %q", col, rows[0][col], w)
		}
	}

	// Nothing scoped: no heading and no table.
	out, err = captureStdout(t, func() error {
		return printCplaneScopes([]*v1.CplanePluginStat{{Name: "plain"}})
	})
	if err != nil {
		t.Fatal(err)
	}
	if out != "" {
		t.Errorf("unscoped report printed:\n%s", out)
	}
}

func TestPrintUnrestoredCplanePlugins(t *testing.T) {
	const up = 2*time.Hour + 45*time.Second
	since := time.Now().Add(-up).Round(0)
	out, err := captureStdout(t, func() error {
		return printUnrestoredCplanePlugins([]*v1.UnrestoredCplanePlugin{
			{Name: "dead", EndpointBehaviors: []uint32{0x8002}, Reason: "locator missing",
				Since: timestamppb.New(since)},
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	wantLines(t, out, "Plugins that could not be restored")
	table := out[strings.Index(out, "NAME"):]
	rows := tableRows(t, table)
	if len(rows) != 1 || rows[0]["NAME"] != "dead" || rows[0]["BEHAVIORS"] != "0x8002" || rows[0]["REASON"] != "locator missing" {
		t.Fatalf("unrestored row = %v", rows)
	}
	checkSince(t, rows[0]["SINCE"], since, up)
}

// scopeRows returns the rows of the "Scopes:" block of a stats report, or of
// a bare printCplaneScopes output.
func scopeRows(t *testing.T, out string) []map[string]string {
	t.Helper()
	i := strings.Index(out, "Scopes:\n")
	if i < 0 {
		return nil
	}
	block := out[i+len("Scopes:\n"):]
	if end := strings.Index(block, "\n\n"); end >= 0 {
		block = block[:end]
	}
	var table []string
	for _, line := range strings.Split(block, "\n") {
		// The per-plugin input lines follow the scope table without a blank
		// line of their own.
		if strings.Contains(line, " input_ready=") {
			break
		}
		if line != "" {
			table = append(table, line)
		}
	}
	return tableRows(t, strings.Join(table, "\n"))
}

// A failing RPC fails the command for every control-plane verb.
func TestCplanePluginCommandsFailWhenTheServerDoes(t *testing.T) {
	err := errors.New("plugin service unavailable")
	rpcs := []fakeRPC{
		&rpc[v1.CplanePluginRegisterRequest, v1.CplanePluginRegisterResponse]{procedure: vinberov1connect.PluginServiceCplanePluginRegisterProcedure, err: err},
		&rpc[v1.CplanePluginUnregisterRequest, v1.CplanePluginUnregisterResponse]{procedure: vinberov1connect.PluginServiceCplanePluginUnregisterProcedure, err: err},
		&rpc[v1.CplanePluginForgetRequest, v1.CplanePluginForgetResponse]{procedure: vinberov1connect.PluginServiceCplanePluginForgetProcedure, err: err},
		&rpc[v1.CplanePluginListRequest, v1.CplanePluginListResponse]{procedure: vinberov1connect.PluginServiceCplanePluginListProcedure, err: err},
		&rpc[v1.CplanePluginStatsRequest, v1.CplanePluginStatsResponse]{procedure: vinberov1connect.PluginServiceCplanePluginStatsProcedure, err: err},
	}
	checkFails(t, vinberoCLI(t, rpcs...), err, [][]string{
		{"plugin", "cplane", "register", "--name", "p1"},
		{"plugin", "cplane", "unregister", "--name", "p1"},
		{"plugin", "cplane", "forget", "--name", "p1"},
		{"plugin", "cplane", "list"},
		{"plugin", "cplane", "stats"},
	})
}

func TestRegisterWarnsAboutShortTicks(t *testing.T) {
	register := &rpc[v1.CplanePluginRegisterRequest, v1.CplanePluginRegisterResponse]{procedure: vinberov1connect.PluginServiceCplanePluginRegisterProcedure}
	run := vinberoCLI(t, register)
	for _, ms := range []string{"0", "1", "99", "100"} {
		_, stderr, err := run("plugin", "cplane", "register", "--name", "p", "--native", "impl", "--tick-ms", ms)
		want := ms == "1" || ms == "99"
		if err != nil || strings.Contains(stderr, "--tick-ms") != want || (want && !strings.Contains(stderr, "100")) {
			t.Errorf("--tick-ms %s: stderr=%q err=%v", ms, stderr, err)
		}
	}
}
