package cli

import (
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/api/vinbero/v1/vinberov1connect"
)

func TestStatsShowAndReset(t *testing.T) {
	counters := []*v1.StatsCounter{{Name: "RX_PACKETS", Packets: 10, Bytes: 1500}, {Name: "DROP", Packets: 1, Bytes: 64}}
	show := &rpc[v1.StatsShowRequest, v1.StatsShowResponse]{procedure: vinberov1connect.StatsServiceStatsShowProcedure,
		resp: &v1.StatsShowResponse{Counters: counters}}
	reset := &rpc[v1.StatsResetRequest, v1.StatsResetResponse]{procedure: vinberov1connect.StatsServiceStatsResetProcedure}
	run := vinberoCLI(t, show, reset)

	out, _, err := run("stats", "show")
	if err != nil {
		t.Fatal(err)
	}
	checkRows(t, out, []map[string]string{
		{"COUNTER": "RX_PACKETS", "PACKETS": "10", "BYTES": "1500"},
		{"COUNTER": "DROP", "PACKETS": "1", "BYTES": "64"},
	})
	checkJSON(t, run, counters, "stats", "show")
	checkOutputs(t, run, []outputCase{{[]string{"stats", "reset"}, "Stats counters reset.\n"}})
	if reset.calls != 1 {
		t.Errorf("stats reset made %d calls", reset.calls)
	}
}

func TestStatsSlotRequests(t *testing.T) {
	show := &rpc[v1.StatsSlotShowRequest, v1.StatsSlotShowResponse]{procedure: vinberov1connect.StatsServiceStatsSlotShowProcedure}
	reset := &rpc[v1.StatsSlotResetRequest, v1.StatsSlotResetResponse]{procedure: vinberov1connect.StatsServiceStatsSlotResetProcedure}
	checkRequests(t, []fakeRPC{show, reset}, []requestCase{
		// No --type means every map type.
		{name: "show all types", rpc: show, args: []string{"stats", "slot", "show"}, want: &v1.StatsSlotShowRequest{}},
		{name: "show endpoint with empty slots", rpc: show, args: []string{"stats", "slot", "show", "--type", "endpoint", "--all"},
			want: &v1.StatsSlotShowRequest{MapTypes: []string{"endpoint"}, IncludeEmpty: true}},
		{name: "reset all types", rpc: reset, args: []string{"stats", "slot", "reset"}, want: &v1.StatsSlotResetRequest{}},
		{name: "reset one type", rpc: reset, args: []string{"stats", "slot", "reset", "--type", "headend_v4"},
			want: &v1.StatsSlotResetRequest{MapTypes: []string{"headend_v4"}}},
	})
	checkOutputs(t, vinberoCLI(t, reset), []outputCase{{[]string{"stats", "slot", "reset"}, "Slot stats counters reset.\n"}})
}

// --plugin-only keeps the plugin slots (endpoint from 32, headend from 16);
// --top N keeps the N slots with the most packets, busiest first.
func TestStatsSlotShowFilters(t *testing.T) {
	entry := func(mapType string, slot uint32, name string, packets uint64) *v1.SlotStatsEntry {
		return &v1.SlotStatsEntry{MapType: mapType, Slot: slot, Name: name, Packets: packets, Bytes: packets * 100}
	}
	show := &rpc[v1.StatsSlotShowRequest, v1.StatsSlotShowResponse]{procedure: vinberov1connect.StatsServiceStatsSlotShowProcedure}
	run := vinberoCLI(t, show)
	for _, tc := range []struct {
		name    string
		entries []*v1.SlotStatsEntry
		args    []string
		want    []string // NAME column, in order
	}{
		{name: "server order without filters",
			entries: []*v1.SlotStatsEntry{entry("endpoint", 8, "End.DT4", 5), entry("endpoint", 32, "plugin:a", 50), entry("headend_v4", 2, "H.Encaps", 20)},
			want:    []string{"End.DT4", "plugin:a", "H.Encaps"}},
		{name: "plugin slots only",
			entries: []*v1.SlotStatsEntry{
				entry("endpoint", 31, "last builtin", 1), entry("endpoint", 32, "plugin:a", 1),
				entry("headend_v4", 15, "v4 builtin", 1), entry("headend_v4", 16, "plugin:b", 1),
				entry("headend_v6", 16, "plugin:c", 1), entry("headend_l2", 15, "l2 builtin", 1),
				entry("headend_l2", 16, "plugin:d", 1), entry("service_return", 1, "End.AS", 1)},
			args: []string{"--plugin-only"},
			want: []string{"plugin:a", "plugin:b", "plugin:c", "plugin:d"}},
		{name: "top two by packets",
			entries: []*v1.SlotStatsEntry{entry("endpoint", 8, "five", 5), entry("endpoint", 32, "fifty", 50), entry("headend_v4", 2, "twenty", 20), entry("endpoint", 9, "seven", 7)},
			args:    []string{"--top", "2"},
			want:    []string{"fifty", "twenty"}},
		{name: "top larger than the list sorts it",
			entries: []*v1.SlotStatsEntry{entry("endpoint", 8, "five", 5), entry("endpoint", 32, "fifty", 50), entry("headend_v4", 2, "twenty", 20)},
			args:    []string{"--top", "10"},
			want:    []string{"fifty", "twenty", "five"}},
		{name: "plugin-only then top",
			entries: []*v1.SlotStatsEntry{entry("endpoint", 8, "builtin", 900), entry("endpoint", 32, "plugin:a", 5), entry("endpoint", 33, "plugin:b", 7)},
			args:    []string{"--plugin-only", "--top", "1"},
			want:    []string{"plugin:b"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			show.resp = &v1.StatsSlotShowResponse{Entries: tc.entries}
			out, _, err := run(append([]string{"stats", "slot", "show"}, tc.args...)...)
			if err != nil {
				t.Fatal(err)
			}
			rows := tableRows(t, out)
			var names []string
			for _, r := range rows {
				names = append(names, r["NAME"])
			}
			if len(names) != len(tc.want) {
				t.Fatalf("rows %v, want %v", names, tc.want)
			}
			for i := range names {
				if names[i] != tc.want[i] {
					t.Fatalf("rows %v, want %v", names, tc.want)
				}
			}
		})
	}

	show.resp = &v1.StatsSlotShowResponse{Entries: []*v1.SlotStatsEntry{entry("endpoint", 8, "End.DT4", 5), entry("endpoint", 32, "plugin:a", 50)}}
	out, _, err := run("stats", "slot", "show")
	if err != nil {
		t.Fatal(err)
	}
	checkRows(t, out, []map[string]string{
		{"MAP": "endpoint", "SLOT": "8", "NAME": "End.DT4", "PACKETS": "5", "BYTES": "500"},
		{"MAP": "endpoint", "SLOT": "32", "NAME": "plugin:a", "PACKETS": "50", "BYTES": "5000"},
	})
	// The filters apply to --json output as well.
	checkJSON(t, run, show.resp.Entries[1:], "stats", "slot", "show", "--top", "1")
}
