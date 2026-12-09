package cli

import (
	"regexp"
	"strings"
	"testing"
	"time"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/api/vinbero/v1/vinberov1connect"
)

func TestProberStatus(t *testing.T) {
	// 2023-11-14T22:13:27Z: the seconds read 27 in every time zone.
	lastReply := time.Unix(1_700_000_007, 0).UnixNano()
	status := &rpc[v1.ProberStatusRequest, v1.ProberStatusResponse]{procedure: vinberov1connect.ProberServiceProberStatusProcedure}
	run := vinberoCLI(t, status)

	status.resp = &v1.ProberStatusResponse{}
	checkOutputs(t, run, []outputCase{{[]string{"prober", "status"}, "prober is disabled (config prober.enable)\n"}})

	status.resp = &v1.ProberStatusResponse{Enabled: true, IntervalMs: 1000, Multiplier: 3, Paths: []*v1.ProbePathStatus{
		{GroupId: 1, PathIndex: 0, Dst: "fc00:2::1", Probeable: true, Up: true, Transitions: 2, RttUsec: 1500, LastReplyUnixNano: lastReply},
		{GroupId: 1, PathIndex: 1, Dst: "fc00:3::1", Probeable: true, MissStreak: 4, Transitions: 3},
		// No usable next hop: not probed, so pinned up.
		{GroupId: 2, PathIndex: 0, Up: true},
	}}
	out, _, err := run("prober", "status")
	if err != nil {
		t.Fatal(err)
	}
	head, table, _ := strings.Cut(out, "\n")
	if head != "interval 1000ms, multiplier 3" {
		t.Errorf("first line = %q", head)
	}
	checkRows(t, table, []map[string]string{
		{"GROUP": "1", "PATH": "0", "DST": "fc00:2::1", "STATE": "up", "MISS": "0", "FLAPS": "2", "RTT": "1.5ms"},
		{"GROUP": "1", "PATH": "1", "DST": "fc00:3::1", "STATE": "down", "MISS": "4", "FLAPS": "3", "RTT": "-", "LAST REPLY": "-"},
		{"GROUP": "2", "PATH": "0", "DST": "-", "STATE": "up (unprobed)", "MISS": "0", "FLAPS": "0", "RTT": "-", "LAST REPLY": "-"},
	})
	// The last reply is shown as a time of day in the local zone.
	if last := tableRows(t, table)[0]["LAST REPLY"]; !regexp.MustCompile(`^\d\d:\d\d:27$`).MatchString(last) {
		t.Errorf("LAST REPLY = %q, want the time of day of the reply", last)
	}
	checkJSON(t, run, status.resp, "prober", "status")
}
