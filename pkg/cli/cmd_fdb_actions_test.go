package cli

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"testing"
	"time"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/api/vinbero/v1/vinberov1connect"
	"golang.org/x/sys/unix"
)

var errFakeFdbRPC = errors.New("fdb service unavailable")

func TestFdbMutationCommands(t *testing.T) {
	create := &rpc[v1.FdbCreateRequest, v1.FdbCreateResponse]{procedure: vinberov1connect.FdbServiceFdbCreateProcedure}
	del := &rpc[v1.FdbDeleteRequest, v1.FdbDeleteResponse]{procedure: vinberov1connect.FdbServiceFdbDeleteProcedure}
	flush := &rpc[v1.FdbFlushRequest, v1.FdbFlushResponse]{procedure: vinberov1connect.FdbServiceFdbFlushProcedure,
		resp: &v1.FdbFlushResponse{DeletedCount: 2}}

	checkRequests(t, []fakeRPC{create, del, flush}, []requestCase{
		{name: "create static entry", rpc: create,
			args: []string{"fdb", "create", "--bd-id", "10", "--mac", "aa:bb:cc:dd:ee:ff", "--oif", "7"},
			want: &v1.FdbCreateRequest{BdId: 10, Mac: "aa:bb:cc:dd:ee:ff", Oif: 7}},
		{name: "delete entry", rpc: del,
			args: []string{"fdb", "delete", "--bd-id", "10", "--mac", "aa:bb:cc:dd:ee:ff"},
			want: &v1.FdbDeleteRequest{BdId: 10, Mac: "aa:bb:cc:dd:ee:ff"}},
		// A flush without --bd-id covers every BD, and a flush without
		// --keep-static removes static entries too.
		{name: "flush every BD", rpc: flush, args: []string{"fdb", "flush", "--yes"},
			want: &v1.FdbFlushRequest{}},
		{name: "flush one BD keeping static", rpc: flush,
			args: []string{"fdb", "flush", "--yes", "--bd-id", "10", "--keep-static"},
			want: &v1.FdbFlushRequest{BdId: 10, KeepStatic: true}},
	})

	checkOutputs(t, vinberoCLI(t, create, del, flush), []outputCase{
		{[]string{"fdb", "create", "--bd-id", "10", "--mac", "aa:bb:cc:dd:ee:ff", "--oif", "7"}, "Static FDB entry created.\n"},
		{[]string{"fdb", "delete", "--bd-id", "10", "--mac", "aa:bb:cc:dd:ee:ff"}, "FDB entry deleted.\n"},
		{[]string{"fdb", "flush", "--yes"}, "Flushed 2 FDB entries\n"},
	})

	// A BD ID or interface index wider than the request field is refused
	// before anything is sent; a flush without --yes is refused by the flag
	// parser.
	checkRejected(t, create, []rejectCase{
		{name: "bd-id past 32 bits", args: []string{"fdb", "create", "--bd-id", "4294967296", "--mac", "aa:bb:cc:dd:ee:ff", "--oif", "7"}, wantErr: "--bd-id"},
		{name: "oif past 32 bits", args: []string{"fdb", "create", "--bd-id", "10", "--mac", "aa:bb:cc:dd:ee:ff", "--oif", "4294967296"}, wantErr: "--oif"},
	})
	checkRejected(t, del, []rejectCase{
		{name: "delete bd-id past 32 bits", args: []string{"fdb", "delete", "--bd-id", "4294967296", "--mac", "aa:bb:cc:dd:ee:ff"}, wantErr: "--bd-id"},
	})
	checkRejected(t, flush, []rejectCase{
		{name: "flush without --yes", args: []string{"fdb", "flush"}, wantErr: `"yes"`},
		{name: "flush bd-id past 32 bits", args: []string{"fdb", "flush", "--yes", "--bd-id", "4294967296"}, wantErr: "--bd-id"},
	})
}

func TestFdbListTable(t *testing.T) {
	list := &rpc[v1.FdbListRequest, v1.FdbListResponse]{procedure: vinberov1connect.FdbServiceFdbListProcedure,
		resp: &v1.FdbListResponse{Entries: []*v1.FdbEntry{
			// A learned entry that has not been seen since boot has no age.
			{BdId: 10, Mac: "aa:bb:cc:dd:ee:01", Oif: 7},
			// A static entry never ages out, whatever last_seen says.
			{BdId: 11, Mac: "aa:bb:cc:dd:ee:02", Oif: 8, IsStatic: true, LastSeen: 1234},
			// A remote entry installed from BGP is also flagged static.
			{BdId: 12, Mac: "aa:bb:cc:dd:ee:03", IsRemote: true, IsStatic: true},
		}}}
	run := vinberoCLI(t, list)
	out, _, err := run("fdb", "list")
	if err != nil {
		t.Fatal(err)
	}
	checkRows(t, out, []map[string]string{
		{"BD_ID": "10", "MAC": "aa:bb:cc:dd:ee:01", "OIF": "7", "TYPE": "dynamic", "AGE": "-"},
		{"BD_ID": "11", "MAC": "aa:bb:cc:dd:ee:02", "OIF": "8", "TYPE": "static", "AGE": "-"},
		{"BD_ID": "12", "MAC": "aa:bb:cc:dd:ee:03", "OIF": "0", "TYPE": "remote", "AGE": "-"},
	})
	checkJSON(t, run, list.resp.Entries, "fdb", "list")
}

// A learned entry carries the time since it was last seen; age is what
// tells an operator whether the entry is about to age out. The offset stays
// far below the host's uptime so the test also runs on a freshly booted
// runner, where CLOCK_MONOTONIC itself is only seconds old.
func TestFdbListShowsAgeOfLearnedEntry(t *testing.T) {
	const elapsed = 5 * time.Second
	now := monotonicNowNs()
	if now < uint64(elapsed)+uint64(time.Second) {
		t.Skipf("CLOCK_MONOTONIC is %v since boot, too short to place a timestamp %v ago", time.Duration(now), elapsed)
	}
	list := &rpc[v1.FdbListRequest, v1.FdbListResponse]{procedure: vinberov1connect.FdbServiceFdbListProcedure,
		resp: &v1.FdbListResponse{Entries: []*v1.FdbEntry{
			{BdId: 10, Mac: "aa:bb:cc:dd:ee:01", Oif: 7, LastSeen: now - uint64(elapsed)},
		}}}
	out, _, err := vinberoCLI(t, list)("fdb", "list")
	if err != nil {
		t.Fatal(err)
	}
	rows := tableRows(t, out)
	if len(rows) != 1 {
		t.Fatalf("table has %d rows, want 1:\n%s", len(rows), out)
	}
	age, err := time.ParseDuration(rows[0]["AGE"])
	if err != nil {
		t.Fatalf("AGE %q is not a duration: %v", rows[0]["AGE"], err)
	}
	// The clock is read again inside formatAge, so the value is elapsed plus
	// at most what the command took.
	if limit := elapsed + time.Duration(monotonicNowNs()-now); age < elapsed || age > limit {
		t.Errorf("AGE = %v, want between %v and %v", age, elapsed, limit)
	}
}

func TestFormatAge(t *testing.T) {
	// last_seen is a CLOCK_MONOTONIC value, so a timestamp N ns ago only
	// exists once the host has been up that long. On a host up for less than
	// a case needs, the case is skipped instead of underflowing. The buckets
	// around an hour need more uptime than a CI runner has; they are in
	// TestFormatAgeHours.
	now := monotonicNowNs()
	for _, tc := range []struct {
		name string
		ago  time.Duration
		want string
	}{
		// last_seen is read less than a second ago: too young to report.
		{name: "just seen", ago: 0, want: "0s"},
		{name: "seconds", ago: 5 * time.Second, want: "5s"},
		// The minute-and-seconds form starts at 60s, not 59s.
		{name: "just under a minute", ago: time.Minute - 100*time.Millisecond, want: "59s"},
		{name: "one minute", ago: 60 * time.Second, want: "1m0s"},
		{name: "minutes", ago: 90 * time.Second, want: "1m30s"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if now < uint64(tc.ago)+uint64(time.Second) {
				t.Skipf("CLOCK_MONOTONIC is %v since boot, too short to place a timestamp %v ago", time.Duration(now), tc.ago)
			}
			if got := formatAgeAgo(tc.ago); got != tc.want {
				t.Errorf("formatAge(%v ago) = %q, want %q", tc.ago, got, tc.want)
			}
		})
	}
	// A timestamp ahead of the monotonic clock (a stale value from another
	// boot, say) must not render as a negative age.
	if got := formatAge(now + uint64(time.Hour.Nanoseconds())); got != "0s" {
		t.Errorf("formatAge(future) = %q, want 0s", got)
	}
}

// The hour-and-minute form starts at one hour, and its minutes are those past
// the hour. The cases need hours of uptime. A host that has not been up that
// long, as a CI runner, runs this test again in a time namespace whose
// CLOCK_MONOTONIC is ahead, which takes root.
func TestFormatAgeHours(t *testing.T) {
	const uptime = 2*time.Hour + 31*time.Minute
	if monotonicNowNs() < uint64(uptime) {
		runWithUptime(t, uptime)
		return
	}
	for _, tc := range []struct {
		name string
		ago  time.Duration
		want string
	}{
		{name: "just under an hour", ago: time.Hour - 100*time.Millisecond, want: "59m59s"},
		{name: "one hour", ago: time.Hour, want: "1h0m"},
		{name: "hours and minutes", ago: 2*time.Hour + 30*time.Minute, want: "2h30m"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := formatAgeAgo(tc.ago); got != tc.want {
				t.Errorf("formatAge(%v ago) = %q, want %q", tc.ago, got, tc.want)
			}
		})
	}
}

// formatAgeAgo formats the age of a timestamp taken ago before now. formatAge
// reads the clock itself; a call that was held up between the two reads is
// repeated, so the result is for ago plus less than 10ms.
func formatAgeAgo(ago time.Duration) string {
	for {
		now := monotonicNowNs()
		got := formatAge(now - uint64(ago))
		if monotonicNowNs()-now < uint64(10*time.Millisecond) {
			return got
		}
	}
}

// runWithUptime runs the calling test again in a child process whose
// CLOCK_MONOTONIC is at least uptime past the host's, and fails the test when
// the child does. Root that cannot create the namespace is a failure, not a
// skip, so the test cannot stop running on CI unnoticed.
func runWithUptime(t *testing.T, uptime time.Duration) {
	t.Helper()
	const childEnv = "VINBERO_CLI_TEST_TIME_NAMESPACE"
	if os.Getenv(childEnv) != "" {
		t.Fatalf("CLOCK_MONOTONIC is %v in the time namespace, want at least %v", time.Duration(monotonicNowNs()), uptime)
	}
	if os.Geteuid() != 0 {
		t.Skipf("CLOCK_MONOTONIC is %v since boot, want %v; a time namespace needs root", time.Duration(monotonicNowNs()), uptime)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("unshare", "--time", fmt.Sprintf("--monotonic=%d", int(uptime.Seconds())), "--fork", "--kill-child",
		exe, "-test.run=^"+t.Name()+"$", "-test.v")
	cmd.Env = append(os.Environ(), childEnv+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("in a time namespace: %v\n%s", err, out)
	}
	t.Logf("in a time namespace:\n%s", out)
}

// monotonicNowNs is the same clock bpf_ktime_get_ns() reports, which is what
// an FDB entry's last_seen is taken from.
func monotonicNowNs() uint64 {
	var ts unix.Timespec
	_ = unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts)
	return uint64(ts.Sec)*1e9 + uint64(ts.Nsec)
}

// A failing RPC fails the command; none of these commands may report success
// when the server returned an error.
func TestFdbCommandsFailWhenTheServerDoes(t *testing.T) {
	rpcs := []fakeRPC{
		&rpc[v1.FdbCreateRequest, v1.FdbCreateResponse]{procedure: vinberov1connect.FdbServiceFdbCreateProcedure, err: errFakeFdbRPC},
		&rpc[v1.FdbDeleteRequest, v1.FdbDeleteResponse]{procedure: vinberov1connect.FdbServiceFdbDeleteProcedure, err: errFakeFdbRPC},
		&rpc[v1.FdbFlushRequest, v1.FdbFlushResponse]{procedure: vinberov1connect.FdbServiceFdbFlushProcedure, err: errFakeFdbRPC},
		&rpc[v1.FdbListRequest, v1.FdbListResponse]{procedure: vinberov1connect.FdbServiceFdbListProcedure, err: errFakeFdbRPC},
	}
	checkFails(t, vinberoCLI(t, rpcs...), errFakeFdbRPC, [][]string{
		{"fdb", "create", "--bd-id", "10", "--mac", "aa:bb:cc:dd:ee:ff", "--oif", "7"},
		{"fdb", "delete", "--bd-id", "10", "--mac", "aa:bb:cc:dd:ee:ff"},
		{"fdb", "flush", "--yes"},
		{"fdb", "list"},
	})
}
