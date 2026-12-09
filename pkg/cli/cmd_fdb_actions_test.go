package cli

import (
	"errors"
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
// tells an operator whether the entry is about to age out.
func TestFdbListShowsAgeOfLearnedEntry(t *testing.T) {
	now := monotonicNowNs()
	list := &rpc[v1.FdbListRequest, v1.FdbListResponse]{procedure: vinberov1connect.FdbServiceFdbListProcedure,
		resp: &v1.FdbListResponse{Entries: []*v1.FdbEntry{
			{BdId: 10, Mac: "aa:bb:cc:dd:ee:01", Oif: 7, LastSeen: now - uint64((2 * time.Hour).Nanoseconds())},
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
	// The clock is read again inside formatAge, so allow the second the
	// call may have crossed before the minute field would change.
	if age < 2*time.Hour || age >= 2*time.Hour+time.Minute {
		t.Errorf("AGE = %v, want about 2h", age)
	}
}

func TestFormatAge(t *testing.T) {
	for _, tc := range []struct {
		name     string
		ago      time.Duration
		min, max time.Duration
	}{
		// last_seen is read less than a second ago: too young to report.
		{name: "just seen", ago: 0, min: 0, max: time.Second},
		{name: "seconds", ago: 30 * time.Second, min: 30 * time.Second, max: 31 * time.Second},
		{name: "minutes", ago: 90 * time.Second, min: 90 * time.Second, max: 91 * time.Second},
		{name: "hours", ago: 2*time.Hour + 30*time.Minute, min: 2*time.Hour + 30*time.Minute, max: 2*time.Hour + 30*time.Minute + time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := formatAge(monotonicNowNs() - uint64(tc.ago))
			age, err := time.ParseDuration(got)
			if err != nil {
				t.Fatalf("formatAge = %q, not a duration: %v", got, err)
			}
			if age < tc.min || age >= tc.max {
				t.Errorf("formatAge = %q (%v), want [%v, %v)", got, age, tc.min, tc.max)
			}
		})
	}
	// A timestamp ahead of the monotonic clock (a stale value from another
	// boot, say) must not render as a negative age.
	if got := formatAge(monotonicNowNs() + uint64(time.Hour.Nanoseconds())); got != "0s" {
		t.Errorf("formatAge(future) = %q, want 0s", got)
	}
}

// monotonicNowNs is the same clock bpf_ktime_get_ns() reports, which is what
// an FDB entry's last_seen is taken from.
func monotonicNowNs() uint64 {
	var ts unix.Timespec
	_ = unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts)
	return uint64(ts.Sec)*1e9 + uint64(ts.Nsec)
}

// A failing RPC fails the command; none of these mutations may report
// success when the server refused or was unreachable.
func TestFdbCommandsFailWhenTheServerDoes(t *testing.T) {
	rpcs := []fakeRPC{
		&rpc[v1.FdbCreateRequest, v1.FdbCreateResponse]{procedure: vinberov1connect.FdbServiceFdbCreateProcedure, err: errFakeFdbRPC},
		&rpc[v1.FdbDeleteRequest, v1.FdbDeleteResponse]{procedure: vinberov1connect.FdbServiceFdbDeleteProcedure, err: errFakeFdbRPC},
		&rpc[v1.FdbFlushRequest, v1.FdbFlushResponse]{procedure: vinberov1connect.FdbServiceFdbFlushProcedure, err: errFakeFdbRPC},
		&rpc[v1.FdbListRequest, v1.FdbListResponse]{procedure: vinberov1connect.FdbServiceFdbListProcedure, err: errFakeFdbRPC},
	}
	run := vinberoCLI(t, rpcs...)
	for _, args := range [][]string{
		{"fdb", "create", "--bd-id", "10", "--mac", "aa:bb:cc:dd:ee:ff", "--oif", "7"},
		{"fdb", "delete", "--bd-id", "10", "--mac", "aa:bb:cc:dd:ee:ff"},
		{"fdb", "flush", "--yes"},
		{"fdb", "list"},
	} {
		if _, _, err := run(args...); err == nil {
			t.Errorf("%v exited 0 after the RPC failed", args)
		}
	}
}
