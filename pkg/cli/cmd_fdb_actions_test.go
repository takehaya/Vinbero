package cli

import (
	"errors"
	"math"
	"testing"
	"time"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/api/vinbero/v1/vinberov1connect"
	"google.golang.org/protobuf/proto"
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
			// A static entry never ages out, so the daemon reports no age.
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

// AGE is the age the daemon measured. last_seen is on the clock of the
// daemon's host, so whatever its value says next to this host's uptime, it
// must not change the column; a daemon that sends no age_ns shows no age.
func TestFdbListShowsAgeMeasuredByDaemon(t *testing.T) {
	age := func(d time.Duration) *uint64 { return proto.Uint64(uint64(d)) }
	list := &rpc[v1.FdbListRequest, v1.FdbListResponse]{procedure: vinberov1connect.FdbServiceFdbListProcedure,
		resp: &v1.FdbListResponse{Entries: []*v1.FdbEntry{
			// The daemon's host booted long after this one.
			{BdId: 10, Mac: "aa:bb:cc:dd:ee:01", Oif: 7, LastSeen: 1, AgeNs: age(5 * time.Second)},
			// The daemon's host has been up far longer than this one.
			{BdId: 10, Mac: "aa:bb:cc:dd:ee:02", Oif: 7, LastSeen: math.MaxInt64, AgeNs: age(90 * time.Second)},
			{BdId: 10, Mac: "aa:bb:cc:dd:ee:03", IsRemote: true, LastSeen: 1, AgeNs: age(0)},
			{BdId: 10, Mac: "aa:bb:cc:dd:ee:04", Oif: 7, LastSeen: 1},
		}}}
	run := vinberoCLI(t, list)
	out, _, err := run("fdb", "list")
	if err != nil {
		t.Fatal(err)
	}
	checkRows(t, out, []map[string]string{
		{"MAC": "aa:bb:cc:dd:ee:01", "AGE": "5s"},
		{"MAC": "aa:bb:cc:dd:ee:02", "AGE": "1m30s"},
		{"MAC": "aa:bb:cc:dd:ee:03", "AGE": "0s"},
		{"MAC": "aa:bb:cc:dd:ee:04", "AGE": "-"},
	})
	checkJSON(t, run, list.resp.Entries, "fdb", "list")
}

func TestFormatAge(t *testing.T) {
	for _, tc := range []struct {
		age  time.Duration
		want string
	}{
		{0, "0s"},
		{time.Second - 1, "0s"},
		{time.Second, "1s"},
		{time.Minute - 1, "59s"},
		{time.Minute, "1m0s"},
		{90 * time.Second, "1m30s"},
		{time.Hour - 1, "59m59s"},
		{time.Hour, "1h0m"},
		{2*time.Hour + 30*time.Minute, "2h30m"},
		{50 * time.Hour, "50h0m"},
	} {
		if got := formatAge(tc.age); got != tc.want {
			t.Errorf("formatAge(%v) = %q, want %q", tc.age, got, tc.want)
		}
	}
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
