package cli

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"
)

// fakeRPC is one unary RPC served by the in-process server the CLI tests
// run against.
type fakeRPC interface {
	route(mux *http.ServeMux)
	request() proto.Message // last request received, nil before any call
	callCount() int         // requests received since the last reset
	reset()
}

// rpc records the request it was sent and answers with resp (an empty
// message when nil), or fails with err.
type rpc[Req, Resp any] struct {
	procedure string
	got       *Req
	calls     int
	resp      *Resp
	err       error
}

func (r *rpc[Req, Resp]) serve(_ context.Context, req *connect.Request[Req]) (*connect.Response[Resp], error) {
	r.got, r.calls = req.Msg, r.calls+1
	if r.err != nil {
		return nil, r.err
	}
	if r.resp == nil {
		return connect.NewResponse(new(Resp)), nil
	}
	return connect.NewResponse(r.resp), nil
}

func (r *rpc[Req, Resp]) route(mux *http.ServeMux) {
	mux.Handle(r.procedure, connect.NewUnaryHandler(r.procedure, r.serve))
}

func (r *rpc[Req, Resp]) request() proto.Message {
	if r.got == nil {
		return nil
	}
	return any(r.got).(proto.Message)
}

func (r *rpc[Req, Resp]) callCount() int { return r.calls }

func (r *rpc[Req, Resp]) reset() { r.got, r.calls = nil, 0 }

// runner runs the vinbero CLI and returns what it printed.
type runner = func(args ...string) (stdout, stderr string, err error)

// vinberoCLI starts an in-process Connect server for rpcs and returns a
// runner for the vinbero CLI pointed at it, as in TestHeadendV4VRFFlag.
func vinberoCLI(t *testing.T, rpcs ...fakeRPC) runner {
	t.Helper()
	mux := http.NewServeMux()
	for _, r := range rpcs {
		r.route(mux)
	}
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return func(args ...string) (string, string, error) {
		var stdout string
		stderr, err := captureStderr(t, func() error {
			var runErr error
			stdout, runErr = captureStdout(t, func() error {
				return NewApp().Run(append([]string{"vinbero", "-s", srv.URL}, args...))
			})
			return runErr
		})
		return stdout, stderr, err
	}
}

func captureStderr(t *testing.T, run func() error) (string, error) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	saved := os.Stderr
	os.Stderr = w
	runErr := run()
	os.Stderr = saved
	_ = w.Close()
	out, _ := io.ReadAll(r)
	return string(out), runErr
}

// requestCase is one command line and the request it must send to rpc
// (the first of the served RPCs when nil).
type requestCase struct {
	name string
	args []string
	rpc  fakeRPC
	want proto.Message
}

// checkRequests runs each case against a server that serves rpcs and
// compares the whole request message, so a dropped, swapped or defaulted
// field fails the case, and so does a second request to the same RPC.
func checkRequests(t *testing.T, rpcs []fakeRPC, cases []requestCase) {
	t.Helper()
	run := vinberoCLI(t, rpcs...)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, r := range rpcs {
				r.reset()
			}
			if _, _, err := run(tc.args...); err != nil {
				t.Fatalf("%v: %v", tc.args, err)
			}
			target := tc.rpc
			if target == nil {
				target = rpcs[0]
			}
			if got := target.request(); got == nil || !proto.Equal(got, tc.want) {
				t.Errorf("%v sent\n %v\nwant\n %v", tc.args, got, tc.want)
			}
			if n := target.callCount(); n != 1 {
				t.Errorf("%v sent %d requests, want 1", tc.args, n)
			}
		})
	}
}

// rejectCase is a command line the CLI must refuse before sending anything.
type rejectCase struct {
	name    string
	args    []string
	wantErr string
}

func checkRejected(t *testing.T, r fakeRPC, cases []rejectCase) {
	t.Helper()
	run := vinberoCLI(t, r)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r.reset()
			_, _, err := run(tc.args...)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("%v: err = %v, want one containing %q", tc.args, err, tc.wantErr)
			}
			if r.request() != nil {
				t.Errorf("%v sent a request: %v", tc.args, r.request())
			}
		})
	}
}

// checkFails runs each command line and checks that it fails with the error
// the server returned and prints nothing on stdout, where it would report
// success. An error from anywhere else, such as a flag the command no longer
// has, means the RPC was never reached and fails the check.
func checkFails(t *testing.T, run runner, serverErr error, cmds [][]string) {
	t.Helper()
	for _, args := range cmds {
		out, _, err := run(args...)
		if err == nil || !strings.Contains(err.Error(), serverErr.Error()) {
			t.Errorf("%v: err = %v, want the server's %q", args, err, serverErr)
		}
		if out != "" {
			t.Errorf("%v printed %q after the RPC failed", args, out)
		}
	}
}

var tableHeaderCell = regexp.MustCompile(`\S+(?: \S+)*`)

// tableRows reads printTable output: the first line is the header, and each
// later line becomes a map from header name to the cell cut at that header's
// column offset. A value printed under the wrong column, or a row that is
// not aligned with the header, comes out as a wrong cell.
func tableRows(t *testing.T, out string) []map[string]string {
	t.Helper()
	lines := strings.Split(strings.TrimRight(out, "\n"), "\n")
	header := lines[0]
	cols := tableHeaderCell.FindAllStringIndex(header, -1)
	var rows []map[string]string
	for _, line := range lines[1:] {
		row := map[string]string{}
		for i, col := range cols {
			end := len(line)
			if i+1 < len(cols) && cols[i+1][0] < end {
				end = cols[i+1][0]
				if line[end-1] != ' ' {
					t.Errorf("row %q runs into column %q", line, header[cols[i+1][0]:cols[i+1][1]])
				}
			}
			cell := ""
			if col[0] < end {
				cell = strings.TrimSpace(line[col[0]:end])
			}
			row[header[col[0]:col[1]]] = cell
		}
		rows = append(rows, row)
	}
	return rows
}

// checkRows compares tableRows output with want, row by row and column by
// column; columns not named in want are not checked.
func checkRows(t *testing.T, out string, want []map[string]string) {
	t.Helper()
	got := tableRows(t, out)
	if len(got) != len(want) {
		t.Fatalf("table has %d rows, want %d:\n%s", len(got), len(want), out)
	}
	for i := range want {
		for col, w := range want[i] {
			if g, ok := got[i][col]; !ok || g != w {
				t.Errorf("row %d %s = %q, want %q\n%s", i, col, g, w, out)
			}
		}
	}
}

// decodeJSON decodes --json output into v, failing the test when it is not
// a single JSON document of that shape.
func decodeJSON(t *testing.T, out string, v any) {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(out))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		t.Fatalf("output is not JSON of %T: %v\n%s", v, err, out)
	}
	if dec.More() {
		t.Fatalf("output has more than one JSON document:\n%s", out)
	}
}

// outputCase is a command line and its exact stdout.
type outputCase struct {
	args []string
	want string
}

func checkOutputs(t *testing.T, run runner, cases []outputCase) {
	t.Helper()
	for _, tc := range cases {
		if out, _, err := run(tc.args...); err != nil || out != tc.want {
			t.Errorf("%v: out=%q err=%v, want %q", tc.args, out, err, tc.want)
		}
	}
}

// checkJSON runs args with --json and checks that the output decodes back to
// want, a proto message or a slice of them, field for field.
func checkJSON(t *testing.T, run runner, want any, args ...string) {
	t.Helper()
	out, _, err := run(append([]string{"--json"}, args...)...)
	if err != nil {
		t.Fatalf("--json %v: %v", args, err)
	}
	got := reflect.New(reflect.TypeOf(want))
	decodeJSON(t, out, got.Interface())
	g, w := reflect.ValueOf(got.Elem().Interface()), reflect.ValueOf(want)
	if g.Kind() != reflect.Slice {
		g, w = reflect.ValueOf([]any{g.Interface()}), reflect.ValueOf([]any{want})
	}
	equal := g.Len() == w.Len()
	for i := 0; equal && i < g.Len(); i++ {
		equal = proto.Equal(g.Index(i).Interface().(proto.Message), w.Index(i).Interface().(proto.Message))
	}
	if !equal {
		t.Errorf("--json %v printed\n%s\nwant %v", args, out, want)
	}
}

func wantLines(t *testing.T, out string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(out, w) {
			t.Errorf("output does not contain %q:\n%s", w, out)
		}
	}
}
