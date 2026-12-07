package cli

import (
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/urfave/cli/v2"
)

func TestUint32Flag(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want uint32
		// errValue is the decimal value the error must name; empty means no error.
		errValue string
	}{
		{name: "unset", want: 0},
		{name: "zero", args: []string{"--n", "0"}, want: 0},
		{name: "small", args: []string{"--n", "7"}, want: 7},
		{name: "max", args: []string{"--n", "4294967295"}, want: math.MaxUint32},
		{name: "max plus one wraps to 0", args: []string{"--n", "4294967296"}, errValue: "4294967296"},
		{name: "wraps to 7", args: []string{"--n", "4294967303"}, errValue: "4294967303"},
		{name: "hex wraps to 7", args: []string{"--n", "0x100000007"}, errValue: "4294967303"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got uint32
			var gotErr error
			app := &cli.App{
				Flags: []cli.Flag{&cli.UintFlag{Name: "n"}},
				Action: func(c *cli.Context) error {
					got, gotErr = uint32Flag(c, "n")
					return nil
				},
			}
			if err := app.Run(append([]string{"test"}, tt.args...)); err != nil {
				t.Fatalf("flag parsing failed: %v", err)
			}
			if tt.errValue == "" {
				if gotErr != nil {
					t.Fatalf("uint32Flag(%v) = %v, want no error", tt.args, gotErr)
				}
				if got != tt.want {
					t.Fatalf("uint32Flag(%v) = %d, want %d", tt.args, got, tt.want)
				}
				return
			}
			if gotErr == nil {
				t.Fatalf("uint32Flag(%v) = %d, want an out-of-range error", tt.args, got)
			}
			if msg := gotErr.Error(); !strings.Contains(msg, "--n") || !strings.Contains(msg, tt.errValue) {
				t.Fatalf("error %q does not name the flag and the value %s", msg, tt.errValue)
			}
		})
	}
}

// A value that does not fit the uint32 request field fails the command
// before any request is sent. Without the check it would wrap and reach the
// daemon as a different, valid-looking number.
func TestOutOfRangeUint32FlagSendsNoRequest(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		http.Error(w, "test server", http.StatusTeapot)
	}))
	defer srv.Close()

	tests := []struct {
		name string
		cmd  []string
		flag string
		bad  string
	}{
		{
			name: "sid create args-offset wraps to 7",
			cmd:  []string{"sid", "create", "--action", "END_M_GTP6_E", "--trigger-prefix", "fc00:1::/56"},
			flag: "args-offset",
			bad:  "4294967303",
		},
		{
			name: "bd-peer flush bd-id wraps to 0 (every BD)",
			cmd:  []string{"bd-peer", "flush", "--yes"},
			flag: "bd-id",
			bad:  "4294967296",
		},
		{
			name: "mup create teid",
			cmd:  []string{"mup", "create", "--route-type", "t1st", "--rd", "65000:1"},
			flag: "teid",
			bad:  "4294967296",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			run := func(value string) error {
				args := append([]string{"vinbero", "-s", srv.URL}, tt.cmd...)
				return NewApp().Run(append(args, "--"+tt.flag, value))
			}

			before := requests.Load()
			err := run(tt.bad)
			if err == nil || !strings.Contains(err.Error(), "--"+tt.flag) {
				t.Fatalf("--%s %s: err = %v, want an error naming the flag", tt.flag, tt.bad, err)
			}
			if n := requests.Load() - before; n != 0 {
				t.Fatalf("--%s %s sent %d request(s), want none", tt.flag, tt.bad, n)
			}

			// The same command with a value that fits does reach the server,
			// so the zero count above is not an artifact of the setup.
			_ = run("7")
			if n := requests.Load() - before; n != 1 {
				t.Fatalf("--%s 7 sent %d request(s), want 1", tt.flag, n)
			}
		})
	}
}
