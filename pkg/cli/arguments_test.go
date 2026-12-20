package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/api/vinbero/v1/vinberov1connect"
	"github.com/urfave/cli/v2"
)

// takesArguments lists the commands that read positional arguments, with how
// many of them one valid call needs. Every other command must refuse any.
var takesArguments = map[string][]string{
	"headend-group get":         {"7"},
	"sid-function hold release": {"fd00::1/128", "fd00::2/128"},
}

// walkCommands calls visit with the path of every command in the tree.
func walkCommands(cmds []*cli.Command, parent []string, visit func(path []string, cmd *cli.Command)) {
	for _, cmd := range cmds {
		path := append(slices.Clone(parent), cmd.Name)
		visit(path, cmd)
		walkCommands(cmd.Subcommands, path, visit)
	}
}

// requiredFlags gives every required flag of cmd a value its type accepts.
func requiredFlags(t *testing.T, cmd *cli.Command) []string {
	t.Helper()
	var args []string
	for _, f := range cmd.Flags {
		if rf, ok := f.(cli.RequiredFlag); !ok || !rf.IsRequired() {
			continue
		}
		name := f.Names()[0]
		set := flag.NewFlagSet(name, flag.ContinueOnError)
		if err := f.Apply(set); err != nil {
			t.Fatalf("--%s: %v", name, err)
		}
		value := "1"
		if _, ok := f.(*cli.BoolFlag); ok {
			value = "true"
		}
		if err := set.Set(name, value); err != nil {
			t.Fatalf("--%s does not accept %q; teach requiredFlags its type: %v", name, value, err)
		}
		args = append(args, fmt.Sprintf("--%s=%s", name, value))
	}
	return args
}

// The flag parser stops at the first word it cannot place, so a command that
// ignored such a word would run without the flags after it: a flush meant for
// one bridge domain would cover all of them. A command that takes no
// arguments refuses them instead, before any request is sent.
func TestCommandsRefuseStrayArguments(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		http.Error(w, "test server", http.StatusTeapot)
	}))
	defer srv.Close()
	run := func(path, args []string) (int32, error) {
		before := requests.Load()
		app := NewApp()
		app.Writer = io.Discard
		app.ExitErrHandler = func(*cli.Context, error) {} // the default exits the process
		err := app.Run(slices.Concat([]string{"vinbero", "-s", srv.URL}, path, args))
		return requests.Load() - before, err
	}

	refuses := func(t *testing.T, path []string, word string, args []string) {
		t.Helper()
		sent, err := run(path, args)
		if err == nil || strings.Count(err.Error(), fmt.Sprintf("unexpected argument %q", word)) != 1 ||
			!strings.Contains(err.Error(), "flags after it were not read") {
			t.Errorf("%v %q: err = %v, want one naming the stray word once and the unread flags", path, args, err)
		}
		if sent != 0 {
			t.Errorf("%v %q sent %d request(s), want none", path, args, sent)
		}
	}

	// A word before the command itself.
	refuses(t, nil, "stray", []string{"stray", "fdb", "flush", "--yes"})
	refuses(t, nil, "", []string{"", "fdb", "flush", "--yes"})

	unseen := maps.Clone(takesArguments)
	walkCommands(NewApp().Commands, nil, func(path []string, cmd *cli.Command) {
		name := strings.Join(path, " ")
		t.Run(name, func(t *testing.T) {
			required := requiredFlags(t, cmd)
			if args, ok := takesArguments[name]; ok {
				delete(unseen, name)
				if sent, err := run(path, append(required, args...)); sent != 1 {
					t.Errorf("%v sent %d request(s), want 1 (err = %v)", args, sent, err)
				}
				return
			}

			// An unset shell variable in quotes is a word too.
			for _, word := range []string{"stray", ""} {
				refuses(t, path, word, append(slices.Clone(required), word))
				refuses(t, path, word, append(slices.Clone(required), word, "--bd-id", "100"))
				// The required flags are then among those not read.
				refuses(t, path, word, append([]string{word}, required...))
			}

			// help is a subcommand of every command, not a stray word.
			if sent, err := run(path, append(slices.Clone(required), "help")); err != nil || sent != 0 {
				t.Errorf("help: err = %v, requests = %d; want neither", err, sent)
			}
			if _, err := run(path, []string{"help"}); err != nil && strings.Contains(err.Error(), "unexpected argument") {
				t.Errorf("help without the required flags: err = %v, want only those named", err)
			}
		})
	})
	for name := range unseen {
		t.Errorf("%s is listed as taking arguments but is not a command", name)
	}
}

// A value after a space is not the value of a boolean flag. The command must
// not run with the flag true and the flags after it dropped.
func TestSpacedBoolValueIsRefused(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		t.Errorf("request sent: %s", r.URL.Path)
	}))
	defer srv.Close()
	for _, args := range [][]string{
		{"bd-peer", "flush", "--yes", "false", "--bd-id", "100"},
		{"fdb", "flush", "--yes", "false", "--keep-static"},
		{"fdb", "flush", "--yes", "--keep-static", "false", "--bd-id", "100"},
		{"vlan-table", "flush", "--yes", "true", "--table-id", "5"},
		{"fdb", "flush", "--yes=false", "stray", "--bd-id", "100"},
		{"headend-v4", "flush", "--yes", "true", "--vrf", "red"},
		{"vrf", "policy", "--default-deny", "false"},
	} {
		err := NewApp().Run(append([]string{"vinbero", "-s", srv.URL}, args...))
		if err == nil || !strings.Contains(err.Error(), "unexpected argument") {
			t.Errorf("%v: err = %v, want the stray value refused", args, err)
		}
	}
}

// The commands that take positional arguments send all of them.
func TestPositionalArgumentsReachTheRequest(t *testing.T) {
	release := &rpc[v1.SidHoldReleaseRequest, v1.SidHoldReleaseResponse]{procedure: vinberov1connect.SidFunctionServiceSidHoldReleaseProcedure}
	get := &rpc[v1.HeadendGroupGetRequest, v1.HeadendGroupGetResponse]{
		procedure: vinberov1connect.HeadendGroupServiceHeadendGroupGetProcedure,
		resp:      &v1.HeadendGroupGetResponse{Group: &v1.HeadendGroup{GroupId: 7}},
	}
	checkRequests(t, []fakeRPC{release, get}, []requestCase{
		{name: "hold release", args: []string{"sid", "hold", "release", "fd00::1/128", "fd00::2/128"},
			rpc: release, want: &v1.SidHoldReleaseRequest{TriggerPrefixes: []string{"fd00::1/128", "fd00::2/128"}}},
		{name: "headend-group get", args: []string{"headend-group", "get", "7"},
			rpc: get, want: &v1.HeadendGroupGetRequest{GroupId: 7}},
	})
}

// refuseStrayArguments keeps a command's own hooks.
func TestRefuseStrayArgumentsKeepsHooks(t *testing.T) {
	var calls []string
	record := func(name string) func(*cli.Context) error {
		return func(*cli.Context) error { calls = append(calls, name); return nil }
	}
	cmd := &cli.Command{Name: "c", Before: record("before"), Action: record("action"), After: record("after")}
	refuseStrayArguments([]*cli.Command{cmd})
	app := &cli.App{Name: "app", Commands: []*cli.Command{cmd}}
	if err := app.Run([]string{"app", "c"}); err != nil {
		t.Fatal(err)
	}
	if want := []string{"before", "action", "after"}; !slices.Equal(calls, want) {
		t.Errorf("calls = %v, want %v", calls, want)
	}

	// A failing After does not hide the word from the user.
	failing := &cli.Command{
		Name:  "c",
		Flags: []cli.Flag{confirmFlag()},
		After: func(*cli.Context) error { return errors.New("cleanup failed") },
	}
	refuseStrayArguments([]*cli.Command{failing})
	app = &cli.App{Name: "app", Writer: io.Discard, Commands: []*cli.Command{failing}}
	err := app.Run([]string{"app", "c", "stray", "--yes"})
	for _, want := range []string{`"yes" not set`, "cleanup failed", `unexpected argument "stray"`} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("err = %v, want it to contain %q", err, want)
		}
	}
}
