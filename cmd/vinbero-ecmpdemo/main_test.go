package main

import (
	"io"
	"strings"
	"testing"

	"github.com/urfave/cli/v2"
)

// Flags after a stray word are not read: group-put --path a b --path c would
// install the group with path a only. No command may reach the daemon's maps.
func TestCommandsRefuseStrayArguments(t *testing.T) {
	valid := map[string][]string{
		"group-put":  {"--pid=1", "--group-id=1", "--from-trigger=10.0.0.0/24", "--path=fc00::1"},
		"attach":     {"--pid=1", "--group-id=1", "--trigger=10.0.0.0/24"},
		"live-set":   {"--pid=1", "--group-id=1", "--bitmap=0x2"},
		"live-clear": {"--pid=1", "--group-id=1"},
	}
	run := func(args ...string) (ran bool, err error) {
		app := newApp()
		app.Writer = io.Discard
		app.ExitErrHandler = func(*cli.Context, error) {} // the default exits the process
		for _, cmd := range app.Commands {
			cmd.Action = func(*cli.Context) error { ran = true; return nil }
		}
		err = app.Run(append([]string{"vinbero-ecmpdemo"}, args...))
		return ran, err
	}
	refused := func(args ...string) {
		t.Helper()
		ran, err := run(args...)
		if ran || err == nil || strings.Count(err.Error(), `unexpected argument "stray"`) != 1 ||
			!strings.Contains(err.Error(), "flags after it were not read") {
			t.Errorf("%q: ran = %t, err = %v; want only an error naming the stray word once and the unread flags", args, ran, err)
		}
	}

	for _, cmd := range newApp().Commands {
		flags, ok := valid[cmd.Name]
		if !ok {
			t.Errorf("%s: add its flags to this test", cmd.Name)
			continue
		}
		args := append([]string{cmd.Name}, flags...)
		if ran, err := run(args...); err != nil || !ran {
			t.Errorf("%q: ran = %t, err = %v; want it to run", args, ran, err)
		}
		refused(append(args, "stray", "--path=fc00::2")...)
		refused(append([]string{cmd.Name, "stray"}, flags...)...)
		refused(append([]string{"stray"}, args...)...)
	}
}
