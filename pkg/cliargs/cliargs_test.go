package cliargs

import (
	"errors"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/urfave/cli/v2"
)

// RefuseStray keeps the hooks of the app and of its commands.
func TestRefuseStrayKeepsHooks(t *testing.T) {
	var calls []string
	record := func(name string) func(*cli.Context) error {
		return func(*cli.Context) error { calls = append(calls, name); return nil }
	}
	app := &cli.App{
		Name:   "app",
		Before: record("app before"),
		After:  record("app after"),
		Commands: []*cli.Command{
			{Name: "c", Before: record("before"), Action: record("action"), After: record("after")},
		},
	}
	RefuseStray(app)
	if err := app.Run([]string{"app", "c"}); err != nil {
		t.Fatal(err)
	}
	if want := []string{"app before", "before", "action", "after", "app after"}; !slices.Equal(calls, want) {
		t.Errorf("calls = %v, want %v", calls, want)
	}
}

// A required flag after the stray word counts as missing. The word is named
// all the same, also when the After hook fails.
func TestRefuseStrayNamesWordBeforeRequiredFlag(t *testing.T) {
	required := []cli.Flag{&cli.BoolFlag{Name: "yes", Required: true}}
	failing := func(*cli.Context) error { return errors.New("cleanup failed") }
	for name, tc := range map[string]struct {
		app  *cli.App
		args []string
	}{
		"app":     {&cli.App{Flags: required, After: failing}, nil},
		"command": {&cli.App{Commands: []*cli.Command{{Name: "c", Flags: required, After: failing}}}, []string{"c"}},
	} {
		tc.app.Name, tc.app.Writer = "app", io.Discard
		RefuseStray(tc.app)
		err := tc.app.Run(slices.Concat([]string{"app"}, tc.args, []string{"stray", "--yes"}))
		for _, want := range []string{`"yes" not set`, "cleanup failed", `unexpected argument "stray"`} {
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("%s: err = %v, want it to contain %q", name, err, want)
			}
		}
	}
}

// An app or command that declares positional arguments gets them all.
func TestRefuseStrayLeavesDeclaredArguments(t *testing.T) {
	var got []string
	action := func(c *cli.Context) error { got = c.Args().Slice(); return nil }
	for name, tc := range map[string]struct {
		app  *cli.App
		args []string
	}{
		"app":     {&cli.App{Args: true, Action: action}, nil},
		"command": {&cli.App{Commands: []*cli.Command{{Name: "c", Args: true, Action: action}}}, []string{"c"}},
	} {
		got = nil
		RefuseStray(tc.app)
		err := tc.app.Run(slices.Concat([]string{"app"}, tc.args, []string{"x", "y"}))
		if err != nil || !slices.Equal(got, []string{"x", "y"}) {
			t.Errorf("%s: arguments = %v, err = %v; want [x y]", name, got, err)
		}
	}
}
