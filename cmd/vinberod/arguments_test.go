package main

import (
	"io"
	"strings"
	"testing"

	"github.com/urfave/cli/v2"
)

// Flags after a positional argument are not read, so the daemon must not
// start: it would run with the default config, or with BGP the wrong way round.
func TestDaemonRefusesStrayArguments(t *testing.T) {
	start := func(args ...string) (started *cli.Context, err error) {
		app := newApp()
		app.Writer = io.Discard
		app.ExitErrHandler = func(*cli.Context, error) {} // the default exits the process
		app.Action = func(c *cli.Context) error { started = c; return nil }
		err = app.Run(append([]string{"vinberod"}, args...))
		return started, err
	}

	for word, args := range map[string][]string{
		"true":   {"--bgp-enabled", "true", "-c", "/x.yaml"},
		"false":  {"--bgp-enabled", "false", "-c", "/x.yaml"},
		"run":    {"run", "--bgp-enabled", "-c", "/x.yaml"},
		"status": {"status"},
		"":       {"", "-c", "/x.yaml"},
	} {
		started, err := start(args...)
		if started != nil || err == nil || !strings.Contains(err.Error(), `unexpected argument "`+word+`"`) ||
			!strings.Contains(err.Error(), "flags after it were not read") {
			t.Errorf("%q: started = %t, err = %v; want an error naming %q and the unread flags", args, started != nil, err, word)
		}
	}

	started, err := start("--bgp-enabled", "-c", "/x.yaml")
	if err != nil || started == nil {
		t.Fatalf("without a stray word: started = %t, err = %v", started != nil, err)
	}
	if got := started.String("config"); got != "/x.yaml" || !started.Bool("bgp-enabled") {
		t.Errorf("config = %q, bgp-enabled = %t; want /x.yaml and true", got, started.Bool("bgp-enabled"))
	}
	if started, err := start("help"); err != nil || started != nil {
		t.Errorf("help: started = %t, err = %v; want neither", started != nil, err)
	}
}
