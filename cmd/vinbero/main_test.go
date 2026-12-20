package main

import (
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

const runMainEnv = "VINBERO_TEST_RUN_MAIN"

func TestMain(m *testing.M) {
	if os.Getenv(runMainEnv) != "" {
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// A completion request never runs the command, also after a "--", where
// urfave/cli by itself takes the completion flag for a positional argument.
func TestCompletionRequestRunsNoCommand(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		env    string
		failed bool // a script of an earlier version marks no request
	}{
		{"VINBERO_COMPLETION_REQUEST=1", false},
		{"VINBERO_COMPLETION_REQUEST=", true},
	} {
		cmd := exec.Command(self, "completion", "bash", "--", "--generate-bash-completion")
		cmd.Env = append(os.Environ(), runMainEnv+"=1", tc.env)
		if out, err := cmd.Output(); (err != nil) != tc.failed || len(out) != 0 {
			t.Errorf("with %s: got error %v and output %q, want failure %v and no output", tc.env, err, out, tc.failed)
		}
	}
}

// The completion scripts get their candidates from vinbero itself.
func TestCompletionRequestListsCandidates(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"--generate-bash-completion"}, "sid-function"},
		{[]string{"completion", "--generate-bash-completion"}, "zsh"},
		// A command line that the check on stray arguments refuses.
		{[]string{"completion", "bash", "stray", "--generate-bash-completion"}, "help"},
		{[]string{"completion", "bash", "--", "--generate-bash-completion", "--json"}, ""},
	} {
		cmd := exec.Command(self, tc.args...)
		cmd.Env = append(os.Environ(), runMainEnv+"=1", "VINBERO_COMPLETION_REQUEST=1")
		out, err := cmd.Output()
		got := strings.Fields(string(out))
		if err != nil || (tc.want == "") != (len(got) == 0) || tc.want != "" && !slices.Contains(got, tc.want) {
			t.Errorf("vinbero %q: got error %v and candidates %q, want %q among them", tc.args, err, got, tc.want)
		}
	}
}
