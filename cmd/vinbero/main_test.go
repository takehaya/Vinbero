package main

import (
	"os"
	"os/exec"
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
	cmd := exec.Command(self, "completion", "bash", "--", "--generate-bash-completion")
	cmd.Env = append(os.Environ(), runMainEnv+"=1")
	if out, err := cmd.CombinedOutput(); err != nil || len(out) != 0 {
		t.Errorf("got error %v and output %q, want neither", err, out)
	}
}
