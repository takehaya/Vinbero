package cli

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/urfave/cli/v2"
)

// commandsToConfirm returns the path of every command that is a flush or
// takes --yes, so a command added later is covered without listing it here.
func commandsToConfirm(cmds []*cli.Command, parent []string) [][]string {
	var paths [][]string
	for _, cmd := range cmds {
		path := append(slices.Clone(parent), cmd.Name)
		takesYes := slices.ContainsFunc(cmd.Flags, func(f cli.Flag) bool {
			return slices.Contains(f.Names(), "yes")
		})
		if cmd.Name == "flush" || takesYes {
			paths = append(paths, path)
		}
		paths = append(paths, commandsToConfirm(cmd.Subcommands, path)...)
	}
	return paths
}

// A destructive command runs only when --yes is true. Without the flag, or
// with a value that does not say yes, it fails before any request is sent.
func TestDestructiveCommandsRunOnlyWhenConfirmed(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		http.Error(w, "test server", http.StatusTeapot)
	}))
	defer srv.Close()

	paths := commandsToConfirm(NewApp().Commands, nil)
	for _, name := range []string{
		"sid-function", "headend-v4", "headend-v6", "headend-l2", "bd-peer", "fdb", "vlan-table",
	} {
		if !slices.ContainsFunc(paths, func(p []string) bool { return slices.Equal(p, []string{name, "flush"}) }) {
			t.Errorf("%s flush is not among the commands to confirm: %v", name, paths)
		}
	}

	for _, path := range paths {
		t.Run(strings.Join(path, " "), func(t *testing.T) {
			run := func(flags ...string) (int32, error) {
				before := requests.Load()
				args := append([]string{"vinbero", "-s", srv.URL}, path...)
				err := NewApp().Run(append(args, flags...))
				return requests.Load() - before, err
			}

			for _, flags := range [][]string{
				nil,
				{"--yes=false"},
				{"--yes=0"},
				{"--yes="},
				{"--yes", "--yes=false"},
			} {
				sent, err := run(flags...)
				if err == nil || !strings.Contains(err.Error(), "yes") {
					t.Errorf("%v %v: err = %v, want one naming the yes flag", path, flags, err)
				}
				if sent != 0 {
					t.Errorf("%v %v sent %d request(s), want none", path, flags, sent)
				}
			}

			// Confirmed, the same command does reach the server, so the zero
			// counts above are not an artifact of the setup.
			for _, flag := range []string{"--yes", "--yes=true"} {
				if sent, _ := run(flag); sent != 1 {
					t.Errorf("%v %s sent %d request(s), want 1", path, flag, sent)
				}
			}
		})
	}
}
