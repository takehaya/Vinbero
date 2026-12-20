package completion

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/urfave/cli/v2"
)

const (
	// testProg is the name the scripts are rendered for. The tests put a link
	// of that name to the test binary on PATH, so the scripts run testApp.
	testProg = "completiontestprog"
	// ranFileEnv names the file testApp writes when a command really runs.
	ranFileEnv = "COMPLETION_TEST_RAN_FILE"
)

func TestMain(m *testing.M) {
	if filepath.Base(os.Args[0]) == testProg {
		if err := testApp().Run(os.Args); err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func testApp() *cli.App {
	return &cli.App{
		Name:                 testProg,
		EnableBashCompletion: true,
		Flags:                []cli.Flag{&cli.StringFlag{Name: "server"}},
		Commands: []*cli.Command{{
			Name: "sid",
			Subcommands: []*cli.Command{{
				Name: "delete",
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "trigger-prefix", Required: true},
					&cli.StringFlag{Name: "vrf"},
				},
				Action: func(c *cli.Context) error {
					return os.WriteFile(os.Getenv(ranFileEnv), []byte(strings.Join(os.Args, " ")), 0o600)
				},
			}},
		}},
	}
}

// bashDriver presses TAB on the last of its arguments. It stands in for the
// bash-completion package, which need not be installed.
const bashDriver = `
_init_completion() {
    cur="${COMP_WORDS[COMP_CWORD]}" words=("${COMP_WORDS[@]}") cword=$COMP_CWORD
}
eval "$COMPLETION_TEST_SCRIPT"
COMP_WORDS=("$@")
COMP_CWORD=$(($# - 1))
__` + testProg + `_bash_autocomplete
printf '%s\n' "${COMPREPLY[@]}"
`

// zshDriver does the same for zsh, with stand-ins for its completion system.
const zshDriver = `
compdef() { }
_files() { }
_describe() { print -rl -- "${(@P)2}" }
eval "$COMPLETION_TEST_SCRIPT"
words=("$@")
CURRENT=$#
_` + testProg + `
`

type testShell struct {
	name   string
	script string
	args   []string
}

func testShells() []testShell {
	return []testShell{
		{"bash", RenderBash(testProg), []string{"--norc", "--noprofile", "-c", bashDriver, "bash"}},
		{"zsh", RenderZsh(testProg), []string{"-f", "-c", zshDriver, "zsh"}},
	}
}

// pressTab completes the last word of line and returns the candidates. It fails
// the test when the program ran the command instead of completing it.
func pressTab(t *testing.T, sh testShell, line ...string) []string {
	t.Helper()
	path, err := exec.LookPath(sh.name)
	if err != nil {
		t.Skipf("%s is not installed", sh.name)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Symlink(self, filepath.Join(dir, testProg)); err != nil {
		t.Fatal(err)
	}
	ranFile := filepath.Join(dir, "ran")

	cmd := exec.Command(path, append(slices.Clone(sh.args), line...)...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"HOME="+dir,
		"PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"),
		"COMPLETION_TEST_SCRIPT="+sh.script,
		ranFileEnv+"="+ranFile,
		"GORACE=atexit_sleep_ms=0", // each TAB starts the test binary again
	)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("%s: %v\n%s", sh.name, err, stderr.String())
	}
	if ran, err := os.ReadFile(ranFile); err == nil {
		t.Errorf("TAB on %q ran the command: %s", line, ran)
	}
	if _, err := os.Stat(filepath.Join(dir, "side-effect")); err == nil {
		t.Errorf("TAB on %q ran a command substitution of the line", line)
	}
	return strings.Fields(string(out))
}

func TestTabCompletes(t *testing.T) {
	for _, sh := range testShells() {
		for _, tc := range []struct {
			line []string
			want string
		}{
			{[]string{testProg, ""}, "sid"},
			{[]string{testProg, "sid", ""}, "delete"},
			{[]string{testProg, "--server", "http://localhost:8080", "sid", "de"}, "delete"},
			{[]string{testProg, "sid", "delete", "--v"}, "--vrf"},
			{[]string{testProg, "sid", "delete", "--trigger-prefix", "fc00::1/128", "-"}, "--vrf"},
			{[]string{testProg, "sid", "delete", "--trigger-prefix", "fc00::1/128", "--"}, "--vrf"},
		} {
			t.Run(fmt.Sprintf("%s/%s", sh.name, strings.Join(tc.line, " ")), func(t *testing.T) {
				if got := pressTab(t, sh, tc.line...); !slices.Contains(got, tc.want) {
					t.Errorf("TAB on %q offered %q, want %q among them", tc.line, got, tc.want)
				}
			})
		}
	}
}

// A bare "--" anywhere before the completion flag turns completion off in
// urfave/cli, and the program then runs the command.
func TestTabAfterDoubleDashDoesNotRunTheCommand(t *testing.T) {
	for _, sh := range testShells() {
		for _, rest := range [][]string{{"--", ""}, {"--", "x"}, {"--", "-"}, {"--", "--"}, {"--", "--v"}} {
			line := append([]string{testProg, "sid", "delete", "--trigger-prefix", "fc00::1/128"}, rest...)
			t.Run(fmt.Sprintf("%s/%s", sh.name, strings.Join(rest, " ")), func(t *testing.T) {
				if got := pressTab(t, sh, line...); len(got) != 0 {
					t.Errorf("TAB on %q offered %q, want nothing", line, got)
				}
			})
		}
	}
}

// The words of the line are data: no comment, substitution, quoting or escape
// in them may take effect on TAB.
func TestTabDoesNotEvaluateTheLine(t *testing.T) {
	for _, sh := range testShells() {
		for _, rest := range [][]string{
			{"#", ""},
			{"#", "note", "-"},
			{`"--"`, ""},
			{`\--`, "--"},
			{"--vrf", "$(touch side-effect)", ""},
			{"--vrf", "`touch side-effect`", "--"},
			{`--vrf=a\`},
		} {
			line := append([]string{testProg, "sid", "delete", "--trigger-prefix", "fc00::1/128"}, rest...)
			t.Run(fmt.Sprintf("%s/%s", sh.name, strings.Join(rest, " ")), func(t *testing.T) {
				pressTab(t, sh, line...)
			})
		}
	}
}

// Without evaluation the script itself resolves a program word that is not a
// plain name or path.
func TestBashTabResolvesTheProgram(t *testing.T) {
	for _, prog := range []string{"~/" + testProg, "$HOME/" + testProg, `\` + testProg, "some-alias"} {
		t.Run(prog, func(t *testing.T) {
			if got := pressTab(t, testShells()[0], prog, "sid", ""); !slices.Contains(got, "delete") {
				t.Errorf("TAB after %q sid offered %q, want delete among them", prog, got)
			}
		})
	}
}

// A wrapper function that appends an argument would hide the completion flag,
// which the program looks for at the end.
func TestTabSkipsAWrapperFunction(t *testing.T) {
	for _, sh := range testShells() {
		t.Run(sh.name, func(t *testing.T) {
			sh.script = testProg + `() { command ` + testProg + ` "$@" --vrf=a; }` + "\n" + sh.script
			got := pressTab(t, sh, testProg, "sid", "delete", "--trigger-prefix", "fc00::1/128", "-")
			if !slices.Contains(got, "--vrf") {
				t.Errorf("TAB offered %q, want --vrf among them", got)
			}
		})
	}
}
