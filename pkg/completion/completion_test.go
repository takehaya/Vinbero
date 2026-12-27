package completion

import (
	"errors"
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
	// guardedEnv makes the program run through Run, as vinbero does. By default
	// it is a plain urfave/cli program, so the scripts are tested on their own.
	guardedEnv = "COMPLETION_TEST_GUARDED"
	// bashCompletionPackage is where the bash-completion package is installed.
	bashCompletionPackage = "/usr/share/bash-completion/bash_completion"
)

func TestMain(m *testing.M) {
	if filepath.Base(os.Args[0]) == testProg {
		run := func(app *cli.App) error { return app.Run(os.Args) }
		if os.Getenv(guardedEnv) != "" {
			run = Run
		}
		if err := run(testApp()); err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func testApp() *cli.App {
	return &cli.App{
		Name:                 testProg,
		Version:              "1.0.0",
		EnableBashCompletion: true,
		Flags:                []cli.Flag{&cli.StringFlag{Name: "server", Aliases: []string{"s"}}},
		Commands: []*cli.Command{{
			Name:  "sid",
			Usage: "see `touch side-effect`",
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

// bashDriver presses TAB on the last of its arguments, which are the words of
// the line as typed, separated by a blank. A setup may set
// completion_test_after to words that follow the cursor. As bash 3 does, the
// driver gives COMP_POINT there in bytes. It fails when the completion
// function does, as where it calls a function that is not defined: such a
// script would not complete anything, and so pass every test that wants no
// command to run.
const bashDriver = `
shopt -s expand_aliases
if [[ -n $COMPLETION_TEST_PACKAGE ]]; then
	. "$COMPLETION_TEST_PACKAGE" 2>/dev/null
	{ declare -F _get_comp_words_by_ref || declare -F _comp_initialize; } >/dev/null || exit 77 # not for this bash
fi
eval "$COMPLETION_TEST_SETUP"
eval "$COMPLETION_TEST_SCRIPT"
COMP_WORDS=("$@")
COMP_CWORD=$(($# - 1))
printf -v COMP_LINE '%s ' "$@"
COMP_LINE=${COMP_LINE% }
COMP_POINT=${#COMP_LINE}
if ((BASH_VERSINFO[0] < 4)); then
	COMP_POINT=$(($(printf '%s' "$COMP_LINE" | wc -c)))
fi
if [[ -n ${completion_test_after-} ]]; then
	COMP_WORDS+=($completion_test_after)
	COMP_LINE+=" $completion_test_after"
fi
__` + testProg + `_bash_autocomplete
status=$?
if [[ $status -gt 1 ]]; then
	echo "the completion function failed with status $status" >&2
	exit "$status"
fi
printf '%s\n' "${COMPREPLY[@]}"
`

// zshDriver does the same for zsh, with stand-ins for its completion system.
const zshDriver = `
compdef() { }
_files() { }
_describe() { print -rl -- ${(M)${(@P)2}:#${(b)PREFIX}*} } # keeps those that start with the word, as zsh's does
eval "$COMPLETION_TEST_SETUP"
eval "$COMPLETION_TEST_SCRIPT"
words=("$@")
CURRENT=$#
PREFIX=${words[-1]}
_` + testProg + `
`

type testShell struct {
	name   string
	script string
	args   []string
	// setup is shell code that runs before the script is loaded.
	setup string
	// pkg is the file of a completion package that the shell loads first.
	pkg string
}

// binary returns the name of the shell's program.
func (sh testShell) binary() string {
	return strings.Fields(sh.name)[0]
}

// testShells returns bash without the bash-completion package, zsh, and bash
// with the package.
func testShells() []testShell {
	bash := []string{"--norc", "--noprofile", "-c", bashDriver, "bash"}
	return []testShell{
		{"bash", RenderBash(testProg), bash, "", ""},
		{"zsh", RenderZsh(testProg), []string{"-f", "-c", zshDriver, "zsh"}, "", ""},
		{"bash with bash-completion", RenderBash(testProg), bash, "", bashCompletionPackage},
	}
}

// pressTab completes the last word of line and returns the candidates. It fails
// the test when the program ran the command instead of completing it.
func pressTab(t *testing.T, sh testShell, line ...string) []string {
	t.Helper()
	path, err := exec.LookPath(sh.binary())
	if err != nil {
		t.Skipf("%s is not installed", sh.binary())
	}
	if sh.pkg != "" {
		if _, err := os.Stat(sh.pkg); err != nil {
			t.Skipf("%s is not installed", sh.pkg)
		}
	}
	dir, env, ranFile := tabEnvironment(t)
	cmd := exec.Command(path, append(slices.Clone(sh.args), line...)...)
	cmd.Dir = dir
	cmd.Env = append(env,
		"COMPLETION_TEST_SETUP="+sh.setup,
		"COMPLETION_TEST_SCRIPT="+sh.script,
		"COMPLETION_TEST_PACKAGE="+sh.pkg,
	)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if exitErr := (*exec.ExitError)(nil); errors.As(err, &exitErr) && exitErr.ExitCode() == 77 {
		t.Skipf("%s does not load %s", sh.binary(), sh.pkg)
	}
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

// tabEnvironment returns a home directory for a shell, its environment and
// the file the test program writes when it runs its command. The program is on
// PATH as testProg. Of the test's own environment only what the test binary
// needs is passed on: any other variable, such as SHELLOPTS or FIGNORE, could
// change what the shells complete.
func tabEnvironment(t *testing.T) (dir string, env []string, ranFile string) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir = t.TempDir()
	bin := filepath.Join(dir, "bin")
	if strings.ContainsRune(bin, os.PathListSeparator) {
		t.Skipf("the temporary directory %q cannot stand in PATH", dir)
	}
	if err := os.Mkdir(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(self, filepath.Join(bin, testProg)); err != nil {
		t.Fatal(err)
	}
	ranFile = filepath.Join(dir, "ran")
	for _, name := range []string{"TMPDIR", "GOCOVERDIR", "LANG", "LC_ALL", "LC_CTYPE"} {
		if value, ok := os.LookupEnv(name); ok {
			env = append(env, name+"="+value)
		}
	}
	env = append(env,
		"HOME="+dir,
		"PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
		ranFileEnv+"="+ranFile,
		"GORACE=atexit_sleep_ms=0", // each TAB starts the test binary again
	)
	return dir, env, ranFile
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
			{[]string{testProg, `"sid"`, "de"}, "delete"},
			{[]string{testProg, `'s'i\d`, `"de"lete`, "--v"}, "--vrf"},
			{[]string{testProg, "$(echo sid)", ""}, "sid"}, // passed as typed, not a command
		} {
			t.Run(fmt.Sprintf("%s/%s", sh.name, strings.Join(tc.line, " ")), func(t *testing.T) {
				got := pressTab(t, sh, tc.line...)
				if !slices.Contains(got, tc.want) {
					t.Errorf("TAB on %q offered %q, want %q among them", tc.line, got, tc.want)
				}
				// After "--" the script asks for the flags, short ones too.
				if cur := tc.line[len(tc.line)-1]; strings.HasPrefix(cur, "-") {
					for _, c := range got {
						if !strings.HasPrefix(c, cur) {
							t.Errorf("TAB on %q offered %q, which does not start with %q", tc.line, c, cur)
						}
					}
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

// The words of the line are data: no comment or substitution in them may take
// effect on TAB, nor may a quote or an escape hide a "--" from the script.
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

// The word that names the program is still resolved the way the shell does it,
// also when the program is not on PATH.
func TestTabResolvesTheProgram(t *testing.T) {
	const offPath = "PATH=/usr/bin:/bin\n"
	bash, zsh := testShells()[0], testShells()[1]
	function := testProg + `() { "$HOME/bin/` + testProg + `" "$@"; }`
	for _, tc := range []struct {
		name  string
		sh    testShell
		setup string
		prog  string
	}{
		{"tilde", bash, "", "~/bin/" + testProg},
		{"variable", bash, "", `"$HOME"/bin/` + testProg},
		{"variable in braces", bash, "", `"${HOME}/bin"/` + testProg},
		// Relative: the temporary directory may hold a space, which would split
		// the unquoted variable.
		{"variable named like a local of the script", bash, `word=./bin cur=./bin`, "$word/../$cur/" + testProg},
		{"variable named like a local in zsh", zsh, `word=./bin`, "$word/" + testProg},
		{"special characters", bash, `ln -s bin "$HOME/my tools, 道具"`, `~/my\ tools,\ 道具/` + testProg},
		{"alias", bash, `alias ` + testProg + `='"$HOME/bin/` + testProg + `"'`, testProg},
		// "cat" is also a file on PATH; the alias wins, as in the shell.
		{"alias named like a file", bash, `alias cat='"$HOME/bin/` + testProg + `"'`, "cat"},
		{"function", bash, function, testProg},
		// The word under the cursor is expanded without file name patterns,
		// and the program word with them, as in the shell.
		{"alias with a file name pattern", bash, `alias ` + testProg + `='"$HOME"/b?n/` + testProg + `'`, testProg},
		{"function with a file name pattern", bash, testProg + `() { "$HOME"/b?n/` + testProg + ` "$@"; }`, testProg},
		{"function in zsh", zsh, function, testProg},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.sh.setup = offPath + tc.setup
			if got := pressTab(t, tc.sh, tc.prog, "sid", ""); !slices.Contains(got, "delete") {
				t.Errorf("TAB after %q sid offered %q, want delete among them", tc.prog, got)
			}
		})
	}
}

// A substitution in the program word does not run on TAB either.
func TestBashTabDoesNotEvaluateASubstitutionInTheProgram(t *testing.T) {
	for _, prog := range []string{
		"$(touch side-effect)/" + testProg,
		"`touch side-effect`/" + testProg,
		"${ touch side-effect; }/" + testProg,
		"${x@P}/" + testProg, // expands the value of x as a prompt
	} {
		t.Run(prog, func(t *testing.T) {
			sh := testShells()[0]
			sh.setup = `x='$(touch side-effect)'`
			pressTab(t, sh, prog, "sid", "")
		})
	}
}

// Bash before 4.4 takes an empty array for an unset variable, and bash 3.2
// joins a slice of an array when IFS holds no space.
func TestBashTabWithShellSettings(t *testing.T) {
	// Before bash 5.0, which has no localvar_unset, turning it off fails, and
	// with set -e that ended the shell.
	for _, setup := range []string{"set -u", `IFS=$'\n'`, `readonly IFS=$'\n'`, "set -k", "readonly LC_ALL=C", "shopt -s nocasematch; set -e"} {
		t.Run(setup, func(t *testing.T) {
			sh := testShells()[0]
			sh.setup = setup
			if got := pressTab(t, sh, testProg, ""); !slices.Contains(got, "sid") {
				t.Errorf("TAB offered %q, want sid among them", got)
			}
			if got := pressTab(t, sh, testProg, "sid", ""); !slices.Contains(got, "delete") {
				t.Errorf("TAB after sid offered %q, want delete among them", got)
			}
		})
	}
}

// bash 3 gives the position of the cursor in bytes. A character of more than
// one byte before it must not move the word under the cursor. Only bash before
// 4 can fail this test.
func TestBashTabAfterAWideCharacter(t *testing.T) {
	for _, sh := range []testShell{testShells()[0], testShells()[2]} {
		for _, locale := range []string{"LC_ALL=C.UTF-8", "readonly LC_ALL=C.UTF-8"} {
			t.Run(sh.name+"/"+locale, func(t *testing.T) {
				sh.setup = locale + "\ncompletion_test_after=--help"
				if got := pressTab(t, sh, testProg, "--server", "http://例.test", "sid", "de"); !slices.Contains(got, "delete") {
					t.Errorf("TAB offered %q, want delete among them", got)
				}
			})
		}
	}
}

// With --help before the last word the program prints its help, and the usage
// texts in it are no shell code.
func TestTabDoesNotEvaluateTheHelpText(t *testing.T) {
	for _, sh := range testShells() {
		t.Run(sh.name, func(t *testing.T) {
			pressTab(t, sh, testProg, "--help", "sid", "")
		})
	}
}

// urfave/cli prints the help or version text where the line holds --help or
// --version before a command. Run prints nothing there, so that no word of
// those texts is offered.
func TestTabAfterHelpOrVersionOffersNoText(t *testing.T) {
	for _, sh := range testShells() {
		for _, line := range [][]string{
			{testProg, "--help", "sid", "NA"},
			{testProg, "--help", "sid", ""},
			{testProg, "--version", "sid", ""},
			{testProg, "sid", "--help", "delete", ""},
		} {
			t.Run(sh.name+"/"+strings.Join(line[1:], " "), func(t *testing.T) {
				sh.setup = "export " + guardedEnv + "=1"
				if got := pressTab(t, sh, line...); len(got) != 0 {
					t.Errorf("TAB on %q offered %q, want nothing", line, got)
				}
			})
		}
	}
}

func TestRunMixedFlagAliases(t *testing.T) {
	dir, env, ranFile := tabEnvironment(t)
	for _, args := range [][]string{
		{"-s", "a", "--server=b", "sid", "delete", "--trigger-prefix", "fc00::1/128"},
		{"sid", "-h", "--help", "delete"},
	} {
		cmd := exec.Command(filepath.Join(dir, "bin", testProg), append(args, completionFlag)...)
		cmd.Env = append(env, guardedEnv+"=1", requestEnv+"=1")
		if out, err := cmd.CombinedOutput(); err != nil || len(out) != 0 {
			t.Errorf("completion of %q = %v, %s; want no candidates or diagnostics", args, err, out)
		}
		if _, err := os.Stat(ranFile); !os.IsNotExist(err) {
			t.Fatalf("completion of %q may have run the command: stat = %v", args, err)
		}
		cmd = exec.Command(filepath.Join(dir, "bin", testProg), args...)
		cmd.Env = append(env, guardedEnv+"=1")
		if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "Cannot use two forms") {
			t.Errorf("running %q = %v, %s; want a usage error", args, err, out)
		}
	}
}

// Outside a completion request the completion flag may be the value of
// another flag, and the command line runs as typed.
func TestRunRunsALineThatHoldsTheFlagAsAValue(t *testing.T) {
	dir, env, ranFile := tabEnvironment(t)
	cmd := exec.Command(filepath.Join(dir, "bin", testProg),
		"sid", "delete", "--vrf", completionFlag, "--trigger-prefix", "fc00::1/128")
	cmd.Env = append(env, guardedEnv+"=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if _, err := os.Stat(ranFile); err != nil {
		t.Errorf("the command did not run: %v", err)
	}
}

// A wrapper may put its own arguments after the completion flag.
func TestTabThroughAWrapperDoesNotRunTheCommand(t *testing.T) {
	body := `"$HOME/bin/` + testProg + `" "$@" --vrf=a`
	for name, setup := range map[string]string{
		"function": testProg + `() { ` + body + `; }`,
		"script": `mkdir "$HOME/wrap"
printf '%s\n' '#!/bin/sh' 'exec ` + body + `' > "$HOME/wrap/` + testProg + `"
chmod +x "$HOME/wrap/` + testProg + `"
PATH="$HOME/wrap:$PATH"`,
	} {
		for _, sh := range testShells() {
			t.Run(sh.name+"/"+name, func(t *testing.T) {
				sh.setup = "export " + guardedEnv + "=1\n" + setup
				got := pressTab(t, sh, testProg, "sid", "delete", "--trigger-prefix", "fc00::1/128", "-")
				if !slices.Contains(got, "--vrf") {
					t.Errorf("TAB offered %q, want --vrf among them", got)
				}
			})
		}
	}
}

func TestCompletionArguments(t *testing.T) {
	const flag = completionFlag
	for _, tc := range []struct {
		name      string
		requested bool
		args      []string
		want      []string
		err       error
	}{
		{"no request", false, []string{"p", "sid", "--", "x"}, []string{"p", "sid", "--", "x"}, nil},
		{"flag last", false, []string{"p", "sid", flag}, []string{"p", "sid", flag}, nil},
		// The value of --prog, not a request: the command runs as typed.
		{"flag as a value", false, []string{"p", "validate", "--prog", flag, "--program", "x"},
			[]string{"p", "validate", "--prog", flag, "--program", "x"}, nil},
		{"earlier script after a double dash", false, []string{"p", "sid", "--", flag}, nil, errEarlierScript},
		{"request", true, []string{"p", "sid", flag}, []string{"p", "sid", flag}, nil},
		{"request with arguments after the flag", true, []string{"p", "sid", flag, "--vrf=a"}, []string{"p", "sid", flag}, nil},
		{"request with a double dash after the flag", true, []string{"p", "sid", flag, "--"}, []string{"p", "sid", flag}, nil},
		{"request with the flag typed as a value", true, []string{"p", "validate", "--prog", flag, "--p", flag},
			[]string{"p", "validate", "--prog", flag, "--p", flag}, nil},
		{"request with a double dash before the flag", true, []string{"p", "sid", "--", flag}, nil, nil},
		{"request without the flag", true, []string{"p", "sid", "list"}, nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := completionArguments(tc.args, tc.requested)
			if err != tc.err || !slices.Equal(got, tc.want) {
				t.Errorf("completionArguments(%q, %v) = %q, %v, want %q, %v", tc.args, tc.requested, got, err, tc.want, tc.err)
			}
		})
	}
}

// A word whose expansion fails, as a negative subscript does before bash 4.2
// or an unset variable with set -u, reaches the program as typed, and an
// empty array in quotes gives no word, also where the user has set ksh_arrays
// in zsh.
func TestTabExpandsWordsAsTheUsersShellDoes(t *testing.T) {
	for _, sh := range testShells() {
		setup := "parts=(a sid); extras=(); unset missing"
		if sh.binary() == "zsh" {
			setup += "\ntypeset -A _comp_caller_options; _comp_caller_options=(ksharrays on)"
		}
		for _, tc := range []struct {
			setup string
			line  []string
			want  string
		}{
			{"", []string{testProg, "${parts[1]}", "de"}, "delete"}, // a in zsh without ksh_arrays
			{"", []string{testProg, "--server", "${parts[-1]}", "sid", "de"}, "delete"},
			{"", []string{testProg, "--server", "x", `"${extras[@]}"`, "sid", "de"}, "delete"},
			{"set -u", []string{testProg, "--server", "$missing", "sid", "delete", "--tri"}, "--trigger-prefix"},
		} {
			caseShell := sh
			caseShell.setup = setup + "\n" + tc.setup
			t.Run(sh.name+"/"+strings.Join(tc.line, " "), func(t *testing.T) {
				t.Parallel()
				if got := pressTab(t, caseShell, tc.line...); !slices.Equal(got, []string{tc.want}) {
					t.Errorf("TAB on %q gave %q, want %s", tc.line, got, tc.want)
				}
			})
		}
	}
}
