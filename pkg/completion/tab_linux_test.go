package completion

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// interactiveShell starts sh interactively on a terminal, with the script
// loaded the way the README says.
type interactiveShell struct {
	name  string
	args  []string
	setup string
}

func interactiveShells() []interactiveShell {
	bash := `PS1='$ '
set -o emacs
bind 'set bell-style none'
bind -x '"\C-x\C-r": printf "%s\n" "$READLINE_LINE" >"$HOME/line"'
`
	zsh := `PS1='$ '
bindkey -e
autoload -Uz compinit && compinit -u -D
__line() { print -r -- "$BUFFER" >"$HOME/line" }
zle -N __line
bindkey '^X^R' __line
`
	return []interactiveShell{
		{"bash", []string{"--norc", "--noprofile", "-i"}, bash + `. "` + bashCompletionPackage + `"` + "\n"},
		{"bash without bash-completion", []string{"--norc", "--noprofile", "-i"}, bash},
		{"zsh", []string{"-f", "-i"}, zsh},
	}
}

func (sh interactiveShell) binary() string {
	return strings.Fields(sh.name)[0]
}

func (sh interactiveShell) script() string {
	if sh.binary() == "zsh" {
		return RenderZsh(testProg)
	}
	return RenderBash(testProg)
}

// typeTab starts sh, loads the script, runs setup in it and types keys. It
// returns the line the editor holds then, with its words single-spaced, and
// fails the test when the program ran its command.
func typeTab(t *testing.T, sh interactiveShell, setup, keys string) string {
	t.Helper()
	t.Parallel() // each shell has its own home directory and terminal
	path, err := exec.LookPath(sh.binary())
	if err != nil {
		t.Skipf("%s is not installed", sh.binary())
	}
	if strings.Contains(sh.setup, bashCompletionPackage) {
		if _, err := os.Stat(bashCompletionPackage); err != nil {
			t.Skip("the bash-completion package is not installed")
		}
	}
	dir, env, ranFile := tabEnvironment(t)
	if sh.binary() == "bash" {
		// bind -x sets READLINE_LINE since bash 4.0.
		probe := exec.Command(path, "--norc", "--noprofile", "-c", `echo "${BASH_VERSINFO[0]}"`)
		probe.Env = env
		out, err := probe.Output()
		if major, convErr := strconv.Atoi(strings.TrimSpace(string(out))); err != nil || convErr != nil || major < 4 {
			t.Skipf("bash %q cannot show its line buffer", out)
		}
	}
	// INPUTRC: readline's system settings could turn completion off.
	env = append(env, "TERM=xterm", "LC_ALL=C.UTF-8", "INPUTRC=/dev/null", "COMPLETION_TEST_SCRIPT="+sh.script())
	// A setup that leaves the script or the package unloaded would test the
	// shell's own completion instead.
	loaded := `complete -p ` + testProg + ` >/dev/null`
	if strings.Contains(sh.setup, bashCompletionPackage) {
		loaded += ` && { declare -F _get_comp_words_by_ref || declare -F _comp_initialize; } >/dev/null`
	}
	if sh.binary() == "zsh" {
		loaded = `(( $+functions[_` + testProg + `] )) && [[ ${_comps[` + testProg + `]-} == _` + testProg + ` ]]`
	}
	term := startTerminal(t, dir, env, sh.setup+`eval "$COMPLETION_TEST_SCRIPT"`+"\n"+setup+"\n"+
		loaded+` || : >"$HOME/setup-failed"`+"\n", path, sh.args...)
	if _, err := os.Stat(filepath.Join(dir, "setup-failed")); err == nil {
		t.Fatal("the shell has not loaded the completion script or the bash-completion package")
	}
	if _, err := os.Stat(filepath.Join(dir, "skip")); err == nil {
		t.Skip("the shell lacks what the test needs")
	}
	line := term.tab(keys)
	if ran, err := os.ReadFile(ranFile); err == nil {
		t.Errorf("TAB in %q ran the command: %s", keys, ran)
	}
	if _, err := os.Stat(filepath.Join(dir, "side-effect")); err == nil {
		t.Errorf("TAB in %q ran a command substitution of the line", keys)
	}
	return strings.Join(strings.FieldsFunc(line, func(r rune) bool { return r == ' ' }), " ")
}

// left moves the cursor n characters to the left.
func left(n int) string {
	return strings.Repeat("\x02", n) // C-b
}

func TestRealTabCompletes(t *testing.T) {
	p := testProg
	for _, sh := range interactiveShells() {
		for _, tc := range []struct {
			name, setup, keys, want string
		}{
			{"subcommand", "", p + " sid de\t", p + " sid delete"},
			{"flag", "", p + " sid delete --tri\t", p + " sid delete --trigger-prefix"},
			{"quoted subcommand", "", p + ` "sid" de` + "\t", p + ` "sid" delete`},
			{"subcommand in a variable", "sub=sid", p + ` $sub de` + "\t", p + ` $sub delete`},
			{"quoted subcommand before a flag", "", p + ` sid "delete" --tri` + "\t", p + ` sid "delete" --trigger-prefix`},
			// The word under the cursor is not the last one.
			{"cursor before an argument", "", p + " sid delete --tri fc00::1/128 --vrf" + left(18) + "\t",
				p + " sid delete --trigger-prefix fc00::1/128 --vrf"},
			{"cursor before a flag", "", p + " sid delete --v fc00::1/128 --trigger-prefix" + left(29) + "\t",
				p + " sid delete --vrf fc00::1/128 --trigger-prefix"},
			// The words after the cursor must not reach the program.
			{"cursor before --help", "", p + " sid de --help" + left(7) + "\t", p + " sid delete --help"},
			{"array", "list=(--server x)", p + ` "${list[@]}" sid de` + "\t", p + ` "${list[@]}" sid delete`},
			// bash takes a negative subscript from 4.2.
			{"negative subscript", `parts=(a sid); [[ -z ${BASH_VERSION-} ]] || ((BASH_VERSINFO[0] * 100 + BASH_VERSINFO[1] >= 402)) || : >"$HOME/skip"`,
				p + " ${parts[-1]} de\t", p + " ${parts[-1]} delete"},
			// Before 4.2 the word reaches the program as typed, so that sid is
			// no value of --server.
			{"negative subscript as a value", "parts=(a sid)", p + " --server ${parts[-1]} sid de\t", p + " --server ${parts[-1]} sid delete"},
			{"value with colons", "", p + " --server=http://[::1]:80 sid de\t", p + " --server=http://[::1]:80 sid delete"},
			{"quoted value with a colon", "", p + ` --server "a b":c sid de` + "\t", p + ` --server "a b":c sid delete`},
			{"redirection", "", p + " 2>/dev/null sid de\t", p + " 2>/dev/null sid delete"},
			{"redirection to a name with a colon", "", p + " >out:1 sid de\t", p + " >out:1 sid delete"},
			{"number before a redirection", "", p + " --server 2 > out sid de\t", p + " --server 2 > out sid delete"},
			{"two redirections", "", p + " </dev/null 2>/dev/null <a<b sid de\t", p + " </dev/null 2>/dev/null <a<b sid delete"},
			{"redirection attached to a word", "", p + " sid</dev/null de\t", p + " sid</dev/null delete"},
			{"redirection attached to a word before a flag", "", p + " sid delete</dev/null --tri\t", p + " sid delete</dev/null --trigger-prefix"},
			{"file name of a redirection", "touch unique-name", p + " sid > uniq\t", p + " sid > unique-name"},
			{"after an unknown user name", "", p + " --server ~nobody-here sid de\t", p + " --server ~nobody-here sid delete"},
			{"set -u", "set -u", p + " sid de\t", p + " sid delete"},
			// A command of the completion that fails must not end the shell.
			{"set -e", "set -e", p + " sid de\t", p + " sid delete"},
			{"file name of a redirection with set -e", "touch unique-name; set -e", p + " sid > uniq\t", p + " sid > unique-name"},
			// The expansion fails, so the word reaches the program as typed.
			{"unset variable with set -u", "unset missing; set -u", p + " --server $missing sid delete --tri\t", p + " --server $missing sid delete --trigger-prefix"},
			// The completion system of zsh has locals of these names.
			{"variable named like a local of the shell", "line=http://x", p + " --server $line sid de\t", p + " --server $line sid delete"},
			{"variable in braces named like a local of the shell", "state=http://x", p + " --server ${state} sid de\t", p + " --server ${state} sid delete"},
			{"empty array in quotes", "extras=()", p + ` "sid${extras[@]}" de` + "\t", p + ` "sid${extras[@]}" delete`},
			{"empty array in quotes as a word", "extras=()", p + ` --server x "${extras[@]}" sid de` + "\t", p + ` --server x "${extras[@]}" sid delete`},
			{"at sign in a value", "", p + " --server http://x:80/a@b sid de\t", p + " --server http://x:80/a@b sid delete"},
			{"quoted flag", "", p + ` --"ser"` + "\t", p + " --server"},
			{"escape in a flag", "", p + ` sid delete --tr\i` + "\t", p + " sid delete --trigger-prefix"},
			// The shells complete the text after an open quote, and close it.
			{"open double quote", "", p + ` sid "de` + "\t", p + ` sid "delete"`},
			{"open single quote", "", p + ` sid 'de` + "\t", p + ` sid 'delete'`},
			{"trailing backslash", "", p + ` sid de\` + "\t", p + " sid delete"},
			// After a partial flag the program offers the flags it may be.
			{"flag at an empty word after a partial flag", "", p + " sid delete --tri \t", p + " sid delete --tri --trigger-prefix"},
		} {
			t.Run(sh.name+"/"+tc.name, func(t *testing.T) {
				if got := typeTab(t, sh, tc.setup, tc.keys); got != tc.want {
					t.Errorf("TAB in %q left %q, want %q", tc.keys, got, tc.want)
				}
			})
		}
	}
}

func TestRealBashTabCompletes(t *testing.T) {
	p := testProg
	for _, sh := range interactiveShells() {
		if sh.binary() != "bash" {
			continue
		}
		for _, tc := range []struct{ name, setup, keys, want string }{
			{"braces", "", p + " s{id,} de\t", p + " s{id,} delete"},
			// zsh passes a pattern as typed.
			{"file name pattern", "touch sid", p + " s?d de\t", p + " s?d delete"},
			// zsh's own completion system fails with a read-only IFS.
			{"read-only IFS", "readonly IFS", p + " sid de\t", p + " sid delete"},
			{"read-only variables named like locals of the script", "readonly i=1 n=1 piece=1 typed=1 gap=1 rest=1 redirection=1 before=1 after=1 cur=1 prev=1 words=1 cword=1",
				p + " sid de\t", p + " sid delete"},
			{"redirection to a descriptor variable", `((BASH_VERSINFO[0] * 100 + BASH_VERSINFO[1] >= 401)) || : >"$HOME/skip"`,
				p + " {fd}</dev/null sid de\t", p + " {fd}</dev/null sid delete"},
			{"redirection to a descriptor array element", `((BASH_VERSINFO[0] * 100 + BASH_VERSINFO[1] >= 401)) || : >"$HOME/skip"`,
				p + " {fd[0]}</dev/null sid de\t", p + " {fd[0]}</dev/null sid delete"},
			{"redirections without word breaks", "COMP_WORDBREAKS=${COMP_WORDBREAKS//[<>]}",
				p + " </dev/null 2>/dev/null sid</dev/null de\t", p + " </dev/null 2>/dev/null sid</dev/null delete"},
			// bash itself calls no completion function after a "&", also in "2>&1".
			{"appending redirections and a here-string", "", p + " >>out 2>>err <<<x sid de\t", p + " >>out 2>>err <<<x sid delete"},
			{"number sign without comments", "shopt -u interactive_comments", p + " sid delete --vrf #x --tri\t", p + " sid delete --vrf #x --trigger-prefix"},
			// The candidates are "help" and "h".
			{"cursor between two blanks", "", p + " sid delete  fc00::1/128" + left(12) + "\t", p + " sid delete h fc00::1/128"},
			// bash replaces only the text after the last word break.
			{"hyphen as a word break", `COMP_WORDBREAKS="$COMP_WORDBREAKS-"`, p + " sid delete --trigger-p\t", p + " sid delete --trigger-prefix"},
			{"hyphen as a word break before a flag", `COMP_WORDBREAKS="$COMP_WORDBREAKS-"`, p + " --ser\t", p + " --server"},
			// bash completes the text before the cursor, and after an open
			// quote only the text after it.
			{"cursor in closed quotes", "", p + ` sid "de"` + left(1) + "\t", p + ` sid "delete"`},
			{"open quote in a flag", "", p + ` --"ser` + "\t", p + ` --"server"`},
			// zsh makes a pattern of these.
			{"trailing backslash in double quotes", "", p + ` sid "de\` + "\t", p + ` sid "delete"`},
			{"trailing backslash in single quotes", "", p + ` sid 'de\` + "\t", p + ` sid 'delete'`},
			// After an open single quote bash evaluates nothing where the
			// directory exists as it is, as the current one does.
			{"file name without a directory after an open quote", "touch '${a-b}-unique-name'", p + ` sid '${a-b}-uni` + "\t", p + ` sid '${a-b}-unique-name'`},
			{"file name with a backslash after an open quote", `mkdir '${a-b}'; touch '${a-b}/un\ique-name'`, p + ` sid '${a-b}/un\i` + "\t", p + ` sid '${a-b}/un\ique-name'`},
			// readline takes a backslash in single quotes for itself, also in
			// $'...', so it sees no open quote here and replaces 'de.
			{"open quote after ANSI-C quotes", "", p + ` --server $'it\'s' sid 'de` + "\t", p + ` --server $'it\'s' sid delete`},
			{"open quote after a word break", `COMP_WORDBREAKS="$COMP_WORDBREAKS-"`, p + ` sid delete --trigger-"p` + "\t", p + ` sid delete --trigger-"prefix"`},
			{"hyphen as a word break at the cursor", `COMP_WORDBREAKS="$COMP_WORDBREAKS-"`, p + " sid delete --trigger-\t", p + " sid delete --trigger-prefix"},
			{"read-only IFS with a hyphen", `readonly IFS=$'\n-'`, p + " --ser\t", p + " --server"},
			{"read-only IFS without a newline", "readonly IFS=:", p + " sid delete --tr\t", p + " sid delete --trigger-prefix"},
			// With set -k, local takes no assignment.
			{"keyword option", "set -k", p + " --ser\t", p + " --server"},
			// bash itself completes this one, without the package too.
			{"variable named like the script's", "__vinbero_server=x", p + " --server $__vinbero_\t", p + " --server $__vinbero_server"},
			// bash compares the candidates with the word by case, also with
			// nocasematch, and else completes a file name.
			{"case-insensitive matching", "shopt -s nocasematch; touch DEMO", p + " sid DE\t", p + " sid DEMO"},
			// The program is called with the user's options.
			{"wrapper that matches without regard to case", "shopt -s nocasematch; profile=Dev; " + p + `() { [[ $profile == dev ]] && command ` + p + ` "$@"; }`,
				p + " sid de\t", p + " sid delete"},
			// bash completes the name of a variable itself; it offers $sub and
			// $subcommand here.
			{"variable name that is the start of another", "sub=de; subcommand=x", p + " sid $sub\t", p + " sid $sub"},
			{"variable name that bash completes", "sub=de; subcommand=x", p + " sid $subc\t", p + " sid $subcommand"},
			// After --tri the program offers --trigger-prefix, which does not
			// start with pro, as vinbero offers --program after --prog. bash
			// then completes a file name; zsh, as before, only where the
			// program offers nothing.
			{"file name where no candidate matches", "touch probe.o", p + " sid delete --tri pro --vrf x" + left(8) + "\t",
				p + " sid delete --tri probe.o --vrf x"},
			// Also with the user's IFS, which zsh's completion system hides.
			{"wrapper that splits with the user's IFS", "IFS=$' \\t\\n,'; profile=dev,localhost; " + p + `() { local name addr; read -r name addr <<<"$profile"; [[ $name == dev ]] && command ` + p + ` --server "$addr" "$@"; }`,
				p + " sid de\t", p + " sid delete"},
			{"keyword option and a file name", "set -k; touch unique-name", p + " sid > uni\t", p + " sid > unique-name"},
			{"keyword option and a file name with set -e", "set -k; touch unique-name; set -e", p + " sid > uni\t", p + " sid > unique-name"},
		} {
			t.Run(sh.name+"/"+tc.name, func(t *testing.T) {
				if got := typeTab(t, sh, tc.setup, tc.keys); got != tc.want {
					t.Errorf("TAB in %q left %q, want %q", tc.keys, got, tc.want)
				}
			})
		}
	}
}

func TestRealZshTabCompletes(t *testing.T) {
	p := testProg
	for _, sh := range interactiveShells() {
		if sh.binary() != "zsh" {
			continue
		}
		for _, tc := range []struct{ name, setup, keys, want string }{
			// The whole word starts no flag, so zsh completes a file name, as
			// where the whole word reached the program, although
			// --trigger-prefix fits the text before and after the cursor.
			{"file name with the cursor in a word that fits a flag", "setopt complete_in_word; touch -- --trace.ix", p + " sid delete --trix x --help" + left(11) + "\t",
				p + " sid delete --trace.ix x --help"},
			// The program offers --trigger-prefix for --tri, which does not fit ".o".
			{"file name with the cursor in it", "setopt complete_in_word; touch -- --trigger.o", p + " sid delete --vrf --tri.o" + left(2) + "\t",
				p + " sid delete --vrf --trigger.o"},
			{"file name with the cursor at the start of a word", "setopt complete_in_word; touch sample-test.o", p + " sid delete --tri -test.o" + left(7) + "\t",
				p + " sid delete --tri sample-test.o"},
			// A later matcher matches the flag, as where the whole word reached
			// the program, also before a file name that fits the word.
			{"matcher with the cursor at the start of a flag", "setopt complete_in_word; zstyle ':completion:*' matcher-list '' 'r:|=*'",
				p + " sid delete --tri" + left(5) + "\t", p + " sid delete --trigger-prefix"},
			{"matcher with the cursor inside a flag", "setopt complete_in_word; zstyle ':completion:*' matcher-list '' 'r:|=*'; touch -- --tracing.ini",
				p + " sid delete --tri" + left(1) + "\t", p + " sid delete --trigger-prefix"},
			// A later matcher matches a subcommand, as where the whole word
			// reached the program.
			{"case-insensitive matcher with the cursor in the word", "setopt complete_in_word; zstyle ':completion:*' matcher-list '' 'm:{a-zA-Z}={A-Za-z}'; touch DELexamplete",
				p + " sid DELte" + left(2) + "\t", p + " sid delete"},
			{"braces with ignore_braces", `setopt ignore_braces; mkdir 'a{b,c}' && ln -s "$HOME/bin/` + p + `" 'a{b,c}/'`,
				"./a{b,c}/" + p + " sid de\t", "./a{b,c}/" + p + " sid delete"},
			{"script loaded with sh_glob", "unfunction _" + p + "; setopt sh_glob; eval \"$COMPLETION_TEST_SCRIPT\"", p + " sid de\t", p + " sid delete"},
			// The completion system hides the user's IFS, so a variable that
			// would be split is passed as typed.
			{"variable with sh_word_split and another IFS", "setopt sh_word_split; IFS=$'\\n'; addr='http://x/a b'",
				p + " --server $addr sid de\t", p + " --server $addr sid delete"},
			{"brackets in the path", `ln -s bin 'a[1]'`, "./a[1]/" + p + " sid de\t", "./a[1]/" + p + " sid delete"},
			{"element of an array", "parts=(sid)", p + " ${parts[1]} de\t", p + " ${parts[1]} delete"},
			{"escaped dollar with set -u", "unset missing; set -u", p + ` --server "http://x/\$missing" sid de` + "\t",
				p + ` --server "http://x/\$missing" sid delete`},
			{"unset variable with set -u", "unset missing; set -u", p + " --server $missing sid de\t", p + " --server $missing sid delete"},
			{"unset variable with a wide name", "unset 変数", p + " --server $変数 sid de\t", p + " --server $変数 sid delete"},
			{"declared variable without a value", "setopt typesettounset; typeset srv", p + " --server $srv sid de\t", p + " --server $srv sid delete"},
			// The completion system turns octal_zeroes off.
			{"variable named like the script's", "__vinbero_server=x", p + " --server $__vinbero_\t", p + " --server $__vinbero_server"},
			{"subscript with a leading zero", "setopt octalzeroes; parts=(a b c d e f g sid)", p + " ${parts[010]} de\t", p + " ${parts[010]} delete"},
			{"unset variable with a wide letter in its name", "addr=x; unset addré", p + " --server $addré sid de\t", p + " --server $addré sid delete"},
			// Candidates go to _describe, so later matchers and completers see
			// them too.
			{"approximate completer", "zstyle ':completion:*' completer _complete _approximate; touch delta", p + " sid delt\t", p + " sid delete"},
			{"case-insensitive matcher", "zstyle ':completion:*' matcher-list '' 'm:{a-zA-Z}={A-Za-z}'; touch DEMO", p + " sid DE\t", p + " sid delete"},
			// zsh would leave the cursor inside the closing quote, and the next
			// word would go into the quotes. "--se"r is completed.
			{"closed quotes", "", p + ` "--ser"` + "\tX", p + ` "--ser"X`},
			{"closed quotes and a file name", "touch -- --serial", p + ` "--ser"` + "\tX", p + ` "--ser"X`},
			{"matcher that matches inside a flag", "zstyle ':completion:*' matcher-list '' 'l:|=*'", p + " sid delete --tri - trigger\t", p + " sid delete --tri - --trigger-prefix"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if got := typeTab(t, sh, tc.setup, tc.keys); got != tc.want {
					t.Errorf("TAB in %q left %q, want %q", tc.keys, got, tc.want)
				}
			})
		}
	}
}

// bash-completion 2 completes the names of variables and the indexes of
// arrays, also as the target of a redirection and after a character that
// COMP_WORDBREAKS holds.
func TestRealBashTabCompletesVariables(t *testing.T) {
	p := testProg
	const arrays = "SERVERS=(a b)\n" + `[[ ${BASH_COMPLETION_VERSINFO-} ]] || : >"$HOME/skip"`
	for _, sh := range interactiveShells() {
		if !strings.Contains(sh.setup, bashCompletionPackage) {
			continue
		}
		for _, tc := range []struct{ name, setup, keys, want string }{
			{"array index", "", p + " --server ${SERVERS[1\t", p + " --server ${SERVERS[1]}"},
			{"array name", "", p + " --server ${SERVE\t", p + " --server ${SERVERS["},
			// bash itself completes this one too, without the package.
			{"variable name", "", p + " --server $SERVE\t", p + " --server $SERVERS"},
			{"array index as the target of a redirection", "", p + " sid > ${SERVERS[1\t", p + " sid > ${SERVERS[1]}"},
			{"array name as the target of a redirection", "", p + " sid > ${SERVE\t", p + " sid > ${SERVERS["},
			{"array index after a word break", `COMP_WORDBREAKS="$COMP_WORDBREAKS,"`, p + " --server a,${SERVERS[1\t", p + " --server a,${SERVERS[1]}"},
			{"read-only prev", "readonly prev=1", p + " --server ${SERVERS[1\t", p + " --server ${SERVERS[1]}"},
			{"read-only cword", "readonly cword=1", p + " --server ${SERVE\t", p + " --server ${SERVERS["},
			{"read-only words", "readonly words=1", p + " --server ${SERVERS[1\t", p + " --server ${SERVERS[1]}"},
			{"read-only words with set -u", "sub=sid; readonly words=1; set -u", p + " $sub de\t", p + " $sub delete"},
			{"read-only cword with set -u", "readonly cword=1; set -u", p + " --server ${SERVE\t", p + " --server ${SERVERS["},
			// The script's own variables are no candidates.
			{"array named like the script's variables", "__vinbero_server=(a b)", p + " --server ${__vinbero_\t", p + " --server ${__vinbero_server["},
			{"key that holds the prefix of the script's variables", "declare -A KEYS=([foo__vinbero_completion_host]=a)",
				p + " --server ${KEYS[foo\t", p + " --server ${KEYS[foo__vinbero_completion_host]}"},
			{"localvar_unset", `shopt -s localvar_unset 2>/dev/null || : >"$HOME/skip"`, p + " --server ${SERVE\t", p + " --server ${SERVERS["},
			{"localvar_unset and an index", `shopt -s localvar_unset 2>/dev/null || : >"$HOME/skip"`, p + " --server ${SERVERS[1\t", p + " --server ${SERVERS[1]}"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if got := typeTab(t, sh, arrays+"\n"+tc.setup, tc.keys); got != tc.want {
					t.Errorf("TAB in %q left %q, want %q", tc.keys, got, tc.want)
				}
			})
		}
	}
}

// bash-completion 2.12 and later complete the file name of a redirection with
// their own helper, which leaves out "." and "..", and the script lets them.
func TestRealBashTabCompletesARedirectionWithThePackage(t *testing.T) {
	p := testProg
	for _, sh := range interactiveShells() {
		if !strings.Contains(sh.setup, bashCompletionPackage) {
			continue
		}
		setup := `declare -F _comp_initialize >/dev/null || : >"$HOME/skip"` + "\ntouch .hidden"
		for _, tc := range []struct{ setup, keys string }{
			{"", p + " sid > ."},
			{"", p + " sid 2>."},
			{"readonly comp_args=1", p + " sid > ."},
		} {
			t.Run(tc.setup+tc.keys, func(t *testing.T) {
				if got, want := typeTab(t, sh, setup+"\n"+tc.setup, tc.keys+"\t"), tc.keys+"hidden"; got != want {
					t.Errorf("TAB in %q left %q, want %q", tc.keys, got, want)
				}
			})
		}
	}
}

// A word may use the shell's last regular expression match, and TAB keeps it.
// bash-completion 2 itself overwrites it.
func TestRealBashTabKeepsTheLastMatch(t *testing.T) {
	for _, sh := range interactiveShells() {
		if sh.name != "bash without bash-completion" {
			continue
		}
		// The second TAB, after C-u, needs the match that the first one kept.
		line := testProg + " ${BASH_REMATCH[1]} de"
		if got := typeTab(t, sh, "[[ sid =~ ^(sid)$ ]]", line+"\t\x15"+line+"\t"); got != line+"lete" {
			t.Errorf("TAB in %q left %q, want %q", line, got, line+"lete")
		}
	}
}

// The words of the line are expanded only where that runs nothing.
func TestRealTabRunsNoSubstitution(t *testing.T) {
	const sub = "$(touch side-effect)"
	p := testProg
	// By default zsh expands the word under the cursor before it completes.
	const setup = "x='a[" + sub + "]'; a=(1 2); bindkey '^I' complete-word 2>/dev/null"
	for _, sh := range interactiveShells() {
		for _, words := range []string{
			`"` + sub + `" de`, "`touch side-effect` de", "$((" + `a[` + sub + `]` + ")) de", "$((x)) de", "${y:-" + sub + "} de",
			`"$a[x]" de`, "$a[x] de", "${a[x]} de", "<(touch side-effect) de",
			"-- " + sub + "/", `-- "` + sub + `/`, "-- ${y:-" + sub + "}/", "-- $a[x]/", "-- ${a[x]}/", "-- $[x]/", "-- ${x@P}/", "-- `touch side-effect`/",
			">$[x]/", "-- #$[x]/", "-- '$[x]/", "-- $'" + sub + "/", "-- '${a[x]}/", "-- '${x@P}/", "-- '${y-" + sub + "}/", "-- 'a${y/b/" + sub + "}/", "-- '${y#" + sub + "}/", "-- '${a[" + sub + "]/", `-- "it's ` + sub + "/", "-- 'a'" + sub + "/", `-- $'a\'b'` + sub + "/", `-- "a"'b'"` + sub + "/",
			"-- '$[x]'/", "-- '${a[x]}'/", "-- '${y-" + sub + "}'/", `-- \$[x]/`, `-- \${a[x]}/`, `-- "\${a[x]}"/`, "-- $'${a[x]}/", "-- $'\\'${a[x]}/",
			// Closed quotes, and the cursor inside them: the shells complete the
			// text before the cursor.
			`-- "` + sub + `/x"`, `-- "` + sub + `/x"` + left(2), "-- '${y-" + sub + "}/x'" + left(2), "-- '${a[x]}/x'" + left(2),
			"-- " + sub + "/x" + left(1), `-- a"` + sub + `"/x`,
		} {
			if words[0] == '>' && sh.binary() == "zsh" {
				continue // zsh completes a redirection without the script
			}
			t.Run(sh.name+"/"+words, func(t *testing.T) {
				typeTab(t, sh, setup, p+" sid "+words+"\t\t")
			})
		}
	}
}

// Without candidates the shells complete a file name. bash completes the text
// after an open quote.
func TestRealTabCompletesFileNames(t *testing.T) {
	const setup = "mkdir dir '${a-b}'; touch dir/unique-name '${a-b}/unique-name'; bindkey '^I' complete-word 2>/dev/null"
	for _, sh := range interactiveShells() {
		for _, dir := range []string{"dir", "~/dir", "$HOME/dir", "${HOME}/dir", "'${a-b}", "'${a-b}'", `\${a-b}`, `"\${a-b}"`, "$'${a-b}", "'.'/'${a-b}", `"."/'${a-b}`, "$HOME/'${a-b}", `"$HOME"/'${a-b}`, `\./'${a-b}`} {
			if (dir == "$'${a-b}" || strings.Contains(dir, "HOME") && strings.Contains(dir, "'")) && sh.binary() == "zsh" {
				continue // _files did not complete these before either, and evaluates the text after "$'"
			}
			t.Run(sh.name+"/"+dir, func(t *testing.T) {
				line := testProg + " sid delete -- " + dir + "/uniq"
				want := line + "ue-name"
				if strings.Count(dir, "'")%2 == 1 {
					want += "'"
				}
				// The shells quote the name in their own ways, so compare the
				// words they stand for.
				got := typeTab(t, sh, setup, line+"\t")
				if expandWords(t, sh, got) != expandWords(t, sh, want) {
					t.Errorf("TAB in %q left %q, want %q", line, got, want)
				}
			})
		}
	}
}

// A subscript with a sign is no reason to keep a word from a file name.
func TestRealTabCompletesAFileNameAfterASignedSubscript(t *testing.T) {
	p := testProg
	const setup = "mkdir dir; touch dir/unique-name; parts=(dir); bindkey '^I' complete-word 2>/dev/null\n" +
		`[[ -z ${BASH_VERSION-} ]] || ((BASH_VERSINFO[0] * 100 + BASH_VERSINFO[1] >= 402)) || : >"$HOME/skip"`
	for _, sh := range interactiveShells() {
		keys, want := p+` sid delete -- "${parts[-1]}/uniq`, p+` sid delete -- "${parts[-1]}/unique-name"`
		// bash before 5.3 escapes the "$" of the word when it completes it,
		// with the script of urfave/cli too.
		escaped := ""
		if bashBefore(sh, 503) {
			escaped = p + ` sid delete -- "\${parts[-1]}/unique-name"`
		}
		if sh.binary() == "zsh" {
			keys, want = p+" sid delete -- ${parts[-1]}/uniq", p+" sid delete -- ${parts[-1]}/unique-name"
		}
		t.Run(sh.name, func(t *testing.T) {
			if got := typeTab(t, sh, setup, keys+"\t"); got != want && (escaped == "" || got != escaped) {
				t.Errorf("TAB in %q left %q, want %q", keys, got, want)
			}
		})
	}
}

// expandWords returns the words that line stands for in sh, one per line. The
// line must run nothing when it is expanded.
func expandWords(t *testing.T, sh interactiveShell, line string) string {
	t.Helper()
	// The argument after the script is $0, so line is $1.
	cmd := exec.Command(sh.binary(), "-c", `eval "set -- $1"; printf '%s\n' "$@"`, "sh", line)
	cmd.Env = []string{"HOME=/home-of-the-test", "PATH=/usr/bin:/bin"}
	if sh.binary() == "zsh" {
		cmd.Args = slices.Insert(cmd.Args, 1, "-f")
	}
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("expanding %q: %v", line, err)
	}
	return string(out)
}

// bash checks only the text after an open quote for a directory. A directory
// named like the whole word must not keep it from being evaluated.
func TestRealTabRunsNoSubstitutionNextToADirectory(t *testing.T) {
	const word = "${y-$(touch side-effect)}"
	for _, sh := range interactiveShells() {
		t.Run(sh.name, func(t *testing.T) {
			typeTab(t, sh, "mkdir 'a"+word+"'; bindkey '^I' complete-word 2>/dev/null",
				testProg+" sid delete -- a'"+word+"/\t\t")
		})
	}
}

// The word that names the program resolves as in the shell, also when the
// program is not on PATH. The variables hold relative paths, since the
// temporary directory may hold a space, and an unquoted variable is then
// split into words.
func TestRealTabResolvesTheProgram(t *testing.T) {
	p := testProg
	const offPath = "PATH=/usr/bin:/bin\n"
	link := func(dir string) string {
		return `mkdir -p "` + dir + `" && ln -s "$HOME/bin/` + p + `" "` + dir + `/"` + "\n"
	}
	for _, sh := range interactiveShells() {
		for _, tc := range []struct {
			name, setup, prog string
			bashOnly          bool
		}{
			{"tilde", "", "~/bin/" + p, false},
			{"quoted variable", "", `"$HOME"/bin/` + p, false},
			{"variables in braces", link("$HOME/alt") + "dir=alt", `"${HOME}/${dir}"/` + p, false},
			{"number sign and dollar", link("$HOME/a#1/b$"), "~/a#1/b$/" + p, false},
			{"dollar before a dot", link("$HOME/a$.1"), "~/a$.1/" + p, false},
			{"dollar before a plus or a brace", link("$HOME/a$+/b$}"), "~/a$+/b$}/" + p, false},
			{"wide blank", link("$HOME/会議　資料"), "~/会議　資料/" + p, false},
			{"braces around one word", link("$HOME/a{b}"), "~/a{b}/" + p, false},
			{"quoted dollar", link("$HOME/b$"), `"$HOME/b$"/` + p, false},
			{"quoted parentheses", link("$HOME/my tools (dev)"), `"$HOME/my tools (dev)"/` + p, false},
			{"escapes", link("$HOME/my tools, 道具"), `~/my\ tools,\ 道具/` + p, false},
			{"dollar before a blank", link("$HOME/US$ tools"), `"$HOME/US$ tools"/` + p, false},
			{"dollar before an escape", link("$HOME/US$ tools"), `~/US$\ tools/` + p, false},
			{"dollar after a bracket", link("$HOME/a]$"), `~/a]$/` + p, false},
			{"star in brackets", link("$HOME/a[*]"), `~/"a[*]"/` + p, false},
			{"dollar before a bracket", link("$HOME/a$]"), `~/a$]/` + p, false},
			{"dollar before a wide character", link("$HOME/a$€—"), `~/a$€—/` + p, false},
			{"quoted dollar before a quote", link("$HOME/apps$'xyz"), `"$HOME/apps$'xyz"/` + p, false},
			{"quoted dollar before an ampersand", link("$HOME/a$&"), `"$HOME/a$&"/` + p, false},
			{"variable name in single quotes", `mkdir ~/'$cache' && ln -s "$HOME/bin/` + p + `" ~/'$cache'/` + "\nunset cache",
				`~/'$cache'/` + p, false},
			{"wide variable name in single quotes", `mkdir ~/'$café' && ln -s "$HOME/bin/` + p + `" ~/'$café'/` + "\nunset café",
				`~/'$café'/` + p, false},
			{"variable named like a local of the script", link("alt") + "word=./alt cur=./alt", "$word/../$cur/" + p, false},
			{"array in single quotes", `mkdir ~/'${name[*]}' && ln -s "$HOME/bin/` + p + `" ~/'${name[*]}'/` + "\nunset name",
				`~/'${name[*]}'/` + p, false},
			{"variables named like completion words", link("alt") + "words=./alt cword=./alt prev=./alt", "$words/../$cword/../$prev/" + p, true},
		} {
			if tc.bashOnly && sh.binary() != "bash" {
				continue
			}
			t.Run(sh.name+"/"+tc.name, func(t *testing.T) {
				keys := tc.prog + " sid de\t"
				if got, want := typeTab(t, sh, offPath+tc.setup, keys), tc.prog+" sid delete"; got != want {
					t.Errorf("TAB in %q left %q, want %q", keys, got, want)
				}
			})
		}
	}
}

// A program word that expands to more than one word, or only by running a
// command, is not called.
func TestRealTabDoesNotRunAnotherProgram(t *testing.T) {
	p := testProg
	other := `printf '%s\n' '#!/bin/sh' 'echo ran >"$HOME/side-effect"' >"$HOME/other"; chmod +x "$HOME/other"` + "\n"
	for _, sh := range interactiveShells() {
		for _, tc := range []struct{ name, setup, prog string }{
			// The line would run $HOME/other with the argument "x/<prog>".
			{"split variable", "w='./other x'; setopt shwordsplit 2>/dev/null", "$w/" + p},
			{"substitution", "", "$(./other)/" + p},
		} {
			t.Run(sh.name+"/"+tc.name, func(t *testing.T) {
				typeTab(t, sh, other+tc.setup, tc.prog+" sid de\t")
			})
		}
	}
}

// A wrapper may drop the completion flag; the program then must not take the
// call for an ordinary command line.
func TestRealTabThroughAWrapperThatDropsTheFlag(t *testing.T) {
	p := testProg
	wrapper := p + `() { "$HOME/bin/` + p + `" "$1" "$2" "$3" "$4"; }` + "\nexport " + guardedEnv + "=1"
	for _, sh := range interactiveShells() {
		t.Run(sh.name, func(t *testing.T) {
			typeTab(t, sh, wrapper, p+" sid delete --trigger-prefix fc00::1/128 \t\t")
		})
	}
}

func TestRealTabAfterDoubleDashDoesNotRunTheCommand(t *testing.T) {
	p := testProg
	for _, sh := range interactiveShells() {
		for _, keys := range []string{
			p + " sid delete --trigger-prefix fc00::1/128 --\t\t",
			p + " sid delete --trigger-prefix fc00::1/128 -- \t\t",
			p + " sid delete --trigger-prefix fc00::1/128 -- --vrf" + left(3) + "\t\t",
		} {
			t.Run(sh.name+"/"+keys, func(t *testing.T) {
				typeTab(t, sh, "", keys)
			})
		}
	}
}

// bashBefore reports whether sh is a bash older than the version given as
// major * 100 + minor.
func bashBefore(sh interactiveShell, version int) bool {
	if sh.binary() != "bash" {
		return false
	}
	cmd := exec.Command("bash", "--norc", "--noprofile", "-c", `echo $((BASH_VERSINFO[0] * 100 + BASH_VERSINFO[1]))`)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH")} // no BASH_ENV
	out, err := cmd.Output()
	if err != nil {
		return false
	}
	got, err := strconv.Atoi(strings.TrimSpace(string(out)))
	return err == nil && got < version
}
