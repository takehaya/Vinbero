package completion

import (
	_ "embed"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"slices"
	"strings"

	"github.com/urfave/cli/v2"
)

//go:embed bash_completion.sh
var bashScript string

//go:embed zsh_completion.sh
var zshScript string

func RenderBash(prog string) string {
	return strings.ReplaceAll(bashScript, "{{prog}}", prog)
}

func RenderZsh(prog string) string {
	return strings.ReplaceAll(zshScript, "{{prog}}", prog)
}

// completionFlag is the argument with which the scripts ask for candidates.
// They pass it last.
const completionFlag = "--generate-bash-completion"

// requestEnv is set by the scripts in the environment of the program they ask
// for candidates. With it, the program knows the call for a completion request
// also where a wrapper function or script has changed the arguments.
const requestEnv = "VINBERO_COMPLETION_REQUEST"

// errEarlierScript answers a request that cannot be told from a command line.
// The script hides it, or zsh shows it.
var errEarlierScript = errors.New("not running a command line that ends in " + completionFlag +
	" after a \"--\": it looks like a completion request from a script of an earlier version;" +
	" generate the script again with the completion command")

// Run runs app with os.Args, as a program's main does, and never runs a command
// for a completion request. urfave/cli by itself runs the command when the
// completion flag is not the last argument, or when an argument is "--".
func Run(app *cli.App) error {
	args, err := completionArguments(os.Args, os.Getenv(requestEnv) != "")
	if err != nil || args == nil {
		return err
	}
	if app.EnableBashCompletion && args[len(args)-1] == completionFlag {
		defer listOnlyCandidates()()
		// urfave/cli v2.27.7 returns a nil flag set for two spellings
		// of one flag, then reads it in checkCompletions before checking
		// the parse error. Treat a runtime fault during completion as
		// no candidates. Never retry the line as a command.
		defer func() {
			if p := recover(); p != nil {
				if _, ok := p.(runtime.Error); !ok {
					panic(p)
				}
			}
		}()
	}
	os.Args = args // urfave/cli reads the word being completed from os.Args
	return app.Run(args)
}

// completionArguments returns the arguments to run the app with, or nil when
// the call is a completion request with nothing to complete.
//
// In a request, the arguments end at the last completion flag: what follows it
// was added by a wrapper. A "--" before it leaves only positional arguments,
// and a missing flag means a wrapper has dropped it; neither has candidates.
//
// Outside a request the arguments are those of an ordinary command line,
// where the flag can be the value of another flag. The one exception looks like
// the request of a script written by an earlier version, which sent a "--"
// before the flag when the user completed after one, and set no environment.
func completionArguments(args []string, requested bool) ([]string, error) {
	if !requested {
		last := len(args) - 1
		if last > 0 && args[last] == completionFlag && slices.Contains(args[:last], "--") {
			return nil, errEarlierScript
		}
		return args, nil
	}
	i := lastIndex(args, completionFlag)
	if i < 1 || slices.Contains(args[1:i], "--") {
		return nil, nil
	}
	return args[:i+1], nil
}

func lastIndex(args []string, arg string) int {
	for i := len(args) - 1; i >= 0; i-- {
		if args[i] == arg {
			return i
		}
	}
	return -1
}

// listOnlyCandidates makes the help and version texts empty, and returns the
// function that restores them. urfave/cli prints them in place of candidates
// when the line holds --help or --version, and the shell then offers their
// words.
func listOnlyCandidates() (restore func()) {
	help, helpCustom, version := cli.HelpPrinter, cli.HelpPrinterCustom, cli.VersionPrinter
	cli.HelpPrinter = func(io.Writer, string, interface{}) {}
	cli.HelpPrinterCustom = func(io.Writer, string, interface{}, map[string]interface{}) {}
	cli.VersionPrinter = func(*cli.Context) {}
	return func() {
		cli.HelpPrinter, cli.HelpPrinterCustom, cli.VersionPrinter = help, helpCustom, version
	}
}

func Command() *cli.Command {
	return &cli.Command{
		Name:  "completion",
		Usage: "Output shell completion script",
		Subcommands: []*cli.Command{
			{
				Name:  "bash",
				Usage: "Output bash completion script",
				Action: func(c *cli.Context) error {
					fmt.Print(RenderBash(c.App.Name))
					return nil
				},
			},
			{
				Name:  "zsh",
				Usage: "Output zsh completion script",
				Action: func(c *cli.Context) error {
					fmt.Print(RenderZsh(c.App.Name))
					return nil
				},
			},
		},
	}
}
