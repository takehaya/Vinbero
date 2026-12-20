package completion

import (
	_ "embed"
	"fmt"
	"os"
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
const completionFlag = "--generate-bash-completion"

// Run runs app with os.Args. With the completion flag anywhere among them it
// only lists candidates and never runs a command. urfave/cli by itself runs the
// command when the flag is not the last argument, or when one of them is "--".
func Run(app *cli.App) error {
	args, ok := completionArguments(os.Args)
	if !ok {
		return nil
	}
	os.Args = args // urfave/cli reads the word being completed from os.Args
	return app.Run(args)
}

// completionArguments returns the arguments to run the app with. For a
// completion request they end with the completion flag: what follows it was
// added by a wrapper, not typed. ok is false when there is nothing to complete,
// because only positional arguments follow a "--".
func completionArguments(args []string) (_ []string, ok bool) {
	i := slices.Index(args, completionFlag)
	if i < 0 {
		return args, true
	}
	if slices.Contains(args[:i], "--") {
		return nil, false
	}
	return args[:i+1], true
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
