package cli

import (
	"errors"
	"slices"

	"github.com/takehaya/vinbero/pkg/cliargs"
	"github.com/urfave/cli/v2"
)

// refuseStrayArguments makes every command under cmds that does not declare
// positional arguments (Args: true) fail when it is given any.
//
// A command that ignored them would run without the flags after them
// (cliargs.Stray): bd-peer flush --yes false --bd-id 100 would flush the peers
// of every BD.
//
// NewApp applies it to the whole tree, so a new command is covered unless it
// opts out. In a command group the stray word is one that names no subcommand.
func refuseStrayArguments(cmds []*cli.Command) {
	for _, cmd := range cmds {
		refuseStrayArguments(cmd.Subcommands)
		if cmd.Args {
			continue
		}
		before, after := cmd.Before, cmd.After
		cmd.Before = func(c *cli.Context) error {
			if err := cliargs.Stray(c); err != nil || before == nil {
				return err
			}
			return before(c)
		}
		// A required flag written after the stray word counts as missing, and
		// the parser reports that without calling Before. After still runs
		// then, and its error is added to the parser's.
		cmd.After = func(c *cli.Context) error {
			var err error
			if after != nil {
				err = after(c)
			}
			if missesRequiredFlag(c) { // else Before ran and has checked
				err = errors.Join(err, cliargs.Stray(c))
			}
			return err
		}
	}
}

func missesRequiredFlag(c *cli.Context) bool {
	return slices.ContainsFunc(c.Command.Flags, func(f cli.Flag) bool {
		rf, ok := f.(cli.RequiredFlag)
		return ok && rf.IsRequired() && !c.IsSet(f.Names()[0])
	})
}
