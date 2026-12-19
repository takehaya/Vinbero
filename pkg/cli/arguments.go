package cli

import (
	"fmt"
	"slices"

	"github.com/urfave/cli/v2"
)

// refuseStrayArguments makes every command under cmds that does not declare
// positional arguments (Args: true) fail when it is given any.
//
// The flag parser stops at the first word that is neither a flag nor a flag's
// value, and leaves it and everything after it as arguments. A command that
// ignores them runs without the flags the user wrote: bd-peer flush --yes
// false --bd-id 100 would flush the peers of every BD.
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
			if err := strayArgumentError(c); err != nil || before == nil {
				return err
			}
			return before(c)
		}
		// A required flag written after the stray word counts as missing, and
		// the parser reports that without calling Before. After still runs
		// then, and its error is added to the parser's.
		cmd.After = func(c *cli.Context) error {
			if after != nil {
				if err := after(c); err != nil {
					return err
				}
			}
			if !missesRequiredFlag(c) {
				return nil // Before ran, and has refused the word itself
			}
			return strayArgumentError(c)
		}
	}
}

// strayArgumentError names the first argument of c's command, unless it is a
// subcommand. Every command has at least the parser's own help subcommand.
func strayArgumentError(c *cli.Context) error {
	if c.NArg() == 0 || c.Command.Command(c.Args().First()) != nil {
		return nil
	}
	return fmt.Errorf("unexpected argument %q to %q: any flags after it were not read",
		c.Args().First(), c.Command.HelpName)
}

func missesRequiredFlag(c *cli.Context) bool {
	return slices.ContainsFunc(c.Command.Flags, func(f cli.Flag) bool {
		rf, ok := f.(cli.RequiredFlag)
		return ok && rf.IsRequired() && !c.IsSet(f.Names()[0])
	})
}
