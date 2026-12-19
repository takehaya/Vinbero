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
// false --bd-id 100 would flush every BD.
//
// NewApp applies it to the whole tree, so a new command is covered unless it
// opts out. A command group without an action is left alone: the parser's help
// action already refuses a word that names no subcommand.
func refuseStrayArguments(cmds []*cli.Command) {
	for _, cmd := range cmds {
		refuseStrayArguments(cmd.Subcommands)
		if cmd.Args || cmd.Action == nil {
			continue
		}
		action, after := cmd.Action, cmd.After
		cmd.Action = func(c *cli.Context) error {
			if err := strayArgumentError(c); err != nil {
				return err
			}
			return action(c)
		}
		// A required flag written after the stray word counts as missing, and
		// the parser reports that before it reaches the action. After still
		// runs then, and its error is added to the parser's.
		cmd.After = func(c *cli.Context) error {
			if after != nil {
				if err := after(c); err != nil {
					return err
				}
			}
			if !missesRequiredFlag(c) {
				return nil // the action ran, and has refused the word itself
			}
			return strayArgumentError(c)
		}
	}
}

func strayArgumentError(c *cli.Context) error {
	if c.NArg() == 0 {
		return nil
	}
	return fmt.Errorf("unexpected argument %q: %q takes no arguments, and any flags after it were not read",
		c.Args().First(), c.Command.HelpName)
}

func missesRequiredFlag(c *cli.Context) bool {
	return slices.ContainsFunc(c.Command.Flags, func(f cli.Flag) bool {
		rf, ok := f.(cli.RequiredFlag)
		return ok && rf.IsRequired() && !c.IsSet(f.Names()[0])
	})
}
