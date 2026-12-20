// Package cliargs holds the check on positional arguments that the command
// lines of the binaries under cmd share.
package cliargs

import (
	"errors"
	"fmt"
	"slices"

	"github.com/urfave/cli/v2"
)

// RefuseStray makes app, and every command in its tree that does not declare
// positional arguments (Args: true), fail when it is given any. Call it once
// the tree is complete; a new command is then covered unless it opts out.
//
// The flag parser stops at the first word that is neither a flag nor a flag's
// value, and leaves it and everything after it as arguments. A command that
// ignored them would run without the flags the user wrote: vinbero bd-peer
// flush --yes false --bd-id 100 would flush the peers of every BD, and
// vinberod --bgp-enabled false -c x.yaml would start with BGP and the default
// config.
//
// In an app or command group with subcommands the stray word is one that names
// none of them.
func RefuseStray(app *cli.App) {
	if !app.Args {
		app.Before, app.After = refuse(app.Before, app.After)
	}
	refuseIn(app.Commands)
}

func refuseIn(cmds []*cli.Command) {
	for _, cmd := range cmds {
		refuseIn(cmd.Subcommands)
		if !cmd.Args {
			cmd.Before, cmd.After = refuse(cmd.Before, cmd.After)
		}
	}
}

// refuse adds the check to a command's hooks.
func refuse(before cli.BeforeFunc, after cli.AfterFunc) (cli.BeforeFunc, cli.AfterFunc) {
	checkedBefore := func(c *cli.Context) error {
		if err := strayError(c); err != nil || before == nil {
			return err
		}
		return before(c)
	}
	// A required flag written after the stray word counts as missing, and
	// the parser reports that without calling Before. After still runs
	// then, and its error is added to the parser's.
	checkedAfter := func(c *cli.Context) error {
		var err error
		if after != nil {
			err = after(c)
		}
		if missesRequiredFlag(c) { // else Before ran and has checked
			err = errors.Join(err, strayError(c))
		}
		return err
	}
	return checkedBefore, checkedAfter
}

// strayError names the first argument of c's command, unless it is a
// subcommand. Every command has at least the parser's own help subcommand.
func strayError(c *cli.Context) error {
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
