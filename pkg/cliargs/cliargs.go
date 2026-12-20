// Package cliargs holds the check on positional arguments that the vinbero
// and vinberod command lines share.
package cliargs

import (
	"fmt"

	"github.com/urfave/cli/v2"
)

// Stray returns an error that names the first argument of c's command, unless
// there is none or it is a subcommand (the parser adds help to every command).
//
// The flag parser stops at the first word that is neither a flag nor a flag's
// value, and leaves it and everything after it as arguments. A command that
// takes none must refuse them, or it runs without the flags the user wrote.
func Stray(c *cli.Context) error {
	if c.NArg() == 0 || c.Command.Command(c.Args().First()) != nil {
		return nil
	}
	return fmt.Errorf("unexpected argument %q to %q: any flags after it were not read",
		c.Args().First(), c.Command.HelpName)
}
