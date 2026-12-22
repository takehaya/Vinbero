package cli

import (
	"errors"
	"fmt"
	"math"

	"github.com/urfave/cli/v2"
)

// uint32Flag reads a uint flag whose request field is a uint32.
//
// The flag parser accepts the full width of uint, which is 64 bits on the
// platforms this runs on, so a plain conversion wraps: --args-offset
// 4294967303 would be sent as 7 and pass the daemon's range check, and
// --bd-id 4294967296 on a flush would become 0, which means every BD. A value
// that does not fit is refused before any request is sent.
func uint32Flag(c *cli.Context, name string) (uint32, error) {
	v := c.Uint(name)
	if uint64(v) > math.MaxUint32 {
		return 0, fmt.Errorf("--%s %d out of range (max %d)", name, v, uint32(math.MaxUint32))
	}
	return uint32(v), nil
}

// flushScopeFlag reads the flag that limits a flush to one BD or one table.
//
// The request says "every one" with 0, so a 0 the user typed cannot be sent
// as an ID: a flush meant for table 0 would delete the entries of every
// table. Leaving the flag out is the way to flush everything.
func flushScopeFlag(c *cli.Context, name string) (uint32, error) {
	id, err := uint32Flag(c, name)
	if err != nil {
		return 0, err
	}
	if id == 0 && c.IsSet(name) {
		return 0, fmt.Errorf("--%s 0 does not select ID 0, nothing was deleted: leave --%s out to flush everything, or remove the entries of ID 0 with the delete command", name, name)
	}
	return id, nil
}

// confirmFlag is the --yes flag of a destructive command.
//
// Required only checks that the flag is present, so --yes=false would pass it
// and run the command. The flag's action refuses any value but true, and runs
// before the command's own action, so no request is sent.
func confirmFlag() cli.Flag {
	return &cli.BoolFlag{
		Name:     "yes",
		Required: true,
		Usage:    "Confirm the destructive operation",
		Action: func(_ *cli.Context, confirmed bool) error {
			if !confirmed {
				return errors.New("not confirmed: --yes is false, nothing was deleted")
			}
			return nil
		},
	}
}
