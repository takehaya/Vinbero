package cli

import (
	"context"
	"fmt"
	"os"
	"strings"

	"connectrpc.com/connect"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/urfave/cli/v2"
	"google.golang.org/protobuf/proto"
)

func resolveLocatorBehavior(s string) (v1.LocatorBehaviorMode, error) {
	normalized := strings.ReplaceAll(s, "-", "_")
	return resolveProtoEnum[v1.LocatorBehaviorMode](normalized, "LOCATOR_BEHAVIOR_MODE_", v1.LocatorBehaviorMode_value)
}

func formatLocatorBehavior(b v1.LocatorBehaviorMode) string {
	return formatProtoEnum(b, "LOCATOR_BEHAVIOR_MODE_")
}

// functionAutoRangeFlags reads --function-auto-start and --function-auto-end.
// With neither given, both are left unset, so that the daemon picks the
// default of the behavior. With one given, the other one takes 0x10 or 0xFFFE,
// as these flags did by default before.
func functionAutoRangeFlags(c *cli.Context) (start, end *uint32, err error) {
	if start, err = optionalUint32Flag(c, "function-auto-start"); err != nil {
		return nil, nil, err
	}
	if end, err = optionalUint32Flag(c, "function-auto-end"); err != nil {
		return nil, nil, err
	}
	if start == nil && end == nil {
		return nil, nil, nil
	}
	if start == nil {
		start = proto.Uint32(0x10)
	}
	if end == nil {
		end = proto.Uint32(0xFFFE)
	}
	return start, end, nil
}

func locatorCommand() *cli.Command {
	return &cli.Command{
		Name:    "locator",
		Aliases: []string{"loc"},
		Usage:   "Manage SRv6 locators",
		Subcommands: []*cli.Command{
			{
				Name:  "create",
				Usage: "Register a locator from which SIDs are allocated",
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "name", Required: true, Usage: "Locator name (operator-chosen)"},
					&cli.StringFlag{Name: "prefix", Required: true, Usage: "IPv6 prefix, e.g. fd00:1:1::/48"},
					&cli.UintFlag{Name: "block-len", Required: true, Usage: "Locator-block length in bits"},
					&cli.UintFlag{Name: "node-len", Required: true, Usage: "Locator-node length in bits"},
					&cli.UintFlag{Name: "function-len", Required: true, Usage: "Function length in bits"},
					&cli.UintFlag{Name: "argument-len", Value: 0, Usage: "Argument length in bits"},
					&cli.StringFlag{Name: "behavior", Value: "classic", Usage: "SID layout: classic | usid | replace_csid"},
					&cli.UintFlag{Name: "function-auto-start", Usage: "Auto-allocator lower bound. Give it together with --function-auto-end: with only --function-auto-end, it is 0x10, below the default band of a usid locator. With neither, the daemon's default: 0xE000..0xFDFF for a 16-bit usid locator, 0xE0000000..0xFDFFFFFF for 32 bits, 0x10..0xFFFE otherwise, ending below the largest value of a function narrower than 16 bits"},
					&cli.UintFlag{Name: "function-auto-end", Usage: "Auto-allocator upper bound. Give it together with --function-auto-start: with only --function-auto-start, it is 0xFFFE; see --function-auto-start"},
				},
				Action: func(c *cli.Context) error {
					behavior, err := resolveLocatorBehavior(c.String("behavior"))
					if err != nil {
						return err
					}
					blockLen, err := uint32Flag(c, "block-len")
					if err != nil {
						return err
					}
					nodeLen, err := uint32Flag(c, "node-len")
					if err != nil {
						return err
					}
					functionLen, err := uint32Flag(c, "function-len")
					if err != nil {
						return err
					}
					argumentLen, err := uint32Flag(c, "argument-len")
					if err != nil {
						return err
					}
					functionAutoStart, functionAutoEnd, err := functionAutoRangeFlags(c)
					if err != nil {
						return err
					}
					loc := &v1.Locator{
						Name:              c.String("name"),
						Prefix:            c.String("prefix"),
						BlockLen:          blockLen,
						NodeLen:           nodeLen,
						FunctionLen:       functionLen,
						ArgumentLen:       argumentLen,
						Behavior:          behavior,
						FunctionAutoStart: functionAutoStart,
						FunctionAutoEnd:   functionAutoEnd,
					}
					clients := clientsFromContext(c)
					resp, err := clients.Locator.LocatorCreate(context.Background(),
						connect.NewRequest(&v1.LocatorCreateRequest{Locators: []*v1.Locator{loc}}))
					if err != nil {
						return err
					}
					return printOperationResult(resp.Msg.Created, resp.Msg.Errors, "Locator")
				},
			},
			{
				Name:  "delete",
				Usage: "Delete a locator",
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "name", Required: true},
					&cli.BoolFlag{Name: "force", Usage: "Drop the locator even if SIDs still reference it"},
				},
				Action: func(c *cli.Context) error {
					clients := clientsFromContext(c)
					resp, err := clients.Locator.LocatorDelete(context.Background(),
						connect.NewRequest(&v1.LocatorDeleteRequest{
							Names: []string{c.String("name")},
							Force: c.Bool("force"),
						}))
					if err != nil {
						return err
					}
					for _, e := range resp.Msg.Errors {
						fmt.Fprintf(os.Stderr, "error: %s: %s\n", e.TriggerPrefix, e.Reason)
					}
					if len(resp.Msg.DeletedNames) > 0 {
						fmt.Printf("Deleted: %s\n", strings.Join(resp.Msg.DeletedNames, ", "))
					}
					// Surface per-item errors as a non-zero exit so
					// scripts/automation can detect partial failures.
					if len(resp.Msg.Errors) > 0 {
						return fmt.Errorf("%d locator delete operation(s) failed", len(resp.Msg.Errors))
					}
					return nil
				},
			},
			{
				Name:  "list",
				Usage: "List registered locators",
				Action: func(c *cli.Context) error {
					clients := clientsFromContext(c)
					resp, err := clients.Locator.LocatorList(context.Background(),
						connect.NewRequest(&v1.LocatorListRequest{}))
					if err != nil {
						return err
					}
					if useJSON(c) {
						return printJSON(resp.Msg.Locators)
					}
					headers := []string{"NAME", "PREFIX", "BEHAVIOR", "BLOCK", "NODE", "FUNC", "ARG", "AUTO_RANGE"}
					var rows [][]string
					for _, l := range resp.Msg.Locators {
						rows = append(rows, []string{
							l.Name, l.Prefix, formatLocatorBehavior(l.Behavior),
							fmt.Sprintf("%d", l.BlockLen),
							fmt.Sprintf("%d", l.NodeLen),
							fmt.Sprintf("%d", l.FunctionLen),
							fmt.Sprintf("%d", l.ArgumentLen),
							fmt.Sprintf("0x%x..0x%x", l.GetFunctionAutoStart(), l.GetFunctionAutoEnd()),
						})
					}
					printTable(headers, rows)
					return nil
				},
			},
			{
				Name:  "get",
				Usage: "Show a single locator",
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "name", Required: true},
				},
				Action: func(c *cli.Context) error {
					clients := clientsFromContext(c)
					resp, err := clients.Locator.LocatorGet(context.Background(),
						connect.NewRequest(&v1.LocatorGetRequest{Name: c.String("name")}))
					if err != nil {
						return err
					}
					l := resp.Msg.GetLocator()
					if l == nil {
						return fmt.Errorf("server returned no locator")
					}
					if useJSON(c) {
						return printJSON(l)
					}
					fmt.Printf("Name:           %s\n", l.Name)
					fmt.Printf("Prefix:         %s\n", l.Prefix)
					fmt.Printf("Behavior:       %s\n", formatLocatorBehavior(l.Behavior))
					fmt.Printf("Block / Node:   %d / %d\n", l.BlockLen, l.NodeLen)
					fmt.Printf("Func / Arg:     %d / %d\n", l.FunctionLen, l.ArgumentLen)
					fmt.Printf("Auto range:     0x%x .. 0x%x\n", l.GetFunctionAutoStart(), l.GetFunctionAutoEnd())
					return nil
				},
			},
		},
	}
}
