package cli

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"connectrpc.com/connect"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/urfave/cli/v2"
)

func parseSegmentMetaFlag(raw string) ([]*v1.SrPolicySegmentMeta, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	out := make([]*v1.SrPolicySegmentMeta, len(parts))
	for i, part := range parts {
		meta, err := parseSingleSegmentMeta(strings.TrimSpace(part))
		if err != nil {
			return nil, fmt.Errorf("segment-meta[%d] (%q): %w", i, part, err)
		}
		out[i] = meta
	}
	return out, nil
}

func parseSingleSegmentMeta(entry string) (*v1.SrPolicySegmentMeta, error) {
	if entry == "" {
		return &v1.SrPolicySegmentMeta{}, nil
	}
	behStr, structStr, ok := strings.Cut(entry, ":")
	if !ok {
		return nil, fmt.Errorf("want behavior:block/node/func/arg")
	}
	beh, err := strconv.ParseUint(strings.TrimSpace(behStr), 0, 16)
	if err != nil {
		return nil, fmt.Errorf("endpoint_behavior: %w", err)
	}
	lens := strings.Split(strings.TrimSpace(structStr), "/")
	if len(lens) != 4 {
		return nil, fmt.Errorf("SID structure must have 4 fields block/node/func/arg")
	}
	var vals [4]uint32
	for i, s := range lens {
		v, err := strconv.ParseUint(strings.TrimSpace(s), 10, 8)
		if err != nil {
			return nil, fmt.Errorf("structure field %d: %w", i, err)
		}
		vals[i] = uint32(v)
	}
	return &v1.SrPolicySegmentMeta{
		EndpointBehavior: uint32(beh),
		BlockLen:         vals[0],
		NodeLen:          vals[1],
		FuncLen:          vals[2],
		ArgLen:           vals[3],
	}, nil
}

func srPolicyDefFromFlags(c *cli.Context) (*v1.SrPolicyDef, error) {
	color, err := uint32Flag(c, "color")
	if err != nil {
		return nil, err
	}
	preference, err := uint32Flag(c, "preference")
	if err != nil {
		return nil, err
	}
	meta, err := parseSegmentMetaFlag(c.String("segment-meta"))
	if err != nil {
		return nil, err
	}
	var lists []*v1.SrPolicyTransport
	for _, raw := range c.StringSlice("list") {
		w, s, ok := strings.Cut(raw, "@")
		weight, err := strconv.ParseUint(w, 10, 32)
		if !ok || err != nil || s == "" {
			return nil, fmt.Errorf("invalid --list %q, expected weight@SID[+SID...]", raw)
		}
		lists = append(lists, &v1.SrPolicyTransport{Weight: uint32(weight), Segments: strings.Split(s, "+")})
	}
	if len(lists) == 0 && !c.IsSet("segments") {
		return nil, fmt.Errorf(`provide "segments" or --list`)
	}
	return &v1.SrPolicyDef{
		Lists:        lists,
		Color:        color,
		Endpoint:     c.String("endpoint"),
		Segments:     csvFlag(c.String("segments")),
		SegmentMeta:  meta,
		Preference:   preference,
		Advertise:    c.Bool("advertise"),
		RouteTargets: c.StringSlice("route-target"),
	}, nil
}

// srPolicyRouteTargetFlag names the headends an advertised SR Policy is
// for (RFC 9830 Section 4.1).
func srPolicyRouteTargetFlag() cli.Flag {
	return &cli.StringSliceFlag{
		Name: "route-target",
		Usage: "BGP Identifier (IPv4) of a headend the advertised policy is for, sent as a Route Target; repeatable. " +
			"Needed for the policy to pass a route reflector: without one it is advertised with NO_ADVERTISE, " +
			"for the peers it is sent to directly",
	}
}

func srPolicyCommand() *cli.Command {
	defFlags := []cli.Flag{
		&cli.UintFlag{Name: "color", Required: true, Usage: "SR Policy color (matched by the Color Extended Community)"},
		&cli.StringFlag{Name: "endpoint", Required: true, Usage: "Endpoint IPv6 (= egress PE BGP next hop)"},
		&cli.StringSliceFlag{Name: "list", Usage: "Weighted local transport, weight@SID[+SID...] (repeatable)"},
		&cli.StringFlag{Name: "segments", Usage: "Comma-separated transport SRv6 SIDs, e.g. fd00:2::1,fd00:2::2"},
		&cli.StringFlag{Name: "segment-meta", Usage: "Optional comma-separated per-segment behavior:block/node/func/arg metadata, e.g. 0x0065:48/16/16/0,0x0065:48/16/16/0"},
		&cli.UintFlag{Name: "preference", Value: 0, Usage: "Candidate path preference (0 = RFC default 100)"},
		&cli.BoolFlag{Name: "advertise", Usage: "Also advertise this policy into BGP (SAFI 73) using bgp.global.next_hop. update is a full replace: omitting --advertise withdraws a previously advertised policy, so pass it again to keep advertising"},
		srPolicyRouteTargetFlag(),
	}
	keyFlags := []cli.Flag{
		&cli.UintFlag{Name: "color", Required: true, Usage: "SR Policy color"},
		&cli.StringFlag{Name: "endpoint", Required: true, Usage: "Endpoint IPv6"},
	}
	return &cli.Command{
		Name:    "sr-policy",
		Aliases: []string{"srp"},
		Usage:   "Manage SR Policies for color-based steering",
		Subcommands: []*cli.Command{
			{
				Name:  "create",
				Usage: "Define a local SR Policy and install it into the data plane",
				Flags: defFlags,
				Action: func(c *cli.Context) error {
					clients := clientsFromContext(c)
					policy, err := srPolicyDefFromFlags(c)
					if err != nil {
						return err
					}
					resp, err := clients.SrPolicy.SrPolicyCreate(context.Background(),
						connect.NewRequest(&v1.SrPolicyCreateRequest{Policies: []*v1.SrPolicyDef{policy}}))
					if err != nil {
						return err
					}
					return reportSingle(resp.Msg.Errors, "SR Policy", "created")
				},
			},
			{
				Name:  "update",
				Usage: "Replace a local SR Policy's transport / preference",
				Flags: defFlags,
				Action: func(c *cli.Context) error {
					clients := clientsFromContext(c)
					policy, err := srPolicyDefFromFlags(c)
					if err != nil {
						return err
					}
					resp, err := clients.SrPolicy.SrPolicyUpdate(context.Background(),
						connect.NewRequest(&v1.SrPolicyUpdateRequest{Policies: []*v1.SrPolicyDef{policy}}))
					if err != nil {
						return err
					}
					return reportSingle(resp.Msg.Errors, "SR Policy", "updated")
				},
			},
			{
				Name:  "delete",
				Usage: "Delete a local SR Policy (BGP-learned policies are read-only)",
				Flags: keyFlags,
				Action: func(c *cli.Context) error {
					clients := clientsFromContext(c)
					color, err := uint32Flag(c, "color")
					if err != nil {
						return err
					}
					resp, err := clients.SrPolicy.SrPolicyDelete(context.Background(),
						connect.NewRequest(&v1.SrPolicyDeleteRequest{Keys: []*v1.SrPolicyKey{{
							Color:    color,
							Endpoint: c.String("endpoint"),
						}}}))
					if err != nil {
						return err
					}
					return reportSingle(resp.Msg.Errors, "SR Policy", "deleted")
				},
			},
			{
				Name:  "list",
				Usage: "List SR Policies (local + BGP-learned)",
				Action: func(c *cli.Context) error {
					clients := clientsFromContext(c)
					resp, err := clients.SrPolicy.SrPolicyList(context.Background(),
						connect.NewRequest(&v1.SrPolicyListRequest{}))
					if err != nil {
						return err
					}
					if useJSON(c) {
						return printJSON(resp.Msg.Entries)
					}
					headers := []string{"COLOR", "ENDPOINT", "POLICY_ID", "ORIGIN", "PREF", "ACTIVE", "WEIGHT", "INSTALLED", "SEGMENTS", "INVALID_LISTS"}
					var rows [][]string
					for _, e := range resp.Msg.Entries {
						rows = append(rows, retainedPolicyRows(e)...)
						if len(e.Candidates) == 0 && len(e.RetainedLists) == 0 {
							rows = append(rows, []string{
								fmt.Sprintf("%d", e.Color), e.Endpoint, fmt.Sprintf("%d", e.PolicyId),
								"-", "-", "-", "-", "-", "(awaiting candidate)", "-",
							})
							continue
						}
						for _, cand := range e.Candidates {
							active := ""
							if cand.Active {
								active = "*"
							}
							rows = append(rows, policyListRows(e, cand, active)...)
						}
					}
					printTable(headers, rows)
					return nil
				},
			},
		},
	}
}

func formatSRPolicyOrigin(o v1.SrPolicyOrigin) string {
	return formatProtoEnum(o, "SR_POLICY_ORIGIN_")
}

func retainedPolicyRows(e *v1.SrPolicyEntry) [][]string {
	var rows [][]string
	for _, l := range e.RetainedLists {
		rows = append(rows, []string{fmt.Sprint(e.Color), e.Endpoint, fmt.Sprint(e.PolicyId), "-", "-", "retained", fmt.Sprint(l.Weight), "true", strings.Join(l.Segments, ","), "-"})
	}
	return rows
}

func policyListRows(e *v1.SrPolicyEntry, c *v1.SrPolicyCandidate, active string) [][]string {
	lists := c.Lists
	if len(lists) == 0 {
		lists = []*v1.SrPolicyTransport{{Segments: c.Segments}}
	}
	var rows [][]string
	invalid := strings.Join(c.InvalidSegmentLists, "; ")
	for _, l := range lists {
		weight, installed := "-", "-"
		if len(c.Lists) > 0 {
			weight = fmt.Sprint(l.Weight)
			installed = strconv.FormatBool(l.Installed)
		}
		rows = append(rows, []string{fmt.Sprint(e.Color), e.Endpoint, fmt.Sprint(e.PolicyId), formatSRPolicyOrigin(c.Origin), fmt.Sprint(c.Preference), active, weight, installed, strings.Join(l.Segments, ","), strings.Trim(strings.Join([]string{invalid, l.Reason}, "; "), "; ")})
		invalid = ""
	}
	return rows
}
