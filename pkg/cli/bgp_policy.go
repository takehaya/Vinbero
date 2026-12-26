package cli

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"

	"connectrpc.com/connect"
	"github.com/urfave/cli/v2"
	"gopkg.in/yaml.v3"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/config"
)

func bgpPolicyCommand() *cli.Command {
	return &cli.Command{
		Name:  "policy",
		Usage: "Manage declarative BGP route policies, defined sets, and assignments",
		Subcommands: []*cli.Command{
			bgpPolicyDefinedSetCommand(),
			bgpPolicyPutCmd(),
			bgpPolicyDeleteCmd(),
			bgpPolicyListCmd(),
			bgpPolicyAssignCommand(),
		},
	}
}

func bgpPolicyDefinedSetCommand() *cli.Command {
	return &cli.Command{
		Name:  "defined-set",
		Usage: "Manage BGP policy defined sets",
		Subcommands: []*cli.Command{
			bgpDefinedSetPutCmd(),
			bgpDefinedSetDeleteCmd(),
			bgpDefinedSetListCmd(),
		},
	}
}

type verbatimStringSlice struct {
	values []string
}

func (v *verbatimStringSlice) Set(value string) error {
	v.values = append(v.values, value)
	return nil
}

func (v *verbatimStringSlice) String() string {
	return ""
}

// verbatimStringSliceFlag accepts a repeatable string flag without urfave/cli's
// comma-splitting behavior, so regex entries like "_6500[0-9]{1,2}_" are kept intact.
type verbatimStringSliceFlag struct {
	cli.GenericFlag
}

func (f *verbatimStringSliceFlag) Apply(set *flag.FlagSet) error {
	val := &verbatimStringSlice{}
	for _, name := range f.Names() {
		set.Var(val, name, f.Usage)
	}
	return nil
}

func (f *verbatimStringSliceFlag) IsSliceFlag() bool {
	return true
}

func (f *verbatimStringSliceFlag) String() string {
	return cli.FlagStringer(f)
}

func verbatimStringSliceValues(c *cli.Context, name string) []string {
	v, ok := c.Generic(name).(*verbatimStringSlice)
	if !ok || v == nil {
		return nil
	}
	return slices.Clone(v.values)
}

func bgpDefinedSetPutCmd() *cli.Command {
	return &cli.Command{
		Name:  "put",
		Usage: "Create or replace a BGP policy defined set",
		Flags: []cli.Flag{
			&cli.StringFlag{Name: "type", Required: true, Usage: "prefix | neighbor | as_path | community | ext_community | large_community"},
			&cli.StringFlag{Name: "name", Required: true, Usage: "Defined set name"},
			&verbatimStringSliceFlag{GenericFlag: cli.GenericFlag{Name: "entry", Usage: "Defined set entry (repeatable; passed verbatim without comma splitting; for non-prefix sets)"}},
			&cli.StringSliceFlag{Name: "prefix", Usage: "Prefix entry as CIDR or CIDR:min..max (repeatable; for prefix sets)"},
		},
		Action: func(c *cli.Context) error {
			typ, err := parseCLIDefinedSetType(c.String("type"), false)
			if err != nil {
				return err
			}
			ds := &v1.BgpDefinedSet{
				Type: typ,
				Name: c.String("name"),
				List: verbatimStringSliceValues(c, "entry"),
			}
			if rawPrefixes := c.StringSlice("prefix"); len(rawPrefixes) > 0 {
				prefixes, err := parseCLIPrefixMatches(rawPrefixes)
				if err != nil {
					return err
				}
				ds.Prefixes = prefixes
			}
			clients := clientsFromContext(c)
			resp, err := clients.BgpPolicy.BgpDefinedSetPut(context.Background(), connect.NewRequest(&v1.BgpDefinedSetPutRequest{
				DefinedSet: ds,
			}))
			if err != nil {
				return err
			}
			if useJSON(c) {
				return printJSON(resp.Msg.DefinedSet)
			}
			fmt.Printf("BGP defined set saved: %s/%s\n",
				formatProtoEnum(resp.Msg.DefinedSet.GetType(), "BGP_DEFINED_SET_TYPE_"),
				resp.Msg.DefinedSet.GetName())
			return nil
		},
	}
}

func bgpDefinedSetDeleteCmd() *cli.Command {
	return &cli.Command{
		Name:  "delete",
		Usage: "Delete a runtime BGP policy defined set",
		Flags: []cli.Flag{
			&cli.StringFlag{Name: "type", Required: true, Usage: "prefix | neighbor | as_path | community | ext_community | large_community"},
			&cli.StringFlag{Name: "name", Required: true, Usage: "Defined set name"},
		},
		Action: func(c *cli.Context) error {
			typ, err := parseCLIDefinedSetType(c.String("type"), false)
			if err != nil {
				return err
			}
			clients := clientsFromContext(c)
			if _, err := clients.BgpPolicy.BgpDefinedSetDelete(context.Background(), connect.NewRequest(&v1.BgpDefinedSetDeleteRequest{
				Type: typ,
				Name: c.String("name"),
			})); err != nil {
				return err
			}
			fmt.Printf("BGP defined set deleted: %s/%s\n", strings.ToLower(c.String("type")), c.String("name"))
			return nil
		},
	}
}

func bgpDefinedSetListCmd() *cli.Command {
	return &cli.Command{
		Name:  "list",
		Usage: "List BGP policy defined sets",
		Flags: []cli.Flag{
			&cli.StringFlag{Name: "type", Usage: "Optional type filter: prefix | neighbor | as_path | community | ext_community | large_community"},
		},
		Action: func(c *cli.Context) error {
			typ, err := parseCLIDefinedSetType(c.String("type"), true)
			if err != nil {
				return err
			}
			clients := clientsFromContext(c)
			resp, err := clients.BgpPolicy.BgpDefinedSetList(context.Background(), connect.NewRequest(&v1.BgpDefinedSetListRequest{
				Type: typ,
			}))
			if err != nil {
				return err
			}
			if useJSON(c) {
				return printJSON(resp.Msg.DefinedSets)
			}
			printDefinedSetsTable(resp.Msg.DefinedSets)
			return nil
		},
	}
}

func bgpPolicyPutFlags() []cli.Flag {
	return []cli.Flag{
		&cli.StringFlag{Name: "from-file", Usage: "YAML or JSON file defining a multi-statement route policy"},
		&cli.StringFlag{Name: "name", Usage: "Policy name (required unless set in --from-file)"},
		&cli.StringFlag{Name: "statement", Value: "10", Usage: "Statement name for single-statement flag mode"},
		&cli.StringFlag{Name: "prefix-set", Usage: "Prefix defined set name to match"},
		&cli.StringFlag{Name: "prefix-option", Value: "any", Usage: "Prefix set match option: any | invert"},
		&cli.StringFlag{Name: "neighbor-set", Usage: "Neighbor defined set name to match"},
		&cli.StringFlag{Name: "neighbor-option", Value: "any", Usage: "Neighbor set match option: any | invert"},
		&cli.StringFlag{Name: "as-path-set", Usage: "AS-path defined set name to match"},
		&cli.StringFlag{Name: "as-path-option", Value: "any", Usage: "AS-path set match option: any | all | invert"},
		&cli.StringFlag{Name: "community-set", Usage: "Community defined set name to match"},
		&cli.StringFlag{Name: "community-option", Value: "any", Usage: "Community set match option: any | all | invert"},
		&cli.StringFlag{Name: "ext-community-set", Usage: "Extended community defined set name to match"},
		&cli.StringFlag{Name: "ext-community-option", Value: "any", Usage: "Ext-community set match option: any | all | invert"},
		&cli.StringFlag{Name: "large-community-set", Usage: "Large community defined set name to match"},
		&cli.StringFlag{Name: "large-community-option", Value: "any", Usage: "Large-community set match option: any | all | invert"},
		&cli.StringFlag{Name: "as-path-length", Usage: "AS-path length condition as eq:<n> | ge:<n> | le:<n>"},
		&cli.StringFlag{Name: "families", Usage: "Comma-separated BGP families to match"},
		&cli.StringFlag{Name: "disposition", Usage: "Route disposition: accept | reject (omit to continue)"},
		&cli.UintFlag{Name: "local-pref", Usage: "Set LOCAL_PREF attribute (>= 1)"},
		&cli.StringFlag{Name: "med-op", Usage: "MED modification op: set | add"},
		&cli.Int64Flag{Name: "med", Usage: "MED value (for --med-op set|add)"},
		&cli.UintFlag{Name: "as-prepend-asn", Usage: "ASN to prepend (0 = leftmost ASN in AS_PATH)"},
		&cli.UintFlag{Name: "as-prepend-repeat", Usage: "Number of AS_PATH prepend repetitions (1..32)"},
		&cli.StringFlag{Name: "community-op", Usage: "Standard community op: add | remove | replace"},
		&cli.StringFlag{Name: "community-values", Usage: "Comma-separated standard community values"},
		&cli.StringFlag{Name: "ext-community-op", Usage: "Extended community op: add | remove | replace"},
		&cli.StringFlag{Name: "ext-community-values", Usage: "Comma-separated extended community values"},
		&cli.StringFlag{Name: "large-community-op", Usage: "Large community op: add | remove | replace"},
		&cli.StringFlag{Name: "large-community-values", Usage: "Comma-separated large community values"},
		&cli.StringFlag{Name: "next-hop", Usage: "Set next-hop (\"self\" or IP address)"},
	}
}

func bgpPolicyPutCmd() *cli.Command {
	return &cli.Command{
		Name:  "put",
		Usage: "Create or replace a BGP route policy (via --from-file YAML/JSON or single-statement flags)",
		Flags: bgpPolicyPutFlags(),
		Action: func(c *cli.Context) error {
			pol, err := bgpPolicyFromContext(c)
			if err != nil {
				return err
			}
			clients := clientsFromContext(c)
			resp, err := clients.BgpPolicy.BgpPolicyPut(context.Background(), connect.NewRequest(&v1.BgpPolicyPutRequest{
				Policy: pol,
			}))
			if err != nil {
				return err
			}
			if useJSON(c) {
				return printJSON(resp.Msg.Policy)
			}
			fmt.Printf("BGP policy saved: %s (%d statement(s))\n", resp.Msg.Policy.GetName(), len(resp.Msg.Policy.GetStatements()))
			return nil
		},
	}
}

func bgpPolicyDeleteCmd() *cli.Command {
	return &cli.Command{
		Name:  "delete",
		Usage: "Delete a runtime BGP route policy",
		Flags: []cli.Flag{
			&cli.StringFlag{Name: "name", Required: true, Usage: "Policy name"},
		},
		Action: func(c *cli.Context) error {
			clients := clientsFromContext(c)
			if _, err := clients.BgpPolicy.BgpPolicyDelete(context.Background(), connect.NewRequest(&v1.BgpPolicyDeleteRequest{
				Name: c.String("name"),
			})); err != nil {
				return err
			}
			fmt.Printf("BGP policy deleted: %s\n", c.String("name"))
			return nil
		},
	}
}

func bgpPolicyListCmd() *cli.Command {
	return &cli.Command{
		Name:  "list",
		Usage: "List BGP route policies",
		Action: func(c *cli.Context) error {
			clients := clientsFromContext(c)
			resp, err := clients.BgpPolicy.BgpPolicyList(context.Background(), connect.NewRequest(&v1.BgpPolicyListRequest{}))
			if err != nil {
				return err
			}
			if useJSON(c) {
				return printJSON(resp.Msg.Policies)
			}
			printPoliciesTable(resp.Msg.Policies)
			return nil
		},
	}
}

func bgpPolicyAssignCommand() *cli.Command {
	return &cli.Command{
		Name:  "assign",
		Usage: "Manage global and per-neighbor BGP policy assignments",
		Subcommands: []*cli.Command{
			bgpPolicyAssignSetCmd(),
			bgpPolicyAssignDeleteCmd(),
			bgpPolicyAssignListCmd(),
		},
	}
}

func bgpPolicyAssignSetCmd() *cli.Command {
	return &cli.Command{
		Name:  "set",
		Usage: "Assign BGP route policies to global or a neighbor direction",
		Flags: []cli.Flag{
			&cli.StringFlag{Name: "target", Required: true, Usage: "\"global\" or neighbor IP address"},
			&cli.StringFlag{Name: "direction", Required: true, Usage: "import | export"},
			&cli.StringSliceFlag{Name: "policy", Usage: "Policy name in evaluation order (repeatable)"},
			&cli.StringFlag{Name: "default-action", Required: true, Usage: "Default action when no policy matches: accept | reject"},
			&cli.BoolFlag{Name: "soft-reset", Usage: "Trigger BGP soft-reset in the assigned direction after applying"},
		},
		Action: func(c *cli.Context) error {
			dir, err := parseCLIPolicyDirection(c.String("direction"))
			if err != nil {
				return err
			}
			defAct, err := parseCLIRouteDisposition(c.String("default-action"), false)
			if err != nil {
				return err
			}
			clients := clientsFromContext(c)
			resp, err := clients.BgpPolicy.BgpPolicyAssignmentSet(context.Background(), connect.NewRequest(&v1.BgpPolicyAssignmentSetRequest{
				Assignment: &v1.BgpPolicyAssignment{
					Target:        c.String("target"),
					Direction:     dir,
					Policies:      c.StringSlice("policy"),
					DefaultAction: defAct,
				},
				SoftReset: c.Bool("soft-reset"),
			}))
			if err != nil {
				return err
			}
			if useJSON(c) {
				return printJSON(resp.Msg.Assignment)
			}
			fmt.Printf("BGP policy assignment saved: %s/%s (default=%s)\n",
				resp.Msg.Assignment.GetTarget(),
				formatProtoEnum(resp.Msg.Assignment.GetDirection(), "BGP_POLICY_DIRECTION_"),
				formatProtoEnum(resp.Msg.Assignment.GetDefaultAction(), "BGP_ROUTE_DISPOSITION_"))
			return nil
		},
	}
}

func bgpPolicyAssignDeleteCmd() *cli.Command {
	return &cli.Command{
		Name:  "delete",
		Usage: "Delete a runtime BGP policy assignment",
		Flags: []cli.Flag{
			&cli.StringFlag{Name: "target", Required: true, Usage: "\"global\" or neighbor IP address"},
			&cli.StringFlag{Name: "direction", Required: true, Usage: "import | export"},
			&cli.BoolFlag{Name: "soft-reset", Usage: "Trigger BGP soft-reset in the direction after deleting"},
		},
		Action: func(c *cli.Context) error {
			dir, err := parseCLIPolicyDirection(c.String("direction"))
			if err != nil {
				return err
			}
			clients := clientsFromContext(c)
			if _, err := clients.BgpPolicy.BgpPolicyAssignmentDelete(context.Background(), connect.NewRequest(&v1.BgpPolicyAssignmentDeleteRequest{
				Target:    c.String("target"),
				Direction: dir,
				SoftReset: c.Bool("soft-reset"),
			})); err != nil {
				return err
			}
			fmt.Printf("BGP policy assignment deleted: %s/%s\n", c.String("target"), strings.ToLower(c.String("direction")))
			return nil
		},
	}
}

func bgpPolicyAssignListCmd() *cli.Command {
	return &cli.Command{
		Name:  "list",
		Usage: "List BGP policy assignments",
		Action: func(c *cli.Context) error {
			clients := clientsFromContext(c)
			resp, err := clients.BgpPolicy.BgpPolicyAssignmentList(context.Background(), connect.NewRequest(&v1.BgpPolicyAssignmentListRequest{}))
			if err != nil {
				return err
			}
			if useJSON(c) {
				return printJSON(resp.Msg.Assignments)
			}
			printPolicyAssignmentsTable(resp.Msg.Assignments)
			return nil
		},
	}
}

func bgpPolicyFromContext(c *cli.Context) (*v1.BgpRoutePolicy, error) {
	if path := c.String("from-file"); path != "" {
		return loadPolicyFromFile(path, c.String("name"))
	}
	name := strings.TrimSpace(c.String("name"))
	if name == "" {
		return nil, errors.New("either --from-file or --name is required")
	}
	conds, err := bgpPolicyConditionsFromFlags(c)
	if err != nil {
		return nil, err
	}
	acts, err := bgpPolicyActionsFromFlags(c)
	if err != nil {
		return nil, err
	}
	return &v1.BgpRoutePolicy{
		Name: name,
		Statements: []*v1.BgpPolicyStatement{{
			Name:       c.String("statement"),
			Conditions: conds,
			Actions:    acts,
		}},
	}, nil
}

func loadPolicyFromFile(path, nameOverride string) (*v1.BgpRoutePolicy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read policy file %q: %w", path, err)
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var raw config.BGPRoutePolicyConfig
	if err := dec.Decode(&raw); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("policy file %q is empty", path)
		}
		return nil, fmt.Errorf("decode policy file %q: %w", path, err)
	}
	if nameOverride != "" {
		raw.Name = nameOverride
	}
	return policyConfigToProto(raw)
}

func policyConfigToProto(cfg config.BGPRoutePolicyConfig) (*v1.BgpRoutePolicy, error) {
	stmts := make([]*v1.BgpPolicyStatement, 0, len(cfg.Statements))
	for i, st := range cfg.Statements {
		ps, err := policyStatementConfigToProto(st)
		if err != nil {
			return nil, fmt.Errorf("statements[%d] (%q): %w", i, st.Name, err)
		}
		stmts = append(stmts, ps)
	}
	return &v1.BgpRoutePolicy{Name: cfg.Name, Statements: stmts}, nil
}

func policyStatementConfigToProto(st config.BGPPolicyStatementConfig) (*v1.BgpPolicyStatement, error) {
	cond, err := policyConditionsConfigToProto(st.Conditions)
	if err != nil {
		return nil, err
	}
	act, err := policyActionsConfigToProto(st.Actions)
	if err != nil {
		return nil, err
	}
	return &v1.BgpPolicyStatement{Name: st.Name, Conditions: cond, Actions: act}, nil
}

func policyConditionsConfigToProto(c config.BGPPolicyConditionsConfig) (*v1.BgpPolicyConditions, error) {
	out := &v1.BgpPolicyConditions{Families: c.Families}
	var err error
	if out.PrefixSet, err = matchSetRefConfigToProto(c.PrefixSet); err != nil {
		return nil, err
	}
	if out.NeighborSet, err = matchSetRefConfigToProto(c.NeighborSet); err != nil {
		return nil, err
	}
	if out.AsPathSet, err = matchSetRefConfigToProto(c.AsPathSet); err != nil {
		return nil, err
	}
	if out.CommunitySet, err = matchSetRefConfigToProto(c.CommunitySet); err != nil {
		return nil, err
	}
	if out.ExtCommunitySet, err = matchSetRefConfigToProto(c.ExtCommunitySet); err != nil {
		return nil, err
	}
	if out.LargeCommunitySet, err = matchSetRefConfigToProto(c.LargeCommunitySet); err != nil {
		return nil, err
	}
	if c.AsPathLength != nil {
		op, err := parseCLIAsPathLengthOp(c.AsPathLength.Op)
		if err != nil {
			return nil, err
		}
		out.AsPathLength = &v1.BgpAsPathLengthMatch{Op: op, Value: c.AsPathLength.Value}
	}
	return out, nil
}

func matchSetRefConfigToProto(r *config.BGPMatchSetRefConfig) (*v1.BgpMatchSetRef, error) {
	if r == nil {
		return nil, nil
	}
	opt, err := parseCLIMatchSetOption(r.Option)
	if err != nil {
		return nil, err
	}
	return &v1.BgpMatchSetRef{Name: r.Name, Option: opt}, nil
}

func policyActionsConfigToProto(a config.BGPPolicyActionsConfig) (*v1.BgpPolicyActions, error) {
	disp, err := parseCLIRouteDisposition(a.Disposition, true)
	if err != nil {
		return nil, err
	}
	out := &v1.BgpPolicyActions{Disposition: disp, NextHop: a.NextHop}
	if a.LocalPref != nil {
		v := *a.LocalPref
		out.LocalPref = &v
	}
	if a.Med != nil {
		op, err := parseCLIMedModOp(a.Med.Op)
		if err != nil {
			return nil, err
		}
		out.Med = &v1.BgpMedModAction{Op: op, Value: a.Med.Value}
	}
	if a.AsPrepend != nil {
		out.AsPrepend = &v1.BgpAsPrependAction{Asn: a.AsPrepend.ASN, Repeat: a.AsPrepend.Repeat}
	}
	if out.Community, err = communityModConfigToProto(a.Community); err != nil {
		return nil, err
	}
	if out.ExtCommunity, err = communityModConfigToProto(a.ExtCommunity); err != nil {
		return nil, err
	}
	if out.LargeCommunity, err = communityModConfigToProto(a.LargeCommunity); err != nil {
		return nil, err
	}
	return out, nil
}

func communityModConfigToProto(a *config.BGPCommunityModActionConfig) (*v1.BgpCommunityModAction, error) {
	if a == nil {
		return nil, nil
	}
	op, err := parseCLICommunityModOp(a.Op)
	if err != nil {
		return nil, err
	}
	return &v1.BgpCommunityModAction{Op: op, Values: a.Values}, nil
}

func bgpPolicyConditionsFromFlags(c *cli.Context) (*v1.BgpPolicyConditions, error) {
	out := &v1.BgpPolicyConditions{Families: csvFlag(c.String("families"))}
	var err error
	if out.PrefixSet, err = matchSetRefFromFlags(c, "prefix-set", "prefix-option"); err != nil {
		return nil, err
	}
	if out.NeighborSet, err = matchSetRefFromFlags(c, "neighbor-set", "neighbor-option"); err != nil {
		return nil, err
	}
	if out.AsPathSet, err = matchSetRefFromFlags(c, "as-path-set", "as-path-option"); err != nil {
		return nil, err
	}
	if out.CommunitySet, err = matchSetRefFromFlags(c, "community-set", "community-option"); err != nil {
		return nil, err
	}
	if out.ExtCommunitySet, err = matchSetRefFromFlags(c, "ext-community-set", "ext-community-option"); err != nil {
		return nil, err
	}
	if out.LargeCommunitySet, err = matchSetRefFromFlags(c, "large-community-set", "large-community-option"); err != nil {
		return nil, err
	}
	if raw := strings.TrimSpace(c.String("as-path-length")); raw != "" {
		apl, err := parseCLIAsPathLength(raw)
		if err != nil {
			return nil, err
		}
		out.AsPathLength = apl
	}
	return out, nil
}

func matchSetRefFromFlags(c *cli.Context, nameFlag, optFlag string) (*v1.BgpMatchSetRef, error) {
	name := strings.TrimSpace(c.String(nameFlag))
	if name == "" {
		return nil, nil
	}
	opt, err := parseCLIMatchSetOption(c.String(optFlag))
	if err != nil {
		return nil, err
	}
	return &v1.BgpMatchSetRef{Name: name, Option: opt}, nil
}

func bgpPolicyActionsFromFlags(c *cli.Context) (*v1.BgpPolicyActions, error) {
	disp, err := parseCLIRouteDisposition(c.String("disposition"), true)
	if err != nil {
		return nil, err
	}
	out := &v1.BgpPolicyActions{
		Disposition: disp,
		NextHop:     c.String("next-hop"),
	}
	if c.IsSet("local-pref") {
		lp, err := uint32Flag(c, "local-pref")
		if err != nil {
			return nil, err
		}
		out.LocalPref = &lp
	}
	if c.IsSet("med-op") || c.IsSet("med") {
		op, err := parseCLIMedModOp(c.String("med-op"))
		if err != nil {
			return nil, err
		}
		out.Med = &v1.BgpMedModAction{Op: op, Value: c.Int64("med")}
	}
	if c.IsSet("as-prepend-repeat") || c.IsSet("as-prepend-asn") {
		asn, err := uint32Flag(c, "as-prepend-asn")
		if err != nil {
			return nil, err
		}
		repeat, err := uint32Flag(c, "as-prepend-repeat")
		if err != nil {
			return nil, err
		}
		out.AsPrepend = &v1.BgpAsPrependAction{Asn: asn, Repeat: repeat}
	}
	if out.Community, err = communityModFromFlags(c, "community-op", "community-values"); err != nil {
		return nil, err
	}
	if out.ExtCommunity, err = communityModFromFlags(c, "ext-community-op", "ext-community-values"); err != nil {
		return nil, err
	}
	if out.LargeCommunity, err = communityModFromFlags(c, "large-community-op", "large-community-values"); err != nil {
		return nil, err
	}
	return out, nil
}

func communityModFromFlags(c *cli.Context, opFlag, valFlag string) (*v1.BgpCommunityModAction, error) {
	if !c.IsSet(opFlag) && !c.IsSet(valFlag) {
		return nil, nil
	}
	op, err := parseCLICommunityModOp(c.String(opFlag))
	if err != nil {
		return nil, err
	}
	return &v1.BgpCommunityModAction{Op: op, Values: csvFlag(c.String(valFlag))}, nil
}

func parseCLIDefinedSetType(raw string, allowEmpty bool) (v1.BgpDefinedSetType, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "":
		if allowEmpty {
			return v1.BgpDefinedSetType_BGP_DEFINED_SET_TYPE_UNSPECIFIED, nil
		}
		return v1.BgpDefinedSetType_BGP_DEFINED_SET_TYPE_UNSPECIFIED, errors.New("--type is required")
	case "prefix":
		return v1.BgpDefinedSetType_BGP_DEFINED_SET_TYPE_PREFIX, nil
	case "neighbor":
		return v1.BgpDefinedSetType_BGP_DEFINED_SET_TYPE_NEIGHBOR, nil
	case "as_path", "as-path":
		return v1.BgpDefinedSetType_BGP_DEFINED_SET_TYPE_AS_PATH, nil
	case "community":
		return v1.BgpDefinedSetType_BGP_DEFINED_SET_TYPE_COMMUNITY, nil
	case "ext_community", "ext-community":
		return v1.BgpDefinedSetType_BGP_DEFINED_SET_TYPE_EXT_COMMUNITY, nil
	case "large_community", "large-community":
		return v1.BgpDefinedSetType_BGP_DEFINED_SET_TYPE_LARGE_COMMUNITY, nil
	default:
		return v1.BgpDefinedSetType_BGP_DEFINED_SET_TYPE_UNSPECIFIED,
			fmt.Errorf("unknown defined set type %q (want prefix|neighbor|as_path|community|ext_community|large_community)", raw)
	}
}

func parseCLIPrefixMatches(specs []string) ([]*v1.BgpPrefixMatch, error) {
	out := make([]*v1.BgpPrefixMatch, 0, len(specs))
	for _, spec := range specs {
		pm, err := parseCLIPrefixMatch(spec)
		if err != nil {
			return nil, err
		}
		out = append(out, pm)
	}
	return out, nil
}

func parseCLIPrefixMatch(spec string) (*v1.BgpPrefixMatch, error) {
	s := strings.TrimSpace(spec)
	if !strings.Contains(s, "..") {
		return &v1.BgpPrefixMatch{Cidr: s}, nil
	}
	idx := strings.LastIndexByte(s, ':')
	if idx <= 0 {
		return nil, fmt.Errorf("invalid --prefix %q (want CIDR or CIDR:min..max)", spec)
	}
	cidr, rng := s[:idx], s[idx+1:]
	minStr, maxStr, ok := strings.Cut(rng, "..")
	if !ok {
		return nil, fmt.Errorf("invalid --prefix %q (want CIDR:min..max)", spec)
	}
	minLen, err := strconv.ParseUint(minStr, 10, 8)
	if err != nil {
		return nil, fmt.Errorf("invalid mask_length_min in %q: %w", spec, err)
	}
	maxLen, err := strconv.ParseUint(maxStr, 10, 8)
	if err != nil {
		return nil, fmt.Errorf("invalid mask_length_max in %q: %w", spec, err)
	}
	return &v1.BgpPrefixMatch{
		Cidr:          cidr,
		MaskLengthMin: uint32(minLen),
		MaskLengthMax: uint32(maxLen),
	}, nil
}

func parseCLIMatchSetOption(raw string) (v1.BgpMatchSetOption, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "any":
		return v1.BgpMatchSetOption_BGP_MATCH_SET_OPTION_ANY, nil
	case "all":
		return v1.BgpMatchSetOption_BGP_MATCH_SET_OPTION_ALL, nil
	case "invert":
		return v1.BgpMatchSetOption_BGP_MATCH_SET_OPTION_INVERT, nil
	default:
		return v1.BgpMatchSetOption_BGP_MATCH_SET_OPTION_UNSPECIFIED, fmt.Errorf("unknown match option %q (want any|all|invert)", raw)
	}
}

func parseCLIAsPathLength(raw string) (*v1.BgpAsPathLengthMatch, error) {
	opStr, valStr, ok := strings.Cut(raw, ":")
	if !ok {
		return nil, fmt.Errorf("invalid --as-path-length %q (want eq:<n>|ge:<n>|le:<n>)", raw)
	}
	op, err := parseCLIAsPathLengthOp(opStr)
	if err != nil {
		return nil, err
	}
	val, err := strconv.ParseUint(strings.TrimSpace(valStr), 10, 32)
	if err != nil {
		return nil, fmt.Errorf("invalid --as-path-length value %q: %w", valStr, err)
	}
	return &v1.BgpAsPathLengthMatch{Op: op, Value: uint32(val)}, nil
}

func parseCLIAsPathLengthOp(raw string) (v1.BgpAsPathLengthOp, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "eq", "=":
		return v1.BgpAsPathLengthOp_BGP_AS_PATH_LENGTH_OP_EQ, nil
	case "ge", ">=":
		return v1.BgpAsPathLengthOp_BGP_AS_PATH_LENGTH_OP_GE, nil
	case "le", "<=":
		return v1.BgpAsPathLengthOp_BGP_AS_PATH_LENGTH_OP_LE, nil
	default:
		return v1.BgpAsPathLengthOp_BGP_AS_PATH_LENGTH_OP_UNSPECIFIED, fmt.Errorf("unknown as-path-length op %q (want eq|ge|le)", raw)
	}
}

func parseCLIRouteDisposition(raw string, allowEmpty bool) (v1.BgpRouteDisposition, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "":
		if allowEmpty {
			return v1.BgpRouteDisposition_BGP_ROUTE_DISPOSITION_UNSPECIFIED, nil
		}
		return v1.BgpRouteDisposition_BGP_ROUTE_DISPOSITION_UNSPECIFIED, errors.New("disposition is required (accept|reject)")
	case "accept":
		return v1.BgpRouteDisposition_BGP_ROUTE_DISPOSITION_ACCEPT, nil
	case "reject":
		return v1.BgpRouteDisposition_BGP_ROUTE_DISPOSITION_REJECT, nil
	default:
		return v1.BgpRouteDisposition_BGP_ROUTE_DISPOSITION_UNSPECIFIED, fmt.Errorf("unknown disposition %q (want accept|reject)", raw)
	}
}

func parseCLICommunityModOp(raw string) (v1.BgpCommunityModOp, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "add":
		return v1.BgpCommunityModOp_BGP_COMMUNITY_MOD_OP_ADD, nil
	case "remove":
		return v1.BgpCommunityModOp_BGP_COMMUNITY_MOD_OP_REMOVE, nil
	case "replace":
		return v1.BgpCommunityModOp_BGP_COMMUNITY_MOD_OP_REPLACE, nil
	default:
		return v1.BgpCommunityModOp_BGP_COMMUNITY_MOD_OP_UNSPECIFIED, fmt.Errorf("unknown community op %q (want add|remove|replace)", raw)
	}
}

func parseCLIMedModOp(raw string) (v1.BgpMedModOp, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "set", "replace":
		return v1.BgpMedModOp_BGP_MED_MOD_OP_SET, nil
	case "add", "mod":
		return v1.BgpMedModOp_BGP_MED_MOD_OP_ADD, nil
	default:
		return v1.BgpMedModOp_BGP_MED_MOD_OP_UNSPECIFIED, fmt.Errorf("unknown med op %q (want set|add)", raw)
	}
}

func parseCLIPolicyDirection(raw string) (v1.BgpPolicyDirection, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "import", "in":
		return v1.BgpPolicyDirection_BGP_POLICY_DIRECTION_IMPORT, nil
	case "export", "out":
		return v1.BgpPolicyDirection_BGP_POLICY_DIRECTION_EXPORT, nil
	default:
		return v1.BgpPolicyDirection_BGP_POLICY_DIRECTION_UNSPECIFIED, fmt.Errorf("unknown direction %q (want import|export)", raw)
	}
}

func printDefinedSetsTable(sets []*v1.BgpDefinedSet) {
	headers := []string{"TYPE", "NAME", "OWNER", "ENTRIES"}
	rows := make([][]string, 0, len(sets))
	for _, ds := range sets {
		owner := "runtime"
		if ds.GetConfigOwned() {
			owner = "config"
		}
		var entries []string
		if ds.GetType() == v1.BgpDefinedSetType_BGP_DEFINED_SET_TYPE_PREFIX {
			for _, p := range ds.GetPrefixes() {
				entries = append(entries, fmt.Sprintf("%s:%d..%d", p.GetCidr(), p.GetMaskLengthMin(), p.GetMaskLengthMax()))
			}
		} else {
			entries = ds.GetList()
		}
		rows = append(rows, []string{
			formatProtoEnum(ds.GetType(), "BGP_DEFINED_SET_TYPE_"),
			ds.GetName(),
			owner,
			strings.Join(entries, ","),
		})
	}
	printTable(headers, rows)
}

func printPoliciesTable(policies []*v1.BgpRoutePolicy) {
	headers := []string{"NAME", "OWNER", "STATEMENTS"}
	rows := make([][]string, 0, len(policies))
	for _, p := range policies {
		owner := "runtime"
		if p.GetConfigOwned() {
			owner = "config"
		}
		stmtNames := make([]string, 0, len(p.GetStatements()))
		for _, st := range p.GetStatements() {
			disp := formatProtoEnum(st.GetActions().GetDisposition(), "BGP_ROUTE_DISPOSITION_")
			if disp == "unspecified" {
				disp = "continue"
			}
			stmtNames = append(stmtNames, fmt.Sprintf("%s(%s)", st.GetName(), disp))
		}
		rows = append(rows, []string{p.GetName(), owner, strings.Join(stmtNames, ",")})
	}
	printTable(headers, rows)
	for _, p := range policies {
		if r := p.GetPendingReason(); r != "" {
			fmt.Printf("pending policy %s: %s\n", p.GetName(), r)
		}
	}
}

func printPolicyAssignmentsTable(assignments []*v1.BgpPolicyAssignment) {
	headers := []string{"TARGET", "DIRECTION", "DEFAULT", "OWNER", "POLICIES"}
	rows := make([][]string, 0, len(assignments))
	for _, a := range assignments {
		owner := "runtime"
		if a.GetConfigOwned() {
			owner = "config"
		}
		rows = append(rows, []string{
			a.GetTarget(),
			formatProtoEnum(a.GetDirection(), "BGP_POLICY_DIRECTION_"),
			formatProtoEnum(a.GetDefaultAction(), "BGP_ROUTE_DISPOSITION_"),
			owner,
			strings.Join(a.GetPolicies(), ","),
		})
	}
	printTable(headers, rows)
	for _, a := range assignments {
		if r := a.GetPendingReason(); r != "" {
			fmt.Printf("pending assignment %s/%s: %s\n", a.GetTarget(), formatProtoEnum(a.GetDirection(), "BGP_POLICY_DIRECTION_"), r)
		}
	}
}
