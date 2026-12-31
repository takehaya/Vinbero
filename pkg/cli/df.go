package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"connectrpc.com/connect"
	"github.com/urfave/cli/v2"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/evpn"
)

// An older server silently ignores unknown protobuf fields.
func checkDFSupport(c *cli.Context) error {
	resp, err := clientsFromContext(c).Es.EsList(context.Background(), connect.NewRequest(&v1.EsListRequest{}))
	if err != nil {
		return err
	}
	if !resp.Msg.SupportsDfElection {
		return errors.New("upgrade vinberod before setting --df-election or --df-id")
	}
	return nil
}

func parseDFElection(c *cli.Context) (v1.DfElection, error) {
	if !c.IsSet("df-election") {
		return v1.DfElection_DF_ELECTION_UNSPECIFIED, nil
	}
	switch c.String("df-election") {
	case "legacy":
		return v1.DfElection_DF_ELECTION_LEGACY, checkDFSupport(c)
	case "rfc7432":
		return v1.DfElection_DF_ELECTION_RFC7432, checkDFSupport(c)
	default:
		return 0, errors.New("--df-election must be legacy or rfc7432")
	}
}

func parseDFID(c *cli.Context) (*uint32, error) {
	if !c.IsSet("df-id") {
		return nil, nil
	}
	raw := c.String("df-id")
	var id uint32
	if raw != "auto" {
		n, err := strconv.ParseUint(raw, 10, 32)
		if err != nil || n == 0 || n >= 1<<32-1 {
			return nil, errors.New("--df-id must be auto or 1..4294967294")
		}
		id = uint32(n)
	}
	return &id, checkDFSupport(c)
}

func dfIDString(id uint32) string {
	if id == 0 {
		return "auto"
	}
	return fmt.Sprint(id)
}

func printESList(entries []*v1.EthernetSegment) {
	headers := []string{"ESI", "LOCAL_ATTACHED", "LOCAL_PE", "DF_PE", "MODE", "RD", "DF_ELECTION", "N", "RANK", "ORIGINS", "BD", "V", "SOURCE", "ROLE", "FALLBACK_ESI", "DF_STATUS", "AUTO_ESI_ROUTES", "DF_LINK_TRACKING", "TRACKED", "REASON", "RUNNING/TOTAL", "RT4_ADVERTISED", "RT4_PENDING"}
	var rows [][]string
	for _, e := range entries {
		base := []string{e.Esi, fmt.Sprint(e.LocalAttached), e.LocalPeSrcAddr, e.DfPeSrcAddr, formatEsiMode(e.RedundancyMode), e.Rd}
		extra := []string{e.GetDfLinkTracking(), fmt.Sprint(e.DfLinkTracked), e.DfLinkReason, fmt.Sprintf("%d/%d", e.RunningBridgeCircuits, e.BridgeCircuits), fmt.Sprint(e.Rt4Advertised), e.Rt4Pending}
		auto := fmt.Sprint(e.GetAutoEsiRoutes())
		if e.AutoEsiRoutesError != "" {
			auto += " (" + e.AutoEsiRoutesError + ")"
		}
		if e.DfElection != v1.DfElection_DF_ELECTION_RFC7432 {
			status := ""
			if e.ReplacedDfPeSrcAddr != "" {
				status = "replaced " + e.ReplacedDfPeSrcAddr
			}
			rows = append(rows, slices.Concat(base, []string{"legacy", "", "", "", "", "", "", "", "", status, auto}, extra))
			continue
		}
		base = append(base, "rfc7432", fmt.Sprint(e.DfCount), fmt.Sprint(e.DfRank), strings.Join(e.Origins, ","))
		status := e.DfNotReadyReason
		if e.DfReady && status == "" {
			status = "ready"
			if e.DfHeld {
				status = "held"
			}
		}
		if len(e.DomainDfs) == 0 {
			rows = append(rows, slices.Concat(base, []string{"", "", "", "", "", status, auto}, extra))
		}
		for _, d := range e.DomainDfs {
			src, role := "vlan", "non-DF"
			if d.ExplicitId {
				src = "--df-id"
			}
			if d.DfId == 0 {
				src = "invalid"
			}
			if d.LocalDf {
				role = "DF"
			}
			rows = append(rows, slices.Concat(base, []string{fmt.Sprint(d.BdId), fmt.Sprint(d.DfId), src, role, d.FallbackEsi, status, auto}, extra))
		}
	}
	printTable(headers, rows)
}

func setESOptions(c *cli.Context, entry *v1.EthernetSegment) error {
	auto, tracking := c.IsSet("auto-esi-routes"), c.IsSet("df-link-tracking")
	if !auto && !tracking {
		return nil
	}
	policy := c.String("df-link-tracking")
	if tracking {
		if err := evpn.ValidateDFLinkTracking(policy, c.Bool("auto-esi-routes")); err != nil {
			return err
		}
	}
	caps, err := clientsFromContext(c).Es.EsList(context.Background(), connect.NewRequest(&v1.EsListRequest{}))
	if err != nil {
		return err
	}
	if auto {
		if !caps.Msg.SupportsAutoEsiRoutes {
			return fmt.Errorf("upgrade vinberod before setting --auto-esi-routes")
		}
		enabled := c.Bool("auto-esi-routes")
		entry.AutoEsiRoutes = &enabled
	}
	if tracking {
		if !caps.Msg.SupportsDfLinkTracking {
			return fmt.Errorf("upgrade vinberod before setting --df-link-tracking")
		}
		entry.DfLinkTracking = &policy
	}
	return nil
}
