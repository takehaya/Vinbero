package cli

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"connectrpc.com/connect"
	"github.com/urfave/cli/v2"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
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
	headers := []string{"ESI", "LOCAL_ATTACHED", "LOCAL_PE", "DF_PE", "MODE", "RD", "DF_ELECTION", "N", "RANK", "ORIGINS", "BD", "V", "SOURCE", "ROLE", "FALLBACK_ESI", "DF_STATUS", "AUTO_ESI_ROUTES"}
	var rows [][]string
	for _, e := range entries {
		base := []string{e.Esi, fmt.Sprint(e.LocalAttached), e.LocalPeSrcAddr, e.DfPeSrcAddr, formatEsiMode(e.RedundancyMode), e.Rd}
		auto := fmt.Sprint(e.GetAutoEsiRoutes())
		if e.AutoEsiRoutesError != "" {
			auto += " (" + e.AutoEsiRoutesError + ")"
		}
		if e.DfElection != v1.DfElection_DF_ELECTION_RFC7432 {
			rows = append(rows, append(base, "legacy", "", "", "", "", "", "", "", "", "", auto))
			continue
		}
		base = append(base, "rfc7432", fmt.Sprint(e.DfCount), fmt.Sprint(e.DfRank), strings.Join(e.Origins, ","))
		status := e.DfNotReadyReason
		if e.DfHeld {
			status = "held"
		} else if e.DfReady {
			status = "ready"
		}
		if len(e.DomainDfs) == 0 {
			rows = append(rows, append(base, "", "", "", "", "", status, auto))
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
			rows = append(rows, append(base[:len(base):len(base)], fmt.Sprint(d.BdId), fmt.Sprint(d.DfId), src, role, d.FallbackEsi, status, auto))
		}
	}
	printTable(headers, rows)
}
