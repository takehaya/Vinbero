package cli

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"connectrpc.com/connect"
	"github.com/urfave/cli/v2"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
)

func bgpPeerGroupCommand() *cli.Command {
	return &cli.Command{
		Name:  "peer-group",
		Usage: "Manage reusable BGP peer groups",
		Subcommands: []*cli.Command{
			bgpPeerGroupPutCmd(),
			bgpPeerGroupDeleteCmd(),
			bgpPeerGroupListCmd(),
		},
	}
}

func bgpPeerGroupFlags() []cli.Flag {
	return []cli.Flag{
		&cli.StringFlag{Name: "name", Required: true, Usage: "Peer group name"},
		&cli.UintFlag{Name: "peer-asn", Usage: "Peer autonomous system number (0 = accept any ASN)"},
		&cli.StringFlag{Name: "description", Usage: "Human-readable peer group description"},
		&cli.StringFlag{Name: "local-address", Usage: "Local transport IP address"},
		&cli.UintFlag{Name: "hold-time", Value: 90, Usage: "Hold timer in seconds"},
		&cli.UintFlag{Name: "keepalive", Value: 30, Usage: "Keepalive interval in seconds"},
		&cli.UintFlag{Name: "connect-retry", Value: 5, Usage: "ConnectRetry timer in seconds"},
		&cli.StringFlag{Name: "families", Usage: "Comma-separated address families"},
		&cli.UintFlag{Name: "ebgp-multihop", Usage: "eBGP multihop TTL (0 = disabled)"},
		&cli.BoolFlag{Name: "add-paths-receive", Usage: "Negotiate ADD-PATH receive"},
		&cli.BoolFlag{Name: "passive", Usage: "Accept inbound TCP connections only"},
		&cli.StringFlag{Name: "auth-mode", Value: "none", Usage: "Transport auth mode: none | md5 | tcp_ao"},
		&cli.StringFlag{Name: "md5-password-ref", Usage: "TCP-MD5 password reference (file:/abs/path or env:VAR_NAME)"},
		&cli.StringFlag{Name: "tcp-ao-keychain", Usage: "TCP-AO keychain name"},
		&cli.UintFlag{Name: "tcp-ao-send-id", Usage: "TCP-AO preferred send key ID (0..255)"},
		&cli.BoolFlag{Name: "bfd", Usage: "Enable built-in BFD for members of this peer group"},
		&cli.UintFlag{Name: "bfd-min-tx-ms", Usage: "BFD desired minimum TX interval in milliseconds"},
		&cli.UintFlag{Name: "bfd-min-rx-ms", Usage: "BFD required minimum RX interval in milliseconds"},
		&cli.UintFlag{Name: "bfd-multiplier", Usage: "BFD detection multiplier"},
		&cli.BoolFlag{Name: "bfd-multihop", Usage: "Run multihop BFD (RFC 5883)"},
		&cli.StringFlag{Name: "import-policies", Usage: "Comma-separated import policy names"},
		&cli.StringFlag{Name: "export-policies", Usage: "Comma-separated export policy names"},
		&cli.StringFlag{Name: "default-import-action", Usage: "Default import action: accept | reject"},
		&cli.StringFlag{Name: "default-export-action", Usage: "Default export action: accept | reject"},
	}
}

func bgpPeerGroupFromFlags(c *cli.Context) (*v1.BgpPeerGroupConfig, error) {
	peerASN, err := uint32Flag(c, "peer-asn")
	if err != nil {
		return nil, err
	}
	holdTime, err := uint32Flag(c, "hold-time")
	if err != nil {
		return nil, err
	}
	keepalive, err := uint32Flag(c, "keepalive")
	if err != nil {
		return nil, err
	}
	if c.IsSet("hold-time") && !c.IsSet("keepalive") {
		keepalive = holdTime / 3
	}
	connectRetry, err := uint32Flag(c, "connect-retry")
	if err != nil {
		return nil, err
	}
	multihop, err := uint32Flag(c, "ebgp-multihop")
	if err != nil {
		return nil, err
	}
	authCfg, err := bgpPeerAuthFromFlags(c)
	if err != nil {
		return nil, err
	}
	bfdCfg, err := bgpPeerBfdFromFlags(c)
	if err != nil {
		return nil, err
	}
	return &v1.BgpPeerGroupConfig{
		Name:                strings.TrimSpace(c.String("name")),
		PeerAsn:             peerASN,
		Description:         c.String("description"),
		LocalAddress:        c.String("local-address"),
		HoldTimeSec:         holdTime,
		KeepaliveSec:        keepalive,
		ConnectRetrySec:     connectRetry,
		Families:            csvFlag(c.String("families")),
		EbgpMultihop:        multihop,
		AddPathsReceive:     c.Bool("add-paths-receive"),
		Passive:             c.Bool("passive"),
		Auth:                authCfg,
		Bfd:                 bfdCfg,
		ImportPolicies:      csvFlag(c.String("import-policies")),
		ExportPolicies:      csvFlag(c.String("export-policies")),
		DefaultImportAction: strings.TrimSpace(c.String("default-import-action")),
		DefaultExportAction: strings.TrimSpace(c.String("default-export-action")),
	}, nil
}

func bgpPeerGroupPutCmd() *cli.Command {
	return &cli.Command{
		Name:  "put",
		Usage: "Create or replace a BGP peer group (settings not given are reset)",
		Flags: bgpPeerGroupFlags(),
		Action: func(c *cli.Context) error {
			pg, err := bgpPeerGroupFromFlags(c)
			if err != nil {
				return err
			}
			clients := clientsFromContext(c)
			resp, err := clients.BgpPeer.PeerGroupPut(context.Background(), connect.NewRequest(&v1.PeerGroupPutRequest{
				PeerGroup: pg,
			}))
			if err != nil {
				return err
			}
			if useJSON(c) {
				return printJSON(resp.Msg.PeerGroup)
			}
			fmt.Printf("BGP peer group saved: %s\n", resp.Msg.PeerGroup.GetName())
			return nil
		},
	}
}

func bgpPeerGroupDeleteCmd() *cli.Command {
	return &cli.Command{
		Name:  "delete",
		Usage: "Delete an unused runtime BGP peer group",
		Flags: []cli.Flag{
			&cli.StringFlag{Name: "name", Required: true, Usage: "Peer group name"},
		},
		Action: func(c *cli.Context) error {
			clients := clientsFromContext(c)
			if _, err := clients.BgpPeer.PeerGroupDelete(context.Background(), connect.NewRequest(&v1.PeerGroupDeleteRequest{
				Name: c.String("name"),
			})); err != nil {
				return err
			}
			fmt.Printf("BGP peer group deleted: %s\n", c.String("name"))
			return nil
		},
	}
}

func bgpPeerGroupListCmd() *cli.Command {
	return &cli.Command{
		Name:  "list",
		Usage: "List configured BGP peer groups",
		Action: func(c *cli.Context) error {
			clients := clientsFromContext(c)
			resp, err := clients.BgpPeer.PeerGroupList(context.Background(), connect.NewRequest(&v1.PeerGroupListRequest{}))
			if err != nil {
				return err
			}
			if useJSON(c) {
				return printJSON(resp.Msg.PeerGroups)
			}
			printBgpPeerGroupsTable(resp.Msg.PeerGroups)
			return nil
		},
	}
}

func bgpDynamicNeighborCommand() *cli.Command {
	return &cli.Command{
		Name:  "dynamic-neighbor",
		Usage: "Manage BGP dynamic neighbor CIDR ranges",
		Subcommands: []*cli.Command{
			bgpDynamicNeighborAddCmd(),
			bgpDynamicNeighborDeleteCmd(),
			bgpDynamicNeighborListCmd(),
		},
	}
}

func bgpDynamicNeighborAddCmd() *cli.Command {
	return &cli.Command{
		Name:  "add",
		Usage: "Add a BGP dynamic neighbor CIDR range bound to a peer group",
		Flags: []cli.Flag{
			&cli.StringFlag{Name: "prefix", Required: true, Usage: "Allowed client CIDR prefix"},
			&cli.StringFlag{Name: "peer-group", Required: true, Usage: "Target peer group name"},
			&cli.UintFlag{Name: "max-dynamic-peers", Usage: "Maximum concurrent dynamic peers (default 64, max 4096)"},
			&cli.BoolFlag{Name: "allow-open-import", Usage: "Explicitly permit open import when peer group has no import policy or default reject"},
		},
		Action: func(c *cli.Context) error {
			maxPeers, err := uint32Flag(c, "max-dynamic-peers")
			if err != nil {
				return err
			}
			clients := clientsFromContext(c)
			resp, err := clients.BgpPeer.DynamicNeighborAdd(context.Background(), connect.NewRequest(&v1.DynamicNeighborAddRequest{
				DynamicNeighbor: &v1.BgpDynamicNeighborConfig{
					Prefix:          strings.TrimSpace(c.String("prefix")),
					PeerGroup:       strings.TrimSpace(c.String("peer-group")),
					MaxDynamicPeers: maxPeers,
					AllowOpenImport: c.Bool("allow-open-import"),
				},
			}))
			if err != nil {
				return err
			}
			if useJSON(c) {
				return printJSON(resp.Msg.DynamicNeighbor)
			}
			dn := resp.Msg.DynamicNeighbor
			fmt.Printf("BGP dynamic neighbor added: %s -> %s (max=%d)\n",
				dn.GetPrefix(), dn.GetPeerGroup(), dn.GetMaxDynamicPeers())
			return nil
		},
	}
}

func bgpDynamicNeighborDeleteCmd() *cli.Command {
	return &cli.Command{
		Name:  "delete",
		Usage: "Delete a runtime BGP dynamic neighbor CIDR range",
		Flags: []cli.Flag{
			&cli.StringFlag{Name: "prefix", Required: true, Usage: "CIDR prefix"},
			&cli.StringFlag{Name: "peer-group", Usage: "Peer group name"},
		},
		Action: func(c *cli.Context) error {
			clients := clientsFromContext(c)
			if _, err := clients.BgpPeer.DynamicNeighborDelete(context.Background(), connect.NewRequest(&v1.DynamicNeighborDeleteRequest{
				Prefix:    strings.TrimSpace(c.String("prefix")),
				PeerGroup: strings.TrimSpace(c.String("peer-group")),
			})); err != nil {
				return err
			}
			fmt.Printf("BGP dynamic neighbor deleted: %s\n", c.String("prefix"))
			return nil
		},
	}
}

func bgpDynamicNeighborListCmd() *cli.Command {
	return &cli.Command{
		Name:  "list",
		Usage: "List configured BGP dynamic neighbor CIDR ranges",
		Action: func(c *cli.Context) error {
			clients := clientsFromContext(c)
			resp, err := clients.BgpPeer.DynamicNeighborList(context.Background(), connect.NewRequest(&v1.DynamicNeighborListRequest{}))
			if err != nil {
				return err
			}
			if useJSON(c) {
				return printJSON(resp.Msg.DynamicNeighbors)
			}
			printBgpDynamicNeighborsTable(resp.Msg.DynamicNeighbors)
			return nil
		},
	}
}

func printBgpPeerGroupsTable(groups []*v1.BgpPeerGroupConfig) {
	headers := []string{"NAME", "ASN", "FAMILIES", "IMPORT_POLICIES", "DEFAULT_IMPORT", "AUTH", "OWNER"}
	rows := make([][]string, 0, len(groups))
	for _, pg := range groups {
		owner := "runtime"
		if pg.GetConfigOwned() {
			owner = "config"
		}
		authStr := formatProtoEnum(pg.GetAuth().GetMode(), "BGP_PEER_AUTH_MODE_")
		rows = append(rows, []string{
			pg.GetName(),
			strconv.FormatUint(uint64(pg.GetPeerAsn()), 10),
			strings.Join(pg.GetFamilies(), ","),
			strings.Join(pg.GetImportPolicies(), ","),
			pg.GetDefaultImportAction(),
			authStr,
			owner,
		})
	}
	printTable(headers, rows)
	for _, pg := range groups {
		if r := pg.GetPendingReason(); r != "" {
			fmt.Printf("pending peer group %s: %s\n", pg.GetName(), r)
		}
	}
}

func printBgpDynamicNeighborsTable(neighbors []*v1.BgpDynamicNeighborConfig) {
	headers := []string{"PREFIX", "PEER_GROUP", "MAX_PEERS", "ALLOW_OPEN_IMPORT", "OWNER"}
	rows := make([][]string, 0, len(neighbors))
	for _, dn := range neighbors {
		owner := "runtime"
		if dn.GetConfigOwned() {
			owner = "config"
		}
		rows = append(rows, []string{
			dn.GetPrefix(),
			dn.GetPeerGroup(),
			strconv.FormatUint(uint64(dn.GetMaxDynamicPeers()), 10),
			strconv.FormatBool(dn.GetAllowOpenImport()),
			owner,
		})
	}
	printTable(headers, rows)
	for _, dn := range neighbors {
		if r := dn.GetPendingReason(); r != "" {
			fmt.Printf("pending dynamic neighbor %s: %s\n", dn.GetPrefix(), r)
		}
	}
}
