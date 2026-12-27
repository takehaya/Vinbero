package cli

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"connectrpc.com/connect"
	"github.com/urfave/cli/v2"
	"google.golang.org/protobuf/types/known/fieldmaskpb"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
)

func bgpPeerCommand() *cli.Command {
	return &cli.Command{
		Name:  "peer",
		Usage: "Manage BGP peers dynamically",
		Subcommands: []*cli.Command{
			bgpPeerListCmd(),
			bgpPeerGetCmd(),
			bgpPeerAddCmd(),
			bgpPeerUpdateCmd(),
			bgpPeerDeleteCmd(),
			bgpPeerResetCmd(),
			bgpPeerEnableCmd(),
			bgpPeerDisableCmd(),
		},
	}
}

func bgpPeerListCmd() *cli.Command {
	return &cli.Command{
		Name:  "list",
		Usage: "List configured BGP peers and session state",
		Action: func(c *cli.Context) error {
			clients := clientsFromContext(c)
			resp, err := clients.BgpPeer.PeerList(context.Background(), connect.NewRequest(&v1.PeerListRequest{}))
			if err != nil {
				return err
			}
			if useJSON(c) {
				return printJSON(resp.Msg.Peers)
			}
			printBgpPeersTable(resp.Msg.Peers)
			return nil
		},
	}
}

func bgpPeerGetCmd() *cli.Command {
	return &cli.Command{
		Name:  "get",
		Usage: "Show detailed status for one BGP peer",
		Flags: []cli.Flag{
			&cli.StringFlag{Name: "neighbor", Aliases: []string{"interface"}, Required: true, Usage: "Neighbor IP address or interface name"},
		},
		Action: func(c *cli.Context) error {
			clients := clientsFromContext(c)
			resp, err := clients.BgpPeer.PeerGet(context.Background(), connect.NewRequest(&v1.PeerGetRequest{
				Neighbor: c.String("neighbor"),
			}))
			if err != nil {
				return err
			}
			if useJSON(c) {
				return printJSON(resp.Msg.Peer)
			}
			printBgpPeersTable([]*v1.BgpPeerStatus{resp.Msg.Peer})
			return nil
		},
	}
}

func bgpPeerConfigFlags() []cli.Flag {
	return []cli.Flag{
		&cli.StringFlag{Name: "neighbor", Usage: "Neighbor IP address (mutually exclusive with --interface)"},
		&cli.StringFlag{Name: "interface", Usage: "Unnumbered BGP interface name (mutually exclusive with --neighbor)"},
		&cli.StringFlag{Name: "peer-group", Usage: "Peer group name to inherit settings from"},
		&cli.UintFlag{Name: "peer-asn", Usage: "Peer autonomous system number (optional when using --peer-group or --interface)"},
		&cli.StringFlag{Name: "description", Usage: "Human-readable peer description"},
		&cli.StringFlag{Name: "local-address", Usage: "Local transport IP address"},
		&cli.UintFlag{Name: "remote-port", Usage: "Remote TCP port (0 = 179)"},
		&cli.UintFlag{Name: "hold-time", Value: 90, Usage: "Hold timer in seconds"},
		&cli.UintFlag{Name: "keepalive", Value: 30, Usage: "Keepalive interval in seconds"},
		&cli.UintFlag{Name: "connect-retry", Value: 5, Usage: "ConnectRetry timer in seconds"},
		&cli.StringFlag{Name: "families", Usage: "Comma-separated address families (vpnv4,vpnv6,evpn,ipv4_unicast,ipv6_unicast,sr_policy_ipv6,mup_ipv4,mup_ipv6,ls)"},
		&cli.BoolFlag{Name: "passive", Usage: "Accept inbound TCP connections only"},
		&cli.BoolFlag{Name: "add-paths-receive", Usage: "Negotiate ADD-PATH receive"},
		&cli.UintFlag{Name: "ebgp-multihop", Usage: "eBGP multihop TTL (0 = disabled)"},
		&cli.BoolFlag{Name: "admin-down", Usage: "Hold the peer administratively down"},
		&cli.StringFlag{Name: "auth-mode", Value: "none", Usage: "Transport auth mode: none | md5 | tcp_ao"},
		&cli.StringFlag{Name: "md5-password-ref", Usage: "TCP-MD5 password reference (file:/abs/path or env:VAR_NAME)"},
		&cli.StringFlag{Name: "tcp-ao-keychain", Usage: "TCP-AO keychain name"},
		&cli.UintFlag{Name: "tcp-ao-send-id", Usage: "TCP-AO preferred send key ID (0..255)"},
		&cli.BoolFlag{Name: "bfd", Usage: "Enable built-in BFD for this peer"},
		&cli.UintFlag{Name: "bfd-min-tx-ms", Usage: "BFD desired minimum TX interval in milliseconds"},
		&cli.UintFlag{Name: "bfd-min-rx-ms", Usage: "BFD required minimum RX interval in milliseconds"},
		&cli.UintFlag{Name: "bfd-multiplier", Usage: "BFD detection multiplier"},
		&cli.BoolFlag{Name: "bfd-multihop", Usage: "Run multihop BFD (RFC 5883)"},
	}
}

func bgpPeerConfigFromFlags(c *cli.Context) (*v1.BgpPeerConfig, error) {
	neighbor := strings.TrimSpace(c.String("neighbor"))
	iface := strings.TrimSpace(c.String("interface"))
	if (neighbor == "") == (iface == "") {
		return nil, fmt.Errorf("exactly one of --neighbor or --interface must be set")
	}
	peerASN, err := uint32Flag(c, "peer-asn")
	if err != nil {
		return nil, err
	}
	remotePort, err := uint32Flag(c, "remote-port")
	if err != nil {
		return nil, err
	}
	peerGroup := strings.TrimSpace(c.String("peer-group"))
	holdTime, keepalive, connectRetry, err := bgpPeerTimersFromFlags(c, peerGroup != "")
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
	pc := &v1.BgpPeerConfig{
		Neighbor:          neighbor,
		NeighborInterface: iface,
		PeerGroup:         peerGroup,
		PeerAsn:           peerASN,
		Description:       c.String("description"),
		LocalAddress:      c.String("local-address"),
		RemotePort:        remotePort,
		HoldTimeSec:       holdTime,
		KeepaliveSec:      keepalive,
		ConnectRetrySec:   connectRetry,
		Families:          csvFlag(c.String("families")),
		AdminDown:         c.Bool("admin-down"),
		Auth:              authCfg,
		Bfd:               bfdCfg,
	}
	if c.IsSet("passive") {
		v := c.Bool("passive")
		pc.Passive = &v
	}
	if c.IsSet("add-paths-receive") {
		v := c.Bool("add-paths-receive")
		pc.AddPathsReceive = &v
	}
	if c.IsSet("ebgp-multihop") {
		pc.EbgpMultihop = &multihop
	}
	return pc, nil
}

func bgpPeerTimersFromFlags(c *cli.Context, hasPeerGroup bool) (hold, keepalive, connectRetry uint32, err error) {
	if !hasPeerGroup || c.IsSet("hold-time") {
		hold, err = uint32Flag(c, "hold-time")
		if err != nil {
			return 0, 0, 0, err
		}
	}
	if !hasPeerGroup || c.IsSet("keepalive") {
		keepalive, err = uint32Flag(c, "keepalive")
		if err != nil {
			return 0, 0, 0, err
		}
	}
	if c.IsSet("hold-time") && !c.IsSet("keepalive") {
		keepalive = hold / 3
	}
	if !hasPeerGroup || c.IsSet("connect-retry") {
		connectRetry, err = uint32Flag(c, "connect-retry")
		if err != nil {
			return 0, 0, 0, err
		}
	}
	return hold, keepalive, connectRetry, nil
}

func bgpPeerAuthFromFlags(c *cli.Context) (*v1.BgpPeerAuth, error) {
	mode, err := parseCLIAuthMode(c.String("auth-mode"))
	if err != nil {
		return nil, err
	}
	sendID, err := uint32Flag(c, "tcp-ao-send-id")
	if err != nil {
		return nil, err
	}
	return &v1.BgpPeerAuth{
		Mode:           mode,
		Md5PasswordRef: c.String("md5-password-ref"),
		TcpAoKeychain:  c.String("tcp-ao-keychain"),
		TcpAoSendId:    sendID,
	}, nil
}

func bgpPeerBfdFromFlags(c *cli.Context) (*v1.BgpPeerBfdConfig, error) {
	if !c.Bool("bfd") {
		return nil, nil
	}
	minTx, err := uint32Flag(c, "bfd-min-tx-ms")
	if err != nil {
		return nil, err
	}
	minRx, err := uint32Flag(c, "bfd-min-rx-ms")
	if err != nil {
		return nil, err
	}
	mult, err := uint32Flag(c, "bfd-multiplier")
	if err != nil {
		return nil, err
	}
	return &v1.BgpPeerBfdConfig{
		Enabled:    true,
		MinTxMs:    minTx,
		MinRxMs:    minRx,
		Multiplier: mult,
		Multihop:   c.Bool("bfd-multihop"),
	}, nil
}

func bgpPeerAddCmd() *cli.Command {
	return &cli.Command{
		Name:  "add",
		Usage: "Add a dynamic BGP peer",
		Flags: bgpPeerConfigFlags(),
		Action: func(c *cli.Context) error {
			pc, err := bgpPeerConfigFromFlags(c)
			if err != nil {
				return err
			}
			clients := clientsFromContext(c)
			resp, err := clients.BgpPeer.PeerAdd(context.Background(), connect.NewRequest(&v1.PeerAddRequest{Peer: pc}))
			if err != nil {
				return err
			}
			if useJSON(c) {
				return printJSON(resp.Msg.Peer)
			}
			fmt.Printf("BGP peer added: %s (asn=%d)\n", resp.Msg.Peer.GetNeighbor(), resp.Msg.Peer.GetPeerAsn())
			return nil
		},
	}
}

func bgpPeerUpdateCmd() *cli.Command {
	flags := append(bgpPeerUpdateFlags(),
		&cli.BoolFlag{Name: "do-soft-reset-in", Usage: "Also do the inbound soft reset the update needs, if any (the reply then says needs_soft_reset_in=false)"},
	)
	return &cli.Command{
		Name:  "update",
		Usage: "Change the settings of a runtime BGP peer that the flags name",
		Description: "Only the settings given on the command line change. Every other setting of the peer,\n" +
			"including the ones it takes from its peer group, keeps its current value. Use --passive=false,\n" +
			"--add-paths-receive=false or --ebgp-multihop 0 to turn off a group setting.\n" +
			"--families \"\" restores the default or group families. --auth-mode replaces the whole auth setting, so give\n" +
			"--md5-password-ref or --tcp-ao-keychain/--tcp-ao-send-id with it; --md5-password-ref alone\n" +
			"changes only the reference. --hold-time without --keepalive sets keepalive to hold/3.\n" +
			"--peer-group on a peer in no group also makes it take from the group the families and\n" +
			"timers that are not given and equal the defaults (its address's families, 90/30, 5), as\n" +
			"a peer added to the group does, so --keepalive then needs --hold-time; other values, and\n" +
			"those of a member that moves to another group, stay.\n" +
			"--bfd=false removes the peer's own BFD setting (a peer group's BFD still applies); the\n" +
			"--bfd-* flags change one setting of the peer's own BFD and need it on (or --bfd).",
		Flags: flags,
		Action: func(c *cli.Context) error {
			pc, paths, err := bgpPeerUpdateFromFlags(c)
			if err != nil {
				return err
			}
			clients := clientsFromContext(c)
			resp, err := clients.BgpPeer.PeerUpdate(context.Background(), connect.NewRequest(&v1.PeerUpdateRequest{
				Peer:          pc,
				DoSoftResetIn: c.Bool("do-soft-reset-in"),
				UpdateMask:    &fieldmaskpb.FieldMask{Paths: paths},
			}))
			if err != nil {
				return err
			}
			if useJSON(c) {
				return printJSON(resp.Msg)
			}
			fmt.Printf("BGP peer updated: %s (needs_soft_reset_in=%v)\n",
				resp.Msg.Peer.GetNeighbor(), resp.Msg.GetNeedsSoftResetIn())
			return nil
		},
	}
}

// bgpPeerUpdateFlags are the add flags without their defaults: an update
// changes only what the command line names, and its help says so.
func bgpPeerUpdateFlags() []cli.Flag {
	flags := bgpPeerConfigFlags()
	for _, f := range flags {
		switch f := f.(type) {
		case *cli.UintFlag:
			f.Value, f.DefaultText = 0, "unchanged"
			if f.Name == "peer-asn" {
				f.Usage = "Peer autonomous system number"
			}
		case *cli.StringFlag:
			if f.Name == "neighbor" || f.Name == "interface" {
				continue
			}
			f.Value, f.DefaultText = "", "unchanged"
		case *cli.BoolFlag:
			f.DefaultText = "unchanged"
		}
	}
	return flags
}

// bgpPeerUpdatePaths maps each update flag to the BgpPeerConfig field it
// sets. --auth-mode is the whole auth message: a new mode must not keep the
// reference or keychain of the old one.
var bgpPeerUpdatePaths = []struct{ flag, path string }{
	{"peer-group", "peer_group"},
	{"peer-asn", "peer_asn"},
	{"description", "description"},
	{"local-address", "local_address"},
	{"remote-port", "remote_port"},
	{"hold-time", "hold_time_sec"},
	{"keepalive", "keepalive_sec"},
	{"connect-retry", "connect_retry_sec"},
	{"families", "families"},
	{"passive", "passive"},
	{"add-paths-receive", "add_paths_receive"},
	{"ebgp-multihop", "ebgp_multihop"},
	{"admin-down", "admin_down"},
	{"auth-mode", "auth"},
	{"md5-password-ref", "auth.md5_password_ref"},
	{"tcp-ao-keychain", "auth.tcp_ao_keychain"},
	{"tcp-ao-send-id", "auth.tcp_ao_send_id"},
	{"bfd", "bfd.enabled"},
	{"bfd-min-tx-ms", "bfd.min_tx_ms"},
	{"bfd-min-rx-ms", "bfd.min_rx_ms"},
	{"bfd-multiplier", "bfd.multiplier"},
	{"bfd-multihop", "bfd.multihop"},
}

// bgpPeerUpdateFromFlags builds a PeerUpdate that changes only the settings
// the command line names, and the update_mask that names them.
func bgpPeerUpdateFromFlags(c *cli.Context) (*v1.BgpPeerConfig, []string, error) {
	pc, err := bgpPeerConfigFromFlags(c)
	if err != nil {
		return nil, nil, err
	}
	// bgpPeerConfigFromFlags drops the BFD flags without --bfd; an update may
	// change one BFD setting of a peer that already runs BFD.
	pc.Bfd, err = bgpPeerBfdSettingsFromFlags(c)
	if err != nil {
		return nil, nil, err
	}
	var paths []string
	for _, p := range bgpPeerUpdatePaths {
		if c.IsSet(p.flag) {
			paths = append(paths, p.path)
		}
	}
	if c.IsSet("hold-time") && !c.IsSet("keepalive") {
		paths = append(paths, "keepalive_sec")
	}
	if len(paths) == 0 {
		return nil, nil, fmt.Errorf("nothing to update: name at least one setting to change")
	}
	return pc, paths, nil
}

func bgpPeerBfdSettingsFromFlags(c *cli.Context) (*v1.BgpPeerBfdConfig, error) {
	minTx, err := uint32Flag(c, "bfd-min-tx-ms")
	if err != nil {
		return nil, err
	}
	minRx, err := uint32Flag(c, "bfd-min-rx-ms")
	if err != nil {
		return nil, err
	}
	mult, err := uint32Flag(c, "bfd-multiplier")
	if err != nil {
		return nil, err
	}
	return &v1.BgpPeerBfdConfig{
		Enabled:    c.Bool("bfd"),
		MinTxMs:    minTx,
		MinRxMs:    minRx,
		Multiplier: mult,
		Multihop:   c.Bool("bfd-multihop"),
	}, nil
}

func bgpPeerDeleteCmd() *cli.Command {
	return &cli.Command{
		Name:  "delete",
		Usage: "Delete a runtime BGP peer",
		Flags: []cli.Flag{
			&cli.StringFlag{Name: "neighbor", Aliases: []string{"interface"}, Required: true, Usage: "Neighbor IP address or interface name"},
		},
		Action: func(c *cli.Context) error {
			clients := clientsFromContext(c)
			if _, err := clients.BgpPeer.PeerDelete(context.Background(), connect.NewRequest(&v1.PeerDeleteRequest{
				Neighbor: c.String("neighbor"),
			})); err != nil {
				return err
			}
			fmt.Printf("BGP peer deleted: %s\n", c.String("neighbor"))
			return nil
		},
	}
}

func bgpPeerResetCmd() *cli.Command {
	return &cli.Command{
		Name:  "reset",
		Usage: "Hard or soft reset a BGP peer session",
		Flags: []cli.Flag{
			&cli.StringFlag{Name: "neighbor", Aliases: []string{"interface"}, Required: true, Usage: "Neighbor IP address or interface name"},
			&cli.StringFlag{Name: "direction", Value: "hard", Usage: "hard | soft-in | soft-out | soft-both"},
			&cli.StringFlag{Name: "communication", Usage: "Optional RFC 8203 shutdown communication"},
		},
		Action: func(c *cli.Context) error {
			dir, err := parseCLIResetDirection(c.String("direction"))
			if err != nil {
				return err
			}
			clients := clientsFromContext(c)
			if _, err := clients.BgpPeer.PeerReset(context.Background(), connect.NewRequest(&v1.PeerResetRequest{
				Neighbor:      c.String("neighbor"),
				Direction:     dir,
				Communication: c.String("communication"),
			})); err != nil {
				return err
			}
			fmt.Printf("BGP peer reset: %s (%s)\n", c.String("neighbor"), c.String("direction"))
			return nil
		},
	}
}

func bgpPeerEnableCmd() *cli.Command {
	return &cli.Command{
		Name:  "enable",
		Usage: "Administratively enable a BGP peer",
		Flags: []cli.Flag{
			&cli.StringFlag{Name: "neighbor", Aliases: []string{"interface"}, Required: true, Usage: "Neighbor IP address or interface name"},
		},
		Action: func(c *cli.Context) error {
			clients := clientsFromContext(c)
			if _, err := clients.BgpPeer.PeerEnable(context.Background(), connect.NewRequest(&v1.PeerEnableRequest{
				Neighbor: c.String("neighbor"),
			})); err != nil {
				return err
			}
			fmt.Printf("BGP peer enabled: %s\n", c.String("neighbor"))
			return nil
		},
	}
}

func bgpPeerDisableCmd() *cli.Command {
	return &cli.Command{
		Name:  "disable",
		Usage: "Administratively disable a BGP peer",
		Flags: []cli.Flag{
			&cli.StringFlag{Name: "neighbor", Aliases: []string{"interface"}, Required: true, Usage: "Neighbor IP address or interface name"},
			&cli.StringFlag{Name: "communication", Usage: "Optional RFC 8203 shutdown communication"},
		},
		Action: func(c *cli.Context) error {
			clients := clientsFromContext(c)
			if _, err := clients.BgpPeer.PeerDisable(context.Background(), connect.NewRequest(&v1.PeerDisableRequest{
				Neighbor:      c.String("neighbor"),
				Communication: c.String("communication"),
			})); err != nil {
				return err
			}
			fmt.Printf("BGP peer disabled: %s\n", c.String("neighbor"))
			return nil
		},
	}
}

func bgpTcpAoCommand() *cli.Command {
	return &cli.Command{
		Name:  "tcp-ao",
		Usage: "Manage TCP-AO keychains for BGP transport authentication",
		Subcommands: []*cli.Command{
			{
				Name:  "put",
				Usage: "Create or update a TCP-AO keychain (supports hitless key rotation)",
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "name", Required: true, Usage: "Keychain name"},
					&cli.StringSliceFlag{
						Name:     "key",
						Required: true,
						Usage:    "Key entry as send_id:recv_id:algorithm:master_key_ref[:true|false] (repeatable)",
					},
				},
				Action: func(c *cli.Context) error {
					keys, err := parseCLITcpAoKeys(c.StringSlice("key"))
					if err != nil {
						return err
					}
					clients := clientsFromContext(c)
					resp, err := clients.BgpPeer.TcpAoKeychainPut(context.Background(), connect.NewRequest(&v1.TcpAoKeychainPutRequest{
						Keychain: &v1.BgpTcpAoKeychain{
							Name: c.String("name"),
							Keys: keys,
						},
					}))
					if err != nil {
						return err
					}
					if useJSON(c) {
						return printJSON(resp.Msg.Keychain)
					}
					fmt.Printf("TCP-AO keychain saved: %s (%d key(s))\n", resp.Msg.Keychain.GetName(), len(resp.Msg.Keychain.GetKeys()))
					return nil
				},
			},
			{
				Name:  "delete",
				Usage: "Delete an unused runtime TCP-AO keychain",
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "name", Required: true, Usage: "Keychain name"},
				},
				Action: func(c *cli.Context) error {
					clients := clientsFromContext(c)
					if _, err := clients.BgpPeer.TcpAoKeychainDelete(context.Background(), connect.NewRequest(&v1.TcpAoKeychainDeleteRequest{
						Name: c.String("name"),
					})); err != nil {
						return err
					}
					fmt.Printf("TCP-AO keychain deleted: %s\n", c.String("name"))
					return nil
				},
			},
			{
				Name:  "list",
				Usage: "List configured TCP-AO keychains (metadata and AuthRef URIs only)",
				Action: func(c *cli.Context) error {
					clients := clientsFromContext(c)
					resp, err := clients.BgpPeer.TcpAoKeychainList(context.Background(), connect.NewRequest(&v1.TcpAoKeychainListRequest{}))
					if err != nil {
						return err
					}
					if useJSON(c) {
						return printJSON(resp.Msg.Keychains)
					}
					printTcpAoKeychainsTable(resp.Msg.Keychains)
					return nil
				},
			},
		},
	}
}

func bgpBfdCommand() *cli.Command {
	statusAction := func(c *cli.Context) error {
		clients := clientsFromContext(c)
		resp, err := clients.BgpPeer.BfdStatus(context.Background(), connect.NewRequest(&v1.BfdStatusRequest{}))
		if err != nil {
			return err
		}
		if useJSON(c) {
			return printJSON(resp.Msg.Peers)
		}
		printBfdStatusTable(resp.Msg.Peers)
		return nil
	}
	return &cli.Command{
		Name:   "bfd",
		Usage:  "Inspect built-in BGP BFD peer sessions",
		Action: statusAction,
		Subcommands: []*cli.Command{
			{
				Name:   "status",
				Usage:  "Show BFD peer session states",
				Action: statusAction,
			},
		},
	}
}

func parseCLIAuthMode(raw string) (v1.BgpPeerAuthMode, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "none":
		return v1.BgpPeerAuthMode_BGP_PEER_AUTH_MODE_NONE, nil
	case "md5":
		return v1.BgpPeerAuthMode_BGP_PEER_AUTH_MODE_MD5, nil
	case "tcp_ao", "tcp-ao":
		return v1.BgpPeerAuthMode_BGP_PEER_AUTH_MODE_TCP_AO, nil
	default:
		return v1.BgpPeerAuthMode_BGP_PEER_AUTH_MODE_UNSPECIFIED, fmt.Errorf("unknown auth-mode %q (want none, md5, or tcp_ao)", raw)
	}
}

func parseCLIResetDirection(raw string) (v1.BgpPeerResetDirection, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "hard":
		return v1.BgpPeerResetDirection_BGP_PEER_RESET_DIRECTION_HARD, nil
	case "soft-in", "soft_in", "in":
		return v1.BgpPeerResetDirection_BGP_PEER_RESET_DIRECTION_SOFT_IN, nil
	case "soft-out", "soft_out", "out":
		return v1.BgpPeerResetDirection_BGP_PEER_RESET_DIRECTION_SOFT_OUT, nil
	case "soft-both", "soft_both", "both":
		return v1.BgpPeerResetDirection_BGP_PEER_RESET_DIRECTION_SOFT_BOTH, nil
	default:
		return v1.BgpPeerResetDirection_BGP_PEER_RESET_DIRECTION_UNSPECIFIED, fmt.Errorf("unknown direction %q (want hard, soft-in, soft-out, or soft-both)", raw)
	}
}

func parseCLITcpAoKeys(specs []string) ([]*v1.BgpTcpAoKey, error) {
	out := make([]*v1.BgpTcpAoKey, 0, len(specs))
	for _, s := range specs {
		parts := strings.SplitN(s, ":", 4)
		if len(parts) != 4 {
			return nil, fmt.Errorf("invalid --key %q: want send_id:recv_id:algorithm:master_key_ref[:true|false]", s)
		}
		sendID, err := strconv.ParseUint(strings.TrimSpace(parts[0]), 10, 8)
		if err != nil {
			return nil, fmt.Errorf("invalid send_id in %q: %w", s, err)
		}
		recvID, err := strconv.ParseUint(strings.TrimSpace(parts[1]), 10, 8)
		if err != nil {
			return nil, fmt.Errorf("invalid recv_id in %q: %w", s, err)
		}
		algo, err := parseCLITcpAoAlgorithm(parts[2])
		if err != nil {
			return nil, err
		}
		refStr := strings.TrimSpace(parts[3])
		exclude := false
		if trimmed, ok := strings.CutSuffix(refStr, ":true"); ok {
			refStr = trimmed
			exclude = true
		} else if trimmed, ok := strings.CutSuffix(refStr, ":false"); ok {
			refStr = trimmed
		}
		out = append(out, &v1.BgpTcpAoKey{
			SendId:            uint32(sendID),
			ReceiveId:         uint32(recvID),
			Algorithm:         algo,
			MasterKeyRef:      refStr,
			ExcludeTcpOptions: exclude,
		})
	}
	return out, nil
}

func parseCLITcpAoAlgorithm(raw string) (v1.BgpTcpAoAlgorithm, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "hmac-sha-1-96", "hmac-sha1-96", "hmac_sha1_96":
		return v1.BgpTcpAoAlgorithm_BGP_TCP_AO_ALGORITHM_HMAC_SHA1_96, nil
	case "aes-128-cmac-96", "aes_128_cmac_96":
		return v1.BgpTcpAoAlgorithm_BGP_TCP_AO_ALGORITHM_AES_128_CMAC_96, nil
	case "hmac-sha-256-96", "hmac-sha256-96", "hmac_sha256_96":
		return v1.BgpTcpAoAlgorithm_BGP_TCP_AO_ALGORITHM_HMAC_SHA256_96, nil
	case "hmac-sha-256-128", "hmac-sha256-128", "hmac_sha256_128":
		return v1.BgpTcpAoAlgorithm_BGP_TCP_AO_ALGORITHM_HMAC_SHA256_128, nil
	default:
		return v1.BgpTcpAoAlgorithm_BGP_TCP_AO_ALGORITHM_UNSPECIFIED, fmt.Errorf("unsupported TCP-AO algorithm %q", raw)
	}
}

func printBgpPeersTable(peers []*v1.BgpPeerStatus) {
	headers := []string{"NEIGHBOR", "INTERFACE", "GROUP", "ASN", "STATE", "AUTH", "BFD", "FAMILIES", "OWNER", "DESCRIPTION"}
	rows := make([][]string, 0, len(peers))
	for _, p := range peers {
		owner := "runtime"
		if p.GetDynamic() {
			owner = "dynamic"
		} else if p.GetConfigOwned() {
			owner = "config"
		}
		authStr := formatProtoEnum(p.GetAuth().GetMode(), "BGP_PEER_AUTH_MODE_")
		if kc := p.GetAuth().GetTcpAoKeychain(); kc != "" {
			authStr = fmt.Sprintf("%s(%s:%d)", authStr, kc, p.GetAuth().GetTcpAoSendId())
		}
		bfdStr := "off"
		if st := p.GetBfdState(); st != nil {
			bfdStr = st.GetSessionState()
		} else if p.GetBfd().GetEnabled() {
			bfdStr = "enabled"
		}
		rows = append(rows, []string{
			p.GetNeighbor(),
			p.GetNeighborInterface(),
			p.GetPeerGroup(),
			strconv.FormatUint(uint64(p.GetPeerAsn()), 10),
			p.GetSessionState(),
			authStr,
			bfdStr,
			strings.Join(p.GetFamilies(), ","),
			owner,
			p.GetDescription(),
		})
	}
	printTable(headers, rows)
	for _, p := range peers {
		if r := p.GetPendingReason(); r != "" {
			key := p.GetNeighborInterface()
			if key == "" {
				key = p.GetNeighbor()
			}
			fmt.Printf("pending %s: %s\n", key, r)
		}
	}
}

func printTcpAoKeychainsTable(keychains []*v1.BgpTcpAoKeychain) {
	headers := []string{"KEYCHAIN", "OWNER", "SEND_ID", "RECV_ID", "ALGORITHM", "KEY_REF", "EXCLUDE_OPT"}
	var rows [][]string
	for _, kc := range keychains {
		owner := "runtime"
		if kc.GetConfigOwned() {
			owner = "config"
		}
		for _, k := range kc.GetKeys() {
			rows = append(rows, []string{
				kc.GetName(),
				owner,
				strconv.FormatUint(uint64(k.GetSendId()), 10),
				strconv.FormatUint(uint64(k.GetReceiveId()), 10),
				formatProtoEnum(k.GetAlgorithm(), "BGP_TCP_AO_ALGORITHM_"),
				k.GetMasterKeyRef(),
				strconv.FormatBool(k.GetExcludeTcpOptions()),
			})
		}
	}
	printTable(headers, rows)
}

func printBfdStatusTable(peers []*v1.BgpBfdPeerState) {
	headers := []string{"NEIGHBOR", "STATE", "REMOTE_STATE", "LOCAL_DIAG", "TRANSITIONS", "LOCAL_DISC", "REMOTE_DISC"}
	rows := make([][]string, 0, len(peers))
	for _, p := range peers {
		rows = append(rows, []string{
			p.GetNeighbor(),
			p.GetSessionState(),
			p.GetRemoteSessionState(),
			p.GetLocalDiagnostic(),
			strconv.FormatUint(p.GetFailureTransitions(), 10),
			strconv.FormatUint(uint64(p.GetLocalDiscriminator()), 10),
			strconv.FormatUint(uint64(p.GetRemoteDiscriminator()), 10),
		})
	}
	printTable(headers, rows)
}
