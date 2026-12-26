package cli

import (
	"testing"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/fieldmaskpb"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/api/vinbero/v1/vinberov1connect"
)

func TestBgpPeerCLICommands(t *testing.T) {
	peerAdd := &rpc[v1.PeerAddRequest, v1.PeerAddResponse]{
		procedure: vinberov1connect.BgpPeerServicePeerAddProcedure,
		resp:      &v1.PeerAddResponse{Peer: &v1.BgpPeerStatus{Neighbor: "2001:db8::2", PeerAsn: 65002}},
	}
	peerUpdate := &rpc[v1.PeerUpdateRequest, v1.PeerUpdateResponse]{
		procedure: vinberov1connect.BgpPeerServicePeerUpdateProcedure,
		resp:      &v1.PeerUpdateResponse{Peer: &v1.BgpPeerStatus{Neighbor: "2001:db8::2", PeerAsn: 65002}},
	}
	peerDelete := &rpc[v1.PeerDeleteRequest, v1.PeerDeleteResponse]{
		procedure: vinberov1connect.BgpPeerServicePeerDeleteProcedure,
		resp:      &v1.PeerDeleteResponse{},
	}
	peerGet := &rpc[v1.PeerGetRequest, v1.PeerGetResponse]{
		procedure: vinberov1connect.BgpPeerServicePeerGetProcedure,
		resp:      &v1.PeerGetResponse{Peer: &v1.BgpPeerStatus{Neighbor: "2001:db8::2", PeerAsn: 65002, SessionState: "established"}},
	}
	peerList := &rpc[v1.PeerListRequest, v1.PeerListResponse]{
		procedure: vinberov1connect.BgpPeerServicePeerListProcedure,
		resp:      &v1.PeerListResponse{},
	}
	peerReset := &rpc[v1.PeerResetRequest, v1.PeerResetResponse]{
		procedure: vinberov1connect.BgpPeerServicePeerResetProcedure,
		resp:      &v1.PeerResetResponse{},
	}
	peerEnable := &rpc[v1.PeerEnableRequest, v1.PeerEnableResponse]{
		procedure: vinberov1connect.BgpPeerServicePeerEnableProcedure,
		resp:      &v1.PeerEnableResponse{},
	}
	peerDisable := &rpc[v1.PeerDisableRequest, v1.PeerDisableResponse]{
		procedure: vinberov1connect.BgpPeerServicePeerDisableProcedure,
		resp:      &v1.PeerDisableResponse{},
	}
	aoPut := &rpc[v1.TcpAoKeychainPutRequest, v1.TcpAoKeychainPutResponse]{
		procedure: vinberov1connect.BgpPeerServiceTcpAoKeychainPutProcedure,
		resp:      &v1.TcpAoKeychainPutResponse{Keychain: &v1.BgpTcpAoKeychain{Name: "kc1"}},
	}
	aoDelete := &rpc[v1.TcpAoKeychainDeleteRequest, v1.TcpAoKeychainDeleteResponse]{
		procedure: vinberov1connect.BgpPeerServiceTcpAoKeychainDeleteProcedure,
		resp:      &v1.TcpAoKeychainDeleteResponse{},
	}
	aoList := &rpc[v1.TcpAoKeychainListRequest, v1.TcpAoKeychainListResponse]{
		procedure: vinberov1connect.BgpPeerServiceTcpAoKeychainListProcedure,
		resp:      &v1.TcpAoKeychainListResponse{},
	}
	bfdStatus := &rpc[v1.BfdStatusRequest, v1.BfdStatusResponse]{
		procedure: vinberov1connect.BgpPeerServiceBfdStatusProcedure,
		resp:      &v1.BfdStatusResponse{},
	}
	pgPut := &rpc[v1.PeerGroupPutRequest, v1.PeerGroupPutResponse]{
		procedure: vinberov1connect.BgpPeerServicePeerGroupPutProcedure,
		resp:      &v1.PeerGroupPutResponse{PeerGroup: &v1.BgpPeerGroupConfig{Name: "leaves"}},
	}
	pgDelete := &rpc[v1.PeerGroupDeleteRequest, v1.PeerGroupDeleteResponse]{
		procedure: vinberov1connect.BgpPeerServicePeerGroupDeleteProcedure,
		resp:      &v1.PeerGroupDeleteResponse{},
	}
	pgList := &rpc[v1.PeerGroupListRequest, v1.PeerGroupListResponse]{
		procedure: vinberov1connect.BgpPeerServicePeerGroupListProcedure,
		resp:      &v1.PeerGroupListResponse{},
	}
	dnAdd := &rpc[v1.DynamicNeighborAddRequest, v1.DynamicNeighborAddResponse]{
		procedure: vinberov1connect.BgpPeerServiceDynamicNeighborAddProcedure,
		resp:      &v1.DynamicNeighborAddResponse{DynamicNeighbor: &v1.BgpDynamicNeighborConfig{Prefix: "10.0.0.0/24", PeerGroup: "leaves", MaxDynamicPeers: 32}},
	}
	dnDelete := &rpc[v1.DynamicNeighborDeleteRequest, v1.DynamicNeighborDeleteResponse]{
		procedure: vinberov1connect.BgpPeerServiceDynamicNeighborDeleteProcedure,
		resp:      &v1.DynamicNeighborDeleteResponse{},
	}
	dnList := &rpc[v1.DynamicNeighborListRequest, v1.DynamicNeighborListResponse]{
		procedure: vinberov1connect.BgpPeerServiceDynamicNeighborListProcedure,
		resp:      &v1.DynamicNeighborListResponse{},
	}

	checkRequests(t, []fakeRPC{
		peerAdd, peerUpdate, peerDelete, peerGet, peerList, peerReset, peerEnable, peerDisable,
		aoPut, aoDelete, aoList, bfdStatus,
		pgPut, pgDelete, pgList, dnAdd, dnDelete, dnList,
	}, []requestCase{
		{
			name: "peer add md5 + bfd",
			args: []string{
				"bgp", "peer", "add",
				"--neighbor", "2001:db8::2", "--peer-asn", "65002",
				"--description", "spine-1", "--families", "vpnv4,evpn",
				"--auth-mode", "md5", "--md5-password-ref", "file:/etc/vinbero/md5.key",
				"--bfd", "--bfd-min-tx-ms", "100", "--bfd-min-rx-ms", "100", "--bfd-multiplier", "3",
			},
			rpc: peerAdd,
			want: &v1.PeerAddRequest{
				Peer: &v1.BgpPeerConfig{
					Neighbor:        "2001:db8::2",
					PeerAsn:         65002,
					Description:     "spine-1",
					HoldTimeSec:     90,
					KeepaliveSec:    30,
					ConnectRetrySec: 5,
					Families:        []string{"vpnv4", "evpn"},
					Auth: &v1.BgpPeerAuth{
						Mode:           v1.BgpPeerAuthMode_BGP_PEER_AUTH_MODE_MD5,
						Md5PasswordRef: "file:/etc/vinbero/md5.key",
					},
					Bfd: &v1.BgpPeerBfdConfig{
						Enabled:    true,
						MinTxMs:    100,
						MinRxMs:    100,
						Multiplier: 3,
					},
				},
			},
		},
		{
			// Only the description is named: the server keeps every other
			// setting of the peer.
			name: "peer update description",
			args: []string{
				"bgp", "peer", "update",
				"--neighbor", "2001:db8::2",
				"--description", "spine-1-v2", "--do-soft-reset-in",
			},
			rpc: peerUpdate,
			want: &v1.PeerUpdateRequest{
				Peer: &v1.BgpPeerConfig{
					Neighbor:    "2001:db8::2",
					Description: "spine-1-v2",
					Auth:        &v1.BgpPeerAuth{Mode: v1.BgpPeerAuthMode_BGP_PEER_AUTH_MODE_NONE},
					Bfd:         &v1.BgpPeerBfdConfig{},
				},
				DoSoftResetIn: true,
				UpdateMask:    &fieldmaskpb.FieldMask{Paths: []string{"description"}},
			},
		},
		{
			name: "turn off group settings",
			args: []string{"bgp", "peer", "update", "--neighbor", "192.0.2.3", "--passive=false", "--add-paths-receive=false", "--ebgp-multihop", "0"},
			rpc:  peerUpdate,
			want: &v1.PeerUpdateRequest{
				Peer: &v1.BgpPeerConfig{
					Neighbor: "192.0.2.3", Passive: proto.Bool(false), AddPathsReceive: proto.Bool(false), EbgpMultihop: proto.Uint32(0),
					Auth: &v1.BgpPeerAuth{Mode: v1.BgpPeerAuthMode_BGP_PEER_AUTH_MODE_NONE}, Bfd: &v1.BgpPeerBfdConfig{},
				},
				UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"passive", "add_paths_receive", "ebgp_multihop"}},
			},
		},
		{
			name: "peer update hold time, one bfd setting and the md5 reference",
			args: []string{
				"bgp", "peer", "update", "--interface", "eth1",
				"--hold-time", "60", "--bfd-min-tx-ms", "300",
				"--md5-password-ref", "env:MD5_KEY",
			},
			rpc: peerUpdate,
			want: &v1.PeerUpdateRequest{
				Peer: &v1.BgpPeerConfig{
					NeighborInterface: "eth1",
					HoldTimeSec:       60,
					KeepaliveSec:      20,
					Auth: &v1.BgpPeerAuth{
						Mode:           v1.BgpPeerAuthMode_BGP_PEER_AUTH_MODE_NONE,
						Md5PasswordRef: "env:MD5_KEY",
					},
					Bfd: &v1.BgpPeerBfdConfig{MinTxMs: 300},
				},
				UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{
					"hold_time_sec", "auth.md5_password_ref", "bfd.min_tx_ms", "keepalive_sec",
				}},
			},
		},
		{
			name: "peer update auth mode, families cleared, bfd off",
			args: []string{
				"bgp", "peer", "update", "--neighbor", "2001:db8::2",
				"--auth-mode", "tcp_ao", "--tcp-ao-keychain", "kc1", "--tcp-ao-send-id", "1",
				"--families", "", "--bfd=false", "--admin-down=false",
			},
			rpc: peerUpdate,
			want: &v1.PeerUpdateRequest{
				Peer: &v1.BgpPeerConfig{
					Neighbor: "2001:db8::2",
					Auth: &v1.BgpPeerAuth{
						Mode:          v1.BgpPeerAuthMode_BGP_PEER_AUTH_MODE_TCP_AO,
						TcpAoKeychain: "kc1",
						TcpAoSendId:   1,
					},
					Bfd: &v1.BgpPeerBfdConfig{},
				},
				UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{
					"families", "admin_down", "auth", "auth.tcp_ao_keychain", "auth.tcp_ao_send_id", "bfd.enabled",
				}},
			},
		},
		{
			name: "peer delete",
			args: []string{"bgp", "peer", "delete", "--neighbor", "2001:db8::2"},
			rpc:  peerDelete,
			want: &v1.PeerDeleteRequest{Neighbor: "2001:db8::2"},
		},
		{
			name: "peer get",
			args: []string{"bgp", "peer", "get", "--neighbor", "2001:db8::2"},
			rpc:  peerGet,
			want: &v1.PeerGetRequest{Neighbor: "2001:db8::2"},
		},
		{
			name: "peer list",
			args: []string{"bgp", "peer", "list"},
			rpc:  peerList,
			want: &v1.PeerListRequest{},
		},
		{
			name: "peer reset soft-in",
			args: []string{"bgp", "peer", "reset", "--neighbor", "2001:db8::2", "--direction", "soft-in"},
			rpc:  peerReset,
			want: &v1.PeerResetRequest{
				Neighbor:  "2001:db8::2",
				Direction: v1.BgpPeerResetDirection_BGP_PEER_RESET_DIRECTION_SOFT_IN,
			},
		},
		{
			name: "peer enable",
			args: []string{"bgp", "peer", "enable", "--neighbor", "2001:db8::2"},
			rpc:  peerEnable,
			want: &v1.PeerEnableRequest{Neighbor: "2001:db8::2"},
		},
		{
			name: "peer disable",
			args: []string{"bgp", "peer", "disable", "--neighbor", "2001:db8::2", "--communication", "drain"},
			rpc:  peerDisable,
			want: &v1.PeerDisableRequest{Neighbor: "2001:db8::2", Communication: "drain"},
		},
		{
			name: "tcp-ao put",
			args: []string{
				"bgp", "tcp-ao", "put", "--name", "kc1",
				"--key", "1:1:hmac-sha-1-96:file:/etc/vinbero/ao1.key:true",
			},
			rpc: aoPut,
			want: &v1.TcpAoKeychainPutRequest{
				Keychain: &v1.BgpTcpAoKeychain{
					Name: "kc1",
					Keys: []*v1.BgpTcpAoKey{{
						SendId:            1,
						ReceiveId:         1,
						Algorithm:         v1.BgpTcpAoAlgorithm_BGP_TCP_AO_ALGORITHM_HMAC_SHA1_96,
						MasterKeyRef:      "file:/etc/vinbero/ao1.key",
						ExcludeTcpOptions: true,
					}},
				},
			},
		},
		{
			name: "tcp-ao delete",
			args: []string{"bgp", "tcp-ao", "delete", "--name", "kc1"},
			rpc:  aoDelete,
			want: &v1.TcpAoKeychainDeleteRequest{Name: "kc1"},
		},
		{
			name: "tcp-ao list",
			args: []string{"bgp", "tcp-ao", "list"},
			rpc:  aoList,
			want: &v1.TcpAoKeychainListRequest{},
		},
		{
			name: "peer add derives keepalive from hold-time when keepalive omitted",
			args: []string{
				"bgp", "peer", "add",
				"--neighbor", "2001:db8::9", "--peer-asn", "65009",
				"--hold-time", "3",
			},
			rpc: peerAdd,
			want: &v1.PeerAddRequest{
				Peer: &v1.BgpPeerConfig{
					Neighbor:        "2001:db8::9",
					PeerAsn:         65009,
					HoldTimeSec:     3,
					KeepaliveSec:    1,
					ConnectRetrySec: 5,
					Auth:            &v1.BgpPeerAuth{Mode: v1.BgpPeerAuthMode_BGP_PEER_AUTH_MODE_NONE},
				},
			},
		},
		{
			name: "bfd status",
			args: []string{"bgp", "bfd", "status"},
			rpc:  bfdStatus,
			want: &v1.BfdStatusRequest{},
		},
		{
			name: "peer add unnumbered with peer group omits unset timers for inheritance",
			args: []string{
				"bgp", "peer", "add",
				"--interface", "eth1", "--peer-group", "leaves",
				"--families", "ipv4_unicast,ipv6_unicast",
			},
			rpc: peerAdd,
			want: &v1.PeerAddRequest{
				Peer: &v1.BgpPeerConfig{
					NeighborInterface: "eth1",
					PeerGroup:         "leaves",
					Families:          []string{"ipv4_unicast", "ipv6_unicast"},
					Auth:              &v1.BgpPeerAuth{Mode: v1.BgpPeerAuthMode_BGP_PEER_AUTH_MODE_NONE},
				},
			},
		},
		{
			name: "peer add with peer group and explicit hold-time sends override only",
			args: []string{
				"bgp", "peer", "add",
				"--neighbor", "2001:db8::2", "--peer-group", "leaves",
				"--hold-time", "15",
			},
			rpc: peerAdd,
			want: &v1.PeerAddRequest{
				Peer: &v1.BgpPeerConfig{
					Neighbor:     "2001:db8::2",
					PeerGroup:    "leaves",
					HoldTimeSec:  15,
					KeepaliveSec: 5,
					Auth:         &v1.BgpPeerAuth{Mode: v1.BgpPeerAuthMode_BGP_PEER_AUTH_MODE_NONE},
				},
			},
		},
		{
			name: "peer delete via --interface alias",
			args: []string{"bgp", "peer", "delete", "--interface", "eth1"},
			rpc:  peerDelete,
			want: &v1.PeerDeleteRequest{Neighbor: "eth1"},
		},
		{
			name: "peer-group put",
			args: []string{
				"bgp", "peer-group", "put",
				"--name", "leaves", "--peer-asn", "65100",
				"--families", "ipv4_unicast,ipv6_unicast",
				"--import-policies", "allow-leaf", "--default-import-action", "reject",
			},
			rpc: pgPut,
			want: &v1.PeerGroupPutRequest{
				PeerGroup: &v1.BgpPeerGroupConfig{
					Name:                "leaves",
					PeerAsn:             65100,
					HoldTimeSec:         90,
					KeepaliveSec:        30,
					ConnectRetrySec:     5,
					Families:            []string{"ipv4_unicast", "ipv6_unicast"},
					Auth:                &v1.BgpPeerAuth{Mode: v1.BgpPeerAuthMode_BGP_PEER_AUTH_MODE_NONE},
					ImportPolicies:      []string{"allow-leaf"},
					DefaultImportAction: "reject",
				},
			},
		},
		{
			name: "peer-group delete",
			args: []string{"bgp", "peer-group", "delete", "--name", "leaves"},
			rpc:  pgDelete,
			want: &v1.PeerGroupDeleteRequest{Name: "leaves"},
		},
		{
			name: "peer-group list",
			args: []string{"bgp", "peer-group", "list"},
			rpc:  pgList,
			want: &v1.PeerGroupListRequest{},
		},
		{
			name: "dynamic-neighbor add",
			args: []string{
				"bgp", "dynamic-neighbor", "add",
				"--prefix", "10.0.0.0/24", "--peer-group", "leaves",
				"--max-dynamic-peers", "32", "--allow-open-import",
			},
			rpc: dnAdd,
			want: &v1.DynamicNeighborAddRequest{
				DynamicNeighbor: &v1.BgpDynamicNeighborConfig{
					Prefix:          "10.0.0.0/24",
					PeerGroup:       "leaves",
					MaxDynamicPeers: 32,
					AllowOpenImport: true,
				},
			},
		},
		{
			name: "dynamic-neighbor delete",
			args: []string{"bgp", "dynamic-neighbor", "delete", "--prefix", "10.0.0.0/24", "--peer-group", "leaves"},
			rpc:  dnDelete,
			want: &v1.DynamicNeighborDeleteRequest{Prefix: "10.0.0.0/24", PeerGroup: "leaves"},
		},
		{
			name: "dynamic-neighbor list",
			args: []string{"bgp", "dynamic-neighbor", "list"},
			rpc:  dnList,
			want: &v1.DynamicNeighborListRequest{},
		},
	})
}

// An update that names no setting would send an empty mask, which the server
// reads as a whole new configuration; the CLI refuses it.
func TestBgpPeerUpdateNeedsASetting(t *testing.T) {
	peerUpdate := &rpc[v1.PeerUpdateRequest, v1.PeerUpdateResponse]{
		procedure: vinberov1connect.BgpPeerServicePeerUpdateProcedure,
		resp:      &v1.PeerUpdateResponse{},
	}
	checkRejected(t, peerUpdate, []rejectCase{
		{name: "neighbor only", args: []string{"bgp", "peer", "update", "--neighbor", "2001:db8::2", "--do-soft-reset-in"}, wantErr: "nothing to update"},
	})
}

// Every setting flag of peer update has a path, and every path names a field
// of BgpPeerConfig, so a flag added later cannot be ignored by update.
func TestBgpPeerUpdatePathsCoverFlags(t *testing.T) {
	paths := map[string]string{}
	for _, p := range bgpPeerUpdatePaths {
		paths[p.flag] = p.path
		if _, err := fieldmaskpb.New(&v1.BgpPeerConfig{}, p.path); err != nil {
			t.Errorf("--%s maps to %q: %v", p.flag, p.path, err)
		}
	}
	for _, f := range bgpPeerConfigFlags() {
		name := f.Names()[0]
		if name == "neighbor" || name == "interface" {
			continue
		}
		if _, ok := paths[name]; !ok {
			t.Errorf("--%s has no update_mask path", name)
		}
	}
}
