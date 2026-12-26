package server

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/reflect/protoreflect"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
)

// maskedPeerUpdateLocked returns the configuration a PeerUpdate with an
// update_mask asks for: the stored runtime peer that in names, with only the
// fields of paths taken from in. Every other field keeps its stored value,
// so a field a peer group fills in stays unset in the peer and keeps
// following the group. Caller holds s.peerMu.
func (s *BgpPeerServer) maskedPeerUpdateLocked(in *v1.BgpPeerConfig, paths []string) (*v1.BgpPeerConfig, error) {
	key, err := peerUpdateKey(in)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	if _, isCfg := s.configPeers[key]; isCfg {
		return nil, connect.NewError(connect.CodeFailedPrecondition,
			fmt.Errorf("peer %s is declared in config; update vinbero.yml instead", key))
	}
	prev, ok := s.runtimePeers[key]
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("peer %s not found", key))
	}
	out := peerConfigToProto(prev)
	for _, p := range paths {
		if err := applyPeerUpdatePath(out, in, p); err != nil {
			return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("update_mask: %w", err))
		}
	}
	if err := checkMaskedSettingsApply(out, paths); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	if prev.PeerGroup == "" && strings.TrimSpace(out.GetPeerGroup()) != "" {
		clearUnnamedPeerDefaults(out, prev, paths)
	}
	return out, nil
}

// checkMaskedSettingsApply rejects a named setting that the merged peer
// would store without using: a BFD setting of a peer without its own BFD,
// a TCP-AO send ID of a peer whose own auth is not TCP-AO. Validation of
// the merged peer rejects the other auth fields of another mode.
func checkMaskedSettingsApply(out *v1.BgpPeerConfig, paths []string) error {
	if !out.GetBfd().GetEnabled() && namesBfdSetting(paths) {
		return errors.New("update_mask names a bfd setting but the peer's own BFD is off; turn it on with bfd.enabled")
	}
	if namesAuthSetting(paths) && out.GetAuth().GetTcpAoSendId() != 0 &&
		out.GetAuth().GetMode() != v1.BgpPeerAuthMode_BGP_PEER_AUTH_MODE_TCP_AO {
		return errors.New("the update leaves auth.tcp_ao_send_id set but the peer's own auth mode is not tcp_ao; name auth.tcp_ao_send_id as 0")
	}
	return nil
}

// clearUnnamedPeerDefaults clears, of the fields a peer group fills in, the
// ones that paths does not name and that prev, a peer in no group, stores
// with the defaults it got for leaving them out: its address's families,
// timers 90/30, connect-retry 5 and ADD-PATH receive off. A peer joining
// a group takes these settings from the group and keeps any values that
// differ from the defaults. A member moving between groups keeps all
// its own settings.
func clearUnnamedPeerDefaults(out *v1.BgpPeerConfig, prev bgp.PeerConfig, paths []string) {
	// A standalone peer saves no ADD-PATH presence marker. Treat false
	// the same before and after a restart unless the join names it.
	if !prev.AddPathsReceive && !slices.Contains(paths, "add_paths_receive") {
		out.AddPathsReceive = nil
	}
	if !slices.Contains(paths, "families") &&
		slices.Equal(prev.Families, defaultPeerFamilies(prev.Neighbor, prev.NeighborInterface)) {
		out.Families = nil
	}
	// Hold and keepalive were defaulted as a pair: one gives way when it is
	// at its default and the other is named or at its default too.
	defHold, defKeepalive, defRetry := normalizePeerTimers(0, 0, 0)
	holdNamed, keepaliveNamed := slices.Contains(paths, "hold_time_sec"), slices.Contains(paths, "keepalive_sec")
	holdDefault, keepaliveDefault := prev.HoldTimeSec == defHold, prev.KeepaliveSec == defKeepalive
	if !holdNamed && holdDefault && (keepaliveNamed || keepaliveDefault) {
		out.HoldTimeSec = 0
	}
	if !keepaliveNamed && keepaliveDefault && (holdNamed || holdDefault) {
		out.KeepaliveSec = 0
	}
	if !slices.Contains(paths, "connect_retry_sec") && prev.ConnectRetrySec == defRetry {
		out.ConnectRetrySec = 0
	}
}

// peerUpdateKey is the runtime peer key the identity fields of in name.
func peerUpdateKey(in *v1.BgpPeerConfig) (string, error) {
	neighbor := strings.TrimSpace(in.GetNeighbor())
	iface := strings.TrimSpace(in.GetNeighborInterface())
	if (neighbor == "") == (iface == "") {
		return "", errors.New("exactly one of neighbor or neighbor_interface must be set")
	}
	if iface != "" {
		return iface, nil
	}
	return parseNeighborIP(neighbor)
}

// applyPeerUpdatePath copies the field that path names from src into dst. A
// field src leaves unset (a zero scalar, an empty list, an absent message)
// is cleared in dst.
func applyPeerUpdatePath(dst, src *v1.BgpPeerConfig, path string) error {
	parts := strings.Split(path, ".")
	if parts[0] == "neighbor" || parts[0] == "neighbor_interface" {
		return fmt.Errorf("%q names the peer and cannot be changed", path)
	}
	d, s := dst.ProtoReflect(), src.ProtoReflect()
	for i, part := range parts {
		fd := d.Descriptor().Fields().ByName(protoreflect.Name(part))
		if fd == nil {
			return fmt.Errorf("unknown field %q", path)
		}
		if i == len(parts)-1 {
			if s.Has(fd) {
				d.Set(fd, s.Get(fd))
			} else {
				d.Clear(fd)
			}
			return nil
		}
		if fd.Kind() != protoreflect.MessageKind || fd.IsList() || fd.IsMap() {
			return fmt.Errorf("%q: %s is not a message", path, part)
		}
		d, s = d.Mutable(fd).Message(), s.Get(fd).Message()
	}
	return nil
}

func namesAuthSetting(paths []string) bool {
	return slices.ContainsFunc(paths, func(p string) bool { return p == "auth" || strings.HasPrefix(p, "auth.") })
}

func namesBfdSetting(paths []string) bool {
	for _, p := range paths {
		if strings.HasPrefix(p, "bfd.") && p != "bfd.enabled" {
			return true
		}
	}
	return false
}

// peerConfigToProto is the inverse of peerConfigFromProto for a stored peer.
func peerConfigToProto(p bgp.PeerConfig) *v1.BgpPeerConfig {
	fams := make([]string, len(p.Families))
	for i, f := range p.Families {
		fams[i] = string(f)
	}
	out := &v1.BgpPeerConfig{
		Neighbor:          p.Neighbor,
		NeighborInterface: p.NeighborInterface,
		PeerGroup:         p.PeerGroup,
		PeerAsn:           p.PeerASN,
		Description:       p.Description,
		LocalAddress:      p.LocalAddress,
		RemotePort:        uint32(p.RemotePort),
		HoldTimeSec:       p.HoldTimeSec,
		KeepaliveSec:      p.KeepaliveSec,
		ConnectRetrySec:   p.ConnectRetrySec,
		Families:          fams,
		AdminDown:         p.AdminDown,
		Auth: &v1.BgpPeerAuth{
			Mode:           authModeToProto(p.Auth.Mode),
			Md5PasswordRef: p.Auth.MD5PasswordRef.String(),
			TcpAoKeychain:  p.Auth.TcpAoKeychain,
			TcpAoSendId:    uint32(p.Auth.TcpAoSendID),
		},
	}
	if p.PassiveSet || p.Passive {
		out.Passive = &p.Passive
	}
	if p.AddPathsSet || p.AddPathsReceive {
		out.AddPathsReceive = &p.AddPathsReceive
	}
	if p.EbgpMultihopSet || p.EbgpMultihop != 0 {
		ttl := uint32(p.EbgpMultihop)
		out.EbgpMultihop = &ttl
	}
	if p.Bfd != nil && p.Bfd.Enabled {
		out.Bfd = &v1.BgpPeerBfdConfig{
			Enabled:    true,
			MinTxMs:    p.Bfd.MinTxMs,
			MinRxMs:    p.Bfd.MinRxMs,
			Multiplier: uint32(p.Bfd.Multiplier),
			Multihop:   p.Bfd.Multihop,
		}
	}
	return out
}
