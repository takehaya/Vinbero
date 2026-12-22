package main

import (
	"context"
	"fmt"
	"net/netip"
	"strings"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/auth"
	"github.com/takehaya/vinbero/pkg/bgp/gobgp"
	"github.com/takehaya/vinbero/pkg/config"
	"github.com/takehaya/vinbero/pkg/netresource"
	"github.com/takehaya/vinbero/pkg/server"
)

type bootBGPPeerPlan struct {
	configPeers      []bgp.PeerConfig
	runtimePeers     []bgp.PeerConfig
	allPeers         []bgp.PeerConfig
	configKeychains  []auth.TcpAoKeychainSpec
	runtimeKeychains []auth.TcpAoKeychainSpec
	allKeychains     []auth.TcpAoKeychainSpec
}

type bootAuthProber interface {
	ProbeTCPMD5() error
	ProbeTCPAO() error
}

type defaultBootAuthProber struct{}

func (defaultBootAuthProber) ProbeTCPMD5() error { return gobgp.ProbeTCPMD5() }
func (defaultBootAuthProber) ProbeTCPAO() error  { return gobgp.ProbeTCPAO() }

type bootPeerSession interface {
	peerListener
	PutTcpAoKeychain(ctx context.Context, kc auth.TcpAoKeychainSpec) error
}

func prepareBootBGPPeers(
	cfg *config.Config,
	restarted bool,
	resMgr *netresource.ResourceManager,
	prober bootAuthProber,
	lg *zap.Logger,
) (*bootBGPPeerPlan, error) {
	if prober == nil {
		prober = defaultBootAuthProber{}
	}
	if lg == nil {
		lg = zap.NewNop()
	}
	gr := buildBootGR(cfg, restarted)
	cfgKCs, err := configKeychainSpecs(cfg.BGP.TcpAoKeychains)
	if err != nil {
		return nil, err
	}
	cfgPeers, err := bgpPeerConfigs(cfg, restarted)
	if err != nil {
		return nil, err
	}

	var savedKCs []netresource.ManagedTcpAoKeychain
	var savedPeers []netresource.ManagedBgpPeer
	if resMgr != nil {
		savedKCs = resMgr.RuntimeTcpAoKeychains()
		savedPeers = resMgr.RuntimeBgpPeers()
	}

	rtKCs, keptRawKCs, prunedKCs, err := mergeRuntimeKeychains(savedKCs, cfgKCs, lg)
	if err != nil {
		return nil, err
	}
	rtPeers, keptRawPeers, prunedPeers, err := mergeRuntimePeers(savedPeers, cfgPeers, gr, lg)
	if err != nil {
		return nil, err
	}

	plan := &bootBGPPeerPlan{
		configPeers:      cfgPeers,
		runtimePeers:     rtPeers,
		allPeers:         append(append([]bgp.PeerConfig(nil), cfgPeers...), rtPeers...),
		configKeychains:  cfgKCs,
		runtimeKeychains: rtKCs,
		allKeychains:     append(append([]auth.TcpAoKeychainSpec(nil), cfgKCs...), rtKCs...),
	}
	if err := preflightBootPeerAuth(plan, prober); err != nil {
		return nil, err
	}
	if resMgr != nil && prunedKCs {
		if err := resMgr.SaveRuntimeTcpAoKeychains(keptRawKCs); err != nil {
			return nil, fmt.Errorf("prune config-owned runtime TCP-AO keychains: %w", err)
		}
	}
	if resMgr != nil && prunedPeers {
		if err := resMgr.SaveRuntimeBgpPeers(keptRawPeers); err != nil {
			return nil, fmt.Errorf("prune config-owned runtime BGP peers: %w", err)
		}
	}
	return plan, nil
}

func preflightBootPeerAuth(plan *bootBGPPeerPlan, prober bootAuthProber) error {
	kcIndex := make(map[string]auth.TcpAoKeychainSpec, len(plan.allKeychains))
	needTCPAO := len(plan.allKeychains) > 0
	for _, kc := range plan.allKeychains {
		if err := kc.Validate(); err != nil {
			return fmt.Errorf("boot auth preflight: %w", err)
		}
		for _, k := range kc.Keys {
			sec, err := auth.ResolveTcpAoKey(k.MasterKeyRef)
			if err != nil {
				return fmt.Errorf("boot auth preflight keychain %q send_id=%d: %w", kc.Name, k.SendID, err)
			}
			sec.Zero()
		}
		kcIndex[kc.Name] = kc
	}

	needMD5 := false
	for _, p := range plan.allPeers {
		if err := p.Auth.Validate(); err != nil {
			return fmt.Errorf("boot auth preflight peer %s: %w", p.Neighbor, err)
		}
		switch p.Auth.Mode.Normalized() {
		case auth.AuthModeMD5:
			needMD5 = true
			sec, err := auth.ResolveMD5(p.Auth.MD5PasswordRef)
			if err != nil {
				return fmt.Errorf("boot auth preflight peer %s: %w", p.Neighbor, err)
			}
			sec.Zero()
		case auth.AuthModeTCPAO:
			needTCPAO = true
			kc, ok := kcIndex[p.Auth.TcpAoKeychain]
			if !ok {
				return fmt.Errorf("boot auth preflight peer %s: tcp-ao keychain %q not found", p.Neighbor, p.Auth.TcpAoKeychain)
			}
			if !kc.HasSendID(p.Auth.TcpAoSendID) {
				return fmt.Errorf("boot auth preflight peer %s: tcp-ao keychain %q has no key with send_id %d", p.Neighbor, kc.Name, p.Auth.TcpAoSendID)
			}
		}
	}

	if needMD5 {
		if err := prober.ProbeTCPMD5(); err != nil {
			return fmt.Errorf("boot auth preflight: %w", err)
		}
	}
	if needTCPAO {
		if err := prober.ProbeTCPAO(); err != nil {
			return fmt.Errorf("boot auth preflight: %w", err)
		}
	}
	return nil
}

func applyBootBGPPeersThenListen(
	ctx context.Context,
	session bootPeerSession,
	plan *bootBGPPeerPlan,
	peerSrv *server.BgpPeerServer,
	gr *bgp.GracefulRestart,
) error {
	for _, kc := range plan.allKeychains {
		if err := session.PutTcpAoKeychain(ctx, kc); err != nil {
			return err
		}
	}
	if err := addBGPPeersThenListen(ctx, session, plan.allPeers); err != nil {
		return err
	}
	if peerSrv != nil {
		peerSrv.SetGracefulRestart(gr)
		peerSrv.SeedBootState(plan.configPeers, plan.runtimePeers, plan.configKeychains, plan.runtimeKeychains)
	}
	return nil
}

func buildBootGR(cfg *config.Config, restarted bool) *bgp.GracefulRestart {
	g := cfg.Setting.GracefulRestart
	if !g.Enabled {
		return nil
	}
	return &bgp.GracefulRestart{
		RestartTimeSec: g.RestartTimeSec,
		Families:       gracefulRestartFamilies(cfg),
		Restarting:     restarted,
	}
}

func configKeychainSpecs(in []config.BGPTcpAoKeychainConfig) ([]auth.TcpAoKeychainSpec, error) {
	out := make([]auth.TcpAoKeychainSpec, 0, len(in))
	for i, kc := range in {
		keys := make([]auth.TcpAoKeySpec, 0, len(kc.Keys))
		for j, k := range kc.Keys {
			algo, err := auth.ParseTcpAoAlgorithm(k.Algorithm)
			if err != nil {
				return nil, fmt.Errorf("bgp.tcp_ao_keychains[%d].keys[%d]: %w", i, j, err)
			}
			ref, err := auth.ParseAuthRef(k.MasterKeyRef)
			if err != nil {
				return nil, fmt.Errorf("bgp.tcp_ao_keychains[%d].keys[%d]: %w", i, j, err)
			}
			keys = append(keys, auth.TcpAoKeySpec{
				SendID:            uint8(k.SendID),
				ReceiveID:         uint8(k.ReceiveID),
				Algorithm:         algo,
				MasterKeyRef:      ref,
				ExcludeTCPOptions: k.ExcludeTCPOptions,
			})
		}
		spec := auth.TcpAoKeychainSpec{Name: strings.TrimSpace(kc.Name), Keys: keys}
		if err := spec.Validate(); err != nil {
			return nil, fmt.Errorf("bgp.tcp_ao_keychains[%d]: %w", i, err)
		}
		out = append(out, spec)
	}
	return out, nil
}

func mergeRuntimeKeychains(saved []netresource.ManagedTcpAoKeychain, cfgKCs []auth.TcpAoKeychainSpec, lg *zap.Logger) ([]auth.TcpAoKeychainSpec, []netresource.ManagedTcpAoKeychain, bool, error) {
	cfgNames := make(map[string]struct{}, len(cfgKCs))
	for _, kc := range cfgKCs {
		cfgNames[kc.Name] = struct{}{}
	}
	out := make([]auth.TcpAoKeychainSpec, 0, len(saved))
	kept := make([]netresource.ManagedTcpAoKeychain, 0, len(saved))
	pruned := false
	for i, rec := range saved {
		if _, owned := cfgNames[rec.Name]; owned {
			lg.Warn("TCP-AO keychain is declared in config; pruning saved runtime entry", zap.String("keychain", rec.Name))
			pruned = true
			continue
		}
		spec, err := managedToKeychainSpec(rec)
		if err != nil {
			return nil, nil, false, fmt.Errorf("runtime_tcp_ao_keychains[%d] (%q): %w", i, rec.Name, err)
		}
		out = append(out, spec)
		kept = append(kept, rec)
	}
	return out, kept, pruned, nil
}

func mergeRuntimePeers(saved []netresource.ManagedBgpPeer, cfgPeers []bgp.PeerConfig, gr *bgp.GracefulRestart, lg *zap.Logger) ([]bgp.PeerConfig, []netresource.ManagedBgpPeer, bool, error) {
	cfgNeighbors := make(map[string]struct{}, len(cfgPeers))
	for _, p := range cfgPeers {
		cfgNeighbors[canonicalBootAddr(p.Neighbor)] = struct{}{}
	}
	out := make([]bgp.PeerConfig, 0, len(saved))
	kept := make([]netresource.ManagedBgpPeer, 0, len(saved))
	pruned := false
	for i, rec := range saved {
		key := canonicalBootAddr(rec.Neighbor)
		if _, owned := cfgNeighbors[key]; owned {
			lg.Warn("BGP peer is declared in config; pruning saved runtime entry", zap.String("neighbor", key))
			pruned = true
			continue
		}
		pc, err := managedToPeerConfig(rec, gr)
		if err != nil {
			return nil, nil, false, fmt.Errorf("runtime_bgp_peers[%d] (%q): %w", i, rec.Neighbor, err)
		}
		rec.Neighbor = pc.Neighbor
		out = append(out, pc)
		kept = append(kept, rec)
	}
	return out, kept, pruned, nil
}

func managedToKeychainSpec(rec netresource.ManagedTcpAoKeychain) (auth.TcpAoKeychainSpec, error) {
	keys := make([]auth.TcpAoKeySpec, 0, len(rec.Keys))
	for j, k := range rec.Keys {
		algo, err := auth.ParseTcpAoAlgorithm(k.Algorithm)
		if err != nil {
			return auth.TcpAoKeychainSpec{}, fmt.Errorf("key[%d]: %w", j, err)
		}
		ref, err := auth.ParseAuthRef(k.MasterKeyRef)
		if err != nil {
			return auth.TcpAoKeychainSpec{}, fmt.Errorf("key[%d]: %w", j, err)
		}
		keys = append(keys, auth.TcpAoKeySpec{
			SendID:            k.SendID,
			ReceiveID:         k.ReceiveID,
			Algorithm:         algo,
			MasterKeyRef:      ref,
			ExcludeTCPOptions: k.ExcludeTCPOptions,
		})
	}
	spec := auth.TcpAoKeychainSpec{Name: rec.Name, Keys: keys}
	if err := spec.Validate(); err != nil {
		return auth.TcpAoKeychainSpec{}, err
	}
	return spec, nil
}

func managedToPeerConfig(rec netresource.ManagedBgpPeer, gr *bgp.GracefulRestart) (bgp.PeerConfig, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(rec.Neighbor))
	if err != nil {
		return bgp.PeerConfig{}, fmt.Errorf("invalid neighbor: %w", err)
	}
	addr = addr.Unmap()
	if addr.IsUnspecified() || addr.IsMulticast() {
		return bgp.PeerConfig{}, fmt.Errorf("invalid neighbor %q: must be a unicast IP", rec.Neighbor)
	}
	families := make([]bgp.Family, 0, len(rec.Families))
	for _, f := range rec.Families {
		fam, err := bgp.ParseFamily(f)
		if err != nil {
			return bgp.PeerConfig{}, err
		}
		families = append(families, fam)
	}
	peerAuth := auth.PeerAuth{Mode: auth.AuthModeNone}
	if rec.Auth != nil {
		mode, err := auth.ParseAuthMode(rec.Auth.Mode)
		if err != nil {
			return bgp.PeerConfig{}, err
		}
		peerAuth = auth.PeerAuth{
			Mode:           mode,
			MD5PasswordRef: auth.AuthRef(rec.Auth.MD5PasswordRef),
			TcpAoKeychain:  rec.Auth.TcpAoKeychain,
			TcpAoSendID:    rec.Auth.TcpAoSendID,
		}
		if err := peerAuth.Validate(); err != nil {
			return bgp.PeerConfig{}, err
		}
	}
	var bfdCfg *bgp.BfdPeerConfig
	if rec.Bfd != nil && rec.Bfd.Enabled {
		bfdCfg = &bgp.BfdPeerConfig{
			Enabled:    true,
			MinTxMs:    rec.Bfd.MinTxMs,
			MinRxMs:    rec.Bfd.MinRxMs,
			Multiplier: rec.Bfd.Multiplier,
			Multihop:   rec.Bfd.Multihop,
		}
	}
	return bgp.PeerConfig{
		Neighbor:        addr.String(),
		PeerASN:         rec.PeerASN,
		Description:     rec.Description,
		LocalAddress:    rec.LocalAddress,
		RemotePort:      rec.RemotePort,
		HoldTimeSec:     rec.HoldTimeSec,
		KeepaliveSec:    rec.KeepaliveSec,
		ConnectRetrySec: rec.ConnectRetrySec,
		Families:        families,
		Passive:         rec.Passive,
		AddPathsReceive: rec.AddPathsReceive,
		EbgpMultihop:    rec.EbgpMultihop,
		AdminDown:       rec.AdminDown,
		GracefulRestart: gr,
		Auth:            peerAuth,
		Bfd:             bfdCfg,
	}, nil
}

func configPeerAuth(in *config.BGPPeerAuthConfig) (auth.PeerAuth, error) {
	if in == nil {
		return auth.PeerAuth{Mode: auth.AuthModeNone}, nil
	}
	mode, err := auth.ParseAuthMode(in.Mode)
	if err != nil {
		return auth.PeerAuth{}, err
	}
	pa := auth.PeerAuth{
		Mode:           mode,
		MD5PasswordRef: auth.AuthRef(in.MD5PasswordRef),
		TcpAoKeychain:  strings.TrimSpace(in.TcpAoKeychain),
		TcpAoSendID:    uint8(in.TcpAoSendID),
	}
	if err := pa.Validate(); err != nil {
		return auth.PeerAuth{}, err
	}
	return pa, nil
}

func configPeerBfd(in *config.BGPPeerBfdConfig) *bgp.BfdPeerConfig {
	if in == nil || !in.Enabled {
		return nil
	}
	return &bgp.BfdPeerConfig{
		Enabled:    true,
		MinTxMs:    in.MinTxMs,
		MinRxMs:    in.MinRxMs,
		Multiplier: uint8(in.Multiplier),
		Multihop:   in.Multihop,
	}
}

func canonicalBootAddr(raw string) string {
	if addr, err := netip.ParseAddr(strings.TrimSpace(raw)); err == nil {
		return addr.Unmap().String()
	}
	return strings.TrimSpace(raw)
}
