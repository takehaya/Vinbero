package main

import (
	"context"
	"fmt"
	"maps"
	"net/netip"
	"slices"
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
	configPeers             []bgp.PeerConfig
	runtimePeers            []bgp.PeerConfig
	allPeers                []bgp.PeerConfig
	configPeerGroups        []bgp.PeerGroupConfig
	runtimePeerGroups       []bgp.PeerGroupConfig
	allPeerGroups           []bgp.PeerGroupConfig
	configDynamicNeighbors  []bgp.DynamicNeighborConfig
	runtimeDynamicNeighbors []bgp.DynamicNeighborConfig
	allDynamicNeighbors     []bgp.DynamicNeighborConfig
	configKeychains         []auth.TcpAoKeychainSpec
	runtimeKeychains        []auth.TcpAoKeychainSpec
	allKeychains            []auth.TcpAoKeychainSpec
	// pendingPeers, pendingPeerGroups and pendingDynamicNeighbors give, by
	// key, the reason for each record saved from the API that this start
	// leaves out because it names something the start does not have
	// (pendRuntimeRecords). Such a record stays in the runtime list, so the
	// state file keeps it, and is not in the all list the speaker gets.
	pendingPeers            map[string]string
	pendingPeerGroups       map[string]string
	pendingDynamicNeighbors map[string]string
	// heldPeers gives, by address, the reason a saved policy assignment of
	// that address is pending (bootBGPPolicyPlan.heldPeers).
	heldPeers map[string]string
}

type bootAuthProber interface {
	ProbeTCPMD5() error
	ProbeTCPAO() error
}

type defaultBootAuthProber struct{}

func (defaultBootAuthProber) ProbeTCPMD5() error { return gobgp.ProbeTCPMD5() }
func (defaultBootAuthProber) ProbeTCPAO() error  { return gobgp.ProbeTCPAO() }

type bootPeerSession interface {
	ExcludeDynamicAtBoot(netip.Prefix, bool)
	// AddBootPeer adds a neighbor at start. An unnumbered peer whose
	// neighbor its link's neighbour table does not single out is queued as
	// pending with the reason instead of failing the start.
	AddBootPeer(ctx context.Context, p bgp.PeerConfig) error
	StartListening(ctx context.Context) error
	PutTcpAoKeychain(ctx context.Context, kc auth.TcpAoKeychainSpec) error
	PutPeerGroup(ctx context.Context, pg bgp.PeerGroupConfig) error
	AddDynamicNeighbor(ctx context.Context, dn bgp.DynamicNeighborConfig) error
}

// prepareBootBGPPeers merges the config's BGP peers, peer groups, dynamic
// neighbors and TCP-AO keychains with those saved from the API, leaves out
// as pending the saved ones that name something this start does not have
// (pendRuntimeRecords), checks the rest, and prunes saved records the config
// now declares. policies is the policy plan applied before the peers; a peer
// group may name only its installed policies.
func prepareBootBGPPeers(
	cfg *config.Config,
	restarted bool,
	resMgr *netresource.ResourceManager,
	policies *bootBGPPolicyPlan,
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
	cfgPGs, err := configPeerGroupSpecs(cfg.BGP.PeerGroups, gr, lg)
	if err != nil {
		return nil, err
	}
	cfgPeers, err := bgpPeerConfigs(cfg, restarted, lg)
	if err != nil {
		return nil, err
	}
	cfgDNs, err := configDynamicNeighborSpecs(cfg.BGP.DynamicNeighbors)
	if err != nil {
		return nil, err
	}

	var savedKCs []netresource.ManagedTcpAoKeychain
	var savedPGs []netresource.ManagedBgpPeerGroup
	var savedPeers []netresource.ManagedBgpPeer
	var savedDNs []netresource.ManagedBgpDynamicNeighbor
	if resMgr != nil {
		savedKCs = resMgr.RuntimeTcpAoKeychains()
		savedPGs = resMgr.RuntimeBgpPeerGroups()
		savedPeers = resMgr.RuntimeBgpPeers()
		savedDNs = resMgr.RuntimeBgpDynamicNeighbors()
	}

	rtKCs, keptRawKCs, prunedKCs, err := mergeRuntimeKeychains(savedKCs, cfgKCs, lg)
	if err != nil {
		return nil, err
	}
	rtPGs, keptRawPGs, prunedPGs, err := mergeRuntimePeerGroups(savedPGs, cfgPGs, gr, lg)
	if err != nil {
		return nil, err
	}
	rtPeers, keptRawPeers, prunedPeers, err := mergeRuntimePeers(savedPeers, cfgPeers, gr, lg)
	if err != nil {
		return nil, err
	}
	rtDNs, keptRawDNs, prunedDNs, err := mergeRuntimeDynamicNeighbors(savedDNs, cfgDNs, lg)
	if err != nil {
		return nil, err
	}

	plan := &bootBGPPeerPlan{
		configPeers:             cfgPeers,
		runtimePeers:            rtPeers,
		configPeerGroups:        cfgPGs,
		runtimePeerGroups:       rtPGs,
		configDynamicNeighbors:  cfgDNs,
		runtimeDynamicNeighbors: rtDNs,
		configKeychains:         cfgKCs,
		runtimeKeychains:        rtKCs,
		allKeychains:            append(append([]auth.TcpAoKeychainSpec(nil), cfgKCs...), rtKCs...),
	}
	var installed map[string]struct{}
	if len(rtPGs)+len(rtPeers)+len(rtDNs) > 0 || policies != nil && len(policies.pendingPolicies) > 0 {
		installed = policies.installedPolicyNames()
	}
	plan.pendRuntimeRecords(installed, lg)
	if policies != nil && len(policies.heldPeers) > 0 {
		plan.holdPeers(policies.heldPeers)
	}
	if policies != nil && len(policies.pendingPolicies) > 0 {
		if err := checkConfigPeerGroupPolicies(cfgPGs, installed); err != nil {
			return nil, err
		}
	}
	if err := checkConfigRefsToPendingGroups(cfgPeers, cfgDNs, plan.pendingPeerGroups); err != nil {
		return nil, err
	}
	if err := preflightBootPeers(plan, prober, lg); err != nil {
		return nil, err
	}
	if err := prunePromotedRuntimePeerState(resMgr, keptRawKCs, prunedKCs, keptRawPGs, prunedPGs, keptRawPeers, prunedPeers, keptRawDNs, prunedDNs); err != nil {
		return nil, err
	}
	return plan, nil
}

func prunePromotedRuntimePeerState(
	resMgr *netresource.ResourceManager,
	keptRawKCs []netresource.ManagedTcpAoKeychain, prunedKCs bool,
	keptRawPGs []netresource.ManagedBgpPeerGroup, prunedPGs bool,
	keptRawPeers []netresource.ManagedBgpPeer, prunedPeers bool,
	keptRawDNs []netresource.ManagedBgpDynamicNeighbor, prunedDNs bool,
) error {
	if resMgr == nil {
		return nil
	}
	if prunedKCs {
		if err := resMgr.SaveRuntimeTcpAoKeychains(keptRawKCs); err != nil {
			return fmt.Errorf("prune config-owned runtime TCP-AO keychains: %w", err)
		}
	}
	if prunedPGs {
		if err := resMgr.SaveRuntimeBgpPeerGroups(keptRawPGs); err != nil {
			return fmt.Errorf("prune config-owned runtime BGP peer groups: %w", err)
		}
	}
	if prunedPeers {
		if err := resMgr.SaveRuntimeBgpPeers(keptRawPeers); err != nil {
			return fmt.Errorf("prune config-owned runtime BGP peers: %w", err)
		}
	}
	if prunedDNs {
		if err := resMgr.SaveRuntimeBgpDynamicNeighbors(keptRawDNs); err != nil {
			return fmt.Errorf("prune config-owned runtime BGP dynamic neighbors: %w", err)
		}
	}
	return nil
}

// pendRuntimeRecords leaves out of the start the peer groups, peers and
// dynamic neighbors saved from the API that name something this start does
// not have: a family (an opaque family no longer in the config), a TCP-AO
// keychain or one of its send_ids, a policy, a peer group or one fit for the
// record. Such a record was valid when it was saved; it is kept in the state
// file, warned about once here, shown pending by BgpPeerService and added at
// the first start that has what it names. A peer or range whose group is
// pending is pending too. Records of the config are not checked here: the
// config is checked when it loads, and preflightBootPeers refuses what is
// left. The work is one pass over the saved records.
func (plan *bootBGPPeerPlan) pendRuntimeRecords(policies map[string]struct{}, lg *zap.Logger) {
	if len(plan.runtimePeerGroups)+len(plan.runtimePeers)+len(plan.runtimeDynamicNeighbors) == 0 {
		plan.allPeerGroups = withoutPending[bgp.PeerGroupConfig, string](plan.configPeerGroups, nil, nil, nil)
		plan.allPeers = withoutPending[bgp.PeerConfig, string](plan.configPeers, nil, nil, nil)
		plan.allDynamicNeighbors = withoutPending[bgp.DynamicNeighborConfig, string](plan.configDynamicNeighbors, nil, nil, nil)
		return
	}
	kcIndex := make(map[string]auth.TcpAoKeychainSpec, len(plan.allKeychains))
	for _, kc := range plan.allKeychains {
		kcIndex[kc.Name] = kc
	}
	for _, pg := range plan.runtimePeerGroups {
		if reason := runtimePeerGroupPendingReason(pg, kcIndex, policies); reason != "" {
			markPending(&plan.pendingPeerGroups, pg.Name, reason)
		}
	}
	plan.allPeerGroups = withoutPending(plan.configPeerGroups, plan.runtimePeerGroups, plan.pendingPeerGroups, func(pg bgp.PeerGroupConfig) string { return pg.Name })
	pgIndex := make(map[string]bgp.PeerGroupConfig, len(plan.allPeerGroups))
	for _, pg := range plan.allPeerGroups {
		pgIndex[pg.Name] = pg
	}
	for _, p := range plan.runtimePeers {
		if reason := runtimePeerPendingReason(p, pgIndex, plan.pendingPeerGroups, kcIndex); reason != "" {
			markPending(&plan.pendingPeers, p.Key(), reason)
		}
	}
	plan.allPeers = withoutPending(plan.configPeers, plan.runtimePeers, plan.pendingPeers, bgp.PeerConfig.Key)
	for _, dn := range plan.runtimeDynamicNeighbors {
		if reason := runtimeDynamicNeighborPendingReason(dn, pgIndex, plan.pendingPeerGroups); reason != "" {
			markPending(&plan.pendingDynamicNeighbors, dn.Prefix, reason)
		}
	}
	plan.allDynamicNeighbors = withoutPending(plan.configDynamicNeighbors, plan.runtimeDynamicNeighbors, plan.pendingDynamicNeighbors, func(dn bgp.DynamicNeighborConfig) string { return dn.Prefix })
	warnPendingRuntimeRecords("BGP peer group", "peer_group", plan.pendingPeerGroups, lg)
	warnPendingRuntimeRecords("BGP peer", "neighbor", plan.pendingPeers, lg)
	warnPendingRuntimeRecords("BGP dynamic neighbor", "prefix", plan.pendingDynamicNeighbors, lg)
}

// holdPeers keeps each address that a pending policy assignment names
// closed as a pending peer is: a peer there is added administratively down,
// so no restart waits for it either, and an address without a peer is
// excluded from the dynamic ranges. BgpPeerServer refuses to change the
// peer and opens the address (ReleaseHeldPeer).
func (plan *bootBGPPeerPlan) holdPeers(held map[string]string) {
	plan.heldPeers = held
	for i := range plan.allPeers {
		if _, ok := held[plan.allPeers[i].Key()]; ok {
			plan.allPeers[i].AdminDown = true
		}
	}
}

// checkConfigPeerGroupPolicies refuses the start before the speaker is up when
// a saved policy is pending and a peer group of the config names a policy
// this start does not install. GoBGP would refuse the group later, with an
// error that does not say the policy may be pending; with no pending policy
// it is left to GoBGP, as before. A nil set means no policy plan was made,
// and nothing is checked.
func checkConfigPeerGroupPolicies(groups []bgp.PeerGroupConfig, installed map[string]struct{}) error {
	if installed == nil {
		return nil
	}
	for _, pg := range groups {
		for _, ref := range []struct {
			dir   string
			names []string
		}{{"import", pg.ImportPolicies}, {"export", pg.ExportPolicies}} {
			for _, name := range ref.names {
				if _, ok := installed[name]; !ok {
					return fmt.Errorf("peer_group %q in the config names %s policy %q, which this start does not install: it is not defined, or the saved policy of that name is pending (see the warning above)", pg.Name, ref.dir, name)
				}
			}
		}
	}
	return nil
}

// checkConfigRefsToPendingGroups refuses the start when a peer or range of
// the config joins a saved peer group left pending, with an error that says
// so; the preflight would only say the group is not found.
func checkConfigRefsToPendingGroups(peers []bgp.PeerConfig, dns []bgp.DynamicNeighborConfig, pendingGroups map[string]string) error {
	for _, p := range peers {
		if reason, ok := pendingGroups[p.PeerGroup]; ok && p.PeerGroup != "" {
			return fmt.Errorf("peer %s in the config names peer group %q, a saved group left pending: %s", p.Key(), p.PeerGroup, reason)
		}
	}
	for _, dn := range dns {
		if reason, ok := pendingGroups[dn.PeerGroup]; ok {
			return fmt.Errorf("dynamic neighbor %s in the config names peer group %q, a saved group left pending: %s", dn.Prefix, dn.PeerGroup, reason)
		}
	}
	return nil
}

// markPending records reason for key in *m, made at the first pending
// record, so that a start without one allocates nothing for it.
func markPending[K comparable](m *map[K]string, key K, reason string) {
	if *m == nil {
		*m = make(map[K]string)
	}
	(*m)[key] = reason
}

// withoutPending is the all list of one kind of record: the config's
// records, then the saved ones that are not pending. The merge has already
// dropped the saved record of every key the config declares, so a key is
// pending only for a saved record. Without a pending record it is the list
// a start without pending records always made.
func withoutPending[T any, K comparable](configs, runtime []T, pending map[K]string, key func(T) K) []T {
	if len(pending) == 0 {
		return append(append([]T(nil), configs...), runtime...)
	}
	out := make([]T, 0, len(configs)+len(runtime))
	out = append(out, configs...)
	for _, r := range runtime {
		if _, ok := pending[key(r)]; !ok {
			out = append(out, r)
		}
	}
	return out
}

func warnPendingRuntimeRecords(kind, field string, pending map[string]string, lg *zap.Logger) {
	keys := slices.Sorted(maps.Keys(pending))
	for _, key := range keys {
		lg.Warn(kind+" saved from the API names something this start does not have; it is kept in the state file and left out, pending, until a start has it",
			zap.String(field, key), zap.String("reason", pending[key]))
	}
}

func runtimePeerGroupPendingReason(pg bgp.PeerGroupConfig, kcIndex map[string]auth.TcpAoKeychainSpec, policies map[string]struct{}) string {
	if reason := unknownFamiliesReason(pg.Families); reason != "" {
		return reason
	}
	if reason := keychainPendingReason(pg.Auth, kcIndex); reason != "" {
		return reason
	}
	for _, ref := range []struct {
		dir   string
		names []string
	}{{"import", pg.ImportPolicies}, {"export", pg.ExportPolicies}} {
		for _, name := range ref.names {
			if _, ok := policies[name]; !ok && policies != nil {
				return fmt.Sprintf("%s policy %q is not installed at this start (missing, or pending itself)", ref.dir, name)
			}
		}
	}
	return ""
}

func runtimePeerPendingReason(
	p bgp.PeerConfig,
	pgIndex map[string]bgp.PeerGroupConfig,
	pendingGroups map[string]string,
	kcIndex map[string]auth.TcpAoKeychainSpec,
) string {
	if reason := unknownFamiliesReason(p.Families); reason != "" {
		return reason
	}
	if p.PeerGroup != "" {
		pg, ok := pgIndex[p.PeerGroup]
		if !ok {
			return missingPeerGroupReason(p.PeerGroup, pendingGroups)
		}
		if p.Auth.Mode.Normalized() != auth.AuthModeNone && pg.Auth.Mode.Normalized() != auth.AuthModeNone {
			if err := auth.ValidateMemberGroupAuth(p.Key(), p.Auth, pg.Auth); err != nil {
				return err.Error()
			}
		}
	}
	return keychainPendingReason(p.Auth, kcIndex)
}

func runtimeDynamicNeighborPendingReason(dn bgp.DynamicNeighborConfig, pgIndex map[string]bgp.PeerGroupConfig, pendingGroups map[string]string) string {
	pg, ok := pgIndex[dn.PeerGroup]
	if !ok {
		return missingPeerGroupReason(dn.PeerGroup, pendingGroups)
	}
	if pg.Auth.Mode.Normalized() == auth.AuthModeTCPAO {
		return fmt.Sprintf("peer group %q uses TCP-AO, which a dynamic neighbor range does not support", dn.PeerGroup)
	}
	if !dn.AllowOpenImport && !pg.HasImportProtection() {
		return fmt.Sprintf("%v (peer group %q)", bgp.ErrDynamicNeighborOpenImport, dn.PeerGroup)
	}
	return ""
}

func missingPeerGroupReason(name string, pendingGroups map[string]string) string {
	if _, ok := pendingGroups[name]; ok {
		return fmt.Sprintf("peer group %q is pending", name)
	}
	return fmt.Sprintf("peer group %q is neither in the config nor saved from the API", name)
}

func keychainPendingReason(a auth.PeerAuth, kcIndex map[string]auth.TcpAoKeychainSpec) string {
	if a.Mode.Normalized() != auth.AuthModeTCPAO {
		return ""
	}
	kc, ok := kcIndex[a.TcpAoKeychain]
	if !ok {
		return fmt.Sprintf("tcp-ao keychain %q is neither in the config nor saved from the API", a.TcpAoKeychain)
	}
	if !kc.HasSendID(a.TcpAoSendID) {
		return fmt.Sprintf("tcp-ao keychain %q has no key with send_id %d", kc.Name, a.TcpAoSendID)
	}
	return ""
}

// unknownFamiliesReason names the families of a saved record this run does
// not know, an opaque family that left bgp.global.opaque_families, or
// returns "".
func unknownFamiliesReason(families []bgp.Family) string {
	var unknown []string
	for _, f := range families {
		if !f.Valid() {
			unknown = append(unknown, string(f))
		}
	}
	if len(unknown) == 0 {
		return ""
	}
	return fmt.Sprintf("family %s is not a family of this run (an opaque family needs bgp.global.opaque_families)", strings.Join(unknown, ", "))
}

func preflightBootPeers(plan *bootBGPPeerPlan, prober bootAuthProber, lg *zap.Logger) error {
	kcIndex, needTCPAO, err := preflightBootKeychains(plan.allKeychains)
	if err != nil {
		return err
	}
	pgIndex := make(map[string]bgp.PeerGroupConfig, len(plan.allPeerGroups))
	needMD5 := false
	for _, pg := range plan.allPeerGroups {
		md5Used, aoUsed, err := preflightOnePeerAuth("peer_group "+pg.Name, pg.Auth, kcIndex)
		if err != nil {
			return err
		}
		needMD5 = needMD5 || md5Used
		needTCPAO = needTCPAO || aoUsed
		pgIndex[pg.Name] = pg
	}
	for _, p := range plan.allPeers {
		md5Used, aoUsed, err := preflightBootPeerEntry(p, pgIndex, kcIndex)
		if err != nil {
			return err
		}
		needMD5 = needMD5 || md5Used
		needTCPAO = needTCPAO || aoUsed
	}
	if err := preflightBootDynamicNeighbors(plan.allDynamicNeighbors, pgIndex); err != nil {
		return err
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
	for _, p := range plan.configPeers {
		warnDisabledGroupTransport(p, pgIndex[p.PeerGroup], lg)
	}
	return nil
}

func warnDisabledGroupTransport(p bgp.PeerConfig, pg bgp.PeerGroupConfig, lg *zap.Logger) {
	var keys []string
	var fields []zap.Field
	if p.PassiveSet && !p.Passive && pg.Passive {
		keys = append(keys, "passive")
		fields = append(fields, zap.Bool("group_passive", pg.Passive))
	}
	if p.EbgpMultihopSet && p.EbgpMultihop == 0 && pg.EbgpMultihop != 0 {
		keys = append(keys, "ebgp_multihop")
		fields = append(fields, zap.Uint8("group_ebgp_multihop", pg.EbgpMultihop))
	}
	if len(keys) == 0 {
		return
	}
	fields = append(fields, zap.String("neighbor", p.Key()), zap.String("peer_group", pg.Name))
	lg.Warn("YAML peer now disables settings inherited in earlier versions. To inherit the group values, delete "+strings.Join(keys, " and ")+" from the peer", fields...)
}

func preflightBootPeerEntry(
	p bgp.PeerConfig,
	pgIndex map[string]bgp.PeerGroupConfig,
	kcIndex map[string]auth.TcpAoKeychainSpec,
) (needMD5, needTCPAO bool, err error) {
	if p.PeerGroup != "" {
		pg, ok := pgIndex[p.PeerGroup]
		if !ok {
			return false, false, fmt.Errorf("boot auth preflight peer %s: peer_group %q not found", p.Key(), p.PeerGroup)
		}
		if err := auth.ValidateMemberGroupAuth(p.Key(), p.Auth, pg.Auth); err != nil {
			return false, false, fmt.Errorf("boot auth preflight peer %s: %w", p.Key(), err)
		}
	}
	return preflightOnePeerAuth("peer "+p.Key(), p.Auth, kcIndex)
}

func preflightBootDynamicNeighbors(dns []bgp.DynamicNeighborConfig, pgIndex map[string]bgp.PeerGroupConfig) error {
	for _, dn := range dns {
		pg, ok := pgIndex[dn.PeerGroup]
		if !ok {
			return fmt.Errorf("boot preflight dynamic neighbor %s: peer_group %q not found", dn.Prefix, dn.PeerGroup)
		}
		if pg.Auth.Mode.Normalized() == auth.AuthModeTCPAO {
			return fmt.Errorf("boot preflight dynamic neighbor %s: TCP-AO peer_group %q is not supported", dn.Prefix, dn.PeerGroup)
		}
		if !dn.AllowOpenImport && !pg.HasImportProtection() {
			return fmt.Errorf("boot preflight dynamic neighbor %s: %w (peer_group %q)", dn.Prefix, bgp.ErrDynamicNeighborOpenImport, dn.PeerGroup)
		}
	}
	return nil
}

func preflightBootKeychains(keychains []auth.TcpAoKeychainSpec) (map[string]auth.TcpAoKeychainSpec, bool, error) {
	kcIndex := make(map[string]auth.TcpAoKeychainSpec, len(keychains))
	for _, kc := range keychains {
		if err := kc.Validate(); err != nil {
			return nil, false, fmt.Errorf("boot auth preflight: %w", err)
		}
		for _, k := range kc.Keys {
			sec, err := auth.ResolveTcpAoKey(k.MasterKeyRef)
			if err != nil {
				return nil, false, fmt.Errorf("boot auth preflight keychain %q send_id=%d: %w", kc.Name, k.SendID, err)
			}
			sec.Zero()
		}
		kcIndex[kc.Name] = kc
	}
	return kcIndex, len(keychains) > 0, nil
}

func preflightOnePeerAuth(label string, a auth.PeerAuth, kcIndex map[string]auth.TcpAoKeychainSpec) (needMD5, needTCPAO bool, err error) {
	if err := a.Validate(); err != nil {
		return false, false, fmt.Errorf("boot auth preflight %s: %w", label, err)
	}
	switch a.Mode.Normalized() {
	case auth.AuthModeMD5:
		sec, err := auth.ResolveMD5(a.MD5PasswordRef)
		if err != nil {
			return false, false, fmt.Errorf("boot auth preflight %s: %w", label, err)
		}
		sec.Zero()
		return true, false, nil
	case auth.AuthModeTCPAO:
		kc, ok := kcIndex[a.TcpAoKeychain]
		if !ok {
			return false, false, fmt.Errorf("boot auth preflight %s: tcp-ao keychain %q not found", label, a.TcpAoKeychain)
		}
		if !kc.HasSendID(a.TcpAoSendID) {
			return false, false, fmt.Errorf("boot auth preflight %s: tcp-ao keychain %q has no key with send_id %d", label, kc.Name, a.TcpAoSendID)
		}
		return false, true, nil
	}
	return false, false, nil
}

func applyBootBGPPeersThenListen(
	ctx context.Context,
	session bootPeerSession,
	plan *bootBGPPeerPlan,
	peerSrv *server.BgpPeerServer,
	gr *bgp.GracefulRestart,
	lg *zap.Logger,
) error {
	for _, kc := range plan.allKeychains {
		if err := session.PutTcpAoKeychain(ctx, kc); err != nil {
			return err
		}
	}
	for _, pg := range plan.allPeerGroups {
		if err := session.PutPeerGroup(ctx, pg); err != nil {
			return err
		}
	}
	// An address of heldPeers without a peer (holdPeers) is excluded from the
	// dynamic ranges.
	held := maps.Clone(plan.heldPeers)
	for _, p := range plan.allPeers {
		if len(held) > 0 {
			delete(held, p.Key())
		}
		if err := session.AddBootPeer(ctx, p); err != nil {
			return err
		}
	}
	for addr := range held {
		a := netip.MustParseAddr(addr)
		session.ExcludeDynamicAtBoot(netip.PrefixFrom(a, a.BitLen()), true)
	}
	holdPendingPeers(ctx, session, plan, lg)
	for prefix := range plan.pendingDynamicNeighbors {
		session.ExcludeDynamicAtBoot(netip.MustParsePrefix(prefix), false)
	}
	for _, dn := range plan.allDynamicNeighbors {
		if err := session.AddDynamicNeighbor(ctx, dn); err != nil {
			return err
		}
	}
	if err := session.StartListening(ctx); err != nil {
		return err
	}
	if peerSrv != nil {
		peerSrv.SetGracefulRestart(gr)
		peerSrv.SeedBootState(plan.configPeers, plan.runtimePeers, plan.configKeychains, plan.runtimeKeychains)
		peerSrv.SeedPeerGroupBootState(plan.configPeerGroups, plan.runtimePeerGroups, plan.configDynamicNeighbors, plan.runtimeDynamicNeighbors)
		peerSrv.SeedPendingBootState(plan.pendingPeers, plan.pendingPeerGroups, plan.pendingDynamicNeighbors, plan.heldPeers)
	}
	return nil
}

// holdPendingPeers gives the speaker each pending saved peer as a neighbor
// that is administratively down and has nothing else of the record (no peer
// group, auth or families): the speaker closes every connection from its
// address and never admits the address through a dynamic neighbor range, so
// the record lets through no more than the peer it describes would. A peer
// group that is gone cannot be written, so the record itself is not added.
// Deleting the record deletes the neighbor. If a numbered hold fails,
// exclude its address from dynamic ranges before opening the listener.
func holdPendingPeers(ctx context.Context, session bootPeerSession, plan *bootBGPPeerPlan, lg *zap.Logger) {
	if len(plan.pendingPeers) == 0 {
		return
	}
	for _, p := range plan.runtimePeers {
		if _, ok := plan.pendingPeers[p.Key()]; !ok {
			continue
		}
		if err := session.AddBootPeer(ctx, pendingPeerHold(p)); err != nil {
			if addr, parseErr := netip.ParseAddr(p.Key()); parseErr == nil {
				session.ExcludeDynamicAtBoot(netip.PrefixFrom(addr, addr.BitLen()), true)
			}
			lg.Warn("could not install an administratively down neighbor for a pending BGP peer; excluding its address from dynamic ranges",
				zap.String("neighbor", p.Key()), zap.Error(err))
		}
	}
}

// pendingPeerHold is the neighbor holdPendingPeers adds for pending peer p.
func pendingPeerHold(p bgp.PeerConfig) bgp.PeerConfig {
	return bgp.PeerConfig{
		Neighbor:          p.Neighbor,
		NeighborInterface: p.NeighborInterface,
		PeerASN:           p.PeerASN,
		Description:       p.Description,
		Passive:           true,
		AdminDown:         true,
	}
}

func buildBootGR(cfg *config.Config, restarted bool) *bgp.GracefulRestart {
	g := cfg.Setting.GracefulRestart
	if !g.Enabled {
		return nil
	}
	fams := gracefulRestartFamilies(cfg)
	gr := &bgp.GracefulRestart{
		RestartTimeSec: g.RestartTimeSec,
		Families:       fams,
		Restarting:     restarted,
	}
	if g.LongLived.Enabled {
		gr.LongLivedEnabled = true
		gr.LongLivedRestartTimeSec = g.LongLived.RestartTimeSec
		gr.LongLivedFamilies = longLivedGRFamilies(cfg, fams)
	}
	return gr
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
	cfgKeys := make(map[string]struct{}, len(cfgPeers))
	for _, p := range cfgPeers {
		cfgKeys[p.Key()] = struct{}{}
	}
	out := make([]bgp.PeerConfig, 0, len(saved))
	kept := make([]netresource.ManagedBgpPeer, 0, len(saved))
	pruned := false
	for i, rec := range saved {
		key := managedPeerKey(rec)
		if _, owned := cfgKeys[key]; owned {
			lg.Warn("BGP peer is declared in config; pruning saved runtime entry", zap.String("neighbor", key))
			pruned = true
			continue
		}
		pc, err := managedToPeerConfig(rec, gr)
		if err != nil {
			return nil, nil, false, fmt.Errorf("runtime_bgp_peers[%d] (%q): %w", i, key, err)
		}
		if pc.NeighborInterface == "" {
			rec.Neighbor = pc.Neighbor
		} else {
			rec.Neighbor = ""
			rec.NeighborInterface = pc.NeighborInterface
		}
		out = append(out, pc)
		kept = append(kept, rec)
	}
	return out, kept, pruned, nil
}

func managedPeerKey(rec netresource.ManagedBgpPeer) string {
	if iface := strings.TrimSpace(rec.NeighborInterface); iface != "" {
		return iface
	}
	return canonicalBootAddr(rec.Neighbor)
}

func configPeerGroupSpecs(in []config.BGPPeerGroupConfig, gr *bgp.GracefulRestart, lg *zap.Logger) ([]bgp.PeerGroupConfig, error) {
	out := make([]bgp.PeerGroupConfig, 0, len(in))
	for i, pg := range in {
		families, err := parseBootFamilies(pg.Families)
		if err != nil {
			return nil, fmt.Errorf("bgp.peer_groups[%d] (%s): %w", i, pg.Name, err)
		}
		peerAuth, err := configPeerAuth(pg.Auth, lg, zap.String("peer_group", pg.Name))
		if err != nil {
			return nil, fmt.Errorf("bgp.peer_groups[%d] (%s) auth: %w", i, pg.Name, err)
		}
		norm, err := (bgp.PeerGroupConfig{
			Name:                pg.Name,
			PeerASN:             pg.PeerASN,
			Description:         pg.Description,
			LocalAddress:        pg.LocalAddress,
			HoldTimeSec:         pg.HoldTimeSec,
			KeepaliveSec:        pg.KeepaliveSec,
			ConnectRetrySec:     pg.ConnectRetrySec,
			Families:            families,
			EbgpMultihop:        uint8(pg.EbgpMultihop),
			AddPathsReceive:     pg.AddPathsReceive,
			Passive:             pg.Passive,
			GracefulRestart:     gr.Clone(),
			Auth:                peerAuth,
			Bfd:                 configPeerBfd(pg.Bfd),
			ImportPolicies:      pg.ImportPolicies,
			ExportPolicies:      pg.ExportPolicies,
			DefaultImportAction: bgp.RouteDisposition(pg.DefaultImportAction),
			DefaultExportAction: bgp.RouteDisposition(pg.DefaultExportAction),
		}).Normalize()
		if err != nil {
			return nil, fmt.Errorf("bgp.peer_groups[%d]: %w", i, err)
		}
		out = append(out, norm)
	}
	return out, nil
}

func configDynamicNeighborSpecs(in []config.BGPDynamicNeighborConfig) ([]bgp.DynamicNeighborConfig, error) {
	out := make([]bgp.DynamicNeighborConfig, 0, len(in))
	for i, dn := range in {
		norm, err := (bgp.DynamicNeighborConfig{
			Prefix:          dn.Prefix,
			PeerGroup:       dn.PeerGroup,
			MaxDynamicPeers: dn.MaxDynamicPeers,
			AllowOpenImport: dn.AllowOpenImport,
		}).Normalize()
		if err != nil {
			return nil, fmt.Errorf("bgp.dynamic_neighbors[%d]: %w", i, err)
		}
		out = append(out, norm)
	}
	return out, nil
}

func mergeRuntimePeerGroups(saved []netresource.ManagedBgpPeerGroup, cfgPGs []bgp.PeerGroupConfig, gr *bgp.GracefulRestart, lg *zap.Logger) ([]bgp.PeerGroupConfig, []netresource.ManagedBgpPeerGroup, bool, error) {
	cfgNames := make(map[string]struct{}, len(cfgPGs))
	for _, pg := range cfgPGs {
		cfgNames[pg.Name] = struct{}{}
	}
	out := make([]bgp.PeerGroupConfig, 0, len(saved))
	kept := make([]netresource.ManagedBgpPeerGroup, 0, len(saved))
	pruned := false
	for i, rec := range saved {
		if _, owned := cfgNames[rec.Name]; owned {
			lg.Warn("BGP peer group is declared in config; pruning saved runtime entry", zap.String("peer_group", rec.Name))
			pruned = true
			continue
		}
		pg, err := managedToPeerGroupConfig(rec, gr)
		if err != nil {
			return nil, nil, false, fmt.Errorf("runtime_bgp_peer_groups[%d] (%q): %w", i, rec.Name, err)
		}
		out = append(out, pg)
		kept = append(kept, rec)
	}
	return out, kept, pruned, nil
}

func mergeRuntimeDynamicNeighbors(saved []netresource.ManagedBgpDynamicNeighbor, cfgDNs []bgp.DynamicNeighborConfig, lg *zap.Logger) ([]bgp.DynamicNeighborConfig, []netresource.ManagedBgpDynamicNeighbor, bool, error) {
	cfgPrefixes := make(map[string]struct{}, len(cfgDNs))
	for _, dn := range cfgDNs {
		cfgPrefixes[dn.Prefix] = struct{}{}
	}
	out := make([]bgp.DynamicNeighborConfig, 0, len(saved))
	kept := make([]netresource.ManagedBgpDynamicNeighbor, 0, len(saved))
	pruned := false
	for i, rec := range saved {
		norm, err := (bgp.DynamicNeighborConfig{
			Prefix:          rec.Prefix,
			PeerGroup:       rec.PeerGroup,
			MaxDynamicPeers: rec.MaxDynamicPeers,
			AllowOpenImport: rec.AllowOpenImport,
		}).Normalize()
		if err != nil {
			return nil, nil, false, fmt.Errorf("runtime_bgp_dynamic_neighbors[%d] (%q): %w", i, rec.Prefix, err)
		}
		if _, owned := cfgPrefixes[norm.Prefix]; owned {
			lg.Warn("BGP dynamic neighbor is declared in config; pruning saved runtime entry", zap.String("prefix", norm.Prefix))
			pruned = true
			continue
		}
		rec.Prefix = norm.Prefix
		out = append(out, norm)
		kept = append(kept, rec)
	}
	return out, kept, pruned, nil
}

// managedToPeerGroupConfig converts a saved peer group. A family this run
// does not know is kept as saved and not checked, so the group can wait as
// pending (pendRuntimeRecords); the rest is normalized and checked.
func managedToPeerGroupConfig(rec netresource.ManagedBgpPeerGroup, gr *bgp.GracefulRestart) (bgp.PeerGroupConfig, error) {
	families := recordFamilies(rec.Families)
	peerAuth, err := managedPeerAuthToSpec(rec.Auth)
	if err != nil {
		return bgp.PeerGroupConfig{}, err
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
	norm, err := (bgp.PeerGroupConfig{
		Name:                rec.Name,
		PeerASN:             rec.PeerASN,
		Description:         rec.Description,
		LocalAddress:        rec.LocalAddress,
		HoldTimeSec:         rec.HoldTimeSec,
		KeepaliveSec:        rec.KeepaliveSec,
		ConnectRetrySec:     rec.ConnectRetrySec,
		Families:            slices.DeleteFunc(slices.Clone(families), func(f bgp.Family) bool { return !f.Valid() }),
		EbgpMultihop:        rec.EbgpMultihop,
		AddPathsReceive:     rec.AddPathsReceive,
		Passive:             rec.Passive,
		GracefulRestart:     gr.Clone(),
		Auth:                peerAuth,
		Bfd:                 bfdCfg,
		ImportPolicies:      rec.ImportPolicies,
		ExportPolicies:      rec.ExportPolicies,
		DefaultImportAction: bgp.RouteDisposition(rec.DefaultImportAction),
		DefaultExportAction: bgp.RouteDisposition(rec.DefaultExportAction),
	}).Normalize()
	if err != nil {
		return bgp.PeerGroupConfig{}, err
	}
	norm.Families = families
	return norm, nil
}

// recordFamilies converts the families of a saved record without checking
// them: one this run does not know stays as saved (unknownFamiliesReason).
func recordFamilies(in []string) []bgp.Family {
	out := make([]bgp.Family, 0, len(in))
	for _, f := range in {
		out = append(out, bgp.Family(f))
	}
	return out
}

func parseBootFamilies(in []string) ([]bgp.Family, error) {
	out := make([]bgp.Family, 0, len(in))
	for _, f := range in {
		fam, err := bgp.ParseFamily(f)
		if err != nil {
			return nil, err
		}
		out = append(out, fam)
	}
	return out, nil
}

func managedPeerAuthToSpec(in *netresource.ManagedBgpPeerAuth) (auth.PeerAuth, error) {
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
		TcpAoKeychain:  in.TcpAoKeychain,
		TcpAoSendID:    in.TcpAoSendID,
	}
	if err := pa.Validate(); err != nil {
		return auth.PeerAuth{}, err
	}
	return pa, nil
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
	rawNeighbor := strings.TrimSpace(rec.Neighbor)
	iface := strings.TrimSpace(rec.NeighborInterface)
	if (rawNeighbor == "") == (iface == "") {
		return bgp.PeerConfig{}, fmt.Errorf("exactly one of neighbor or neighbor_interface must be set")
	}
	var neighbor string
	if rawNeighbor != "" {
		addr, err := netip.ParseAddr(rawNeighbor)
		if err != nil {
			return bgp.PeerConfig{}, fmt.Errorf("invalid neighbor: %w", err)
		}
		addr = addr.Unmap()
		if addr.IsUnspecified() || addr.IsMulticast() {
			return bgp.PeerConfig{}, fmt.Errorf("invalid neighbor %q: must be a unicast IP", rec.Neighbor)
		}
		neighbor = addr.String()
	} else if err := bgp.ValidateInterfaceName(iface); err != nil {
		return bgp.PeerConfig{}, err
	}
	// A family this run does not know leaves the peer pending
	// (pendRuntimeRecords).
	families := recordFamilies(rec.Families)
	peerAuth, err := managedPeerAuthToSpec(rec.Auth)
	if err != nil {
		return bgp.PeerConfig{}, err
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
	// A legacy member with its own families used only its own ADD-PATH value.
	addPathsSet := rec.PeerGroup != "" && len(families) != 0
	if rec.AddPathsSet != nil {
		addPathsSet = *rec.AddPathsSet
	}
	return bgp.PeerConfig{
		Neighbor:          neighbor,
		NeighborInterface: iface,
		PeerGroup:         strings.TrimSpace(rec.PeerGroup),
		PeerASN:           rec.PeerASN,
		Description:       rec.Description,
		LocalAddress:      rec.LocalAddress,
		RemotePort:        rec.RemotePort,
		HoldTimeSec:       rec.HoldTimeSec,
		KeepaliveSec:      rec.KeepaliveSec,
		ConnectRetrySec:   rec.ConnectRetrySec,
		Families:          families,
		Passive:           rec.Passive,
		PassiveSet:        rec.PassiveSet,
		EbgpMultihopSet:   rec.EbgpMultihopSet,
		AddPathsSet:       addPathsSet,
		AddPathsReceive:   rec.AddPathsReceive,
		EbgpMultihop:      rec.EbgpMultihop,
		AdminDown:         rec.AdminDown,
		GracefulRestart:   gr,
		Auth:              peerAuth,
		Bfd:               bfdCfg,
	}, nil
}

func configPeerAuth(in *config.BGPPeerAuthConfig, lg *zap.Logger, owner zap.Field) (auth.PeerAuth, error) {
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
	}
	// YAML bounds the ID only for TCP-AO. Log the original value before
	// narrowing so an ignored 256 does not silently become 0.
	if mode == auth.AuthModeTCPAO {
		pa.TcpAoSendID = uint8(in.TcpAoSendID)
	} else if in.TcpAoSendID != 0 {
		lg.Warn("ignoring tcp_ao_send_id because only TCP-AO uses it",
			owner, zap.String("auth_mode", string(mode)), zap.Uint32("tcp_ao_send_id", in.TcpAoSendID))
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
