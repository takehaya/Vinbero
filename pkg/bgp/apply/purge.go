package apply

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/takehaya/vinbero/pkg/bpf"
	"go.uber.org/zap"
)

// HeadendPurgeOps is what PurgeBuiltinHeadends reads and removes: the
// headend maps and the MUP uplink (F-TEID) maps. *bpf.MapOperations
// satisfies it.
type HeadendPurgeOps interface {
	ListHeadendV4OwnerIDs() (map[bpf.HeadendID]bpf.OwnerTag, error)
	ListHeadendV6OwnerIDs() (map[bpf.HeadendID]bpf.OwnerTag, error)
	DeleteHeadendV4In(vrfID uint32, triggerPrefix string, requester bpf.OwnerTag) error
	DeleteHeadendV6In(vrfID uint32, triggerPrefix string, requester bpf.OwnerTag) error
	mupOwnerInventory
	DeleteMupUplinkV4Owned(instance uint32, endpoint string, teid uint32, teidPrefixBits uint8, owner bpf.OwnerTag) error
	DeleteMupUplinkV6Owned(instance uint32, endpoint string, teid uint32, teidPrefixBits uint8, owner bpf.OwnerTag) error
}

// IsBuiltinRouteOwner reports whether owner is one of the per-route headend
// owners the applier of localASN writes: the VPN trigger owner or a MUP
// downlink owner. The MUP gate owners are not: gates are shared with plugins
// and recovered on their own.
func IsBuiltinRouteOwner(localASN uint32, owner bpf.OwnerTag) bool {
	return owner == bpf.OwnerBGPVPN(localASN, "") ||
		strings.HasPrefix(string(owner), string(bpf.OwnerBGPMUP(localASN, "")))
}

// PurgeBuiltinHeadends removes, in every VRF, the headend entries and owner
// records the BGP applier of localASN wrote for received routes (see
// IsBuiltinRouteOwner), and its MUP uplink (F-TEID) entries of every
// instance. It runs at boot before the data plane is attached: with pinned
// maps an entry a previous run wrote may belong to a VRF the route no
// longer imports into (a binding changed while the daemon was down, or the
// previous run placed every route in the global VRF), and nothing else
// would remove it before the route is received again. Routes are rebuilt
// from BGP. Entries of operators and plugins, and the MUP gates (shared
// with plugins; a gate with no uplink behind it forwards nothing), are left
// alone. It returns how many entries it removed, and every failure.
func PurgeBuiltinHeadends(ops HeadendPurgeOps, localASN uint32) (int, error) {
	return purgeBuiltinHeadendsWhere(ops, localASN, func(owner bpf.OwnerTag) bool {
		return IsBuiltinRouteOwner(localASN, owner)
	})
}

// PurgeBuiltinMUPHeadends is PurgeBuiltinHeadends for a graceful restart
// (WithGracefulRestart): it removes the MUP downlink entries and the MUP
// uplink entries, and leaves the VPN triggers, which the applier keeps until
// BGP has delivered their routes again (Applier.SweepRetained). MUP is not
// one of the GracefulRestartFamilies.
func PurgeBuiltinMUPHeadends(ops HeadendPurgeOps, localASN uint32) (int, error) {
	mup := string(bpf.OwnerBGPMUP(localASN, ""))
	return purgeBuiltinHeadendsWhere(ops, localASN, func(owner bpf.OwnerTag) bool {
		return strings.HasPrefix(string(owner), mup)
	})
}

// purgeBuiltinHeadendsWhere removes the MUP uplink entries of localASN and
// the headend entries whose owner match selects.
func purgeBuiltinHeadendsWhere(ops HeadendPurgeOps, localASN uint32, match func(bpf.OwnerTag) bool) (int, error) {
	removed, err := purgeBuiltinMUPUplinks(ops, localASN)
	errs := []error{err}
	for _, f := range []struct {
		name string
		list func() (map[bpf.HeadendID]bpf.OwnerTag, error)
		del  func(uint32, string, bpf.OwnerTag) error
	}{
		{"headend_v4", ops.ListHeadendV4OwnerIDs, ops.DeleteHeadendV4In},
		{"headend_v6", ops.ListHeadendV6OwnerIDs, ops.DeleteHeadendV6In},
	} {
		owners, err := f.list()
		if err != nil {
			errs = append(errs, fmt.Errorf("list %s owners: %w", f.name, err))
			continue
		}
		for id, owner := range owners {
			if !match(owner) {
				continue
			}
			if err := f.del(id.VRF, id.Prefix, owner); err != nil {
				errs = append(errs, fmt.Errorf("remove %s %s: %w", f.name, id, err))
				continue
			}
			removed++
		}
	}
	return removed, errors.Join(errs...)
}

// EVPNPurgeOps is what PurgeBuiltinEVPN reads and removes: the FDB, the
// bridge-domain peers and the ECMP groups. *bpf.MapOperations satisfies it.
type EVPNPurgeOps interface {
	fdbBdOps
	ecmpOps
}

// PurgeBuiltinEVPN removes, before the data plane is attached, the EVPN
// state the BGP applier of localASN wrote in an earlier run and pinned maps
// kept: its FDB entries (remote MACs) and bridge-domain peers (RT2 and RT3),
// the FDB pointers and synthetic peers in the Ethernet Segment peer range,
// which only the applier allocates, and its segment ECMP groups. FDB entries
// go before the peers they point at, and the groups only once both are gone.
// Entries other owners wrote (the operator's, a plugin's, another ASN's)
// stay. Routes are rebuilt from BGP. It returns how many entries it removed;
// on any failure (each is logged) it returns an error, and the start stops:
// a stale MAC would forward to a peer index another remote PE may get.
func PurgeBuiltinEVPN(ops EVPNPurgeOps, localASN uint32, logger *zap.Logger) (int, error) {
	a := &Applier{fdbBd: ops, ecmp: ops, localASN: localASN, evpn: newEVPNTable(), logger: logger.Named("bgp.apply")}
	n, ok := a.sweepEVPNState()
	if !ok {
		return n, errors.New("the EVPN entries an earlier run's BGP applier wrote could not all be removed (each failure is logged above)")
	}
	return n, nil
}

// PurgeOps is what the purges of a whole applier read and remove: the
// maps of HeadendPurgeOps and EVPNPurgeOps. *bpf.MapOperations satisfies it.
type PurgeOps interface {
	HeadendPurgeOps
	EVPNPurgeOps
}

// builtinOwnerASN returns the ASN of a BGP applier's owner tag
// ("bgp:<version>:asn=<asn>:..."), and false for any other owner.
func builtinOwnerASN(owner bpf.OwnerTag) (uint32, bool) {
	rest, ok := strings.CutPrefix(string(owner), "bgp:"+bpf.OwnerTagVersion+":asn=")
	if !ok {
		return 0, false
	}
	digits, _, ok := strings.Cut(rest, ":")
	if !ok {
		return 0, false
	}
	asn, err := strconv.ParseUint(digits, 10, 32)
	if err != nil {
		return 0, false
	}
	return uint32(asn), true
}

// BuiltinOwnerASNs returns, in ascending order, the ASN of every BGP applier
// whose owner the owner tables of the headend, MUP uplink, FDB, bridge
// domain peer and ECMP group maps still record. With pinned maps these
// include the ASN an earlier run was configured with. It returns every
// table it could not read.
func BuiltinOwnerASNs(ops PurgeOps) ([]uint32, error) {
	found := map[uint32]bool{}
	var errs []error
	note := func(owner bpf.OwnerTag) {
		if asn, ok := builtinOwnerASN(owner); ok {
			found[asn] = true
		}
	}
	collect := func(name string, list func() ([]bpf.OwnerTag, error)) {
		owners, err := list()
		if err != nil {
			errs = append(errs, fmt.Errorf("list %s owners: %w", name, err))
		}
		for _, o := range owners {
			note(o)
		}
	}
	collect("headend_v4", func() ([]bpf.OwnerTag, error) { return ownerValues(ops.ListHeadendV4OwnerIDs()) })
	collect("headend_v6", func() ([]bpf.OwnerTag, error) { return ownerValues(ops.ListHeadendV6OwnerIDs()) })
	collect("mup_uplink_v4", func() ([]bpf.OwnerTag, error) { return ownerValues(ops.ListMupUplinkV4Owners()) })
	collect("mup_uplink_v6", func() ([]bpf.OwnerTag, error) { return ownerValues(ops.ListMupUplinkV6Owners()) })
	collect("fdb", func() ([]bpf.OwnerTag, error) { return ownerValues(ops.ListFdbOwners()) })
	collect("bd_peer", func() ([]bpf.OwnerTag, error) { return ownerValues(ops.ListBdPeerOwners()) })
	collect("ecmp_group", func() ([]bpf.OwnerTag, error) { return ownerValues(ops.ListEcmpGroupOwners()) })
	asns := make([]uint32, 0, len(found))
	for asn := range found {
		asns = append(asns, asn)
	}
	slices.Sort(asns)
	return asns, errors.Join(errs...)
}

// ownerValues returns the owners of an owner table, and its error.
func ownerValues[K comparable](owners map[K]bpf.OwnerTag, err error) ([]bpf.OwnerTag, error) {
	out := make([]bpf.OwnerTag, 0, len(owners))
	for _, o := range owners {
		out = append(out, o)
	}
	return out, err
}

// PurgeBuiltinASN removes everything the BGP applier of asn wrote, for an
// applier this process does not run: the headend entries and MUP uplinks of
// PurgeBuiltinHeadends, then, once those are gone, its VPN ECMP groups, then
// the EVPN state of PurgeBuiltinEVPN. An applier sweeps only the entries of
// its own ASN, so with pinned maps the entries of the ASN an earlier run was
// configured with would otherwise stay: they keep forwarding, and refuse the
// writes and removals of the applier now running for the same prefix, MAC
// or peer (bpf.ErrEntryOwnerMismatch). The MUP gates stay (see
// IsBuiltinRouteOwner); the shared gate takes over a BGP applier's gate of
// any ASN when written. It returns how many entries it removed; on any
// failure it returns an error, and the start stops.
func PurgeBuiltinASN(ops PurgeOps, asn uint32, logger *zap.Logger) (int, error) {
	removed, err := PurgeBuiltinHeadends(ops, asn)
	if err != nil {
		return removed, fmt.Errorf("remove the headend entries of the BGP applier of AS %d: %w", asn, err)
	}
	n, err := purgeVPNGroups(ops, asn)
	removed += n
	if err != nil {
		return removed, fmt.Errorf("remove the VPN ECMP groups of the BGP applier of AS %d: %w", asn, err)
	}
	n, err = PurgeBuiltinEVPN(ops, asn, logger)
	removed += n
	if err != nil {
		return removed, fmt.Errorf("remove the EVPN entries of the BGP applier of AS %d: %w", asn, err)
	}
	return removed, nil
}

// purgeVPNGroups removes the ECMP groups the applier of asn holds for VPN
// prefixes (bpf.OwnerBGPVPNGroup). Call it once the triggers naming them
// are gone.
func purgeVPNGroups(ops ecmpOps, asn uint32) (int, error) {
	owners, err := ops.ListEcmpGroupOwners()
	if err != nil {
		return 0, fmt.Errorf("list ecmp group owners: %w", err)
	}
	owner := bpf.OwnerBGPVPNGroup(asn)
	removed := 0
	var errs []error
	for id, o := range owners {
		if o != owner {
			continue
		}
		if err := ops.DeleteEcmpGroup(id, owner); err != nil {
			errs = append(errs, fmt.Errorf("remove ecmp group %d: %w", id, err))
			continue
		}
		removed++
	}
	return removed, errors.Join(errs...)
}

// PurgeDanglingLearnedFDB removes the remote MACs the data plane learned
// that point at a peer index no peer holds (see sweepDanglingLearnedFDB),
// for a start with no applier, which PurgeBuiltinEVPN would otherwise run
// on every start: a purge that removed an earlier run's peers and then
// failed leaves no owner behind to say that a sweep is still owed. It
// returns how many it removed; on any failure (each is logged) it returns
// an error, and the start stops.
func PurgeDanglingLearnedFDB(ops fdbBdOps, logger *zap.Logger) (int, error) {
	a := &Applier{fdbBd: ops, logger: logger.Named("bgp.apply")}
	n, ok := a.sweepDanglingLearnedFDB()
	if !ok {
		return n, errors.New("the learned MACs that point at a removed peer could not all be removed (each failure is logged above)")
	}
	return n, nil
}

// purgeBuiltinMUPUplinks removes the MUP uplink entries the applier of
// localASN owns, in every instance.
func purgeBuiltinMUPUplinks(ops HeadendPurgeOps, localASN uint32) (int, error) {
	prefix := string(bpf.OwnerBGPMUP(localASN, ""))
	removed := 0
	var errs []error
	v4, err := ops.ListMupUplinkV4Owners()
	if err != nil {
		errs = append(errs, fmt.Errorf("list mup_uplink_v4 owners: %w", err))
	}
	for k, o := range v4 {
		if !strings.HasPrefix(string(o), prefix) {
			continue
		}
		ep := netip.AddrFrom4(k.Endpoint)
		if err := ops.DeleteMupUplinkV4Owned(binary.BigEndian.Uint32(k.Instance[:]), ep.String(), binary.BigEndian.Uint32(k.Teid[:]), uint8(k.Prefixlen-64), o); err != nil {
			errs = append(errs, fmt.Errorf("remove mup_uplink_v4 %s: %w", ep, err))
			continue
		}
		removed++
	}
	v6, err := ops.ListMupUplinkV6Owners()
	if err != nil {
		errs = append(errs, fmt.Errorf("list mup_uplink_v6 owners: %w", err))
	}
	for k, o := range v6 {
		if !strings.HasPrefix(string(o), prefix) {
			continue
		}
		ep := netip.AddrFrom16(k.Endpoint)
		if err := ops.DeleteMupUplinkV6Owned(binary.BigEndian.Uint32(k.Instance[:]), ep.String(), binary.BigEndian.Uint32(k.Teid[:]), uint8(k.Prefixlen-160), o); err != nil {
			errs = append(errs, fmt.Errorf("remove mup_uplink_v6 %s: %w", ep, err))
			continue
		}
		removed++
	}
	return removed, errors.Join(errs...)
}
