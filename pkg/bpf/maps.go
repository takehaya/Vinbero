package bpf

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"math"
	"math/bits"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/gaissmai/bart"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"

	vinberov1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/evpn"
	"github.com/takehaya/vinbero/pkg/sidhold"
)

const (
	MaxSegments            = 10
	IPv4AddrLen            = 4
	IPv6AddrLen            = 16
	EcmpMaxPaths           = 8 // Must match ECMP_MAX_PATHS in xdp_prog.h
	PluginGroupBase uint32 = 0x40000000
	PluginGroupEnd  uint32 = 0x80000000
	EcmpGroupNone          = 0 // headend_entry.group_id sentinel (ECMP_GROUP_NONE)
)

// The bd_peer index layout of one bridge domain. It must match MAX_BUM_NEXTHOPS
// and the BD_PEER_* definitions in src/core/xdp_prog.h.
//
//   - [0, MaxBumNexthops): flood slots, for RT3 (End.DT2M) peers and the
//     operator's and plugins' flood peers: the targets of the BUM loops.
//   - [EsPeerIndexBase, +MaxEsPeersPerBd): the synthetic Ethernet Segment
//     peers of EVPN aliasing, which only the BGP applier allocates. An FDB
//     entry pointing here is a control-plane pointer MAC learning leaves
//     alone.
//   - [UnicastPeerIndexBase, +MaxUnicastPeersPerBd): known-unicast peers,
//     RT2 (End.DT2U) and plugin unicast-only peers (HeadendFlagFloodExclude set). They
//     are never flooded to and do not take a flood slot.
const (
	MaxBumNexthops       = 32
	EsPeerIndexBase      = 32
	MaxEsPeersPerBd      = 32
	UnicastPeerIndexBase = EsPeerIndexBase + MaxEsPeersPerBd
	MaxUnicastPeersPerBd = 64

	// bdPeerIndexInvalid is BD_PEER_INDEX_INVALID, the reverse lookup's
	// "no peer" answer: no range may reach it.
	bdPeerIndexInvalid = 0xFFFF
)

// Compile-time checks of the layout: a negative array length does not build.
var (
	_ [EsPeerIndexBase - MaxBumNexthops]struct{}
	// The flood slot sets (bum_slots_map, bd_flood_slots_map) are 32 bits.
	_ [32 - MaxBumNexthops]struct{}
	_ [bdPeerIndexInvalid - (UnicastPeerIndexBase + MaxUnicastPeersPerBd)]struct{}
)

// BdPeerRange is one range of bd_peer indices of a bridge domain.
type BdPeerRange struct {
	Name  string
	Base  uint16
	Count uint16
}

// End is the first index after the range.
func (r BdPeerRange) End() uint16 { return r.Base + r.Count }

// Contains reports whether index is in the range.
func (r BdPeerRange) Contains(index uint16) bool {
	return index >= r.Base && index < r.End()
}

func (r BdPeerRange) String() string {
	return fmt.Sprintf("%s [%d, %d)", r.Name, r.Base, r.End())
}

var (
	// FloodPeerRange holds the flood slots.
	FloodPeerRange = BdPeerRange{Name: "flood", Base: 0, Count: MaxBumNexthops}
	// EsPeerRange holds the synthetic Ethernet Segment peers.
	EsPeerRange = BdPeerRange{Name: "Ethernet Segment", Base: EsPeerIndexBase, Count: MaxEsPeersPerBd}
	// UnicastPeerRange holds the known-unicast peers.
	UnicastPeerRange = BdPeerRange{Name: "unicast", Base: UnicastPeerIndexBase, Count: MaxUnicastPeersPerBd}
	// LegacyEsPeerRange is where the Ethernet Segment peers were placed
	// when the flood slots and the RT2 peers shared [0, 8). Pinned maps of
	// such a run can still hold them; the EVPN startup sweep removes them,
	// and the part inside the flood range only where the entry is one (an
	// ECMP group, IsLegacyEsPeer).
	LegacyEsPeerRange = BdPeerRange{Name: "Ethernet Segment of the earlier layout", Base: 8, Count: 32}
)

// PeerRangeFor is the range a new peer is allocated from: the unicast range
// for an entry that is never flooded to (HeadendFlagFloodExclude), the flood slots
// otherwise.
func PeerRangeFor(entry *HeadendEntry) BdPeerRange {
	if entry != nil && entry.Flags&HeadendFlagFloodExclude != 0 {
		return UnicastPeerRange
	}
	return FloodPeerRange
}

// ErrBdPeerRangeFull is returned when a bridge domain has no free index left
// in the range a new peer needs.
var ErrBdPeerRangeFull = errors.New("no free bd_peer index")

// Type aliases for BPF generated types
type (
	LpmKeyV6         = BpfLpmKeyV6
	HeadendV4Key     = BpfHeadendV4Key
	HeadendV6Key     = BpfHeadendV6Key
	HeadendL2Key     = BpfHeadendL2Key
	SidFunctionEntry = BpfSidFunctionEntry
	SidAuxEntry      = BpfSidAuxEntry
	HeadendEntry     = BpfHeadendEntry
	FdbKey           = BpfFdbKey
	FdbEntry         = BpfFdbEntry
	BdPeerKey        = BpfBdPeerKey
	BdPeerL2ExtVal   = BpfBdPeerL2ExtVal
	BdPeerReverseKey = BpfBdPeerReverseKey
	BdPeerReverseVal = BpfBdPeerReverseVal
	Dx2vKey          = BpfDx2vKey
	Dx2vEntry        = BpfDx2vEntry
	EsiKey           = BpfEsiKey
	EsiEntry         = BpfEsiEntry
	MupUplinkV4Key   = BpfMupUplinkV4Key
	MupUplinkV6Key   = BpfMupUplinkV6Key
	IngressACKey     = BpfIngressAcKey
	IngressPolicy    = BpfIngressPolicy
	IrbPolicy        = BpfIrbPolicy
	BdIrbGwKey       = BpfBdIrbGwKey
	BdIrbGwVal       = BpfBdIrbGwVal
	SviToBdVal       = BpfSviToBdVal
	EcmpGroupInfo    = BpfEcmpGroupInfo
	EcmpPathKey      = BpfEcmpPathKey

	ServiceIngressKey   = BpfServiceIngressKey
	ServiceIngressEntry = BpfServiceIngressEntry
	AdCacheVal          = BpfAdCacheVal
)

// Service-programming return-path slot indices in service_return_progs and
// inner-type capability bits. Must match SVC_RET_* / SVC_INNER_* in
// src/core/xdp_prog.h.
const (
	SvcRetAS             = 0
	SvcRetAD             = 1
	SvcRetAM             = 2
	ServiceReturnProgMax = 8

	SvcInnerIPv4     = 1 << 0
	SvcInnerIPv6     = 1 << 1
	SvcInnerEthernet = 1 << 2

	// sid_aux_entry.service.flags bits (SVC_AUX_F_* in src/core/xdp_prog.h)
	SvcAuxFStaticMac = 1 << 0
)

// MupArgsOffsetNone is the headend_entry.args_offset sentinel meaning "do not
// patch Args.Mob.Session" on the F-TEID uplink path (mirrors
// MUP_ARGS_OFFSET_NONE in src/core/xdp_prog.h). A plain direct (End.DT4) SID
// uses it so the TEID stays a lookup key only; a real offset (0..7) re-enables
// Args.Mob.Session patching for the End.M.GTP4.E-to-UPF variant.
const MupArgsOffsetNone uint8 = 0xFF

// ESILen is the fixed length of RFC 7432 Ethernet Segment Identifier.
const ESILen = 10

// MapOperator interface for testability
type MapOperator interface {
	Put(key, value any) error
	Delete(key any) error
	Lookup(key, valueOut any) error
	Iterate() *ebpf.MapIterator
}

// MapOperations provides operations for BPF maps
type MapOperations struct {
	// Only this writer mutates the policy trie. Its final physical slot
	// stays empty for gap-free replacement on older kernels (lpm_full.go).
	policyMu       sync.Mutex
	policyCount    int
	policyCountErr error

	// Keep the owner check, path and group changes, and owner cleanup
	// together. A concurrent delete must not release a fresh reservation.
	ecmpLifecycle sync.Mutex

	objs *BpfObjects
	// encapHook receives the outer destinations of every write that can
	// add an encapsulation (SetEncapChangeHook); nil disables it.
	encapHook atomic.Pointer[func([]netip.Addr)]
	auxAlloc  *indexAllocator
	// Per-entry owner tracking for the main LPM maps. Paired HASH maps
	// (key matches the corresponding main map) record the OwnerTag that
	// wrote each entry; Create/Delete/Flush consult them to detect cross-
	// owner mutation. Nil when the BPF handle is unavailable (e.g. test
	// fixtures that load a subset of the program), in which case all
	// owner checks short-circuit to "no recorded owner".
	sidFunctionOwners *entryOwnerMap
	headendV4Owners   *entryOwnerMap
	headendV6Owners   *entryOwnerMap
	ecmpGroupOwners   *entryOwnerMap
	mupUplinkV4Owners *entryOwnerMap
	mupUplinkV6Owners *entryOwnerMap
	fdbOwners         *entryOwnerMap
	bdPeerOwners      *entryOwnerMap
	controlLifecycle  sync.Mutex
	// Only one ager walks the FDB at a time. Writers take only
	// controlLifecycle, which guards fdbAgeWrites and fdbAgeRefused.
	fdbAgeMu      sync.Mutex
	fdbAgeWrites  map[FdbKey]struct{} // dynamic RPC entries written during the walk
	fdbAgeRefused bool                // a refused insert supersedes the walk's count
	// Both ageing and LearnFdb publish under controlLifecycle. The watcher
	// can read the latest observation without holding that lock to log it.
	fdbUsage atomic.Pointer[fdbObservation]
	// staticFdbOifs holds at least every oif a local static FDB entry of
	// the RPC names, and those of unowned entries the last walk saw
	// (fdb_static_oif.go); nil until DeleteStaticFdbWhere has walked the
	// FDB. staticFdbNotes counts the
	// entries noted in it since. Guarded by controlLifecycle.
	staticFdbOifs  map[uint32]struct{}
	staticFdbNotes uint64

	// sidLifecycle serializes the read-modify-write sequences that bind a
	// SID entry to its aux index: the owner check, the exact-entry read,
	// the map write or delete, and the release of the aux the previous
	// entry held. Those steps are not atomic on their own, and the writers
	// do not share a lock above this layer (the RPC handler has its own
	// mutex, the BGP applier does not take it), so without this two
	// concurrent updates can free an index the other has just reused, or
	// read one entry and then act on another. Zero value is usable.
	sidLifecycle sync.Mutex
	// The identity rows of the SIDs and their holds (sid_hold.go): nil rows
	// until OpenSidIdentities; a zero hold time holds nothing. sidHolds maps
	// each held key to the end of its hold. Guarded by sidLifecycle.
	sidIdents   *ebpf.Map
	sidHoldTime time.Duration
	sidHolds    map[LpmKeyV6]time.Time
	sidLogger   *zap.Logger
	sidClock    func() time.Time
	// sidKeys indexes the keys of sid_function_map by prefix (sid_keys.go):
	// nil until first needed. sidWrites counts the writes of the map
	// (ListSidFunctions). Both guarded by sidLifecycle.
	sidKeys         *sidKeyIndex
	sidReservations sidReservations
	sidRemoved      func(netip.Addr) // called after unlocking sidLifecycle
	sidWrites       uint64
	// REPLACE services by their address with index zero, under sidLifecycle.
	replaceServices map[[16]byte]ReplaceServiceSID
	// sidPutFault, set only by tests, fails a sid_function_map write of an
	// install or an in-place change (putSidEntry) before it is made.
	sidPutFault func(*SidFunctionEntry) error
	// lpmPutFault, set only by tests, fails a write of putLPM before it is
	// made: ENOSPC stands for a full trie on an older kernel.
	lpmPutFault func(*ebpf.Map) error
	// auxPutFault, set only by tests, fails the sid_aux_map write of
	// allocAndPutBuiltinAux before it is made.
	auxPutFault func(idx uint32) error
	// ownerDeleteFault, set only by tests, fails the owner-row delete of a
	// SID removal after its entry is deleted.
	ownerDeleteFault func() error
	// grantDeleteFault, set only by tests, fails DeleteEndtVRFGrant before
	// the map is touched.
	grantDeleteFault func(auxIndex uint32) error
	// auxZeroFault, set only by tests, fails the zero-write of a freed
	// plugin aux index before it is made (guarded by sidLifecycle).
	auxZeroFault func(idx uint32) error
	// sidReadFault, set only by tests, fails the reads of sid_function_map
	// that exactSidFunctionEntry and auxReferenceCounts make.
	sidReadFault func() error
	// auxReleases are the builtin aux indices waiting for ReleaseDueAux.
	// Guarded by sidLifecycle.
	auxReleases []auxRelease
	// auxCollectPending: a read of sid_function_map failed, so a builtin
	// index may be left that no entry refers to and auxReleases does not
	// hold; ReleaseDueAux looks for such indices. Guarded by sidLifecycle.
	auxCollectPending bool
	// auxCollectLogged: a collection that auxCollectPending asked for
	// failed and was logged; the next failure is not. Guarded by
	// sidLifecycle.
	auxCollectLogged bool

	// headendLifecycle serializes the steps that span a headend_v4 or
	// headend_v6 entry and its owner record (the owner check, the entry
	// write or delete, the record write or delete), and the exact read of
	// an entry, which takes a few lookups. The listing and the prune walk
	// the map without it and take it per entry, so a writer waits for one
	// entry, not a walk; only the flushes and the VRF purge hold it for a
	// whole map. On a kernel whose LPM NextKey is not exact
	// (lpmNextKeyExact) the exact read walks the keys and the listing
	// holds it for one walk. The operator RPCs and the BGP and plugin
	// reconcilers share no lock above this layer.
	headendLifecycle sync.Mutex
	localMu          sync.Mutex // protects only the index, never held over a map operation
	locals           map[uint32]*bart.Lite

	// headendL2Lifecycle serializes headend_l2 writes with the derivation of
	// each BD's local ESI from its ACs, which reads the whole map.
	headendL2Lifecycle sync.Mutex
	// bdLocalEsiPending holds BDs whose local ESI still has to be derived
	// after a failed attempt. Guarded by headendL2Lifecycle.
	bdLocalEsiPending map[uint16]struct{}
	// bdLocalEsiWarned holds the BDs with ports on a segment and no port
	// table that have been warned about (noteBdLocalEsiOverflow), under
	// headendL2Lifecycle.
	bdLocalEsiWarned map[uint16]struct{}
	// circuitVlans holds the VLANs of each port's circuits in each BD, for
	// the local FDB entries written here (circuitVlan). Nil until first
	// read. Guarded by headendL2Lifecycle.
	circuitVlans map[l2PortKey][]uint16

	// bdPeerLifecycle serializes bd_peer create and delete for the same
	// reason: the operator RPC path and the BGP applier write the forward,
	// reverse, and L2-ext maps without a shared lock above this layer, and
	// DeleteBdPeer's reverse-map scan interleaved with a concurrent
	// CreateBdPeer could delete the new peer's forward entry while leaving
	// its reverse entry dangling. Probe+create atomicity comes from
	// CreateBdPeerAtFreeIndexOwned, which every writer (the server RPC path
	// through CreateOperatorBdPeer, the BGP applier and the plugins) uses
	// for new slots, so index allocation never
	// races across writers even though they share the index ranges; bare
	// FindFreeBdPeerIndex answers are stale by the time the lock is
	// dropped and must not feed a separate create.
	bdPeerLifecycle sync.Mutex
	// bdPeerHeld keeps a removed unicast slot unavailable until a walk
	// clears its learned MACs. Both fields are guarded by bdPeerLifecycle.
	bdPeerHeld    map[BdPeerKey]uint64
	bdPeerHoldGen uint64
	// bdPeerStarved holds the {BD, range} pairs a CreateBdPeerAtFreeIndex
	// found full; bdPeerFreed is set when an index of such a pair is freed
	// and makes the public call that freed it run onBdPeerFreed once the
	// lock is released. bdPeerStarved is guarded by bdPeerLifecycle.
	bdPeerStarved map[bdPeerRangeKey]struct{}
	bdPeerFreed   atomic.Bool
	onBdPeerFreed atomic.Pointer[func()]
	// learnedOwed holds the bd_peer slots the operator's deletes freed
	// whose learned remote MACs no walk has removed yet (oweLearned,
	// DeleteLearnedRemoteFdbBehind). Guarded by learnedOwedMu, which is
	// taken after bdPeerLifecycle and never held across a walk.
	learnedOwedMu    sync.Mutex
	learnedOwed      map[BdPeerKey]uint64 // the generation each slot was owed with
	learnedOwedGen   uint64
	onLearnedRemoved atomic.Pointer[func()]

	// bum rebuilds the xdp-mode BUM devmaps after every headend_l2
	// mutation and every bd_peer mutation of a flood slot (nil: no BD runs
	// in xdp mode), once per public call. It only reads the maps and takes its own lock; the bd_peer
	// writers call it after releasing bdPeerLifecycle.
	bumMu sync.Mutex
	bum   *BumDevmapSync

	// endpointOpMu serializes the PROG_ARRAY writes of RegisterPlugin and
	// UnregisterPlugin on the endpoint PROG_ARRAY; the pre-unregister hook
	// runs under it. The change hook runs after it is released, so another
	// transition may come first: it must read the slot's current readiness
	// rather than assume the transition it was called for.
	// endpointUnregistering holds the slots an UnregisterPlugin is removing;
	// EndpointPluginReady reports them as not ready while the pre-unregister
	// hook runs. It is guarded by endpointSlotsMu, which EndpointPluginReady
	// takes without endpointOpMu so a hook may call it.
	endpointOpMu          sync.Mutex
	endpointSlotsMu       sync.RWMutex
	endpointUnregistering map[uint32]bool
	endpointChangeHook    atomic.Pointer[func(uint32)]
	endpointPreUnregHook  atomic.Pointer[func(uint32) error]
}

// NewMapOperations creates a new MapOperations instance.
// The aux index allocator capacity is derived from the actual sid_aux_map MaxEntries.
// When the BPF AuxOwnerMap is available it is wired into the allocator so
// owner tags persist across daemon restarts via aux_owner_map; a nil
// AuxOwnerMap leaves the allocator in-memory-only.
func NewMapOperations(objs *BpfObjects) *MapOperations {
	auxMax := uint32(512) // fallback
	if info, err := objs.SidAuxMap.Info(); err == nil {
		auxMax = info.MaxEntries
	}
	alloc := newIndexAllocator(auxMax)
	alloc.ownerMap = newAuxOwnerMap(objs.AuxOwnerMap)
	ops := &MapOperations{
		objs:              objs,
		auxAlloc:          alloc,
		sidFunctionOwners: newEntryOwnerMap(objs.SidFunctionOwnerMap),
		headendV4Owners:   newEntryOwnerMap(objs.HeadendV4OwnerMap),
		headendV6Owners:   newEntryOwnerMap(objs.HeadendV6OwnerMap),
		ecmpGroupOwners:   newEntryOwnerMap(objs.EcmpGroupOwnerMap),
		mupUplinkV4Owners: newEntryOwnerMap(objs.MupUplinkV4OwnerMap),
		mupUplinkV6Owners: newEntryOwnerMap(objs.MupUplinkV6OwnerMap),
		fdbOwners:         newEntryOwnerMap(objs.FdbOwnerMap),
		bdPeerOwners:      newEntryOwnerMap(objs.BdPeerOwnerMap),
		sidHolds:          make(map[LpmKeyV6]time.Time),
	}
	if mp := objs.SrPolicyListsMap; mp != nil {
		ops.policyCount, ops.policyCountErr = countMapKeys(mp, int(mp.KeySize()), uint64(mp.MaxEntries()))
	}
	return ops
}

// checkEntryOwner validates that caller is allowed to write or delete the
// entry at key. It rejects an empty caller (which would silently match the
// "no recorded owner" sentinel) and surfaces ErrEntryOwnerMismatch for
// cross-owner attempts. alreadyOwned=true means the entry is already
// owned by caller and Create can skip re-writing the owner map. A nil
// owners argument means owner tracking is disabled for this handle, so
// the call is allowed but always reports "fresh ownership" (caller must
// still write the owner map -- it just becomes a no-op).
func checkEntryOwner(owners *entryOwnerMap, key any, caller OwnerTag) (alreadyOwned bool, err error) {
	if caller == "" {
		return false, ErrEmptyOwner
	}
	if owners == nil {
		return false, nil
	}
	existing, ok, lookupErr := owners.Lookup(key)
	if lookupErr != nil {
		return false, fmt.Errorf("lookup entry owner: %w", lookupErr)
	}
	if !ok {
		return false, nil
	}
	if existing == caller {
		return true, nil
	}
	return false, fmt.Errorf("%w: existing %q, caller %q", ErrEntryOwnerMismatch, existing, caller)
}

// deleteMapKey removes key from m, treating a missing key as success so
// callers can delete idempotently. A double withdraw or a delete
// replayed after a restart must not surface as an error.
func deleteMapKey(m *ebpf.Map, key any) error {
	_, err := deleteMapKeyExisted(m, key)
	return err
}

// deleteMapKeyExisted is deleteMapKey plus the verdict on whether the key
// was there. Map.Delete is an exact-key operation even on an LPM trie, so
// this is the reliable way to tell "this prefix had its own entry" from
// "some broader prefix covers it" -- Lookup cannot, it answers with the
// covering entry.
func deleteMapKeyExisted(m *ebpf.Map, key any) (bool, error) {
	if err := m.Delete(key); err != nil {
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// putMainAndOwner writes value to the main map and, when not already
// owned, mirrors the owner to the paired owner map. A failure on the
// owner write rolls the main write back so the invariant "main entry =>
// owner entry (or alreadyOwned)" holds. cleanup runs only when the
// rollback is taken; pass nil if there is no extra teardown. The main write
// goes through m.putLPM, so a full trie on an older kernel still takes a
// change of a key it holds.
func putMainAndOwner[K, V any](
	main *ebpf.Map,
	owners *entryOwnerMap,
	key K,
	value *V,
	owner OwnerTag,
	alreadyOwned bool,
	label string,
	cleanup func(),
	m *MapOperations,
) error {
	if lost, err := m.putLPM(main, key, value, true); err != nil {
		if lost {
			err = fmt.Errorf("%w (the entry it replaced is gone: it could not be put back)", err)
		}
		if cleanup != nil {
			cleanup()
		}
		return fmt.Errorf("failed to put %s entry: %w", label, err)
	}
	if alreadyOwned {
		return nil
	}
	if err := owners.Put(key, owner); err != nil {
		_ = main.Delete(key)
		if cleanup != nil {
			cleanup()
		}
		return fmt.Errorf("failed to put %s owner: %w", label, err)
	}
	return nil
}

// AuxOwnerVersion is bumped when the owner tag format changes. Tags
// written by older versions are accepted by ParseAuxOwnerTag for forward
// migration; tags newly minted by AuxOwnerPluginTag / AuxOwnerBuiltin use
// the current version.
const AuxOwnerVersion = "v1"

// AuxOwnerBuiltin tags aux indices that belong to vinbero-managed SID
// behaviors (End.X / End.DT2 / End.B6 / etc.). Plugin-owned indices use
// AuxOwnerPluginTag with (mapType, slot). The same string is used for
// in-memory comparisons and for persistence in aux_owner_map.
const AuxOwnerBuiltin = "builtin:" + AuxOwnerVersion

// AuxOwnerReserved is the in-memory owner of an aux index that SID entries
// refer to but that no one may own: RecoverAuxIndices gives it to an index
// with no tag and to a builtin one that more than one entry refers to. Both
// are left by versions that freed plugin aux under the SIDs that referred
// to it. Such an index goes to no other SID, is freed by no SID removal and
// no PluginAux RPC, and gets no decap-VRF grant (only AuxOwnerBuiltin is
// adopted after a restart). It is never written to aux_owner_map: each
// start works it out again from the entries, and frees it once none refers
// to it.
const AuxOwnerReserved = "reserved"

// AuxOwnerPluginTag returns the persisted plugin owner tag. Format is
// "plugin:<version>:<mapType>:<slot>". ParseAuxOwnerTag also accepts the
// unversioned legacy form "plugin:<mapType>:<slot>" so older pins
// remain readable.
func AuxOwnerPluginTag(mapType string, slot uint32) string {
	return fmt.Sprintf("plugin:%s:%s:%d", AuxOwnerVersion, mapType, slot)
}

// AuxOwnerKind values returned by ParseAuxOwnerTag.
const (
	AuxOwnerKindBuiltin = "builtin"
	AuxOwnerKindPlugin  = "plugin"
)

// ParseAuxOwnerTag splits a persisted tag into its components. Accepts
// both the legacy ("plugin:endpoint:32" / "builtin") form and the
// version-stamped ("plugin:v1:endpoint:32" / "builtin:v1") form so
// reading an older pin is loss-less. The parsed result always carries
// the current version semantics -- callers that re-persist a parsed tag
// should re-render via AuxOwnerPluginTag / AuxOwnerBuiltin.
//
// Returns:
//   - kind: "builtin" or "plugin"
//   - mapType: the owning plugin map type (empty for builtin)
//   - slot: the plugin PROG_ARRAY slot (zero for builtin)
//   - err: non-nil if the tag does not match a recognized layout
func ParseAuxOwnerTag(tag string) (kind, mapType string, slot uint32, err error) {
	if tag == "" {
		return "", "", 0, fmt.Errorf("empty owner tag")
	}
	parts := strings.Split(tag, ":")
	switch parts[0] {
	case AuxOwnerKindBuiltin:
		// Accept both "builtin" (legacy) and "builtin:v1" (versioned).
		if len(parts) == 1 {
			return AuxOwnerKindBuiltin, "", 0, nil
		}
		if len(parts) == 2 && strings.HasPrefix(parts[1], "v") {
			return AuxOwnerKindBuiltin, "", 0, nil
		}
		return "", "", 0, fmt.Errorf("malformed builtin owner tag %q", tag)
	case AuxOwnerKindPlugin:
		// Versioned form: plugin:v1:<mapType>:<slot> -> 4 segments.
		// Legacy form:    plugin:<mapType>:<slot>    -> 3 segments.
		var mt, slotStr string
		switch len(parts) {
		case 4:
			if !strings.HasPrefix(parts[1], "v") {
				return "", "", 0, fmt.Errorf("malformed plugin owner tag %q (expected version prefix)", tag)
			}
			mt = parts[2]
			slotStr = parts[3]
		case 3:
			mt = parts[1]
			slotStr = parts[2]
		default:
			return "", "", 0, fmt.Errorf("malformed plugin owner tag %q", tag)
		}
		n, perr := strconv.ParseUint(slotStr, 10, 32)
		if perr != nil {
			return "", "", 0, fmt.Errorf("plugin owner tag %q: bad slot: %w", tag, perr)
		}
		return AuxOwnerKindPlugin, mt, uint32(n), nil
	default:
		return "", "", 0, fmt.Errorf("unknown owner tag scheme %q", tag)
	}
}

// ErrOwnerMismatch is returned when FreeOwner / PutPluginAux / GetPluginAux
// / FreePluginAux are called with an owner tag that does not match the tag
// recorded at Alloc time. Guards against a plugin freeing another plugin's
// aux index or a builtin path accidentally stepping on plugin state.
var ErrOwnerMismatch = errors.New("aux owner mismatch")

// ErrAuxInUse is returned by FreePluginAux while a SID refers to the index.
// A freed index goes to the next SID, and removing the SID that still refers
// to it would then zero and free the aux of that other SID.
var ErrAuxInUse = errors.New("aux index in use by a SID")

// ErrAuxPayloadTooLarge is returned by PutPluginAux when the caller's raw
// payload exceeds SidAuxPluginRawMax. Surfaced as a sentinel so the RPC
// layer can map this caller-side mistake to InvalidArgument instead of the
// generic Internal that other write failures use.
var ErrAuxPayloadTooLarge = errors.New("plugin aux payload exceeds SidAuxPluginRawMax")

// ErrBdPeerForwardLeaked also marks owned creates that retain companion or
// owner cleanup state; callers must retain the returned index for cleanup.
// For the forward map this means an unintended state: a companion write failed and rolling the
// forward entry back also failed. The slot keeps its occupant (a new slot
// keeps flooding BUM toward the half-created peer) and stays out of index
// circulation because the free-index probe sees it, so the only recovery is
// an operator delete or flush of that slot. Callers detect the condition
// with errors.Is to surface that guidance instead of assuming the create
// left no trace.
var ErrBdPeerForwardLeaked = errors.New("bd_peer forward entry left behind by failed create")

// auxOwnerMap is the persistence backing for indexAllocator.owners.
// A nil receiver means pinning is disabled (or AuxOwnerMap was never
// loaded); Put/Delete become no-ops in that case so the allocator
// falls back to in-memory-only behavior.
type auxOwnerMap struct {
	m *ebpf.Map
}

// auxOwnerTagBytes is the wire size of struct aux_owner.tag in
// src/core/srv6.h. ARRAY map values are fixed-width, so the userspace
// side mirrors the C layout exactly.
const auxOwnerTagBytes = 64

// newAuxOwnerMap wraps an ebpf.Map for aux_owner_map persistence. Returns
// nil when m is nil so callers can pass through "pinning disabled" without
// an extra branch.
func newAuxOwnerMap(m *ebpf.Map) *auxOwnerMap {
	if m == nil {
		return nil
	}
	return &auxOwnerMap{m: m}
}

// Put writes tag to aux_owner_map[idx]. AuxOwnerPluginTag fits well
// within the 63-byte limit; longer format changes would be truncated by
// encodeOwnerTag.
func (a *auxOwnerMap) Put(idx uint32, tag string) error {
	if a == nil {
		return nil
	}
	v := encodeOwnerTag(tag)
	return a.m.Put(idx, v)
}

// Delete clears aux_owner_map[idx]. ARRAY maps have no real Delete, so we
// zero-write the slot; subsequent Iterate calls treat zero entries as
// "unused".
func (a *auxOwnerMap) Delete(idx uint32) error {
	if a == nil {
		return nil
	}
	var zero [auxOwnerTagBytes]byte
	return a.m.Put(idx, zero)
}

// Iterate returns every non-empty (idx, tag) pair currently in
// aux_owner_map. Index 0 is the "no aux" sentinel and is never returned.
// Zero-valued slots (fresh load or post-Delete) are skipped so the
// allocator does not re-populate them with empty owners.
func (a *auxOwnerMap) Iterate() (map[uint32]string, error) {
	out := make(map[uint32]string)
	if a == nil {
		return out, nil
	}
	var idx uint32
	var v [auxOwnerTagBytes]byte
	iter := a.m.Iterate()
	for iter.Next(&idx, &v) {
		if idx == 0 {
			continue
		}
		if s, ok := decodeOwnerTag(v[:]); ok {
			out[idx] = s
		}
	}
	if err := iter.Err(); err != nil {
		return nil, fmt.Errorf("iterate aux_owner_map: %w", err)
	}
	return out, nil
}

// indexAllocator manages a pool of uint32 indices with a free-list and an
// owner tag per live index. Index 0 is reserved as the "no aux" sentinel
// used by sid_function_entry.
type indexAllocator struct {
	mu       sync.Mutex
	freeList []uint32
	maxIndex uint32
	nextNew  uint32
	owners   map[uint32]string
	// ownerMap is the optional BPF-side persistence of owners. When non-nil,
	// AllocOwner / freeOwnerLocked mirror their in-memory updates here so
	// owner identity survives daemon restart. Nil means in-memory-only
	// — typically because pin_maps is disabled or the aux_owner_map
	// handle is not available.
	ownerMap *auxOwnerMap
}

func newIndexAllocator(max uint32) *indexAllocator {
	// sid_function_entry.aux_index is uint16 on the BPF side, so any index
	// above math.MaxUint16 would silently truncate when stored. Clamp the
	// allocator capacity to keep the storable range as a hard ceiling
	// regardless of operator-configured sid_aux_map capacity.
	if max > math.MaxUint16+1 {
		max = math.MaxUint16 + 1
	}
	return &indexAllocator{
		maxIndex: max,
		nextNew:  1,
		owners:   make(map[uint32]string),
	}
}

// allocLocked is the core allocation primitive; callers must hold a.mu.
func (a *indexAllocator) allocLocked() (uint32, error) {
	if len(a.freeList) > 0 {
		idx := a.freeList[len(a.freeList)-1]
		a.freeList = a.freeList[:len(a.freeList)-1]
		return idx, nil
	}
	if a.nextNew >= a.maxIndex {
		return 0, fmt.Errorf("aux index pool exhausted (max %d)", a.maxIndex)
	}
	idx := a.nextNew
	a.nextNew++
	return idx, nil
}

// AllocOwner hands out the next free aux index and records owner as the
// allocator of that index. owner must be non-empty; use AuxOwnerBuiltin
// for vinbero-managed allocations and AuxOwnerPluginTag for plugin ones.
//
// When ownerMap is non-nil the persisted tag is also written to
// aux_owner_map[idx] before returning. A failed write rolls the idx back
// to the free list so the allocator state matches the on-disk pin --
// otherwise an in-memory entry could outlive a restart with no
// corresponding pin record.
func (a *indexAllocator) AllocOwner(owner string) (uint32, error) {
	if owner == "" {
		return 0, fmt.Errorf("aux owner tag must be non-empty")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	idx, err := a.allocLocked()
	if err != nil {
		return 0, err
	}
	if err := a.ownerMap.Put(idx, owner); err != nil {
		// Roll back: return idx to the free list so a retry can reissue
		// it. We cannot leave it in a.owners because the on-wire pin has
		// no record of it.
		a.freeList = append(a.freeList, idx)
		return 0, fmt.Errorf("persist aux owner tag: %w", err)
	}
	a.owners[idx] = owner
	return idx, nil
}

// verifyOwnerLocked checks idx is allocated and owned by owner. Callers
// must hold a.mu.
func (a *indexAllocator) verifyOwnerLocked(idx uint32, owner string) error {
	got, ok := a.owners[idx]
	if !ok {
		return fmt.Errorf("%w: index %d is not allocated", ErrOwnerMismatch, idx)
	}
	if got != owner {
		return fmt.Errorf("%w: index %d owned by %q, caller %q",
			ErrOwnerMismatch, idx, got, owner)
	}
	return nil
}

// freeOwnerLocked releases a verified index while holding a.mu. Keep it
// allocated on failure so a retry cannot free a later allocation and the
// next start sees the same ownership as the running daemon.
func (a *indexAllocator) freeOwnerLocked(idx uint32) error {
	if err := a.ownerMap.Delete(idx); err != nil {
		return fmt.Errorf("clear aux owner %d: %w", idx, err)
	}
	delete(a.owners, idx)
	a.freeList = append(a.freeList, idx)
	return nil
}

// FreeOwner releases idx only if owner matches the tag recorded at Alloc
// time. Mismatched owners return ErrOwnerMismatch and leave the allocator
// state untouched. Freeing an already-free index is also ErrOwnerMismatch.
func (a *indexAllocator) FreeOwner(idx uint32, owner string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.verifyOwnerLocked(idx, owner); err != nil {
		return err
	}
	return a.freeOwnerLocked(idx)
}

// WithOwnerLocked verifies idx is owned by owner and runs fn while holding
// the allocator lock so a concurrent Free / Alloc cannot reassign idx
// underneath fn. fn should be short (typically one BPF map op) to avoid
// blocking other aux operations.
func (a *indexAllocator) WithOwnerLocked(idx uint32, owner string, fn func() error) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.verifyOwnerLocked(idx, owner); err != nil {
		return err
	}
	return fn()
}

// OwnerOf returns the owner tag registered for idx, or "" if idx is free.
// Advisory: the returned value may be stale by the time the caller acts on
// it. For operations that must be atomic with the owner check (map puts,
// sid_function binding), use WithOwnerLocked instead.
func (a *indexAllocator) OwnerOf(idx uint32) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.owners[idx]
}

// RecoverWithOwners rebuilds allocator state from a map of live indices to
// owner tags. Gaps between used indices are added to the free list for
// reuse. Indices >= maxIndex are silently ignored (stale data after config
// change).
func (a *indexAllocator) RecoverWithOwners(owners map[uint32]string) {
	a.mu.Lock()
	defer a.mu.Unlock()

	a.owners = make(map[uint32]string)
	a.freeList = nil

	if len(owners) == 0 {
		a.nextNew = 1
		return
	}

	maxUsed := uint32(0)
	for idx, owner := range owners {
		if idx >= a.maxIndex {
			continue
		}
		a.owners[idx] = owner
		if idx >= maxUsed {
			maxUsed = idx
		}
	}

	if len(a.owners) == 0 {
		a.nextNew = 1
		return
	}

	a.nextNew = max(maxUsed+1, 1)
	for i := uint32(1); i < a.nextNew; i++ {
		if _, used := a.owners[i]; !used {
			a.freeList = append(a.freeList, i)
		}
	}
}

// ErrAuxOwnersMissing is returned by RecoverAuxIndices when a
// sid_function_map entry with a builtin action refers to an aux index whose
// builtin owner tag is not in aux_owner_map. Such aux is always the host's,
// and its tag is written before the index is handed out, so a missing tag
// means aux_owner_map lost it; the owners are not guessed from the entries.
var ErrAuxOwnersMissing = errors.New("aux_owner_map lacks the builtin owner tag of aux indices that SID entries refer to")

// RecoverAuxIndices rebuilds the in-memory allocator state at startup from
// aux_owner_map, the owner tag of every live aux index. Every allocation
// writes its tag before the index is handed out. Stand-alone
// PluginAuxAlloc indices that are not yet bound to a SID function are
// recovered too.
//
// The owners are never guessed from sid_function_map: an action in the
// plugin range does not tell whose its aux is (a control-plane plugin's
// local SID carries a plugin slot and host-owned aux). It is checked
// instead that every aux index a builtin-action entry refers to is tagged
// builtin; if not, it returns ErrAuxOwnersMissing, since an allocator
// started without those owners would hand the indices out again.
//
// Versions before ErrAuxInUse freed a plugin's aux under the SIDs that
// referred to it, so pinned maps can hold a plugin-range entry on an index
// with no tag, or on a builtin index that another SID got afterwards. Such
// an index is recovered as AuxOwnerReserved: it is not free (whoever got it
// would lose its aux when the old SID is removed), and a control-plane SID
// on it is not adopted with a grant the other SID could use.
func (m *MapOperations) RecoverAuxIndices() error {
	owners, err := m.auxAlloc.ownerMap.Iterate()
	if err != nil {
		return fmt.Errorf("read aux_owner_map: %w", err)
	}
	// Translate the persisted tags into the in-memory canonical form used
	// by AllocOwner / FreeOwner.
	inMem := make(map[uint32]string, len(owners))
	for idx, tag := range owners {
		kind, mt, slot, perr := ParseAuxOwnerTag(tag)
		if perr != nil {
			// Corrupt persisted tag: the idx counts as untagged, so a
			// fresh alloc can reuse it unless an entry refers to it (below).
			continue
		}
		switch kind {
		case AuxOwnerKindBuiltin:
			inMem[idx] = AuxOwnerBuiltin
		case AuxOwnerKindPlugin:
			inMem[idx] = AuxOwnerPluginTag(mt, slot)
		}
	}
	refs, err := m.checkBuiltinAuxOwned(inMem)
	if err != nil {
		return err
	}
	for idx, n := range refs {
		if owner, tagged := inMem[idx]; !tagged || (owner == AuxOwnerBuiltin && n > 1) {
			inMem[idx] = AuxOwnerReserved
		}
	}
	m.auxAlloc.RecoverWithOwners(inMem)
	return nil
}

// auxReferenceCounts returns how many entries of sid_function_map refer to
// each aux index. Callers that act on the answer hold sidLifecycle, under
// which every entry is written, or run before anything writes one.
func (m *MapOperations) auxReferenceCounts() (map[uint32]int, error) {
	if m.sidReadFault != nil {
		if err := m.sidReadFault(); err != nil {
			return nil, err
		}
	}
	refs := make(map[uint32]int)
	var key LpmKeyV6
	var entry SidFunctionEntry
	iter := m.objs.SidFunctionMap.Iterate()
	for iter.Next(&key, &entry) {
		if entry.AuxIndex != 0 {
			refs[uint32(entry.AuxIndex)]++
		}
	}
	if err := iter.Err(); err != nil {
		return nil, fmt.Errorf("scan the SID function map for aux references: %w", err)
	}
	return refs, nil
}

// auxReferrer returns the key of an entry of sid_function_map that refers
// to idx. The caller holds sidLifecycle.
func (m *MapOperations) auxReferrer(idx uint32) (LpmKeyV6, bool, error) {
	keys, err := m.sidKeysLocked()
	if err != nil {
		return LpmKeyV6{}, false, fmt.Errorf("index SID function map for aux references: %w", err)
	}
	for key := range keys.byAux[idx] {
		return key, true, nil
	}
	return LpmKeyV6{}, false, nil
}

// checkBuiltinAuxOwned returns ErrAuxOwnersMissing when an entry of
// sid_function_map with a builtin action refers to an aux index that owners
// does not tag builtin. In the same scan it counts, as auxReferenceCounts
// does, the entries that refer to each aux index.
func (m *MapOperations) checkBuiltinAuxOwned(owners map[uint32]string) (map[uint32]int, error) {
	if m.sidReadFault != nil {
		if err := m.sidReadFault(); err != nil {
			return nil, err
		}
	}
	var key LpmKeyV6
	var entry SidFunctionEntry
	refs := make(map[uint32]int)
	missing := 0
	iter := m.objs.SidFunctionMap.Iterate()
	for iter.Next(&key, &entry) {
		if entry.AuxIndex == 0 {
			continue
		}
		refs[uint32(entry.AuxIndex)]++
		if uint32(entry.Action) < EndpointPluginBase && owners[uint32(entry.AuxIndex)] != AuxOwnerBuiltin {
			missing++
		}
	}
	if err := iter.Err(); err != nil {
		return nil, fmt.Errorf("scan the SID function map for aux references: %w", err)
	}
	if missing > 0 {
		return nil, fmt.Errorf("%w (%d entries)", ErrAuxOwnersMissing, missing)
	}
	return refs, nil
}

// FreeAllByOwner releases every index whose owner tag equals ownerTag,
// clearing both the in-memory allocator and aux_owner_map. Used by tests
// that exercise allocator semantics without a BPF map; production purge
// callers go through MapOperations.FreeAllByOwner so each freed index
// also gets a sid_aux_map zero-write.
func (a *indexAllocator) FreeAllByOwner(ownerTag string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	var idxs []uint32
	for idx, owner := range a.owners {
		if owner == ownerTag {
			idxs = append(idxs, idx)
		}
	}
	freed := 0
	for _, idx := range idxs {
		if a.freeOwnerLocked(idx) == nil {
			freed++
		}
	}
	return freed
}

// AuxIndexInfo is one entry returned by ListAuxByOwner. Owner uses the
// persisted (version-stamped) form so callers can feed it straight back
// into PluginAuxList responses without an extra rewrite step;
// AuxOwnerReserved, never persisted, is returned as it is.
type AuxIndexInfo struct {
	Index uint32
	Owner string
}

// ListAuxByOwner returns every live aux index, optionally filtered by
// owner kind. mapTypeFilter == "" returns all indices regardless of
// owner. Otherwise only plugin-owned indices matching mapTypeFilter (and
// slotFilter when matchSlot is true) are returned. Output is sorted by
// idx so callers get stable ordering for diff / snapshot.
func (m *MapOperations) ListAuxByOwner(mapTypeFilter string, slotFilter uint32, matchSlot bool) []AuxIndexInfo {
	return m.auxAlloc.listByOwner(mapTypeFilter, slotFilter, matchSlot)
}

// AuxIndexOwner returns the owner tag the aux allocator records for idx, or
// "" when idx is free. Like ListAuxByOwner it is a snapshot: a caller that
// must act atomically with the owner uses the WithOwnerLocked paths.
func (m *MapOperations) AuxIndexOwner(idx uint32) string {
	return m.auxAlloc.OwnerOf(idx)
}

func (a *indexAllocator) listByOwner(mapTypeFilter string, slotFilter uint32, matchSlot bool) []AuxIndexInfo {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]AuxIndexInfo, 0, len(a.owners))
	for idx, tag := range a.owners {
		if mapTypeFilter == "" {
			out = append(out, AuxIndexInfo{Index: idx, Owner: tag})
			continue
		}
		kind, mt, slot, err := ParseAuxOwnerTag(tag)
		if err != nil || kind != AuxOwnerKindPlugin {
			continue
		}
		if mt != mapTypeFilter {
			continue
		}
		if matchSlot && slot != slotFilter {
			continue
		}
		out = append(out, AuxIndexInfo{Index: idx, Owner: tag})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Index < out[j].Index })
	return out
}

// ===== SID Aux Entry Constructors =====
// BpfSidAuxEntry is a Go representation of a C union.
// bpf2go exposes only the first union member (nexthop).
// These helpers construct the entry for each variant using raw byte layout.

// NewSidAuxNexthop creates an aux entry for End.X / End.DX2
func NewSidAuxNexthop(nexthop [IPv6AddrLen]uint8) *SidAuxEntry {
	entry := &SidAuxEntry{}
	entry.Nexthop.Nexthop = nexthop
	return entry
}

// SidAuxAdjOifOffset is where an End.X-family aux (End.X, uA, End.X(REP))
// keeps the egress ifindex of a link-local nexthop, in the nexthop view and
// the usid view alike (SID_AUX_ADJ_OIF_OFF in src/core/xdp_prog.h).
const SidAuxAdjOifOffset = 40

// SidAuxSetAdjacencyOif records in the aux entry of End.X, uA, End.X(REP) or End.DX6
// the egress device of its link-local nexthop; 0 leaves the nexthop to the
// FIB. The data plane hands every packet for such an adjacency to tc.
func SidAuxSetAdjacencyOif(entry *SidAuxEntry, oif uint32) *SidAuxEntry {
	entry.Nexthop.Oif = oif
	return entry
}

// SidAuxAdjacencyOif reads back what SidAuxSetAdjacencyOif recorded.
func SidAuxAdjacencyOif(entry *SidAuxEntry) uint32 {
	return entry.Nexthop.Oif
}

// NewSidAuxDx4Nexthop creates an aux entry for End.DX4 with its IPv4
// nexthop in the first 4 bytes of the nexthop variant.
func NewSidAuxDx4Nexthop(nexthop [IPv4AddrLen]uint8) *SidAuxEntry {
	entry := &SidAuxEntry{}
	copy(entry.Nexthop.Nexthop[:IPv4AddrLen], nexthop[:])
	return entry
}

// SidAuxDx4NexthopData reads back what NewSidAuxDx4Nexthop wrote.
func SidAuxDx4NexthopData(entry *SidAuxEntry) [IPv4AddrLen]uint8 {
	return [IPv4AddrLen]uint8(entry.Nexthop.Nexthop[:IPv4AddrLen])
}

// NewSidAuxL2 creates an aux entry for End.DT2
func NewSidAuxL2(bdID uint16, bridgeIfindex uint32) *SidAuxEntry {
	entry := &SidAuxEntry{}
	// C layout: bd_id(u16) + _pad(u16) + bridge_ifindex(u32) at union offset 0
	binary.NativeEndian.PutUint16(entry.Nexthop.Nexthop[0:2], bdID)
	binary.NativeEndian.PutUint32(entry.Nexthop.Nexthop[4:8], bridgeIfindex)
	return entry
}

// NewSidAuxDx2v creates an aux entry for End.DX2V
func NewSidAuxDx2v(tableID uint16) *SidAuxEntry {
	entry := &SidAuxEntry{}
	// C layout: table_id(u16) + _pad(u16) at union offset 0
	binary.NativeEndian.PutUint16(entry.Nexthop.Nexthop[0:2], tableID)
	return entry
}

// SidAuxDx2vData extracts DX2V variant fields from a SidAuxEntry
func SidAuxDx2vData(entry *SidAuxEntry) uint16 {
	return binary.NativeEndian.Uint16(entry.Nexthop.Nexthop[0:2])
}

// NewSidAuxGtp4e creates an aux entry for End.M.GTP4.E. When v4srcFromOuter
// is set the data plane extracts the GTP-U IPv4 source from the outer IPv6
// source address at bit v4srcPosition (RFC 9433 §6.6) and gtpV4SrcAddr is
// ignored; otherwise the static gtpV4SrcAddr is used. A separate flag byte
// (not a zero sentinel) keeps position 0 expressible.
func NewSidAuxGtp4e(argsOffset uint8, gtpV4SrcAddr [IPv4AddrLen]uint8, v4srcFromOuter bool, v4srcPosition uint8) *SidAuxEntry {
	entry := &SidAuxEntry{}
	entry.Nexthop.Nexthop[0] = argsOffset
	copy(entry.Nexthop.Nexthop[1:5], gtpV4SrcAddr[:])
	if v4srcFromOuter {
		entry.Nexthop.Nexthop[5] = 1
	}
	entry.Nexthop.Nexthop[6] = v4srcPosition
	return entry
}

// NewSidAuxGtp6d creates an aux entry for End.M.GTP6.D with no SR policy
// bound: a GTP-U packet without an SRH to the SID goes to the kernel.
func NewSidAuxGtp6d(argsOffset uint8) *SidAuxEntry {
	entry := &SidAuxEntry{}
	entry.Nexthop.Nexthop[0] = argsOffset
	return entry
}

// The gtp6d variant of the aux union (src/core/xdp_prog.h): args_offset,
// num_segments, 6 bytes of padding, src_addr, segments.
const (
	gtp6dNumSegmentsOff = 1
	gtp6dSrcAddrOff     = 8
	gtp6dSegmentsOff    = gtp6dSrcAddrOff + IPv6AddrLen
	gtp6dLen            = gtp6dSegmentsOff + MaxSegments*IPv6AddrLen
)

// NewSidAuxGtp6dPolicy creates an aux entry for End.M.GTP6.D bound to the SR
// Policy B segments[:numSegments] and the source srcAddr (RFC 9433 §6.3),
// into which a GTP-U/IPv6 packet without an SRH to the SID is encapsulated.
func NewSidAuxGtp6dPolicy(argsOffset uint8, srcAddr [IPv6AddrLen]uint8, segments [MaxSegments][IPv6AddrLen]uint8, numSegments uint8) *SidAuxEntry {
	entry := NewSidAuxGtp6d(argsOffset)
	raw := (*[gtp6dLen]byte)(unsafe.Pointer(entry))
	raw[gtp6dNumSegmentsOff] = numSegments
	copy(raw[gtp6dSrcAddrOff:gtp6dSegmentsOff], srcAddr[:])
	for i := range segments {
		copy(raw[gtp6dSegmentsOff+i*IPv6AddrLen:], segments[i][:])
	}
	return entry
}

// SidAuxGtp6dData extracts the End.M.GTP6.D variant: numSegments 0 means
// no policy is bound.
func SidAuxGtp6dData(entry *SidAuxEntry) (argsOffset uint8, srcAddr [IPv6AddrLen]uint8, segments [MaxSegments][IPv6AddrLen]uint8, numSegments uint8) {
	raw := (*[gtp6dLen]byte)(unsafe.Pointer(entry))
	argsOffset = raw[0]
	numSegments = raw[gtp6dNumSegmentsOff]
	copy(srcAddr[:], raw[gtp6dSrcAddrOff:gtp6dSegmentsOff])
	for i := range segments {
		copy(segments[i][:], raw[gtp6dSegmentsOff+i*IPv6AddrLen:])
	}
	return
}

// NewSidAuxGtp6e creates an aux entry for End.M.GTP6.E
// Uses unsafe.Pointer to write into the anonymous padding field of the Go struct,
// which corresponds to the C union's gtp6e variant (bytes 16-39).
func NewSidAuxGtp6e(argsOffset uint8, srcAddr, dstAddr [IPv6AddrLen]uint8) *SidAuxEntry {
	entry := &SidAuxEntry{}
	raw := (*[40]byte)(unsafe.Pointer(entry))
	raw[0] = argsOffset
	copy(raw[8:24], srcAddr[:])
	copy(raw[24:40], dstAddr[:])
	return entry
}

// NewSidAuxUsid creates a legacy F3216 aux entry for uN / uA (NEXT-C-SID,
// RFC 9800) with csid_len_bytes left at 0 (interpreted as 2 by the data plane
// and SidAuxUsidData for pinned F3216 compatibility).
func NewSidAuxUsid(nexthop [IPv6AddrLen]uint8, blockLenBytes uint8) *SidAuxEntry {
	entry := &SidAuxEntry{}
	entry.Nexthop.Nexthop = nexthop
	raw := (*[20]byte)(unsafe.Pointer(entry))
	raw[16] = blockLenBytes
	return entry
}

// NewSidAuxUsidWithCSID creates an aux entry for uN / uA (NEXT-C-SID,
// RFC 9800) carrying both block_len_bytes (offset 16) and csid_len_bytes
// (offset 17) for F3216 (4,2), F4816 (6,2), and F3232 (4,4).
func NewSidAuxUsidWithCSID(nexthop [IPv6AddrLen]uint8, blockLenBytes, csidLenBytes uint8) *SidAuxEntry {
	entry := NewSidAuxUsid(nexthop, blockLenBytes)
	raw := (*[20]byte)(unsafe.Pointer(entry))
	raw[17] = csidLenBytes
	return entry
}

// SidAuxUsidData reads the usid variant back out of an aux entry. Legacy
// pinned F3216 entries (block_len_bytes == 4) store csid_len_bytes == 0, which
// defaults to 2 to match usid_resolve_format in the data plane.
func SidAuxUsidData(entry *SidAuxEntry) (nexthop [IPv6AddrLen]uint8, blockLenBytes, csidLenBytes uint8) {
	nexthop = entry.Nexthop.Nexthop
	raw := (*[20]byte)(unsafe.Pointer(entry))
	block := raw[16]
	csid := raw[17]
	if block == 4 && csid == 0 {
		csid = 2
	}
	return nexthop, block, csid
}

// NewSidAuxL3Vrf creates an aux entry for End.T/DT4/DT6/DT46 carrying the
// resolved VRF ifindex in the l3vrf variant.
func NewSidAuxL3Vrf(vrfIfindex uint32) *SidAuxEntry {
	entry := &SidAuxEntry{}
	binary.NativeEndian.PutUint32(entry.Nexthop.Nexthop[0:4], vrfIfindex)
	return entry
}

// NewSidAuxUsidVrf creates a legacy F3216 aux entry for uT: the VRF ifindex
// in the leading bytes (the l3vrf view) plus the uSID block length at offset
// 16 (leaving csid_len_bytes == 0 for F3216 compat). Read it back with
// SidAuxL3VrfData + SidAuxUsidData.
func NewSidAuxUsidVrf(vrfIfindex uint32, blockLenBytes uint8) *SidAuxEntry {
	entry := NewSidAuxL3Vrf(vrfIfindex)
	raw := (*[20]byte)(unsafe.Pointer(entry))
	raw[16] = blockLenBytes
	return entry
}

// NewSidAuxUsidVrfWithCSID creates an aux entry for uT carrying the VRF
// ifindex plus both block_len_bytes (offset 16) and csid_len_bytes (offset 17).
func NewSidAuxUsidVrfWithCSID(vrfIfindex uint32, blockLenBytes, csidLenBytes uint8) *SidAuxEntry {
	entry := NewSidAuxUsidVrf(vrfIfindex, blockLenBytes)
	raw := (*[20]byte)(unsafe.Pointer(entry))
	raw[17] = csidLenBytes
	return entry
}

// NewSidAuxReplace creates an aux entry for End/End.X with REPLACE-CSID:
// nexthop at offset 0 (End.X only; all-zero for End), the byte-aligned
// locator block length at offset 16, and the C-SID length (LNFL in bytes,
// 4 or 2) at offset 17.
func NewSidAuxReplace(nexthop [IPv6AddrLen]uint8, blockLenBytes, csidLenBytes uint8) *SidAuxEntry {
	entry := NewSidAuxUsid(nexthop, blockLenBytes)
	raw := (*[20]byte)(unsafe.Pointer(entry))
	raw[17] = csidLenBytes
	return entry
}

// NewSidAuxReplaceVrf creates an aux entry for End.T with REPLACE-CSID:
// the VRF ifindex in the leading bytes (the l3vrf view, same aliasing as
// uT) plus the REPLACE geometry at offsets 16/17 (the usid view). The
// nexthop slot the ifindex aliases into stays otherwise zero -- the data
// plane only reads it as a nexthop for End.X(REP).
func NewSidAuxReplaceVrf(vrfIfindex uint32, blockLenBytes, csidLenBytes uint8) *SidAuxEntry {
	entry := NewSidAuxUsidVrf(vrfIfindex, blockLenBytes)
	raw := (*[20]byte)(unsafe.Pointer(entry))
	raw[17] = csidLenBytes
	return entry
}

// NewSidAuxUsidTarget adds an End.LBS/End.XLBS target block (RFC 9800
// Sec.7) to a usid-variant aux entry: the 16-byte block (bits beyond the
// length are zero) at offset 20 and its byte-aligned length at offset 36.
func NewSidAuxUsidTarget(base *SidAuxEntry, targetBlock [IPv6AddrLen]uint8, targetLenBytes uint8) *SidAuxEntry {
	// Enforce the contract here rather than trusting the caller: the data
	// plane composes DAs from all 16 bytes, so anything beyond the block
	// length must be zero.
	for i := int(targetLenBytes); i < len(targetBlock) && i < 16; i++ {
		targetBlock[i] = 0
	}
	raw := (*[40]byte)(unsafe.Pointer(base))
	copy(raw[20:36], targetBlock[:])
	raw[36] = targetLenBytes
	return base
}

// SidAuxUsidTargetData reads the target block back out of an aux entry.
func SidAuxUsidTargetData(entry *SidAuxEntry) (targetBlock [IPv6AddrLen]uint8, targetLenBytes uint8) {
	raw := (*[40]byte)(unsafe.Pointer(entry))
	copy(targetBlock[:], raw[20:36])
	return targetBlock, raw[36]
}

// SidAuxReplaceData reads the replace variant back out of an aux entry.
func SidAuxReplaceData(entry *SidAuxEntry) (nexthop [IPv6AddrLen]uint8, blockLenBytes, csidLenBytes uint8) {
	raw := (*[20]byte)(unsafe.Pointer(entry))
	return entry.Nexthop.Nexthop, raw[16], raw[17]
}

// SidAuxMarkVrfDevice records in an aux entry made by NewSidAuxL3Vrf,
// NewSidAuxUsidVrf or NewSidAuxReplaceVrf that its ifindex is a VRF device
// (l3vrf.vrf_device): the data plane then looks the SID's packets up in
// that VRF's table only. Set it only after checking the device is a VRF.
func SidAuxMarkVrfDevice(entry *SidAuxEntry) *SidAuxEntry {
	entry.Nexthop.Nexthop[4] = 1
	return entry
}

// SidAuxVrfDevice reports whether SidAuxMarkVrfDevice marked entry.
func SidAuxVrfDevice(entry *SidAuxEntry) bool {
	return entry.Nexthop.Nexthop[4] != 0
}

// SidAuxL3VrfData extracts the VRF ifindex from the l3vrf variant.
func SidAuxL3VrfData(entry *SidAuxEntry) uint32 {
	return binary.NativeEndian.Uint32(entry.Nexthop.Nexthop[0:4])
}

// SidAuxPluginRawMax is the capacity of the plugin_raw variant in
// sid_aux_entry and the pinned size of the union. Writes longer than this
// are rejected at the RPC layer so we never overflow the kernel-side union.
// Must match SID_AUX_PLUGIN_RAW_MAX in src/core/xdp_prog.h.
const SidAuxPluginRawMax = 256

// NewSidAuxPluginRaw creates an aux entry from a plugin-defined byte payload.
// raw may be shorter than SidAuxPluginRawMax; remaining bytes are zero.
// Callers (the RPC handler) must enforce len(raw) <= SidAuxPluginRawMax.
func NewSidAuxPluginRaw(raw []byte) *SidAuxEntry {
	entry := &SidAuxEntry{}
	dst := (*[SidAuxPluginRawMax]byte)(unsafe.Pointer(entry))[:]
	copy(dst, raw)
	return entry
}

// SidAuxPluginRawData returns the plugin payload of entry without its
// trailing zero bytes (at least one byte is kept): NewSidAuxPluginRaw of the
// result is entry again. How long the payload was written is not recorded.
func SidAuxPluginRawData(entry *SidAuxEntry) []byte {
	raw := (*[SidAuxPluginRawMax]byte)(unsafe.Pointer(entry))[:]
	n := len(raw)
	for n > 1 && raw[n-1] == 0 {
		n--
	}
	return bytes.Clone(raw[:n])
}

// SidAuxPluginRawEqual reports whether entry holds exactly what
// NewSidAuxPluginRaw(raw) writes: raw, then zeros to the end of the union.
// The struct's == skips its blank padding, which is where most of a plugin
// payload lives, so the bytes are compared directly.
func SidAuxPluginRawEqual(entry *SidAuxEntry, raw []byte) bool {
	if entry == nil || len(raw) > SidAuxPluginRawMax {
		return false
	}
	got := (*[SidAuxPluginRawMax]byte)(unsafe.Pointer(entry))
	want := (*[SidAuxPluginRawMax]byte)(unsafe.Pointer(NewSidAuxPluginRaw(raw)))
	return *got == *want
}

// NewSidAuxB6Policy creates an aux entry for End.B6/End.B6.Encaps
// Stores a full HeadendEntry in the b6_policy union variant.
func NewSidAuxB6Policy(policy *HeadendEntry) *SidAuxEntry {
	entry := &SidAuxEntry{}
	n := unsafe.Sizeof(*policy)
	src := (*[256]byte)(unsafe.Pointer(policy))[:n]
	dst := (*[256]byte)(unsafe.Pointer(entry))[:n]
	copy(dst, src)
	return entry
}

// SidAuxB6PolicyData extracts End.B6 policy from a SidAuxEntry
func SidAuxB6PolicyData(entry *SidAuxEntry) *HeadendEntry {
	result := &HeadendEntry{}
	n := unsafe.Sizeof(*result)
	src := (*[256]byte)(unsafe.Pointer(entry))[:n]
	dst := (*[256]byte)(unsafe.Pointer(result))[:n]
	copy(dst, src)
	return result
}

// ========== Service programming (proxy return circuits) ==========

// CreateServiceIngress binds a proxy return circuit {ifindex, vlan} to its
// service_ingress_map entry. ebpf.UpdateNoExist makes the draft's
// one-proxy-segment-per-IFACE-IN rule an atomic kernel-side check; a
// re-bind by the SAME owning SID (idempotent re-apply / CACHE update) is
// allowed and replaces the entry, returning the previous value so the
// caller can restore it if a later step of its transaction fails. A bind
// attempt by a different SID is a conflict while that SID is a proxy on
// this circuit. A binding whose SID is not (a crash between the bind and
// the SID write, or an unbind that failed) belongs to nobody and is taken
// over the same way. The callers serialize binds (SidFunctionServer.mu),
// so the owner cannot appear between the check and the update.
//
// An End.AD cache row learned on the circuit is dropped when another SID
// takes the circuit over: its outer header was learned by the SID that held
// the circuit before. A re-bind by the same SID keeps it, also one that
// changes the behavior or the inner type: the row was learned by the SID
// entry still live, which the caller replaces afterwards, so the caller
// drops it once that write succeeded (a failed write puts the old binding
// back, and End.AD drops return packets while the row is missing).
func (m *MapOperations) CreateServiceIngress(ifindex uint32, vlanID uint16, entry *ServiceIngressEntry) (*ServiceIngressEntry, error) {
	defer m.encapWrote(serviceIngressDst(entry)...)
	key := ServiceIngressKey{Ifindex: ifindex, VlanId: vlanID}
	err := m.objs.ServiceIngressMap.Update(&key, entry, ebpf.UpdateNoExist)
	if err == nil {
		return nil, nil
	}
	if !errors.Is(err, ebpf.ErrKeyExist) {
		return nil, fmt.Errorf("failed to put service ingress entry: %w", err)
	}
	var existing ServiceIngressEntry
	if err := m.objs.ServiceIngressMap.Lookup(&key, &existing); err != nil {
		// Raced with a concurrent unbind; surface the conflict rather
		// than retrying into someone else's window.
		return nil, fmt.Errorf("iface_in %d vlan %d is already bound to another proxy segment", ifindex, vlanID)
	}
	if existing.Sid != entry.Sid {
		owned, err := m.proxySIDOwnsCircuit(existing.Sid, key)
		if err != nil {
			return nil, err
		}
		if owned {
			return nil, fmt.Errorf("iface_in %d vlan %d is already bound to another proxy segment", ifindex, vlanID)
		}
	}
	if err := m.objs.ServiceIngressMap.Update(&key, entry, ebpf.UpdateAny); err != nil {
		return nil, fmt.Errorf("failed to update service ingress entry: %w", err)
	}
	if existing.Sid != entry.Sid {
		_ = m.objs.AdCacheMap.Delete(&key)
	}
	return &existing, nil
}

// DeleteAdCache drops the End.AD cache row of the circuit {ifindex, vlan};
// a missing row is no error.
func (m *MapOperations) DeleteAdCache(ifindex uint32, vlanID uint16) error {
	key := ServiceIngressKey{Ifindex: ifindex, VlanId: vlanID}
	return deleteMapKey(m.objs.AdCacheMap, &key)
}

// proxySIDOwnsCircuit reports whether the SID sid is a proxy SID (End.AS,
// End.AD, End.AM) whose return circuit is key. Proxy SIDs are /128, so the
// longest match of sid/128 is the SID's own entry when it exists.
func (m *MapOperations) proxySIDOwnsCircuit(sid [16]byte, key ServiceIngressKey) (bool, error) {
	lpm := LpmKeyV6{Prefixlen: 128, Addr: sid}
	var fn SidFunctionEntry
	if err := m.objs.SidFunctionMap.Lookup(&lpm, &fn); err != nil {
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("look up the SID bound to iface_in %d vlan %d: %w", key.Ifindex, key.VlanId, err)
	}
	if fn == heldSidEntry || fn.AuxIndex == 0 {
		return false, nil
	}
	switch vinberov1.Srv6LocalAction(fn.Action) {
	case vinberov1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_AS,
		vinberov1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_AD,
		vinberov1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_AM:
	default:
		return false, nil
	}
	var aux SidAuxEntry
	if err := m.objs.SidAuxMap.Lookup(uint32(fn.AuxIndex), &aux); err != nil {
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("look up the aux of the SID bound to iface_in %d vlan %d: %w", key.Ifindex, key.VlanId, err)
	}
	svc := SidAuxServiceData(&aux)
	return svc.IfaceIn == key.Ifindex && svc.VlanIn == key.VlanId, nil
}

// RestoreServiceIngress puts back a previously captured binding (rollback
// path of CreateServiceIngress's same-SID update).
func (m *MapOperations) RestoreServiceIngress(ifindex uint32, vlanID uint16, entry *ServiceIngressEntry) error {
	defer m.encapWrote(serviceIngressDst(entry)...)
	key := ServiceIngressKey{Ifindex: ifindex, VlanId: vlanID}
	if err := m.objs.ServiceIngressMap.Update(&key, entry, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("failed to restore service ingress entry: %w", err)
	}
	return nil
}

// DeleteServiceIngress unbinds a proxy return circuit and drops any End.AD
// cache learned on it (stale cached headers must not survive a rebind).
func (m *MapOperations) DeleteServiceIngress(ifindex uint32, vlanID uint16) error {
	key := ServiceIngressKey{Ifindex: ifindex, VlanId: vlanID}
	if err := m.objs.ServiceIngressMap.Delete(&key); err != nil {
		return fmt.Errorf("failed to delete service ingress entry: %w", err)
	}
	_ = m.objs.AdCacheMap.Delete(&key)
	return nil
}

// GetServiceIngress reads one proxy return circuit binding.
func (m *MapOperations) GetServiceIngress(ifindex uint32, vlanID uint16) (*ServiceIngressEntry, error) {
	key := ServiceIngressKey{Ifindex: ifindex, VlanId: vlanID}
	var entry ServiceIngressEntry
	if err := m.objs.ServiceIngressMap.Lookup(&key, &entry); err != nil {
		return nil, fmt.Errorf("service ingress entry not found for ifindex %d vlan %d: %w", ifindex, vlanID, err)
	}
	return &entry, nil
}

// SidAuxService mirrors the C union's service variant (End.AS/AD forward
// direction). Field order and packing must match struct sid_aux_entry's
// service member in src/core/xdp_prog.h byte-for-byte.
type SidAuxService struct {
	IfaceOut       uint32
	IfaceIn        uint32
	VlanIn         uint16
	InnerType      uint8
	Flags          uint8
	Dmac           [6]byte
	Smac           [6]byte
	HopLimitMargin uint8
	_              byte
}

// NewSidAuxService creates an aux entry for the service-programming
// forward direction.
func NewSidAuxService(svc *SidAuxService) *SidAuxEntry {
	entry := &SidAuxEntry{}
	n := unsafe.Sizeof(*svc)
	src := (*[SidAuxPluginRawMax]byte)(unsafe.Pointer(svc))[:n]
	dst := (*[SidAuxPluginRawMax]byte)(unsafe.Pointer(entry))[:n]
	copy(dst, src)
	return entry
}

// SidAuxServiceData extracts the service variant from a SidAuxEntry.
func SidAuxServiceData(entry *SidAuxEntry) *SidAuxService {
	result := &SidAuxService{}
	n := unsafe.Sizeof(*result)
	src := (*[SidAuxPluginRawMax]byte)(unsafe.Pointer(entry))[:n]
	dst := (*[SidAuxPluginRawMax]byte)(unsafe.Pointer(result))[:n]
	copy(dst, src)
	return result
}

// SidAuxServiceNameMax bounds the End.AN catalog name (an_meta variant,
// null-terminated in a 64-byte field).
const SidAuxServiceNameMax = 63

// NewSidAuxServiceName creates an End.AN aux entry carrying the NF-catalog
// service name. Callers must enforce len(name) <= SidAuxServiceNameMax.
func NewSidAuxServiceName(name string) *SidAuxEntry {
	entry := &SidAuxEntry{}
	dst := (*[SidAuxPluginRawMax]byte)(unsafe.Pointer(entry))[:SidAuxServiceNameMax]
	copy(dst, name)
	return entry
}

// SidAuxServiceNameData extracts the End.AN service name.
func SidAuxServiceNameData(entry *SidAuxEntry) string {
	raw := (*[SidAuxPluginRawMax]byte)(unsafe.Pointer(entry))[:SidAuxServiceNameMax+1]
	end := 0
	for end < len(raw) && raw[end] != 0 {
		end++
	}
	return string(raw[:end])
}

// SidAuxGtp6eData extracts GTP6.E variant fields from a SidAuxEntry
func SidAuxGtp6eData(entry *SidAuxEntry) (argsOffset uint8, srcAddr, dstAddr [IPv6AddrLen]uint8) {
	raw := (*[200]byte)(unsafe.Pointer(entry))
	argsOffset = raw[0]
	copy(srcAddr[:], raw[8:24])
	copy(dstAddr[:], raw[24:40])
	return
}

// SidAuxL2Data extracts L2 variant fields from a SidAuxEntry
func SidAuxL2Data(entry *SidAuxEntry) (bdID uint16, bridgeIfindex uint32) {
	bdID = binary.NativeEndian.Uint16(entry.Nexthop.Nexthop[0:2])
	bridgeIfindex = binary.NativeEndian.Uint32(entry.Nexthop.Nexthop[4:8])
	return
}

// SidAuxGtp4eData extracts GTP4.E variant fields from a SidAuxEntry
func SidAuxGtp4eData(entry *SidAuxEntry) (argsOffset uint8, gtpV4SrcAddr [IPv4AddrLen]uint8, v4srcFromOuter bool, v4srcPosition uint8) {
	argsOffset = entry.Nexthop.Nexthop[0]
	copy(gtpV4SrcAddr[:], entry.Nexthop.Nexthop[1:5])
	v4srcFromOuter = entry.Nexthop.Nexthop[5] != 0
	v4srcPosition = entry.Nexthop.Nexthop[6]
	return
}

// ParseCIDR parses a CIDR string and returns the IP and prefix length
func ParseCIDR(cidr string) (net.IP, int, error) {
	_, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		// Try parsing as a single IP address
		ip := net.ParseIP(cidr)
		if ip == nil {
			return nil, 0, fmt.Errorf("invalid CIDR or IP address: %s", cidr)
		}
		if ip.To4() != nil {
			return ip.To4(), 32, nil
		}
		return ip.To16(), 128, nil
	}
	ones, _ := ipnet.Mask.Size()
	return ipnet.IP, ones, nil
}

// ParseIPv6 parses an IPv6 address string
func ParseIPv6(addr string) ([IPv6AddrLen]uint8, error) {
	var result [IPv6AddrLen]uint8
	if addr == "" {
		return result, nil
	}
	ip := net.ParseIP(addr)
	if ip == nil {
		return result, fmt.Errorf("invalid IPv6 address: %s", addr)
	}
	ip = ip.To16()
	if ip == nil {
		return result, fmt.Errorf("invalid IPv6 address: %s", addr)
	}
	copy(result[:], ip)
	return result, nil
}

// ===== SID Function Map Operations =====

// allocAndPutBuiltinAux reserves an aux index under the builtin owner tag,
// writes aux to sid_aux_map at that index, and stamps entry.AuxIndex so
// the caller can chain a sid_function_map write at key. On failure the
// index is released unless the entry now at key refers to it (H15). A
// kept index goes with that entry (its removal or replacement frees it),
// or at a start where no entry refers to it (CollectUnreferencedBuiltinAux).
// Used from CreateSidFunction (aux != nil) and the in-place change;
// CreateSidFunctionWithAuxIndex consumes an aux index that is already
// owned by a plugin.
func (m *MapOperations) allocAndPutBuiltinAux(key *LpmKeyV6, entry *SidFunctionEntry, aux *SidAuxEntry) error {
	defer m.encapWrote(sidPolicyDst(entry, aux)...)
	idx, err := m.auxAlloc.AllocOwner(AuxOwnerBuiltin)
	if err != nil {
		return fmt.Errorf("failed to allocate aux index: %w", err)
	}
	// sid_function_entry.aux_index is u16; allocator capacity can in
	// principle exceed 65535 if the operator raised sid_aux_map size,
	// which would silently truncate. Reject before storing the truncated
	// value.
	release := func() {
		if !m.auxReferencedAt(key, idx) {
			if err := m.auxAlloc.FreeOwner(idx, AuxOwnerBuiltin); err != nil {
				m.releaseAuxAt(key, idx, m.sidNow())
			}
		}
	}
	if idx > math.MaxUint16 {
		release()
		return fmt.Errorf("aux index %d exceeds uint16 range; reduce sid_aux_map capacity below %d",
			idx, math.MaxUint16+1)
	}
	entry.AuxIndex = uint16(idx)
	if m.auxPutFault != nil {
		err = m.auxPutFault(idx)
	}
	if err == nil {
		err = m.objs.SidAuxMap.Put(idx, aux)
	}
	if err != nil {
		release()
		return fmt.Errorf("failed to put SID aux entry: %w", err)
	}
	return nil
}

// ErrNoSIDIdentity rejects an identity-taking install given no identity.
var ErrNoSIDIdentity = errors.New("a SID install must name what it is installed for")

// CreateSidFunction is CreateSidFunctionAs for an install that names no
// identity (sidhold.Anonymous), kept for tests. Production callers name
// theirs.
func (m *MapOperations) CreateSidFunction(triggerPrefix string, entry *SidFunctionEntry, aux *SidAuxEntry, owner OwnerTag) error {
	return m.createSidFunction(triggerPrefix, entry, aux, owner, sidhold.Anonymous, nil)
}

// CreateSidFunctionAs adds a SID function entry and optional aux data.
// owner is persisted to sid_function_owner_map so cross-owner mutation
// is rejected (see ErrEntryOwnerMismatch). An empty owner is rejected
// up front (see ErrEmptyOwner). id names what the SID is installed for
// (package sidhold); owner only says which kind of producer wrote it. An
// empty id is rejected (ErrNoSIDIdentity).
func (m *MapOperations) CreateSidFunctionAs(triggerPrefix string, entry *SidFunctionEntry, aux *SidAuxEntry, owner OwnerTag, id sidhold.Identity) error {
	if id == sidhold.Anonymous {
		return ErrNoSIDIdentity
	}
	return m.createSidFunction(triggerPrefix, entry, aux, owner, id, nil)
}

func (m *MapOperations) createSidFunction(triggerPrefix string, entry *SidFunctionEntry, aux *SidAuxEntry, owner OwnerTag, id sidhold.Identity, service *ReplaceServiceSID) error {
	if aux == nil && *entry == heldSidEntry {
		return ErrHeldMarkerEntry
	}
	key, err := buildInstallLpmKeyV6(triggerPrefix)
	if err != nil {
		return fmt.Errorf("failed to build LPM key: %w", err)
	}
	m.sidLifecycle.Lock()
	defer m.sidLifecycle.Unlock()
	// An upsert leaves the aux the superseded entry pointed at unreferenced
	// the moment the new entry lands; the plan remembers it.
	plan, err := m.planSidInstall(key, owner, id)
	if err != nil {
		return err
	}
	if aux != nil {
		if err := m.allocAndPutBuiltinAux(key, entry, aux); err != nil {
			return err
		}
	}
	if err := m.writeSidInstall(plan, entry); err != nil {
		// The aux write succeeded. Clear it before releasing the owner,
		// unless the live entry now refers to the index.
		if aux != nil {
			m.releaseAux(key, uint32(entry.AuxIndex))
		}
		return err
	}
	if service != nil {
		m.trackReplaceServiceLocked(*service)
	}
	m.releaseSupersededBuiltinAux(key, plan.superseded, entry.AuxIndex)
	return nil
}

// GetSidFunctionExact distinguishes an exact SID from a covering LPM entry.
// A lookup miss avoids a map walk; a hit is verified against the stored key.
func (m *MapOperations) GetSidFunctionExact(triggerPrefix string) (*SidFunctionEntry, bool, error) {
	key, err := buildLpmKeyV6(triggerPrefix)
	if err != nil {
		return nil, false, err
	}
	m.sidLifecycle.Lock()
	defer m.sidLifecycle.Unlock()
	entry, exists, err := m.exactSidFunctionEntry(key)
	if err != nil || !exists {
		return nil, false, err
	}
	return &entry, true, nil
}

// exactSidFunctionEntry returns the entry stored under exactly key.
//
// sid_function_map is an LPM trie, so Lookup may return a covering entry.
// An owner row is not proof of an exact dispatch: an interrupted deletion
// can leave only the owner behind. A hit is therefore checked against the
// stored keys (sidKeyStored), in a few lookups whatever the size of the
// map, both when deleting and when finding the aux superseded by an
// upsert. A key that is stored is its own longest match, so the hit is
// its entry. The caller holds sidLifecycle.
func (m *MapOperations) exactSidFunctionEntry(key *LpmKeyV6) (SidFunctionEntry, bool, error) {
	if m.sidReadFault != nil {
		if err := m.sidReadFault(); err != nil {
			return SidFunctionEntry{}, false, err
		}
	}
	var entry SidFunctionEntry
	if err := m.objs.SidFunctionMap.Lookup(key, &entry); err != nil {
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return SidFunctionEntry{}, false, nil
		}
		return SidFunctionEntry{}, false, fmt.Errorf("lookup SID function entry: %w", err)
	}
	stored, err := m.sidKeyStored(key)
	if err != nil {
		return SidFunctionEntry{}, false, fmt.Errorf("scan SID function map: %w", err)
	}
	if !stored {
		return SidFunctionEntry{}, false, nil
	}
	return entry, true, nil
}

// sidKeyStored reports whether key, with its address bytes, is a key of
// sid_function_map. NextKey (headendKeyPresent) matches the first
// Prefixlen bits only, as the trie does, which is the same question for
// every key whose other bits are zero: buildLpmKeyV6 masks them. Only an
// entry an earlier version installed from an IPv4 prefix keeps other bits
// (10.0.0.0/8 is stored as ::ffff:10.0.0.0/8, with the bits of ::/8), so a
// key that could share its bits with one, at most 32 bits long and all of
// them zero (sidKeyMayAlias), is compared with the stored keys by a walk
// instead. The caller holds sidLifecycle.
func (m *MapOperations) sidKeyStored(key *LpmKeyV6) (bool, error) {
	if sidKeyMayAlias(key) {
		return headendKeyListed(m.objs.SidFunctionMap, key)
	}
	return headendKeyPresent(m.objs.SidFunctionMap, key)
}

// sidKeyMayAlias reports whether key has the bits of a key an IPv4 prefix
// gives: at most 32 bits, all zero (the first 80 bits of an IPv4-mapped
// address are zero). Only such a key can share its bits with a stored key
// of other address bytes. No IPv4 prefix is installed any more
// (ValidateSIDPrefix), so the walks it asks for are for an entry an
// earlier version left or an IPv6 SID inside ::/32 (::/0, ::/16), which no
// locator gives.
func sidKeyMayAlias(key *LpmKeyV6) bool {
	return key.Prefixlen <= 8*IPv4AddrLen && lpmKeyCovers(key, &LpmKeyV6{})
}

// refuseSidAlias refuses an install at key while the trie holds the same
// prefix under other address bytes, which only an entry an earlier version
// installed from an IPv4 prefix has (0.0.0.0/0 under ::/0). The write would
// replace that entry and strand its aux and its rows, which are kept under
// the bytes it was installed with. Caller holds sidLifecycle.
func (m *MapOperations) refuseSidAlias(key *LpmKeyV6) error {
	k, e, found, err := m.sidAlias(key)
	if err != nil || !found {
		return err
	}
	if e == heldSidEntry { // deleted already: the hold has to end
		return m.heldSidAliasError(&k)
	}
	return fmt.Errorf("the SID installed as %s occupies %s: delete it first", lpmKeyV6ToString(&k), lpmKeyV6ToString(key))
}

// refuseHeldSidAlias is refuseSidAlias for a held entry only.
func (m *MapOperations) refuseHeldSidAlias(key *LpmKeyV6) error {
	k, e, found, err := m.sidAlias(key)
	if err != nil || !found || e != heldSidEntry {
		return err
	}
	return m.heldSidAliasError(&k)
}

// heldSidAliasError is the SIDHeldError of the held alias at k.
func (m *MapOperations) heldSidAliasError(k *LpmKeyV6) error {
	row, hasRow, err := m.sidIdentRow(k)
	if err != nil {
		return err
	}
	return m.heldError(k, row, hasRow)
}

// sidAlias finds the entry the trie holds for key's prefix under other
// address bytes. Caller holds sidLifecycle.
func (m *MapOperations) sidAlias(key *LpmKeyV6) (LpmKeyV6, SidFunctionEntry, bool, error) {
	var k LpmKeyV6
	var e SidFunctionEntry
	if !sidKeyMayAlias(key) {
		return k, e, false, nil // no IPv4 prefix has its bits
	}
	iter := m.objs.SidFunctionMap.Iterate()
	for iter.Next(&k, &e) {
		if k.Prefixlen == key.Prefixlen && k != *key && lpmKeyCovers(&k, key) {
			return k, e, true, nil
		}
	}
	if err := iter.Err(); err != nil {
		return k, e, false, fmt.Errorf("scan SID function map: %w", err)
	}
	return k, e, false, nil
}

// releaseSupersededBuiltinAux releases the aux index an upsert of the entry
// at key left behind (releaseReplacedAux): its decap-VRF grant is withdrawn
// before the index is freed. Plugin-owned indices are left alone; their
// lifecycle belongs to the PluginAux RPCs. newIdx guards the case where
// nothing actually changed. The caller holds sidLifecycle.
func (m *MapOperations) releaseSupersededBuiltinAux(key *LpmKeyV6, oldIdx, newIdx uint16) {
	if oldIdx == 0 || oldIdx == newIdx {
		return
	}
	m.releaseReplacedAux(key, uint32(oldIdx))
}

// CreateSidFunctionWithAuxIndex binds a SID function entry to an aux index
// already allocated by PluginAuxAlloc. The allocator lock is held across
// the owner verification and the sid_function_map write so a concurrent
// PluginAuxFree cannot reassign the index. expectedAuxOwner is the tag
// the caller believes owns the aux index (typically
// AuxOwnerPluginTag(mapType, slot)); mismatch returns ErrOwnerMismatch.
// entryOwner is the OwnerTag persisted to sid_function_owner_map so the
// entry itself participates in the same ownership scheme as builtin SIDs.
// It installs under sidhold.Anonymous and is kept for tests; production
// callers use CreateSidFunctionWithAuxIndexAs.
func (m *MapOperations) CreateSidFunctionWithAuxIndex(triggerPrefix string, entry *SidFunctionEntry, expectedAuxOwner string, entryOwner OwnerTag) error {
	return m.createSidFunctionWithAuxIndex(triggerPrefix, entry, expectedAuxOwner, entryOwner, sidhold.Anonymous)
}

// CreateSidFunctionWithAuxIndexAs is CreateSidFunctionWithAuxIndex for an
// install made for id (see CreateSidFunctionAs). An empty id is rejected
// (ErrNoSIDIdentity).
func (m *MapOperations) CreateSidFunctionWithAuxIndexAs(triggerPrefix string, entry *SidFunctionEntry, expectedAuxOwner string, entryOwner OwnerTag, id sidhold.Identity) error {
	if id == sidhold.Anonymous {
		return ErrNoSIDIdentity
	}
	return m.createSidFunctionWithAuxIndex(triggerPrefix, entry, expectedAuxOwner, entryOwner, id)
}

func (m *MapOperations) createSidFunctionWithAuxIndex(triggerPrefix string, entry *SidFunctionEntry, expectedAuxOwner string, entryOwner OwnerTag, id sidhold.Identity) error {
	if entry.AuxIndex == 0 {
		return fmt.Errorf("aux_index must be non-zero")
	}
	// Caller-side guard so the WithOwnerLocked verify does not surface as
	// a confusing "owned by X, caller \"\"" error.
	if expectedAuxOwner == "" {
		return fmt.Errorf("expectedAuxOwner must be non-empty")
	}
	key, err := buildInstallLpmKeyV6(triggerPrefix)
	if err != nil {
		return fmt.Errorf("failed to build LPM key: %w", err)
	}
	m.sidLifecycle.Lock()
	defer m.sidLifecycle.Unlock()

	// Binding a plugin aux over an entry that carried a builtin one leaves
	// that builtin index unreferenced, same as any other upsert.
	plan, err := m.planSidInstall(key, entryOwner, id)
	if err != nil {
		return err
	}
	if err := m.auxAlloc.WithOwnerLocked(uint32(entry.AuxIndex), expectedAuxOwner, func() error {
		return m.writeSidInstall(plan, entry)
	}); err != nil {
		return err
	}
	m.releaseSupersededBuiltinAux(key, plan.superseded, entry.AuxIndex)
	return nil
}

// AllocPluginAux reserves an index in the plugin_raw variant of sid_aux_map
// and tags it with owner. The caller must then write content via
// PutPluginAux; allocating and writing are split so a JSON-encode error
// leaves no half-populated entry behind.
func (m *MapOperations) AllocPluginAux(owner string) (uint32, error) {
	idx, err := m.auxAlloc.AllocOwner(owner)
	if err != nil {
		return 0, err
	}
	// Defense in depth: newIndexAllocator already clamps maxIndex to the
	// uint16 range, so this branch is unreachable today. Keep the explicit
	// guard so SidFunctionEntry.AuxIndex (uint16) can never silently
	// truncate the value we hand back to the caller.
	if idx > math.MaxUint16 {
		_ = m.auxAlloc.FreeOwner(idx, owner)
		return 0, fmt.Errorf("aux index %d exceeds uint16 range", idx)
	}
	return idx, nil
}

// PutPluginAux writes raw into sid_aux_map[idx] atomically w.r.t. the owner
// check: a racing Free cannot reassign idx between check and write. raw must
// be <= SidAuxPluginRawMax; shorter payloads are zero-padded on the wire.
func (m *MapOperations) PutPluginAux(idx uint32, raw []byte, owner string) error {
	if len(raw) > SidAuxPluginRawMax {
		return fmt.Errorf("%w: %d > %d", ErrAuxPayloadTooLarge, len(raw), SidAuxPluginRawMax)
	}
	return m.auxAlloc.WithOwnerLocked(idx, owner, func() error {
		entry := NewSidAuxPluginRaw(raw)
		if err := m.objs.SidAuxMap.Put(idx, entry); err != nil {
			return fmt.Errorf("failed to put plugin aux entry: %w", err)
		}
		return nil
	})
}

// GetPluginAux returns the raw bytes stored at idx after verifying owner,
// holding the allocator lock across the lookup so a racing Free cannot
// reassign idx mid-read. Returned slice length is SidAuxPluginRawMax.
func (m *MapOperations) GetPluginAux(idx uint32, owner string) ([]byte, error) {
	var raw []byte
	err := m.auxAlloc.WithOwnerLocked(idx, owner, func() error {
		var entry SidAuxEntry
		if err := m.objs.SidAuxMap.Lookup(idx, &entry); err != nil {
			return fmt.Errorf("failed to look up plugin aux entry: %w", err)
		}
		raw = make([]byte, SidAuxPluginRawMax)
		src := (*[SidAuxPluginRawMax]byte)(unsafe.Pointer(&entry))[:]
		copy(raw, src)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return raw, nil
}

// FreePluginAux zeroes sid_aux_map[idx] and releases the allocator slot in a
// single critical section: the idx cannot be re-allocated between the zero-
// write and the slot release. An index a SID refers to is kept
// (ErrAuxInUse); sidLifecycle is held so that no SID is bound to it in
// between.
func (m *MapOperations) FreePluginAux(idx uint32, owner string) error {
	m.sidLifecycle.Lock()
	defer m.sidLifecycle.Unlock()
	// The owner first: a caller that does not own idx is told that, not who
	// uses it.
	if err := m.auxAlloc.WithOwnerLocked(idx, owner, func() error { return nil }); err != nil {
		return err
	}
	key, used, err := m.auxReferrer(idx)
	if err != nil {
		return err
	}
	if used {
		return fmt.Errorf("%w: index %d is referenced by SID %s", ErrAuxInUse, idx, lpmKeyV6ToString(&key))
	}
	return m.freePluginAuxLocked(idx, owner)
}

// freePluginAuxLocked is FreePluginAux for an index known to be
// unreferenced. The caller holds sidLifecycle.
func (m *MapOperations) freePluginAuxLocked(idx uint32, owner string) error {
	return m.auxAlloc.WithOwnerLocked(idx, owner, func() error {
		if m.auxZeroFault != nil {
			if err := m.auxZeroFault(idx); err != nil {
				return fmt.Errorf("failed to zero plugin aux entry %d: %w", idx, err)
			}
		}
		var zero SidAuxEntry
		if err := m.objs.SidAuxMap.Put(idx, &zero); err != nil {
			return fmt.Errorf("failed to zero plugin aux entry %d: %w", idx, err)
		}
		return m.auxAlloc.freeOwnerLocked(idx)
	})
}

// FailPluginAuxZeroForTest makes the zero-write of a plugin aux index that
// FreePluginAux or FreeAllByOwner frees fail with err for the indices fail
// selects (nil err restores it). Only tests call it.
func (m *MapOperations) FailPluginAuxZeroForTest(err error, fail func(idx uint32) bool) {
	m.sidLifecycle.Lock()
	defer m.sidLifecycle.Unlock()
	if err == nil {
		m.auxZeroFault = nil
		return
	}
	m.auxZeroFault = func(idx uint32) error {
		if fail(idx) {
			return err
		}
		return nil
	}
}

// DeleteSidFunction removes a SID function entry after verifying that
// requester owns it. Cross-owner deletes return ErrEntryOwnerMismatch.
// Use ForceDeleteSidFunction for migration / force-override paths.
func (m *MapOperations) DeleteSidFunction(triggerPrefix string, requester OwnerTag) error {
	_, err := m.deleteSidFunctionInternal(triggerPrefix, requester, false)
	return err
}

// RemoveSidFunction is DeleteSidFunction that also reports whether this
// call removed a SID: false when the key was absent or already held, true
// once the entry is gone even if a later step returns an error. A
// caller that acts on what it read before the call (a flush's count, a
// proxy SID's return circuit) acts only on true, since another writer may
// have removed the SID in between.
func (m *MapOperations) RemoveSidFunction(triggerPrefix string, requester OwnerTag) (bool, error) {
	return m.deleteSidFunctionInternal(triggerPrefix, requester, false)
}

// ForceDeleteSidFunction removes a SID function entry regardless of
// recorded owner. Reserved for operator escape hatches and the implicit
// scope=all flush path; everyday RPC/BGP paths should use DeleteSidFunction.
func (m *MapOperations) ForceDeleteSidFunction(triggerPrefix string) error {
	_, err := m.deleteSidFunctionInternal(triggerPrefix, "", true)
	return err
}

func (m *MapOperations) deleteSidFunctionInternal(triggerPrefix string, requester OwnerTag, force bool) (bool, error) {
	key, err := buildLpmKeyV6(triggerPrefix)
	if err != nil {
		return false, fmt.Errorf("failed to build LPM key: %w", err)
	}
	m.sidLifecycle.Lock()
	removed, err := m.deleteSidFunctionLocked(key, triggerPrefix, requester, force, true)
	notify := m.sidRemoved
	m.sidLifecycle.Unlock()
	if removed && notify != nil {
		notify(sidKeyPrefix(key).Addr())
	}
	return removed, err
}

func (m *MapOperations) deleteSidFunctionLocked(key *LpmKeyV6, triggerPrefix string, requester OwnerTag, force, allowHold bool) (bool, error) {
	if !force {
		if _, err := checkEntryOwner(m.sidFunctionOwners, key, requester); err != nil {
			return false, err
		}
	}

	// A retry can find an absent entry with a remaining owner row. An LPM
	// lookup alone would then return a covering SID and revoke its grant
	// before the delete discovers the miss. Resolve the exact prefix first.
	cur, exists, err := m.exactSidFunctionEntry(key)
	if err != nil {
		return false, err
	}
	if m.sidHeldLocked(key, cur, exists) {
		return false, nil
	}
	holding := allowHold && m.sidHoldTime > 0 && m.sidIdents != nil
	if exists && holding && sidHoldable(key) {
		return m.holdSidLocked(key, cur)
	}
	auxIndex := cur.AuxIndex

	// Withdraw any decap-VRF grant keyed by this aux index first, while the SID
	// entry and its owner are still present. The grant is keyed by aux index,
	// so a freed-then-reused index would otherwise let a stale grant apply to
	// an unrelated SID; this is the catch-all for every delete path
	// (ForceDeleteSidFunction and any direct DeleteSidFunction), not just the
	// control-plane's own grant-aware release. A SID that never carried a grant
	// is a no-op here.
	//
	// It runs before the entry is deleted so a failure is retriable: returning
	// now leaves the entry, its owner and the aux index intact, so the next
	// delete re-enters this path. Deleting the entry first and failing here
	// would strand the grant and the index forever, because hasEntry would then
	// be false on every retry.
	if auxIndex != 0 {
		if err := m.DeleteEndtVRFGrant(uint32(auxIndex)); err != nil {
			return false, fmt.Errorf("withdraw decap-VRF grant for aux %d: %w", auxIndex, err)
		}
	}

	// The trie compares only the first Prefixlen bits, so a delete of an
	// absent key could remove another SID: 0.0.0.0/0 has the bits of ::/0.
	existed := false
	if exists {
		if existed, err = deleteMapKeyExisted(m.objs.SidFunctionMap, key); err != nil {
			return false, fmt.Errorf("failed to delete SID function entry: %w", err)
		}
		m.sidKeyDeleted(key)
	}
	if existed && holding {
		m.sidLog().Info("SID shorter than the shortest held prefix deleted at once, not held",
			zap.String("prefix", triggerPrefix), zap.Int("min_held_prefix_len", minHeldSidPrefixLen))
	}

	// Plugin-owned aux is NOT freed here — the plugin path (PluginAuxFree
	// RPC) owns that lifecycle, so SID delete just unbinds the reference.
	// Builtin aux is freed in lockstep with the zero-write so a racing
	// PluginAuxFree → PluginAuxAlloc cannot reassign idx between the
	// owner check and the map op. Under the SID lock, the delete that just
	// succeeded is the read of the entry H15 asks for: the key no longer
	// refers to idx.
	if existed && auxIndex != 0 {
		if err := m.freeBuiltinAux(uint32(auxIndex)); err != nil {
			m.releaseAuxAt(key, uint32(auxIndex), m.sidNow())
		}
	}
	// Cleanup follows the successful main-map deletion even if removing its
	// owner row fails. A retry can no longer recover the removed aux index.
	if err := m.deleteSidOwnerRow(key); err != nil {
		// The SID is gone all the same: report it removed, so the caller
		// still unbinds what it read for it.
		return existed, fmt.Errorf("failed to delete SID function owner: %w", err)
	}
	// The SID is gone: a row left behind means nothing (deleted at start,
	// or before the next create at this key).
	if err := m.deleteSidIdentRow(key); err != nil {
		m.sidLog().Warn("SID identity row left after a removal", zap.String("prefix", triggerPrefix), zap.Error(err))
	}
	return existed, nil
}

// deleteSidOwnerRow deletes the owner row of a removed SID
// (ownerDeleteFault lets tests fail it).
func (m *MapOperations) deleteSidOwnerRow(key *LpmKeyV6) error {
	if m.ownerDeleteFault != nil {
		if err := m.ownerDeleteFault(); err != nil {
			return err
		}
	}
	return m.sidFunctionOwners.Delete(key)
}

// FailSidOwnerDeleteForTest makes the owner-row delete of the next SID
// removals fail with err (nil restores it). Only tests call it: it lets a
// test outside this package reach the state where the entry is gone and
// the owner row is not.
func (m *MapOperations) FailSidOwnerDeleteForTest(err error) {
	m.sidLifecycle.Lock()
	defer m.sidLifecycle.Unlock()
	if err == nil {
		m.ownerDeleteFault = nil
		return
	}
	m.ownerDeleteFault = func() error { return err }
}

// GetSidFunction retrieves a SID function entry from the map
func (m *MapOperations) GetSidFunction(triggerPrefix string) (*SidFunctionEntry, error) {
	key, err := buildLpmKeyV6(triggerPrefix)
	if err != nil {
		return nil, fmt.Errorf("failed to build LPM key: %w", err)
	}

	var entry SidFunctionEntry
	if err := m.objs.SidFunctionMap.Lookup(key, &entry); err != nil {
		return nil, fmt.Errorf("failed to lookup SID function entry: %w", err)
	}
	if entry == heldSidEntry {
		// R18: the longest match is a held address. Its packets are dropped
		// even where a shorter SID covers it, so no SID serves the prefix.
		return nil, fmt.Errorf("lookup SID function entry: %s is a held address: %w", triggerPrefix, ebpf.ErrKeyNotExist)
	}
	return &entry, nil
}

// GetSidAux retrieves a SID aux entry by index
func (m *MapOperations) GetSidAux(index uint32) (*SidAuxEntry, error) {
	var aux SidAuxEntry
	if err := m.objs.SidAuxMap.Lookup(index, &aux); err != nil {
		return nil, fmt.Errorf("failed to lookup SID aux entry: %w", err)
	}
	return &aux, nil
}

// PutEndtVRFGrant records that the plugin-dispatched SID whose dispatch
// entry carries auxIndex may decapsulate End.DT4/DT6/DT46 into vrfIfindex.
//
// The built-in End.DT behaviors read this map after a plugin handoff, when
// the discriminator has nulled the SID's own aux (its plugin_raw bytes must
// not be reinterpreted as a VRF ifindex). The map is host-written and
// BPF_F_RDONLY_PROG, so a plugin cannot forge a grant even in its own ELF.
// The control plane writes one per DecapVRF SID at install and deletes it at
// release; a SID with no grant fails closed (drop) in the data plane.
func (m *MapOperations) PutEndtVRFGrant(auxIndex, vrfIfindex uint32) error {
	if auxIndex == 0 {
		return fmt.Errorf("endt vrf grant: aux index must be non-zero")
	}
	val := BpfPluginEndtVrf{VrfIfindex: vrfIfindex}
	if err := m.objs.PluginEndtVrfMap.Put(auxIndex, &val); err != nil {
		return fmt.Errorf("failed to put endt vrf grant: %w", err)
	}
	return nil
}

// EndtVRFGrantReferences reports whether any decap-VRF grant points at
// vrfIfindex, returning one referencing aux index for the message. It is the
// VRF-delete guard for plugin-dispatched decap: a built-in End.DT* SID keeps
// its VRF in l3vrf aux, but a plugin handoff keeps it here, so deleting a VRF
// device with a live grant would dangle it and, once the ifindex is reused,
// send that plugin's decap into another routing domain.
func (m *MapOperations) EndtVRFGrantReferences(vrfIfindex uint32) (uint32, bool, error) {
	if vrfIfindex == 0 {
		return 0, false, nil
	}
	var (
		auxIndex uint32
		val      BpfPluginEndtVrf
	)
	iter := m.objs.PluginEndtVrfMap.Iterate()
	for iter.Next(&auxIndex, &val) {
		if val.VrfIfindex == vrfIfindex {
			return auxIndex, true, nil
		}
	}
	if err := iter.Err(); err != nil {
		return 0, false, fmt.Errorf("iterate endt vrf grants: %w", err)
	}
	return 0, false, nil
}

// DeleteEndtVRFGrant removes the grant for auxIndex. A missing key is not an
// error: the caller deletes the grant before it frees the aux index, so a
// re-run over a set that never carried a grant is a no-op.
func (m *MapOperations) DeleteEndtVRFGrant(auxIndex uint32) error {
	if m.grantDeleteFault != nil {
		if err := m.grantDeleteFault(auxIndex); err != nil {
			return err
		}
	}
	if err := m.objs.PluginEndtVrfMap.Delete(auxIndex); err != nil {
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return nil
		}
		return fmt.Errorf("failed to delete endt vrf grant: %w", err)
	}
	return nil
}

// ListSidFunctions returns all SID function entries. A walk reads each
// entry with a lookup after its key, and a lookup of a key removed in
// between answers with the entry of a SID that covers it. Every write of
// the map is counted in sidWrites under sidLifecycle, so a walk made
// without the lock is kept only when no write came during it; otherwise it
// is made again, and after sidListTries walks once more under the lock. A
// listing so holds up the SID writers only while they keep writing.
func (m *MapOperations) ListSidFunctions() (map[string]*SidFunctionEntry, error) {
	for range sidListTries {
		before := m.sidWriteCount()
		result, err := m.walkSidFunctions()
		if m.sidWriteCount() != before {
			continue // a write came during the walk
		}
		return result, err
	}
	m.sidLifecycle.Lock()
	defer m.sidLifecycle.Unlock()
	return m.walkSidFunctions()
}

// sidListTries is how many walks ListSidFunctions makes without
// sidLifecycle before it takes the lock for one.
const sidListTries = 3

// sidWriteCount reads sidWrites. It takes sidLifecycle, so a write being
// made when it is called is counted.
func (m *MapOperations) sidWriteCount() uint64 {
	m.sidLifecycle.Lock()
	defer m.sidLifecycle.Unlock()
	return m.sidWrites
}

// sidListStep, set only by tests, runs at each key of a SID listing's walk.
var sidListStep func(key LpmKeyV6)

// walkSidFunctions reads every entry of sid_function_map in one walk. The
// caller holds sidLifecycle, or checks sidWrites around the walk.
func (m *MapOperations) walkSidFunctions() (map[string]*SidFunctionEntry, error) {
	result := make(map[string]*SidFunctionEntry)

	var key LpmKeyV6
	var entry SidFunctionEntry
	iter := m.objs.SidFunctionMap.Iterate()

	for iter.Next(&key, &entry) {
		if sidListStep != nil {
			sidListStep(key)
		}
		if entry == heldSidEntry {
			continue // R18: a held address is not a SID (ListSidHolds shows it)
		}
		prefix := lpmKeyV6ToString(&key)
		entryCopy := entry
		result[prefix] = &entryCopy
	}

	if err := iter.Err(); err != nil {
		return nil, fmt.Errorf("failed to iterate SID function map: %w", err)
	}
	return result, nil
}

// SidSnapshot is a SID with the aux its entry refers to, read together.
type SidSnapshot struct {
	Entry    SidFunctionEntry
	Aux      *SidAuxEntry // nil when the entry has none
	AuxOwner string       // who owns Entry.AuxIndex, see AuxIndexOwner
}

// GetSidSnapshot returns the SID installed at exactly triggerPrefix with its
// aux; false when there is none or the address is held. Reading the aux after
// GetSidFunctionExact could meet an index that has gone to another SID in
// between.
func (m *MapOperations) GetSidSnapshot(triggerPrefix string) (SidSnapshot, bool, error) {
	key, err := buildLpmKeyV6(triggerPrefix)
	if err != nil {
		return SidSnapshot{}, false, err
	}
	m.sidLifecycle.Lock()
	defer m.sidLifecycle.Unlock()
	entry, exists, err := m.exactSidFunctionEntry(key)
	if err != nil || !exists || entry == heldSidEntry {
		return SidSnapshot{}, false, err
	}
	return m.sidSnapshotLocked(triggerPrefix, entry), true, nil
}

// ListSidSnapshots is ListSidFunctions with each SID's aux, all read while
// no SID changes.
func (m *MapOperations) ListSidSnapshots() (map[string]SidSnapshot, error) {
	m.sidLifecycle.Lock()
	defer m.sidLifecycle.Unlock()
	entries, err := m.walkSidFunctions()
	if err != nil {
		return nil, err
	}
	out := make(map[string]SidSnapshot, len(entries))
	for prefix, entry := range entries {
		out[prefix] = m.sidSnapshotLocked(prefix, *entry)
	}
	return out, nil
}

// sidSnapshotLocked reads the aux of entry. An aux that cannot be read (an
// entry written outside the API with an index past sid_aux_map) leaves Aux
// nil, so the SID is still reported, without its aux, and one such entry
// does not fail a whole List.
func (m *MapOperations) sidSnapshotLocked(prefix string, entry SidFunctionEntry) SidSnapshot {
	snap := SidSnapshot{Entry: entry}
	if entry.AuxIndex == 0 {
		return snap
	}
	aux, err := m.GetSidAux(uint32(entry.AuxIndex))
	if err != nil {
		m.sidLog().Warn("SID reported without its aux", zap.String("prefix", prefix),
			zap.Uint16("aux_index", entry.AuxIndex), zap.Error(err))
		return snap
	}
	snap.Aux, snap.AuxOwner = aux, m.AuxIndexOwner(uint32(entry.AuxIndex))
	return snap
}

// ===== Stats Map Operations =====

const StatsMax = 60

var StatsCounterName = [StatsMax]string{
	"RX_PACKETS", "PASS", "DROP", "REDIRECT", "ABORTED",
	"SPLIT_HORIZON_TX", "SPLIT_HORIZON_RX", "NON_DF_DROP",
	"BUM_XDP_FLOOD", "BUM_XDP_LOCAL_FLOOD", "BUM_XDP_FALLBACK",
	"BUM_EGRESS_TX", "BUM_EGRESS_DROP", "BUM_UPLINK_MISMATCH",
	"BUM_PLAN_STALE", "BUM_PLAN_SURPLUS", "BUM_SHARED_BUFFER",
	"BUM_EGRESS_NO_NEIGH", "BUM_XDP_META_FAIL",
	"DECAP_REDIRECT", "DECAP_FIB_DROP", "DECAP_KERNEL", "DECAP_NOT_HANDED",
	"DECAP_META_FAIL", "DECAP_TC_NEIGH",
	"ADJ_HANDED", "ADJ_DROP", "ADJ_META_FAIL", "ADJ_TC_NEIGH",
	"VRF_DENY_DROP", "VLAN_UNMAPPED_DROP", "PKT_PARSE_DROP", "SRH_INVALID_DROP",
	"HOP_LIMIT_DROP", "ENCAP_FIB_DROP", "ENCAP_NO_NEIGH_PASS", "ECMP_DEAD_DROP",
	"DECAP_PROTO_DROP", "USID_DROP", "REPLACE_CSID_DROP", "GTP_DROP",
	"SERVICE_PROXY_DROP", "L2_HAIRPIN_DROP",
	"REDIRECT_TC_HANDED", "REDIRECT_TC_META_FAIL", "REDIRECT_TC_TX",
	"ES_FLOOD_HANDED", "ES_FLOOD_META_FAIL", "ES_FLOOD_TC_TX",
	"SLOT_EMPTY_DROP", "SEGMENTS_LEFT_DROP", "L2_NO_FLOOD_DROP",
	"LOCAL_HANDOFF_DROP",
	"BUM_TC_COPY_DROP", "BUM_TC_CLONE_FAIL",
	"HOP_LIMIT_KERNEL",
	"CSID_END", "CSID_FOLD", "CSID_FOLD_FALLBACK",
	"HOP_LIMIT_PASS",
}

type AggregatedStats struct {
	Name    string
	Packets uint64
	Bytes   uint64
}

// aggregatePerCPUMap iterates keys 0..max-1 of a PERCPU_ARRAY whose value
// type is BpfStatsEntry, aggregates the per-CPU packets/bytes per key, and
// invokes emit(key, packets, bytes) for each. Shared by stats_map and
// slot_stats_* reads.
func aggregatePerCPUMap(m *ebpf.Map, max uint32, emit func(key, packets, bytes uint64)) error {
	for i := uint32(0); i < max; i++ {
		var perCPU []BpfStatsEntry
		if err := m.Lookup(i, &perCPU); err != nil {
			return fmt.Errorf("slot %d: %w", i, err)
		}
		var p, b uint64
		for _, c := range perCPU {
			p += c.Packets
			b += c.Bytes
		}
		emit(uint64(i), p, b)
	}
	return nil
}

// resetPerCPUMap zeros all per-CPU entries of a PERCPU_ARRAY stats map.
func resetPerCPUMap(m *ebpf.Map, max uint32) error {
	numCPUs, err := ebpf.PossibleCPU()
	if err != nil {
		return fmt.Errorf("failed to get CPU count: %w", err)
	}
	zeros := make([]BpfStatsEntry, numCPUs)
	for i := uint32(0); i < max; i++ {
		if err := m.Put(i, zeros); err != nil {
			return fmt.Errorf("slot %d: %w", i, err)
		}
	}
	return nil
}

// ReadStats reads the PERCPU_ARRAY stats_map and aggregates per-CPU values
func (m *MapOperations) ReadStats() ([]AggregatedStats, error) {
	result := make([]AggregatedStats, StatsMax)
	err := aggregatePerCPUMap(m.objs.StatsMap, StatsMax, func(i, p, b uint64) {
		result[i] = AggregatedStats{Name: StatsCounterName[i], Packets: p, Bytes: b}
	})
	if err != nil {
		return nil, fmt.Errorf("stats_map: %w", err)
	}
	return result, nil
}

// ResetStats zeros all per-CPU stats counters.
func (m *MapOperations) ResetStats() error {
	if err := resetPerCPUMap(m.objs.StatsMap, StatsMax); err != nil {
		return fmt.Errorf("stats_map: %w", err)
	}
	return nil
}

// ===== Per-slot Stats Map Operations =====

// SlotStats*Max mirror the BPF-side slot_stats_* maps in
// src/core/xdp_stats.h. Must match the C constants.
const (
	SlotStatsEndpointMax  = 64
	SlotStatsHeadendMax   = 32
	SlotStatsSvcReturnMax = 8
	MapTypeServiceReturn  = "service_return" // slot-stats map type (not plugin-registrable)
)

// SlotStatsEntry is a per-slot invocation counter record.
type SlotStatsEntry struct {
	MapType string
	Slot    uint32
	Packets uint64
	Bytes   uint64
}

func (m *MapOperations) slotStatsTarget(mapType string) (ebpfMap *ebpf.Map, max uint32, err error) {
	switch mapType {
	case MapTypeEndpoint:
		return m.objs.SlotStatsEndpoint, SlotStatsEndpointMax, nil
	case MapTypeHeadendV4:
		return m.objs.SlotStatsHeadendV4, SlotStatsHeadendMax, nil
	case MapTypeHeadendV6:
		return m.objs.SlotStatsHeadendV6, SlotStatsHeadendMax, nil
	case MapTypeHeadendL2:
		return m.objs.SlotStatsHeadendL2, SlotStatsHeadendMax, nil
	case MapTypeServiceReturn:
		return m.objs.SlotStatsServiceReturn, SlotStatsSvcReturnMax, nil
	default:
		return nil, 0, fmt.Errorf("unknown slot stats map type: %s", mapType)
	}
}

// ReadSlotStats reads one of the slot_stats_* PERCPU_ARRAYs and aggregates
// each slot's per-CPU values.
func (m *MapOperations) ReadSlotStats(mapType string) ([]SlotStatsEntry, error) {
	ebpfMap, max, err := m.slotStatsTarget(mapType)
	if err != nil {
		return nil, err
	}
	out := make([]SlotStatsEntry, 0, max)
	err = aggregatePerCPUMap(ebpfMap, max, func(i, p, b uint64) {
		out = append(out, SlotStatsEntry{
			MapType: mapType,
			Slot:    uint32(i),
			Packets: p,
			Bytes:   b,
		})
	})
	if err != nil {
		return nil, fmt.Errorf("%s: %w", mapType, err)
	}
	return out, nil
}

// ResetSlotStats zeros all per-CPU entries of a single slot stats map.
func (m *MapOperations) ResetSlotStats(mapType string) error {
	ebpfMap, max, err := m.slotStatsTarget(mapType)
	if err != nil {
		return err
	}
	if err := resetPerCPUMap(ebpfMap, max); err != nil {
		return fmt.Errorf("%s: %w", mapType, err)
	}
	return nil
}

// ===== Headend V4 Map Operations =====

// CreateHeadendV4 adds a headend v4 entry in the global VRF. owner is
// persisted to headend_v4_owner_map; empty owner returns ErrEmptyOwner,
// cross-owner write returns ErrEntryOwnerMismatch.
func (m *MapOperations) CreateHeadendV4(triggerPrefix string, entry *HeadendEntry, owner OwnerTag) error {
	return m.CreateHeadendV4In(globalVRF, triggerPrefix, entry, owner)
}

// CreateHeadendV4In is CreateHeadendV4 for the entry of triggerPrefix in
// VRF vrfID. The same prefix in two VRFs is two entries with their own owners.
func (m *MapOperations) CreateHeadendV4In(vrfID uint32, triggerPrefix string, entry *HeadendEntry, owner OwnerTag) error {
	defer m.encapWrote(m.headendDsts(entry)...)
	key, err := BuildHeadendV4Key(vrfID, triggerPrefix)
	if err != nil {
		return fmt.Errorf("failed to build LPM key: %w", err)
	}
	m.headendLifecycle.Lock()
	defer m.headendLifecycle.Unlock()
	alreadyOwned, err := checkEntryOwner(m.headendV4Owners, key, owner)
	if err != nil {
		return err
	}
	prefix := netip.PrefixFrom(netip.AddrFrom4(key.Addr), int(key.Prefixlen-headendKeyVRFBits))
	entry = m.withLocalCover(vrfID, prefix, entry)
	return putMainAndOwner(m.objs.HeadendV4Map, m.headendV4Owners, key, entry, owner, alreadyOwned, "headend v4", nil, m)
}

// DeleteHeadendV4 removes a headend v4 entry of the global VRF after
// verifying the caller owns it. Cross-owner deletes return
// ErrEntryOwnerMismatch. Use ForceDeleteHeadendV4 for migration /
// force-override paths.
func (m *MapOperations) DeleteHeadendV4(triggerPrefix string, requester OwnerTag) error {
	return m.DeleteHeadendV4In(globalVRF, triggerPrefix, requester)
}

// DeleteHeadendV4In is DeleteHeadendV4 for the entry in VRF vrfID.
func (m *MapOperations) DeleteHeadendV4In(vrfID uint32, triggerPrefix string, requester OwnerTag) error {
	return m.deleteHeadendV4Internal(vrfID, triggerPrefix, requester, false)
}

// ForceDeleteHeadendV4 removes a headend v4 entry of the global VRF
// regardless of recorded owner.
func (m *MapOperations) ForceDeleteHeadendV4(triggerPrefix string) error {
	return m.deleteHeadendV4Internal(globalVRF, triggerPrefix, "", true)
}

func (m *MapOperations) deleteHeadendV4Internal(vrfID uint32, triggerPrefix string, requester OwnerTag, force bool) error {
	key, err := BuildHeadendV4Key(vrfID, triggerPrefix)
	if err != nil {
		return fmt.Errorf("failed to build LPM key: %w", err)
	}
	m.headendLifecycle.Lock()
	defer m.headendLifecycle.Unlock()
	_, err = deleteHeadendKey(m.objs.HeadendV4Map, m.headendV4Owners, key, requester, force, "v4")
	return err
}

// GetHeadendV4 retrieves a headend v4 entry of the global VRF.
func (m *MapOperations) GetHeadendV4(triggerPrefix string) (*HeadendEntry, error) {
	return m.GetHeadendV4In(globalVRF, triggerPrefix)
}

// GetHeadendV4In retrieves the entry covering triggerPrefix in VRF vrfID.
// The VRF always matches in full, so an entry of another VRF never answers.
func (m *MapOperations) GetHeadendV4In(vrfID uint32, triggerPrefix string) (*HeadendEntry, error) {
	key, err := BuildHeadendV4Key(vrfID, triggerPrefix)
	if err != nil {
		return nil, fmt.Errorf("failed to build LPM key: %w", err)
	}

	var entry HeadendEntry
	if err := m.objs.HeadendV4Map.Lookup(key, &entry); err != nil {
		return nil, fmt.Errorf("failed to lookup headend v4 entry: %w", err)
	}
	return &entry, nil
}

// ListHeadendV4 returns the headend v4 entries of the global VRF (vrf_id
// 0), keyed by trigger prefix. ListHeadendV4IDs lists every VRF.
func (m *MapOperations) ListHeadendV4() (map[string]*HeadendEntry, error) {
	all, err := m.ListHeadendV4IDs()
	if err != nil {
		return nil, err
	}
	return globalOnly(all), nil
}

// ListHeadendV4IDs returns the headend v4 entries of every VRF.
func (m *MapOperations) ListHeadendV4IDs() (map[HeadendID]*HeadendEntry, error) {
	return listHeadend[HeadendV4Key](&m.headendLifecycle, m.objs.HeadendV4Map, "v4")
}

// HeadendV4Capacity is how many entries headend_v4_map holds at most, in
// every VRF together.
func (m *MapOperations) HeadendV4Capacity() int { return int(m.objs.HeadendV4Map.MaxEntries()) }

// HeadendV6Capacity is how many entries headend_v6_map holds at most, in
// every VRF together.
func (m *MapOperations) HeadendV6Capacity() int { return int(m.objs.HeadendV6Map.MaxEntries()) }

// ===== MUP Uplink V4 Map Operations (BGP MUP T2ST / F-TEID) =====

// buildMupUplinkV4Key assembles the LPM_TRIE key for mup_uplink_v4_map.
// instance is the vrf_id the session belongs to (0 = the global VRF; the data
// plane resolves it from the packet's ingress AC via ingress_vrf_map, carried
// in tailcall_ctx.vrf_id), stored big-endian and always fully
// matched. endpoint is the GTP-U outer destination (the N3/UPF endpoint,
// always a full /32); teid is the GTP-U TEID and teidPrefixBits (0..32) is how
// many of its high-order bits are significant — BGP MUP T2ST carries the TEID
// as a variable-length prefix, so teidPrefixBits == EndpointAddressLength - 32.
// prefixlen = 64 + teidPrefixBits. teid is stored network byte order and masked
// to the prefix so the insert/delete key is canonical.
func buildMupUplinkV4Key(instance uint32, endpoint string, teid uint32, teidPrefixBits uint8) (*MupUplinkV4Key, error) {
	if teidPrefixBits > 32 {
		return nil, fmt.Errorf("mup uplink teid prefix bits %d exceeds 32", teidPrefixBits)
	}
	ep, err := ParseIPv4Optional(endpoint)
	if err != nil {
		return nil, fmt.Errorf("mup uplink endpoint: %w", err)
	}
	if ep == ([IPv4AddrLen]uint8{}) {
		return nil, fmt.Errorf("mup uplink endpoint is required")
	}
	key := &MupUplinkV4Key{Prefixlen: 64 + uint32(teidPrefixBits)}
	binary.BigEndian.PutUint32(key.Instance[:], instance)
	copy(key.Endpoint[:], ep[:])
	// Mask the TEID to its prefix bits so the insert/delete key is canonical.
	// Go shift semantics fold the edge cases into one expression: a shift count
	// >= width yields 0 (teidPrefixBits == 0) and a count of 0 is a no-op
	// (teidPrefixBits == 32). teidPrefixBits > 32 is rejected above.
	masked := teid & (^uint32(0) << (32 - teidPrefixBits))
	binary.BigEndian.PutUint32(key.Teid[:], masked)
	return key, nil
}

// CreateMupUplinkV4 installs an F-TEID uplink session entry (BGP MUP T2ST,
// draft-mpmz-bess-mup-safi): GTP-U whose {endpoint, TEID-prefix} matches is
// transformed by the H.M.GTP4.D_TEID behavior into SRv6 toward entry's segment
// list (the direct SID). teidPrefixBits is the significant TEID prefix length
// (32 = exact session, 0 = every TEID toward endpoint). entry is a plain
// H.Encaps headend_entry; set entry.ArgsOffset = MupArgsOffsetNone for a direct
// (End.DT4) target so Args.Mob.Session is not patched into the outgoing SID.
func (m *MapOperations) CreateMupUplinkV4(instance uint32, endpoint string, teid uint32, teidPrefixBits uint8, entry *HeadendEntry) error {
	return m.CreateMupUplinkV4Owned(instance, endpoint, teid, teidPrefixBits, entry, OwnerRPC)
}

// DeleteMupUplinkV4 removes an F-TEID uplink session entry. The {endpoint, teid,
// teidPrefixBits} tuple must match an installed prefix. A missing key is treated
// as success so a double withdraw is idempotent.
func (m *MapOperations) DeleteMupUplinkV4(instance uint32, endpoint string, teid uint32, teidPrefixBits uint8) error {
	return m.DeleteMupUplinkV4Owned(instance, endpoint, teid, teidPrefixBits, OwnerRPC)
}

// buildMupUplinkV6Key assembles the LPM_TRIE key for mup_uplink_v6_map: the
// IPv6 counterpart of buildMupUplinkV4Key. instance is the uplink service
// instance (0 = default, big-endian, always fully matched); endpoint is the
// GTP-U/IPv6 outer destination (full /128); teidPrefixBits (0..32) is the
// significant TEID prefix length, so prefixlen = 160 + teidPrefixBits. teid is
// stored network byte order and masked to the prefix so the insert/delete key
// is canonical.
func buildMupUplinkV6Key(instance uint32, endpoint string, teid uint32, teidPrefixBits uint8) (*MupUplinkV6Key, error) {
	if teidPrefixBits > 32 {
		return nil, fmt.Errorf("mup uplink teid prefix bits %d exceeds 32", teidPrefixBits)
	}
	ep, err := ParseIPv6(endpoint)
	if err != nil {
		return nil, fmt.Errorf("mup uplink v6 endpoint: %w", err)
	}
	// ParseIPv6 maps an empty string to the unspecified address rather than an
	// error, so reject it explicitly (matching the V4 path); an empty / "::"
	// endpoint must not become a real F-TEID entry.
	if ep == ([IPv6AddrLen]uint8{}) {
		return nil, fmt.Errorf("mup uplink v6 endpoint is required")
	}
	key := &MupUplinkV6Key{Prefixlen: 160 + uint32(teidPrefixBits)}
	binary.BigEndian.PutUint32(key.Instance[:], instance)
	copy(key.Endpoint[:], ep[:])
	masked := teid & (^uint32(0) << (32 - teidPrefixBits))
	binary.BigEndian.PutUint32(key.Teid[:], masked)
	return key, nil
}

// CreateMupUplinkV6 installs an F-TEID uplink session entry over GTP6 (BGP MUP
// T2ST, IPv6 endpoint): the IPv6 counterpart of CreateMupUplinkV4, read by the
// H.M.GTP6.D_TEID behavior. See CreateMupUplinkV4 for the entry semantics.
func (m *MapOperations) CreateMupUplinkV6(instance uint32, endpoint string, teid uint32, teidPrefixBits uint8, entry *HeadendEntry) error {
	return m.CreateMupUplinkV6Owned(instance, endpoint, teid, teidPrefixBits, entry, OwnerRPC)
}

// DeleteMupUplinkV6 removes an F-TEID uplink session entry over GTP6. A missing
// key is treated as success so a double withdraw is idempotent.
func (m *MapOperations) DeleteMupUplinkV6(instance uint32, endpoint string, teid uint32, teidPrefixBits uint8) error {
	return m.DeleteMupUplinkV6Owned(instance, endpoint, teid, teidPrefixBits, OwnerRPC)
}

// ===== MUP Uplink Instance Map Operations =====

// ===== Ingress VRF front door =====

// SetIngressVrf replaces the {ifindex, vlan} -> vrf_id mapping
// (ingress_vrf_map) with the given one, all-or-nothing: the live mapping is
// snapshotted first and any partial progress is rolled back on a write/delete
// error, so a failure leaves the old classification fully in place. A change
// rebuilds the BUM devmaps: an AC's VRF decides its copies' outer lookup.
func (m *MapOperations) SetIngressVrf(mapping map[IngressACKey]uint32) error {
	old := make(map[IngressACKey]uint32)
	var key IngressACKey
	var val uint32
	iter := m.objs.IngressVrfMap.Iterate()
	for iter.Next(&key, &val) {
		old[key] = val
	}
	if err := iter.Err(); err != nil {
		return fmt.Errorf("failed to iterate ingress vrf map: %w", err)
	}

	var touched []IngressACKey
	rollback := func() {
		for _, k := range touched {
			k := k
			if v, had := old[k]; had {
				v := v
				_ = m.objs.IngressVrfMap.Put(&k, &v)
			} else {
				_ = deleteMapKey(m.objs.IngressVrfMap, &k)
			}
		}
	}

	for k, v := range mapping {
		k, v := k, v
		if prev, had := old[k]; had && prev == v {
			continue
		}
		if err := m.objs.IngressVrfMap.Put(&k, &v); err != nil {
			rollback()
			return fmt.Errorf("failed to put ingress vrf entry: %w", err)
		}
		touched = append(touched, k)
	}
	for k := range old {
		if _, keep := mapping[k]; keep {
			continue
		}
		k := k
		if err := deleteMapKey(m.objs.IngressVrfMap, &k); err != nil {
			rollback()
			return fmt.Errorf("failed to delete ingress vrf entry: %w", err)
		}
		touched = append(touched, k)
	}
	if len(touched) > 0 {
		m.resyncBumAll()
	}
	return nil
}

// SetIngressPolicy writes the global ingress policy (index 0). enabled gates
// the data-plane front-door lookup; defaultDeny drops (or passes, per
// denyAction) an unmapped AC instead of falling into the global VRF (vrf 0).
// A change rebuilds the BUM devmaps, as SetIngressVrf does.
func (m *MapOperations) SetIngressPolicy(enabled, defaultDeny bool, denyAction uint8) error {
	var key uint32
	var prev IngressPolicy
	_ = m.objs.IngressPolicyMap.Lookup(&key, &prev)
	pol := IngressPolicy{DenyAction: denyAction}
	if enabled {
		pol.Enabled = 1
	}
	if defaultDeny {
		pol.DefaultDeny = 1
	}
	if err := m.objs.IngressPolicyMap.Put(&key, &pol); err != nil {
		return fmt.Errorf("failed to put ingress policy: %w", err)
	}
	if pol != prev {
		m.resyncBumAll()
	}
	return nil
}

// ===== EVPN IRB =====

func deriveSviToBd(gateways map[BdIrbGwKey]BdIrbGwVal) (map[uint32]SviToBdVal, error) {
	svis := make(map[uint32]SviToBdVal, len(gateways))
	for k, v := range gateways {
		if v.SviIfindex == 0 {
			continue
		}
		if prev, dup := svis[v.SviIfindex]; dup && prev.BdId != k.BdId {
			return nil, fmt.Errorf("conflicting svi_to_bd mapping for svi_ifindex %d (bd_id %d vs %d)",
				v.SviIfindex, prev.BdId, k.BdId)
		}
		svis[v.SviIfindex] = SviToBdVal{BdId: k.BdId}
	}
	return svis, nil
}

// ListSviToBd returns all entries currently programmed in svi_to_bd_map.
func (m *MapOperations) ListSviToBd() (map[uint32]SviToBdVal, error) {
	out := make(map[uint32]SviToBdVal)
	var key uint32
	var val SviToBdVal
	iter := m.objs.SviToBdMap.Iterate()
	for iter.Next(&key, &val) {
		out[key] = val
	}
	if err := iter.Err(); err != nil {
		return nil, fmt.Errorf("failed to iterate svi to bd map: %w", err)
	}
	return out, nil
}

func (m *MapOperations) listIrbGateways() (map[BdIrbGwKey]BdIrbGwVal, error) {
	old := make(map[BdIrbGwKey]BdIrbGwVal)
	var key BdIrbGwKey
	var val BdIrbGwVal
	iter := m.objs.BdIrbGwMap.Iterate()
	for iter.Next(&key, &val) {
		old[key] = val
	}
	if err := iter.Err(); err != nil {
		return nil, fmt.Errorf("failed to iterate bd irb gw map: %w", err)
	}
	return old, nil
}

func rollbackMapDiff[K comparable, V any](m *ebpf.Map, old map[K]V, touched []K) {
	for _, k := range touched {
		k := k
		if v, had := old[k]; had {
			v := v
			_ = m.Put(&k, &v)
		} else {
			_ = deleteMapKey(m, &k)
		}
	}
}

func putMapDiff[K comparable, V comparable](m *ebpf.Map, old, want map[K]V, touched *[]K, label string) error {
	for k, v := range want {
		k, v := k, v
		if prev, had := old[k]; had && prev == v {
			continue
		}
		if err := m.Put(&k, &v); err != nil {
			return fmt.Errorf("failed to put %s entry: %w", label, err)
		}
		*touched = append(*touched, k)
	}
	return nil
}

func deleteMapStale[K comparable, V any](m *ebpf.Map, old, want map[K]V, touched *[]K, label string) error {
	for k := range old {
		if _, keep := want[k]; keep {
			continue
		}
		k := k
		if err := deleteMapKey(m, &k); err != nil {
			return fmt.Errorf("failed to delete %s entry: %w", label, err)
		}
		*touched = append(*touched, k)
	}
	return nil
}

// SetIrbGateways replaces bd_irb_gw_map and derives/reconciles svi_to_bd_map
// all-or-nothing using snapshot-and-rollback so partial failures keep the prior state.
func (m *MapOperations) SetIrbGateways(gateways map[BdIrbGwKey]BdIrbGwVal) error {
	wantSvi, err := deriveSviToBd(gateways)
	if err != nil {
		return err
	}
	oldGw, err := m.listIrbGateways()
	if err != nil {
		return err
	}
	oldSvi, err := m.ListSviToBd()
	if err != nil {
		return err
	}

	var touchedGw []BdIrbGwKey
	var touchedSvi []uint32
	rollback := func() {
		rollbackMapDiff(m.objs.BdIrbGwMap, oldGw, touchedGw)
		rollbackMapDiff(m.objs.SviToBdMap, oldSvi, touchedSvi)
	}

	// Make-before-break across both maps: add new SVI->BD entries before
	// exposing new gateways, and remove stale gateways before dropping old SVI->BD entries.
	if err := putMapDiff(m.objs.SviToBdMap, oldSvi, wantSvi, &touchedSvi, "svi to bd"); err != nil {
		rollback()
		return err
	}
	if err := putMapDiff(m.objs.BdIrbGwMap, oldGw, gateways, &touchedGw, "bd irb gw"); err != nil {
		rollback()
		return err
	}
	if err := deleteMapStale(m.objs.BdIrbGwMap, oldGw, gateways, &touchedGw, "bd irb gw"); err != nil {
		rollback()
		return err
	}
	if err := deleteMapStale(m.objs.SviToBdMap, oldSvi, wantSvi, &touchedSvi, "svi to bd"); err != nil {
		rollback()
		return err
	}
	if len(touchedGw) > 0 {
		m.resyncBumAll()
	}
	return nil
}

// SetIrbPolicy writes the global IRB gate (index 0). A change rebuilds the
// xdp BUM devmaps, as SetIrbGateways does.
func (m *MapOperations) SetIrbPolicy(enabled bool) error {
	var key uint32
	var prev IrbPolicy
	_ = m.objs.IrbPolicyMap.Lookup(&key, &prev)
	var pol IrbPolicy
	if enabled {
		pol.Enabled = 1
	}
	if err := m.objs.IrbPolicyMap.Put(&key, &pol); err != nil {
		return fmt.Errorf("failed to put irb policy: %w", err)
	}
	if pol != prev {
		m.resyncBumAll()
	}
	return nil
}

// ===== Headend V6 Map Operations =====

// CreateHeadendV6 adds a headend v6 entry in the global VRF. owner is
// persisted to headend_v6_owner_map; empty owner returns ErrEmptyOwner,
// cross-owner write returns ErrEntryOwnerMismatch.
func (m *MapOperations) CreateHeadendV6(triggerPrefix string, entry *HeadendEntry, owner OwnerTag) error {
	return m.CreateHeadendV6In(globalVRF, triggerPrefix, entry, owner)
}

// CreateHeadendV6In is CreateHeadendV6 for the entry of triggerPrefix in
// VRF vrfID. The same prefix in two VRFs is two entries with their own owners.
func (m *MapOperations) CreateHeadendV6In(vrfID uint32, triggerPrefix string, entry *HeadendEntry, owner OwnerTag) error {
	defer m.encapWrote(m.headendDsts(entry)...)
	key, err := BuildHeadendV6Key(vrfID, triggerPrefix)
	if err != nil {
		return fmt.Errorf("failed to build LPM key: %w", err)
	}
	m.headendLifecycle.Lock()
	defer m.headendLifecycle.Unlock()
	alreadyOwned, err := checkEntryOwner(m.headendV6Owners, key, owner)
	if err != nil {
		return err
	}
	prefix := netip.PrefixFrom(netip.AddrFrom16(key.Addr), int(key.Prefixlen-headendKeyVRFBits))
	entry = m.withLocalCover(vrfID, prefix, entry)
	return putMainAndOwner(m.objs.HeadendV6Map, m.headendV6Owners, key, entry, owner, alreadyOwned, "headend v6", nil, m)
}

// DeleteHeadendV6 removes a headend v6 entry of the global VRF after
// verifying the caller owns it. Cross-owner deletes return
// ErrEntryOwnerMismatch. Use ForceDeleteHeadendV6 for migration /
// force-override paths.
func (m *MapOperations) DeleteHeadendV6(triggerPrefix string, requester OwnerTag) error {
	return m.DeleteHeadendV6In(globalVRF, triggerPrefix, requester)
}

// DeleteHeadendV6In is DeleteHeadendV6 for the entry in VRF vrfID.
func (m *MapOperations) DeleteHeadendV6In(vrfID uint32, triggerPrefix string, requester OwnerTag) error {
	return m.deleteHeadendV6Internal(vrfID, triggerPrefix, requester, false)
}

// ForceDeleteHeadendV6 removes a headend v6 entry of the global VRF
// regardless of recorded owner.
func (m *MapOperations) ForceDeleteHeadendV6(triggerPrefix string) error {
	return m.deleteHeadendV6Internal(globalVRF, triggerPrefix, "", true)
}

func (m *MapOperations) deleteHeadendV6Internal(vrfID uint32, triggerPrefix string, requester OwnerTag, force bool) error {
	key, err := BuildHeadendV6Key(vrfID, triggerPrefix)
	if err != nil {
		return fmt.Errorf("failed to build LPM key: %w", err)
	}
	m.headendLifecycle.Lock()
	defer m.headendLifecycle.Unlock()
	_, err = deleteHeadendKey(m.objs.HeadendV6Map, m.headendV6Owners, key, requester, force, "v6")
	return err
}

// GetHeadendV6 retrieves a headend v6 entry of the global VRF.
func (m *MapOperations) GetHeadendV6(triggerPrefix string) (*HeadendEntry, error) {
	return m.GetHeadendV6In(globalVRF, triggerPrefix)
}

// GetHeadendV6In retrieves the entry covering triggerPrefix in VRF vrfID.
// The VRF always matches in full, so an entry of another VRF never answers.
func (m *MapOperations) GetHeadendV6In(vrfID uint32, triggerPrefix string) (*HeadendEntry, error) {
	key, err := BuildHeadendV6Key(vrfID, triggerPrefix)
	if err != nil {
		return nil, fmt.Errorf("failed to build LPM key: %w", err)
	}

	var entry HeadendEntry
	if err := m.objs.HeadendV6Map.Lookup(key, &entry); err != nil {
		return nil, fmt.Errorf("failed to lookup headend v6 entry: %w", err)
	}
	return &entry, nil
}

// ListHeadendV6 returns the headend v6 entries of the global VRF (vrf_id
// 0), keyed by trigger prefix. ListHeadendV6IDs lists every VRF.
func (m *MapOperations) ListHeadendV6() (map[string]*HeadendEntry, error) {
	all, err := m.ListHeadendV6IDs()
	if err != nil {
		return nil, err
	}
	return globalOnly(all), nil
}

// ListHeadendV6IDs returns the headend v6 entries of every VRF.
func (m *MapOperations) ListHeadendV6IDs() (map[HeadendID]*HeadendEntry, error) {
	return listHeadend[HeadendV6Key](&m.headendLifecycle, m.objs.HeadendV6Map, "v6")
}

// ===== SR Policy Map Operations =====

// PolicyFold describes the unused part of the final transport container,
// in bytes. Offset is the boundary after the occupied prefix (NEXT) or
// before the occupied suffix (REPLACE). Zero disables folding. KindCSID
// holds the C-SID width, with the high bit set for REPLACE.
type PolicyFold struct {
	Offset, KindCSID, BlockLen uint8
	// BlockIndex names the full SID starting the final REPLACE run.
	BlockIndex uint8
}

const FoldReplace uint8 = 0x80

// UpsertSRPolicy installs (or atomically replaces) the transport SID list
// shared by every headend entry whose policy_id == policyID. The XDP
// headend prepends these SIDs to each route's own service SID. The update
// is O(1) regardless of how many routes steer onto the policy.
func (m *MapOperations) UpsertSRPolicy(policyID uint32, transport []netip.Addr) error {
	return m.UpsertSRPolicyWithFold(policyID, transport, PolicyFold{})
}

// PolicyList is one packed transport and its relative share of flows.
type PolicyList struct {
	Segments []netip.Addr
	Fold     PolicyFold
	Weight   uint32
}

func policyMapKey(id uint32) BpfSrPolicyKey { return BpfSrPolicyKey{Prefixlen: 32, Id: id} }

const MaxPolicyLists = len(BpfSrPolicyLists{}.Lists)

// PolicyWriteError reports a partial publication. Installed counts the
// requested lists now forwarding. Zero means only trie cleanup remains.
type PolicyWriteError struct {
	Installed int
	Err       error
}

func (e *PolicyWriteError) Error() string { return e.Err.Error() }
func (e *PolicyWriteError) Unwrap() error { return e.Err }

// Use one sequence across policy IDs because a preallocated element can
// move between keys. Start a new daemon above recent pinned publications.
var policySerial = uint64(time.Now().UnixNano())

func (m *MapOperations) UpsertSRPolicyWithFold(policyID uint32, transport []netip.Addr, fold PolicyFold) error {
	return m.UpsertSRPolicyLists(policyID, []PolicyList{{Segments: transport, Fold: fold, Weight: 1}})
}

// UpsertSRPolicyLists publishes all lists and their hash intervals together.
func (m *MapOperations) UpsertSRPolicyLists(policyID uint32, lists []PolicyList) error {
	if policyID == 0 {
		return fmt.Errorf("sr_policy: policy_id 0 is reserved (no steering)")
	}
	if len(lists) == 0 || len(lists) > MaxPolicyLists {
		return fmt.Errorf("sr_policy %d: invalid list count %d", policyID, len(lists))
	}
	var first BpfSrPolicyValue
	if err := encodePolicyList(&first, policyID, lists[0]); err != nil {
		return err
	}
	var set *BpfSrPolicyLists
	if len(lists) > 1 {
		var err error
		set, err = policyIntervals(policyID, slices.Clone(lists))
		if err != nil {
			return err
		}
	}
	dsts := make([]netip.Addr, len(lists))
	for i, l := range lists {
		dsts[i] = l.Segments[0]
	}
	defer m.encapWrote(dsts...)
	m.policyMu.Lock()
	defer m.policyMu.Unlock()
	var refused error
	var old BpfSrPolicyValue
	if set != nil {
		// A previous marker makes the trie write visible immediately.
		// Establish that before changing either map.
		if err := m.objs.SrPolicyMap.Lookup(policyID, &old); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return fmt.Errorf("lookup sr_policy_map[%d]: %w", policyID, err)
		}
		refused = m.putPolicyLocked(policyMapKey(policyID), set)
		if refused == nil {
			first.Segs[MaxSegments-1][0] = 1
		}
	}
	if err := m.objs.SrPolicyMap.Put(policyID, &first); err != nil {
		err = fmt.Errorf("put sr_policy_map[%d]: %w", policyID, err)
		if set != nil && refused == nil {
			if old.Segs[MaxSegments-1][0] != 0 {
				return &PolicyWriteError{len(lists), err}
			}
			if cleanup := m.deletePolicyListsLocked(policyID); cleanup != nil {
				return &PolicyWriteError{0, errors.Join(err, cleanup)}
			}
		}
		return err
	}
	if set != nil && refused == nil {
		return nil
	}
	if err := errors.Join(refused, m.deletePolicyListsLocked(policyID)); err != nil {
		return &PolicyWriteError{1, fmt.Errorf("sr_policy_lists_map[%d]: %w", policyID, err)}
	}
	return nil
}

// Sort only the trie copy so reordering the input does not move flows.
func policyIntervals(policyID uint32, lists []PolicyList) (*BpfSrPolicyLists, error) {
	slices.SortFunc(lists, func(a, b PolicyList) int {
		return cmp.Or(slices.CompareFunc(a.Segments, b.Segments, netip.Addr.Compare),
			cmp.Compare(a.Fold.Offset, b.Fold.Offset), cmp.Compare(a.Fold.KindCSID, b.Fold.KindCSID),
			cmp.Compare(a.Fold.BlockLen, b.Fold.BlockLen), cmp.Compare(a.Fold.BlockIndex, b.Fold.BlockIndex), cmp.Compare(a.Weight, b.Weight))
	})
	set := &BpfSrPolicyLists{Count: uint32(len(lists))}
	var total, sum uint64
	for i, l := range lists {
		if err := encodePolicyList(&set.Lists[i], policyID, l); err != nil {
			return nil, err
		}
		total += uint64(max(1, l.Weight))
	}
	// Hash zero is reserved. Divide 1..MaxUint32, leaving at least one
	// reachable hash for every positive share even with extreme weights.
	var prev uint32
	for i := range set.Cutoff {
		set.Cutoff[i] = math.MaxUint32
		if i+1 < len(lists) {
			sum += uint64(max(1, lists[i].Weight))
			hi, lo := bits.Mul64(sum, math.MaxUint32)
			q, _ := bits.Div64(hi, lo, total)
			remaining := uint32(len(lists) - i - 1)
			prev = min(max(prev+1, uint32(q)), math.MaxUint32-remaining)
			set.Cutoff[i] = prev
		}
	}
	return set, nil
}

func (m *MapOperations) putPolicyLocked(key BpfSrPolicyKey, set *BpfSrPolicyLists) error {
	mp := m.objs.SrPolicyListsMap
	if m.policyCountErr != nil {
		m.policyCount, m.policyCountErr = countMapKeys(mp, int(mp.KeySize()), uint64(mp.MaxEntries()))
		if m.policyCountErr != nil {
			return m.policyCountErr
		}
	}
	old, err := mp.LookupBytes(key)
	if err != nil {
		return err
	}
	if old == nil && m.policyCount >= int(mp.MaxEntries()-1) {
		return unix.ENOSPC
	}
	if err = mp.Put(key, set); err != nil {
		return err
	}
	if old == nil {
		m.policyCount++
	}
	return nil
}

func encodePolicyList(val *BpfSrPolicyValue, policyID uint32, l PolicyList) error {
	transport, fold := l.Segments, l.Fold
	// Cap at MaxSegments-1: the XDP headend composes the route's service SID
	// onto the tail, so a transport of MaxSegments would always overflow the
	// SRH and silently fall back. Reject it at write time instead.
	if len(transport) < 1 || len(transport) >= MaxSegments {
		return fmt.Errorf("sr_policy %d: transport length %d out of range 1..%d",
			policyID, len(transport), MaxSegments-1)
	}
	val.Len = uint8(len(transport))
	val.FoldOff, val.FoldKindCsid, val.FoldBlockLen = fold.Offset, fold.KindCSID, fold.BlockLen
	if fold.KindCSID&FoldReplace != 0 {
		// Packed entries have no locator block. Identify its full SID,
		// reserving zero for policies written without this information.
		if int(fold.BlockIndex)+1 >= len(transport) {
			return fmt.Errorf("sr_policy %d: no packed container after REPLACE block index %d", policyID, fold.BlockIndex)
		}
		val.FoldBlockLen |= (fold.BlockIndex + 1) << 4
	}
	for i, sid := range transport {
		// Is6 already covers IPv4-mapped IPv6 (Is4In6 implies Is6), so this
		// single check rejects only genuine IPv4 SIDs, matching the decode
		// and RPC-boundary validation.
		if !sid.Is6() {
			return fmt.Errorf("sr_policy %d: segment %d (%s) is not an IPv6 SID", policyID, i, sid)
		}
		val.Segs[i] = sid.As16()
	}
	// Only fold candidates need a publication number. The final slot
	// is reserved for the service, so no serial goes on the wire.
	if fold.Offset != 0 {
		binary.NativeEndian.PutUint64(val.Segs[MaxSegments-1][4:12], atomic.AddUint64(&policySerial, 1))
	}
	return nil
}

// DeleteSRPolicy removes a policy's transport list. Referencing routes
// then miss the lookup in XDP and fall back to their bare service SID.
// A missing entry is not an error (idempotent withdraw).
func (m *MapOperations) DeleteSRPolicy(policyID uint32) error {
	m.policyMu.Lock()
	defer m.policyMu.Unlock()
	if _, err := deleteMapKeyExisted(m.objs.SrPolicyMap, policyID); err != nil {
		return fmt.Errorf("delete sr_policy_map[%d]: %w", policyID, err)
	}
	if err := m.deletePolicyListsLocked(policyID); err != nil {
		return &PolicyWriteError{0, err}
	}
	return nil
}

func (m *MapOperations) deletePolicyListsLocked(policyID uint32) error {
	existed, err := deleteMapKeyExisted(m.objs.SrPolicyListsMap, policyMapKey(policyID))
	if existed {
		m.policyCount--
	}
	if err != nil {
		return fmt.Errorf("delete sr_policy_lists_map[%d]: %w", policyID, err)
	}
	return nil
}

// HighestSRPolicyIDInUse returns the largest policy_id the persisted data
// plane still refers to, or 0 when nothing does. With an error it returns
// the largest id read before the failure.
//
// It exists for restart. sr_policy_map and the headend maps are pinned, so
// after vinberod restarts the old entries keep forwarding while the control
// plane rebuilds from BGP. The id allocator, however, lives only in memory
// and would restart from zero and hand a fresh policy an id that a
// surviving headend entry already points at -- silently steering that
// prefix onto an unrelated policy's transport until BGP re-advertises it.
// Seeding the allocator above this value keeps ids disjoint from whatever
// survived.
//
// Both sources matter. The headend maps and the ECMP paths give the ids
// that are actually referenced, which is the correctness requirement:
// reassigning one of them mis-steers live traffic. The two policy maps add the
// ids that hold an installed transport list, so a new policy does not
// overwrite a surviving one that no entry happens to reference yet.
func (m *MapOperations) HighestSRPolicyIDInUse() (uint32, error) {
	var highest uint32
	raise := func(id uint32) {
		if id > highest {
			highest = id
		}
	}

	// Even a partial maximum must account for live references when a
	// policy map cannot be read.
	policyErr := m.eachPolicyID(raise)

	// Iterate the maps directly rather than through ListHeadendV*: this
	// runs at startup against maps that may be large and pinned, and only
	// one number is wanted, so materializing every entry into a
	// string-keyed map would be pure waste. Every VRF's entries count.
	refErr := m.eachSRPolicyRef(raise)
	return highest, errors.Join(policyErr, refErr)
}

// eachSRPolicyRef calls f with the policy_id of every entry of headend_v4/v6_map
// (every VRF) and ecmp_path_map, 0 included.
func (m *MapOperations) eachSRPolicyRef(f func(uint32)) error {
	var errs []error
	var entry HeadendEntry
	var k4 HeadendV4Key
	iter := m.objs.HeadendV4Map.Iterate()
	for iter.Next(&k4, &entry) {
		f(entry.PolicyId)
	}
	if err := iter.Err(); err != nil {
		errs = append(errs, fmt.Errorf("iterate headend v4 map: %w", err))
	}
	var k6 HeadendV6Key
	iter = m.objs.HeadendV6Map.Iterate()
	for iter.Next(&k6, &entry) {
		f(entry.PolicyId)
	}
	if err := iter.Err(); err != nil {
		errs = append(errs, fmt.Errorf("iterate headend v6 map: %w", err))
	}
	var pk EcmpPathKey
	iter = m.objs.EcmpPathMap.Iterate()
	for iter.Next(&pk, &entry) {
		f(entry.PolicyId)
	}
	if err := iter.Err(); err != nil {
		errs = append(errs, fmt.Errorf("iterate ecmp path map: %w", err))
	}
	return errors.Join(errs...)
}

// ListSRPolicyIDs includes orphan trie rows so the restart sweep removes them.
// On error it returns all IDs collected from either map.
func (m *MapOperations) ListSRPolicyIDs() ([]uint32, error) {
	ids := map[uint32]struct{}{}
	err := m.eachPolicyID(func(id uint32) { ids[id] = struct{}{} })
	return slices.Collect(maps.Keys(ids)), err
}

func (m *MapOperations) eachPolicyID(f func(uint32)) error {
	var errs []error
	var id uint32
	var row BpfSrPolicyValue
	it := m.objs.SrPolicyMap.Iterate()
	for it.Next(&id, &row) {
		f(id)
	}
	if err := it.Err(); err != nil {
		errs = append(errs, fmt.Errorf("iterate sr_policy_map: %w", err))
	}
	var key BpfSrPolicyKey
	var set BpfSrPolicyLists
	it = m.objs.SrPolicyListsMap.Iterate()
	for it.Next(&key, &set) {
		f(key.Id)
	}
	if err := it.Err(); err != nil {
		errs = append(errs, fmt.Errorf("iterate sr_policy_lists_map: %w", err))
	}
	return errors.Join(errs...)
}

// ReferencedSRPolicyIDs returns every non-zero policy_id a headend entry
// refers to: the triggers of headend_v4/v6_map of every VRF and the ECMP
// paths of ecmp_path_map, which the XDP program composes with sr_policy_map.
// An sr_policy_map entry none of them names forwards nothing.
func (m *MapOperations) ReferencedSRPolicyIDs() (map[uint32]struct{}, error) {
	refs := make(map[uint32]struct{})
	err := m.eachSRPolicyRef(func(id uint32) {
		if id != 0 {
			refs[id] = struct{}{}
		}
	})
	if err != nil {
		return nil, err
	}
	return refs, nil
}

// GetSRPolicy returns the transport SID list installed for policyID, or
// nil when no entry exists. Intended for tests and introspection.
func (m *MapOperations) GetSRPolicy(policyID uint32) ([]net.IP, error) {
	var val BpfSrPolicyValue
	if err := m.objs.SrPolicyMap.Lookup(policyID, &val); err != nil {
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("lookup sr_policy_map[%d]: %w", policyID, err)
	}
	n := int(val.Len)
	if n > MaxSegments {
		n = MaxSegments
	}
	out := make([]net.IP, n)
	for i := 0; i < n; i++ {
		out[i] = net.IP(append([]byte(nil), val.Segs[i][:]...))
	}
	return out, nil
}

// ===== ECMP Path Group Operations =====

// EcmpPath binds one path's encap definition to its UCMP weight so the two
// cannot skew against each other the way parallel slices would.
type EcmpPath struct {
	Entry  *HeadendEntry
	Weight uint16
}

// PutEcmpGroup installs or replaces a whole ECMP path group. Write order
// follows the update discipline the data plane relies on: path entries land
// before the group info (so a reader that sees the new num_paths never
// misses a path), and stale tail slots are deleted after (a shrink briefly
// leaves orphan path entries the old info no longer references, which is
// harmless). Every path is forced terminal (GroupId 0) so a group can never
// reference another group.
//
// Redefining an existing group resets its liveness bitmap to the fail-open
// default: the old bitmap's bit positions refer to the old path set, and
// letting them mask freshly installed paths would starve those paths until
// the prober's next write. The prober re-registers after a group change.
func (m *MapOperations) PutEcmpGroup(groupID uint32, paths []EcmpPath, owner OwnerTag) error {
	return m.PutEcmpGroupPolicy(groupID, paths, owner, 0, false)
}

// PutEcmpGroupPolicy installs a group with a primary path mask and the
// all-dead action. A fail-closed trigger must have no fallback segments.
func (m *MapOperations) PutEcmpGroupPolicy(groupID uint32, paths []EcmpPath, owner OwnerTag, primary uint8, failClosed bool) error {
	defer m.encapWrote(m.ecmpPathDsts(paths)...)
	if err := validateEcmpGroup(groupID, paths); err != nil {
		return err
	}
	n := len(paths)
	m.ecmpLifecycle.Lock()
	defer m.ecmpLifecycle.Unlock()
	alreadyOwned, err := checkEntryOwner(m.ecmpGroupOwners, groupID, owner)
	if err != nil {
		return err
	}

	// Roll written path slots back only on a fresh create: during a replace
	// the old group info is still installed (and still referenced), so
	// deleting the just-written slots would leave a live group with missing
	// paths. A failed replace instead leaves a mixed-generation path set
	// that the next PutEcmpGroup or DeleteEcmpGroup converges.
	// Publish ownership before even the first slot. A restart can then
	// find and remove a partial group through the owner inventory.
	if !alreadyOwned {
		if err := m.ecmpGroupOwners.Put(groupID, owner); err != nil {
			return fmt.Errorf("failed to put ecmp group owner: %w", err)
		}
	}
	var info EcmpGroupInfo
	info.NumPaths = uint8(n)
	info.Primary = primary
	if failClosed {
		info.Flags = 1
	}
	for i, p := range paths {
		info.Weight[i] = p.Weight
		pe := *p.Entry
		pe.GroupId = EcmpGroupNone // a path is terminal; the dispatcher never re-resolves
		pk := EcmpPathKey{GroupId: groupID, PathIndex: uint32(i)}
		if err := m.objs.EcmpPathMap.Put(pk, &pe); err != nil {
			if !alreadyOwned {
				m.rollbackEcmpGroup(groupID, i)
			}
			return fmt.Errorf("put ecmp_path_map[%d,%d]: %w", groupID, i, err)
		}
	}
	if err := m.objs.EcmpGroupMap.Put(groupID, &info); err != nil {
		if !alreadyOwned {
			m.rollbackEcmpGroup(groupID, n)
		}
		return fmt.Errorf("failed to put ecmp group entry: %w", err)
	}
	if alreadyOwned {
		return m.trimReplacedEcmpGroup(groupID, n)
	}
	return nil
}

// validateEcmpGroup checks a PutEcmpGroup request: a real group id, 1 to
// EcmpMaxPaths paths, and each path non-nil, with 1 to MaxSegments
// segments and a non-zero weight.
func validateEcmpGroup(groupID uint32, paths []EcmpPath) error {
	if groupID == EcmpGroupNone {
		return fmt.Errorf("ecmp group id 0 is the no-group sentinel")
	}
	n := len(paths)
	if n < 1 || n > EcmpMaxPaths {
		return fmt.Errorf("ecmp group %d: %d paths out of range 1..%d", groupID, n, EcmpMaxPaths)
	}
	for i, p := range paths {
		if p.Entry == nil {
			return fmt.Errorf("ecmp group %d: path %d is nil", groupID, i)
		}
		if p.Entry.NumSegments < 1 || p.Entry.NumSegments > MaxSegments {
			return fmt.Errorf("ecmp group %d: path %d has %d segments, want 1..%d",
				groupID, i, p.Entry.NumSegments, MaxSegments)
		}
		if p.Weight == 0 {
			return fmt.Errorf("ecmp group %d: path %d has zero weight (marks an unused slot)", groupID, i)
		}
	}
	return nil
}

// Leave the owner visible to the next sweep if rollback is incomplete.
func (m *MapOperations) rollbackEcmpGroup(groupID uint32, n int) {
	for i := range n {
		if deleteMapKey(m.objs.EcmpPathMap, EcmpPathKey{GroupId: groupID, PathIndex: uint32(i)}) != nil {
			return
		}
	}
	_ = m.ecmpGroupOwners.Delete(groupID)
}

// trimReplacedEcmpGroup finishes a replace that installed n paths: it
// drops tail slots the new definition no longer covers and resets the
// liveness bitmap (its bits indexed the old path set).
func (m *MapOperations) trimReplacedEcmpGroup(groupID uint32, n int) error {
	for i := n; i < EcmpMaxPaths; i++ {
		pk := EcmpPathKey{GroupId: groupID, PathIndex: uint32(i)}
		if err := deleteMapKey(m.objs.EcmpPathMap, pk); err != nil {
			return fmt.Errorf("delete stale ecmp_path_map[%d,%d]: %w", groupID, i, err)
		}
	}
	if err := deleteMapKey(m.objs.EcmpLiveMap, groupID); err != nil {
		return fmt.Errorf("reset ecmp_live_map[%d]: %w", groupID, err)
	}
	return nil
}

// SetEcmpPath atomically replaces a single path of an existing group
// without touching its siblings or the group info. pathIndex must already
// be covered by the group's num_paths; use PutEcmpGroup to grow or shrink.
func (m *MapOperations) SetEcmpPath(groupID, pathIndex uint32, entry *HeadendEntry, requester OwnerTag) error {
	defer m.encapWrote(m.headendDsts(entry)...)
	if groupID == EcmpGroupNone {
		return fmt.Errorf("ecmp group id 0 is the no-group sentinel")
	}
	if pathIndex >= EcmpMaxPaths {
		return fmt.Errorf("ecmp group %d: path index %d out of range 0..%d", groupID, pathIndex, EcmpMaxPaths-1)
	}
	if entry == nil || entry.NumSegments < 1 || entry.NumSegments > MaxSegments {
		return fmt.Errorf("ecmp group %d: invalid path entry", groupID)
	}
	m.ecmpLifecycle.Lock()
	defer m.ecmpLifecycle.Unlock()
	if _, err := checkEntryOwner(m.ecmpGroupOwners, groupID, requester); err != nil {
		return err
	}
	var info EcmpGroupInfo
	if err := m.objs.EcmpGroupMap.Lookup(groupID, &info); err != nil {
		return fmt.Errorf("lookup ecmp_group_map[%d]: %w", groupID, err)
	}
	if pathIndex >= uint32(info.NumPaths) {
		return fmt.Errorf("ecmp group %d: path index %d not covered by num_paths %d",
			groupID, pathIndex, info.NumPaths)
	}
	pe := *entry
	pe.GroupId = EcmpGroupNone
	pk := EcmpPathKey{GroupId: groupID, PathIndex: pathIndex}
	if err := m.objs.EcmpPathMap.Put(pk, &pe); err != nil {
		return fmt.Errorf("put ecmp_path_map[%d,%d]: %w", groupID, pathIndex, err)
	}
	return nil
}

// DeleteEcmpGroup removes a group after verifying the caller owns it. The
// info entry goes first so the data plane stops resolving before the paths
// disappear. The liveness bitmap goes before the owner record.
//
// Ordering contract: delete (or rewrite to group-less) every headend entry
// referencing this group BEFORE deleting the group. A pure group reference
// (an entry with no fallback segments) whose group is gone drops all
// traffic by design -- there is nothing to fall back to -- and this layer
// does not track back-references.
func (m *MapOperations) DeleteEcmpGroup(groupID uint32, requester OwnerTag) error {
	return m.deleteEcmpGroupInternal(groupID, requester, false)
}

// ForceDeleteEcmpGroup removes a group regardless of recorded owner.
func (m *MapOperations) ForceDeleteEcmpGroup(groupID uint32) error {
	return m.deleteEcmpGroupInternal(groupID, "", true)
}

func (m *MapOperations) deleteEcmpGroupInternal(groupID uint32, requester OwnerTag, force bool) error {
	if groupID == EcmpGroupNone {
		return fmt.Errorf("ecmp group id 0 is the no-group sentinel")
	}
	m.ecmpLifecycle.Lock()
	defer m.ecmpLifecycle.Unlock()
	if !force {
		if _, err := checkEntryOwner(m.ecmpGroupOwners, groupID, requester); err != nil {
			return err
		}
	}
	if err := deleteMapKey(m.objs.EcmpGroupMap, groupID); err != nil {
		return fmt.Errorf("delete ecmp_group_map[%d]: %w", groupID, err)
	}
	for i := range EcmpMaxPaths {
		pk := EcmpPathKey{GroupId: groupID, PathIndex: uint32(i)}
		if err := deleteMapKey(m.objs.EcmpPathMap, pk); err != nil {
			return fmt.Errorf("delete ecmp_path_map[%d,%d]: %w", groupID, i, err)
		}
	}
	if err := deleteMapKey(m.objs.EcmpLiveMap, groupID); err != nil {
		return fmt.Errorf("delete ecmp_live_map[%d]: %w", groupID, err)
	}
	if err := m.ecmpGroupOwners.Delete(groupID); err != nil {
		return fmt.Errorf("delete ecmp group owner: %w", err)
	}
	return nil
}

// GetEcmpGroup returns the group info and its path entries (len =
// num_paths), or (nil, nil, nil) when the group does not exist.
func (m *MapOperations) GetEcmpGroup(groupID uint32) (*EcmpGroupInfo, []*HeadendEntry, error) {
	var info EcmpGroupInfo
	if err := m.objs.EcmpGroupMap.Lookup(groupID, &info); err != nil {
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return nil, nil, nil
		}
		return nil, nil, fmt.Errorf("lookup ecmp_group_map[%d]: %w", groupID, err)
	}
	n := min(int(info.NumPaths), EcmpMaxPaths)
	paths := make([]*HeadendEntry, 0, n)
	for i := range n {
		pk := EcmpPathKey{GroupId: groupID, PathIndex: uint32(i)}
		var pe HeadendEntry
		if err := m.objs.EcmpPathMap.Lookup(pk, &pe); err != nil {
			if errors.Is(err, ebpf.ErrKeyNotExist) {
				paths = append(paths, nil) // update-skew hole; caller decides
				continue
			}
			return nil, nil, fmt.Errorf("lookup ecmp_path_map[%d,%d]: %w", groupID, i, err)
		}
		entryCopy := pe
		paths = append(paths, &entryCopy)
	}
	return &info, paths, nil
}

// GetHeadendV4Owner returns the owner recorded for a v4 trigger prefix of the
// global VRF, or ("", false) when the entry or its owner is absent.
func (m *MapOperations) GetHeadendV4Owner(triggerPrefix string) (OwnerTag, bool, error) {
	return m.GetHeadendV4OwnerIn(globalVRF, triggerPrefix)
}

// GetHeadendV4OwnerIn is GetHeadendV4Owner for the entry in VRF vrfID.
func (m *MapOperations) GetHeadendV4OwnerIn(vrfID uint32, triggerPrefix string) (OwnerTag, bool, error) {
	key, err := BuildHeadendV4Key(vrfID, triggerPrefix)
	if err != nil {
		return "", false, fmt.Errorf("failed to build LPM key: %w", err)
	}
	return m.headendV4Owners.Lookup(key)
}

// GetSidFunctionOwner returns the owner recorded for a SID function
// entry, or ("", false) when none is recorded.
//
// It is the sid_function counterpart of GetHeadendV4Owner, and exists for
// the same reason: a caller reconciling the entries it owns has to be able
// to tell which of the map's entries are its own.
func (m *MapOperations) GetSidFunctionOwner(triggerPrefix string) (OwnerTag, bool, error) {
	key, err := buildLpmKeyV6(triggerPrefix)
	if err != nil {
		return "", false, fmt.Errorf("failed to build LPM key: %w", err)
	}
	return m.sidFunctionOwners.Lookup(key)
}

// GetHeadendV6Owner is the v6 counterpart of GetHeadendV4Owner.
func (m *MapOperations) GetHeadendV6Owner(triggerPrefix string) (OwnerTag, bool, error) {
	return m.GetHeadendV6OwnerIn(globalVRF, triggerPrefix)
}

// GetHeadendV6OwnerIn is GetHeadendV6Owner for the entry in VRF vrfID.
func (m *MapOperations) GetHeadendV6OwnerIn(vrfID uint32, triggerPrefix string) (OwnerTag, bool, error) {
	key, err := BuildHeadendV6Key(vrfID, triggerPrefix)
	if err != nil {
		return "", false, fmt.Errorf("failed to build LPM key: %w", err)
	}
	return m.headendV6Owners.Lookup(key)
}

// EcmpGroupOwner returns the owner recorded for one group, or ("", false)
// when the group has no owner recorded. A group can exist without one, so
// callers must not read absence as "no such group".
func (m *MapOperations) EcmpGroupOwner(groupID uint32) (OwnerTag, bool, error) {
	return m.ecmpGroupOwners.Lookup(groupID)
}

// ListEcmpGroupOwners returns the owner tag recorded for every ECMP group.
//
// ecmp_group_owner_map is pinned, so this is what a restarted daemon reads
// to find out which groups survived and who they belong to. A group present
// in ecmp_group_map with no owner recorded is omitted: the caller should
// still treat its id as taken (ListEcmpGroups reports it) but must not
// assume it owns it.
func (m *MapOperations) ListEcmpGroupOwners() (map[uint32]OwnerTag, error) {
	owners, err := m.ecmpGroupOwners.IterateU32()
	if err != nil {
		return nil, fmt.Errorf("ecmp group owners: %w", err)
	}
	return owners, nil
}

// ListEcmpGroups returns every installed group info keyed by group id.
func (m *MapOperations) ListEcmpGroups() (map[uint32]*EcmpGroupInfo, error) {
	result := make(map[uint32]*EcmpGroupInfo)
	var key uint32
	var info EcmpGroupInfo
	iter := m.objs.EcmpGroupMap.Iterate()
	for iter.Next(&key, &info) {
		infoCopy := info
		result[key] = &infoCopy
	}
	if err := iter.Err(); err != nil {
		return nil, fmt.Errorf("iterate ecmp_group_map: %w", err)
	}
	return result, nil
}

// SetEcmpLive replaces the liveness bitmap for a group (bit i = path i
// up). This is the prober's fast-reroute write: one atomic 8-byte value
// swap, no group rewrite. Deliberately unowned -- the prober is a distinct
// writer from the control plane and only ever touches this map.
func (m *MapOperations) SetEcmpLive(groupID uint32, bitmap uint64) error {
	if err := m.objs.EcmpLiveMap.Put(groupID, bitmap); err != nil {
		return fmt.Errorf("put ecmp_live_map[%d]: %w", groupID, err)
	}
	return nil
}

// GetEcmpLive returns the liveness bitmap and whether one is installed.
// No entry means "no prober configured": the data plane fails open to
// all-paths-live.
func (m *MapOperations) GetEcmpLive(groupID uint32) (uint64, bool, error) {
	var bitmap uint64
	if err := m.objs.EcmpLiveMap.Lookup(groupID, &bitmap); err != nil {
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return 0, false, nil
		}
		return 0, false, fmt.Errorf("lookup ecmp_live_map[%d]: %w", groupID, err)
	}
	return bitmap, true, nil
}

// DeleteEcmpLive removes a group's liveness bitmap, restoring the
// fail-open default.
func (m *MapOperations) DeleteEcmpLive(groupID uint32) error {
	if err := deleteMapKey(m.objs.EcmpLiveMap, groupID); err != nil {
		return fmt.Errorf("delete ecmp_live_map[%d]: %w", groupID, err)
	}
	return nil
}

// ===== Headend L2 Map Operations =====

// CreateHeadendL2 adds a headend L2 entry to the map (keyed by port + VLAN).
// esi is the 10-byte RFC 7432 ESI of this local AC; all-zero means
// single-homing and skips the side-table write. The BD's local ESI and port
// table are derived from its ACs (see deriveBdLocalEsi).
func (m *MapOperations) CreateHeadendL2(ifindex uint32, vlanID uint16, entry *HeadendEntry, esi [ESILen]byte) error {
	return m.CreateHeadendL2WithDF(ifindex, vlanID, entry, esi, 0)
}

// CreateHeadendL2WithDF stores an optional service ID alongside the circuit ESI.
func (m *MapOperations) CreateHeadendL2WithDF(ifindex uint32, vlanID uint16, entry *HeadendEntry, esi [ESILen]byte, id uint32) error {
	defer m.encapWrote(headendDst(entry)...)
	key := buildHeadendL2Key(ifindex, vlanID)
	touched := []uint16{entry.BdId}
	defer func() { m.resyncBum(touched...) }() // after the unlock below
	m.headendL2Lifecycle.Lock()
	defer m.headendL2Lifecycle.Unlock()
	var prev HeadendEntry
	hadPrev := m.objs.HeadendL2Map.Lookup(key, &prev) == nil
	if hadPrev && prev.BdId != entry.BdId {
		touched = append(touched, prev.BdId) // the AC left its old BD
	}
	var ext BpfHeadendL2ExtVal
	hadESI := m.objs.HeadendL2ExtMap.Lookup(key, &ext) == nil
	if err := m.objs.HeadendL2Map.Put(key, entry); err != nil {
		return fmt.Errorf("failed to put headend L2 entry: %w", err)
	}
	if hadPrev {
		m.noteCircuitLocked(prev.BdId, ifindex, vlanID, false)
	}
	m.noteCircuitLocked(entry.BdId, ifindex, vlanID, true)

	var zero [ESILen]byte
	var errs []error
	if esi != zero {
		if err := m.objs.HeadendL2ExtMap.Put(key, &BpfHeadendL2ExtVal{Esi: esi, DfId: id}); err != nil {
			errs = append(errs, fmt.Errorf("failed to put headend L2 ESI ext: %w", err))
		}
	} else if err := deleteMapKey(m.objs.HeadendL2ExtMap, key); err != nil {
		errs = append(errs, fmt.Errorf("failed to delete headend L2 ESI ext: %w", err))
	}
	// A plain AC that was already plain changes nothing in a BD without a
	// port on a segment; in one with such a port it can make the BD's
	// ports mixed, or no longer.
	if esi != zero || hadESI || m.anyBdLocalEsi(touched) {
		errs = append(errs, m.settleBdLocalEsi(touched...))
	}
	return errors.Join(errs...)
}

// anyBdLocalEsi reports whether one of bds has a port on a segment (an entry
// in bd_local_esi_map), or cannot tell.
func (m *MapOperations) anyBdLocalEsi(bds []uint16) bool {
	for _, bd := range bds {
		var v BpfBdLocalEsiVal
		if err := m.objs.BdLocalEsiMap.Lookup(uint32(bd), &v); !errors.Is(err, ebpf.ErrKeyNotExist) {
			return true
		}
	}
	return false
}

// DeleteHeadendL2 removes a headend L2 entry from the map. The BD's local ESI
// follows it; if that update fails it is retried on the next headend_l2
// change, and the delete itself still succeeded.
func (m *MapOperations) DeleteHeadendL2(ifindex uint32, vlanID uint16) error {
	key := buildHeadendL2Key(ifindex, vlanID)
	var bd uint16
	defer func() {
		if bd != 0 {
			m.resyncBum(bd) // after the unlock below
		}
	}()
	m.headendL2Lifecycle.Lock()
	defer m.headendL2Lifecycle.Unlock()
	var err error
	if bd, err = m.deleteHeadendL2Locked(key); err != nil {
		return err
	}
	_ = m.settleBdLocalEsi(bd)
	return nil
}

// deleteHeadendL2Locked removes one entry and returns the BD it was in (0 if
// there was none). The caller holds headendL2Lifecycle and owes the BD a
// settleBdLocalEsi and a resyncBum.
func (m *MapOperations) deleteHeadendL2Locked(key *HeadendL2Key) (uint16, error) {
	var prev HeadendEntry
	if err := m.objs.HeadendL2Map.Lookup(key, &prev); err != nil {
		prev.BdId = 0
	}
	if err := m.objs.HeadendL2Map.Delete(key); err != nil {
		return 0, fmt.Errorf("failed to delete headend L2 entry: %w", err)
	}
	_ = m.objs.HeadendL2ExtMap.Delete(key)
	m.noteCircuitLocked(prev.BdId, key.Ifindex, key.VlanId, false)
	return prev.BdId, nil
}

// settleBdLocalEsi derives the local ESI of the given BDs and of any BD whose
// earlier derivation failed. A BD that fails stays pending for the next call.
// The caller holds headendL2Lifecycle.
func (m *MapOperations) settleBdLocalEsi(bds ...uint16) error {
	if m.bdLocalEsiPending == nil {
		m.bdLocalEsiPending = make(map[uint16]struct{})
	}
	for _, bd := range bds {
		if bd != 0 {
			m.bdLocalEsiPending[bd] = struct{}{}
		}
	}
	var errs []error
	for bd := range m.bdLocalEsiPending {
		if err := m.deriveBdLocalEsi(bd); err != nil {
			errs = append(errs, err)
			continue
		}
		delete(m.bdLocalEsiPending, bd)
	}
	return errors.Join(errs...)
}

// HasHeadendL2 reports whether headend_l2_map holds any entry for ifindex,
// stopping at the first match.
func (m *MapOperations) HasHeadendL2(ifindex uint32) (bool, error) {
	var key HeadendL2Key
	var val HeadendEntry
	iter := m.objs.HeadendL2Map.Iterate()
	for iter.Next(&key, &val) {
		if key.Ifindex == ifindex {
			return true, nil
		}
	}
	if err := iter.Err(); err != nil {
		return false, fmt.Errorf("iterate headend_l2_map: %w", err)
	}
	return false, nil
}

// DeleteHeadendL2Where removes every headend_l2 entry whose interface match
// selects and returns how many it removed. An entry is keyed by ifindex, so
// this is the only way to reach the entries of an interface that no longer
// has a name. A failure does not stop it: every error is returned together,
// and an entry already gone counts as removed.
func (m *MapOperations) DeleteHeadendL2Where(match func(ifindex uint32) bool) (int, error) {
	touched := map[uint16]struct{}{}
	defer func() { // one devmap rebuild per BD, after the unlock below
		for bd := range touched {
			m.resyncBum(bd)
		}
	}()
	m.headendL2Lifecycle.Lock()
	defer m.headendL2Lifecycle.Unlock()
	entries, err := m.ListHeadendL2()
	if err != nil {
		return 0, err
	}
	var errs []error
	n := 0
	for key := range entries {
		if !match(key.Ifindex) {
			continue
		}
		bd, err := m.deleteHeadendL2Locked(&key)
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			continue
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("delete headend_l2 ifindex=%d vlan=%d: %w", key.Ifindex, key.VlanId, err))
			continue
		}
		if bd != 0 {
			touched[bd] = struct{}{}
		}
		n++
	}
	// A periodic sweep comes through here with nothing to remove, which also
	// retries a derivation that failed.
	if err := m.settleBdLocalEsi(slices.Collect(maps.Keys(touched))...); err != nil {
		errs = append(errs, err)
	}
	return n, errors.Join(errs...)
}

// GetHeadendL2Esi looks up the side-table ESI for a given (ifindex, vlan).
// A missing entry means single-homing and returns a zero ESI with no error;
// any other lookup failure is returned.
func (m *MapOperations) GetHeadendL2Esi(ifindex uint32, vlanID uint16) ([ESILen]byte, error) {
	ext, err := m.GetHeadendL2Ext(ifindex, vlanID)
	return ext.Esi, err
}

// GetHeadendL2Ext reads both the ESI and the configured service ID.
func (m *MapOperations) GetHeadendL2Ext(ifindex uint32, vlanID uint16) (BpfHeadendL2ExtVal, error) {
	key := buildHeadendL2Key(ifindex, vlanID)
	var ext BpfHeadendL2ExtVal
	if err := m.objs.HeadendL2ExtMap.Lookup(key, &ext); err != nil {
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return ext, nil // missing entry == single-homing
		}
		return ext, fmt.Errorf("failed to lookup headend L2 ESI ext: %w", err)
	}
	return ext, nil
}

// GetHeadendL2 retrieves a headend L2 entry from the map
func (m *MapOperations) GetHeadendL2(ifindex uint32, vlanID uint16) (*HeadendEntry, error) {
	key := buildHeadendL2Key(ifindex, vlanID)
	var entry HeadendEntry
	if err := m.objs.HeadendL2Map.Lookup(key, &entry); err != nil {
		return nil, fmt.Errorf("failed to lookup headend L2 entry: %w", err)
	}
	return &entry, nil
}

// ListHeadendL2 returns all headend L2 entries
func (m *MapOperations) ListHeadendL2() (map[HeadendL2Key]*HeadendEntry, error) {
	result := make(map[HeadendL2Key]*HeadendEntry)
	var key HeadendL2Key
	var entry HeadendEntry
	iter := m.objs.HeadendL2Map.Iterate()
	for iter.Next(&key, &entry) {
		entryCopy := entry
		result[key] = &entryCopy
	}
	if err := iter.Err(); err != nil {
		return nil, fmt.Errorf("failed to iterate headend L2 map: %w", err)
	}
	return result, nil
}

// HeadendL2Ports returns the ifindexes that carry an L2 headend circuit,
// each once.
func (m *MapOperations) HeadendL2Ports() ([]uint32, error) {
	circuits, err := m.HeadendL2Circuits()
	if err != nil {
		return nil, err
	}
	out := make([]uint32, 0, len(circuits))
	for ifindex := range circuits {
		out = append(out, ifindex)
	}
	slices.Sort(out)
	return out, nil
}

// HeadendL2Circuits returns the VLANs of the L2 headend circuits by port
// ifindex, each list sorted.
func (m *MapOperations) HeadendL2Circuits() (map[uint32][]uint16, error) {
	var key HeadendL2Key
	var entry HeadendEntry
	out := map[uint32][]uint16{}
	iter := m.objs.HeadendL2Map.Iterate()
	for iter.Next(&key, &entry) {
		out[key.Ifindex] = append(out[key.Ifindex], key.VlanId)
	}
	if err := iter.Err(); err != nil {
		return nil, fmt.Errorf("failed to iterate headend L2 map: %w", err)
	}
	for _, vlans := range out {
		slices.Sort(vlans)
	}
	return out, nil
}

// ===== FDB Map Operations (for End.DT2) =====

// CreateFdb adds an FDB entry to the map
func (m *MapOperations) CreateFdb(bdID uint16, mac net.HardwareAddr, entry *FdbEntry) error {
	return m.CreateFdbOwned(bdID, mac, entry, OwnerRPC)
}

// DeleteFdb removes an FDB entry from the map
func (m *MapOperations) DeleteFdb(bdID uint16, mac net.HardwareAddr) error {
	return m.DeleteFdbOwned(bdID, mac, OwnerRPC)
}

// GetFdb retrieves an FDB entry from the map
func (m *MapOperations) GetFdb(bdID uint16, mac net.HardwareAddr) (*FdbEntry, error) {
	key := buildFdbKey(bdID, mac)
	var entry FdbEntry
	if err := m.objs.FdbMap.Lookup(key, &entry); err != nil {
		return nil, fmt.Errorf("failed to lookup fdb entry: %w", err)
	}
	if entry.IsRemote != 0 {
		entry.BdId = bdID
	}
	return &entry, nil
}

// ListFdb returns all FDB entries
func (m *MapOperations) ListFdb() (map[FdbKey]*FdbEntry, error) {
	result := make(map[FdbKey]*FdbEntry)
	var key FdbKey
	var entry FdbEntry
	iter := m.objs.FdbMap.Iterate()
	for iter.Next(&key, &entry) {
		entryCopy := entry
		// A local node can become remote through a forwarding-word CAS.
		// Its legacy value.BdId is unchanged; the immutable key is authoritative.
		if entryCopy.IsRemote != 0 {
			entryCopy.BdId = key.BdId
		}
		result[key] = &entryCopy
	}
	if err := iter.Err(); err != nil {
		return nil, fmt.Errorf("failed to iterate fdb map: %w", err)
	}
	return result, nil
}

// ===== VLAN Cross-Connect (DX2V) Map Operations =====

// CreateDx2vVlan creates a VLAN cross-connect entry in dx2v_map
func (m *MapOperations) CreateDx2vVlan(tableID, vlanID uint16, oif uint32) error {
	key := &Dx2vKey{TableId: tableID, VlanId: vlanID}
	entry := &Dx2vEntry{Oif: oif}
	if err := m.objs.Dx2vMap.Put(key, entry); err != nil {
		return fmt.Errorf("failed to put dx2v entry: %w", err)
	}
	return nil
}

// DeleteDx2vVlan deletes a VLAN cross-connect entry from dx2v_map
func (m *MapOperations) DeleteDx2vVlan(tableID, vlanID uint16) error {
	key := &Dx2vKey{TableId: tableID, VlanId: vlanID}
	if err := m.objs.Dx2vMap.Delete(key); err != nil {
		return fmt.Errorf("failed to delete dx2v entry: %w", err)
	}
	return nil
}

// ListDx2vVlan lists all VLAN cross-connect entries
func (m *MapOperations) ListDx2vVlan() (map[Dx2vKey]*Dx2vEntry, error) {
	result := make(map[Dx2vKey]*Dx2vEntry)
	var key Dx2vKey
	var entry Dx2vEntry
	iter := m.objs.Dx2vMap.Iterate()
	for iter.Next(&key, &entry) {
		entryCopy := entry
		result[key] = &entryCopy
	}
	if err := iter.Err(); err != nil {
		return nil, fmt.Errorf("failed to iterate dx2v map: %w", err)
	}
	return result, nil
}

// AgedFdbEntry identifies an FDB entry the ager removed, so the EVPN
// auto-advertise path can withdraw its RT2. IsRemote distinguishes a
// locally-learned MAC (advertised as RT2) from an EVPN-received one (never
// advertised), so the caller only withdraws what it originated.
type AgedFdbEntry struct {
	BDID     uint16
	MAC      net.HardwareAddr
	IsRemote bool
}

// AgeFdbEntries deletes dynamic FDB entries older than maxAgeNs nanoseconds.
// Static entries (is_static=1) and entries with last_seen=0 are never aged out.
// It returns the entries actually deleted so the caller can withdraw their RT2
// advertisements; len() is the number deleted. BPF timestamps are best-effort
// refreshes independent of the forwarding identity. The second lookup avoids
// deleting entries already observed as fresh; refresh-versus-delete is not atomic.
//
// keep, when set, leaves the locally learned entries it selects; it is asked
// with the key and port during the walk and again before deletion.
// A remote entry ages regardless, even if its MAC is also kept locally.
func (m *MapOperations) AgeFdbEntries(maxAgeNs uint64, keep func(k FdbKey, oif uint32) bool) ([]AgedFdbEntry, error) {
	return m.ageFdbEntries(maxAgeNs, func(k FdbKey, e FdbEntry) bool {
		return keep == nil || e.IsRemote != 0 || !keep(k, e.Oif)
	})
}

// AgeLocalFdbEntries is AgeFdbEntries restricted to the locally learned
// entries of the BDs inBD accepts, leaving those keep selects (nil: none).
func (m *MapOperations) AgeLocalFdbEntries(maxAgeNs uint64, inBD func(bdID uint16) bool, keep func(k FdbKey, oif uint32) bool) ([]AgedFdbEntry, error) {
	return m.ageFdbEntries(maxAgeNs, func(k FdbKey, e FdbEntry) bool {
		return e.IsRemote == 0 && inBD(k.BdId) && (keep == nil || !keep(k, e.Oif))
	})
}

// LocalFdbSeen reports whether a local entry exists for the MAC and, when
// withinNs is non-zero, whether XDP or the bridge refreshed it that recently.
func (m *MapOperations) LocalFdbSeen(bdID uint16, mac net.HardwareAddr, withinNs uint64) bool {
	var e FdbEntry
	if err := m.objs.FdbMap.Lookup(buildFdbKey(bdID, mac), &e); err != nil || e.IsRemote != 0 {
		return false
	}
	if withinNs == 0 {
		return true
	}
	now := CurrentKtimeNs()
	return e.LastSeen != 0 && e.LastSeen <= now && now-e.LastSeen <= withinNs
}

func (m *MapOperations) ageFdbEntries(maxAgeNs uint64, scope func(FdbKey, FdbEntry) bool) ([]AgedFdbEntry, error) {
	m.fdbAgeMu.Lock()
	defer m.fdbAgeMu.Unlock()
	m.controlLifecycle.Lock()
	m.fdbAgeWrites = make(map[FdbKey]struct{})
	m.fdbAgeRefused = false
	m.controlLifecycle.Unlock()
	defer func() {
		m.controlLifecycle.Lock()
		m.fdbAgeWrites = nil
		m.controlLifecycle.Unlock()
	}()

	toDelete, entries, err := m.agedFdbEntries(maxAgeNs, scope)
	if err != nil {
		return nil, err
	}
	deleted := make([]AgedFdbEntry, 0, len(toDelete))
	for i := range toDelete {
		aged, ok, err := m.deleteAgedFdbEntry(&toDelete[i], scope)
		if err != nil {
			return deleted, err
		}
		if ok {
			deleted = append(deleted, aged)
		}
	}
	remaining := entries - len(deleted)
	if remaining >= int(m.objs.FdbMap.MaxEntries()) {
		// This would be reported as a full map, and the count can be too high
		// (agedFdbEntries). Count again; at this age no entry is a candidate.
		// Writers are not blocked here either, so replacements during both
		// walks can still give a full count, which the next pass corrects.
		if _, remaining, err = m.agedFdbEntries(math.MaxUint64, nil); err != nil {
			// The entries are gone all the same: the caller must withdraw
			// them. The next pass counts again.
			return deleted, nil
		}
	}
	m.controlLifecycle.Lock()
	if !m.fdbAgeRefused {
		m.observeFdbLocked(remaining)
	}
	m.controlLifecycle.Unlock()
	return deleted, nil
}

type fdbObservation struct {
	entries    int
	refusalSeq uint64
}

// observeFdbLocked publishes the count and the refusal sequence together.
// A walk can finish before the watcher handles a refused insert. Keep the
// sequence across walks so it can still report that failure before recovery.
// The caller holds controlLifecycle.
func (m *MapOperations) observeFdbLocked(entries int) {
	if entries < 0 {
		m.fdbAgeRefused = true
	}
	var seq uint64
	if prev := m.fdbUsage.Load(); prev != nil {
		if prev.entries == entries {
			return
		}
		seq = prev.refusalSeq
	}
	if entries < 0 {
		seq++
	}
	m.fdbUsage.Store(&fdbObservation{entries, seq})
}

// FdbMapUsage reports the latest ageing count (-1 after E2BIG), capacity
// and the sequence of refused inserts. Consecutive refusals share a number.
func (m *MapOperations) FdbMapUsage() (entries, capacity int, refusalSeq uint64) {
	if obs := m.fdbUsage.Load(); obs != nil {
		return obs.entries, int(m.objs.FdbMap.MaxEntries()), obs.refusalSeq
	}
	return 0, 0, 0
}

type fdbAgeCandidate struct {
	key   FdbKey
	entry FdbEntry
}

// agedFdbEntries counts all entries, including static and owned ones,
// without blocking writers, so the count is best effort. It is too low when an
// entry is added to a bucket already read. It is too high when a writer deletes
// an entry already counted, and can then reach the capacity of a map that has
// room if another entry is added to a bucket still to be read. Finish the
// iteration before deleting any of its keys.
func (m *MapOperations) agedFdbEntries(maxAgeNs uint64, scope func(FdbKey, FdbEntry) bool) ([]fdbAgeCandidate, int, error) {
	// The batch cursor advances by hash bucket. A key cursor would
	// restart the walk if a writer deleted its current key.
	fdb := m.objs.FdbMap
	var cursor ebpf.MapBatchCursor
	keys := make([]FdbKey, 32)
	values := make([]FdbEntry, len(keys))
	now := CurrentKtimeNs()
	var candidates []fdbAgeCandidate
	entries := 0
	for {
		n, err := fdb.BatchLookup(&cursor, keys, values, nil)
		if errors.Is(err, unix.ENOSPC) && len(keys) < int(fdb.MaxEntries()) {
			// A batch must fit at least one whole bucket.
			keys = make([]FdbKey, min(len(keys)*2, int(fdb.MaxEntries())))
			values = make([]FdbEntry, len(keys))
			continue
		}
		done := errors.Is(err, ebpf.ErrKeyNotExist)
		if err != nil && !done {
			return nil, 0, fmt.Errorf("failed to iterate fdb map: %w", err)
		}
		// The final batch can return entries together with ErrKeyNotExist.
		for i, entry := range values[:n] {
			entries++
			if entry.IsStatic != 0 || entry.LastSeen == 0 || entry.LastSeen > now || now-entry.LastSeen <= maxAgeNs {
				continue
			}
			if scope == nil || scope(keys[i], entry) {
				candidates = append(candidates, fdbAgeCandidate{keys[i], entry})
			}
		}
		if done {
			return candidates, entries, nil
		}
	}
}

// Recheck one candidate under the writer lock. Equality includes LastSeen,
// the port, peer and remote flag, so even a replacement old enough to expire
// stays. An RPC can also take ownership without changing any of these fields.
func (m *MapOperations) deleteAgedFdbEntry(c *fdbAgeCandidate, scope func(FdbKey, FdbEntry) bool) (AgedFdbEntry, bool, error) {
	m.controlLifecycle.Lock()
	defer m.controlLifecycle.Unlock()
	k := c.key
	if _, written := m.fdbAgeWrites[k]; written {
		return AgedFdbEntry{}, false, nil
	}
	tag, owned, err := m.fdbOwners.Lookup(&k)
	if err != nil || owned && tag != OwnerRPC {
		return AgedFdbEntry{}, false, err
	}
	if scope != nil && !scope(k, c.entry) {
		return AgedFdbEntry{}, false, nil
	}
	// Keep the last lookup next to the delete. A scope check can wait
	// on the watcher while XDP refreshes the entry.
	var current FdbEntry
	if err := m.objs.FdbMap.Lookup(&k, &current); err != nil || current != c.entry {
		return AgedFdbEntry{}, false, nil
	}
	if err := m.objs.FdbMap.Delete(&k); err != nil {
		return AgedFdbEntry{}, false, nil
	}
	m.fdbLearnForgot(k.BdId)
	if err := m.fdbOwners.Delete(&k); err != nil {
		return AgedFdbEntry{}, false, err
	}
	return AgedFdbEntry{
		BDID:     k.BdId,
		MAC:      net.HardwareAddr(append([]byte(nil), k.Mac[:]...)),
		IsRemote: current.IsRemote != 0,
	}, true, nil
}

// CurrentKtimeNs reads CLOCK_MONOTONIC to match bpf_ktime_get_ns(). The value
// counts from this host's boot: compare it only with timestamps taken on it.
func CurrentKtimeNs() uint64 {
	var ts unix.Timespec
	_ = unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts)
	return uint64(ts.Sec)*1e9 + uint64(ts.Nsec)
}

// ===== BD Peer Map Operations (for P2MP BUM flooding) =====

// CreateBdPeer adds a BD peer entry for BUM flooding. It also populates
// bd_peer_l2_ext_map (TX split-horizon path) and, when writeReverse is true,
// bd_peer_reverse_map (RX split-horizon + remote-MAC learning).
//
// esi is the 10-byte RFC 7432 Ethernet Segment Identifier; all-zero means
// single-homing. remoteSrc is the advertising PE's encap source -- the outer
// IPv6 source on its transmitted packets -- which is what the End.DT2 RX path
// keys the reverse map on; it differs from entry.SrcAddr (THIS PE's local TX
// source). writeReverse must be true only for the unicast peer toward a remote
// PE (RT2 End.DT2U and operator-created peers): the reverse map is index-less,
// so one PE maps to one reverse entry, and the RT3 End.DT2M BUM peer toward the
// same PE must pass false so it does not clobber that entry (the RX path needs
// the unicast peer).
// CreateBdPeerAtFreeIndex probes for the lowest free operator-range index in
// bdID and installs the peer there under one critical section, so two
// concurrent creates cannot pick the same slot and silently overwrite each
// other. Returns the chosen index.
func (m *MapOperations) CreateBdPeerAtFreeIndex(bdID uint16, entry *HeadendEntry, esi [ESILen]byte, remoteSrc [IPv6AddrLen]byte, writeReverse bool) (uint16, error) {
	return m.CreateBdPeerAtFreeIndexOwned(bdID, entry, esi, remoteSrc, writeReverse, OwnerRPC)
}

func (m *MapOperations) CreateBdPeer(bdID, index uint16, entry *HeadendEntry, esi [ESILen]byte, remoteSrc [IPv6AddrLen]byte, writeReverse bool) error {
	return m.CreateBdPeerOwned(bdID, index, entry, esi, remoteSrc, writeReverse, OwnerRPC)
}

func (m *MapOperations) createBdPeerLocked(bdID, index uint16, entry *HeadendEntry, esi [ESILen]byte, remoteSrc [IPv6AddrLen]byte, writeReverse bool) error {
	defer m.encapWrote(headendDst(entry)...)
	// Snapshot whatever the slot holds before touching it: a create is
	// also the refresh path for an already-installed peer, and a partial
	// failure must put the PREVIOUS state back, not roll forward to an
	// empty slot -- deleting a live peer that a ledger still pins hands
	// its index to the next allocation while the pinned ledger later
	// overwrites the reused slot.
	key := &BdPeerKey{BdId: bdID, Index: index}
	var prevFwd HeadendEntry
	prevErr := m.objs.BdPeerMap.Lookup(key, &prevFwd)
	if prevErr != nil && !errors.Is(prevErr, ebpf.ErrKeyNotExist) {
		// The snapshot must be definite: treating a transient read failure
		// as "no previous entry" would make a later rollback DELETE a live
		// entry instead of restoring it.
		return fmt.Errorf("read existing bd peer entry {bd %d, index %d}: %w", bdID, index, prevErr)
	}
	hadFwd := prevErr == nil
	// A failed restore is reported, not swallowed: the caller decides its
	// ledger from the returned error, and "creation failed" while a new
	// forward entry silently survived is exactly the orphan-slot
	// inconsistency this module exists to prevent.
	restoreFwd := func() error {
		if hadFwd {
			return m.objs.BdPeerMap.Put(key, &prevFwd)
		}
		if derr := m.objs.BdPeerMap.Delete(key); derr != nil && !errors.Is(derr, ebpf.ErrKeyNotExist) {
			return derr
		}
		m.clearBdFloodSlotLocked(bdID, index)
		return nil
	}

	// The slot's bit goes first: the tc path floods only to the slots
	// bd_flood_slots_map lists.
	if err := m.setBdFloodSlotLocked(bdID, index, true); err != nil {
		return err
	}
	if err := m.objs.BdPeerMap.Put(key, entry); err != nil {
		if !hadFwd {
			m.clearBdFloodSlotLocked(bdID, index)
		}
		return fmt.Errorf("failed to put bd peer entry: %w", err)
	}

	restoreRev := func() error { return nil }
	if writeReverse {
		var err error
		if restoreRev, err = m.putBdPeerReverseLocked(bdID, index, esi, remoteSrc); err != nil {
			return withBdPeerForwardRestore(err, restoreFwd)
		}
	}
	if err := m.putBdPeerL2ExtLocked(bdID, index, esi); err != nil {
		err = withBdPeerForwardRestore(err, restoreFwd)
		if rerr := restoreRev(); rerr != nil {
			err = fmt.Errorf("%w (restoring the previous reverse entry also failed: %v)", err, rerr)
		}
		return err
	}
	return nil
}

// withBdPeerForwardRestore puts the previous forward entry of a failed
// create back with restoreFwd and returns err. A failed restore is
// reported, not swallowed: err then also carries ErrBdPeerForwardLeaked.
func withBdPeerForwardRestore(err error, restoreFwd func() error) error {
	if rerr := restoreFwd(); rerr != nil {
		err = fmt.Errorf("%w (restoring the previous forward entry also failed: %v): %w", err, rerr, ErrBdPeerForwardLeaked)
	}
	return err
}

// putBdPeerReverseLocked points the reverse entry of the remote PE source
// remoteSrc in bdID at index, and returns how to put back what the entry
// held before. The caller holds bdPeerLifecycle.
func (m *MapOperations) putBdPeerReverseLocked(bdID, index uint16, esi [ESILen]byte, remoteSrc [IPv6AddrLen]byte) (func() error, error) {
	rKey := &BdPeerReverseKey{BdId: bdID}
	copy(rKey.SrcAddr[:], remoteSrc[:])
	var prevRev BdPeerReverseVal
	revErr := m.objs.BdPeerReverseMap.Lookup(rKey, &prevRev)
	if revErr != nil && !errors.Is(revErr, ebpf.ErrKeyNotExist) {
		return nil, fmt.Errorf("read existing bd peer reverse entry {bd %d}: %w", bdID, revErr)
	}
	hadRev := revErr == nil
	rVal := &BdPeerReverseVal{Index: index, Esi: esi}
	if err := m.objs.BdPeerReverseMap.Put(rKey, rVal); err != nil {
		return nil, fmt.Errorf("failed to put bd peer reverse entry: %w", err)
	}
	return func() error {
		if hadRev {
			return m.objs.BdPeerReverseMap.Put(rKey, &prevRev)
		}
		if derr := m.objs.BdPeerReverseMap.Delete(rKey); derr != nil && !errors.Is(derr, ebpf.ErrKeyNotExist) {
			return derr
		}
		return nil
	}, nil
}

// putBdPeerL2ExtLocked writes the ESI ext entry of the peer at index in
// bdID, or deletes a stale one when esi is all-zero (single-homing). A
// failed delete is returned: with a stale ESI left, the data plane would go
// on treating a single-homed peer as one on that Ethernet segment. The caller holds
// bdPeerLifecycle.
func (m *MapOperations) putBdPeerL2ExtLocked(bdID, index uint16, esi [ESILen]byte) error {
	var zero [ESILen]byte
	extKey := &BpfBdPeerL2ExtKey{BdId: bdID, Index: index}
	if esi == zero {
		if err := m.objs.BdPeerL2ExtMap.Delete(extKey); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return fmt.Errorf("delete stale bd peer L2 ESI ext: %w", err)
		}
		return nil
	}
	ext := &BpfBdPeerL2ExtVal{Esi: esi}
	if err := m.objs.BdPeerL2ExtMap.Put(extKey, ext); err != nil {
		return fmt.Errorf("failed to put bd peer L2 ESI ext: %w", err)
	}
	return nil
}

// DeleteBdPeer removes a BD peer entry, its reverse-map entries, and its L2
// ESI ext entry. The reverse map is keyed by the remote PE source (not the
// index), and the forward entry no longer carries it, so matching reverse
// entries are found by scanning for the ones pointing at this index -- ALL
// of them are drained, because a partial failure in an earlier generation
// can leave more than one entry aimed at a slot, and deleting an arbitrary
// one would leave a live entry dangling.
//
// The companion entries go FIRST: every error path must leave the forward
// entry's occupancy matching what the callers' ledgers believe, because the
// appliers recover from a failed delete by keeping the index as occupied,
// and FindFreeBdPeerIndex probes the forward map. If the forward delete
// itself then fails, the drained reverse entries are restored so a peer
// that is still forwarding does not lose its RX split-horizon protection
// while it waits for a retry. The transient window this order opens
// (reverse entry gone, forward entry briefly present) only weakens RX
// split-horizon for a peer that is being torn down anyway.
//
// existed reports whether the forward entry was present: false with a nil
// error is the already-free slot (the caller releases its ledger), and an
// error is always accompanied by the occupancy the caller must keep -- a
// cleanup failure on a slot that is in fact free must not make the caller
// re-pin it, or the next peer allocated onto the slot collides with the
// stale ledger.
func (m *MapOperations) DeleteBdPeer(bdID, index uint16) (bool, error) {
	defer m.notifyBdPeerFreed()
	defer m.resyncBumAt(bdID, index)
	m.bdPeerLifecycle.Lock()
	defer m.bdPeerLifecycle.Unlock()
	key := BdPeerKey{BdId: bdID, Index: index}
	_, hadOwner, _ := m.bdPeerOwners.Lookup(&key)
	existed, err := m.deleteBdPeerOwnedLocked(bdID, index, OwnerRPC, false)
	if err == nil && (existed || hadOwner) {
		// Owed before the freed slot is announced: a create at a free
		// index takes it before a walk (the caller's
		// DeleteLearnedRemoteFdbBehind, or the create's own) has removed
		// the MACs learned behind it only when no other slot is free.
		m.oweLearned(key)
	}
	return existed, err
}

func (m *MapOperations) drainBdPeerReverseLocked(bdID, index uint16) (func() error, error) {
	return m.drainBdPeerReverseExceptLocked(bdID, index, nil)
}

// drainBdPeerReverseExceptLocked is drainBdPeerReverseLocked that leaves the
// entry of the source keep in place (nil: none).
func (m *MapOperations) drainBdPeerReverseExceptLocked(bdID, index uint16, keep *[IPv6AddrLen]byte) (func() error, error) {
	type drained struct {
		key BdPeerReverseKey
		val BdPeerReverseVal
	}
	var removed []drained
	restoreReverse := func() error {
		var firstErr error
		for _, d := range removed {
			k, v := d.key, d.val
			if perr := m.objs.BdPeerReverseMap.Put(&k, &v); perr != nil && firstErr == nil {
				firstErr = perr
			}
		}
		return firstErr
	}
	// Collected before any is deleted: deleting the entry the iteration
	// stands on restarts it from the first one, and a restart in a map more
	// than half full can exceed the iterator's limit and fail the drain.
	var matching []drained
	var rKey BdPeerReverseKey
	var rVal BdPeerReverseVal
	iter := m.objs.BdPeerReverseMap.Iterate()
	for iter.Next(&rKey, &rVal) {
		if rKey.BdId == bdID && rVal.Index == index && (keep == nil || rKey.SrcAddr != *keep) {
			matching = append(matching, drained{key: rKey, val: rVal})
		}
	}
	if serr := iter.Err(); serr != nil {
		return nil, fmt.Errorf("scan bd peer reverse map for {bd %d, index %d}: %w", bdID, index, serr)
	}
	for _, d := range matching {
		k := d.key
		if derr := m.objs.BdPeerReverseMap.Delete(&k); derr != nil && !errors.Is(derr, ebpf.ErrKeyNotExist) {
			derr = fmt.Errorf("delete bd peer reverse entry for {bd %d, index %d}: %w", bdID, index, derr)
			if rerr := restoreReverse(); rerr != nil {
				derr = fmt.Errorf("%w (restoring drained reverse entries also failed: %v)", derr, rerr)
			}
			return nil, derr
		}
		removed = append(removed, d)
	}
	return restoreReverse, nil
}

func (m *MapOperations) removeBdPeerExtLocked(bdID, index uint16) (BpfBdPeerL2ExtKey, BpfBdPeerL2ExtVal, bool, error) {
	extKey := BpfBdPeerL2ExtKey{BdId: bdID, Index: index}
	var extVal BpfBdPeerL2ExtVal
	extLookupErr := m.objs.BdPeerL2ExtMap.Lookup(&extKey, &extVal)
	if extLookupErr != nil && !errors.Is(extLookupErr, ebpf.ErrKeyNotExist) {
		return extKey, extVal, false, fmt.Errorf("read bd peer L2 ESI ext for {bd %d, index %d}: %w", bdID, index, extLookupErr)
	}
	if extLookupErr != nil {
		return extKey, extVal, false, nil
	}
	if derr := m.objs.BdPeerL2ExtMap.Delete(&extKey); derr != nil && !errors.Is(derr, ebpf.ErrKeyNotExist) {
		return extKey, extVal, false, fmt.Errorf("delete bd peer L2 ESI ext for {bd %d, index %d}: %w", bdID, index, derr)
	}
	return extKey, extVal, true, nil
}

func (m *MapOperations) deleteBdPeerLocked(bdID, index uint16) (existed bool, err error) {
	forwardPresent := func() bool {
		var e HeadendEntry
		lerr := m.objs.BdPeerMap.Lookup(&BdPeerKey{BdId: bdID, Index: index}, &e)
		return !errors.Is(lerr, ebpf.ErrKeyNotExist)
	}

	restoreReverse, err := m.drainBdPeerReverseLocked(bdID, index)
	if err != nil {
		return forwardPresent(), err
	}
	extKey, extVal, extPresent, err := m.removeBdPeerExtLocked(bdID, index)
	if err != nil {
		if rerr := restoreReverse(); rerr != nil {
			err = fmt.Errorf("%w (restoring drained reverse entries also failed: %v)", err, rerr)
		}
		return forwardPresent(), err
	}
	if derr := m.objs.BdPeerMap.Delete(&BdPeerKey{BdId: bdID, Index: index}); derr != nil {
		if errors.Is(derr, ebpf.ErrKeyNotExist) {
			m.clearBdFloodSlotLocked(bdID, index)
			return false, nil
		}
		derr = fmt.Errorf("failed to delete bd peer entry: %w", derr)
		if rerr := restoreReverse(); rerr != nil {
			derr = fmt.Errorf("%w (restoring drained reverse entries also failed: %v)", derr, rerr)
		}
		if extPresent {
			if perr := m.objs.BdPeerL2ExtMap.Put(&extKey, &extVal); perr != nil {
				derr = fmt.Errorf("%w (restoring the L2 ESI ext also failed: %v)", derr, perr)
			}
		}
		return true, derr
	}
	m.clearBdFloodSlotLocked(bdID, index)
	return true, nil
}

// clearBdFloodSlotLocked clears the bit of a flood slot whose peer is gone.
// A bit left set costs the tc path one lookup per frame until the next
// create at that index or the next start, so a failure is not the delete's.
func (m *MapOperations) clearBdFloodSlotLocked(bdID, index uint16) {
	_ = m.setBdFloodSlotLocked(bdID, index, false)
}

// setBdFloodSlotLocked sets or clears the bit of a flood slot in
// bd_flood_slots_map, the slots the tc path floods to. Indices outside the
// flood range have no bit. The caller holds bdPeerLifecycle, which every
// writer of the map holds.
func (m *MapOperations) setBdFloodSlotLocked(bdID, index uint16, set bool) error {
	if !FloodPeerRange.Contains(index) {
		return nil
	}
	key := uint32(bdID)
	var cur uint32
	if err := m.objs.BdFloodSlotsMap.Lookup(key, &cur); err != nil {
		return fmt.Errorf("read the flood slots of bd %d: %w", bdID, err)
	}
	next := cur &^ (1 << index)
	if set {
		next = cur | 1<<index
	}
	if next == cur {
		return nil
	}
	if err := m.objs.BdFloodSlotsMap.Put(key, next); err != nil {
		return fmt.Errorf("write the flood slots of bd %d: %w", bdID, err)
	}
	return nil
}

// RecoverBdFloodSlots rewrites bd_flood_slots_map from bd_peer_map: the
// slots of every bridge domain's flood peers. The map is not pinned, so a
// start over pinned peers fills it here, before the data plane runs.
func (m *MapOperations) RecoverBdFloodSlots() error {
	m.bdPeerLifecycle.Lock()
	defer m.bdPeerLifecycle.Unlock()
	peers, err := m.ListBdPeers()
	if err != nil {
		return err
	}
	slots := map[uint16]uint32{}
	for k := range peers {
		if FloodPeerRange.Contains(k.Index) {
			slots[k.BdId] |= 1 << k.Index
		}
	}
	var (
		key uint32
		cur uint32
	)
	it := m.objs.BdFloodSlotsMap.Iterate()
	var stale []uint32
	for it.Next(&key, &cur) {
		if cur != 0 && cur != slots[uint16(key)] {
			stale = append(stale, key)
		}
	}
	if err := it.Err(); err != nil {
		return fmt.Errorf("read bd_flood_slots_map: %w", err)
	}
	for _, k := range stale {
		if err := m.objs.BdFloodSlotsMap.Put(k, slots[uint16(k)]); err != nil {
			return fmt.Errorf("write the flood slots of bd %d: %w", k, err)
		}
	}
	for bd, v := range slots {
		if err := m.objs.BdFloodSlotsMap.Put(uint32(bd), v); err != nil {
			return fmt.Errorf("write the flood slots of bd %d: %w", bd, err)
		}
	}
	return nil
}

// GetBdPeer retrieves a BD peer entry
func (m *MapOperations) GetBdPeer(bdID, index uint16) (*HeadendEntry, error) {
	key := &BdPeerKey{BdId: bdID, Index: index}
	var entry HeadendEntry
	if err := m.objs.BdPeerMap.Lookup(key, &entry); err != nil {
		return nil, fmt.Errorf("failed to lookup bd peer entry: %w", err)
	}
	return &entry, nil
}

// DeleteBdPeerIfFirstSegment deletes the bd_peer at {bdID, index} only when
// its entry's first segment equals seg -- the identity check and the delete
// run inside one bd_peer critical section, so a concurrent writer cannot
// free and reuse the slot between them. Returns (existed, matched, err):
// existed=false means the slot was already free; matched=false with
// existed=true means a DIFFERENT entry occupies the slot (nothing deleted);
// a transient read failure is an error, never a mismatch.
func (m *MapOperations) DeleteBdPeerIfFirstSegment(bdID, index uint16, seg [IPv6AddrLen]byte) (existed, matched bool, err error) {
	defer m.notifyBdPeerFreed()
	defer m.resyncBumAt(bdID, index)
	m.bdPeerLifecycle.Lock()
	defer m.bdPeerLifecycle.Unlock()
	var cur HeadendEntry
	lerr := m.objs.BdPeerMap.Lookup(&BdPeerKey{BdId: bdID, Index: index}, &cur)
	if errors.Is(lerr, ebpf.ErrKeyNotExist) {
		return false, false, nil
	}
	if lerr != nil {
		return true, false, fmt.Errorf("read bd peer entry {bd %d, index %d}: %w", bdID, index, lerr)
	}
	if cur.NumSegments < 1 || cur.Segments[0] != seg {
		return true, false, nil
	}
	ex, derr := m.deleteBdPeerOwnedLocked(bdID, index, OwnerRPC, false)
	if derr == nil {
		m.oweLearned(BdPeerKey{BdId: bdID, Index: index}) // as DeleteBdPeer
	}
	return ex, true, derr
}

// FindFreeBdPeerIndex probes the flood slots of a given BD and returns the
// first unused index, or MaxBumNexthops if all slots are occupied.
// This avoids iterating the entire bd_peer_map (ListBdPeers) on every create request.
func (m *MapOperations) FindFreeBdPeerIndex(bdID uint16) uint16 {
	m.bdPeerLifecycle.Lock()
	defer m.bdPeerLifecycle.Unlock()
	if i, ok := m.findFreeBdPeerIndexLocked(bdID, FloodPeerRange); ok {
		return i
	}
	return MaxBumNexthops
}

// findFreeBdPeerIndexLocked returns the lowest index of r that neither a peer
// nor an owner record of the BD holds, and false if there is none.
func (m *MapOperations) findFreeBdPeerIndexLocked(bdID uint16, r BdPeerRange) (uint16, bool) {
	var entry HeadendEntry
	owedFree, haveOwed := uint16(0), false
	for i := r.Base; i < r.End(); i++ {
		key := &BdPeerKey{BdId: bdID, Index: i}
		err := m.objs.BdPeerMap.Lookup(key, &entry)
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			if _, held := m.bdPeerHeld[*key]; held {
				continue
			}
			if _, owned, oerr := m.bdPeerOwners.Lookup(key); oerr != nil {
				return 0, false
			} else if owned {
				continue
			}
			if m.learnedOwedAt(*key) {
				// MACs learned behind its earlier peer may still point
				// at it (a walk could not remove them): any other free
				// slot is taken first, and this one only when there is
				// none, rather than leave the peer out.
				if !haveOwed {
					owedFree, haveOwed = i, true
				}
				continue
			}
			return i, true
		}
		if err != nil {
			// A transient read failure must not present an occupied slot
			// as free -- overwriting a live peer is worse than reporting
			// the BD full and letting the caller retry.
			return 0, false
		}
	}
	return owedFree, haveOwed
}

// ListBdPeers returns all BD peer entries
func (m *MapOperations) ListBdPeers() (map[BdPeerKey]*HeadendEntry, error) {
	result := make(map[BdPeerKey]*HeadendEntry)
	var key BdPeerKey
	var entry HeadendEntry
	iter := m.objs.BdPeerMap.Iterate()
	for iter.Next(&key, &entry) {
		entryCopy := entry
		result[key] = &entryCopy
	}
	if err := iter.Err(); err != nil {
		return nil, fmt.Errorf("failed to iterate bd peer map: %w", err)
	}
	return result, nil
}

// ListBdPeerL2Ext returns all L2 extension entries (ESI) keyed by (bd_id, index).
func (m *MapOperations) ListBdPeerL2Ext() (map[BdPeerKey]BdPeerL2ExtVal, error) {
	result := make(map[BdPeerKey]BdPeerL2ExtVal)
	var key BpfBdPeerL2ExtKey
	var val BdPeerL2ExtVal
	iter := m.objs.BdPeerL2ExtMap.Iterate()
	for iter.Next(&key, &val) {
		result[BdPeerKey{BdId: key.BdId, Index: key.Index}] = val
	}
	if err := iter.Err(); err != nil {
		return nil, fmt.Errorf("failed to iterate bd peer l2 ext map: %w", err)
	}
	return result, nil
}

// ListBdPeerRemotes returns, for each bridge-domain peer, the remote PE
// sources whose reverse entry (bd_peer_reverse_map) names it. A peer written
// without a reverse entry is not in it.
func (m *MapOperations) ListBdPeerRemotes() (map[BdPeerKey][][IPv6AddrLen]byte, error) {
	result := make(map[BdPeerKey][][IPv6AddrLen]byte)
	var key BdPeerReverseKey
	var val BdPeerReverseVal
	iter := m.objs.BdPeerReverseMap.Iterate()
	for iter.Next(&key, &val) {
		pk := BdPeerKey{BdId: key.BdId, Index: val.Index}
		result[pk] = append(result[pk], key.SrcAddr)
	}
	if err := iter.Err(); err != nil {
		return nil, fmt.Errorf("failed to iterate bd_peer_reverse_map: %w", err)
	}
	return result, nil
}

// ===== Flush Operations =====
//
// Each Flush* method removes every entry from its target map in a single
// operation. The two-phase pattern (collect keys then delete) avoids
// mutating the map while iterating, which kernel BPF map iterators do
// not guarantee safety for. Partial failures return the count of
// entries already deleted plus an error so the caller can log progress.

// flushKeys deletes the listed prefixes from one of the main LPM maps.
// When scope is non-empty, entries whose recorded owner differs are
// skipped (owner-scoped flush). When scope is empty every entry is
// deleted with force=true to bypass the owner check; this is the
// "drop everything" mode kept for migrations and operator escape hatches.
// The two-pass shape (list, then delete) mirrors the existing
// non-owner-aware flush and keeps the kernel BPF iterator from observing
// mutations mid-traversal.
// flushScoped deletes only the prefixes recorded under scope.
// Cross-owner entries surface as ErrEntryOwnerMismatch from deleteOne and
// are treated as skips; any other error halts the flush and returns the
// partial count so the caller can log progress.
func flushScoped[E any](
	entries map[string]*E,
	scope OwnerTag,
	deleteOne func(prefix string, requester OwnerTag) error,
	label string,
) (uint32, error) {
	var count uint32
	for prefix := range entries {
		if err := deleteOne(prefix, scope); err != nil {
			if errors.Is(err, ErrEntryOwnerMismatch) {
				continue
			}
			return count, fmt.Errorf("flush %s: delete %q: %w", label, prefix, err)
		}
		count++
	}
	return count, nil
}

// flushForce deletes every prefix unconditionally. Any error halts and
// returns the partial count.
func flushForce[E any](
	entries map[string]*E,
	deleteOne func(prefix string) error,
	label string,
) (uint32, error) {
	var count uint32
	for prefix := range entries {
		if err := deleteOne(prefix); err != nil {
			return count, fmt.Errorf("flush %s: delete %q: %w", label, prefix, err)
		}
		count++
	}
	return count, nil
}

// FlushSidFunctions removes SID function entries whose owner matches
// scope. scope must be non-empty; use ForceFlushSidFunctions to drop
// every entry regardless of owner.
func (m *MapOperations) FlushSidFunctions(scope OwnerTag) (uint32, error) {
	if scope == "" {
		return 0, fmt.Errorf("FlushSidFunctions: scope must be non-empty; use ForceFlushSidFunctions for unconditional flush")
	}
	entries, err := m.ListSidFunctions()
	if err != nil {
		return 0, err
	}
	return flushScoped(entries, scope, m.DeleteSidFunction, "sid_function")
}

// ForceFlushSidFunctions removes every SID function entry regardless of
// owner. Reserved for operator escape hatches; the everyday flush path
// (RPC and BGP) scopes by owner via FlushSidFunctions.
func (m *MapOperations) ForceFlushSidFunctions() (uint32, error) {
	entries, err := m.ListSidFunctions()
	if err != nil {
		return 0, err
	}
	return flushForce(entries, m.ForceDeleteSidFunction, "sid_function")
}

// FlushHeadendV4AllVRFs removes the headend_v4 entries of every VRF whose
// owner matches scope (and those with no owner recorded), and the owner
// records of scope left without an entry. scope must be non-empty; use
// ForceFlushHeadendV4 to drop every entry.
func (m *MapOperations) FlushHeadendV4AllVRFs(scope OwnerTag) (uint32, error) {
	if scope == "" {
		return 0, fmt.Errorf("FlushHeadendV4AllVRFs: scope must be non-empty; use ForceFlushHeadendV4 for unconditional flush")
	}
	m.headendLifecycle.Lock()
	defer m.headendLifecycle.Unlock()
	return flushHeadend[HeadendV4Key](m.objs.HeadendV4Map, m.headendV4Owners, nil, scope, false, "v4")
}

// FlushHeadendV4In is FlushHeadendV4AllVRFs for VRF vrfID only.
func (m *MapOperations) FlushHeadendV4In(vrfID uint32, scope OwnerTag) (uint32, error) {
	if scope == "" {
		return 0, fmt.Errorf("FlushHeadendV4In: scope must be non-empty")
	}
	m.headendLifecycle.Lock()
	defer m.headendLifecycle.Unlock()
	return flushHeadend[HeadendV4Key](m.objs.HeadendV4Map, m.headendV4Owners, &vrfID, scope, false, "v4")
}

// ForceFlushHeadendV4 removes every headend_v4 entry and owner record of
// every VRF, regardless of owner.
func (m *MapOperations) ForceFlushHeadendV4() (uint32, error) {
	m.headendLifecycle.Lock()
	defer m.headendLifecycle.Unlock()
	return flushHeadend[HeadendV4Key](m.objs.HeadendV4Map, m.headendV4Owners, nil, "", true, "v4")
}

// FlushHeadendV6AllVRFs removes the headend_v6 entries of every VRF whose
// owner matches scope (and those with no owner recorded), and the owner
// records of scope left without an entry. scope must be non-empty; use
// ForceFlushHeadendV6 to drop every entry.
func (m *MapOperations) FlushHeadendV6AllVRFs(scope OwnerTag) (uint32, error) {
	if scope == "" {
		return 0, fmt.Errorf("FlushHeadendV6AllVRFs: scope must be non-empty; use ForceFlushHeadendV6 for unconditional flush")
	}
	m.headendLifecycle.Lock()
	defer m.headendLifecycle.Unlock()
	return flushHeadend[HeadendV6Key](m.objs.HeadendV6Map, m.headendV6Owners, nil, scope, false, "v6")
}

// FlushHeadendV6In is FlushHeadendV6AllVRFs for VRF vrfID only.
func (m *MapOperations) FlushHeadendV6In(vrfID uint32, scope OwnerTag) (uint32, error) {
	if scope == "" {
		return 0, fmt.Errorf("FlushHeadendV6In: scope must be non-empty")
	}
	m.headendLifecycle.Lock()
	defer m.headendLifecycle.Unlock()
	return flushHeadend[HeadendV6Key](m.objs.HeadendV6Map, m.headendV6Owners, &vrfID, scope, false, "v6")
}

// ForceFlushHeadendV6 removes every headend_v6 entry and owner record of
// every VRF, regardless of owner.
func (m *MapOperations) ForceFlushHeadendV6() (uint32, error) {
	m.headendLifecycle.Lock()
	defer m.headendLifecycle.Unlock()
	return flushHeadend[HeadendV6Key](m.objs.HeadendV6Map, m.headendV6Owners, nil, "", true, "v6")
}

// FlushHeadendL2 removes every headend_l2 entry.
func (m *MapOperations) FlushHeadendL2() (uint32, error) {
	n, err := m.DeleteHeadendL2Where(func(uint32) bool { return true })
	return uint32(n), err
}

// FlushFdb removes FDB entries, optionally scoped to a single BD and
// optionally keeping user-configured static entries. bdID == 0 means
// all BDs; keepStatic == true skips entries with IsStatic != 0.
func (m *MapOperations) FlushFdb(bdID uint16, keepStatic bool) (uint32, error) {
	// Serialize the static/owner checks and deletion with userspace publication.
	m.controlLifecycle.Lock()
	defer m.controlLifecycle.Unlock()
	entries, err := m.ListFdb()
	if err != nil {
		return 0, err
	}
	var count uint32
	for key, entry := range entries {
		if bdID != 0 && key.BdId != bdID {
			continue
		}
		if keepStatic && entry.IsStatic != 0 {
			continue
		}
		tag, owned, oerr := m.fdbOwners.Lookup(&key)
		if oerr != nil {
			return count, oerr
		}
		if owned && tag != OwnerRPC {
			continue
		}
		if err := deleteControlEntry[FdbKey, FdbEntry](m.objs.FdbMap, m.fdbOwners, &key, OwnerRPC, false); err != nil {
			return count, fmt.Errorf("flush fdb: delete bd=%d mac=%s: %w",
				key.BdId, net.HardwareAddr(key.Mac[:]), err)
		}
		if fdbDynamic(entry) {
			m.fdbLearnForgot(key.BdId)
		}
		count++
	}
	return count, nil
}

// FlushBdPeers removes BD peer entries, optionally scoped to a single BD.
// bdID == 0 means all BDs. The companion reverse-map entries are cleaned
// up transitively via DeleteBdPeer, and the remote MACs the data plane
// learned behind the removed peers go after them, with one listing of the
// FDB (DeleteLearnedRemoteFdbBehind).
func (m *MapOperations) FlushBdPeers(bdID uint16) (count uint32, err error) {
	// Snapshot and delete under one critical section: a slot deleted and
	// re-created by a concurrent writer between the two would otherwise be
	// flushed as if it were the snapshotted peer.
	// One devmap rebuild per BD whose flood slots it touched, not per
	// peer, after the lock.
	touched := map[uint16]struct{}{}
	freed := map[BdPeerKey]struct{}{}
	defer func() { // last, also when the flush stopped early
		// The freed slots are owed already, so the rebuild and the freed
		// notice need not wait for this walk. What it cannot remove stays
		// owed (ErrLearnedFdbOwed); it is the error only of a flush that
		// did all else.
		if _, lerr := m.DeleteLearnedRemoteFdbBehind(freed); lerr != nil && err == nil {
			err = fmt.Errorf("flush bd_peer: removed %d peers, but not all the MACs learned behind them: %w", count, lerr)
		}
	}()
	defer m.notifyBdPeerFreed()
	defer func() {
		for bd := range touched {
			m.resyncBum(bd)
		}
	}()
	m.bdPeerLifecycle.Lock()
	defer m.bdPeerLifecycle.Unlock()
	var (
		key   BdPeerKey
		entry HeadendEntry
		keys  []BdPeerKey
	)
	iter := m.objs.BdPeerMap.Iterate()
	for iter.Next(&key, &entry) {
		keys = append(keys, key)
	}
	if err := iter.Err(); err != nil {
		return 0, fmt.Errorf("flush bd_peer: snapshot: %w", err)
	}
	for _, key := range keys {
		if bdID != 0 && key.BdId != bdID {
			continue
		}
		// The ES range belongs to the BGP applier's EVPN aliasing state
		// (see EsPeerRange); flushing it here would leave the applier's
		// ledger, the FDB pointers and the ECMP group referencing a peer
		// that no longer exists, with nothing to trigger a repair. The
		// other ranges are decided by the owner below.
		if EsPeerRange.Contains(key.Index) {
			continue
		}
		tag, owned, oerr := m.bdPeerOwners.Lookup(&key)
		if oerr != nil {
			return count, oerr
		}
		if owned && tag != OwnerRPC {
			continue
		}
		if FloodPeerRange.Contains(key.Index) {
			touched[key.BdId] = struct{}{}
		}
		existed, err := m.deleteBdPeerOwnedLocked(key.BdId, key.Index, OwnerRPC, false)
		if err != nil {
			return count, fmt.Errorf("flush bd_peer: delete bd=%d idx=%d: %w",
				key.BdId, key.Index, err)
		}
		freed[key] = struct{}{}
		m.oweLearned(key) // before the unlock: a create that takes it removes them first
		if existed {
			count++
		}
	}
	return count, nil
}

// FlushVlanTable removes dx2v entries, optionally scoped to a single
// table. tableID == 0 means all tables.
func (m *MapOperations) FlushVlanTable(tableID uint16) (uint32, error) {
	entries, err := m.ListDx2vVlan()
	if err != nil {
		return 0, err
	}
	var count uint32
	for key := range entries {
		if tableID != 0 && key.TableId != tableID {
			continue
		}
		if err := m.DeleteDx2vVlan(key.TableId, key.VlanId); err != nil {
			return count, fmt.Errorf("flush dx2v: delete table=%d vlan=%d: %w",
				key.TableId, key.VlanId, err)
		}
		count++
	}
	return count, nil
}

// ===== Helper Functions =====

func buildLpmKeyV6(cidr string) (*LpmKeyV6, error) {
	ip, prefixLen, err := ParseCIDR(cidr)
	if err != nil {
		return nil, err
	}

	ip6 := ip.To16()
	if ip6 == nil {
		return nil, fmt.Errorf("not an IPv6 address: %s", cidr)
	}

	key := &LpmKeyV6{
		Prefixlen: uint32(prefixLen),
	}
	copy(key.Addr[:], ip6)
	return key, nil
}

// lpmKeyV6ToString renders key in a form buildLpmKeyV6 reads back to the
// same key. An IPv4-mapped address is written as IPv4 when the key came
// from an IPv4 prefix (at most 32 bits) and as ::ffff:a.b.c.d otherwise,
// since an IPv4 prefix longer than /32 does not parse.
func lpmKeyV6ToString(key *LpmKeyV6) string {
	addr := netip.AddrFrom16(key.Addr)
	if addr.Is4In6() && key.Prefixlen <= 32 {
		return fmt.Sprintf("%s/%d", addr.Unmap(), key.Prefixlen)
	}
	return fmt.Sprintf("%s/%d", addr, key.Prefixlen)
}

// ValidateSIDPrefix checks that a SID's trigger prefix is written as an
// IPv6 prefix (or a bare IPv6 address, taken as /128). An IPv4 prefix or an
// IPv4-mapped one is refused: its LPM key would cover IPv6 space the text
// does not name (0.0.0.0/0 becomes ::/0, 10.0.0.0/24 and 10.1.0.0/24 both
// become ::/24), and the data plane never sees IPv4-mapped destinations.
func ValidateSIDPrefix(prefix string) error {
	var addr netip.Addr
	if p, err := netip.ParsePrefix(prefix); err == nil {
		addr = p.Addr()
	} else if a, aerr := netip.ParseAddr(prefix); aerr == nil {
		addr = a
	} else {
		return fmt.Errorf("trigger_prefix %q is not an IPv6 prefix: %w", prefix, err)
	}
	if !addr.Is6() || addr.Is4In6() || addr.Zone() != "" {
		return fmt.Errorf("trigger_prefix %q must be an IPv6 prefix that is not IPv4-mapped", prefix)
	}
	return nil
}

// buildInstallLpmKeyV6 is buildLpmKeyV6 for a SID being installed: the
// prefix must pass ValidateSIDPrefix. Removal and lookup keep the lenient
// buildLpmKeyV6 so an entry an earlier version installed from an IPv4
// prefix can still be named and removed.
func buildInstallLpmKeyV6(cidr string) (*LpmKeyV6, error) {
	if err := ValidateSIDPrefix(cidr); err != nil {
		return nil, err
	}
	return buildLpmKeyV6(cidr)
}

func buildHeadendL2Key(ifindex uint32, vlanID uint16) *HeadendL2Key {
	return &HeadendL2Key{
		Ifindex: ifindex,
		VlanId:  vlanID,
	}
}

func buildFdbKey(bdID uint16, mac net.HardwareAddr) *FdbKey {
	key := &FdbKey{BdId: bdID}
	copy(key.Mac[:], mac)
	return key
}

// ParseSegments parses a list of segment strings into the Segments array
func ParseSegments(segments []string) ([MaxSegments][IPv6AddrLen]uint8, uint8, error) {
	var result [MaxSegments][IPv6AddrLen]uint8

	if len(segments) > MaxSegments {
		return result, 0, fmt.Errorf("too many segments: %d (max %d)", len(segments), MaxSegments)
	}

	for i, seg := range segments {
		// ParseIPv6 reads "" as the zero address, which an optional field
		// wants; an empty element of a list ("fc00::1," or "") is a mistake.
		// "::" itself stays readable: a stored record writes the zero
		// address that way.
		if seg == "" {
			return result, 0, fmt.Errorf("invalid segment %d: empty", i)
		}
		addr, err := ParseIPv6(seg)
		if err != nil {
			return result, 0, fmt.Errorf("invalid segment %d: %w", i, err)
		}
		result[i] = addr
	}

	return result, uint8(len(segments)), nil
}

// FormatIPv6 formats a byte array as an IPv6 address string
func FormatIPv6(addr [IPv6AddrLen]uint8) string {
	ip := net.IP(addr[:])
	return ip.String()
}

// ParseIPv4Optional parses an IPv4 address string into a 4-byte array.
// Returns zero array if addr is empty (optional field).
func ParseIPv4Optional(addr string) ([IPv4AddrLen]uint8, error) {
	var result [IPv4AddrLen]uint8
	if addr == "" {
		return result, nil
	}
	ip := net.ParseIP(addr)
	if ip == nil {
		return result, fmt.Errorf("invalid IPv4 address: %s", addr)
	}
	ip4 := ip.To4()
	if ip4 == nil {
		return result, fmt.Errorf("not an IPv4 address: %s", addr)
	}
	copy(result[:], ip4)
	return result, nil
}

// FormatIPv4Optional formats a 4-byte array as an IPv4 address string.
// Returns empty string if all bytes are zero.
func FormatIPv4Optional(addr [IPv4AddrLen]uint8) string {
	if addr == [IPv4AddrLen]uint8{} {
		return ""
	}
	return net.IP(addr[:]).String()
}

// FormatSegments formats the segments array as a string slice
// numSegments comes from map data, which a writer outside the API can set
// beyond MaxSegments; only the segments the array holds are listed.
func FormatSegments(segments [MaxSegments][IPv6AddrLen]uint8, numSegments uint8) []string {
	n := min(int(numSegments), MaxSegments)
	result := make([]string, 0, n)
	for i := range n {
		result = append(result, FormatIPv6(segments[i]))
	}
	return result
}

// GetSharedReadOnlyMaps returns BPF maps that vinbero manages and plugins may
// only read. Writes to integrity maps always prevent loading the plugin.
// In warn mode, writes to other read-only maps are logged and the load proceeds.
func (m *MapOperations) GetSharedReadOnlyMaps() map[string]*ebpf.Map {
	return map[string]*ebpf.Map{
		"sid_function_map":    m.objs.SidFunctionMap,
		"sid_aux_map":         m.objs.SidAuxMap,
		"headend_v4_map":      m.objs.HeadendV4Map,
		"headend_v6_map":      m.objs.HeadendV6Map,
		"mup_uplink_v4_map":   m.objs.MupUplinkV4Map,
		"mup_uplink_v6_map":   m.objs.MupUplinkV6Map,
		"headend_l2_map":      m.objs.HeadendL2Map,
		"fdb_map":             m.objs.FdbMap,
		"bd_peer_map":         m.objs.BdPeerMap,
		"bd_peer_reverse_map": m.objs.BdPeerReverseMap,
		"esi_map":             m.objs.EsiMap,
		"esi_peer_map":        m.objs.EsiPeerMap,
		"bd_peer_l2_ext_map":  m.objs.BdPeerL2ExtMap,
		"headend_l2_ext_map":  m.objs.HeadendL2ExtMap,
		"bd_local_esi_map":    m.objs.BdLocalEsiMap,
		"dx2v_map":            m.objs.Dx2vMap,
		"tailcall_ctx_map":    m.objs.TailcallCtxMap,
		"ingress_vrf_map":     m.objs.IngressVrfMap,
		"ingress_policy_map":  m.objs.IngressPolicyMap,
		"irb_policy_map":      m.objs.IrbPolicyMap,
		"bd_irb_gw_map":       m.objs.BdIrbGwMap,
		"svi_to_bd_map":       m.objs.SviToBdMap,
		"ecmp_group_map":      m.objs.EcmpGroupMap,
		"ecmp_path_map":       m.objs.EcmpPathMap,
		// Written by the userspace prober only; the data plane and plugins
		// just read it, so it is control-plane-owned and read-only for
		// plugins. Reclassify to read-write if a BPF-side liveness writer
		// (e.g. TX-error-driven bit clearing) ever lands.
		"ecmp_live_map": m.objs.EcmpLiveMap,
		// Written only by SidFunctionService (proxy IFACE-IN bindings);
		// the return-path dispatcher and plugins just read it.
		"service_ingress_map": m.objs.ServiceIngressMap,
		// Written only by the control plane from a plugin's VRF scope; the
		// built-in End.DT4/DT6/DT46 read it after a plugin handoff. It is also
		// BPF_F_RDONLY_PROG, so the kernel refuses a plugin write structurally,
		// not only the validator.
		"plugin_endt_vrf_map": m.objs.PluginEndtVrfMap,
		// Written only by the control plane (SR Policy applier and RPC); a
		// headend reads the transport SIDs of a headend_entry's policy_id
		// here, and a miss means "bare service SID", so a plugin must see
		// the live map, not an empty copy. It is BPF_F_RDONLY_PROG, so the
		// kernel refuses a plugin write however the plugin derives the
		// pointer, and the validator refuses one it finds as to an integrity
		// map.
		"sr_policy_map": m.objs.SrPolicyMap,
	}
}

// GetSharedReadWriteMaps returns BPF maps plugins may write to (or that are
// logically vinbero-managed but the kernel verifier requires write access for
// normal operation — stats counters, scratch buffers, PROG_ARRAY dispatch).
// slot_stats_* are written from tailcall_epilogue on behalf of the plugin, so
// they need to appear writable to the plugin ELF at verification time.
func (m *MapOperations) GetSharedReadWriteMaps() map[string]*ebpf.Map {
	return map[string]*ebpf.Map{
		"scratch_map":               m.objs.ScratchMap,
		"stats_map":                 m.objs.StatsMap,
		"slot_stats_endpoint":       m.objs.SlotStatsEndpoint,
		"slot_stats_headend_v4":     m.objs.SlotStatsHeadendV4,
		"slot_stats_headend_v6":     m.objs.SlotStatsHeadendV6,
		"slot_stats_headend_l2":     m.objs.SlotStatsHeadendL2,
		"slot_stats_service_return": m.objs.SlotStatsServiceReturn,
		MapNameSidEndpointProgs:     m.objs.SidEndpointProgs,
		MapNameHeadendV4Progs:       m.objs.HeadendV4Progs,
		MapNameHeadendV6Progs:       m.objs.HeadendV6Progs,
		MapNameHeadendL2Progs:       m.objs.HeadendL2Progs,
		// The End.AD forward path seeds/updates the cache from BPF.
		"ad_cache_map":            m.objs.AdCacheMap,
		MapNameServiceReturnProgs: m.objs.ServiceReturnProgs,
	}
}

// SharedReadOnlyMapNames returns the names of every shared map that vinbero
// treats as plugin-readable but not plugin-writable. The list mirrors
// GetSharedReadOnlyMaps; TestSharedMapPartitioning enforces the invariant
// so the asm-level RO write enforcer in the validator keeps in sync with
// the runtime classification.
//
// Used by callers (notably `vbctl plugin validate`) that want the RO set
// without instantiating MapOperations against a live BPF object.
func SharedReadOnlyMapNames() []string {
	return []string{
		"sid_function_map",
		"sid_aux_map",
		"headend_v4_map",
		"headend_v6_map",
		"mup_uplink_v4_map",
		"mup_uplink_v6_map",
		"headend_l2_map",
		"fdb_map",
		"bd_peer_map",
		"bd_peer_reverse_map",
		"esi_map",
		"esi_peer_map",
		"bd_peer_l2_ext_map",
		"headend_l2_ext_map",
		"bd_local_esi_map",
		"dx2v_map",
		"tailcall_ctx_map",
		"ingress_vrf_map",
		"ingress_policy_map",
		"irb_policy_map",
		"bd_irb_gw_map",
		"svi_to_bd_map",
		"ecmp_group_map",
		"ecmp_path_map",
		"ecmp_live_map",
		"service_ingress_map",
		"plugin_endt_vrf_map",
		"sr_policy_map",
	}
}

// SharedReadWriteMapNames returns the names of every shared map plugins may
// write to (or that the kernel verifier needs writable for normal operation).
// Mirrors GetSharedReadWriteMaps; same partitioning invariant applies.
func SharedReadWriteMapNames() []string {
	return []string{
		"scratch_map",
		"stats_map",
		"slot_stats_endpoint",
		"slot_stats_headend_v4",
		"slot_stats_headend_v6",
		"slot_stats_headend_l2",
		"slot_stats_service_return",
		MapNameSidEndpointProgs,
		MapNameHeadendV4Progs,
		MapNameHeadendV6Progs,
		MapNameHeadendL2Progs,
		"ad_cache_map",
		MapNameServiceReturnProgs,
	}
}

// SharedReadOnlyMapNamesSet returns SharedReadOnlyMapNames in set form so
// the validator can do O(1) membership tests without rebuilding a map per
// plugin.
func SharedReadOnlyMapNamesSet() map[string]struct{} {
	out := make(map[string]struct{}, 16)
	for _, n := range SharedReadOnlyMapNames() {
		out[n] = struct{}{}
	}
	return out
}

// ========== Plugin Registration ==========

const (
	EndpointPluginBase = 32
	EndpointProgMax    = 64
	HeadendPluginBase  = 16
	HeadendProgMax     = 32
)

// PluginMapType identifiers accepted by RegisterPlugin / UnregisterPlugin.
const (
	MapTypeEndpoint  = "endpoint"
	MapTypeHeadendV4 = "headend_v4"
	MapTypeHeadendV6 = "headend_v6"
	MapTypeHeadendL2 = "headend_l2"
)

// PluginRegistrableMapTypes lists the PROG_ARRAY map types a plugin may
// register into (see PluginSlotRange). service_return is excluded because
// its slots are builtin-only; the CLI --type help derives from this list
// so it never advertises a non-registrable target.
var PluginRegistrableMapTypes = []string{
	MapTypeEndpoint,
	MapTypeHeadendV4,
	MapTypeHeadendV6,
	MapTypeHeadendL2,
}

// BPF map names for vinbero-managed PROG_ARRAYs. Referenced by the shared-map
// getters, resolvePluginMap, and the plugin validator's tail-call whitelist.
const (
	MapNameSidEndpointProgs = "sid_endpoint_progs"
	MapNameHeadendV4Progs   = "headend_v4_progs"
	MapNameHeadendV6Progs   = "headend_v6_progs"
	MapNameHeadendL2Progs   = "headend_l2_progs"
	// Service-programming return-path dispatch. Not plugin-registrable
	// (no PluginSlotRange entry) and deliberately absent from
	// ValidTailCallMaps: plugins may not dispatch into the proxy return
	// path. Listed in the shared read-write partition only so the plugin
	// ELF's copy of the map resolves to the real one.
	MapNameServiceReturnProgs = "service_return_progs"
)

var (
	ErrReservedSlot = fmt.Errorf("cannot register plugin in reserved slot")
	ErrIndexTooHigh = fmt.Errorf("plugin index exceeds PROG_ARRAY capacity")
)

// PluginSlotRange returns the [base, max) plugin slot range for the given
// map_type, or an error if map_type is unknown. Single source of truth for
// "what counts as a plugin slot" — RegisterPlugin / UnregisterPlugin and the
// PluginAux RPC validators all derive from this.
func PluginSlotRange(mapType string) (base, max uint32, err error) {
	switch mapType {
	case MapTypeEndpoint:
		return EndpointPluginBase, EndpointProgMax, nil
	case MapTypeHeadendV4, MapTypeHeadendV6, MapTypeHeadendL2:
		return HeadendPluginBase, HeadendProgMax, nil
	default:
		return 0, 0, fmt.Errorf("unknown map_type %q (expected endpoint / headend_v4 / headend_v6 / headend_l2)", mapType)
	}
}

// ValidatePluginSlot rejects (map_type, slot) pairs that fall outside a plugin
// PROG_ARRAY range. Errors wrap ErrReservedSlot (slot below base, would step on
// builtin behaviors) or ErrIndexTooHigh (slot at or above the array capacity).
func ValidatePluginSlot(mapType string, slot uint32) error {
	base, max, err := PluginSlotRange(mapType)
	if err != nil {
		return err
	}
	if slot < base {
		return fmt.Errorf("%w: index %d < base %d for %s", ErrReservedSlot, slot, base, mapType)
	}
	if slot >= max {
		return fmt.Errorf("%w: index %d >= max %d for %s", ErrIndexTooHigh, slot, max, mapType)
	}
	return nil
}

// HasEndpointPlugin reports whether a plugin XDP program is loaded in the
// given endpoint PROG_ARRAY slot. A failed read is reported as no; callers
// that act on "no" should use EndpointPluginReady.
func (m *MapOperations) HasEndpointPlugin(slot uint32) bool {
	ready, _ := m.EndpointPluginReady(slot)
	return ready
}

// EndpointPluginReady reports whether a plugin XDP program is loaded in the
// given endpoint PROG_ARRAY slot. It reads the PROG_ARRAY, so a program
// loaded or removed through any path is seen at once, and it answers no for
// a slot an UnregisterPlugin is removing, from before its pre-unregister
// hook runs. A lookup that fails for a reason other than an empty slot
// returns the error: the slot may well hold a program.
func (m *MapOperations) EndpointPluginReady(slot uint32) (bool, error) {
	if slot < EndpointPluginBase || slot >= EndpointProgMax {
		return false, nil
	}
	m.endpointSlotsMu.RLock()
	unregistering := m.endpointUnregistering[slot]
	m.endpointSlotsMu.RUnlock()
	if unregistering || m.objs == nil || m.objs.SidEndpointProgs == nil {
		return false, nil
	}
	var progID uint32
	if err := m.objs.SidEndpointProgs.Lookup(slot, &progID); err != nil {
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("lookup endpoint slot %d: %w", slot, err)
	}
	return progID != 0, nil
}

// SetEndpointSlotHooks wires callbacks around endpoint PROG_ARRAY slot
// changes. preUnregister runs before UnregisterPlugin deletes a program from
// sid_endpoint_progs, with EndpointPluginReady already answering no for the
// slot, so routes naming a SID that dispatches to it can be withdrawn while
// it still forwards; a non-nil error aborts the unregister. onChange runs
// after RegisterPlugin loads a program into a slot and after an
// UnregisterPlugin is aborted, so what preUnregister withdrew can be
// advertised again. Both run on the caller's goroutine, outside the map
// lock, and must not register or unregister endpoint programs. Nil removes
// a hook.
func (m *MapOperations) SetEndpointSlotHooks(onChange func(uint32), preUnregister func(uint32) error) {
	if onChange == nil {
		m.endpointChangeHook.Store(nil)
	} else {
		m.endpointChangeHook.Store(&onChange)
	}
	if preUnregister == nil {
		m.endpointPreUnregHook.Store(nil)
	} else {
		m.endpointPreUnregHook.Store(&preUnregister)
	}
}

func (m *MapOperations) notifyEndpointSlotChange(slot uint32) {
	if hook := m.endpointChangeHook.Load(); hook != nil {
		(*hook)(slot)
	}
}

func (m *MapOperations) setEndpointSlotUnregistering(slot uint32, unregistering bool) {
	m.endpointSlotsMu.Lock()
	defer m.endpointSlotsMu.Unlock()
	if !unregistering {
		delete(m.endpointUnregistering, slot)
		return
	}
	if m.endpointUnregistering == nil {
		m.endpointUnregistering = make(map[uint32]bool)
	}
	m.endpointUnregistering[slot] = true
}

// RegisterPlugin registers an external BPF program into a PROG_ARRAY slot.
// Only plugin-range indices are allowed (built-in slots are protected).
func (m *MapOperations) RegisterPlugin(mapType string, index uint32, progFD int) error {
	if err := ValidatePluginSlot(mapType, index); err != nil {
		return err
	}
	targetMap, _, _, err := m.resolvePluginMap(mapType)
	if err != nil {
		return err
	}
	if mapType != MapTypeEndpoint {
		return targetMap.Update(index, uint32(progFD), ebpf.UpdateAny)
	}
	m.endpointOpMu.Lock()
	err = targetMap.Update(index, uint32(progFD), ebpf.UpdateAny)
	m.endpointOpMu.Unlock()
	if err != nil {
		return err
	}
	m.notifyEndpointSlotChange(index)
	return nil
}

// UnregisterPlugin removes a plugin from a PROG_ARRAY slot. For the
// endpoint PROG_ARRAY it runs the pre-unregister hook first
// (SetEndpointSlotHooks) and keeps the program when the hook fails.
func (m *MapOperations) UnregisterPlugin(mapType string, index uint32) error {
	if err := ValidatePluginSlot(mapType, index); err != nil {
		return err
	}
	targetMap, _, _, err := m.resolvePluginMap(mapType)
	if err != nil {
		return err
	}
	if mapType != MapTypeEndpoint {
		return targetMap.Delete(index)
	}
	m.endpointOpMu.Lock()
	m.setEndpointSlotUnregistering(index, true)
	if hook := m.endpointPreUnregHook.Load(); hook != nil {
		err = (*hook)(index)
	}
	if err == nil {
		err = targetMap.Delete(index)
	}
	m.setEndpointSlotUnregistering(index, false)
	m.endpointOpMu.Unlock()
	if err != nil {
		// The hook may have withdrawn routes before the abort; whatever is in
		// the slot now is told to the hook owner, which advertises again if
		// the program is still there.
		m.notifyEndpointSlotChange(index)
	}
	return err
}

func (m *MapOperations) resolvePluginMap(mapType string) (*ebpf.Map, uint32, uint32, error) {
	switch mapType {
	case MapTypeEndpoint:
		return m.objs.SidEndpointProgs, EndpointPluginBase, EndpointProgMax, nil
	case MapTypeHeadendV4:
		return m.objs.HeadendV4Progs, HeadendPluginBase, HeadendProgMax, nil
	case MapTypeHeadendV6:
		return m.objs.HeadendV6Progs, HeadendPluginBase, HeadendProgMax, nil
	case MapTypeHeadendL2:
		return m.objs.HeadendL2Progs, HeadendPluginBase, HeadendProgMax, nil
	default:
		return nil, 0, 0, fmt.Errorf("unknown plugin map type: %s", mapType)
	}
}

// ===== Ethernet Segment (ESI) Map Operations =====

// EsiConfig is the user-facing description of an Ethernet Segment. NewEsiEntry
// packs it into the BPF-side EsiEntry (handling the bool→uint8 flag).
type EsiConfig struct {
	LocalAttached  bool
	RedundancyMode uint8 // zero = UNSPECIFIED
	LocalPeSrcAddr [IPv6AddrLen]byte
	DfPeSrcAddr    [IPv6AddrLen]byte
}

// NewEsiEntry builds an EsiEntry from user-facing fields.
func NewEsiEntry(cfg EsiConfig) *EsiEntry {
	e := &EsiEntry{RedundancyMode: cfg.RedundancyMode}
	if cfg.LocalAttached {
		e.LocalAttached = 1
	}
	e.DfPeSrcAddr = cfg.DfPeSrcAddr
	e.LocalPeSrcAddr = cfg.LocalPeSrcAddr
	return e
}

// IsLocalAttached reports whether this PE attaches to the ES.
func (e *EsiEntry) IsLocalAttached() bool { return e.LocalAttached != 0 }

// ParseESI decodes a colon-separated 10-byte ESI string (e.g., "00:11:22:33:44:55:66:77:88:99")
// into a fixed-size array. Empty string returns all-zero ESI (single-homing sentinel),
// which is accepted by BdPeer callers but rejected by CreateEsi.
func ParseESI(s string) ([ESILen]byte, error) {
	var out [ESILen]byte
	if s == "" {
		return out, nil
	}
	// net.ParseMAC only accepts 6/8/20-byte MACs, so roll our own fixed-width parser.
	hw, err := parseColonHex(s, ESILen)
	if err != nil {
		return out, fmt.Errorf("ESI: %w", err)
	}
	copy(out[:], hw)
	return out, nil
}

// ParseValidESI is ParseESI plus evpn.ValidateESI: the entry points that can
// put an ESI on the wire or into a new table entry use it, so a value that a
// receiving BGP speaker would reject never gets in. Lookups, deletes and
// withdraws use ParseESI so a value stored earlier can still be removed.
func ParseValidESI(s string) ([ESILen]byte, error) {
	esi, err := ParseESI(s)
	if err != nil {
		return esi, err
	}
	if err := evpn.ValidateESI(esi); err != nil {
		return esi, err
	}
	return esi, nil
}

// FormatESI encodes a 10-byte ESI as colon-separated hex. All-zero returns ""
// so BdPeer/FdbEntry proto responses surface the "single-homing" case as empty.
func FormatESI(esi [ESILen]byte) string {
	var zero [ESILen]byte
	if esi == zero {
		return ""
	}
	return net.HardwareAddr(esi[:]).String()
}

// parseColonHex decodes a "xx:xx:..." colon-separated hex string of exactly
// n bytes. A small generalisation point so ESI and any future colon-hex
// identifiers can share it.
func parseColonHex(s string, n int) ([]byte, error) {
	parts := strings.Split(s, ":")
	if len(parts) != n {
		return nil, fmt.Errorf("must have %d colon-separated bytes, got %d", n, len(parts))
	}
	out := make([]byte, n)
	for i, p := range parts {
		if len(p) == 0 || len(p) > 2 {
			return nil, fmt.Errorf("byte[%d]=%q: invalid length", i, p)
		}
		var b byte
		for _, c := range p {
			var nib byte
			switch {
			case c >= '0' && c <= '9':
				nib = byte(c - '0')
			case c >= 'a' && c <= 'f':
				nib = byte(c-'a') + 10
			case c >= 'A' && c <= 'F':
				nib = byte(c-'A') + 10
			default:
				return nil, fmt.Errorf("byte[%d]=%q: non-hex character", i, p)
			}
			b = b<<4 | nib
		}
		out[i] = b
	}
	return out, nil
}

// CreateEsi upserts an Ethernet Segment entry into esi_map.
// All-zero ESI is rejected — it is reserved as the single-homing sentinel.
func (m *MapOperations) CreateEsi(esi [ESILen]byte, entry *EsiEntry) error {
	var zero [ESILen]byte
	if esi == zero {
		return fmt.Errorf("all-zero ESI is reserved as single-homing sentinel")
	}
	key := &EsiKey{Esi: esi}
	if err := m.objs.EsiMap.Put(key, entry); err != nil {
		return fmt.Errorf("failed to put esi entry: %w", err)
	}
	return nil
}

// DeleteEsi removes an Ethernet Segment entry by ESI.
func (m *MapOperations) DeleteEsi(esi [ESILen]byte) error {
	key := &EsiKey{Esi: esi}
	if err := m.objs.EsiMap.Delete(key); err != nil {
		return fmt.Errorf("failed to delete esi entry: %w", err)
	}
	return nil
}

// GetEsi looks up an Ethernet Segment entry.
func (m *MapOperations) GetEsi(esi [ESILen]byte) (*EsiEntry, error) {
	key := &EsiKey{Esi: esi}
	var entry EsiEntry
	if err := m.objs.EsiMap.Lookup(key, &entry); err != nil {
		return nil, fmt.Errorf("failed to lookup esi entry: %w", err)
	}
	return &entry, nil
}

// afterEsiRead runs between SetEsiDfPe's read and write of the entry; tests
// replace it.
var afterEsiRead = func() {}

// SetEsiDfPe replaces the df_pe_src_addr of an existing ES. Pass an all-zero
// dfAddr to clear the DF. Returns ErrKeyNotExist if the ESI isn't registered.
// It reads the entry and writes it back: callers that race a create or
// delete of the segment serialize with it (vinbero.EthernetSegments' lock).
// The write only updates, so a delete in between is not undone.
func (m *MapOperations) SetEsiDfPe(esi [ESILen]byte, dfAddr [IPv6AddrLen]byte) (*EsiEntry, error) {
	entry, err := m.GetEsi(esi)
	if err != nil {
		return nil, err
	}
	afterEsiRead()
	entry.DfPeSrcAddr = dfAddr
	key := &EsiKey{Esi: esi}
	if err := m.objs.EsiMap.Update(key, entry, ebpf.UpdateExist); err != nil {
		return nil, fmt.Errorf("failed to update esi entry: %w", err)
	}
	return entry, nil
}

// ListEsi returns all Ethernet Segment entries keyed by ESI.
func (m *MapOperations) ListEsi() (map[[ESILen]byte]*EsiEntry, error) {
	result := make(map[[ESILen]byte]*EsiEntry)
	var key EsiKey
	var entry EsiEntry
	iter := m.objs.EsiMap.Iterate()
	for iter.Next(&key, &entry) {
		entryCopy := entry
		result[key.Esi] = &entryCopy
	}
	if err := iter.Err(); err != nil {
		return nil, fmt.Errorf("failed to iterate esi map: %w", err)
	}
	return result, nil
}

// CountAuxByOwner returns the number of live aux indices currently owned
// by ownerTag. Used by PluginUnregister to surface orphan plugin aux
// (indices that should have been freed via PluginAuxFree before the slot
// was retired). Stale lookups are unavoidable — the answer can change as
// soon as the lock is released.
func (m *MapOperations) CountAuxByOwner(ownerTag string) int {
	return m.auxAlloc.countByOwner(ownerTag)
}

// FreeAllByOwner zero-writes sid_aux_map for every index owned by
// ownerTag that no SID refers to and releases those indices in the
// allocator, as FreePluginAux does. Used by PluginAuxPurge after a slot has
// been retired with PluginUnregister to clean up indices that the plugin
// failed to release through PluginAuxFree.
//
// It returns how many indices it freed and, sorted, those it kept because a
// SID refers to them (see ErrAuxInUse). An index whose aux cannot be zeroed
// stays with its owner and is in neither; the failures are returned joined.
func (m *MapOperations) FreeAllByOwner(ownerTag string) (freed int, inUse []uint32, err error) {
	m.sidLifecycle.Lock()
	defer m.sidLifecycle.Unlock()
	refs, err := m.auxReferenceCounts()
	if err != nil {
		return 0, nil, err
	}
	var errs []error
	for _, idx := range m.auxAlloc.snapshotByOwner(ownerTag) {
		if refs[idx] > 0 {
			inUse = append(inUse, idx)
			continue
		}
		if err := m.freePluginAuxLocked(idx, ownerTag); err != nil {
			errs = append(errs, err)
			continue
		}
		freed++
	}
	slices.Sort(inUse)
	return freed, inUse, errors.Join(errs...)
}

// snapshotByOwner returns a copy of every index currently tagged with
// ownerTag. Lock is taken just long enough to copy; the returned slice
// is safe to consult outside the allocator mutex.
func (a *indexAllocator) snapshotByOwner(ownerTag string) []uint32 {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]uint32, 0, len(a.owners))
	for idx, owner := range a.owners {
		if owner == ownerTag {
			out = append(out, idx)
		}
	}
	return out
}

// countByOwner is the locked underpinning of CountAuxByOwner.
func (a *indexAllocator) countByOwner(ownerTag string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	n := 0
	for _, o := range a.owners {
		if o == ownerTag {
			n++
		}
	}
	return n
}

// ReadSlot aggregates only the requested slot.
func (m *MapOperations) ReadSlot(kind string, slot uint32) (SlotStatsEntry, error) {
	target, _, err := m.slotStatsTarget(kind)
	if err != nil {
		return SlotStatsEntry{}, err
	}
	var values []BpfStatsEntry
	if err := target.Lookup(slot, &values); err != nil {
		return SlotStatsEntry{}, err
	}
	var out SlotStatsEntry
	for _, v := range values {
		out.Packets += v.Packets
		out.Bytes += v.Bytes
	}
	return out, nil
}
