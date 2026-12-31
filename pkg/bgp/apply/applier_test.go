package apply

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/cilium/ebpf"
	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/fib"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// fdbKey / bdPeerKey identify recorded EVPN writes in fakeHeadend.
type fdbKey struct {
	bdID uint16
	mac  string
}
type bdPeerKey struct {
	bdID  uint16
	index uint16
}

// fakeHeadend records headend map calls instead of touching BPF.
type fakeHeadend struct {
	v4created map[string]*bpf.HeadendEntry
	v6created map[string]*bpf.HeadendEntry
	v4deleted []string
	v6deleted []string
	createErr error
	deleteErr error // DeleteHeadendV4 fails with it when set

	// v4owners / v6owners model the persisted owner table so the
	// cross-owner checks can be exercised.
	v4owners map[string]bpf.OwnerTag
	v6owners map[string]bpf.OwnerTag
	v4forced []string
	v6forced []string

	ecmpGroups  map[uint32][]bpf.EcmpPath
	ecmpOwners  map[uint32]bpf.OwnerTag
	ecmpDeletes []uint32
	putEcmpErr  error
	delEcmpErr  error // DeleteEcmpGroup fails with it when set
	// putEcmpFailures fails that many more PutEcmpGroup calls. Atomic, so
	// a test can arm it while another goroutine applies routes.
	putEcmpFailures atomic.Int32
	// bdPeerFailures does the same for bd_peer writes.
	bdPeerFailures atomic.Int32
	// bdPeerUpdateFailures fails the next n in-place updates (UpdateBdPeersOwned) only.
	bdPeerUpdateFailures atomic.Int32

	fdbMu         sync.Mutex // serializes the repair worker with FDB updates
	fdb           map[fdbKey]*bpf.FdbEntry
	moreCircuits  [][bpf.ESILen]byte // segments of port 7's other circuits
	bdPeers       map[bdPeerKey]*bpf.HeadendEntry
	bdPeerReverse map[bdPeerKey]bool // writeReverse flag passed per peer
	// reverse models bd_peer_reverse_map: keyed by {bd, remote PE source}
	// and shared by every peer of the BD with that source, as in the real
	// map. reverseWrites counts the writes to it, and reverseDrained the
	// entries a peer's removal took with it.
	reverse        map[reverseKey]reverseVal
	reverseWrites  int
	reverseDrained int
	bdPeerESI      map[bdPeerKey][bpf.ESILen]byte
	// bdPeerUpdateCalls counts UpdateBdPeersOwned calls per bridge domain.
	bdPeerUpdateCalls                map[uint16]int
	bdPeerErr                        error
	fdbErr                           error
	fdbDelErr                        error
	fdbDeletes                       int // DeleteFdb calls
	bdPeerDelErr                     error
	esis                             map[[bpf.ESILen]byte]*bpf.EsiEntry
	esiGetErr                        error // GetEsi fails with it while set
	esPeers                          map[esPeerKey]struct{}
	esPeerCreateErr, esPeerDeleteErr error
	esPeerCreates, esPeerDeletes     int

	mupUplink       map[mupUplinkKey]*bpf.HeadendEntry
	mupUplinkDelErr error
}

func newFakeHeadend() *fakeHeadend {
	return &fakeHeadend{
		v4created:         map[string]*bpf.HeadendEntry{},
		v6created:         map[string]*bpf.HeadendEntry{},
		fdb:               map[fdbKey]*bpf.FdbEntry{},
		bdPeers:           map[bdPeerKey]*bpf.HeadendEntry{},
		bdPeerReverse:     map[bdPeerKey]bool{},
		reverse:           map[reverseKey]reverseVal{},
		bdPeerESI:         map[bdPeerKey][bpf.ESILen]byte{},
		bdPeerUpdateCalls: map[uint16]int{},
		esis:              map[[bpf.ESILen]byte]*bpf.EsiEntry{},
		esPeers:           map[esPeerKey]struct{}{},
		v4owners:          map[string]bpf.OwnerTag{},
		v6owners:          map[string]bpf.OwnerTag{},
		ecmpGroups:        map[uint32][]bpf.EcmpPath{},
		ecmpOwners:        map[uint32]bpf.OwnerTag{},
	}
}

func (f *fakeHeadend) CreateFdb(bdID uint16, mac net.HardwareAddr, e *bpf.FdbEntry) error {
	f.fdbMu.Lock()
	defer f.fdbMu.Unlock()
	if f.fdbErr != nil {
		return f.fdbErr
	}
	f.fdb[fdbKey{bdID, mac.String()}] = e
	return nil
}

func (f *fakeHeadend) DeleteFdb(bdID uint16, mac net.HardwareAddr) error {
	f.fdbMu.Lock()
	defer f.fdbMu.Unlock()
	f.fdbDeletes++
	if f.fdbDelErr != nil {
		return f.fdbDelErr
	}
	delete(f.fdb, fdbKey{bdID, mac.String()})
	return nil
}

func (f *fakeHeadend) CreateBdPeer(bdID, index uint16, e *bpf.HeadendEntry, esi [bpf.ESILen]byte, remoteSrc [bpf.IPv6AddrLen]byte, writeReverse bool) error {
	if f.bdPeerErr != nil {
		return f.bdPeerErr
	}
	if f.bdPeerFailures.Add(-1) >= 0 {
		return errors.New("injected bd_peer failure")
	}
	f.bdPeerFailures.Store(0)
	f.bdPeers[bdPeerKey{bdID, index}] = e
	f.bdPeerReverse[bdPeerKey{bdID, index}] = writeReverse
	if writeReverse {
		f.reverse[reverseKey{bdID, remoteSrc}] = reverseVal{index, esi}
		f.reverseWrites++
	}
	f.bdPeerESI[bdPeerKey{bdID, index}] = esi
	return nil
}

// CreateBdPeerAtFreeIndex allocates from the range the real allocator takes
// for the entry (bpf.PeerRangeFor) and fails with bpf.ErrBdPeerRangeFull
// like it.
func (f *fakeHeadend) CreateBdPeerAtFreeIndex(bdID uint16, e *bpf.HeadendEntry, esi [bpf.ESILen]byte, remoteSrc [bpf.IPv6AddrLen]byte, writeReverse bool) (uint16, error) {
	r := bpf.PeerRangeFor(e)
	for idx := r.Base; idx < r.End(); idx++ {
		if _, ok := f.bdPeers[bdPeerKey{bdID, idx}]; !ok {
			return idx, f.CreateBdPeer(bdID, idx, e, esi, remoteSrc, writeReverse)
		}
	}
	return r.End(), fmt.Errorf("%w: bd %d: %s", bpf.ErrBdPeerRangeFull, bdID, r)
}

func (f *fakeHeadend) DeleteBdPeer(bdID, index uint16) (bool, error) {
	// Real semantics: existed reports forward-map occupancy, and an error is
	// always paired with the occupancy the caller's ledger must keep.
	_, existed := f.bdPeers[bdPeerKey{bdID, index}]
	if f.bdPeerDelErr != nil {
		return existed, f.bdPeerDelErr
	}
	if !existed {
		return false, nil
	}
	delete(f.bdPeers, bdPeerKey{bdID, index})
	delete(f.bdPeerESI, bdPeerKey{bdID, index})
	// Like the real delete: every reverse entry aimed at the slot goes.
	for k, v := range f.reverse {
		if k.bdID == bdID && v.index == index {
			delete(f.reverse, k)
			f.reverseDrained++
		}
	}
	return true, nil
}

// FindFreeBdPeerIndex returns the lowest index not present in bdPeers for bdID,
// mirroring the real map-probing allocator.
func (f *fakeHeadend) FindFreeBdPeerIndex(bdID uint16) uint16 {
	for i := uint16(0); i < bpf.MaxBumNexthops; i++ {
		if _, ok := f.bdPeers[bdPeerKey{bdID, i}]; !ok {
			return i
		}
	}
	return bpf.MaxBumNexthops
}

// ListFdb renders the fake's FDB in the real map's key type, for the
// startup sweep of entries pointing into the ES range.
func (f *fakeHeadend) ListFdb() (map[bpf.FdbKey]*bpf.FdbEntry, error) {
	out := make(map[bpf.FdbKey]*bpf.FdbEntry, len(f.fdb))
	for k, v := range f.fdb {
		mac, err := net.ParseMAC(k.mac)
		if err != nil {
			return nil, err
		}
		fk := bpf.FdbKey{BdId: k.bdID}
		copy(fk.Mac[:], mac)
		out[fk] = v
	}
	return out, nil
}

// ListBdPeers renders the fake's bd_peer table in the real map's key type,
// for the startup ES-peer sweep.
func (f *fakeHeadend) ListBdPeers() (map[bpf.BdPeerKey]*bpf.HeadendEntry, error) {
	out := make(map[bpf.BdPeerKey]*bpf.HeadendEntry, len(f.bdPeers))
	for k, v := range f.bdPeers {
		out[bpf.BdPeerKey{BdId: k.bdID, Index: k.index}] = v
	}
	return out, nil
}

// GetEsi / SetEsiDfPe model the esi_map for DF election tests. A test seeds an
// ESI (local-attached or not) into f.esis; SetEsiDfPe records the elected DF.
func (f *fakeHeadend) GetEsi(esi [bpf.ESILen]byte) (*bpf.EsiEntry, error) {
	if f.esiGetErr != nil {
		return nil, f.esiGetErr
	}
	e, ok := f.esis[esi]
	if !ok {
		return nil, fmt.Errorf("esi not found: %w", ebpf.ErrKeyNotExist)
	}
	return e, nil
}

func (f *fakeHeadend) SetEsiDfPe(esi [bpf.ESILen]byte, dfAddr [bpf.IPv6AddrLen]byte) (*bpf.EsiEntry, error) {
	e, ok := f.esis[esi]
	if !ok {
		return nil, fmt.Errorf("esi not found: %w", ebpf.ErrKeyNotExist)
	}
	e.DfPeSrcAddr = dfAddr
	return e, nil
}

// no-op SR Policy map ops so fakeHeadend satisfies the applier's dataPlane
// interface; the SR Policy table is unit-tested separately (srpolicy_test).
func (f *fakeHeadend) UpsertSRPolicyLists(uint32, []bpf.PolicyList) error { return nil }
func (f *fakeHeadend) DeleteSRPolicy(uint32) error                        { return nil }
func (f *fakeHeadend) HighestSRPolicyIDInUse() (uint32, error)            { return 0, nil }

func (f *fakeHeadend) GetHeadendV4Owner(prefix string) (bpf.OwnerTag, bool, error) {
	o, ok := f.v4owners[prefix]
	return o, ok, nil
}

func (f *fakeHeadend) GetHeadendV6Owner(prefix string) (bpf.OwnerTag, bool, error) {
	o, ok := f.v6owners[prefix]
	return o, ok, nil
}

func (f *fakeHeadend) ForceDeleteHeadendV4(prefix string) error {
	delete(f.v4owners, prefix)
	delete(f.v4created, prefix)
	f.v4forced = append(f.v4forced, prefix)
	return nil
}

func (f *fakeHeadend) ForceDeleteHeadendV6(prefix string) error {
	delete(f.v6owners, prefix)
	delete(f.v6created, prefix)
	f.v6forced = append(f.v6forced, prefix)
	return nil
}

// ECMP group surface. ecmpGroups records the last member set written per
// group id so tests can assert on aggregation, and survivingOwners seeds
// what a restart would find already installed.
func (f *fakeHeadend) PutEcmpGroup(groupID uint32, paths []bpf.EcmpPath, owner bpf.OwnerTag) error {
	if f.putEcmpErr != nil {
		return f.putEcmpErr
	}
	if f.putEcmpFailures.Add(-1) >= 0 {
		return errors.New("injected PutEcmpGroup failure")
	}
	f.putEcmpFailures.Store(0)
	if f.ecmpGroups == nil {
		f.ecmpGroups = map[uint32][]bpf.EcmpPath{}
	}
	f.ecmpGroups[groupID] = paths
	f.ecmpOwners[groupID] = owner
	return nil
}

func (f *fakeHeadend) DeleteEcmpGroup(groupID uint32, requester bpf.OwnerTag) error {
	if f.delEcmpErr != nil {
		return f.delEcmpErr
	}
	if cur, ok := f.ecmpOwners[groupID]; ok && cur != requester {
		return bpf.ErrEntryOwnerMismatch
	}
	f.ecmpDeletes = append(f.ecmpDeletes, groupID)
	delete(f.ecmpGroups, groupID)
	delete(f.ecmpOwners, groupID)
	return nil
}

// Enumerates the group table, not the owner table: an id is occupied by the
// group existing, whether or not an owner was recorded for it. Deriving this
// from ecmpOwners would make the ownerless case untestable.
func (f *fakeHeadend) ListEcmpGroups() (map[uint32]*bpf.EcmpGroupInfo, error) {
	out := map[uint32]*bpf.EcmpGroupInfo{}
	for id := range f.ecmpGroups {
		out[id] = &bpf.EcmpGroupInfo{}
	}
	return out, nil
}

func (f *fakeHeadend) ListEcmpGroupOwners() (map[uint32]bpf.OwnerTag, error) {
	out := map[uint32]bpf.OwnerTag{}
	for id, o := range f.ecmpOwners {
		out[id] = o
	}
	return out, nil
}

// mupUplinkKey records an mup_uplink_v4_map write in fakeHeadend.
type mupUplinkKey struct {
	instance uint32
	endpoint string
	teid     uint32
	teidLen  uint8
}

func (f *fakeHeadend) CreateMupUplinkV4(instance uint32, endpoint string, teid uint32, teidPrefixBits uint8, e *bpf.HeadendEntry) error {
	if f.createErr != nil {
		return f.createErr
	}
	if f.mupUplink == nil {
		f.mupUplink = map[mupUplinkKey]*bpf.HeadendEntry{}
	}
	f.mupUplink[mupUplinkKey{instance, endpoint, teid, teidPrefixBits}] = e
	return nil
}

func (f *fakeHeadend) DeleteMupUplinkV4(instance uint32, endpoint string, teid uint32, teidPrefixBits uint8) error {
	if f.mupUplinkDelErr != nil {
		return f.mupUplinkDelErr
	}
	delete(f.mupUplink, mupUplinkKey{instance, endpoint, teid, teidPrefixBits})
	return nil
}

func (f *fakeHeadend) CreateMupUplinkV6(instance uint32, endpoint string, teid uint32, teidPrefixBits uint8, e *bpf.HeadendEntry) error {
	if f.createErr != nil {
		return f.createErr
	}
	if f.mupUplink == nil {
		f.mupUplink = map[mupUplinkKey]*bpf.HeadendEntry{}
	}
	f.mupUplink[mupUplinkKey{instance, endpoint, teid, teidPrefixBits}] = e
	return nil
}

func (f *fakeHeadend) DeleteMupUplinkV6(instance uint32, endpoint string, teid uint32, teidPrefixBits uint8) error {
	if f.mupUplinkDelErr != nil {
		return f.mupUplinkDelErr
	}
	delete(f.mupUplink, mupUplinkKey{instance, endpoint, teid, teidPrefixBits})
	return nil
}

// Create / Delete honour the recorded owner the way bpf.MapOperations does,
// so tests can exercise the cross-owner paths rather than assuming every
// write lands.
func (f *fakeHeadend) CreateHeadendV4(p string, e *bpf.HeadendEntry, owner bpf.OwnerTag) error {
	if f.createErr != nil {
		return f.createErr
	}
	if cur, ok := f.v4owners[p]; ok && cur != owner {
		return bpf.ErrEntryOwnerMismatch
	}
	f.v4created[p] = e
	f.v4owners[p] = owner
	return nil
}

func (f *fakeHeadend) CreateHeadendV6(p string, e *bpf.HeadendEntry, owner bpf.OwnerTag) error {
	if f.createErr != nil {
		return f.createErr
	}
	if cur, ok := f.v6owners[p]; ok && cur != owner {
		return bpf.ErrEntryOwnerMismatch
	}
	f.v6created[p] = e
	f.v6owners[p] = owner
	return nil
}

func (f *fakeHeadend) DeleteHeadendV4(p string, requester bpf.OwnerTag) error {
	if f.deleteErr != nil {
		return f.deleteErr
	}
	if cur, ok := f.v4owners[p]; ok && cur != requester {
		return bpf.ErrEntryOwnerMismatch
	}
	delete(f.v4owners, p)
	delete(f.v4created, p)
	f.v4deleted = append(f.v4deleted, p)
	return nil
}

func (f *fakeHeadend) DeleteHeadendV6(p string, requester bpf.OwnerTag) error {
	if cur, ok := f.v6owners[p]; ok && cur != requester {
		return bpf.ErrEntryOwnerMismatch
	}
	delete(f.v6owners, p)
	delete(f.v6created, p)
	f.v6deleted = append(f.v6deleted, p)
	return nil
}

// fakeHeadendKey is the key an entry has in the fake's maps: the bare
// prefix in the global VRF, "vrf <id> <prefix>" in another.
func fakeHeadendKey(vrfID uint32, p string) string {
	return bpf.HeadendID{VRF: vrfID, Prefix: p}.String()
}

func (f *fakeHeadend) CreateHeadendV4In(v uint32, p string, e *bpf.HeadendEntry, owner bpf.OwnerTag) error {
	return f.CreateHeadendV4(fakeHeadendKey(v, p), e, owner)
}

func (f *fakeHeadend) CreateHeadendV6In(v uint32, p string, e *bpf.HeadendEntry, owner bpf.OwnerTag) error {
	return f.CreateHeadendV6(fakeHeadendKey(v, p), e, owner)
}

func (f *fakeHeadend) DeleteHeadendV4In(v uint32, p string, requester bpf.OwnerTag) error {
	return f.DeleteHeadendV4(fakeHeadendKey(v, p), requester)
}

func (f *fakeHeadend) DeleteHeadendV6In(v uint32, p string, requester bpf.OwnerTag) error {
	return f.DeleteHeadendV6(fakeHeadendKey(v, p), requester)
}

func (f *fakeHeadend) GetHeadendV4OwnerIn(v uint32, p string) (bpf.OwnerTag, bool, error) {
	return f.GetHeadendV4Owner(fakeHeadendKey(v, p))
}

func (f *fakeHeadend) GetHeadendV6OwnerIn(v uint32, p string) (bpf.OwnerTag, bool, error) {
	return f.GetHeadendV6Owner(fakeHeadendKey(v, p))
}

// fakeFib records FIB injector calls.
type fakeFib struct {
	added   []fib.Route
	deleted []netip.Prefix
}

func (f *fakeFib) Add(r fib.Route) error       { f.added = append(f.added, r); return nil }
func (f *fakeFib) Delete(p netip.Prefix) error { f.deleted = append(f.deleted, p); return nil }
func (f *fakeFib) List() ([]fib.Route, error)  { return f.added, nil }

// testLocatorManager returns a manager with one Classic locator named
// "LOC1" covering fd00:1:1::/48.
func testLocatorManager(t *testing.T) *locator.Manager {
	t.Helper()
	mgr := locator.NewManager()
	loc := locator.Locator{
		Name:              "LOC1",
		Prefix:            netip.MustParsePrefix("fd00:1:1::/48"),
		BlockLen:          32,
		NodeLen:           16,
		FunctionLen:       16,
		ArgumentLen:       64,
		Behavior:          locator.BehaviorClassic,
		FunctionAutoStart: 0x10,
		FunctionAutoEnd:   0xFFFF,
	}
	if err := mgr.Add(&loc); err != nil {
		t.Fatalf("locator Add: %v", err)
	}
	return mgr
}

func TestApplier_VPNv4Advertise(t *testing.T) {
	fh := newFakeHeadend()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())

	a.Apply(bgp.RouteEvent{
		Family: bgp.FamilyVPNv4,
		VPN: &bgp.VPNRoute{
			Family:  bgp.FamilyVPNv4,
			Prefix:  "10.0.0.0/24",
			RD:      "65000:100",
			SRv6SID: "fd00:1:1:a::",
		},
	})

	entry, ok := fh.v4created["10.0.0.0/24"]
	if !ok {
		t.Fatalf("CreateHeadendV4 not called; v4created=%v", fh.v4created)
	}
	// SrcAddr must come from the source locator's prefix (fd00:1:1::).
	wantSrc := netip.MustParseAddr("fd00:1:1::").As16()
	if entry.SrcAddr != wantSrc {
		t.Errorf("SrcAddr = %v, want %v", entry.SrcAddr, wantSrc)
	}
	// The single segment / outer destination is the service SID.
	wantSID := netip.MustParseAddr("fd00:1:1:a::").As16()
	if entry.DstAddr != wantSID {
		t.Errorf("DstAddr = %v, want SID %v", entry.DstAddr, wantSID)
	}
	if entry.NumSegments != 1 {
		t.Errorf("NumSegments = %d, want 1", entry.NumSegments)
	}
}

// A withdraw of a route this process never placed touches nothing: an
// entry a previous run left in a pinned map is removed by the boot
// (PurgeBuiltinHeadends), and the VRF it was in is not known here.
func TestApplier_VPNWithdraw(t *testing.T) {
	fh := newFakeHeadend()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())

	a.Apply(bgp.RouteEvent{
		Family:     bgp.FamilyVPNv6,
		IsWithdraw: true,
		VPN:        &bgp.VPNRoute{Family: bgp.FamilyVPNv6, Prefix: "2001:db8::/48", RD: "65000:200"},
	})
	if len(fh.v6deleted) != 0 {
		t.Errorf("DeleteHeadendV6 = %v, want nothing for an untracked route", fh.v6deleted)
	}
}

// vrfKey is the fake's key of prefix in the VRF named vrfName.
func vrfKey(t *testing.T, vm *vrfbgp.Manager, vrfName, prefix string) string {
	t.Helper()
	id, ok := vm.VRF().IDForName(vrfName)
	if !ok {
		t.Fatalf("no VRF %q", vrfName)
	}
	return fakeHeadendKey(id, prefix)
}

func TestApplier_VPNRouteWithoutSIDSkipped(t *testing.T) {
	fh := newFakeHeadend()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())

	a.Apply(bgp.RouteEvent{
		Family: bgp.FamilyVPNv4,
		VPN:    &bgp.VPNRoute{Family: bgp.FamilyVPNv4, Prefix: "10.1.0.0/24", RD: "65000:1"},
	})
	if len(fh.v4created) != 0 {
		t.Errorf("a SID-less VPN route must not create a headend entry; got %v", fh.v4created)
	}
}

func TestApplier_MissingSourceLocatorSkips(t *testing.T) {
	fh := newFakeHeadend()
	// srcLocator names a locator the manager does not have.
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "NOPE", 65000, zap.NewNop())

	a.Apply(bgp.RouteEvent{
		Family: bgp.FamilyVPNv4,
		VPN:    &bgp.VPNRoute{Family: bgp.FamilyVPNv4, Prefix: "10.2.0.0/24", RD: "65000:2", SRv6SID: "fd00:1:1:b::"},
	})
	if len(fh.v4created) != 0 {
		t.Errorf("an unresolved source locator must abort the install; got %v", fh.v4created)
	}
}

func TestApplier_UnicastAdvertiseAndWithdraw(t *testing.T) {
	ff := &fakeFib{}
	a := NewApplier(newFakeHeadend(), testLocatorManager(t), vrfbgp.NewManager(), ff, "LOC1", 65000, zap.NewNop())

	a.Apply(bgp.RouteEvent{
		Family:  bgp.FamilyIPv6Unicast,
		Unicast: &bgp.UnicastRoute{Prefix: "2001:db8:dead::/64", NextHop: "fd00:f1b::2"},
	})
	if len(ff.added) != 1 {
		t.Fatalf("fib.Add calls = %d, want 1", len(ff.added))
	}
	if ff.added[0].Prefix != netip.MustParsePrefix("2001:db8:dead::/64") {
		t.Errorf("added prefix = %s, want 2001:db8:dead::/64", ff.added[0].Prefix)
	}

	a.Apply(bgp.RouteEvent{
		Family:     bgp.FamilyIPv6Unicast,
		IsWithdraw: true,
		Unicast:    &bgp.UnicastRoute{Prefix: "2001:db8:dead::/64"},
	})
	if len(ff.deleted) != 1 {
		t.Errorf("fib.Delete calls = %d, want 1", len(ff.deleted))
	}
}

// TestApplier_ImportRTFilter confirms that once a VRF binding exists,
// only routes whose RT matches some VRF's import_rts are installed.
func TestApplier_ImportRTFilter(t *testing.T) {
	fh := newFakeHeadend()
	vm := vrfbgp.NewManager()
	if err := vm.Bind(vrfbgp.Binding{VRFName: "vrf-a", ImportRTs: []string{"65000:100"}}); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	a := NewApplier(fh, testLocatorManager(t), vm, &fakeFib{}, "LOC1", 65000, zap.NewNop())

	// RT 65000:999 matches no VRF import -> dropped.
	a.Apply(bgp.RouteEvent{
		Family: bgp.FamilyVPNv4,
		VPN: &bgp.VPNRoute{
			Family: bgp.FamilyVPNv4, Prefix: "10.9.0.0/24", RD: "65000:9",
			SRv6SID: "fd00:1:1:d::", RTs: []string{"65000:999"},
		},
	})
	if _, ok := fh.v4created["10.9.0.0/24"]; ok {
		t.Errorf("route with an unmatched RT must be dropped")
	}

	// RT 65000:100 matches vrf-a -> accepted.
	a.Apply(bgp.RouteEvent{
		Family: bgp.FamilyVPNv4,
		VPN: &bgp.VPNRoute{
			Family: bgp.FamilyVPNv4, Prefix: "10.10.0.0/24", RD: "65000:10",
			SRv6SID: "fd00:1:1:e::", RTs: []string{"65000:100"},
		},
	})
	if _, ok := fh.v4created[vrfKey(t, vm, "vrf-a", "10.10.0.0/24")]; !ok {
		t.Errorf("route with a matched RT must be installed in the VRF that imports it")
	}
	if _, ok := fh.v4created["10.10.0.0/24"]; ok {
		t.Errorf("an imported route must not be installed in the global VRF")
	}
}

// TestApplier_ImportRTFilterPerFamily confirms the new family-aware filter:
// a vpnv6-only binding does NOT gate a vpnv4 route (vpnv4 stays
// default-allow until its own family binding arrives), and a vpnv4 binding
// only filters the vpnv4 family even when vpnv6 is missing.
func TestApplier_ImportRTFilterPerFamily(t *testing.T) {
	fh := newFakeHeadend()
	vm := vrfbgp.NewManager()
	// Bind only the vpnv6 family explicitly via the new Families form.
	if err := vm.Bind(vrfbgp.Binding{
		VRFName: "vrf-v6only",
		Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyVPNv6: {RouteTargets: []vrfbgp.RouteTarget{
				{RT: "65000:600", Direction: vrfbgp.DirectionImport},
			}},
		},
	}); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	a := NewApplier(fh, testLocatorManager(t), vm, &fakeFib{}, "LOC1", 65000, zap.NewNop())

	// vpnv4 carries an RT the vpnv6 binding does NOT import, but vpnv4 has
	// no binding so default-allow keeps the route.
	a.Apply(bgp.RouteEvent{
		Family: bgp.FamilyVPNv4,
		VPN: &bgp.VPNRoute{
			Family: bgp.FamilyVPNv4, Prefix: "10.11.0.0/24", RD: "65000:11",
			SRv6SID: "fd00:1:1:f::", RTs: []string{"65000:999"},
		},
	})
	if _, ok := fh.v4created["10.11.0.0/24"]; !ok {
		t.Error("vpnv4 must stay default-allow when only vpnv6 has a binding")
	}

	// vpnv6 with the matching RT is accepted.
	a.Apply(bgp.RouteEvent{
		Family: bgp.FamilyVPNv6,
		VPN: &bgp.VPNRoute{
			Family: bgp.FamilyVPNv6, Prefix: "2001:db8:6::/64", RD: "65000:12",
			SRv6SID: "fd00:1:1:10::", RTs: []string{"65000:600"},
		},
	})
	if _, ok := fh.v6created[vrfKey(t, vm, "vrf-v6only", "2001:db8:6::/64")]; !ok {
		t.Error("vpnv6 must accept a route whose RT the family-bound VRF imports")
	}

	// vpnv6 with a non-matching RT is dropped (the family has a binding now).
	a.Apply(bgp.RouteEvent{
		Family: bgp.FamilyVPNv6,
		VPN: &bgp.VPNRoute{
			Family: bgp.FamilyVPNv6, Prefix: "2001:db8:7::/64", RD: "65000:13",
			SRv6SID: "fd00:1:1:11::", RTs: []string{"65000:999"},
		},
	})
	if _, ok := fh.v6created["2001:db8:7::/64"]; ok {
		t.Error("vpnv6 route with an unmatched RT must be dropped once the family has a binding")
	}
}

// TestApplier_CreateErrorLogged confirms a headend write failure does
// not panic the handler (errors are logged, not returned).
func TestApplier_CreateErrorLogged(t *testing.T) {
	fh := newFakeHeadend()
	fh.createErr = errors.New("boom")
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	a.Apply(bgp.RouteEvent{
		Family: bgp.FamilyVPNv4,
		VPN:    &bgp.VPNRoute{Family: bgp.FamilyVPNv4, Prefix: "10.3.0.0/24", RD: "65000:3", SRv6SID: "fd00:1:1:c::"},
	})
	// No assertion beyond "did not panic"; the error path is logged.
}

// TestApplier_VPNv4ColorStampsPolicyId covers the color->policy_id steering
// seam in applyVPN: a colored route with a parseable IPv6 next hop must
// stamp a non-zero policy_id on the headend entry, while an un-colored
// route (or one with no usable next hop) must not steer.
func TestApplier_VPNv4ColorStampsPolicyId(t *testing.T) {
	fh := newFakeHeadend()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())

	a.Apply(bgp.RouteEvent{Family: bgp.FamilyVPNv4, VPN: &bgp.VPNRoute{
		Family: bgp.FamilyVPNv4, Prefix: "10.0.0.0/24", RD: "65000:100",
		SRv6SID: "fd00:1:1:a::", Color: 100, NextHop: "2001:db8::2",
	}})
	if e := fh.v4created["10.0.0.0/24"]; e == nil || e.PolicyId == 0 {
		t.Fatalf("colored route should stamp a non-zero policy_id; got %+v", e)
	}

	a.Apply(bgp.RouteEvent{Family: bgp.FamilyVPNv4, VPN: &bgp.VPNRoute{
		Family: bgp.FamilyVPNv4, Prefix: "10.1.0.0/24", RD: "65000:101",
		SRv6SID: "fd00:1:1:b::", // no Color
	}})
	if e := fh.v4created["10.1.0.0/24"]; e == nil || e.PolicyId != 0 {
		t.Errorf("un-colored route must not steer; policy_id = %d", e.PolicyId)
	}

	a.Apply(bgp.RouteEvent{Family: bgp.FamilyVPNv4, VPN: &bgp.VPNRoute{
		Family: bgp.FamilyVPNv4, Prefix: "10.2.0.0/24", RD: "65000:102",
		SRv6SID: "fd00:1:1:c::", Color: 200, NextHop: "", // unparseable next hop
	}})
	if e := fh.v4created["10.2.0.0/24"]; e == nil || e.PolicyId != 0 {
		t.Errorf("colored route with no next hop must not steer; policy_id = %d", e.PolicyId)
	}

	// An IPv4 next hop could never match an IPv6 SR Policy endpoint, so the
	// route must not steer and must not reserve a phantom policy_id.
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyVPNv4, VPN: &bgp.VPNRoute{
		Family: bgp.FamilyVPNv4, Prefix: "10.3.0.0/24", RD: "65000:103",
		SRv6SID: "fd00:1:1:d::", Color: 200, NextHop: "10.9.9.9",
	}})
	if e := fh.v4created["10.3.0.0/24"]; e == nil || e.PolicyId != 0 {
		t.Errorf("colored route with an IPv4 next hop must not steer; policy_id = %d", e.PolicyId)
	}
	if id := a.srPolicy.idOf(200, netip.MustParseAddr("10.9.9.9")); id != 0 {
		t.Errorf("an IPv4 next hop must not reserve a policy_id; got %d", id)
	}
}

// TestApplier_ColorSteerRefcountLifecycle covers the reverse-index refcount
// seam: a colored route reserves a policy_id, a re-advertise of the same
// target must not double-count the reference, and the withdraw must release
// it so the policy is reaped (a leaked reference here would keep the id
// pinned forever).
func TestApplier_ColorSteerRefcountLifecycle(t *testing.T) {
	fh := newFakeHeadend()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	ep := netip.MustParseAddr("2001:db8::2")

	colored := func() bgp.RouteEvent {
		return bgp.RouteEvent{Family: bgp.FamilyVPNv4, VPN: &bgp.VPNRoute{
			Family: bgp.FamilyVPNv4, Prefix: "10.0.0.0/24", RD: "65000:100",
			SRv6SID: "fd00:1:1:a::", Color: 100, NextHop: "2001:db8::2",
		}}
	}

	a.Apply(colored())
	id := a.srPolicy.idOf(100, ep)
	if id == 0 {
		t.Fatalf("colored route did not reserve a policy_id")
	}
	if got := fh.v4created["10.0.0.0/24"].PolicyId; got != id {
		t.Fatalf("stamped policy_id %d != reserved %d", got, id)
	}

	// Re-advertise the unchanged route: same id, reference not double-counted.
	a.Apply(colored())
	if got := a.srPolicy.idOf(100, ep); got != id {
		t.Fatalf("policy_id changed on re-advertise: %d -> %d", id, got)
	}

	// Withdraw releases the single reference -> the policy is reaped.
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyVPNv4, IsWithdraw: true, VPN: &bgp.VPNRoute{
		Family: bgp.FamilyVPNv4, Prefix: "10.0.0.0/24", RD: "65000:100",
	}})
	if got := a.srPolicy.idOf(100, ep); got != 0 {
		t.Errorf("policy not reaped after withdraw (idOf=%d); a re-advertise likely leaked a reference", got)
	}
}

// TestApplier_ColorSteerRetarget covers a route changing its steering target
// on re-advertise: the old policy reference is released and the new one
// taken, so the stale {color, endpoint} is reaped.
func TestApplier_ColorSteerRetarget(t *testing.T) {
	fh := newFakeHeadend()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	ep1 := netip.MustParseAddr("2001:db8::2")
	ep2 := netip.MustParseAddr("2001:db8::3")

	a.Apply(bgp.RouteEvent{Family: bgp.FamilyVPNv4, VPN: &bgp.VPNRoute{
		Family: bgp.FamilyVPNv4, Prefix: "10.0.0.0/24", RD: "65000:100",
		SRv6SID: "fd00:1:1:a::", Color: 100, NextHop: "2001:db8::2",
	}})
	if a.srPolicy.idOf(100, ep1) == 0 {
		t.Fatalf("first advertise did not reserve a policy_id")
	}

	// Same prefix re-advertised steering to a different next hop.
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyVPNv4, VPN: &bgp.VPNRoute{
		Family: bgp.FamilyVPNv4, Prefix: "10.0.0.0/24", RD: "65000:100",
		SRv6SID: "fd00:1:1:a::", Color: 100, NextHop: "2001:db8::3",
	}})
	if got := a.srPolicy.idOf(100, ep1); got != 0 {
		t.Errorf("stale steering target not released on retarget (idOf=%d)", got)
	}
	if id2 := a.srPolicy.idOf(100, ep2); id2 == 0 {
		t.Errorf("new steering target not referenced after retarget")
	}
}

func (f *fakeHeadend) CreateEsiPeer(esi [bpf.ESILen]byte, source [bpf.IPv6AddrLen]byte) error {
	f.esPeerCreates++
	if f.esPeerCreateErr != nil {
		return f.esPeerCreateErr
	}
	f.esPeers[esPeerKey{esi: esi, source: source}] = struct{}{}
	return nil
}
func (f *fakeHeadend) DeleteEsiPeer(esi [bpf.ESILen]byte, source [bpf.IPv6AddrLen]byte) error {
	f.esPeerDeletes++
	if f.esPeerDeleteErr != nil {
		return f.esPeerDeleteErr
	}
	delete(f.esPeers, esPeerKey{esi: esi, source: source})
	return nil
}
