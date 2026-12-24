package apply

import (
	"strings"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/fib"
)

// Hooks for the tests in package apply_test, which drive the applier through
// the RPC server the daemon runs.

// FakeDataPlane records the data-plane writes of an applier.
type FakeDataPlane = fakeHeadend

func NewFakeDataPlane() *FakeDataPlane { return newFakeHeadend() }

func NewFakeFib() fib.Injector { return &fakeFib{} }

// HeadendV4 returns the trigger entry installed for prefix in vrfID.
func (f *fakeHeadend) HeadendV4(vrfID uint32, prefix string) (*bpf.HeadendEntry, bool) {
	e, ok := f.v4created[fakeHeadendKey(vrfID, prefix)]
	return e, ok
}

func (f *fakeHeadend) HeadendV6(vrfID uint32, prefix string) (*bpf.HeadendEntry, bool) {
	e, ok := f.v6created[fakeHeadendKey(vrfID, prefix)]
	return e, ok
}

func (f *fakeHeadend) HeadendV4Count() int { return len(f.v4created) }

func (f *fakeHeadend) HeadendV6Count() int { return len(f.v6created) }

// HeadendV4Anywhere reports whether prefix has a trigger in any VRF.
func (f *fakeHeadend) HeadendV4Anywhere(prefix string) bool {
	for k := range f.v4created {
		if k == prefix || strings.HasSuffix(k, " "+prefix) {
			return true
		}
	}
	return false
}

// EcmpGroup returns the members installed for group id.
func (f *fakeHeadend) EcmpGroup(id uint32) []bpf.EcmpPath {
	return f.ecmpGroups[id]
}

// EVPNEviADCount is the number of per-EVI Ethernet A-D routes the applier
// holds as installed.
func (a *Applier) EVPNEviADCount() int {
	a.evpnMu.Lock()
	defer a.evpnMu.Unlock()
	return len(a.evpn.eviAD)
}

// EcmpGroupCount is the number of ECMP groups installed.
func (f *fakeHeadend) EcmpGroupCount() int { return len(f.ecmpGroups) }

// FailEcmpWrites makes the next n ECMP group writes fail.
func (f *fakeHeadend) FailEcmpWrites(n int32) { f.putEcmpFailures.Store(n) }

// FailBdPeerWrites makes the next n bd_peer writes fail.
func (f *fakeHeadend) FailBdPeerWrites(n int32) { f.bdPeerFailures.Store(n) }

// FailBdPeerUpdates makes the next n in-place bd_peer updates fail.
func (f *fakeHeadend) FailBdPeerUpdates(n int32) { f.bdPeerUpdateFailures.Store(n) }

// HasFdb reports whether an FDB entry is installed for mac in bdID.
func (f *fakeHeadend) HasFdb(bdID uint16, mac string) bool {
	_, ok := f.fdb[fdbKey{bdID, mac}]
	return ok
}

// Locked runs f with the applier's locks held, so a test can read the fake
// data plane while a retry on another goroutine writes it.
func (a *Applier) Locked(f func()) {
	a.vpnMu.Lock()
	defer a.vpnMu.Unlock()
	a.mupMu.Lock()
	defer a.mupMu.Unlock()
	a.evpnMu.Lock()
	defer a.evpnMu.Unlock()
	f()
}

// BdPeerCount is the number of bd_peer entries installed in bdID.
func (f *fakeHeadend) BdPeerCount(bdID uint16) int {
	n := 0
	for k := range f.bdPeers {
		if k.bdID == bdID {
			n++
		}
	}
	return n
}
