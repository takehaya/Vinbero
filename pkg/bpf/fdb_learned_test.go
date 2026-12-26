package bpf

import (
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/cilium/ebpf"
)

func TestLearnFdbUnownedAndBGPReplacement(t *testing.T) {
	m := newOwnedTestMaps(t)
	mac := net.HardwareAddr{2, 0, 0, 0, 0, 1}
	for _, oif := range []uint32{3, 4} {
		if local, err := m.LearnFdb(100, mac, oif, false); err != nil || !local {
			t.Fatalf("learn on %d: local=%v err=%v", oif, local, err)
		}
		entry, err := m.GetFdb(100, mac)
		if err != nil || entry.Oif != oif || entry.IsRemote != 0 || entry.IsStatic != 0 || entry.LastSeen == 0 {
			t.Fatalf("learned entry: %+v err=%v", entry, err)
		}
		if tag, owned, err := m.GetFdbOwner(100, mac); err != nil || owned {
			t.Fatalf("learning claimed owner: %q %v %v", tag, owned, err)
		}
	}
	if err := m.DeleteLearnedFdb(100, mac, 3); err != nil {
		t.Fatal(err)
	}
	if entry, err := m.GetFdb(100, mac); err != nil || entry.Oif != 4 {
		t.Fatalf("stale interface DEL removed moved MAC: %+v %v", entry, err)
	}
	owner := OwnerBGPEVPN(65100)
	if err := m.CreateFdbOwned(100, mac, &FdbEntry{IsRemote: 1, PeerIndex: 7}, owner); err != nil {
		t.Fatalf("BGP could not replace unowned dynamic learning: %v", err)
	}
	if err := m.DeleteLearnedFdb(100, mac, 4); err != nil {
		t.Fatal(err)
	}
	if local, err := m.LearnFdb(100, mac, 9, false); err != nil || local {
		t.Fatalf("learn replaced BGP: local=%v err=%v", local, err)
	}
	if entry, err := m.GetFdb(100, mac); err != nil || entry.IsRemote != 1 || entry.PeerIndex != 7 || entry.IsStatic != 1 {
		t.Fatalf("BGP forwarding changed: %+v %v", entry, err)
	}
	if tag, owned, err := m.GetFdbOwner(100, mac); err != nil || !owned || tag != owner {
		t.Fatalf("BGP owner changed: %q %v %v", tag, owned, err)
	}
}

func TestLearnFdbPreservesProtectedEntries(t *testing.T) {
	for _, tc := range []struct {
		name  string
		owner OwnerTag
		entry FdbEntry
		moved bool
	}{
		{"RPC_dynamic", OwnerRPC, FdbEntry{Oif: 3, LastSeen: 1}, true},
		{"RPC_static", OwnerRPC, FdbEntry{Oif: 3, IsStatic: 1}, true},
		{"BGP", OwnerBGPEVPN(65100), FdbEntry{IsRemote: 1, PeerIndex: 7}, true},
		{"plugin", OwnerPluginBundle("test"), FdbEntry{Oif: 3}, true},
		{"legacy_static", "", FdbEntry{Oif: 3, IsStatic: 1}, true},
		{"unowned_remote", "", FdbEntry{IsRemote: 1, PeerIndex: 7, LastSeen: 1}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newOwnedTestMaps(t)
			mac := net.HardwareAddr{2, 0, 0, 0, 0, 1}
			if tc.owner != "" {
				if err := m.CreateFdbOwned(100, mac, &tc.entry, tc.owner); err != nil {
					t.Fatal(err)
				}
			} else if err := m.objs.FdbMap.Put(buildFdbKey(100, mac), &tc.entry); err != nil {
				t.Fatal(err)
			}
			before, err := m.GetFdb(100, mac)
			if err != nil {
				t.Fatal(err)
			}
			if local, err := m.LearnFdb(100, mac, 9, tc.moved); err != nil || local {
				t.Fatalf("protected learn: local=%v err=%v", local, err)
			}
			if err := m.DeleteLearnedFdb(100, mac, 3); err != nil {
				t.Fatal(err)
			}
			after, err := m.GetFdb(100, mac)
			if err != nil || *after != *before {
				t.Fatalf("protected entry changed: before=%+v after=%+v err=%v", before, after, err)
			}
			if tag, owned, err := m.GetFdbOwner(100, mac); err != nil || tag != tc.owner || owned != (tc.owner != "") {
				t.Fatalf("protected owner changed: %q %v %v", tag, owned, err)
			}
		})
	}
}

// A live local observation replaces a remote entry the data plane learned
// from a frame that came through the core: the host has moved here. A later
// stale DEL on another port leaves the new local entry.
func TestLearnFdbReplacesALearnedRemoteEntry(t *testing.T) {
	m := newOwnedTestMaps(t)
	mac := net.HardwareAddr{2, 0, 0, 0, 0, 1}
	if err := m.objs.FdbMap.Put(buildFdbKey(100, mac), &FdbEntry{IsRemote: 1, PeerIndex: 7, BdId: 100, LastSeen: 1}); err != nil {
		t.Fatal(err)
	}
	if local, err := m.LearnFdb(100, mac, 9, true); err != nil || !local {
		t.Fatalf("learn over a learned remote entry: local=%v err=%v", local, err)
	}
	if err := m.DeleteLearnedFdb(100, mac, 3); err != nil {
		t.Fatal(err)
	}
	entry, err := m.GetFdb(100, mac)
	if err != nil || entry.IsRemote != 0 || entry.Oif != 9 || entry.LastSeen == 0 {
		t.Fatalf("entry after the learn: %+v err=%v", entry, err)
	}
	if tag, owned, err := m.GetFdbOwner(100, mac); err != nil || owned {
		t.Fatalf("learning claimed owner: %q %v %v", tag, owned, err)
	}
}

// Removing a learned remote entry removes only the one the caller listed:
// an entry a local observation replaced, one an owner took and one learned
// behind another peer stay.
func TestDeleteLearnedRemoteFdbRemovesOnlyTheListedEntry(t *testing.T) {
	m := newOwnedTestMaps(t)
	mac := net.HardwareAddr{2, 0, 0, 0, 0, 1}
	put := func(e FdbEntry) {
		t.Helper()
		if err := m.objs.FdbMap.Put(buildFdbKey(100, mac), &e); err != nil {
			t.Fatal(err)
		}
	}
	for name, e := range map[string]FdbEntry{
		"local":        {Oif: 9, BdId: 100, LastSeen: 1},
		"other_peer":   {IsRemote: 1, PeerIndex: 8, BdId: 100, LastSeen: 1},
		"static_route": {IsRemote: 1, PeerIndex: 7, BdId: 100, IsStatic: 1},
	} {
		put(e)
		if gone, err := m.DeleteLearnedRemoteFdb(100, mac, 7); err != nil || gone {
			t.Fatalf("%s: deleted=%v err=%v", name, gone, err)
		}
		if after, err := m.GetFdb(100, mac); err != nil || *after != e {
			t.Fatalf("%s: entry changed: %+v err=%v", name, after, err)
		}
	}
	if err := m.objs.FdbMap.Delete(buildFdbKey(100, mac)); err != nil {
		t.Fatal(err)
	}
	if err := m.CreateFdbOwned(100, mac, &FdbEntry{IsRemote: 1, PeerIndex: 7}, OwnerRPC); err != nil {
		t.Fatal(err)
	}
	if gone, err := m.DeleteLearnedRemoteFdb(100, mac, 7); err != nil || gone {
		t.Fatalf("owned: deleted=%v err=%v", gone, err)
	}
	if err := m.DeleteFdbOwned(100, mac, OwnerRPC); err != nil {
		t.Fatal(err)
	}
	put(FdbEntry{IsRemote: 1, PeerIndex: 7, BdId: 100, LastSeen: 1})
	if gone, err := m.DeleteLearnedRemoteFdb(100, mac, 7); err != nil || !gone {
		t.Fatalf("learned remote: deleted=%v err=%v", gone, err)
	}
	if _, err := m.GetFdb(100, mac); err == nil {
		t.Fatal("the learned remote entry is still there")
	}
}

func TestLearnFdbDeleteAndErrors(t *testing.T) {
	m := newOwnedTestMaps(t)
	mac := net.HardwareAddr{2, 0, 0, 0, 0, 1}
	if local, err := m.LearnFdb(100, mac, 3, false); err != nil || !local {
		t.Fatalf("learn: %v %v", local, err)
	}
	for range 2 {
		if err := m.DeleteLearnedFdb(100, mac, 3); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := m.GetFdb(100, mac); !errors.Is(err, ebpf.ErrKeyNotExist) {
		t.Fatalf("dynamic local not removed: %v", err)
	}
	if _, err := m.LearnFdb(0, mac, 3, false); err == nil {
		t.Fatal("accepted zero bridge domain")
	}
	if _, err := m.LearnFdb(100, nil, 3, false); err == nil {
		t.Fatal("accepted invalid MAC")
	}
	if _, err := m.LearnFdb(100, mac, 0, false); err == nil {
		t.Fatal("accepted zero interface")
	}
	if err := m.objs.FdbMap.Freeze(); err != nil {
		t.Fatal(err)
	}
	if local, err := m.LearnFdb(100, mac, 3, false); err == nil || local {
		t.Fatalf("frozen map accepted local learning: %v %v", local, err)
	}
	if _, owned, err := m.GetFdbOwner(100, mac); err != nil || owned {
		t.Fatalf("failed learning left owner: %v %v", owned, err)
	}
}

func TestLearnFdbConcurrentManagedPublication(t *testing.T) {
	m := newOwnedTestMaps(t)
	mac := net.HardwareAddr{2, 0, 0, 0, 0, 1}
	owner := OwnerBGPEVPN(65100)
	start := make(chan struct{})
	errs := make(chan error, 2)
	var wg sync.WaitGroup
	for _, work := range []func() error{
		func() error {
			for range 100 {
				if _, err := m.LearnFdb(100, mac, 3, false); err != nil {
					return err
				}
				if err := m.DeleteLearnedFdb(100, mac, 3); err != nil {
					return err
				}
			}
			return nil
		},
		func() error {
			for range 100 {
				if err := m.CreateFdbOwned(100, mac, &FdbEntry{IsRemote: 1, PeerIndex: 7}, owner); err != nil {
					return err
				}
			}
			return nil
		},
	} {
		wg.Add(1)
		go func() { defer wg.Done(); <-start; errs <- work() }()
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if entry, err := m.GetFdb(100, mac); err != nil || entry.IsRemote != 1 || entry.PeerIndex != 7 || entry.IsStatic != 1 {
		t.Fatalf("learning raced managed publication: %+v %v", entry, err)
	}
}

func TestXDPProgLearnedFdbBGPReplacement(t *testing.T) {
	f := newFdbAtomicFixture(t)
	m := f.h.mapOps
	if local, err := m.LearnFdb(100, f.mac, 3, false); err != nil || !local {
		t.Fatalf("learn: %v %v", local, err)
	}
	probe, err := buildVlanTaggedARPPacket(100, net.HardwareAddr{0, 0, 0, 0, 0, 3}, f.mac)
	if err != nil {
		t.Fatal(err)
	}
	if ret, _ := f.h.run(probe); ret != XDP_PASS {
		t.Fatalf("local destination unexpectedly encapsulated: %d", ret)
	}
	if err := m.CreateFdbOwned(100, f.mac, &FdbEntry{IsRemote: 1, PeerIndex: 1}, OwnerBGPEVPN(65100)); err != nil {
		t.Fatal(err)
	}
	if local, err := m.LearnFdb(100, f.mac, 9, false); err != nil || local {
		t.Fatalf("late kernel NEW displaced BGP: %v %v", local, err)
	}
	if err := m.DeleteLearnedFdb(100, f.mac, 3); err != nil {
		t.Fatal(err)
	}
	// Neither actual BPF learner may replace the newly managed identity.
	f.h.run(f.local)
	f.h.run(f.remote[0])
	ret, out := f.h.run(probe)
	if ret != XDP_DROP && ret != XDP_REDIRECT {
		t.Fatalf("BGP destination no longer encapsulated: %d", ret)
	}
	if got := outerIPv6DA(t, out); got != f.peerSID[1] {
		t.Fatalf("wrong BGP peer after kernel/BPF learning: got=%v want=%v", got, f.peerSID[1])
	}
}

// Only the unowned dynamic local entries on a lost port go; static, remote,
// owned entries, those keep keeps (a tc-mode bridge holds them) and those
// of other ports stay.
func TestDeleteLearnedFdbOnPortsRemovesOnlyLearnedLocalEntries(t *testing.T) {
	m := newOwnedTestMaps(t)
	mac := func(b byte) net.HardwareAddr { return net.HardwareAddr{2, 0, 0, 0, 0, b} }
	entries := map[byte]FdbEntry{
		1: {Oif: 5, BdId: 100, LastSeen: 1},                    // learned on the lost port
		2: {Oif: 5, BdId: 200, LastSeen: 1},                    // the same port in another BD
		3: {Oif: 6, BdId: 100, LastSeen: 1},                    // another port
		4: {Oif: 5, BdId: 100, IsStatic: 1},                    // an operator's static entry
		5: {IsRemote: 1, PeerIndex: 7, BdId: 100, LastSeen: 1}, // remote
		7: {Oif: 5, BdId: 100, LastSeen: 1},                    // the bridge holds it
	}
	for b, e := range entries {
		e := e
		if err := m.objs.FdbMap.Put(buildFdbKey(e.BdId, mac(b)), &e); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.CreateFdbOwned(100, mac(6), &FdbEntry{Oif: 5, LastSeen: 1}, OwnerRPC); err != nil {
		t.Fatal(err)
	}
	held := *buildFdbKey(100, mac(7))
	lost := func(oif uint32) bool { return oif == 5 }
	keep := func(k FdbKey, _ uint32) bool { return k == held }
	found, err := m.FindLearnedFdbOnPorts(lost, keep)
	if err != nil {
		t.Fatal(err)
	}
	removed, err := m.DeleteLearnedFdbOnPorts(found, lost, keep, 0)
	if err != nil {
		t.Fatal(err)
	}
	got := map[FdbKey]bool{}
	for _, k := range removed {
		got[k] = true
	}
	want := map[FdbKey]bool{*buildFdbKey(100, mac(1)): true, *buildFdbKey(200, mac(2)): true}
	if len(got) != len(want) || !got[*buildFdbKey(100, mac(1))] || !got[*buildFdbKey(200, mac(2))] {
		t.Fatalf("removed %v, want %v", removed, want)
	}
	for b, e := range entries {
		_, err := m.GetFdb(e.BdId, mac(b))
		if gone := err != nil; gone != (b <= 2) {
			t.Errorf("entry %d %+v: gone %v", b, e, gone)
		}
	}
	if _, err := m.GetFdb(100, mac(6)); err != nil {
		t.Errorf("the owned entry was removed: %v", err)
	}
}

// FindLearnedFdbOnPorts scans without controlLifecycle, so learning goes on
// during the scan. DeleteLearnedFdbOnPorts checks each key it is given again:
// an entry that moved to another port, or that keep now keeps, since the scan
// stays.
func TestFindLearnedFdbOnPortsScansWithoutTheLock(t *testing.T) {
	m := newOwnedTestMaps(t)
	mac := func(b byte) net.HardwareAddr { return net.HardwareAddr{2, 0, 0, 0, 0, b} }
	for b := byte(1); b <= 3; b++ {
		if err := m.objs.FdbMap.Put(buildFdbKey(100, mac(b)), &FdbEntry{Oif: 5, BdId: 100, LastSeen: 1}); err != nil {
			t.Fatal(err)
		}
	}
	lost := func(oif uint32) bool { return oif == 5 }
	keptNow := false
	keep := func(k FdbKey, _ uint32) bool { return keptNow && k == *buildFdbKey(100, mac(3)) }

	var found []FdbKey
	var err error
	done := make(chan struct{})
	m.controlLifecycle.Lock()
	go func() {
		defer close(done)
		found, err = m.FindLearnedFdbOnPorts(lost, keep)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Error("the scan waited for controlLifecycle")
	}
	m.controlLifecycle.Unlock()
	<-done
	if err != nil || len(found) != 3 {
		t.Fatalf("found %v, %v; want the three entries", found, err)
	}

	if _, err := m.LearnFdb(100, mac(2), 6, false); err != nil {
		t.Fatal(err)
	}
	keptNow = true
	removed, err := m.DeleteLearnedFdbOnPorts(found, lost, keep, 0)
	if err != nil || len(removed) != 1 || removed[0] != *buildFdbKey(100, mac(1)) {
		t.Fatalf("removed %v, %v; want only the entry still on the lost port", removed, err)
	}
	for b := byte(2); b <= 3; b++ {
		if _, err := m.GetFdb(100, mac(b)); err != nil {
			t.Errorf("entry %d was removed: %v", b, err)
		}
	}
}

// TestFindLearnedFdbOnPortsScansAgainWhenDeletesAbortIt checks that a scan
// the control plane's deletes restart until the iterator gives up is done
// again under controlLifecycle instead of failing.
func TestFindLearnedFdbOnPortsScansAgainWhenDeletesAbortIt(t *testing.T) {
	m := newOwnedTestMaps(t)
	mac := func(b byte) net.HardwareAddr { return net.HardwareAddr{2, 0, 0, 0, 0, b} }
	for b := byte(1); b <= 3; b++ {
		if err := m.objs.FdbMap.Put(buildFdbKey(100, mac(b)), &FdbEntry{Oif: 5, BdId: 100, LastSeen: 1}); err != nil {
			t.Fatal(err)
		}
	}
	lost := func(oif uint32) bool { return oif == 5 }
	// The key the scan stands on is deleted at each step, so the next step
	// starts over from the first key (a hash map's next key of a missing
	// key), and the key deleted the step before is written back: the first
	// scan never ends, and the iterator gives up after max_entries steps.
	// The churn ends with every entry back, before the second scan.
	churn := int(m.objs.FdbMap.MaxEntries()) + 1
	var pending *FdbKey
	put := func(k *FdbKey) {
		if err := m.objs.FdbMap.Put(k, &FdbEntry{Oif: 5, BdId: 100, LastSeen: 1}); err != nil {
			t.Fatal(err)
		}
	}
	keep := func(k FdbKey, _ uint32) bool {
		if churn == 0 {
			return false
		}
		churn--
		if err := m.objs.FdbMap.Delete(&k); err != nil {
			t.Fatal(err)
		}
		if pending != nil {
			put(pending)
		}
		pending = &k
		if churn == 0 {
			put(pending)
		}
		return false
	}
	found, err := m.FindLearnedFdbOnPorts(lost, keep)
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}
	seen := map[FdbKey]bool{}
	for _, k := range found {
		seen[k] = true
	}
	if len(seen) != 3 {
		t.Fatalf("found %v; want the three entries", found)
	}
}

// A port that recovered after the scan can learn the same MAC on the same port.
func TestDeleteLearnedFdbOnPortsRechecksLastSeen(t *testing.T) {
	m := newOwnedTestMaps(t)
	key := buildFdbKey(100, net.HardwareAddr{2, 0, 0, 0, 0, 1})
	lost := func(oif uint32) bool { return oif == 5 }
	keep := func(FdbKey, uint32) bool { return false }
	for _, seen := range []uint64{10, 11, 9} {
		if err := m.objs.FdbMap.Put(key, &FdbEntry{Oif: 5, BdId: 100, LastSeen: seen}); err != nil {
			t.Fatal(err)
		}
		removed, err := m.DeleteLearnedFdbOnPorts([]FdbKey{*key}, lost, keep, 10)
		if err != nil || (len(removed) == 1) != (seen < 10) {
			t.Fatalf("last seen %d, cutoff 10: removed %v, err %v", seen, removed, err)
		}
	}
}
