package bpf

import (
	"errors"
	"net"
	"slices"
	"sync"
	"testing"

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

// Flushing a bridge domain's learned local entries removes only those on the
// ports named: another bridge domain's, another port's, the remote, static
// and owned entries stay.
func TestFlushLearnedLocalFdbRemovesOnlyTheBridgeDomainsLearnedEntries(t *testing.T) {
	m := newOwnedTestMaps(t)
	mac := func(b byte) net.HardwareAddr { return net.HardwareAddr{2, 0, 0, 0, 0, b} }
	put := func(bd uint16, mac net.HardwareAddr, e FdbEntry) {
		t.Helper()
		e.BdId = bd
		if err := m.objs.FdbMap.Put(buildFdbKey(bd, mac), &e); err != nil {
			t.Fatal(err)
		}
	}
	put(100, mac(1), FdbEntry{Oif: 3, LastSeen: 1})
	put(100, mac(2), FdbEntry{Oif: 4, LastSeen: 1})
	put(200, mac(1), FdbEntry{Oif: 3, LastSeen: 1})
	put(100, mac(3), FdbEntry{IsRemote: 1, PeerIndex: 7, LastSeen: 1})
	put(100, mac(4), FdbEntry{Oif: 3, IsStatic: 1})
	put(100, mac(6), FdbEntry{Oif: 8, LastSeen: 1})
	if err := m.CreateFdbOwned(100, mac(5), &FdbEntry{Oif: 3}, OwnerRPC); err != nil {
		t.Fatal(err)
	}

	flushed, err := m.FlushLearnedLocalFdb(100, func(oif uint32) bool { return oif == 3 || oif == 4 })
	if err != nil {
		t.Fatalf("FlushLearnedLocalFdb: %v", err)
	}
	got := make([]string, 0, len(flushed))
	for _, f := range flushed {
		got = append(got, f.String())
	}
	slices.Sort(got)
	if want := []string{mac(1).String(), mac(2).String()}; !slices.Equal(got, want) {
		t.Fatalf("flushed %v, want %v", got, want)
	}
	for _, k := range []struct {
		bd   uint16
		mac  net.HardwareAddr
		gone bool
	}{{100, mac(1), true}, {100, mac(2), true}, {200, mac(1), false}, {100, mac(3), false}, {100, mac(4), false}, {100, mac(5), false}, {100, mac(6), false}} {
		_, err := m.GetFdb(k.bd, k.mac)
		if gone := err != nil; gone != k.gone {
			t.Errorf("bd %d %s: gone = %v, want %v", k.bd, k.mac, gone, k.gone)
		}
	}
	// Without a port filter, every port's learned entries go.
	if flushed, err := m.FlushLearnedLocalFdb(100, nil); err != nil || len(flushed) != 1 || flushed[0].String() != mac(6).String() {
		t.Errorf("flush of every port: %v %v, want [%s]", flushed, err, mac(6))
	}
	if _, err := m.FlushLearnedLocalFdb(0, nil); err == nil {
		t.Error("a flush of bridge domain 0 was accepted")
	}
}
