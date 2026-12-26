package bpf

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

func TestLocalCover(t *testing.T) {
	for _, tc := range []struct {
		name, def, route, local, disjoint, child string
	}{
		{"v4", "0.0.0.0/0", "10.0.0.0/9", "10.1.0.0/24", "10.128.0.0/9", "10.1.0.1/32"},
		{"v6", "::/0", "2001:db8::/33", "2001:db8:1::/64", "2001:db8:8000::/33", "2001:db8:1::1/128"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newXDPTestHelper(t)
			m := h.mapOps
			const vrf = 31
			const owner OwnerTag = "bgp:v1:asn=42:rd=1"
			local := netip.MustParsePrefix(tc.local)
			// Reopen the same headend and owner maps with an empty index,
			// as a restart does before attaching XDP.
			put := func(id uint32, p string, e HeadendEntry) {
				write := m.CreateHeadendV4In
				if !local.Addr().Is4() {
					write = m.CreateHeadendV6In
				}
				if err := write(id, p, &e, owner); err != nil {
					t.Fatal(err)
				}
			}
			check := func(id uint32, p string, want HeadendEntry) {
				read, who := m.GetHeadendV4Exact, m.GetHeadendV4OwnerIn
				if !local.Addr().Is4() {
					read, who = m.GetHeadendV6Exact, m.GetHeadendV6OwnerIn
				}
				if got, err := read(id, p); err != nil || *got != want {
					t.Fatalf("vrf %d %s got %+v, %v, want %+v", id, p, got, err, want)
				}
				if got, ok, err := who(id, p); err != nil || !ok || got != owner {
					t.Fatalf("%s owner %q, %t, %v", p, got, ok, err)
				}
			}
			trigger := HeadendEntry{GroupId: 42, Flags: HeadendFlagYieldsLocal}
			marked := trigger
			marked.Flags |= HeadendFlagCoversLocal
			put(vrf, tc.def, HeadendEntry{Mode: 1})
			put(vrf, tc.route, trigger)
			put(vrf+1, tc.route, trigger)
			put(vrf, tc.disjoint, trigger)
			m = NewMapOperations(h.objs)
			if err := m.PutLocalPrefix(vrf, local); err != nil {
				t.Fatal(err)
			}
			check(vrf, tc.def, HeadendEntry{Mode: 1, Flags: HeadendFlagCoversLocal})
			check(vrf, tc.route, marked)
			check(vrf+1, tc.route, trigger)
			check(vrf, tc.disjoint, trigger)
			put(vrf, tc.child, marked)
			check(vrf, tc.child, trigger)
			put(vrf, tc.local, trigger)
			check(vrf, tc.local, marked)
			if err := m.DeleteLocalPrefix(vrf, local); err != nil {
				t.Fatal(err)
			}
			check(vrf, tc.local, marked)
			put(vrf, tc.route, marked)
			check(vrf, tc.route, trigger)
		})
	}
}

func TestLocalCoverWriteFailure(t *testing.T) {
	h := newXDPTestHelper(t)
	m := h.mapOps
	p := netip.MustParsePrefix("192.0.2.1/32")
	const route = "192.0.2.0/24"
	if err := m.CreateHeadendV4(route, &HeadendEntry{Mode: 1}, OwnerRPC); err != nil {
		t.Fatal(err)
	}
	failLPMWrites(m, h.objs.HeadendV4Map, unix.EIO)
	if err := m.PutLocalPrefix(0, p); !errors.Is(err, unix.EIO) {
		t.Fatalf("cover update: %v", err)
	}
	key, _ := BuildHeadendV4Key(0, p.String())
	var length uint32
	if err := h.objs.LocalPrefixV4Map.Lookup(key, &length); !errors.Is(err, ebpf.ErrKeyNotExist) {
		t.Fatalf("published local before marking cover: %v", err)
	}
	if err := m.PutLocalPrefix(0, p); err != nil {
		t.Fatal(err)
	}
	got, err := m.GetHeadendV4Exact(0, route)
	if err != nil || got.Flags&HeadendFlagCoversLocal == 0 {
		t.Fatalf("retry: %+v, %v", got, err)
	}
}

// Pause a write after the index read or a mark after the route read.
// Neither interleaving may publish an unmarked entry or lose a replacement.
func TestLocalCoverRace(t *testing.T) {
	for _, first := range []string{"route", "local"} {
		t.Run(first, func(t *testing.T) {
			m := newXDPTestHelper(t).mapOps
			const route = "2001:db8::/32"
			const owner OwnerTag = "bgp:v1:asn=42:rd=1"
			p := netip.MustParsePrefix("2001:db8:1::1/128")
			if err := m.CreateHeadendV6(route, &HeadendEntry{Mode: 1}, OwnerRPC); err != nil {
				t.Fatal(err)
			}
			paused, resume := make(chan struct{}), make(chan struct{})
			m.lpmPutFault = func(*ebpf.Map) error {
				m.lpmPutFault = nil
				close(paused)
				<-resume
				return nil
			}
			done := make(chan error, 2)
			next := HeadendEntry{GroupId: 99, Flags: HeadendFlagYieldsLocal}
			replace := func() {
				if err := m.DeleteHeadendV6(route, OwnerRPC); err != nil {
					done <- err
					return
				}
				done <- m.CreateHeadendV6(route, &next, owner)
			}
			add := func() { done <- m.PutLocalPrefix(0, p) }
			a, b := replace, add
			if first == "local" {
				a, b = add, replace
			}
			go a()
			select {
			case <-paused:
			case err := <-done:
				t.Fatalf("first operation returned before write: %v", err)
			case <-time.After(5 * time.Second):
				close(resume)
				t.Fatal("first write did not start")
			}
			started := make(chan struct{})
			go func() { close(started); b() }()
			<-started
			if first == "route" {
				deadline := time.Now().Add(5 * time.Second)
				for {
					m.localMu.Lock()
					seen := m.locals[0] != nil && m.locals[0].Get(p)
					m.localMu.Unlock()
					if seen {
						break
					}
					if time.Now().After(deadline) {
						close(resume)
						t.Fatal("watcher did not publish the prefix during a route write")
					}
					time.Sleep(time.Millisecond)
				}
			}
			close(resume)
			for range 2 {
				if err := <-done; err != nil {
					t.Fatal(err)
				}
			}
			if next.Flags != HeadendFlagYieldsLocal {
				t.Fatal("mutated caller's entry")
			}
			next.Flags |= HeadendFlagCoversLocal
			if got, err := m.GetHeadendV6Exact(0, route); err != nil || *got != next {
				t.Fatalf("after replacement: %+v, %v", got, err)
			}
			if got, ok, err := m.GetHeadendV6Owner(route); err != nil || !ok || got != owner {
				t.Fatalf("owner %q, %t, %v", got, ok, err)
			}
		})
	}
}

// A kernel that refuses every write of a full LPM trie refuses the mark of
// a covering entry too. The entry is never deleted to make room for its own
// write, so it keeps forwarding: the local prefix is not published and
// waits, and a later try marks the entry and publishes it.
func TestLocalCoverFullTrieKeepsTheRoute(t *testing.T) {
	m := newXDPTestHelper(t).mapOps
	const route = "192.0.2.0/24"
	const vrf = 7
	if err := m.CreateHeadendV4In(vrf, route, &HeadendEntry{Mode: 1}, OwnerRPC); err != nil {
		t.Fatal(err)
	}
	routeKey, _ := BuildHeadendV4Key(vrf, route)
	writes, gone := 0, 0
	m.lpmPutFault = func(mp *ebpf.Map) error {
		if mp != m.objs.HeadendV4Map {
			return nil
		}
		writes++
		var e HeadendEntry
		if err := mp.Lookup(routeKey, &e); err != nil {
			gone++
		}
		return unix.ENOSPC
	}
	p := netip.MustParsePrefix("192.0.2.1/32")
	if err := m.PutLocalPrefix(vrf, p); !errors.Is(err, unix.ENOSPC) {
		t.Fatalf("mark on a full trie: %v, want ENOSPC", err)
	}
	if writes != 1 || gone != 0 {
		t.Errorf("%d writes of the trie, %d with the route gone; want one, with the route in place", writes, gone)
	}
	if got, err := m.GetHeadendV4Exact(vrf, route); err != nil || *got != (HeadendEntry{Mode: 1}) {
		t.Errorf("route after the refused mark: %+v, %v", got, err)
	}
	localKey, _ := BuildHeadendV4Key(vrf, p.String())
	var length uint32
	if err := m.objs.LocalPrefixV4Map.Lookup(localKey, &length); !errors.Is(err, ebpf.ErrKeyNotExist) {
		t.Errorf("local prefix published without the mark: %v", err)
	}
	m.lpmPutFault = nil
	if err := m.PutLocalPrefix(vrf, p); err != nil {
		t.Fatal(err)
	}
	if got, err := m.GetHeadendV4Exact(vrf, route); err != nil || got.Mode != 1 || got.Flags&HeadendFlagCoversLocal == 0 {
		t.Errorf("route after the next try: %+v, %v", got, err)
	}
	if got, ok, err := m.GetHeadendV4OwnerIn(vrf, route); err != nil || !ok || got != OwnerRPC {
		t.Fatalf("owner %q, %t, %v", got, ok, err)
	}
}
