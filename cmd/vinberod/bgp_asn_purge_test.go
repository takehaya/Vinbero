package main

import (
	"fmt"
	"net"
	"testing"

	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
)

// earlierASNMaps loads the BPF collection and fills its maps the way a BGP
// applier of asn would have left them in pinned maps: VPN triggers in the
// global VRF and a tenant VRF, a v6 trigger, a MUP downlink and uplink, a
// VPN ECMP group, and an EVPN peer with a MAC behind it and a segment group.
// Needs root.
func earlierASNMaps(t *testing.T, asns ...uint32) *bpf.MapOperations {
	t.Helper()
	objs, err := bpf.ReadCollection(nil, nil)
	if err != nil {
		t.Skipf("BPF collection load failed (needs sudo): %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	m := bpf.NewMapOperations(objs)
	for i, asn := range asns {
		writeApplierState(t, m, asn, i)
	}
	return m
}

func applierEntry(mode v1.Srv6HeadendBehavior) *bpf.HeadendEntry {
	segs, n, _ := bpf.ParseSegments([]string{"fd00:2::1"})
	return &bpf.HeadendEntry{Mode: uint8(mode), NumSegments: n, Segments: segs}
}

// writeApplierState writes the entries of the i-th applier; each applier
// gets its own prefixes, bridge domain and group ids.
func writeApplierState(t *testing.T, m *bpf.MapOperations, asn uint32, i int) {
	t.Helper()
	bd, group := uint16(100+i), uint32(10+i)
	v4 := func(p string) string { return fmt.Sprintf("10.%d.%s", 2+i*10, p) }
	encap := func() *bpf.HeadendEntry { return applierEntry(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS) }
	vpn, mup, evpn := bpf.OwnerBGPVPN(asn, ""), bpf.OwnerBGPMUP(asn, "65000:1"), bpf.OwnerBGPEVPN(asn)
	for _, vrf := range []uint32{0, 7} {
		if err := m.CreateHeadendV4In(vrf, v4("0.0/24"), encap(), vpn); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.CreateHeadendV6In(7, fmt.Sprintf("2001:db8:%d::/64", 2+i), encap(), vpn); err != nil {
		t.Fatal(err)
	}
	if err := m.CreateHeadendV4In(7, v4("4.1/32"), encap(), mup); err != nil {
		t.Fatal(err)
	}
	if err := m.CreateMupUplinkV4Owned(7, fmt.Sprintf("192.0.2.%d", 1+i), group, 32, encap(), mup); err != nil {
		t.Fatal(err)
	}
	if err := m.PutEcmpGroup(group, []bpf.EcmpPath{{Entry: encap(), Weight: 1}}, bpf.OwnerBGPVPNGroup(asn)); err != nil {
		t.Fatal(err)
	}
	if err := m.PutEcmpGroup(0x80000000+group, []bpf.EcmpPath{{Entry: encap(), Weight: 1}}, bpf.OwnerBGPEVPNGroup(asn)); err != nil {
		t.Fatal(err)
	}
	l2 := applierEntry(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2)
	l2.BdId = bd
	if err := m.CreateBdPeerOwned(bd, 2, l2, [bpf.ESILen]byte{}, [bpf.IPv6AddrLen]byte{}, false, evpn); err != nil {
		t.Fatal(err)
	}
	if err := m.CreateFdbOwned(bd, net.HardwareAddr{0x02, 0, 0, 0, byte(bd), 1}, &bpf.FdbEntry{IsRemote: 1, PeerIndex: 2, BdId: bd}, evpn); err != nil {
		t.Fatal(err)
	}
}

// applierOwners counts, per ASN, the entries the owner tables record for a
// BGP applier, and returns the other owners.
func applierOwners(t *testing.T, m *bpf.MapOperations) (map[uint32]int, []bpf.OwnerTag) {
	t.Helper()
	perASN := map[uint32]int{}
	var others []bpf.OwnerTag
	add := func(o bpf.OwnerTag) {
		for _, asn := range []uint32{65000, 65001} {
			for _, mine := range []bpf.OwnerTag{bpf.OwnerBGPVPN(asn, ""), bpf.OwnerBGPMUP(asn, "65000:1"), bpf.OwnerBGPEVPN(asn), bpf.OwnerBGPVPNGroup(asn), bpf.OwnerBGPEVPNGroup(asn)} {
				if o == mine {
					perASN[asn]++
					return
				}
			}
		}
		others = append(others, o)
	}
	v4, err4 := m.ListHeadendV4OwnerIDs()
	v6, err6 := m.ListHeadendV6OwnerIDs()
	up, erru := m.ListMupUplinkV4Owners()
	fdb, errf := m.ListFdbOwners()
	peers, errp := m.ListBdPeerOwners()
	groups, errg := m.ListEcmpGroupOwners()
	for _, err := range []error{err4, err6, erru, errf, errp, errg} {
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, o := range v4 {
		add(o)
	}
	for _, o := range v6 {
		add(o)
	}
	for _, o := range up {
		add(o)
	}
	for _, o := range fdb {
		add(o)
	}
	for _, o := range peers {
		add(o)
	}
	for _, o := range groups {
		add(o)
	}
	return perASN, others
}

// After local_asn changed from 65000 to 65001 with pinned maps, the boot
// removes what the applier of 65000 left, which no applier of this run
// sweeps: otherwise it keeps forwarding, and the applier of 65001 cannot
// write or remove the same prefix (bpf.ErrEntryOwnerMismatch). The entries
// of 65001 itself are removed as before, and the operator's stay. Under
// graceful restart the triggers of 65001 stay for the restart sweep, but
// those of 65000 still go: no sweep would remove them.
func TestPurgeEarlierBGPStateRemovesAnotherASNsEntries(t *testing.T) {
	const earlier, local = 65000, 65001
	for _, gr := range []bool{false, true} {
		m := earlierASNMaps(t, earlier, local)
		if err := m.CreateHeadendV4In(0, "10.9.0.0/24", applierEntry(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS), bpf.OwnerRPC); err != nil {
			t.Fatal(err)
		}

		if err := purgeEarlierBGPState(m, true, local, gr, zap.NewNop()); err != nil {
			t.Fatalf("graceful restart %v: %v", gr, err)
		}
		perASN, others := applierOwners(t, m)
		if perASN[earlier] != 0 {
			t.Errorf("graceful restart %v: %d entries of AS %d stay", gr, perASN[earlier], earlier)
		}
		// Without graceful restart only the VPN group of 65001 remains for
		// vpnGroupTable.reset; under full-family graceful restart all 9 entries
		// of 65001 (VPN triggers/group, MUP downlink/uplink, EVPN FDB/peer/group)
		// stay until the restart sweep.
		if want := map[bool]int{false: 1, true: 9}[gr]; perASN[local] != want {
			t.Errorf("graceful restart %v: %d entries of AS %d stay, want %d", gr, perASN[local], local, want)
		}
		if len(others) != 1 || others[0] != bpf.OwnerRPC {
			t.Errorf("graceful restart %v: other owners left = %v, want the operator's only", gr, others)
		}
		// The prefix is the local applier's to write again.
		if err := m.CreateHeadendV4In(7, "10.2.4.1/32", applierEntry(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS), bpf.OwnerBGPVPN(local, "")); err != nil {
			t.Errorf("graceful restart %v: write the prefix AS %d held: %v", gr, earlier, err)
		}
	}
}

// A start with BGP disabled removes what an earlier run's BGP applier left,
// of the configured ASN and any other: no session would update or withdraw
// it, and the operator's headend and FDB commands do not remove another
// owner's entries. The operator's stay.
func TestPurgeEarlierBGPStateWithBGPDisabled(t *testing.T) {
	m := earlierASNMaps(t, 65000, 65001)
	if err := m.CreateHeadendV4In(0, "10.9.0.0/24", applierEntry(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS), bpf.OwnerRPC); err != nil {
		t.Fatal(err)
	}

	if err := purgeEarlierBGPState(m, false, 65001, false, zap.NewNop()); err != nil {
		t.Fatal(err)
	}
	perASN, others := applierOwners(t, m)
	if len(perASN) != 0 {
		t.Errorf("entries of BGP appliers stay: %v", perASN)
	}
	if len(others) != 1 || others[0] != bpf.OwnerRPC {
		t.Errorf("other owners left = %v, want the operator's only", others)
	}
	ids, err := m.ListHeadendV4IDs()
	if err != nil || len(ids) != 1 {
		t.Errorf("v4 entries left = %v %v, want the operator's only", ids, err)
	}
}

// A start with BGP disabled removes the learned MACs that point at a peer
// no longer installed even when no BGP applier's entry is left: an earlier
// start may have removed the applier's peers and then failed on them. A
// learned MAC whose peer is there, and a static one, stay.
func TestPurgeEarlierBGPStateWithBGPDisabledRemovesDanglingLearnedMACs(t *testing.T) {
	objs, err := bpf.ReadCollection(nil, nil)
	if err != nil {
		t.Skipf("BPF collection load failed (needs sudo): %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	m := bpf.NewMapOperations(objs)
	l2 := applierEntry(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2)
	l2.BdId = 100
	if err := m.CreateBdPeer(100, 0, l2, [bpf.ESILen]byte{}, [bpf.IPv6AddrLen]byte{}, true); err != nil {
		t.Fatal(err)
	}
	mac := func(b byte) net.HardwareAddr { return net.HardwareAddr{0x02, 0, 0, 0, 0, b} }
	// Learned, as the data plane writes them: no owner.
	for _, c := range []struct {
		b      byte
		peer   uint16
		static uint8
	}{{1, 3, 0}, {2, 0, 0}, {3, 3, 1}} {
		k := bpf.FdbKey{BdId: 100}
		copy(k.Mac[:], mac(c.b))
		e := bpf.FdbEntry{IsRemote: 1, IsStatic: c.static, PeerIndex: c.peer, BdId: 100, LastSeen: 1}
		if err := objs.FdbMap.Put(&k, &e); err != nil {
			t.Fatal(err)
		}
	}

	if err := purgeEarlierBGPState(m, false, 65001, false, zap.NewNop()); err != nil {
		t.Fatal(err)
	}
	fdbs, err := m.ListFdb()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		b    byte
		want bool
	}{{1, false}, {2, true}, {3, true}} {
		k := bpf.FdbKey{BdId: 100}
		copy(k.Mac[:], mac(c.b))
		if _, got := fdbs[k]; got != c.want {
			t.Errorf("FDB %s present = %v, want %v", mac(c.b), got, c.want)
		}
	}
}
