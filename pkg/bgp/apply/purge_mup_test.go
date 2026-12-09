package apply

import (
	"errors"
	"slices"
	"testing"

	"github.com/takehaya/vinbero/pkg/bpf"
)

// uplinkDelete records one call to a MUP uplink delete, so a test can check
// the key the boot purge derived from the map's owner inventory.
type uplinkDelete struct {
	instance uint32
	endpoint string
	teid     uint32
	bits     uint8
}

// mupPurgeMaps models the owner inventories PurgeBuiltinHeadends reads. A
// delete is recorded even when it was made to fail, so a test can tell an
// attempt from a skip; a failed delete leaves the entry in place, as the real
// map does.
type mupPurgeMaps struct {
	v4, v6 map[bpf.HeadendID]bpf.OwnerTag
	up4    map[bpf.MupUplinkV4Key]bpf.OwnerTag
	up6    map[bpf.MupUplinkV6Key]bpf.OwnerTag

	listV4Err, listV6Err, listUp4Err, listUp6Err error
	delV4Err, delV6Err, delUp4Err, delUp6Err     error

	attempted4, attempted6 []uplinkDelete
}

func (m *mupPurgeMaps) ListHeadendV4OwnerIDs() (map[bpf.HeadendID]bpf.OwnerTag, error) {
	if m.listV4Err != nil {
		return nil, m.listV4Err
	}
	return m.v4, nil
}

func (m *mupPurgeMaps) ListHeadendV6OwnerIDs() (map[bpf.HeadendID]bpf.OwnerTag, error) {
	if m.listV6Err != nil {
		return nil, m.listV6Err
	}
	return m.v6, nil
}

func (m *mupPurgeMaps) DeleteHeadendV4In(v uint32, p string, owner bpf.OwnerTag) error {
	if m.delV4Err != nil {
		return m.delV4Err
	}
	delete(m.v4, bpf.HeadendID{VRF: v, Prefix: p})
	return nil
}

func (m *mupPurgeMaps) DeleteHeadendV6In(v uint32, p string, owner bpf.OwnerTag) error {
	if m.delV6Err != nil {
		return m.delV6Err
	}
	delete(m.v6, bpf.HeadendID{VRF: v, Prefix: p})
	return nil
}

func (m *mupPurgeMaps) ListMupUplinkV4Owners() (map[bpf.MupUplinkV4Key]bpf.OwnerTag, error) {
	if m.listUp4Err != nil {
		return nil, m.listUp4Err
	}
	return m.up4, nil
}

func (m *mupPurgeMaps) ListMupUplinkV6Owners() (map[bpf.MupUplinkV6Key]bpf.OwnerTag, error) {
	if m.listUp6Err != nil {
		return nil, m.listUp6Err
	}
	return m.up6, nil
}

func (m *mupPurgeMaps) DeleteMupUplinkV4Owned(instance uint32, endpoint string, teid uint32, bits uint8, owner bpf.OwnerTag) error {
	m.attempted4 = append(m.attempted4, uplinkDelete{instance, endpoint, teid, bits})
	if m.delUp4Err != nil {
		return m.delUp4Err
	}
	delete(m.up4, recoveryKey4(instance, endpoint, teid, bits))
	return nil
}

func (m *mupPurgeMaps) DeleteMupUplinkV6Owned(instance uint32, endpoint string, teid uint32, bits uint8, owner bpf.OwnerTag) error {
	m.attempted6 = append(m.attempted6, uplinkDelete{instance, endpoint, teid, bits})
	if m.delUp6Err != nil {
		return m.delUp6Err
	}
	delete(m.up6, recoveryKey6(instance, endpoint, teid, bits))
	return nil
}

// The boot purge removes this node's MUP uplink (F-TEID) entries of both
// families, deriving the TEID prefix length from the map key: the F-TEID is
// keyed by {instance, endpoint, teid, prefixlen} and the applier's prefixlen
// is 64+bits for v4 and 160+bits for v6, so getting the offset wrong would
// leave the entry behind for a name-reuse to forward through.
func TestPurgeBuiltinMUPUplinks(t *testing.T) {
	const asn = 65000
	mup := bpf.OwnerBGPMUP(asn, "65000:7")
	foreign := bpf.OwnerPluginBundle("p")
	k4 := recoveryKey4(3, "192.0.2.10", 77, 32)
	k6 := recoveryKey6(4, "2001:db8::10", 88, 64)
	errList := errors.New("list failed")
	errDelete := errors.New("delete failed")

	t.Run("both families are removed with their own TEID length", func(t *testing.T) {
		m := &mupPurgeMaps{
			up4: map[bpf.MupUplinkV4Key]bpf.OwnerTag{k4: mup, recoveryKey4(3, "192.0.2.11", 1, 32): foreign},
			up6: map[bpf.MupUplinkV6Key]bpf.OwnerTag{k6: mup},
		}
		n, err := PurgeBuiltinMUPHeadends(m, asn)
		if err != nil || n != 2 {
			t.Fatalf("PurgeBuiltinMUPHeadends = %d, %v; want 2, nil", n, err)
		}
		if want := []uplinkDelete{{3, "192.0.2.10", 77, 32}}; !slices.Equal(m.attempted4, want) {
			t.Errorf("v4 deletes = %v, want %v", m.attempted4, want)
		}
		if want := []uplinkDelete{{4, "2001:db8::10", 88, 64}}; !slices.Equal(m.attempted6, want) {
			t.Errorf("v6 deletes = %v, want %v", m.attempted6, want)
		}
		if len(m.up4) != 1 || len(m.up6) != 0 {
			t.Errorf("left v4 %v v6 %v, want the plugin's v4 entry only", m.up4, m.up6)
		}
	})

	t.Run("a v4 listing failure still removes the v6 entries", func(t *testing.T) {
		m := &mupPurgeMaps{
			up4:        map[bpf.MupUplinkV4Key]bpf.OwnerTag{k4: mup},
			up6:        map[bpf.MupUplinkV6Key]bpf.OwnerTag{k6: mup},
			listUp4Err: errList,
		}
		n, err := PurgeBuiltinMUPHeadends(m, asn)
		if !errors.Is(err, errList) {
			t.Fatalf("PurgeBuiltinMUPHeadends error = %v, want one wrapping the listing failure", err)
		}
		if n != 1 || len(m.up6) != 0 {
			t.Errorf("removed %d, left v6 %v; want the v6 entry removed despite the v4 failure", n, m.up6)
		}
	})

	t.Run("a v6 listing failure is reported", func(t *testing.T) {
		m := &mupPurgeMaps{
			up6:        map[bpf.MupUplinkV6Key]bpf.OwnerTag{k6: mup},
			listUp6Err: errList,
		}
		if _, err := PurgeBuiltinMUPHeadends(m, asn); !errors.Is(err, errList) {
			t.Fatalf("PurgeBuiltinMUPHeadends error = %v, want one wrapping the listing failure", err)
		}
	})

	t.Run("a failed v4 delete is reported and does not stop the others", func(t *testing.T) {
		other := recoveryKey4(5, "192.0.2.12", 2, 16)
		m := &mupPurgeMaps{
			up4:       map[bpf.MupUplinkV4Key]bpf.OwnerTag{k4: mup, other: mup},
			delUp4Err: errDelete,
		}
		if _, err := PurgeBuiltinMUPHeadends(m, asn); !errors.Is(err, errDelete) {
			t.Fatalf("PurgeBuiltinMUPHeadends error = %v, want one wrapping the delete failure", err)
		}
		if len(m.attempted4) != 2 {
			t.Errorf("v4 delete attempts = %d, want both entries tried", len(m.attempted4))
		}
	})

	t.Run("a failed v6 delete is reported", func(t *testing.T) {
		m := &mupPurgeMaps{
			up6:       map[bpf.MupUplinkV6Key]bpf.OwnerTag{k6: mup},
			delUp6Err: errDelete,
		}
		if _, err := PurgeBuiltinMUPHeadends(m, asn); !errors.Is(err, errDelete) {
			t.Fatalf("PurgeBuiltinMUPHeadends error = %v, want one wrapping the delete failure", err)
		}
	})
}

// A headend owner inventory that cannot be read must fail the boot purge
// instead of passing over the family silently, and the other family must
// still be swept.
func TestPurgeBuiltinHeadends_ListFailure(t *testing.T) {
	const asn = 65000
	vpn := bpf.OwnerBGPVPN(asn, "")
	errList := errors.New("list failed")

	m := &mupPurgeMaps{
		v4:        map[bpf.HeadendID]bpf.OwnerTag{{Prefix: "10.0.0.0/24"}: vpn},
		v6:        map[bpf.HeadendID]bpf.OwnerTag{{VRF: 9, Prefix: "2001:db8::/64"}: vpn},
		listV4Err: errList,
	}
	n, err := PurgeBuiltinHeadends(m, asn)
	if !errors.Is(err, errList) {
		t.Fatalf("PurgeBuiltinHeadends error = %v, want one wrapping the v4 listing failure", err)
	}
	if n != 1 || len(m.v6) != 0 {
		t.Errorf("removed %d, left v6 %v; want the v6 trigger removed despite the v4 failure", n, m.v6)
	}
	if len(m.v4) != 1 {
		t.Errorf("v4 %v was touched although its inventory could not be read", m.v4)
	}
}
