package vrf

import (
	"errors"
	"fmt"
	"slices"
	"sync"

	"github.com/takehaya/vinbero/pkg/bpf"
	"go.uber.org/zap"
)

// MutationLock serializes ingress repairs with RPCs that change VRF facets.
func (m *Manager) MutationLock() *sync.Mutex { return &m.mutations }

var ErrIngressChanged = errors.New("ingress ACs do not match the interface")

// DeviceRepair describes the work needed before attaching a new XDP link.
// A zero table identifies a bridge.
type DeviceRepair struct {
	Reconcile          bool
	Member, Master     string
	MasterIndex, Table uint32
}

type portAC struct {
	id  uint32
	key runtimeACKey
}

type deviceBindings struct {
	acs     map[string][]portAC
	masters map[string]DeviceRepair
	last    map[uint32][]runtimeACKey
	count   map[uint32]int
}

// Index once per change, so a batch of attaches checks just the names and
// VLANs of each port. Caller holds mu.
func (m *Manager) bindingsLocked() *deviceBindings {
	if m.bindings != nil {
		return m.bindings
	}
	b := &deviceBindings{
		acs:     make(map[string][]portAC),
		masters: make(map[string]DeviceRepair),
		last:    make(map[uint32][]runtimeACKey),
		count:   make(map[uint32]int),
	}
	for _, v := range m.byName {
		for _, ac := range v.ACs {
			key := runtimeACKey{v.Name, ac}
			b.acs[ac.Interface] = append(b.acs[ac.Interface], portAC{v.ID, key})
			if idx := m.programmed[key]; idx != 0 {
				b.last[idx] = append(b.last[idx], key)
			}
		}
		if d := v.Device; d != nil {
			for _, name := range d.Members {
				b.masters[name] = DeviceRepair{Master: v.Name, MasterIndex: d.Ifindex, Table: d.TableID}
			}
		}
		if br := v.Bridge; br != nil {
			for _, name := range br.Members {
				b.masters[name] = DeviceRepair{Master: br.Name, MasterIndex: br.Ifindex}
			}
		}
	}
	for port, keys := range m.former {
		b.last[port.Ifindex] = append(b.last[port.Ifindex], keys...)
	}
	for key := range m.mapping {
		b.count[key.Ifindex]++
	}
	m.bindings = b
	return b
}

// IngressRevision identifies the last full reconciliation. Only that
// operation can resolve another device's ACs onto a reused ifindex.
func (m *Manager) IngressRevision() uint64 {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.ingressRevision
}

// DeviceDetached ends the extra global permit held only for a live
// former port. A detached rename still needs its original AC.
func (m *Manager) DeviceDetached(index uint32) {
	m.releasePort(index, 0, false)
}

// DeviceDeleted retires entries known to belong to a dead XDP link.
// If a full reconcile has since resolved the names, even the same AC
// on the same ifindex may already belong to the replacement.
func (m *Manager) DeviceDeleted(index uint32, revision uint64) {
	m.releasePort(index, revision, true)
}

type portRelease struct {
	deleted  bool
	revision uint64
}

func (m *Manager) releasePort(index uint32, revision uint64, deleted bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.releasedInWrite != nil {
		release := m.releasedInWrite[index]
		if deleted {
			release = portRelease{deleted: true, revision: revision}
		}
		m.releasedInWrite[index] = release
	}
	b := m.bindingsLocked()
	keep := b.last[index][:0]
	for _, key := range b.last[index] {
		// Keep uncertain tenant bindings for CheckDevice. A replacement
		// needs its own matching name to pass an explicit global AC.
		retire := key.vrf == GlobalVRFName && m.programmed[key] != index
		if deleted {
			retire = key.vrf == GlobalVRFName || m.ingressRevision == revision
		}
		if !retire {
			keep = append(keep, key)
			continue
		}
		if m.programmed[key] == index {
			m.programmed[key] = 0
		} else {
			delete(m.former, bpf.IngressACKey{Ifindex: index, VlanId: key.ac.VLAN})
		}
	}
	if len(keep) == 0 {
		delete(b.last, index)
	} else {
		b.last[index] = keep
	}
}

// CheckDevice compares both the ACs and the entries on this ifindex.
func (m *Manager) CheckDevice(index uint32, port LinkInfo) (DeviceRepair, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	b := m.bindingsLocked()
	var repair DeviceRepair
	seen := map[uint16]bool{}
	incomplete := m.ingressIncomplete || m.changing[index]
	for _, name := range append([]string{port.Name}, port.AltNames...) {
		if master, ok := b.masters[name]; ok && port.Master == 0 {
			if repair.Master != "" && master.Master != repair.Master {
				return DeviceRepair{}, fmt.Errorf("%w: %s has conflicting masters %s and %s", ErrIngressChanged, port.Name, repair.Master, master.Master)
			}
			repair = master
			repair.Member = name
		}
		for _, ac := range b.acs[name] {
			vlan := ac.key.ac.VLAN
			got, ok := m.mapping[bpf.IngressACKey{Ifindex: index, VlanId: vlan}]
			if !ok || got != ac.id || m.programmed[ac.key] != index {
				incomplete = true
			}
			seen[vlan] = true
		}
	}
	// Without a confirmed deletion, a different name can mean a rename
	// while detached. Reconcile would skip the name and erase its entry.
	for _, key := range b.last[index] {
		ac := key.ac
		if key.vrf == GlobalVRFName {
			// An explicit global AC lets this VLAN pass default-deny.
			// Preserve its existing entry across a detached rename.
			seen[ac.VLAN] = true
			continue
		}
		if !seen[ac.VLAN] {
			return DeviceRepair{}, fmt.Errorf("%w: ifindex %d (%s) still has the AC of %s on VLAN %d. "+
				"After a rename, check the AC under the current name. If the ifindex was reused, check which port still needs the AC and run a full reconcile",
				ErrIngressChanged, index, port.Name, ac.Interface, ac.VLAN)
		}
	}
	repair.Reconcile = incomplete || b.count[index] != len(seen)
	return repair, nil
}

// A primary name and an altname can both classify one VLAN into the
// same VRF. Keep the former port while any of those ACs survive.
type formerPorts map[bpf.IngressACKey][]runtimeACKey

// When a name moves, program its new port without stripping the VLAN
// from a still-attached port. A direct claim wins. Recheck only former
// ports and ACs that moved, outside mu because the check reads the link.
func (m *Manager) keepAttachedPorts(res *resolvedACs, previous formerPorts, target *deviceTarget) {
	check := m.portChecker()
	// Leave unrelated detached renames for their own attach to check.
	if target != nil {
		check = m.ifindexExists
	}
	if check == nil {
		clear(res.former)
		return
	}
	// Only record which prior ports to keep. mergeFormerLocked will add
	// their current AC names to the ones that moved on this reconcile.
	for port := range previous {
		if _, moved := res.former[port]; !moved {
			res.former[port] = nil
		}
	}
	for port, keys := range res.former {
		// A failed RPC may have overwritten the map before rollback.
		if len(keys) == 0 {
			keys = previous[port]
		}
		i := slices.IndexFunc(keys, func(key runtimeACKey) bool {
			_, exists := res.programmed[key]
			return exists
		})
		if res.newClaims[port] || i < 0 {
			delete(res.former, port)
			continue
		}
		key := keys[i]
		id, mapped := m.IDForName(key.vrf)
		owner, claimed := res.mapping[port]
		if !mapped || claimed && owner != id {
			delete(res.former, port)
			continue
		}
		m.markRemovalCandidate(port.Ifindex)
		if held, err := check(port.Ifindex); !held && err == nil {
			delete(res.former, port)
			continue
		}
		res.mapping[port] = id
		if _, known := previous[port]; !known {
			m.logger.Warn("AC name reused, keeping both ports in the VRF",
				zap.String("interface", key.ac.Interface), zap.Uint32("ifindex", port.Ifindex), zap.String("vrf", key.vrf))
		}
	}
}
