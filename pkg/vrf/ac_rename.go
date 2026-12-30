package vrf

import (
	"maps"

	"go.uber.org/zap"
)

// InterfaceRename is the name an interface, ifindex, has now.
type InterfaceRename struct {
	Name    string
	Ifindex uint32
}

// acMove is a runtime AC of vrf that takes its interface's new name.
type acMove struct {
	vrf      string
	from, to AC
}

// RenameRuntimeACsLater gives the runtime ACs the new names of their
// interfaces (old name to the new name and the ifindex, all at once, so two
// that swap names keep their VRFs), when vinberod followed the rename of an
// attached device. Only an AC on that ifindex is renamed: one that a
// reconcile has put on a new interface of the old name stays with it. The
// state file then names the interface as the device record does, so the
// next start finds the AC's port in its VRF. An AC of the config keeps the
// config's name. An AC is not renamed when another AC already has the new
// name on its VLAN: the reconcile gives the port to that AC, and the next
// start no longer finds this one's interface. It returns the wait for the
// state, recorded before it returns: a caller that records its own change
// after it (the device's new name) never has that on disk without this.
func (m *Manager) RenameRuntimeACsLater(renames map[string]InterfaceRename) func() error {
	if len(renames) == 0 {
		return func() error { return nil }
	}
	m.mu.Lock()
	moves := m.acMovesLocked(renames)
	m.moveACsLocked(moves)
	if len(moves) > 0 {
		m.bindings = nil
		m.dirty = true
	}
	m.mu.Unlock()
	if len(moves) == 0 {
		return func() error { return nil }
	}
	return m.SaveLater()
}

// acMovesLocked returns the renames of the runtime ACs named in renames
// that no other AC is in the way of, and warns about the others. An AC in
// the way may itself be renamed away; one that stays makes the AC that
// would take its name stay too, so the check repeats until nothing more is
// dropped. The walk covers every AC, once per followed rename (an operator's
// action), as a reconcile does. Caller holds m.mu.
func (m *Manager) acMovesLocked(renames map[string]InterfaceRename) []acMove {
	var moves []acMove
	for _, v := range m.byName {
		for _, ac := range v.ACs {
			to, ok := renames[ac.Interface]
			key := runtimeACKey{v.Name, ac}
			_, runtime := m.runtimeACs[key]
			if idx, known := m.programmed[key]; !ok || !runtime || known && idx != to.Ifindex {
				continue
			}
			moves = append(moves, acMove{v.Name, ac, AC{Interface: to.Name, VLAN: ac.VLAN}})
		}
	}
	for {
		staying := map[AC]string{}
		for _, v := range m.byName {
			for _, ac := range v.ACs {
				staying[ac] = v.Name
			}
		}
		targets := map[AC]int{}
		for _, mv := range moves {
			delete(staying, mv.from)
			targets[mv.to]++
		}
		kept := moves[:0]
		for _, mv := range moves {
			if owner, inWay := staying[mv.to]; inWay {
				m.warnNotRenamed(mv, owner)
				continue
			}
			if targets[mv.to] > 1 {
				// Two interfaces cannot have one name: the renames are
				// not one moment's. Neither moves.
				m.warnNotRenamed(mv, "")
				continue
			}
			kept = append(kept, mv)
		}
		if len(kept) == len(moves) {
			return kept
		}
		moves = kept
	}
}

// moveACsLocked renames the ACs with what the Manager keeps about them:
// their runtime and remove_with_interface marks and the ifindex the data
// plane has for them. Each VRF's ACs are renamed at once, so two that swap
// names, or a chain, are each renamed once. Caller holds m.mu.
func (m *Manager) moveACsLocked(moves []acMove) {
	byVRF := map[string]map[AC]AC{}
	for _, mv := range moves {
		if byVRF[mv.vrf] == nil {
			byVRF[mv.vrf] = map[AC]AC{}
		}
		byVRF[mv.vrf][mv.from] = mv.to
	}
	for name, to := range byVRF {
		v := m.byName[name]
		renameEach(v.ACs, to)
		renameEach(v.RemoveWithInterface, to)
	}
	// Former ports follow the AC that still protects them.
	for _, keys := range m.former {
		for i, key := range keys {
			if ac, ok := byVRF[key.vrf][key.ac]; ok {
				keys[i] = runtimeACKey{key.vrf, ac}
			}
		}
	}
	idx := make(map[runtimeACKey]uint32, len(moves))
	m.goneMu.Lock()
	for _, mv := range moves {
		from := runtimeACKey{mv.vrf, mv.from}
		delete(m.runtimeACs, from)
		if i, ok := m.programmed[from]; ok {
			idx[runtimeACKey{mv.vrf, mv.to}] = i
			delete(m.programmed, from)
		}
		delete(m.goneACs, from)
		delete(m.renamedACs, from)
	}
	m.goneMu.Unlock()
	for _, mv := range moves {
		m.runtimeACs[runtimeACKey{mv.vrf, mv.to}] = struct{}{}
		m.logger.Info("AC follows its renamed interface", zap.String("vrf", mv.vrf), zap.String("was", mv.from.Interface),
			zap.String("interface", mv.to.Interface), zap.Uint16("vlan", mv.to.VLAN))
	}
	maps.Copy(m.programmed, idx)
}

// renameEach replaces each AC of acs that to names by its new value.
func renameEach(acs []AC, to map[AC]AC) {
	for i, ac := range acs {
		if n, ok := to[ac]; ok {
			acs[i] = n
		}
	}
}

// warnNotRenamed warns that an AC keeps its old name because an AC of owner
// already has the new one on its VLAN.
func (m *Manager) warnNotRenamed(mv acMove, owner string) {
	if owner == "" {
		m.logger.Warn("AC not renamed with its interface: another AC would take the same name on this VLAN; the next reconcile decides by the names there are",
			zap.String("vrf", mv.vrf), zap.String("interface", mv.from.Interface), zap.String("renamed_to", mv.to.Interface), zap.Uint16("vlan", mv.to.VLAN))
		return
	}
	msg := "AC not renamed with its interface: an AC of another VRF already names the interface so on this VLAN. " +
		"That AC takes the interface's port, and this one keeps its old name"
	if owner == mv.vrf {
		msg = "AC not renamed with its interface: another AC of the VRF already names the interface so on this VLAN. " +
			"The port stays in the VRF through that AC; after the next restart this one is skipped (removed, with remove_with_interface)"
	}
	m.logger.Warn(msg, zap.String("vrf", mv.vrf), zap.String("interface", mv.from.Interface),
		zap.String("renamed_to", mv.to.Interface), zap.Uint16("vlan", mv.to.VLAN), zap.String("named_by_vrf", owner))
}
