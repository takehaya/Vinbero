package config

import "fmt"

// SharedMember is an interface that the members lists of two or more devices
// in vrfs.entries name. A port has one master, so only the last one keeps it.
type SharedMember struct {
	Interface string
	// Lists are the members lists that name the interface, in the order the
	// start applies them.
	Lists []string
}

// SharedMembers returns the interfaces that members lists of different
// devices name, a VRF's (members) or a bridge's (bridge.members), in the order
// of the config. An interface named twice for the same device is not one.
func (c VRFsConfig) SharedMembers() []SharedMember {
	type seen struct {
		lists   []string
		devices map[string]bool
	}
	byInterface := map[string]*seen{}
	var order []string
	add := func(device, list string, members []string) {
		for _, name := range members {
			s := byInterface[name]
			if s == nil {
				s = &seen{devices: map[string]bool{}}
				byInterface[name] = s
				order = append(order, name)
			}
			if n := len(s.lists); n == 0 || s.lists[n-1] != list {
				s.lists = append(s.lists, list)
			}
			s.devices[device] = true
		}
	}
	// The order of loadVRFEntry in cmd/vinberod: an entry's VRF device first,
	// then its bridge.
	for i, e := range c.Entries {
		add("vrf "+e.Name, fmt.Sprintf("vrfs.entries[%d].members (%s)", i, e.Name), e.Members)
		if e.Bridge != nil {
			add("bridge "+e.Bridge.Name, fmt.Sprintf("vrfs.entries[%d].bridge.members (%s)", i, e.Bridge.Name), e.Bridge.Members)
		}
	}
	var out []SharedMember
	for _, name := range order {
		if s := byInterface[name]; len(s.devices) > 1 {
			out = append(out, SharedMember{Interface: name, Lists: s.lists})
		}
	}
	return out
}
