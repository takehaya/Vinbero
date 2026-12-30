package config

import "fmt"

// SharedMember is one interface listed for more than one device.
// Names includes any alternative names used for that port in the config.
type SharedMember struct {
	Names []string
	Lists []string
}

// SharedMembers reports conflicting VRF and bridge member lists in startup
// order. Resolve each name once, comparing names alone if lookup fails.
// Loading the device still handles missing members as usual.
func (c VRFsConfig) SharedMembers(resolve func(string) (uint32, error)) []SharedMember {
	type port struct {
		SharedMember
		devices map[string]bool
	}
	byName := make(map[string]*port)
	byIndex := make(map[uint32]*port)
	var order []*port
	lookup := func(name string) *port {
		if p := byName[name]; p != nil {
			return p
		}
		index, err := resolve(name)
		p := byIndex[index]
		if err != nil || p == nil {
			p = &port{devices: make(map[string]bool)}
			order = append(order, p)
			if err == nil {
				byIndex[index] = p
			}
		}
		p.Names = append(p.Names, name)
		byName[name] = p
		return p
	}
	add := func(device, list string, members []string) {
		for _, name := range members {
			p := lookup(name)
			if n := len(p.Lists); n == 0 || p.Lists[n-1] != list {
				p.Lists = append(p.Lists, list)
			}
			p.devices[device] = true
		}
	}
	// loadVRFEntry applies each entry's VRF device before its bridge.
	for i, e := range c.Entries {
		add("vrf "+e.Name, fmt.Sprintf("vrfs.entries[%d].members (%s)", i, e.Name), e.Members)
		if e.Bridge != nil {
			add("bridge "+e.Bridge.Name, fmt.Sprintf("vrfs.entries[%d].bridge.members (%s)", i, e.Bridge.Name), e.Bridge.Members)
		}
	}
	var out []SharedMember
	for _, p := range order {
		if len(p.devices) > 1 {
			out = append(out, p.SharedMember)
		}
	}
	return out
}
