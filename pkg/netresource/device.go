package netresource

import (
	"fmt"
	"slices"
)

// AddDevice records a runtime-attached device, or updates the mode of a
// recorded one, and persists the state. The attach itself is the caller's.
func (m *ResourceManager) AddDevice(name, mode string) error {
	return m.AddDeviceLater(name, mode)()
}

// AddDeviceLater is AddDevice for a caller that lets go of its own locks
// before it waits: it records the device and returns the wait for the write.
func (m *ResourceManager) AddDeviceLater(name, mode string) func() error {
	m.mu.Lock()
	i := slices.IndexFunc(m.state.Devices, func(d ManagedDevice) bool { return d.Name == name })
	if i >= 0 {
		m.state.Devices[i].Mode = mode
	} else {
		m.state.Devices = append(m.state.Devices, ManagedDevice{Name: name, Mode: mode})
	}
	g := m.stageLocked()
	m.mu.Unlock()
	return m.waitFor(g, "recording device "+name)
}

// RemoveDevices drops the named devices from the state and persists it once.
// Names that are not recorded are ignored, and nothing is written when none
// was.
func (m *ResourceManager) RemoveDevices(names ...string) error {
	g, dropped := m.dropDevices(names)
	if !dropped {
		return nil
	}
	return m.waitFor(g, fmt.Sprintf("removing devices %v", names))()
}

// RemoveDevicesLater is RemoveDevices for a caller that lets go of its own
// locks before it waits. When none of the names was recorded it returns the
// wait for the changes made so far (Synced): the caller still reports a
// state that is on disk.
func (m *ResourceManager) RemoveDevicesLater(names ...string) func() error {
	g, dropped := m.dropDevices(names)
	if !dropped {
		return m.Synced()
	}
	return m.waitFor(g, fmt.Sprintf("removing devices %v", names))
}

// dropDevices drops the named devices from the state and reports whether
// any was recorded, with the change's number.
func (m *ResourceManager) dropDevices(names []string) (g uint64, dropped bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	before := len(m.state.Devices)
	m.state.Devices = slices.DeleteFunc(m.state.Devices, func(d ManagedDevice) bool {
		return slices.Contains(names, d.Name)
	})
	if len(m.state.Devices) == before {
		return 0, false
	}
	return m.stageLocked(), true
}

// RenameDevicesLater gives recorded devices the new names of their
// interfaces (old name to new), all in one change, so two interfaces that
// swapped names keep their records. A record already under a new name and
// not renamed itself is dropped: its interface no longer has that name.
// It returns the wait for the write, or for the changes made so far
// (Synced) when no record changed.
func (m *ResourceManager) RenameDevicesLater(renames map[string]string) func() error {
	m.mu.Lock()
	taken := make(map[string]bool, len(renames))
	for _, to := range renames {
		taken[to] = true
	}
	changed := false
	devices := make([]ManagedDevice, 0, len(m.state.Devices))
	for _, d := range m.state.Devices {
		to, renamed := renames[d.Name]
		switch {
		case renamed:
			d.Name = to
		case taken[d.Name]:
			changed = true
			continue
		}
		changed = changed || renamed
		devices = append(devices, d)
	}
	if !changed {
		m.mu.Unlock()
		return m.Synced()
	}
	m.state.Devices = devices
	g := m.stageLocked()
	m.mu.Unlock()
	return m.waitFor(g, fmt.Sprintf("renaming devices %v", renames))
}

// ListDevices returns a copy of the recorded runtime devices.
func (m *ResourceManager) ListDevices() []ManagedDevice {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return slices.Clone(m.state.Devices)
}

// Save writes the state file as it is in memory. A caller whose earlier
// write failed uses it to retry: the in-memory state already holds the
// change.
func (m *ResourceManager) Save() error {
	if err := m.persist(); err != nil {
		return fmt.Errorf("persist state: %w", err)
	}
	return nil
}
