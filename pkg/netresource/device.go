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
	m.mu.Unlock()
	wait := m.persistLater()
	return func() error {
		if err := wait(); err != nil {
			return fmt.Errorf("persist state after recording device %s: %w", name, err)
		}
		return nil
	}
}

// RemoveDevices drops the named devices from the state and persists it once.
// Names that are not recorded are ignored, and nothing is written when none
// was.
func (m *ResourceManager) RemoveDevices(names ...string) error {
	if !m.dropDevices(names) {
		return nil
	}
	return m.removedDevicesWait(names, m.persistLater())()
}

// RemoveDevicesLater is RemoveDevices for a caller that lets go of its own
// locks before it waits. When none of the names was recorded it returns the
// wait for the changes made so far (Synced): the caller still reports a
// state that is on disk.
func (m *ResourceManager) RemoveDevicesLater(names ...string) func() error {
	if !m.dropDevices(names) {
		return m.Synced()
	}
	return m.removedDevicesWait(names, m.persistLater())
}

// dropDevices drops the named devices from the state and reports whether
// any was recorded.
func (m *ResourceManager) dropDevices(names []string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	before := len(m.state.Devices)
	m.state.Devices = slices.DeleteFunc(m.state.Devices, func(d ManagedDevice) bool {
		return slices.Contains(names, d.Name)
	})
	return len(m.state.Devices) != before
}

func (m *ResourceManager) removedDevicesWait(names []string, wait func() error) func() error {
	return func() error {
		if err := wait(); err != nil {
			return fmt.Errorf("persist state after removing devices %v: %w", names, err)
		}
		return nil
	}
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
