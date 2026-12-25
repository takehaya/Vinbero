package bpf

import "fmt"

// SetTCBumCopyDevice names the device every tc-mode BUM copy is cloned
// into (tc_bum_copy_dev_map, src/l2vpn/tc_bum.h): a device with
// vinbero_tc_ingress on its tc ingress and no XDP program, so a copy
// reaches the encapsulation without passing vinbero_main again. 0 clones
// each copy back into its source AC, which generic XDP then runs on again.
func (m *MapOperations) SetTCBumCopyDevice(ifindex uint32) error {
	var key uint32
	if err := m.objs.TcBumCopyDevMap.Put(&key, &ifindex); err != nil {
		return fmt.Errorf("failed to put tc_bum_copy_dev_map: %w", err)
	}
	return nil
}
