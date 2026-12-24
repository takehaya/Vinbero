package bpf

import "fmt"

// RedirectTCMaxIfindex bounds the ifindexes redirect_tc_dev_map holds
// (REDIRECT_TC_MAX_IFINDEX, src/core/xdp_redirect.h).
const RedirectTCMaxIfindex = 1 << 20

// RedirectTCWords is the number of 64-bit words of redirect_tc_dev_map.
const RedirectTCWords = RedirectTCMaxIfindex / 64

// SetRedirectTCWord writes word of redirect_tc_dev_map: bit i set names
// ifindex word*64+i as a device that takes no redirect from native XDP, so
// vinbero_main hands a redirect to it to vinbero_tc_ingress.
func (m *MapOperations) SetRedirectTCWord(word uint32, bits uint64) error {
	if err := m.objs.RedirectTcDevMap.Put(&word, &bits); err != nil {
		return fmt.Errorf("failed to put redirect_tc_dev_map[%d]: %w", word, err)
	}
	return nil
}
