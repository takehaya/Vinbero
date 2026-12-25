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

// SetRedirectNativeIngress sets or clears ifindex in redirect_native_in_map,
// the ports vinbero_main runs on in native XDP: only a redirect from one of
// them is handed to tc. The caller serializes the calls (a read, then a
// write of the word). An ifindex beyond the map is not kept, an error when
// it is set: redirects from that port go through XDP.
func (m *MapOperations) SetRedirectNativeIngress(ifindex int, native bool) error {
	if ifindex <= 0 || ifindex >= RedirectTCMaxIfindex {
		if native {
			return fmt.Errorf("ifindex %d is beyond the %d ifindexes redirect_native_in_map keeps", ifindex, RedirectTCMaxIfindex)
		}
		return nil
	}
	word := uint32(ifindex / 64)
	var bits uint64
	if err := m.objs.RedirectNativeInMap.Lookup(&word, &bits); err != nil {
		return fmt.Errorf("failed to read redirect_native_in_map[%d]: %w", word, err)
	}
	bit := uint64(1) << (ifindex % 64)
	if native {
		bits |= bit
	} else {
		bits &^= bit
	}
	if err := m.objs.RedirectNativeInMap.Put(&word, &bits); err != nil {
		return fmt.Errorf("failed to put redirect_native_in_map[%d]: %w", word, err)
	}
	return nil
}
