package server

import (
	"fmt"
	"net/netip"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
)

const (
	b6Next    = v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_B6_ENCAPS_NEXT
	b6Replace = v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_B6_ENCAPS_REPLACE
)

func isB6CSID(action v1.Srv6LocalAction) bool {
	return action == b6Next || action == b6Replace
}

func validateB6CSIDFields(sf *v1.SidFunction) error {
	switch {
	case sf.VrfName != "":
		return fmt.Errorf("vrf_name is not supported for %s", sf.Action)
	case sf.Nexthop != "":
		return fmt.Errorf("nexthop is not supported for %s", sf.Action)
	case sf.Oif != 0:
		return fmt.Errorf("oif is not supported for %s", sf.Action)
	case sf.Flavor != v1.Srv6LocalFlavor_SRV6_LOCAL_FLAVOR_UNSPECIFIED && sf.Flavor != v1.Srv6LocalFlavor_SRV6_LOCAL_FLAVOR_NONE:
		return fmt.Errorf("flavor must be NONE or omitted for %s", sf.Action)
	}
	return nil
}

func bindingCSID(sf *v1.SidFunction) (bpf.B6CSID, error) {
	if sf.Action == b6Next {
		format, err := resolveUsidGeometry(sf)
		if err != nil {
			return bpf.B6CSID{}, fmt.Errorf("usid_block_len and csid_len: %w", err)
		}
		if err := validateUsidTriggerPrefix(sf.Action, sf.TriggerPrefix, format); err != nil {
			return bpf.B6CSID{}, fmt.Errorf("trigger_prefix: %w", err)
		}
		return bpf.B6CSID{Kind: bpf.B6Next, BlockBytes: format.BlockLenBytes(), CSIDBytes: format.CSIDLenBytes()}, nil
	}
	block, length, err := resolveReplaceGeometry(sf)
	if err != nil {
		return bpf.B6CSID{}, err
	}
	// Bound the lengths before their sum or conversion to bytes.
	if block > 120-length {
		return bpf.B6CSID{}, fmt.Errorf("usid_block_len %d leaves no room for csid_len %d and the index", block, length)
	}
	if p, err := netip.ParsePrefix(sf.TriggerPrefix); err != nil || !p.Addr().Is6() || p.Addr().Is4In6() {
		return bpf.B6CSID{}, fmt.Errorf("trigger_prefix must be an IPv6 prefix, got %q", sf.TriggerPrefix)
	}
	if err := validateReplaceTriggerPrefix(sf.TriggerPrefix, block, length); err != nil {
		return bpf.B6CSID{}, fmt.Errorf("trigger_prefix: %w", err)
	}
	return bpf.B6CSID{Kind: bpf.B6Replace, BlockBytes: uint8(block / 8), CSIDBytes: uint8(length / 8)}, nil
}

func (s *SidFunctionServer) buildB6CSIDAux(sf *v1.SidFunction, entry *bpf.SidFunctionEntry) (*bpf.SidAuxEntry, error) {
	shape, err := bindingCSID(sf)
	if err != nil {
		return nil, err
	}
	base := v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_B6_ENCAPS
	aux, err := s.buildB6Aux(cloneSidFunctionWithAction(sf, base))
	if err != nil {
		return nil, err
	}
	*bpf.SidAuxB6CSID(aux) = shape
	entry.Action = uint8(base)
	entry.Flavor |= bpf.B6CSIDFlag
	return aux, nil
}

func reportB6CSID(sf *v1.SidFunction, aux *bpf.SidAuxEntry) {
	if sf.Action != v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_B6_ENCAPS {
		return
	}
	shape := bpf.SidAuxB6CSID(aux)
	switch shape.Kind {
	case bpf.B6Next:
		sf.Action = b6Next
	case bpf.B6Replace:
		sf.Action = b6Replace
	default:
		return
	}
	sf.Flavor &^= v1.Srv6LocalFlavor(bpf.B6CSIDFlag)
	block, length := uint32(shape.BlockBytes)*8, uint32(shape.CSIDBytes)*8
	sf.UsidBlockLen, sf.CsidLen = &block, &length
}
