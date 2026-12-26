package bpf

import (
	"unsafe"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
)

// B6CSIDFlag distinguishes compressed entries in slot 11 without an aux
// lookup, including when rebuilding the locator index from pinned SIDs.
const B6CSIDFlag uint8 = 0x80

// B6CSID follows the 208-byte policy in sid_aux_entry.b6_csid. Old
// NewSidAuxB6Policy entries have zeroes here and still run classic B6.
type B6CSID struct {
	Kind, BlockBytes, CSIDBytes uint8
}

const (
	B6Next    = 1
	B6Replace = 2
)

func SidAuxB6CSID(entry *SidAuxEntry) *B6CSID {
	return (*B6CSID)(unsafe.Add(unsafe.Pointer(entry), unsafe.Sizeof(HeadendEntry{})))
}

func (entry SidFunctionEntry) claimsCSID() bool {
	if entry.Action == uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_B6_ENCAPS) {
		return entry.Flavor&B6CSIDFlag != 0
	}
	return SidActionClaimsCSID(entry.Action)
}
