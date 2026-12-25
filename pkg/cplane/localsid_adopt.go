package cplane

import (
	"fmt"
	"net/netip"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
)

// pinnedAuxReader is the read surface adoptPinned needs beyond
// SIDFunctionOps: the aux entry a dispatch entry points at, and who
// allocated it. *bpf.MapOperations satisfies it. Without it nothing is
// adopted, and a redeclaration after a restart removes and reinstalls the
// entry as it always has.
type pinnedAuxReader interface {
	GetSidAux(index uint32) (*bpf.SidAuxEntry, error)
	AuxIndexOwner(index uint32) string
}

// sameDeclaration reports whether a record carries exactly what want
// declares, whether or not its install has been confirmed in this run.
func (a AllocatedSID) sameDeclaration(want LocalSID) bool {
	unconfirmed := a
	unconfirmed.stranded = false
	return unconfirmed.matches(want)
}

// adoptPinned keeps the dispatch entry an earlier run installed for got,
// when a redeclaration after a restart asks for exactly what is pinned.
//
// The entry is not removed and reinstalled: the pinned sid_function_map is
// shared with the earlier run's programs, which keep forwarding until this
// process takes the links over, and a remove-then-install would leave the
// SID without a dispatch entry in between. Instead the pinned state is read
// and compared with what install would write -- the same owner, the exact
// prefix, the slot with no flavor, an aux entry this host allocated holding
// the declared bytes (or no aux at all) -- and only the decap-VRF grant is
// written, because the grant map is not pinned and this process's programs
// start without it.
//
// ok is false when the record was not loaded from the inventory, the
// declaration or the address differs from the record, or the pinned state
// differs from what installing the declaration would write; the caller then
// removes and reinstalls. A failed read or grant is returned as an error
// with nothing removed, so the declaration is retried and the pinned entry
// keeps forwarding meanwhile.
func (l *LocalSIDSet) adoptPinned(owner bpf.OwnerTag, got AllocatedSID, want LocalSID,
	sid netip.Addr, prefixLen uint8, st bgp.SIDStructure) (AllocatedSID, bool, error) {
	reader, readable := l.sids.(pinnedAuxReader)
	if !readable || !got.fromInventory || got.SID != sid || got.prefixLen != prefixLen || !got.sameDeclaration(want) {
		return AllocatedSID{}, false, nil
	}
	auxIndex, ok, err := l.pinnedAsDeclared(reader, owner, got.dispatchPrefix(), want, got.generation)
	if err != nil {
		return AllocatedSID{}, false, fmt.Errorf("local sid %q: read the entry an earlier run installed: %w", want.Name, err)
	}
	if !ok {
		l.logger.Info("no pinned dispatch entry matches a local SID redeclared after a restart; installing it again",
			zap.String("owner", string(owner)), zap.String("name", want.Name), zap.String("sid", sid.String()))
		return AllocatedSID{}, false, nil
	}
	if err := l.grantAdopted(want, auxIndex); err != nil {
		return AllocatedSID{}, false, err
	}
	adopted := got
	adopted.Structure = st
	adopted.auxIndex = auxIndex
	adopted.stranded, adopted.recoverOwnerless, adopted.fromInventory, adopted.awaitingRedeclare = false, false, false, false
	if err := l.setInstalled(owner, adopted); err != nil {
		return AllocatedSID{}, false, err
	}
	l.logger.Info("kept the dispatch entry an earlier run installed for a local SID",
		zap.String("owner", string(owner)), zap.String("name", want.Name), zap.String("sid", sid.String()))
	_ = l.changed(adopted.decapVRF, nil)
	return adopted, true, nil
}

// pinnedAsDeclared reports whether prefix holds, under owner, exactly the
// dispatch entry and aux entry install would write for want at generation,
// and returns the aux index it carries. The entry's identity row must name
// that install with want's decap VRF as it resolves now (identityKept): a
// VRF deleted and made again under its name is another VRF, and a grant
// would bind the entry to it. An ownerless entry is never adopted: only
// the remove path knows how to recover one.
func (l *LocalSIDSet) pinnedAsDeclared(reader pinnedAuxReader, owner bpf.OwnerTag, prefix string, want LocalSID, generation uint32) (uint32, bool, error) {
	actual, owned, err := l.sids.GetSidFunctionOwner(prefix)
	if err != nil {
		return 0, false, err
	}
	if !owned || actual != owner {
		return 0, false, nil
	}
	entry, exists, err := l.exactSIDEntry(prefix)
	if err != nil {
		return 0, false, err
	}
	if !exists || entry == nil {
		return 0, false, nil
	}
	plain := *entry
	plain.AuxIndex = 0
	if plain != (bpf.SidFunctionEntry{Action: uint8(want.Slot)}) {
		return 0, false, nil
	}
	if kept, err := l.identityKept(owner, prefix, want, generation); err != nil || !kept {
		return 0, false, err
	}
	auxIndex := uint32(entry.AuxIndex)
	if len(want.AuxRaw) == 0 && want.DecapVRF == "" {
		return 0, auxIndex == 0, nil
	}
	if auxIndex == 0 || reader.AuxIndexOwner(auxIndex) != bpf.AuxOwnerBuiltin {
		return 0, false, nil
	}
	aux, err := reader.GetSidAux(auxIndex)
	if err != nil {
		return 0, false, err
	}
	return auxIndex, bpf.SidAuxPluginRawEqual(aux, want.AuxRaw), nil
}

// grantAdopted writes the decap-VRF grant of an adopted DecapVRF SID into
// this process's grant map, under the same lease and with the same VRF
// resolution as install.
func (l *LocalSIDSet) grantAdopted(want LocalSID, auxIndex uint32) error {
	if want.DecapVRF == "" {
		return nil
	}
	if l.grantLease != nil {
		l.grantLease.Lock()
		defer l.grantLease.Unlock()
	}
	ifindex, err := l.decapIfindex(want)
	if err != nil {
		return err
	}
	if err := l.grants.PutEndtVRFGrant(auxIndex, ifindex); err != nil {
		return fmt.Errorf("local sid %q: grant decap VRF %q: %w", want.Name, want.DecapVRF, err)
	}
	return nil
}
