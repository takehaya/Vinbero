package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"connectrpc.com/connect"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
	"go.uber.org/zap"
)

// encodePluginAuxPayload normalizes a PluginAux payload to its on-wire byte
// form. Exactly one of rawIn / jsonIn must be non-empty; json is encoded via
// the plugin's BTF-declared <program>_aux struct.
func (s *PluginServer) encodePluginAuxPayload(mapType string, slot uint32, rawIn []byte, jsonIn string) ([]byte, error) {
	if len(rawIn) > 0 && jsonIn != "" {
		return nil, fmt.Errorf("raw and json payloads are mutually exclusive")
	}
	if len(rawIn) == 0 && jsonIn == "" {
		return nil, fmt.Errorf("either raw or json payload must be provided")
	}
	if len(rawIn) > 0 {
		if len(rawIn) > bpf.SidAuxPluginRawMax {
			return nil, fmt.Errorf("raw length %d exceeds SidAuxPluginRawMax (%d)",
				len(rawIn), bpf.SidAuxPluginRawMax)
		}
		return rawIn, nil
	}
	auxType := s.AuxType(mapType, slot)
	if auxType == nil {
		return nil, fmt.Errorf("plugin at %s/%d has no <program>_aux BTF type; use raw payload",
			mapType, slot)
	}
	dec := json.NewDecoder(bytes.NewReader([]byte(jsonIn)))
	dec.UseNumber()
	var payload map[string]any
	if err := dec.Decode(&payload); err != nil {
		return nil, fmt.Errorf("payload is not a valid JSON object: %w", err)
	}
	return EncodePluginAux(auxType, payload)
}

// ownerFor validates the (map_type, slot) pair and, if non-zero, the aux
// index, then returns the owner tag used by every PluginAux op on that slot.
// requireIdx=false is used by Alloc where no index exists yet.
func ownerFor(mapType string, slot, idx uint32, requireIdx bool) (string, error) {
	if err := bpf.ValidatePluginSlot(mapType, slot); err != nil {
		return "", err
	}
	if requireIdx && idx == 0 {
		return "", fmt.Errorf("index 0 is the no-aux sentinel")
	}
	return bpf.AuxOwnerPluginTag(mapType, slot), nil
}

// toRPCError maps a MapOperations error to a connect code. Owner-mismatch
// surfaces as PermissionDenied so clients can distinguish it from transport
// or verification failures; payload-too-large is the caller's mistake and
// surfaces as InvalidArgument; an index a SID still refers to surfaces as
// FailedPrecondition; everything else is Internal.
func toRPCError(err error) error {
	switch {
	case errors.Is(err, bpf.ErrOwnerMismatch):
		return connect.NewError(connect.CodePermissionDenied, err)
	case errors.Is(err, bpf.ErrAuxPayloadTooLarge):
		return connect.NewError(connect.CodeInvalidArgument, err)
	case errors.Is(err, bpf.ErrAuxInUse):
		return connect.NewError(connect.CodeFailedPrecondition, err)
	default:
		return connect.NewError(connect.CodeInternal, err)
	}
}

// PluginAuxAlloc reserves a fresh aux index for (map_type, slot), writes
// the caller's payload, and returns the index.
func (s *PluginServer) PluginAuxAlloc(
	ctx context.Context,
	req *connect.Request[v1.PluginAuxAllocRequest],
) (*connect.Response[v1.PluginAuxAllocResponse], error) {
	msg := req.Msg
	owner, err := ownerFor(msg.MapType, msg.Slot, 0, false)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	raw, err := s.encodePluginAuxPayload(msg.MapType, msg.Slot, msg.GetRaw(), msg.GetJson())
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	// A purge between the two steps would free the index, and another
	// allocation could get it before this one writes its payload.
	s.slotMu.Lock()
	defer s.slotMu.Unlock()
	idx, err := s.mapOps.AllocPluginAux(owner)
	if err != nil {
		return nil, connect.NewError(connect.CodeResourceExhausted, err)
	}
	if err := s.mapOps.PutPluginAux(idx, raw, owner); err != nil {
		// Roll back the alloc so a Put failure doesn't leak the index.
		// Besides a map error, FreePluginAux refuses when a SID was bound
		// to idx in the meantime (SidFunctionCreate does not take
		// slotMu): the index then stays the slot's, to be freed once
		// that SID is deleted. Log the failure so the kept index stays
		// observable.
		if freeErr := s.mapOps.FreePluginAux(idx, owner); freeErr != nil {
			s.logger.Warn("PluginAuxAlloc rollback failed",
				zap.Uint32("index", idx),
				zap.String("owner", owner),
				zap.Error(freeErr),
			)
		}
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	return connect.NewResponse(&v1.PluginAuxAllocResponse{Index: idx}), nil
}

// PluginAuxUpdate overwrites the payload at an existing aux index that
// the caller's (map_type, slot) already owns.
func (s *PluginServer) PluginAuxUpdate(
	ctx context.Context,
	req *connect.Request[v1.PluginAuxUpdateRequest],
) (*connect.Response[v1.PluginAuxUpdateResponse], error) {
	msg := req.Msg
	owner, err := ownerFor(msg.MapType, msg.Slot, msg.Index, true)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	raw, err := s.encodePluginAuxPayload(msg.MapType, msg.Slot, msg.GetRaw(), msg.GetJson())
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	if err := s.mapOps.PutPluginAux(msg.Index, raw, owner); err != nil {
		return nil, toRPCError(err)
	}
	return connect.NewResponse(&v1.PluginAuxUpdateResponse{}), nil
}

// PluginAuxGet returns the on-wire bytes stored at an aux index along
// with its owner tag so the caller can detect cross-tenant binds early.
func (s *PluginServer) PluginAuxGet(
	ctx context.Context,
	req *connect.Request[v1.PluginAuxGetRequest],
) (*connect.Response[v1.PluginAuxGetResponse], error) {
	msg := req.Msg
	owner, err := ownerFor(msg.MapType, msg.Slot, msg.Index, true)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	raw, err := s.mapOps.GetPluginAux(msg.Index, owner)
	if err != nil {
		return nil, toRPCError(err)
	}
	return connect.NewResponse(&v1.PluginAuxGetResponse{
		Raw:        raw,
		Owner:      owner,
		HasAuxType: s.AuxType(msg.MapType, msg.Slot) != nil,
	}), nil
}

// PluginAuxFree zeroes the entry at idx and releases the index back to
// the allocator. Cross-tenant frees surface as PermissionDenied, and an
// index a SID still refers to as FailedPrecondition: delete the SID first.
func (s *PluginServer) PluginAuxFree(
	ctx context.Context,
	req *connect.Request[v1.PluginAuxFreeRequest],
) (*connect.Response[v1.PluginAuxFreeResponse], error) {
	msg := req.Msg
	owner, err := ownerFor(msg.MapType, msg.Slot, msg.Index, true)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	if err := s.mapOps.FreePluginAux(msg.Index, owner); err != nil {
		return nil, toRPCError(err)
	}
	return connect.NewResponse(&v1.PluginAuxFreeResponse{}), nil
}

// PluginAuxPurge releases every aux index owned by (map_type, slot) that
// no SID refers to. The typical operator flow is PluginUnregister ->
// PluginAuxList (to confirm what leaks) -> PluginAuxPurge. It is separate
// from PluginUnregister so that the operator decides what happens to the
// unregistered plugin's aux: until a purge, a plugin registered again on
// the slot inherits it.
// An index a SID still refers to is kept and reported in in_use_indices;
// purge again once those SIDs are deleted. A kept index stays the slot's,
// so a plugin registered again on that slot inherits it, and the SIDs that
// dispatch to that slot run the new plugin with it.
func (s *PluginServer) PluginAuxPurge(
	ctx context.Context,
	req *connect.Request[v1.PluginAuxPurgeRequest],
) (*connect.Response[v1.PluginAuxPurgeResponse], error) {
	msg := req.Msg
	if err := bpf.ValidatePluginSlot(msg.MapType, msg.Slot); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	// Refuse to purge under a live registration. The documented flow is
	// PluginUnregister -> PluginAuxList -> PluginAuxPurge; running purge
	// against an active slot would nuke the running plugin's working
	// state with no audit trail.
	//
	// slotMu is held from the check through FreeAllByOwner. A register puts
	// the program into its slot before it adds it to the registry, so s.mu
	// alone would let a purge run in between and zero the aux of a plugin
	// that is already in its slot. Purge is not a hot-path RPC: it may wait
	// for a register, and a register for it.
	s.slotMu.Lock()
	defer s.slotMu.Unlock()
	s.mu.RLock()
	_, live := s.registry[pluginSlotKey{MapType: msg.MapType, Slot: msg.Slot}]
	s.mu.RUnlock()
	if live {
		return nil, connect.NewError(
			connect.CodeFailedPrecondition,
			fmt.Errorf("plugin slot %s/%d is still registered; "+
				"PluginUnregister it before calling PluginAuxPurge",
				msg.MapType, msg.Slot),
		)
	}
	ownerTag := bpf.AuxOwnerPluginTag(msg.MapType, msg.Slot)
	n, inUse, err := s.mapOps.FreeAllByOwner(ownerTag)
	if err != nil {
		// The error carries no response: name the kept indices here, so that
		// they can be told apart from those whose cleanup failed.
		kept := ""
		if len(inUse) > 0 {
			kept = fmt.Sprintf("; kept %v as SIDs refer to them", inUse)
		}
		return nil, connect.NewError(connect.CodeInternal,
			fmt.Errorf("purged %d aux indices of %s/%d, not all%s: %w", n, msg.MapType, msg.Slot, kept, err))
	}
	return connect.NewResponse(&v1.PluginAuxPurgeResponse{PurgedCount: uint32(n), InUseIndices: inUse}), nil
}

// PluginAuxList enumerates live aux indices for an operator-friendly
// view. Empty filter returns everything (builtin + plugin); a populated
// map_type narrows to plugin-owned indices for that map type, and
// match_slot narrows further to one slot. The owner string carries the
// version-stamped persisted form so external diff tools see a stable
// representation independent of in-memory canonicalization, or
// bpf.AuxOwnerReserved, which is never persisted.
func (s *PluginServer) PluginAuxList(
	ctx context.Context,
	req *connect.Request[v1.PluginAuxListRequest],
) (*connect.Response[v1.PluginAuxListResponse], error) {
	msg := req.Msg
	if msg.MapType != "" {
		// When a filter is applied we still want to validate the (map_type,
		// slot) pair so a typo surfaces as InvalidArgument rather than
		// "always empty result". match_slot=false skips the slot range
		// check because the slot is irrelevant to the filter.
		if msg.MatchSlot {
			if err := bpf.ValidatePluginSlot(msg.MapType, msg.Slot); err != nil {
				return nil, connect.NewError(connect.CodeInvalidArgument, err)
			}
		} else if _, _, err := bpf.PluginSlotRange(msg.MapType); err != nil {
			return nil, connect.NewError(connect.CodeInvalidArgument, err)
		}
	}
	infos := s.mapOps.ListAuxByOwner(msg.MapType, msg.Slot, msg.MatchSlot)
	resp := &v1.PluginAuxListResponse{Entries: make([]*v1.AuxIndexInfo, 0, len(infos))}
	for _, info := range infos {
		resp.Entries = append(resp.Entries, &v1.AuxIndexInfo{
			Index: info.Index,
			Owner: info.Owner,
		})
	}
	return connect.NewResponse(resp), nil
}
