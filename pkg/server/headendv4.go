package server

import (
	"context"
	"fmt"

	"connectrpc.com/connect"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/vrf"
	"google.golang.org/protobuf/proto"
)

// Headendv4Server implements the Headendv4ServiceHandler interface
type Headendv4Server struct {
	mapOps *bpf.MapOperations
	vrfs   vrf.Directory
}

// NewHeadendv4Server creates a new Headendv4Server. vrfs resolves the
// vrf_name of a request; nil accepts the global VRF only.
func NewHeadendv4Server(mapOps *bpf.MapOperations, vrfs vrf.Directory) *Headendv4Server {
	return &Headendv4Server{mapOps: mapOps, vrfs: vrfs}
}

// Headendv4Create creates Headend v4 entries
func (s *Headendv4Server) Headendv4Create(
	ctx context.Context,
	req *connect.Request[v1.Headendv4CreateRequest],
) (*connect.Response[v1.Headendv4CreateResponse], error) {
	resp := &v1.Headendv4CreateResponse{
		Created: make([]*v1.Headendv4, 0),
		Errors:  make([]*v1.OperationError, 0),
	}

	for _, headend := range req.Msg.Headendv4S {
		entry, err := s.protoToEntry(headend)
		if err != nil {
			resp.Errors = append(resp.Errors, &v1.OperationError{
				TriggerPrefix: headend.TriggerPrefix,
				Reason:        err.Error(),
			})
			continue
		}

		created, err := s.create(headend, entry)
		if err != nil {
			resp.Errors = append(resp.Errors, &v1.OperationError{
				TriggerPrefix: headend.TriggerPrefix,
				Reason:        err.Error(),
			})
			continue
		}

		resp.Created = append(resp.Created, created)
	}

	return connect.NewResponse(resp), nil
}

// create writes one entry in the VRF it names. The VRF is held against
// the start of its deletion from the name lookup to the write. The entry
// returned carries the VRF's name and id; a request naming no VRF comes
// back as it was sent.
func (s *Headendv4Server) create(headend *v1.Headendv4, entry *bpf.HeadendEntry) (*v1.Headendv4, error) {
	vrfID, err := s.write(headend, entry)
	if err != nil {
		return nil, err
	}
	if headend.VrfName == "" && headend.VrfId == 0 {
		return headend, nil
	}
	out := proto.Clone(headend).(*v1.Headendv4)
	out.VrfName = headendVRFName(s.vrfs, vrfID)
	out.VrfId = vrfID
	return out, nil
}

func (s *Headendv4Server) write(headend *v1.Headendv4, entry *bpf.HeadendEntry) (uint32, error) {
	vrfID, release, err := resolveHeadendVRF(s.vrfs, headend.VrfName, true)
	if err != nil {
		return 0, err
	}
	defer release()
	if err := checkRequestVRFID(headend.VrfId, vrfID, headend.VrfName); err != nil {
		return 0, err
	}
	return vrfID, s.mapOps.CreateHeadendV4In(vrfID, headend.TriggerPrefix, entry, bpf.OwnerRPC)
}

// Headendv4Delete deletes Headend v4 entries of one VRF
func (s *Headendv4Server) Headendv4Delete(
	ctx context.Context,
	req *connect.Request[v1.Headendv4DeleteRequest],
) (*connect.Response[v1.Headendv4DeleteResponse], error) {
	vrfID, _, err := resolveHeadendVRF(s.vrfs, req.Msg.VrfName, false)
	if err != nil {
		return nil, headendVRFError(err)
	}
	resp := &v1.Headendv4DeleteResponse{
		DeletedTriggerPrefixes: make([]string, 0),
		Errors:                 make([]*v1.OperationError, 0),
	}

	for _, prefix := range req.Msg.TriggerPrefixes {
		// A prefix without an entry of its own is reported, not counted as
		// deleted: a broader prefix that covers it stays and still matches.
		existed, err := s.mapOps.DeleteHeadendV4Existed(vrfID, prefix, bpf.OwnerRPC)
		if err == nil && !existed {
			err = fmt.Errorf("%s: no headend v4 entry for %s", v1.ReasonNotFound, prefix)
		}
		if err != nil {
			resp.Errors = append(resp.Errors, &v1.OperationError{
				TriggerPrefix: prefix,
				Reason:        err.Error(),
			})
			continue
		}

		resp.DeletedTriggerPrefixes = append(resp.DeletedTriggerPrefixes, prefix)
	}

	return connect.NewResponse(resp), nil
}

// Headendv4Flush removes the headend v4 entries the RPC wrote, and the
// RPC's owner records left without an entry, in the VRF the request names
// (the global VRF when it names none) or, with all_vrfs, in every VRF.
func (s *Headendv4Server) Headendv4Flush(
	ctx context.Context,
	req *connect.Request[v1.Headendv4FlushRequest],
) (*connect.Response[v1.Headendv4FlushResponse], error) {
	only, err := headendVRFScope(s.vrfs, req.Msg.VrfName, req.Msg.AllVrfs)
	if err != nil {
		return nil, err
	}
	var count uint32
	if only == nil {
		count, err = s.mapOps.FlushHeadendV4AllVRFs(bpf.OwnerRPC)
	} else {
		count, err = s.mapOps.FlushHeadendV4In(*only, bpf.OwnerRPC)
	}
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	return connect.NewResponse(&v1.Headendv4FlushResponse{DeletedCount: count}), nil
}

// Headendv4List lists the Headend v4 entries of the VRF the request names
// (the global VRF when it names none) or, with all_vrfs, of every VRF.
// Each entry carries its VRF.
func (s *Headendv4Server) Headendv4List(
	ctx context.Context,
	req *connect.Request[v1.Headendv4ListRequest],
) (*connect.Response[v1.Headendv4ListResponse], error) {
	only, err := headendVRFScope(s.vrfs, req.Msg.VrfName, req.Msg.AllVrfs)
	if err != nil {
		return nil, err
	}
	entries, err := s.mapOps.ListHeadendV4IDs()
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}

	resp := &v1.Headendv4ListResponse{
		Headendv4S: make([]*v1.Headendv4, 0, len(entries)),
	}

	for id, entry := range entries {
		if only != nil && id.VRF != *only {
			continue
		}
		headend := s.entryToProto(id, entry)
		resp.Headendv4S = append(resp.Headendv4S, headend)
	}

	return connect.NewResponse(resp), nil
}

// Headendv4Get retrieves a specific Headend v4 entry
func (s *Headendv4Server) Headendv4Get(
	ctx context.Context,
	req *connect.Request[v1.Headendv4GetRequest],
) (*connect.Response[v1.Headendv4GetResponse], error) {
	vrfID, _, err := resolveHeadendVRF(s.vrfs, req.Msg.VrfName, false)
	if err != nil {
		return nil, headendVRFError(err)
	}
	// Exactly the prefix asked for: the LPM lookup would answer with an
	// entry of a broader prefix covering it.
	entry, err := s.mapOps.GetHeadendV4Exact(vrfID, req.Msg.TriggerPrefix)
	if err != nil {
		return nil, headendGetError(err)
	}

	resp := &v1.Headendv4GetResponse{
		Headendv4: s.entryToProto(bpf.HeadendID{VRF: vrfID, Prefix: req.Msg.TriggerPrefix}, entry),
	}

	return connect.NewResponse(resp), nil
}

// protoToEntry converts a protobuf Headendv4 to a BPF map entry. The
// mode must have a program in headend_v4_progs (buildL3HeadendEntry).
func (s *Headendv4Server) protoToEntry(headend *v1.Headendv4) (*bpf.HeadendEntry, error) {
	// H.M.GTP4.D writes the 9-byte Args.Mob.Session at args_offset of the
	// last SID, so offset+9 must fit the 16-byte SID: max 7. The BPF drops
	// anything larger, so reject it here for a create-time error instead.
	// Offset 0 would overwrite that SID's locator (requireGtpArgsOffset).
	// No other built-in mode reads args_offset from this entry (the F-TEID
	// H.M.GTP4.D takes it from the session entry), so the other modes take
	// any byte offset within the SID, 0-15. The checks run on the uint32,
	// so a value such as 263 is refused instead of wrapping in the uint8.
	if headend.Mode == v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_M_GTP4_D {
		if headend.ArgsOffset > 7 {
			return nil, fmt.Errorf("args_offset must be 1-7 for H_M_GTP4_D, got %d", headend.ArgsOffset)
		}
		if err := requireGtpArgsOffset("H_M_GTP4_D", headend.ArgsOffset); err != nil {
			return nil, err
		}
	}
	if headend.ArgsOffset > 15 {
		return nil, fmt.Errorf("args_offset must be 0-15, got %d", headend.ArgsOffset)
	}

	entry, err := buildL3HeadendEntry(bpf.MapTypeHeadendV4, headend.Mode, headend.SrcAddr, headend.DstAddr, headend.Segments)
	if err != nil {
		return nil, err
	}
	entry.ArgsOffset = uint8(headend.ArgsOffset)
	return entry, nil
}

// entryToProto converts a BPF map entry to a protobuf Headendv4
func (s *Headendv4Server) entryToProto(id bpf.HeadendID, entry *bpf.HeadendEntry) *v1.Headendv4 {
	return &v1.Headendv4{
		VrfName:       headendVRFName(s.vrfs, id.VRF),
		VrfId:         id.VRF,
		Mode:          v1.Srv6HeadendBehavior(entry.Mode),
		TriggerPrefix: id.Prefix,
		SrcAddr:       bpf.FormatIPv6(entry.SrcAddr),
		DstAddr:       bpf.FormatIPv6(entry.DstAddr),
		Segments:      bpf.FormatSegments(entry.Segments, entry.NumSegments),
		ArgsOffset:    uint32(entry.ArgsOffset),
	}
}
