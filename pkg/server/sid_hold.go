package server

import (
	"context"
	"errors"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
)

// SidHoldList lists the held SID addresses.
func (s *SidFunctionServer) SidHoldList(
	ctx context.Context,
	req *connect.Request[v1.SidHoldListRequest],
) (*connect.Response[v1.SidHoldListResponse], error) {
	holds, err := s.mapOps.ListSidHolds()
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	resp := &v1.SidHoldListResponse{Holds: make([]*v1.SidHold, 0, len(holds))}
	for _, h := range holds {
		hold := &v1.SidHold{TriggerPrefix: h.Prefix, Owner: string(h.Owner), Identity: string(h.Identity)}
		if !h.Until.IsZero() {
			hold.HeldUntil = timestamppb.New(h.Until)
		}
		resp.Holds = append(resp.Holds, hold)
	}
	return connect.NewResponse(resp), nil
}

// SidHoldRelease ends the holds of the given addresses now.
func (s *SidFunctionServer) SidHoldRelease(
	ctx context.Context,
	req *connect.Request[v1.SidHoldReleaseRequest],
) (*connect.Response[v1.SidHoldReleaseResponse], error) {
	resp := &v1.SidHoldReleaseResponse{
		ReleasedTriggerPrefixes: make([]string, 0),
		Errors:                  make([]*v1.OperationError, 0),
	}
	// A held address hides the shorter SID functions that cover it, so its
	// end can change the function covering a route's SID.
	defer s.followSidFunctions(ctx, req.Msg.TriggerPrefixes...)
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, prefix := range req.Msg.TriggerPrefixes {
		if err := s.mapOps.ReleaseSidHold(prefix); err != nil {
			resp.Errors = append(resp.Errors, &v1.OperationError{TriggerPrefix: prefix, Reason: err.Error()})
			continue
		}
		resp.ReleasedTriggerPrefixes = append(resp.ReleasedTriggerPrefixes, prefix)
	}
	return connect.NewResponse(resp), nil
}

// releaseOperatorHolds ends the hold of every address an operator SID left.
// Called under s.mu.
func (s *SidFunctionServer) releaseOperatorHolds() (uint32, error) {
	holds, err := s.mapOps.ListSidHolds()
	if err != nil {
		return 0, err
	}
	var n uint32
	for _, h := range holds {
		if h.Owner != bpf.OwnerRPC {
			continue
		}
		err := s.mapOps.ReleaseSidHold(h.Prefix)
		switch {
		case errors.Is(err, bpf.ErrSIDNotHeld): // taken back since the list
			continue
		case err != nil:
			return n, err
		}
		n++
	}
	return n, nil
}
