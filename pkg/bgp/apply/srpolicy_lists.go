package apply

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
)

// SegmentListSnapshot describes a list that passed wire decoding.
type SegmentListSnapshot struct {
	bgp.WeightedSegmentList
	Installed bool
	Reason    string
}

type policySet struct {
	lists    []bpf.PolicyList
	first    bgp.WeightedSegmentList
	overflow bool
}

// packLists admits lists in input order. Sort only the installed set so
// reordering the same paths doesn't move flows to different intervals.
// A report callback can return false when it has all the lists it needs.
func packLists(c bgp.CandidatePath, report func(bgp.WeightedSegmentList, string) bool) (policySet, error) {
	var set policySet
	var last error
	for _, l := range c.Lists() {
		l.Weight = max(1, l.Weight)
		reason := ""
		if len(set.lists) == bpf.MaxPolicyLists {
			set.overflow = true
			reason = fmt.Sprintf("limit of %d lists", bpf.MaxPolicyLists)
			if report == nil {
				break
			}
		} else {
			packed, err := packCandidateTransport(l)
			if err != nil {
				last = err
				reason = err.Error()
			} else {
				if len(set.lists) == 0 {
					set.first = l
				}
				set.lists = append(set.lists, bpf.PolicyList{Segments: packed.Segments, Fold: packed.Fold, Weight: l.Weight})
			}
		}
		if report != nil && !report(l, reason) {
			break
		}
	}
	if len(set.lists) == 0 {
		if last == nil {
			last = fmt.Errorf("segment list must not be empty")
		}
		return set, last
	}
	slices.SortFunc(set.lists, func(a, b bpf.PolicyList) int {
		return cmp.Or(slices.CompareFunc(a.Segments, b.Segments, netip.Addr.Compare),
			cmp.Compare(a.Fold.Offset, b.Fold.Offset), cmp.Compare(a.Fold.KindCSID, b.Fold.KindCSID),
			cmp.Compare(a.Fold.BlockLen, b.Fold.BlockLen), cmp.Compare(a.Fold.BlockIndex, b.Fold.BlockIndex), cmp.Compare(a.Weight, b.Weight))
	})
	return set, nil
}

func (set policySet) matches(installed []bpf.PolicyList) bool {
	return slices.EqualFunc(set.lists, installed, func(a, b bpf.PolicyList) bool {
		return a.Weight == b.Weight && a.Fold == b.Fold && slices.Equal(a.Segments, b.Segments)
	})
}

func (t *srPolicyTable) validateLists(color uint32, endpoint netip.Addr, c bgp.CandidatePath) error {
	set, err := packLists(c, nil)
	if set.overflow {
		t.logger.Warn("SR Policy segment list limit reached", zap.Uint32("color", color), zap.Stringer("endpoint", endpoint), zap.Int("limit", bpf.MaxPolicyLists))
	}
	return err
}

// installedCandidate returns the original SIDs in candidate order, before
// packing and sorting. The caller has checked that this candidate is written.
func installedCandidate(cp bgp.CandidatePath) bgp.CandidatePath {
	out := bgp.CandidatePath{Origin: cp.Origin, Distinguisher: cp.Distinguisher, Preference: cp.Preference}
	_, _ = packLists(cp, func(l bgp.WeightedSegmentList, reason string) bool {
		if reason != "" {
			return true
		}
		l.Segments = slices.Clone(l.Segments)
		l.SegmentMeta = slices.Clone(l.SegmentMeta)
		out.SegmentLists = append(out.SegmentLists, l)
		return len(out.SegmentLists) < bpf.MaxPolicyLists
	})
	if len(out.SegmentLists) > 0 {
		out.SegmentList = out.SegmentLists[0].Segments
		out.SegmentMeta = out.SegmentLists[0].SegmentMeta
	}
	return out
}

func snapshotLists(c bgp.CandidatePath, active bool) []SegmentListSnapshot {
	var lists []SegmentListSnapshot
	_, _ = packLists(c, func(l bgp.WeightedSegmentList, reason string) bool {
		l.Segments = slices.Clone(l.Segments)
		l.SegmentMeta = slices.Clone(l.SegmentMeta)
		lists = append(lists, SegmentListSnapshot{l, active && reason == "", reason})
		return true
	})
	return lists
}
