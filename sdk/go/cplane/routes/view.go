// Package routes retains context-authorized GoBGP paths across update and replay.
package routes

import (
	"fmt"
	"sort"

	"github.com/takehaya/vinbero/sdk/go/cplane"
	"github.com/takehaya/vinbero/sdk/go/cplane/gobgppath"
)

// Limits bound what a View retains. Zero MaxPaths takes the host's input
// max_paths from the configure envelope, or DefaultMaxPaths when the host
// does not say. Zero MaxBytes takes BytesPerPath for each path allowed, and
// never less than DefaultMaxBytes.
type Limits struct{ MaxPaths, MaxBytes int }

// Defaults for a View whose limits are not given.
const (
	DefaultMaxPaths = 4096
	DefaultMaxBytes = 8 << 20
	BytesPerPath    = DefaultMaxBytes / DefaultMaxPaths
)

type Status struct {
	Ready, Replaying bool
	Revision         uint64
	Issue            string
}

// Entry is borrowed read-only during Range. Do not mutate the packet model.
type Entry struct {
	Key      cplane.BGPPathKey
	Family   string
	Contexts []string
	Path     *gobgppath.Path
}
type stored struct {
	entry Entry
	bytes int
}
type View struct {
	catalog map[string]map[string]bool
	paths   map[cplane.BGPPathKey]*stored
	// Accepted replacements update the stored slot, so traversals need no
	// repeated key lookup. Changes to the key set discard the ordering.
	ordered []*stored
	limits  Limits
	// The host's call timeout from the configure envelope, zero when the
	// host does not say. A View does not use it; it is kept for what
	// evaluates the View.
	callTimeoutMs uint32
	bytes         int
	status        Status
}

func NewView(config cplane.InputConfig, limits Limits) (*View, error) {
	if config.Version != 1 || config.Codec != cplane.BGPPathCodec {
		return nil, fmt.Errorf("routes: context input API v1 required")
	}
	if limits.MaxPaths == 0 {
		limits.MaxPaths = DefaultMaxPaths
		if config.MaxPaths != 0 {
			limits.MaxPaths = int(config.MaxPaths)
		}
	}
	if limits.MaxBytes == 0 {
		limits.MaxBytes = max(DefaultMaxBytes, limits.MaxPaths*BytesPerPath)
	}
	if limits.MaxPaths < 1 || limits.MaxBytes < 1 {
		return nil, fmt.Errorf("routes: positive limits required")
	}
	v := &View{catalog: map[string]map[string]bool{}, paths: map[cplane.BGPPathKey]*stored{}, limits: limits, callTimeoutMs: config.CallTimeoutMs}
	for _, ctx := range config.Contexts {
		if ctx.Name == "" || v.catalog[ctx.Name] != nil || len(ctx.Families) == 0 {
			return nil, fmt.Errorf("routes: invalid context %q", ctx.Name)
		}
		families := map[string]bool{}
		for _, f := range ctx.Families {
			families[f] = true
		}
		v.catalog[ctx.Name] = families
	}
	return v, nil
}
func (v *View) Status() Status                     { return v.status }
func (v *View) Limits() Limits                     { return v.limits }
func (v *View) Allows(context, family string) bool { return v.catalog[context][family] }
func (v *View) Len() int                           { return len(v.paths) }

// CallTimeoutMs is the host's call timeout from the configure envelope in
// milliseconds, or zero when the host does not send one: a host that predates
// the field, or a native controller.
func (v *View) CallTimeoutMs() uint32 { return v.callTimeoutMs }
func (v *View) Range(visit func(Entry)) {
	if !v.status.Ready {
		return
	}
	if v.ordered == nil {
		entries := make([]*stored, 0, len(v.paths))
		for _, entry := range v.paths {
			entries = append(entries, entry)
		}
		sort.Slice(entries, func(i, j int) bool { return KeyLess(entries[i].entry.Key, entries[j].entry.Key) })
		v.ordered = entries
	}
	for _, entry := range v.ordered {
		e := entry.entry
		e.Contexts = append([]string(nil), e.Contexts...)
		visit(e)
	}
}
func KeyLess(a, b cplane.BGPPathKey) bool {
	if a.Codec != b.Codec {
		return a.Codec < b.Codec
	}
	if a.AFI != b.AFI {
		return a.AFI < b.AFI
	}
	if a.SAFI != b.SAFI {
		return a.SAFI < b.SAFI
	}
	if a.Destination != b.Destination {
		return a.Destination < b.Destination
	}
	if a.Peer != b.Peer {
		return a.Peer < b.Peer
	}
	return a.PathID < b.PathID
}
func (v *View) incomplete(sequence uint64, reason string) cplane.EventResult {
	v.status.Ready = false
	v.status.Issue = reason
	return cplane.EventResult{Sequence: sequence, Disposition: cplane.InputIncomplete, Reason: reason}
}

func (v *View) collectAllowedContexts(raw []string, family string) ([]string, bool) {
	contexts := make([]string, 0, len(raw))
	seen := map[string]bool{}
	for _, ctx := range raw {
		if !v.Allows(ctx, family) {
			return nil, false
		}
		if !seen[ctx] {
			contexts = append(contexts, ctx)
			seen[ctx] = true
		}
	}
	return contexts, true
}

func routeStoredSize(k cplane.BGPPathKey, r cplane.Route, contexts []string) int {
	size := len(k.Codec) + len(k.Destination) + len(k.Peer) + len(r.BGPPath.NLRI) + 128
	for _, a := range r.BGPPath.Attributes {
		size += len(a) + 24
	}
	for _, ctx := range contexts {
		size += len(ctx) + 16
	}
	return size
}

func (v *View) applyRouteEvent(ev cplane.Event) (cplane.EventResult, bool) {
	if v.status.Issue != "" {
		return cplane.EventResult{}, false
	}
	r := ev.Route
	k, ok := r.BGPKey()
	if !ok {
		return v.incomplete(ev.Sequence, "routes: input has no usable identity"), true
	}
	previousOrdering := v.ordered
	old, held := v.paths[k]
	if held {
		v.bytes -= old.bytes
		delete(v.paths, k)
		v.ordered = nil
	}
	v.status.Revision++
	if r.Withdraw || len(r.Contexts) == 0 {
		return cplane.EventResult{}, false
	}
	contexts, valid := v.collectAllowedContexts(r.Contexts, r.Family)
	if !valid {
		return v.incomplete(ev.Sequence, "routes: input names an ungranted context or family"), true
	}
	path, err := gobgppath.Decode(r)
	if err != nil {
		return cplane.EventResult{Sequence: ev.Sequence, Disposition: cplane.Quarantine, Reason: err.Error()}, true
	}
	size := routeStoredSize(k, r, contexts)
	if len(v.paths) >= v.limits.MaxPaths || size > v.limits.MaxBytes-v.bytes {
		return v.incomplete(ev.Sequence, "routes: input budget exceeded"), true
	}
	sort.Strings(contexts)
	if !held {
		old = new(stored)
	}
	// Reuse the slot only after acceptance: failures leave the old key absent.
	*old = stored{Entry{k, r.Family, contexts, path}, size}
	v.paths[k] = old
	v.ordered = nil
	if held {
		v.ordered = previousOrdering
	}
	v.bytes += size
	return cplane.EventResult{}, false
}

// Update removes the previous key before decoding or accepting its replacement.
// Only a new, complete BGP replay recovers an incomplete view.
func (v *View) Update(events []cplane.Event) []cplane.EventResult {
	var results []cplane.EventResult
	for _, ev := range events {
		switch ev.Kind {
		case cplane.EventStartOfReplay:
			if ev.ReplaySource == cplane.BGPSource {
				v.paths = map[cplane.BGPPathKey]*stored{}
				v.ordered = nil
				v.bytes = 0
				v.status = Status{Replaying: true, Revision: v.status.Revision + 1}
			}
		case cplane.EventEndOfReplay:
			if ev.ReplaySource == cplane.BGPSource && v.status.Replaying {
				v.status.Replaying = false
				v.status.Ready = v.status.Issue == ""
				v.status.Revision++
			}
		case cplane.EventRoute:
			if res, has := v.applyRouteEvent(ev); has {
				results = append(results, res)
			}
		}
	}
	return results
}

// Invalidate suppresses all reads until the next complete replay.
func (v *View) Invalidate(sequence uint64, reason string) cplane.EventResult {
	return v.incomplete(sequence, reason)
}
