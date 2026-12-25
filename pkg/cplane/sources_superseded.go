package cplane

import v1 "github.com/takehaya/vinbero/api/vinbero/v1"

// superseded records that the live event seq was replaced in the hold of a
// replay by a newer event of its path, which the plugin will be handed
// instead. It is not a drop and loses nothing: the newer event condemns,
// when the demux saw it, whatever it still takes out of a context, so the
// condemnations of the replaced one go, under every input loss policy, as a
// superseded drop's do under keep and remove.
func (t *sourceTracker) superseded(seq uint64) {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.discardLocked(seq)
	t.mu.Unlock()
}

// shows reports whether the policy shows the plugin the route, so that it
// counts toward max_paths: an advertisement without an encoding error that
// matches a context. The hold of a replay replaces only such a route
// (worker.holdLocked).
func (p *inputPolicy) shows(r *v1.PluginRoute) bool {
	if r.GetIsWithdraw() || r.GetBgpPath().GetEncodingError() != "" {
		return false
	}
	contexts, err := p.memberships(r)
	return err == nil && len(contexts) > 0
}
