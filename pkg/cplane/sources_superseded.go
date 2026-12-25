package cplane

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
