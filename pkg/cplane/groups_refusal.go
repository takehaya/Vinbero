package cplane

import "sync"

// groupRefusal is the refused groups declaration a plugin's output state
// shows, and whether the host stopped replaying the input for it. It
// belongs to the plugin's name, not to one instance: the refusal is about
// the name's outputs, which a replacement that keeps them carries on. The
// manager gives every instance of a name the same record before the
// instance becomes visible, so nothing is copied between instances and no
// read of the plugin's stats misses it.
//
// It is set when the host takes nothing of a groups transaction, from any
// instance of the name. It ends when a replay of the current instance is
// published with every groups transaction taken, or when a flush of the
// name's outputs succeeds. The stopped marker also ends when a new
// instance is installed, whose registration replay is the next repair.
type groupRefusal struct {
	mu      sync.Mutex
	reason  string
	stopped bool
}

func (r *groupRefusal) refuse(reason string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.reason = reason
}

func (r *groupRefusal) stop() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stopped = true
}

// newInstance ends the stopped marker for an instance about to replay.
func (r *groupRefusal) newInstance() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stopped = false
}

func (r *groupRefusal) end() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.reason, r.stopped = "", false
}

func (r *groupRefusal) state() (reason string, stopped bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.reason, r.stopped
}

// shareRefusalLocked gives an instance of name, not yet visible, the
// name's refusal record. A refusal the instance recorded on its own before
// (while it was being built) is kept. The caller holds m.mu.
func (m *Manager) shareRefusalLocked(name string, ops *PluginOps) {
	r := m.refusals[name]
	if r == nil {
		if m.refusals == nil {
			m.refusals = map[string]*groupRefusal{}
		}
		r = &groupRefusal{}
		m.refusals[name] = r
	}
	ops.mu.Lock()
	defer ops.mu.Unlock()
	if own, _ := ops.refusal.state(); own != "" {
		r.refuse(own)
	}
	r.newInstance()
	ops.refusal = r
}
