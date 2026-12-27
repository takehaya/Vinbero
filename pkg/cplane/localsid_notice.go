package cplane

import (
	"slices"
	"strings"
)

// The LOCAL_SID notices of one instance.
//
// The plugin picked the names and the host the addresses, so a notice is
// the only way the plugin learns what to advertise, and the BGP snapshot
// does not repeat it. An address is therefore recorded as told only once
// the worker handed the event to the plugin. Until then it is queued, which
// keeps a plugin that redeclares on every event from being sent a notice per
// declaration. A notice that could not be queued, or that the worker will
// never hand over (the hold of a replay overflowed, its preparation failed),
// leaves the address owed, and RetryLocalSIDNotices sends it again before
// the next batch or on the worker's retry timer.

// noticePartialLocalSIDs reports confirmed addresses after a failed
// persistent apply. Keep tracking an address already reported or queued
// while a change to that name waits. Never introduce an old address for a
// change that did not apply. The caller holds applyMu.
func (p *PluginOps) noticePartialLocalSIDs(desired []LocalSID) {
	p.mu.Lock()
	previous := p.liveSIDs // replaced as a whole
	p.mu.Unlock()

	var installed []AllocatedSID
	l := p.localSIDs
	l.mu.Lock()
	for _, want := range desired {
		got, ok := l.live[p.owner][want.Name]
		if !ok || got.stranded || got.unadopted() {
			continue
		}
		old := previous[want.Name]
		if got.matches(want) || old.SID == got.SID && old.Structure == got.Structure {
			installed = append(installed, got)
		}
	}
	l.mu.Unlock()
	p.noticeLocalSIDs(installed)
}

// noticeLocalSIDs records allocated as the live set and sends what the
// instance has neither been handed nor has on its way. The caller holds
// applyMu, which orders it with the other declarations.
func (p *PluginOps) noticeLocalSIDs(allocated []AllocatedSID) {
	if p.onLocalSIDs == nil && p.onLocalSIDNotice == nil {
		return
	}
	p.mu.Lock()
	p.liveSIDs = make(map[string]AllocatedSID, len(allocated))
	for _, got := range allocated {
		p.liveSIDs[got.Name] = got
	}
	// A name the plugin stopped declaring is forgotten, so declaring it
	// again later is reported rather than silently swallowed.
	for name := range p.notifiedSIDs {
		if _, live := p.liveSIDs[name]; !live {
			delete(p.notifiedSIDs, name)
		}
	}
	for name := range p.queuedSIDs {
		if _, live := p.liveSIDs[name]; !live {
			delete(p.queuedSIDs, name)
		}
	}
	fresh := make([]AllocatedSID, 0, len(allocated))
	for _, got := range allocated {
		if p.untoldLocked(got) {
			fresh = append(fresh, got)
		}
	}
	p.sendNoticesLocked(fresh)
}

// RetryLocalSIDNotices sends again the notices that could not be queued or
// were lost on the way. It runs on the worker before each batch and on its
// retry timer, and costs a flag check when nothing is owed.
func (p *PluginOps) RetryLocalSIDNotices() {
	p.mu.Lock()
	if !p.noticeOwed || p.gen.dead() || p.gen.fenced() {
		p.mu.Unlock()
		return
	}
	p.noticeOwed = false
	fresh := make([]AllocatedSID, 0, len(p.liveSIDs))
	for _, live := range p.liveSIDs {
		if p.untoldLocked(live) {
			fresh = append(fresh, live)
		}
	}
	slices.SortFunc(fresh, func(a, b AllocatedSID) int { return strings.Compare(a.Name, b.Name) })
	p.sendNoticesLocked(fresh)
}

// untoldLocked reports whether the instance has neither been handed got
// nor has it on its way. The caller holds p.mu.
func (p *PluginOps) untoldLocked(got AllocatedSID) bool {
	want := notifiedSID{sid: got.SID, structure: got.Structure}
	if was, told := p.notifiedSIDs[got.Name]; told && was == want {
		return false
	}
	if was, queued := p.queuedSIDs[got.Name]; queued && was == want {
		return false
	}
	return true
}

// sendNoticesLocked queues a notice of fresh. It is called with p.mu held
// and releases it: the queue is the worker's, whose lock is not ordered
// against p.mu.
func (p *PluginOps) sendNoticesLocked(fresh []AllocatedSID) {
	if len(fresh) == 0 {
		p.mu.Unlock()
		return
	}
	epoch := p.noticeEpoch
	for _, got := range fresh {
		p.queuedSIDs[got.Name] = notifiedSID{sid: got.SID, structure: got.Structure}
	}
	p.mu.Unlock()
	handed := func() { p.noticeDone(epoch, fresh, true) }
	lost := func() { p.noticeDone(epoch, fresh, false) }
	var queued bool
	if p.onLocalSIDNotice != nil {
		queued = p.onLocalSIDNotice(fresh, handed, lost)
	} else if queued = p.onLocalSIDs(fresh); queued {
		handed()
	}
	if !queued {
		lost()
	}
}

// noticeDone records that a notice of sids reached the plugin (handed) or
// never will. A notice of an earlier instance records nothing: the current
// one is told at its own publication.
func (p *PluginOps) noticeDone(epoch uint64, sids []AllocatedSID, handed bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if epoch != p.noticeEpoch {
		return
	}
	for _, got := range sids {
		sent := notifiedSID{sid: got.SID, structure: got.Structure}
		if was, queued := p.queuedSIDs[got.Name]; queued && was == sent {
			delete(p.queuedSIDs, got.Name)
		}
		live, ok := p.liveSIDs[got.Name]
		switch {
		case !ok || live.SID != sent.sid || live.Structure != sent.structure:
			// Declared away or moved since: the newer state has its own notice.
		case handed:
			p.notifiedSIDs[got.Name] = sent
		default:
			p.noticeOwed = true
		}
	}
}

// resetLocalSIDNoticesLocked forgets every notice: the instance that is
// starting knows nothing. The caller holds p.mu.
func (p *PluginOps) resetLocalSIDNoticesLocked() {
	p.notifiedSIDs = make(map[string]notifiedSID)
	p.queuedSIDs = make(map[string]notifiedSID)
	p.liveSIDs = nil
	p.noticeOwed = false
	p.noticeEpoch++
}
