package cplane

import (
	"fmt"
	"net/netip"
	"sort"
	"time"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bpf"
)

// WaitingDrain is a draining local SID of a plugin that is not running, as
// an operator sees it: it serves its old binding, or nothing, until it ends.
type WaitingDrain struct {
	// Name is the local SID's name in the plugin's declarations.
	Name string
	SID  netip.Addr
	// Phase is the drain's phase (held, draining, expired, quiet, hiding,
	// removing).
	Phase string
	// NotBefore is the earliest the drain can end by itself. Zero when it
	// does not end by itself: a held drain, or one of a plugin that ran in
	// this daemon run, ends when the plugin runs again or is unregistered.
	NotBefore time.Time
}

// WaitingDrains is the drains of the unrestored plugin name, ordered by
// name and generation.
func (m *Manager) WaitingDrains(name string) []WaitingDrain {
	if m.localSIDs == nil {
		return nil
	}
	owner := bpf.OwnerPluginBundle(name)
	routeless := m.ownersThatHaveNotRun()[owner]
	drains := m.localSIDs.drainsOf(owner)
	out := make([]WaitingDrain, 0, len(drains))
	for _, got := range drains {
		w := WaitingDrain{Name: got.Name, SID: got.SID, Phase: got.drain.phase.String()}
		if routeless {
			if !m.localSIDs.RestoredEntryPresent(owner, got) {
				horizon := m.routelessFrom
				if horizon.IsZero() {
					horizon = m.started
				}
				w.NotBefore = horizon
			} else if got.drain.phase != drainHeld {
				w.NotBefore = earliestRoutelessEnd(got.drain.deadline, m.routelessFrom)
			}
		}
		out = append(out, w)
	}
	return out
}

// earliestRoutelessEnd is the earliest a drain advanced without routes can
// end: the first step at or after both its deadline and the wait for
// peers' routes expires it, the next one retires it, and it is removed
// drainGrace after that.
func earliestRoutelessEnd(deadline, routelessFrom time.Time) time.Time {
	from := deadline
	if routelessFrom.After(from) {
		from = routelessFrom
	}
	return from.Add(drainInterval + drainGrace)
}

// logWaitingDrains names, in one line, the drains of the plugins that were
// not restored and when each can end at the earliest.
func (m *Manager) logWaitingDrains() {
	m.unrestoredMu.Lock()
	names := make([]string, 0, len(m.unrestored))
	for name := range m.unrestored {
		names = append(names, name)
	}
	m.unrestoredMu.Unlock()
	sort.Strings(names)
	var lines []string
	for _, name := range names {
		for _, w := range m.WaitingDrains(name) {
			lines = append(lines, w.describe(name))
		}
	}
	if len(lines) == 0 {
		return
	}
	m.logger.Info("draining local SIDs of plugins that were not restored stay until they end",
		zap.Strings("drains", lines))
}

func (w WaitingDrain) describe(plugin string) string {
	end := "when the plugin runs or is unregistered"
	if !w.NotBefore.IsZero() {
		end = "not before " + w.NotBefore.UTC().Format(time.RFC3339)
	} else if w.Phase == drainHeld.String() {
		end = "no end time known"
	}
	return fmt.Sprintf("%s/%s %s %s, ends %s", plugin, w.Name, w.SID, w.Phase, end)
}
