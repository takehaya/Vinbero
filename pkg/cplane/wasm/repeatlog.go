package wasm

import (
	"sync"
	"time"
	"unicode/utf8"

	"go.uber.org/zap"
)

// RepeatInterval is how often a failure that keeps repeating is logged
// again, with the count of the times it was not.
const RepeatInterval = time.Minute

// MaxQuotedBytes bounds a string a plugin chose that the host quotes in its
// own log lines: an error naming a declared key, a reason it gave.
const MaxQuotedBytes = 512

// RepeatLog writes the warnings a plugin causes the host to log, one kind
// of failure at a time: the first failure, and every failure whose message
// differs from the one before, is logged at once; the same message again
// is counted, and logged at most once every RepeatInterval with the count.
// A plugin that retries a declaration the host refuses for ever, or
// refuses every event it is given, then costs the log a line a minute
// rather than a line a call.
//
// A changed message also spends one line of the plugin's log budget, so a
// plugin whose failures differ every time is held to the rate of its own
// log lines.
type RepeatLog struct {
	// Allow is the plugin's log budget. Nil gives the RepeatLog a budget
	// of its own, as large as a plugin's.
	Allow func() bool
	// Now replaces time.Now in tests.
	Now func() time.Time

	mu     sync.Mutex
	last   map[string]*repeatState
	budget LogBudget
}

type repeatState struct {
	msg string
	at  time.Time
	// repeated counts the failures of this kind not logged since the
	// last line.
	repeated int
}

// Warn logs one failure of kind what with message msg, as RepeatLog says,
// writing the message truncated to MaxQuotedBytes under the key "error".
func (r *RepeatLog) Warn(logger *zap.Logger, what, msg string, fields ...zap.Field) {
	r.WarnAs(logger, what, "error", msg, fields...)
}

// WarnAs is Warn writing the message under key.
func (r *RepeatLog) WarnAs(logger *zap.Logger, what, key, msg string, fields ...zap.Field) {
	msg = Truncate(msg, MaxQuotedBytes)
	repeated, ok := r.note(what, msg)
	if !ok {
		return
	}
	fields = append(fields, zap.String(key, msg))
	if repeated > 0 {
		fields = append(fields, zap.Int("repeated", repeated))
	}
	logger.Warn(what, fields...)
}

// note records one failure and reports whether to log it, and how many
// of its kind were not logged since the last line.
func (r *RepeatLog) note(what, msg string) (int, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now
	if r.Now != nil {
		now = r.Now
	}
	at := now()
	if r.last == nil {
		r.last = make(map[string]*repeatState)
	}
	s := r.last[what]
	if s == nil {
		s = &repeatState{}
		r.last[what] = s
	}
	switch {
	case s.at.IsZero() || s.msg != msg:
		allow := r.Allow
		if allow == nil {
			allow = r.budget.Allow
		}
		if !allow() {
			s.repeated++
			return 0, false
		}
	case at.Sub(s.at) < RepeatInterval:
		s.repeated++
		return 0, false
	}
	repeated := s.repeated
	s.msg, s.at, s.repeated = msg, at, 0
	return repeated, true
}

// LogBudget is a log budget of its own for lines the host writes about a
// plugin outside its runtime: as many lines a second as the runtime lets
// the plugin write.
type LogBudget struct {
	mu     sync.Mutex
	window time.Time
	count  int
}

// Allow reports whether one more line may be written now.
func (b *LogBudget) Allow() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now()
	if now.Sub(b.window) >= logInterval {
		b.window, b.count = now, 0
	}
	if b.count >= logBurst {
		return false
	}
	b.count++
	return true
}

// Truncate cuts s to at most n bytes at a rune boundary, and says so when
// it cuts.
func Truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "... (truncated)"
}
