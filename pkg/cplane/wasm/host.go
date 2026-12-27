package wasm

import (
	"time"

	"context"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
	"go.uber.org/zap"
)

// Status codes host functions return to the guest. They are small integers
// rather than an error string because the boundary carries no exceptions:
// the guest must be able to branch on the outcome.
const (
	// StatusOK means the call succeeded.
	StatusOK int32 = 0
	// StatusInvalid means the guest supplied something the host rejected
	// (an unknown generation, an out-of-range buffer, a malformed chunk).
	StatusInvalid int32 = 1
	// StatusDenied means the operation was refused by policy -- a key
	// leased by another owner, or a quota that is spent.
	StatusDenied int32 = 2
	// StatusInternal means the host failed for reasons the guest cannot
	// act on.
	StatusInternal int32 = 3
	// StatusWaiting means apply_commit accepted the declaration, which
	// replaced the previous one, but part of it is not applied yet: some
	// routes of an ADVERTISE declaration wait for a binding, a SID, a
	// lease or BGP, and follow on their own. Unlike the statuses above,
	// nothing needs declaring again.
	StatusWaiting int32 = 4
)

// linkHost defines the host module the guest imports from. Every function
// is closed over this instance, so the plugin's identity is fixed at link
// time: there is no owner parameter for a guest to forge.
func (i *Instance) linkHost(ctx context.Context) error {
	b := i.runtime.NewHostModuleBuilder(HostModule)

	// Always linked: both are diagnostics rather than authority, and a
	// plugin with neither cannot be debugged at all.
	b.NewFunctionBuilder().
		WithFunc(i.hostLog).
		Export(HostLog)

	b.NewFunctionBuilder().
		WithFunc(i.hostNowMonotonic).
		Export(HostNowMonotonic)
	b.NewFunctionBuilder().
		WithFunc(func() uint64 { return HostFeatures }).
		Export(HostInputFeatures)
	// Read-only: the guest learns what its registration already granted it,
	// which it could equally be told through its configuration.
	b.NewFunctionBuilder().
		WithFunc(i.hostGrants).
		Export(HostGrants)
	b.NewFunctionBuilder().WithFunc(i.hostQuery).Export(HostQuery)

	// The desired-set surface exists only for a plugin allowed to declare
	// something. A plugin granted nothing cannot import these at all,
	// which is the point of a capability: not a check it might get past,
	// but a function that is not there.
	if i.caps.grantsAnyWrite() {
		b.NewFunctionBuilder().
			WithFunc(i.hostApplyBegin).
			Export(HostApplyBegin)

		b.NewFunctionBuilder().
			WithFunc(i.hostApplyPut).
			Export(HostApplyPut)

		b.NewFunctionBuilder().
			WithFunc(i.hostApplyCommit).
			Export(HostApplyCommit)

		b.NewFunctionBuilder().
			WithFunc(i.hostApplyAbort).
			Export(HostApplyAbort)
	}

	if _, err := b.Instantiate(ctx); err != nil {
		return fmt.Errorf("wasm: link host module: %w", err)
	}
	return nil
}

// hostLog forwards a plugin message into the daemon log.
//
// A sandboxed module has no stdout, no filesystem, and no network, so
// without this a plugin author debugging a quarantined event has nothing
// to look at.
//
// The message is bounded twice over. Its length is capped well below the
// buffer limit, because a log line is a sentence and not a payload, and
// the rate is capped as well: the memory a message costs is transient,
// but what it is written into is a disk somebody else is sharing, and a
// plugin that logs on every event can fill it without ever exceeding a
// per-message limit.
func (i *Instance) hostLog(_ context.Context, mod api.Module, level, ptr, length int32) {
	i.noteConfigureReason(mod, level, ptr, length)
	// Rejection warnings consume the same budget as accepted guest messages.
	if !i.logAllowed() {
		return
	}
	if length < 0 || int(length) > maxLogMessageBytes {
		i.logger.Warn("plugin log rejected: message too long",
			zap.Int32("length", length), zap.Int("limit", maxLogMessageBytes))
		return
	}
	msg := ""
	if length > 0 {
		raw, ok := mod.Memory().Read(uint32(ptr), uint32(length))
		if !ok {
			i.logger.Warn("plugin log rejected: buffer out of range",
				zap.Int32("ptr", ptr), zap.Int32("len", length))
			return
		}
		msg = string(raw)
	}
	i.ops.Log(level, msg)
}

// noteConfigureReason keeps the last warning or error line the guest writes
// while configure runs. A guest that refuses its configuration says why in
// such a line (the Go SDK logs the error Configure returned), and the
// operator who registered it then reads the reason in the refusal rather
// than in the daemon log. It is kept before the rate limit and the length
// check, which decide only what reaches the log, and is cut by cutReason.
func (i *Instance) noteConfigureReason(mod api.Module, level, ptr, length int32) {
	if (level != logLevelWarn && level != logLevelError) || length <= 0 {
		return
	}
	i.logMu.Lock()
	defer i.logMu.Unlock()
	if !i.configuring {
		return
	}
	// A truncated warning must still fit in memory in full. Grow(0)
	// counts pages without growing memory, even at the 4 GiB limit.
	mem := mod.Memory()
	pages, _ := mem.Grow(0)
	if uint64(uint32(ptr))+uint64(length) > uint64(pages)<<16 {
		return
	}
	n := min(int(length), MaxQuotedBytes)
	raw, ok := mem.Read(uint32(ptr), uint32(n))
	if !ok {
		return
	}
	i.configureReason = cutReason(string(raw), n < int(length))
}

// cutReason makes s valid UTF-8 without control, format or line and
// paragraph separator characters, which become spaces (a terminal moves,
// clears or reorders text for them), and at most MaxQuotedBytes long, cut on a rune boundary
// and ending in "..." when anything was left out. The reason reaches the
// operator's terminal in an RPC error, not only a log that escapes it.
func cutReason(s string, cut bool) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, "\uFFFD"))
	if !cut && len(s) <= MaxQuotedBytes {
		return s
	}
	end := min(MaxQuotedBytes-len("..."), len(s))
	for end > 0 && end < len(s) && !utf8.RuneStart(s[end]) {
		end--
	}
	return s[:end] + "..."
}

// logLevelWarn and logLevelError are the levels of the log host function
// that name a problem (see PluginOps.Log).
const (
	logLevelWarn  = 2
	logLevelError = 3
)

// maxLogMessageBytes bounds one line a plugin writes. A log line is a
// sentence; anything longer is a payload going somewhere it should not.
const maxLogMessageBytes = 4096

// logBurst and logInterval bound how often a plugin may write.
//
// The burst is what a plugin needs to explain one event; the refill is
// what keeps a plugin logging on every route from filling a disk it
// shares with the daemon's own log.
const (
	logBurst    = 64
	logInterval = time.Second
)

// logAllowed reports whether this plugin may write another line now, and
// says once when it starts dropping them -- silence about the silence
// would be worse than the flood.
func (i *Instance) logAllowed() bool {
	i.logMu.Lock()
	defer i.logMu.Unlock()
	now := time.Now()
	if now.Sub(i.logWindow) >= logInterval {
		if i.logDropped > 0 {
			i.logger.Warn("dropped log lines from a plugin writing faster than the limit",
				zap.Int("dropped", i.logDropped))
		}
		i.logWindow = now
		i.logCount = 0
		i.logDropped = 0
	}
	if i.logCount >= logBurst {
		i.logDropped++
		return false
	}
	i.logCount++
	return true
}

// hostNowMonotonic gives the guest a clock.
//
// It is a deliberate hole in the sandbox's determinism: a plugin that
// withdraws a route when a peer has been quiet for N seconds cannot be
// written without one, and on_tick alone does not tell a plugin how much
// time passed. The epoch is unspecified and only differences are
// meaningful, which keeps it useless as a fingerprint of the host.
func (i *Instance) hostNowMonotonic(context.Context) int64 {
	return i.nowMonotonic()
}

// hostGrants copies the registration's grants into a guest buffer. The
// guest owns the buffer, so the host never calls back into the guest's
// allocator from inside a host function, which not every guest runtime
// supports. A buffer that is too small is left untouched and the guest is
// told the length it needs.
func (i *Instance) hostGrants(_ context.Context, mod api.Module, ptr, capacity uint32) int32 {
	length := uint32(len(i.grants))
	if capacity < length {
		return int32(length)
	}
	if length > 0 && !mod.Memory().Write(ptr, i.grants) {
		return -1
	}
	return int32(length)
}

// hostApplyBegin opens a desired-set transaction.
//
// Transactions exist because a desired set does not fit in one call: a
// large set is chunked, and the host must know when the guest has finished
// declaring before it computes a diff. A generation of 0 means the host
// refused to open one.
func (i *Instance) hostApplyBegin(ctx context.Context, kind int32) int64 {
	if kind < 0 || ctx.Err() != nil {
		return 0
	}
	gen, err := i.ops.ApplyBegin(uint32(kind))
	if err != nil {
		i.applyLog.Warn(i.logger, "plugin apply_begin failed", err.Error(), zap.Int32("kind", kind))
		return 0
	}
	return int64(gen)
}

// hostApplyPut appends a chunk of the declared set to an open transaction.
// Nothing is applied here: a chunk that arrives and then a guest that
// traps must leave the data plane untouched.
func (i *Instance) hostApplyPut(ctx context.Context, mod api.Module, generation int64, ptr, length int32) int32 {
	if generation <= 0 || ctx.Err() != nil {
		return StatusInvalid
	}
	invalid := func() int32 {
		if r, ok := i.ops.(PutRefuser); ok {
			r.RefusePut(uint64(generation), "invalid apply_put buffer")
		}
		return StatusInvalid
	}
	if length < 0 {
		return invalid()
	}
	if int(length) > i.limits.MaxBufferBytes {
		RefusePut(i.ops, &i.applyLog, i.logger, uint64(generation), int(length), i.limits.MaxBufferBytes)
		return StatusInvalid
	}
	var chunk []byte
	if length > 0 {
		raw, ok := mod.Memory().Read(uint32(ptr), uint32(length))
		if !ok {
			return invalid()
		}
		// Copy: the transaction outlives this call, and linear memory
		// moves when the guest grows it.
		chunk = append([]byte(nil), raw...)
	}
	if err := i.ops.ApplyPut(uint64(generation), chunk); err != nil {
		i.applyLog.Warn(i.logger, "plugin apply_put failed", err.Error())
		return StatusInvalid
	}
	return StatusOK
}

// hostApplyCommit reconciles what the transaction accumulated. This is the
// only point at which a plugin's declaration reaches the data plane.
//
// A call whose budget ran out has its module closed by wazero on another
// goroutine, and the guest may still reach this before that close stops
// it: such a commit is discarded, as a guest that trapped leaves its open
// transaction unapplied.
func (i *Instance) hostApplyCommit(ctx context.Context, generation int64) int32 {
	if generation <= 0 {
		return StatusInvalid
	}
	if err := ctx.Err(); err != nil {
		i.ops.ApplyAbort(uint64(generation))
		i.applyLog.Warn(i.logger, "plugin apply_commit after its call ended", err.Error())
		return StatusInternal
	}
	if err := ApplyCommit(ctx, i.ops, uint64(generation)); err != nil {
		status := commitStatus(err)
		if status == StatusWaiting {
			i.applyLog.Warn(i.logger, "plugin apply_commit accepted with routes waiting", err.Error())
			return status
		}
		i.applyLog.Warn(i.logger, "plugin apply_commit failed", err.Error())
		return status
	}
	return StatusOK
}

// hostApplyAbort discards an open transaction.
func (i *Instance) hostApplyAbort(_ context.Context, generation int64) {
	if generation <= 0 {
		return
	}
	i.ops.ApplyAbort(uint64(generation))
}

// commitStatus maps a commit failure onto the status the guest sees. A
// plugin can act on "another owner holds this key" -- by narrowing its own
// set -- so that case is distinguished from a host-side failure it can do
// nothing about.
func commitStatus(err error) int32 {
	var accepted interface{ Accepted() bool }
	if errors.As(err, &accepted) && accepted.Accepted() {
		return StatusWaiting
	}
	if isDenied(err) {
		return StatusDenied
	}
	return StatusInternal
}

// compile-time check that the runtime builder shape is what we expect.
var _ = wazero.NewRuntimeConfig

// Query runs inside the caller's budget, including time spent in the kernel.
func Query(ctx context.Context, ops HostOps, request []byte, limit int) ([]byte, int64) {
	if ctx == nil || ctx.Err() != nil {
		return nil, -3
	}
	if len(request) > limit {
		return nil, -1
	}
	q, ok := ops.(interface {
		Query(context.Context, []byte, int) ([]byte, int64)
	})
	if !ok {
		return nil, -2
	}
	ctx, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	return q.Query(ctx, request, limit)
}

func (i *Instance) hostQuery(ctx context.Context, mod api.Module, ptr, n, out, capacity uint32) int64 {
	req, ok := mod.Memory().Read(ptr, n)
	if !ok {
		return -1
	}
	data, status := Query(ctx, i.ops, req, i.limits.MaxBufferBytes)
	if status < 0 {
		return status
	}
	if len(data) > 0 && len(data) <= int(capacity) && !mod.Memory().Write(out, data) {
		return -1
	}
	return int64(len(data))
}
