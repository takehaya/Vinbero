package native

import (
	"context"
	"errors"
	"math"
	"time"

	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	"github.com/takehaya/vinbero/sdk/go/cplane"
	"go.uber.org/zap"
)

// host preserves the guest Host transport and status semantics. PluginOps owns
// all capability, scope, quota and ownership validation behind this adapter.
type host struct {
	ops                  wasm.HostOps
	grants               []byte
	logger               *zap.Logger
	limit                int
	active               context.Context
	logWindow            time.Time
	logCount, logDropped int
	// applyLog bounds the warnings a refused apply call writes.
	applyLog wasm.RepeatLog
}

// client is the SDK client a controller declares through. Its chunks fit
// the buffer limit, which the host enforces on each put.
func (h *host) client() *cplane.Client {
	return &cplane.Client{Host: h, MaxChunkBytes: min(h.limit, wasm.SDKChunkBytes)}
}

// Grants decodes the same PluginGrants bytes a WASM guest reads through
// vinbero.grants, so both backends hand the controller identical values.
func (h *host) Grants() (cplane.Grants, error) { return cplane.DecodeGrants(h.grants) }

// Features reports what the host implements, the bitmap a WASM guest reads
// through vinbero.input_features.
func (h *host) Features() uint64 { return wasm.HostFeatures }

func (h *host) canceled() bool { return h.active == nil || h.active.Err() != nil }

func (h *host) Begin(kind cplane.Kind) uint64 {
	if h.canceled() {
		return 0
	}
	generation, err := h.ops.ApplyBegin(uint32(kind))
	if err != nil {
		h.applyLog.Warn(h.logger, "plugin apply_begin failed", err.Error(), zap.Uint32("kind", uint32(kind)))
		return 0
	}
	return generation
}

func (h *host) Put(generation uint64, chunk []byte) cplane.Status {
	if h.canceled() || generation == 0 || generation > math.MaxInt64 {
		return cplane.StatusInvalid
	}
	if len(chunk) > h.limit {
		wasm.RefusePut(h.ops, &h.applyLog, h.logger, generation, len(chunk), h.limit)
		return cplane.StatusInvalid
	}
	if err := h.ops.ApplyPut(generation, append([]byte(nil), chunk...)); err != nil {
		h.applyLog.Warn(h.logger, "plugin apply_put failed", err.Error())
		return cplane.StatusInvalid
	}
	return cplane.StatusOK
}

func (h *host) Commit(generation uint64) cplane.Status {
	if generation == 0 || generation > math.MaxInt64 {
		return cplane.StatusInvalid
	}
	if h.canceled() {
		h.ops.ApplyAbort(generation)
		return cplane.StatusInternal
	}
	if err := wasm.ApplyCommit(h.active, h.ops, generation); err != nil {
		var accepted interface{ Accepted() bool }
		if errors.As(err, &accepted) && accepted.Accepted() {
			h.applyLog.Warn(h.logger, "plugin apply_commit accepted with routes waiting", err.Error())
			return cplane.StatusWaiting
		}
		h.applyLog.Warn(h.logger, "plugin apply_commit failed", err.Error())
		var denied interface{ Denied() bool }
		if errors.As(err, &denied) && denied.Denied() {
			return cplane.StatusDenied
		}
		return cplane.StatusInternal
	}
	return cplane.StatusOK
}

func (h *host) Abort(generation uint64) {
	if generation > 0 && generation <= math.MaxInt64 {
		h.ops.ApplyAbort(generation)
	}
}

// These limits match wasm/host.go. Calls are serialized by Instance.mu.
func (h *host) log(level cplane.LogLevel, message string) {
	if !h.logAllowed() {
		return
	}
	if len(message) > 4096 {
		h.logger.Warn("plugin log rejected: message too long", zap.Int("length", len(message)), zap.Int("limit", 4096))
		return
	}
	h.ops.Log(int32(level), message)
}

// logAllowed is the plugin's log budget, which the warnings of its refused
// apply calls spend as well (applyLog).
func (h *host) logAllowed() bool {
	now := time.Now()
	if now.Sub(h.logWindow) >= time.Second {
		if h.logDropped > 0 {
			h.logger.Warn("dropped log lines from a plugin writing faster than the limit", zap.Int("dropped", h.logDropped))
		}
		h.logWindow, h.logCount, h.logDropped = now, 0, 0
	}
	if h.logCount >= 64 {
		h.logDropped++
		return false
	}
	h.logCount++
	return true
}

// A page timeout is retryable. Once the outer call expires, unwind to
// Instance.call even if the controller keeps retrying in a loop.
type queryCanceled struct{ err error }

func (h *host) Query(request []byte) ([]byte, int64) {
	if h.active != nil {
		if err := h.active.Err(); err != nil {
			panic(queryCanceled{err})
		}
	}
	return wasm.Query(h.active, h.ops, request, h.limit)
}
