package apply

import (
	"errors"

	"go.uber.org/zap"
	"golang.org/x/sys/unix"
)

// roomCanCure reports whether a write failed because a map was full, the one
// failure that removing another entry may cure: a full hash map refuses a new
// key with E2BIG, a full LPM trie with ENOSPC. Any other failure (an entry
// another owner holds, an entry that cannot be built, another error of the
// kernel) is not waiting for room. It is retried with the failure's own
// series of tracked passes, not at every removal.
func roomCanCure(err error) bool {
	return errors.Is(err, unix.E2BIG) || errors.Is(err, unix.ENOSPC)
}

// roomWaiters indexes writes that can benefit from a removal. A removal
// checks len without walking the destinations or even all failed writes.
// The table lock protects the index along with the entries themselves.
type roomWaiters[K comparable] map[K]struct{}

func (w *roomWaiters[K]) record(key K, err error) {
	if !roomCanCure(err) {
		delete(*w, key)
		return
	}
	if *w == nil {
		*w = make(roomWaiters[K])
	}
	(*w)[key] = struct{}{}
}

// failureNote is how the write of one entry last failed, so that a write that
// fails the same way pass after pass is logged at Error once, at its first
// failure, and again when its error changes. The retry's summary of each pass
// counts it meanwhile. The zero value records no failure.
type failureNote string

// log logs msg with err at Error level when it is not the failure n records,
// and at Debug level when it is, and records it.
func (n *failureNote) log(logger *zap.Logger, msg string, err error, fields ...zap.Field) {
	fields = append(fields, zap.Error(err))
	s := failureNote(msg + ": " + err.Error())
	if *n == s {
		logger.Debug(msg, fields...)
		return
	}
	*n = s
	logger.Error(msg, fields...)
}

// clear records that the entry was written (or removed) as wanted, so that
// its next failure is logged.
func (n *failureNote) clear() { *n = "" }
