package apply

import (
	"errors"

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
