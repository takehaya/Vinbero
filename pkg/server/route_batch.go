package server

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
)

// routeBatch is one route RPC's work on its service's saved records: the
// MupService and SrPolicyService RPCs and the BgpRouteService advertise and
// withdraw RPCs. Each entry of the request changes the records in memory and
// registers how to take the change back (change); runRouteBatch then saves
// the records once for the whole request, where a save per entry rewrote and
// synced the whole state file for every route.
//
// When that save fails, every change is taken back, newest first: the
// records, and BGP and the data plane through each change's revert, and
// every entry that made a change reports the failure. A withdraw or delete
// removes its record before the save and withdraws only after it (after),
// so a route leaves BGP only once its removal is on disk; an after whose
// withdraw fails puts the record back (reinserted), and the batch saves once
// more.
//
// A daemon that stops in the middle of a request may lose that request's
// changes, never one saved before it.
type routeBatch struct {
	// Optional incremental save when exactly one record changed. A
	// reinsert after a failed withdrawal always saves the full set.
	saveOne func() error
	// The store can keep reinserted records even on a write failure.
	saveAgain func() error

	cur     int
	changes []routeChange
	afters  []routeAfter
	resave  []int
	claimed map[any]int
	aliases []routeAlias
	// owned holds the unrestored lists (dropUnrestored) the request has a
	// copy of its own of.
	owned map[any]struct{}
	// T2ST deletes look up unrestored keys of both services under opMu.
	localT2ST, otherT2ST unrestoredT2ST
}

// routeAlias is an entry that names the key of an earlier entry of a
// delete or withdraw request, and reports that entry's result.
type routeAlias struct {
	entry, of int
	result    func(error) error
}

type routeChange struct {
	entry  int
	undo   func()
	revert func(context.Context) error
}

type routeAfter struct {
	entry int
	run   func(context.Context) error
}

// change registers a change the current entry made to the records. undo
// puts the records back; revert, if not nil, puts BGP and the data plane
// back.
func (b *routeBatch) change(undo func(), revert func(context.Context) error) {
	b.changes = append(b.changes, routeChange{entry: b.cur, undo: undo, revert: revert})
}

// after registers work of the current entry that waits for the save, such
// as the withdraw of a route whose record it removed. The error run returns
// is the entry's.
func (b *routeBatch) after(run func(context.Context) error) {
	b.afters = append(b.afters, routeAfter{entry: b.cur, run: run})
}

// claim takes key for the current entry of a delete or withdraw request.
// When an earlier entry took it, claim returns that entry and false: the
// current entry changes nothing and reports the earlier entry's result
// (sameAs), since the withdraws wait for the save and the earlier entry's
// outcome is not known yet.
func (b *routeBatch) claim(key any) (int, bool) {
	if first, ok := b.claimed[key]; ok {
		return first, false
	}
	if b.claimed == nil {
		b.claimed = make(map[any]int)
	}
	b.claimed[key] = b.cur
	return b.cur, true
}

// sameAs has the current entry report the result of entry of, through
// result when it is not nil.
func (b *routeBatch) sameAs(of int, result func(error) error) {
	b.aliases = append(b.aliases, routeAlias{entry: b.cur, of: of, result: result})
}

// reinserted says that the running after put its entry's record back, so
// the records are saved again.
func (b *routeBatch) reinserted() { b.resave = append(b.resave, b.cur) }

// dropUnrestored removes the records match selects from *list, a table's
// unrestored records, for the batch b and returns them. The caller holds mu,
// which guards *list. A nil match means the key is known to be absent.
//
// The first entry of the request that removes a record keeps *list as it
// was and gives the request a copy of its own, which this entry and the
// later ones filter in place; a failed save puts back the list kept. A
// request so holds two copies of the list at most, whatever its entries
// match, where keeping the list as each entry found it held one copy per
// entry until the save. The list goes back as it was, order and all: the
// order is the saved file's, and among the records of one MUP route key a
// restart keeps the last one that restores (restoreLastOf).
func dropUnrestored[V any](b *routeBatch, mu sync.Locker, list *[]V, match func(V) bool) []V {
	if match == nil {
		return nil
	}
	first := slices.IndexFunc(*list, match)
	if first < 0 {
		return nil
	}
	if _, ok := b.owned[list]; ok {
		// The entry made a change, so it reports a failed save; the first
		// entry's change puts the list back.
		b.change(func() {}, nil)
	} else {
		before := *list
		*list = slices.Clone(before)
		if b.owned == nil {
			b.owned = make(map[any]struct{})
		}
		b.owned[list] = struct{}{}
		b.change(func() {
			mu.Lock()
			*list = before
			mu.Unlock()
		}, nil)
	}
	l := *list
	kept := l[:first]
	var removed []V
	for _, v := range l[first:] {
		if match(v) {
			removed = append(removed, v)
			continue
		}
		kept = append(kept, v)
	}
	clear(l[len(kept):])
	*list = kept
	return removed
}

// runRouteBatch applies items under opMu, one call of apply each, and saves
// the records once (save). It returns the error of each item, in order. An
// item that comes after the request's context ended is not applied and
// reports why; the items applied before it are saved, since they are in BGP
// already.
func runRouteBatch[T any](ctx context.Context, opMu *sync.Mutex, items []T, apply func(context.Context, *routeBatch, T) error, save func() error) []error {
	opMu.Lock()
	defer opMu.Unlock()
	errs := make([]error, len(items))
	b := &routeBatch{saveAgain: save}
	for i, item := range items {
		if err := ctx.Err(); err != nil {
			for j := i; j < len(items); j++ {
				errs[j] = fmt.Errorf("not applied: %w", err)
			}
			break
		}
		b.cur = i
		errs[i] = apply(ctx, b, item)
	}
	// What follows finishes or takes back what is in BGP already, so it
	// does not stop when the client goes away.
	ctx = context.WithoutCancel(ctx)
	defer b.resolveAliases(errs)
	if len(b.changes) > 0 {
		commit := save
		if len(b.changes) == 1 && b.saveOne != nil {
			commit = b.saveOne
		}
		if err := commit(); err != nil {
			b.revertAll(ctx, errs, err)
			return errs
		}
	}
	for _, a := range b.afters {
		b.cur = a.entry
		if err := a.run(ctx); err != nil {
			errs[a.entry] = errors.Join(errs[a.entry], err)
		}
	}
	if len(b.resave) > 0 {
		if err := b.saveAgain(); err != nil {
			for _, e := range b.resave {
				errs[e] = errors.Join(errs[e], fmt.Errorf("save the record put back: %w", err))
			}
		}
	}
	return errs
}

// resolveAliases gives each entry that repeated an earlier entry's key that
// entry's result.
func (b *routeBatch) resolveAliases(errs []error) {
	for _, a := range b.aliases {
		err := errs[a.of]
		if a.result != nil {
			err = a.result(err)
		}
		errs[a.entry] = err
	}
}

// revertAll takes back every change, newest first, after the save failed
// with err. Each entry that made a change or waited for the save (after)
// reports err: none of the afters runs, as one may withdraw a route whose
// record an earlier entry removed and the revert put back.
func (b *routeBatch) revertAll(ctx context.Context, errs []error, err error) {
	for _, c := range b.changes {
		errs[c.entry] = err
	}
	for _, a := range b.afters {
		errs[a.entry] = err
	}
	for i := len(b.changes) - 1; i >= 0; i-- {
		c := b.changes[i]
		c.undo()
		if c.revert == nil {
			continue
		}
		if rbErr := c.revert(ctx); rbErr != nil {
			errs[c.entry] = errors.Join(errs[c.entry], rbErr)
		}
	}
}

// batchResults splits items into those that succeeded and the operation
// errors of the others, by the errors runRouteBatch returned.
func batchResults[T any](items []T, errs []error, trigger func(T) string) ([]T, []*v1.OperationError) {
	ok := make([]T, 0, len(items))
	opErrs := make([]*v1.OperationError, 0)
	for i, item := range items {
		if errs[i] != nil {
			opErrs = append(opErrs, &v1.OperationError{TriggerPrefix: trigger(item), Reason: errs[i].Error()})
			continue
		}
		ok = append(ok, item)
	}
	return ok, opErrs
}
