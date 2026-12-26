package bpf

import (
	"errors"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// putLPM writes value at key of mp. On an LPM trie it also writes over a
// key that is there while the trie is full: kernels without "bpf: Handle
// in-place update for full LPM trie correctly" (before 6.13, 6.12.5 and
// 6.6.66) refuse every update of a trie that holds max_entries keys with
// ENOSPC, the update of a key the trie holds too. Then the key, if the trie
// holds it, is deleted and written again; in between, a lookup of its
// addresses finds a covering prefix or nothing. When that write fails too,
// the old value is put back if putBack is set. lost reports that the key had
// an entry before the call and has none after it. The caller holds the lock
// every writer of mp takes, so no other write takes the slot the delete
// frees. A full trie and a new key fail with ENOSPC as before.
func (m *MapOperations) putLPM(mp *ebpf.Map, key, value any, putBack bool) (lost bool, err error) {
	err = m.lpmPut(mp, key, value)
	if err == nil || !errors.Is(err, unix.ENOSPC) || mp.Type() != ebpf.LPMTrie {
		return false, err
	}
	old, lerr := mp.LookupBytes(key) // the key's own value if the trie holds it
	if lerr != nil || old == nil {
		return false, err
	}
	return m.replaceFullLPM(mp, key, value, old, putBack, err)
}

// replaceFullLPM is the delete and write of putLPM, for the old value read.
func (m *MapOperations) replaceFullLPM(mp *ebpf.Map, key, value, old any, putBack bool, err error) (bool, error) {
	if existed, derr := deleteMapKeyExisted(mp, key); derr != nil || !existed {
		return false, err
	}
	if err = m.lpmPut(mp, key, value); err == nil {
		return false, nil
	}
	if !putBack {
		return true, err
	}
	if rerr := m.lpmPut(mp, key, old); rerr != nil {
		return true, errors.Join(err, rerr)
	}
	return false, err
}

// lpmPut is one write of putLPM (lpmPutFault lets tests fail it, as a full
// trie on an older kernel does).
func (m *MapOperations) lpmPut(mp *ebpf.Map, key, value any) error {
	if m.lpmPutFault != nil {
		if err := m.lpmPutFault(mp); err != nil {
			return err
		}
	}
	return mp.Put(key, value)
}
