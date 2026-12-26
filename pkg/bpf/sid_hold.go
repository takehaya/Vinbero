package bpf

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"

	"github.com/takehaya/vinbero/pkg/sidhold"
)

// A removed SID's address can be kept (held) for what it was installed for,
// so that no other installer takes its traffic for the hold time. The held
// key stays in sid_function_map as the held marker, which dispatches
// nothing; sid_function_ident_map holds, per key, the owner tag and the
// identity (package sidhold) that may take it back. The hold time is zero
// until it is configured: then a removal deletes as before, and the
// identity rows are written but refuse nothing.

// minHeldSidPrefixLen is the shortest SID whose removal is held. The held
// marker drops every vrf 0 IPv6 packet its key covers that no longer SID
// matches, so a hold of ::/0 or of a short prefix would drop the traffic
// to every address under it, SRv6 or not, for the whole hold. The SIDs of
// the usual locators are /48 or longer (the uN, uT and End.LBS of an F3216
// uSID locator are /48); a shorter SID, which a classic locator with a
// short prefix or a REPLACE-C-SID locator with a short block can give, is
// deleted at once at any hold time.
const minHeldSidPrefixLen = 48

// sidHoldable reports whether the removal of the SID at key is held.
func sidHoldable(key *LpmKeyV6) bool { return key.Prefixlen >= minHeldSidPrefixLen }

// SidIdentMapName is the pin name of the identity rows, next to the pinned
// maps of the collection.
const SidIdentMapName = "sid_function_ident_map"

// sidIdentReplacingSuffix names the copy of the identity rows a resize pins
// beside them before it renames it over them (bpffs refuses names with a
// dot).
const sidIdentReplacingSuffix = "_new"

// sidIdentBytes bounds a stored identity (with its terminating zero).
const sidIdentBytes = 128

// sidIdentRow is one row of sid_function_ident_map.
type sidIdentRow struct {
	Owner    [auxOwnerTagBytes]byte
	Identity [sidIdentBytes]byte
}

// heldSidEntry is the value of a held key: action 0 has no program, and no
// SID is written with flavor 0xFF.
var heldSidEntry = SidFunctionEntry{Flavor: 0xFF}

// ErrSIDHeld refuses an install at a key held for another identity, under
// a held key of another identity, or over a live SID of another identity.
var ErrSIDHeld = errors.New("SID address held")

// ErrBadSIDIdentity refuses an identity that is not printable ASCII.
var ErrBadSIDIdentity = errors.New("SID identity is not printable ASCII")

// ErrHeldMarkerEntry refuses an install of the held marker's value
// (action 0, flavor 0xFF, no aux): the data plane drops it as a held address.
var ErrHeldMarkerEntry = errors.New("action 0 with flavor 0xFF and no aux is reserved for a held SID address")

// ErrSIDNotHeld: the released prefix is not a held key.
var ErrSIDNotHeld = errors.New("SID address not held")

// SIDHeldError says which key refused an install, and for whom it is kept.
type SIDHeldError struct {
	Prefix   string
	Owner    OwnerTag         // empty: unknown
	Identity sidhold.Identity // empty: unknown, held from everyone
	Until    time.Time        // zero: a live SID
}

func (e *SIDHeldError) Error() string {
	holder := "everyone (its installer is unknown)"
	if e.Identity != "" {
		holder = fmt.Sprintf("%s (owner %s)", e.Identity, e.Owner)
	}
	if e.Until.IsZero() {
		return fmt.Sprintf("%v: %s is installed for %s", ErrSIDHeld, e.Prefix, holder)
	}
	return fmt.Sprintf("%v: %s is held for %s until %s; release it with `vinbero sid hold release %s`",
		ErrSIDHeld, e.Prefix, holder, e.Until.Format(time.RFC3339), e.Prefix)
}

func (e *SIDHeldError) Unwrap() error { return ErrSIDHeld }

// SidHold is one held key as ListSidHolds reports it.
type SidHold struct {
	Prefix   string
	Owner    OwnerTag
	Identity sidhold.Identity // empty: unknown, held from everyone
	Until    time.Time
}

// OpenSidIdentities opens the identity rows: from pinDir when it holds
// them, else created (and pinned there; no pin with an empty pinDir), sized
// like sid_function_map. Rows of a map sized otherwise are copied; a row
// that does not fit leaves its key unknown.
func (m *MapOperations) OpenSidIdentities(pinDir string, logger *zap.Logger) error {
	m.sidLogger = logger
	spec := &ebpf.MapSpec{
		Name:       "sid_ident_map",
		Type:       ebpf.Hash,
		KeySize:    uint32(unsafe.Sizeof(LpmKeyV6{})),
		ValueSize:  uint32(unsafe.Sizeof(sidIdentRow{})),
		MaxEntries: m.objs.SidFunctionMap.MaxEntries(),
	}
	if pinDir == "" {
		idents, err := ebpf.NewMap(spec)
		m.sidIdents = idents
		return err
	}
	path := filepath.Join(pinDir, SidIdentMapName)
	old, err := ebpf.LoadPinnedMap(path, nil)
	switch {
	case err == nil && old.KeySize() == spec.KeySize && old.ValueSize() == spec.ValueSize && old.MaxEntries() == spec.MaxEntries:
		m.sidIdents = old
		return nil
	case err != nil && !errors.Is(err, os.ErrNotExist):
		return fmt.Errorf("open %s: %w", path, err)
	}
	idents, err := ebpf.NewMap(spec)
	if err != nil {
		return err
	}
	if old != nil {
		return m.replaceSidIdents(old, idents, path, logger)
	}
	if err := idents.Pin(path); err != nil {
		_ = idents.Close()
		return fmt.Errorf("pin %s: %w", path, err)
	}
	m.sidIdents = idents
	return nil
}

// replaceSidIdents copies the old rows into idents, pins idents beside
// them and renames it over them in one step: every failure returns with the
// old rows still pinned at path, and the start fails (F11).
func (m *MapOperations) replaceSidIdents(old, idents *ebpf.Map, path string, logger *zap.Logger) error {
	defer old.Close()
	fail := func(err error) error {
		_ = idents.Close()
		return err
	}
	lost, err := copySidIdents(old, idents)
	if err != nil {
		return fail(fmt.Errorf("copy %s: %w", path, err))
	}
	next := path + sidIdentReplacingSuffix
	_ = os.Remove(next) // a pin left by a stop between the two steps below
	if err := idents.Pin(next); err != nil {
		return fail(fmt.Errorf("pin %s: %w", next, err))
	}
	if err := os.Rename(next, path); err != nil {
		_ = idents.Unpin()
		return fail(fmt.Errorf("replace %s: %w", path, err))
	}
	logger.Info("resized the SID identity rows", zap.Uint32("capacity", idents.MaxEntries()), zap.Int("unknown", lost))
	m.sidIdents = idents
	return nil
}

// copySidIdents copies the rows of from into to and returns how many did
// not fit (or were of another layout), and an error when from could not be
// read to the end.
func copySidIdents(from, to *ebpf.Map) (lost int, err error) {
	if from.KeySize() != to.KeySize() || from.ValueSize() != to.ValueSize() {
		return int(from.MaxEntries()), nil
	}
	var key LpmKeyV6
	var row sidIdentRow
	iter := from.Iterate()
	for iter.Next(&key, &row) {
		if to.Put(&key, &row) != nil {
			lost++
		}
	}
	return lost, iter.Err()
}

// sidIdentRowFor encodes the row of an install, refusing an identity that
// is not printable ASCII; one too long for the row is kept as its kind and
// a SHA-256.
func sidIdentRowFor(owner OwnerTag, id sidhold.Identity) (sidIdentRow, error) {
	var row sidIdentRow
	for i := 0; i < len(id); i++ {
		if id[i] < 0x20 || id[i] > 0x7e {
			return row, fmt.Errorf("%w: %q", ErrBadSIDIdentity, id)
		}
	}
	s := string(id)
	if len(s) >= sidIdentBytes {
		kind, _, _ := strings.Cut(s, ":")
		if len(kind) > 32 {
			kind = "long"
		}
		sum := sha256.Sum256([]byte(s))
		s = kind + ":sha256:" + hex.EncodeToString(sum[:])
	}
	row.Owner = encodeOwnerTag(string(owner))
	copy(row.Identity[:], s)
	return row, nil
}

func (r sidIdentRow) owner() OwnerTag {
	s, _ := decodeOwnerTag(r.Owner[:])
	return OwnerTag(s)
}

func (r sidIdentRow) identity() sidhold.Identity {
	s, _ := decodeOwnerTag(r.Identity[:])
	return sidhold.Identity(s)
}

// names reports whether the row names this install. sidhold.Unknown names
// no one, itself included.
func (r sidIdentRow) names(want sidIdentRow) bool {
	return r == want && r.identity() != sidhold.Unknown
}

func (m *MapOperations) sidIdentRow(key *LpmKeyV6) (sidIdentRow, bool, error) {
	var row sidIdentRow
	if m.sidIdents == nil {
		return row, false, nil
	}
	if err := m.sidIdents.Lookup(key, &row); err != nil {
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return row, false, nil
		}
		return row, false, fmt.Errorf("lookup SID identity: %w", err)
	}
	return row, true, nil
}

func (m *MapOperations) deleteSidIdentRow(key *LpmKeyV6) error {
	if m.sidIdents == nil {
		return nil
	}
	if err := deleteMapKey(m.sidIdents, key); err != nil {
		return fmt.Errorf("delete SID identity: %w", err)
	}
	return nil
}

// sidInstall is how one install proceeds, decided under sidLifecycle
// before anything is written.
type sidInstall struct {
	key          *LpmKeyV6
	owner        OwnerTag
	row          sidIdentRow
	named        bool        // the install names an identity
	writeRow     bool        // a row naming the caller is to be written
	dropRow      bool        // a row names someone else: an identity change, or a row a crash left
	droppedRow   sidIdentRow // the row dropRow deletes, put back while the old entry stays
	newKey       bool
	live         bool             // a live entry is there: old
	old          SidFunctionEntry // put back when its owner row cannot be written
	alreadyOwned bool
	superseded   uint16 // aux index of the live entry it replaces
}

// planSidInstall decides an install of id by owner at key.
func (m *MapOperations) planSidInstall(key *LpmKeyV6, owner OwnerTag, id sidhold.Identity) (*sidInstall, error) {
	named := id != sidhold.Anonymous
	p := &sidInstall{key: key, owner: owner, named: named, writeRow: named && m.sidIdents != nil}
	var err error
	if p.row, err = sidIdentRowFor(owner, id); err != nil {
		return nil, err
	}
	cur, exists, err := m.exactSidFunctionEntry(key)
	if err != nil {
		return nil, err
	}
	if err := m.refuseSidAlias(key); err != nil {
		return nil, err
	}
	row, hasRow, err := m.sidIdentRow(key)
	if err != nil {
		return nil, err
	}
	held := m.sidHeldLocked(key, cur, exists)
	// A held key, at the key or covering it, refuses everyone its row does
	// not name before the owner check: an owner row a removal left there
	// means nothing (H5).
	if held && (!hasRow || !p.named || !row.names(p.row)) {
		return nil, m.heldError(key, row, hasRow)
	}
	if err := m.coveringHold(key, p); err != nil {
		return nil, err
	}
	if p.alreadyOwned, err = checkEntryOwner(m.sidFunctionOwners, key, owner); err != nil {
		return nil, err
	}
	switch {
	case held: // take-back
		p.writeRow = false
	case exists && hasRow && p.named && row.names(p.row): // upsert
		p.writeRow, p.superseded, p.live, p.old = false, cur.AuxIndex, true, cur
	case exists:
		if m.sidHoldTime > 0 && hasRow && !(row.owner() == OwnerRPC && owner == OwnerRPC) {
			return nil, &SIDHeldError{Prefix: lpmKeyV6ToString(key), Owner: row.owner(), Identity: row.identity()}
		}
		p.dropRow, p.droppedRow, p.superseded, p.live, p.old = hasRow, row, cur.AuxIndex, true, cur
	default: // a row here was left by a crash: it goes first, so it can never name the new SID
		p.newKey, p.dropRow = true, hasRow
	}
	return p, nil
}

// sidHeldLocked reports whether key, whose exact entry is cur (exists), is
// held: its entry is the held marker, or it has no entry and its hold is
// kept, after a take-back lost the marker (putSidEntry: the new entry and
// the marker were both refused after the delete). Such a hold keeps its row
// and its time, refuses installs at it and removals as a marker does, keeps
// allocations away (SidAddressUsable: the index of the keys keeps the key
// while the hold lasts, putSidKey), and is listed and released. Packets
// to it find a covering entry or none, an install of a covering prefix is
// not refused (coveringHold would have to read the map for every hold under
// it), and a restart, which finds holds by their marker, ends it.
func (m *MapOperations) sidHeldLocked(key *LpmKeyV6, cur SidFunctionEntry, exists bool) bool {
	if exists {
		return cur == heldSidEntry
	}
	_, kept := m.sidHolds[*key]
	return kept
}

// coveringHold refuses an install under a held key of another identity.
func (m *MapOperations) coveringHold(key *LpmKeyV6, p *sidInstall) error {
	for _, held := range m.heldKeysCovering(key) {
		row, hasRow, err := m.sidIdentRow(&held)
		if err != nil {
			return err
		}
		if !hasRow || !p.named || !row.names(p.row) {
			return m.heldError(&held, row, hasRow)
		}
	}
	return nil
}

// SidFunctionIdentity returns the owner and identity recorded for the SID
// function entry installed exactly at prefix, and whether such an entry
// with an identity row is there. A covering entry of a shorter prefix is
// not it, and neither is an entry whose row is missing.
func (m *MapOperations) SidFunctionIdentity(prefix string) (OwnerTag, sidhold.Identity, bool, error) {
	key, err := buildLpmKeyV6(prefix)
	if err != nil {
		return "", "", false, fmt.Errorf("failed to build LPM key: %w", err)
	}
	m.sidLifecycle.Lock()
	defer m.sidLifecycle.Unlock()
	if _, exists, err := m.exactSidFunctionEntry(key); err != nil || !exists {
		return "", "", false, err
	}
	row, hasRow, err := m.sidIdentRow(key)
	if err != nil || !hasRow {
		return "", "", false, err
	}
	return row.owner(), row.identity(), true, nil
}

// SidAddressUsable reports whether an allocator may hand out the SIDs of
// the function range fn to an install of id by owner (R16). It refuses when a
// held key of another identity covers fn or lies in it, or when a live entry
// of another identity lies in it; the error names that key and whom it is
// for. A held key or live entry whose row names this install does not
// refuse: its own identity takes it back. A live entry shorter than fn (a uN
// locator SID, say) does not refuse either: SIDs inside it are the normal
// layout, and the longer entry wins the lookup.
func (m *MapOperations) SidAddressUsable(fn netip.Prefix, owner OwnerTag, id sidhold.Identity) error {
	rng, err := buildLpmKeyV6(fn.Masked().String())
	if err != nil {
		return err
	}
	want, err := sidIdentRowFor(owner, id)
	if err != nil {
		return err
	}
	named := id != sidhold.Anonymous
	m.sidLifecycle.Lock()
	defer m.sidLifecycle.Unlock()
	for _, held := range m.heldKeysCovering(rng) {
		if err := m.refuseUnlessNamed(&held, want, named, true); err != nil {
			return err
		}
	}
	keys, err := m.sidKeysLocked()
	if err != nil {
		return fmt.Errorf("failed to read the SID function keys: %w", err)
	}
	for _, key := range keys.Subnets(sidKeyPrefix(rng)) {
		held, err := m.sidKeyHeldLocked(&key)
		if err != nil {
			return err
		}
		if err := m.refuseUnlessNamed(&key, want, named, held); err != nil {
			return err
		}
	}
	return nil
}

// sidKeyHeldLocked reports whether key, a key of the index (sidKeysLocked),
// is held. A key whose hold is kept is held without a read of the map: it
// may have no entry (sidHeldLocked), and a lookup of it would answer with a
// covering SID's entry. The caller holds sidLifecycle.
func (m *MapOperations) sidKeyHeldLocked(key *LpmKeyV6) (bool, error) {
	if _, kept := m.sidHolds[*key]; kept {
		return true, nil
	}
	var entry SidFunctionEntry
	if err := m.objs.SidFunctionMap.Lookup(key, &entry); err != nil {
		return false, fmt.Errorf("failed to read SID function %s: %w", lpmKeyV6ToString(key), err)
	}
	return entry == heldSidEntry, nil
}

// refuseUnlessNamed returns the SIDHeldError of key unless its row names
// want; held tells a held key from a live one.
func (m *MapOperations) refuseUnlessNamed(key *LpmKeyV6, want sidIdentRow, named, held bool) error {
	row, hasRow, err := m.sidIdentRow(key)
	if err != nil {
		return err
	}
	if hasRow && named && row.names(want) {
		return nil
	}
	if held {
		return m.heldError(key, row, hasRow)
	}
	e := &SIDHeldError{Prefix: lpmKeyV6ToString(key)}
	if hasRow && row.identity() != sidhold.Unknown {
		e.Owner, e.Identity = row.owner(), row.identity()
	}
	return e
}

func lpmKeyCovers(outer, inner *LpmKeyV6) bool {
	for i := uint32(0); i < outer.Prefixlen; i++ {
		bit := byte(0x80) >> (i % 8)
		if outer.Addr[i/8]&bit != inner.Addr[i/8]&bit {
			return false
		}
	}
	return true
}

func (m *MapOperations) heldError(key *LpmKeyV6, row sidIdentRow, hasRow bool) error {
	e := &SIDHeldError{Prefix: lpmKeyV6ToString(key), Until: m.sidHolds[*key]}
	if hasRow && row.identity() != sidhold.Unknown {
		e.Owner, e.Identity = row.owner(), row.identity()
	}
	return e
}

// writeSidInstall writes p with entry: a row already at the key that names
// someone else goes first, then a new key's row ahead, the owner row and the
// entry (writeOwnerAndEntry), and an existing key's row behind. Rows this
// install added go again when it fails, and a row it deleted comes back
// while the live entry it named is still there; no failure deletes an entry.
// The row goes first so that a crash cannot leave it naming the new entry.
func (m *MapOperations) writeSidInstall(p *sidInstall, entry *SidFunctionEntry) error {
	if p.dropRow {
		if err := m.deleteSidIdentRow(p.key); err != nil {
			return err
		}
	}
	rowAdded := false
	if p.writeRow && p.newKey {
		if err := m.sidIdents.Put(p.key, &p.row); err != nil {
			if m.sidHoldTime > 0 {
				return m.sidCapacityError("SID identity", err)
			}
			m.sidLog().Warn("SID identity not written; the SID is unknown", zap.String("prefix", lpmKeyV6ToString(p.key)), zap.Error(err))
		} else {
			rowAdded = true
		}
	}
	if err := m.writeOwnerAndEntry(p, entry); err != nil {
		if rowAdded {
			_ = m.deleteSidIdentRow(p.key)
		}
		m.restoreDroppedRow(p)
		var w sidWriteError
		if errors.As(err, &w) {
			return m.sidCapacityError(w.what, w.err)
		}
		return err
	}
	delete(m.sidHolds, *p.key)
	if p.writeRow && !p.newKey {
		if err := m.sidIdents.Put(p.key, &p.row); err != nil {
			m.sidLog().Warn("SID identity not written; the SID is unknown", zap.String("prefix", lpmKeyV6ToString(p.key)), zap.Error(err))
		}
	}
	if p.owner != OwnerBuiltin && !p.live {
		m.warnShadowedServiceLocked(p.key)
	}
	return nil
}

// restoreDroppedRow puts back the identity row a failed install of p deleted
// in front of a live entry that is still there, so that entry keeps its
// identity: its removal holds it for its owner, who can install over it.
func (m *MapOperations) restoreDroppedRow(p *sidInstall) {
	if !p.dropRow || !p.live {
		return
	}
	cur, exists, err := m.exactSidFunctionEntry(p.key)
	if err == nil && (!exists || cur != p.old) {
		return // the entry is not the one the row named
	}
	if err == nil {
		err = m.sidIdents.Put(p.key, &p.droppedRow)
	}
	if err != nil {
		m.sidLog().Warn("SID identity not put back after a failed install; the SID is unknown",
			zap.String("prefix", lpmKeyV6ToString(p.key)), zap.Error(err))
	}
}

// writeOwnerAndEntry writes the caller's owner row, unless it is there, and
// the entry. Where no live entry is, the owner row goes first: a crash leaves
// a row the start deletes. Over a live entry without one it goes after, and
// a failure puts the old entry back: no crash or failure attributes an entry
// to a caller that did not write it, and none deletes one. A new key's
// identity row, if any, is deleted by the caller before the error counts
// rows (sidCapacityError).
func (m *MapOperations) writeOwnerAndEntry(p *sidInstall, entry *SidFunctionEntry) error {
	switch {
	case p.alreadyOwned:
		if err := m.putSidEntry(p.key, entry); err != nil {
			return sidWriteError{"SID function entry", err}
		}
		return nil
	case p.live:
		if err := m.putSidEntry(p.key, entry); err != nil {
			return sidWriteError{"SID function entry", err}
		}
		if err := m.sidFunctionOwners.Put(p.key, p.owner); err != nil {
			if rerr := m.putSidEntry(p.key, &p.old); rerr != nil {
				// The old entry's builtin aux index, if any, is no longer
				// referred to; ReleaseDueAux frees it.
				m.auxCollectPending = true
				m.sidLog().Error("SID entry not put back after a failed owner row; the new entry stays, without an owner row",
					zap.String("prefix", lpmKeyV6ToString(p.key)), zap.Error(rerr))
				err = fmt.Errorf("%w (the new entry stays without an owner row: put-back failed: %v)", err, rerr)
			}
			return sidWriteError{"SID function owner", err}
		}
		return nil
	}
	if err := m.sidFunctionOwners.Put(p.key, p.owner); err != nil {
		return sidWriteError{"SID function owner", err}
	}
	if err := m.putSidEntry(p.key, entry); err != nil {
		_ = m.sidFunctionOwners.Delete(p.key)
		return sidWriteError{"SID function entry", err}
	}
	return nil
}

// putSidEntry writes the entry of an install or an in-place change
// (sidPutFault lets tests fail it). A full map on an older kernel takes the
// change of a live key by a delete and a write (putLPM); if neither the new
// entry nor the old one can be written after the delete, the key has no
// entry, and the aux index the old one referred to is freed by
// ReleaseDueAux. The caller holds sidLifecycle.
func (m *MapOperations) putSidEntry(key *LpmKeyV6, e *SidFunctionEntry) error {
	if m.sidPutFault != nil {
		if err := m.sidPutFault(e); err != nil {
			return err
		}
	}
	lost, err := m.putSidKey(key, e, true)
	if lost {
		m.auxCollectPending = true
		m.sidLog().Error("SID entry or held marker removed: the full sid_function_map took neither the new entry nor the old one back",
			zap.String("prefix", lpmKeyV6ToString(key)), zap.Error(err))
		err = fmt.Errorf("%w (the key has no entry now: its old one could not be put back)", err)
	}
	return err
}

// auxReferencedAt reads the entry now at key and reports whether it refers
// to aux index idx. A failed read counts as yes (H15): the index stays
// allocated, and ReleaseDueAux frees it once a scan finds no entry that
// refers to it. The caller holds sidLifecycle.
func (m *MapOperations) auxReferencedAt(key *LpmKeyV6, idx uint32) bool {
	cur, exists, err := m.exactSidFunctionEntry(key)
	if err != nil {
		m.auxCollectPending = true
		return true
	}
	return exists && uint32(cur.AuxIndex) == idx
}

// sidWriteError is a failed write; writeSidInstall turns it into a
// sidCapacityError once the install's own rows are gone.
type sidWriteError struct {
	what string
	err  error
}

func (e sidWriteError) Error() string { return e.what + ": " + e.err.Error() }

// holdSidLocked replaces the live entry cur at key by the held marker and
// starts its hold; the identity row stays. Steps after the marker that fail
// are logged; an aux index whose grant is not withdrawn stays allocated and
// is tried again by ReleaseDueAux. A full map on an older kernel takes the
// marker by a delete and a write (putLPM); when the write fails after the
// delete, the SID is removed without a hold (unheldSidLocked). gone reports
// that the live entry is no longer there, also with an error.
func (m *MapOperations) holdSidLocked(key *LpmKeyV6, cur SidFunctionEntry) (gone bool, err error) {
	lost, err := m.putSidKey(key, &heldSidEntry, false)
	if lost {
		return true, m.unheldSidLocked(key, cur, err)
	}
	if err != nil {
		return false, fmt.Errorf("hold SID function entry: %w", err)
	}
	m.forgetReplaceServiceLocked(key)
	m.sidHolds[*key] = m.sidNow().Add(m.sidHoldTime)
	// H15: under the SID lock, the marker write that just succeeded is the
	// read of the entry; it no longer refers to this index.
	m.releaseAux(key, uint32(cur.AuxIndex))
	if err := m.sidFunctionOwners.Delete(key); err != nil {
		m.sidLog().Warn("SID held; cleanup incomplete", zap.String("prefix", lpmKeyV6ToString(key)), zap.Error(err))
	}
	return true, nil
}

// unheldSidLocked finishes the removal of the live entry cur, whose key
// holdSidLocked deleted but could not write the held marker at (err): as a
// removal without a hold, it releases the aux index and deletes the owner
// and identity rows. A failed owner-row delete is returned, as a plain
// removal returns it, so the caller can try the removal again.
func (m *MapOperations) unheldSidLocked(key *LpmKeyV6, cur SidFunctionEntry, err error) error {
	m.sidLog().Warn("SID removed without a hold: the held marker could not be written",
		zap.String("prefix", lpmKeyV6ToString(key)), zap.Error(err))
	m.releaseAux(key, uint32(cur.AuxIndex))
	if err := m.deleteSidOwnerRow(key); err != nil {
		return fmt.Errorf("failed to delete SID function owner: %w", err)
	}
	if err := m.deleteSidIdentRow(key); err != nil {
		m.sidLog().Warn("SID identity row left after a removal", zap.String("prefix", lpmKeyV6ToString(key)), zap.Error(err))
	}
	return nil
}

// endSidHoldLocked ends the hold of key: the entry goes only if it is still
// the held marker (with an owner row left by a failed removal step), then
// the identity row.
func (m *MapOperations) endSidHoldLocked(key *LpmKeyV6) error {
	cur, exists, err := m.exactSidFunctionEntry(key)
	if err != nil {
		return err
	}
	if exists && cur != heldSidEntry {
		delete(m.sidHolds, *key) // taken back
		return nil
	}
	// An owner row a removal could not delete (holdSidLocked) goes first, so
	// it cannot outlive the hold and refuse the next owner.
	if err := m.sidFunctionOwners.Delete(key); err != nil {
		return fmt.Errorf("delete the owner row of a held SID: %w", err)
	}
	if exists {
		if err := deleteMapKey(m.objs.SidFunctionMap, key); err != nil {
			return fmt.Errorf("delete held SID: %w", err)
		}
	}
	m.sidKeyDeleted(key) // also a hold without its marker, kept in the index
	delete(m.sidHolds, *key)
	return m.deleteSidIdentRow(key)
}

// ReleaseSidHold ends the hold of prefix now.
func (m *MapOperations) ReleaseSidHold(prefix string) error {
	key, err := buildLpmKeyV6(prefix)
	if err != nil {
		return err
	}
	m.sidLifecycle.Lock()
	defer m.sidLifecycle.Unlock()
	cur, exists, err := m.exactSidFunctionEntry(key)
	if err != nil {
		return err
	}
	if !m.sidHeldLocked(key, cur, exists) {
		return fmt.Errorf("%w: %s", ErrSIDNotHeld, prefix)
	}
	row, _, _ := m.sidIdentRow(key)
	m.sidLog().Info("SID hold released", zap.String("prefix", prefix), zap.String("identity", string(row.identity())),
		zap.Duration("remaining", time.Until(m.sidHolds[*key])))
	return m.endSidHoldLocked(key)
}

// ListSidHolds returns the held keys.
func (m *MapOperations) ListSidHolds() ([]SidHold, error) {
	m.sidLifecycle.Lock()
	defer m.sidLifecycle.Unlock()
	held, all, err := m.scanSidKeys()
	if err != nil {
		return nil, err
	}
	for key := range m.sidHolds {
		if _, ok := all[key]; !ok { // a hold without its marker (sidHeldLocked)
			held = append(held, key)
		}
	}
	out := make([]SidHold, 0, len(held))
	for _, key := range held {
		row, _, err := m.sidIdentRow(&key)
		if err != nil {
			return nil, err
		}
		out = append(out, SidHold{Prefix: lpmKeyV6ToString(&key), Owner: row.owner(), Identity: row.identity(), Until: m.sidHolds[key]})
	}
	return out, nil
}

// ReleaseAllSidHolds ends every hold now and returns how many ended.
func (m *MapOperations) ReleaseAllSidHolds() (int, error) {
	holds, err := m.ListSidHolds()
	if err != nil {
		return 0, err
	}
	n := 0
	for _, h := range holds {
		if err := m.ReleaseSidHold(h.Prefix); err != nil && !errors.Is(err, ErrSIDNotHeld) {
			return n, err
		}
		n++
	}
	return n, nil
}

// scanSidKeys returns the held keys of sid_function_map and every key.
func (m *MapOperations) scanSidKeys() (held []LpmKeyV6, all map[LpmKeyV6]bool, err error) {
	all = make(map[LpmKeyV6]bool)
	var key LpmKeyV6
	var e SidFunctionEntry
	iter := m.objs.SidFunctionMap.Iterate()
	for iter.Next(&key, &e) {
		all[key] = e == heldSidEntry
		if e == heldSidEntry {
			held = append(held, key)
		}
	}
	return held, all, iter.Err()
}

// staleSidRows returns the identity rows whose key has no entry and the
// owner rows whose key has no entry or is held.
func (m *MapOperations) staleSidRows(all map[LpmKeyV6]bool) (idents, owners []LpmKeyV6, err error) {
	var key LpmKeyV6
	var row sidIdentRow
	if m.sidIdents != nil {
		iter := m.sidIdents.Iterate()
		for iter.Next(&key, &row) {
			if _, ok := all[key]; !ok {
				idents = append(idents, key)
			}
		}
		if err := iter.Err(); err != nil {
			return nil, nil, err
		}
	}
	if m.sidFunctionOwners != nil {
		var tag [auxOwnerTagBytes]byte
		iter := m.sidFunctionOwners.m.Iterate()
		for iter.Next(&key, &tag) {
			if held, ok := all[key]; !ok || held {
				owners = append(owners, key)
			}
		}
		err = iter.Err()
	}
	return idents, owners, err
}

// RecoverSidHolds runs at start, before anything installs: it deletes the
// rows that mean nothing (a row it cannot delete is logged: H5 rows are
// deleted again before a create at their key, or at the next start) and
// starts a full hold for every held key; with a zero hold time it ends
// them, and it ends a held key shorter than minHeldSidPrefixLen at any
// hold time (left by an earlier version). holds counts the holds it starts,
// not the ones it ends. An error means the held keys are not known, or one
// could not be ended: the start must not go on.
func (m *MapOperations) RecoverSidHolds() (holds, stale int, err error) {
	m.sidLifecycle.Lock()
	defer m.sidLifecycle.Unlock()
	held, all, err := m.scanSidKeys()
	if err != nil {
		return 0, 0, fmt.Errorf("scan SID functions: %w", err)
	}
	idents, owners, err := m.staleSidRows(all)
	if err != nil {
		return 0, 0, fmt.Errorf("scan SID rows: %w", err)
	}
	var rowErrs error
	for i := range idents {
		rowErrs = errors.Join(rowErrs, m.deleteSidIdentRow(&idents[i]))
	}
	for i := range owners {
		rowErrs = errors.Join(rowErrs, m.sidFunctionOwners.Delete(&owners[i]))
	}
	if rowErrs != nil {
		m.sidLog().Warn("SID rows left by a stop not all deleted", zap.Error(rowErrs))
	}
	for i := range held {
		if m.sidHoldTime > 0 && sidHoldable(&held[i]) {
			m.sidHolds[held[i]] = m.sidNow().Add(m.sidHoldTime)
			holds++
			continue
		}
		if err := m.endSidHoldLocked(&held[i]); err != nil {
			return holds, 0, fmt.Errorf("end the hold of %s: %w", lpmKeyV6ToString(&held[i]), err)
		}
	}
	return holds, len(idents) + len(owners), nil
}

// sidCapacityError adds, for a full map, the counts of live and held keys
// and stale rows, and the release command when keys are held.
func (m *MapOperations) sidCapacityError(what string, err error) error {
	if !errors.Is(err, unix.ENOSPC) && !errors.Is(err, unix.E2BIG) {
		return fmt.Errorf("failed to put %s: %w", what, err)
	}
	held, all, serr := m.scanSidKeys()
	idents, owners, rerr := m.staleSidRows(all)
	if serr != nil || rerr != nil {
		return fmt.Errorf("failed to put %s: %w", what, err)
	}
	hint := ""
	if len(held) > 0 {
		hint = "; release held addresses with `vinbero sid hold release`"
	}
	return fmt.Errorf("failed to put %s: %w (%d live, %d held, %d stale rows%s)",
		what, err, len(all)-len(held), len(held), len(idents)+len(owners), hint)
}

// EndExpiredSidHolds ends every hold whose time has passed (R10). A hold
// whose entry or owner row it cannot delete stays and is tried again by the
// next call; an identity row it cannot delete is removed before the next
// create at its key or at the next start. The errors are returned joined.
func (m *MapOperations) EndExpiredSidHolds() (int, error) {
	ended, err := m.EndExpiredSidHoldPrefixes()
	return len(ended), err
}

// EndExpiredSidHoldPrefixes is EndExpiredSidHolds returning the prefixes of
// the holds it ended: the end of a hold can change which SID function covers
// an address under it.
func (m *MapOperations) EndExpiredSidHoldPrefixes() ([]string, error) {
	m.sidLifecycle.Lock()
	defer m.sidLifecycle.Unlock()
	now := m.sidNow()
	var ended []string
	var errs error
	for key, until := range m.sidHolds {
		if now.Before(until) {
			continue
		}
		if err := m.endSidHoldLocked(&key); err != nil {
			errs = errors.Join(errs, fmt.Errorf("end the hold of %s: %w", lpmKeyV6ToString(&key), err))
			continue
		}
		ended = append(ended, lpmKeyV6ToString(&key))
	}
	return ended, errs
}

// SidHoldTime returns the hold time SetSidHoldTime set.
func (m *MapOperations) SidHoldTime() time.Duration {
	m.sidLifecycle.Lock()
	defer m.sidLifecycle.Unlock()
	return m.sidHoldTime
}

// SetSidHoldTime sets how long a removed SID's address is held; zero (the
// default) deletes it at once. A change applies to the holds started after
// it; holds found at start take the value set before RecoverSidHolds.
func (m *MapOperations) SetSidHoldTime(d time.Duration) {
	m.sidLifecycle.Lock()
	defer m.sidLifecycle.Unlock()
	m.sidHoldTime = d
}

// CloseSidIdentities closes the identity rows (they stay pinned).
func (m *MapOperations) CloseSidIdentities() error {
	if m.sidIdents == nil {
		return nil
	}
	return m.sidIdents.Close()
}

func (m *MapOperations) sidLog() *zap.Logger {
	if m.sidLogger == nil {
		return zap.NewNop()
	}
	return m.sidLogger
}

func (m *MapOperations) sidNow() time.Time {
	if m.sidClock != nil {
		return m.sidClock()
	}
	return time.Now()
}
