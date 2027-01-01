package vinbero

import (
	"cmp"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"sync"

	"github.com/cilium/ebpf"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/vpnid"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/evpn"
	"github.com/takehaya/vinbero/pkg/netresource"
	"go.uber.org/zap"
)

// esiMaps is the esi_map surface the segments are written to.
// *bpf.MapOperations satisfies it.
type esiMaps interface {
	CreateEsi(esi [bpf.ESILen]byte, entry *bpf.EsiEntry) error
	DeleteEsi(esi [bpf.ESILen]byte) error
	GetEsi(esi [bpf.ESILen]byte) (*bpf.EsiEntry, error)
	SetEsiDfPe(esi [bpf.ESILen]byte, dfAddr [bpf.IPv6AddrLen]byte) (*bpf.EsiEntry, error)
}

// esStore keeps the segment records. *netresource.ResourceManager satisfies
// it.
type esStore interface {
	EthernetSegments() []netresource.ManagedEthernetSegment
	SaveEthernetSegments([]netresource.ManagedEthernetSegment) error
}

// EthernetSegments keeps the Ethernet Segments made over the API in esi_map
// and in the state file together. Every change of either goes through it:
// the RPCs, the restore at boot and the BGP DF election's write of the
// designated forwarder (WriteDF), which is not recorded.
type EthernetSegments struct {
	// saveMu makes each change of the operator (Create, Delete, SetDF) one
	// step, from its read of the saved records to the end of their write,
	// so that two of them cannot store an older list of segments over a
	// newer one. DF election never takes it.
	saveMu sync.Mutex
	// mu guards each read and write of a segment's esi_map entry and the
	// fields below. It is never held while the state file is written: DF
	// election takes it (WriteDF, OperatorDF) under the lock every EVPN route
	// apply holds, so the applies would otherwise wait for the disk.
	mu    sync.Mutex
	maps  esiMaps
	store esStore // nil: nothing is saved
	// keepEarlierDF makes restore keep the DF esi_map holds for a segment
	// the state file restores unchanged: under graceful restart the map is
	// pinned and holds the DF the earlier run elected (Vinbero.keepSegments).
	keepEarlierDF bool
	// kept are the segments restore kept the earlier DF of (KeptDF).
	kept [][bpf.ESILen]byte
	// operatorDF holds the designated forwarder the operator gave each
	// segment (es create, es df-set), the one the state file records. The
	// BGP DF election keeps it while it has no RT4 of another PE to elect
	// from (see OperatorDF).
	operatorDF map[[bpf.ESILen]byte]dfChoice
	// The RD and link policy are control-plane settings absent from esi_map.
	export  map[[bpf.ESILen]byte]segmentExport
	command *segmentWrite
	rt4Auto bool
	logger  *zap.Logger
}

// esiLister lists esi_map. *bpf.MapOperations satisfies it; a store
// without it has no entries restore did not write.
type esiLister interface {
	ListEsi() (map[[bpf.ESILen]byte]*bpf.EsiEntry, error)
}

// NewEthernetSegments returns the segment book over maps and store. A nil
// store saves nothing.
func NewEthernetSegments(maps esiMaps, store esStore, logger *zap.Logger) *EthernetSegments {
	if logger == nil {
		logger = zap.NewNop()
	}
	return &EthernetSegments{
		maps: maps, store: store, logger: logger,
		operatorDF: map[[bpf.ESILen]byte]dfChoice{},
		export:     map[[bpf.ESILen]byte]segmentExport{},
	}
}

// SetRT4AutoAdvertise tells the book that EVPN auto-advertise is on, so a
// segment with an RD has its RT4 advertised. vinberod calls it once at start
// when the BGP speaker is on, before serving, so it also warns about the
// restored segments whose addresses DF election cannot use.
func (s *EthernetSegments) SetRT4AutoAdvertise(on bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rt4Auto = on
	s.warnAddrsElectionCannotUseLocked()
}

// warnAddrsElectionCannotUseLocked warns about each saved segment with an
// address es create and es df-set refuse while the BGP speaker is on: an
// attached segment's local_pe_src_addr, or a DF, that no PE can name in an
// RT4. Such a segment was saved while BGP was off, where the static DF check
// compares bytes only; it stays as it is. Caller holds mu.
func (s *EthernetSegments) warnAddrsElectionCannotUseLocked() {
	if s.store == nil {
		return
	}
	for _, r := range s.store.EthernetSegments() {
		if r.LocalAttached {
			s.warnAddrElectionCannotUse(r.ESI, "local_pe_src_addr", r.LocalPeSrcAddr)
		}
		if r.DfPeSrcAddr != "" {
			s.warnAddrElectionCannotUse(r.ESI, "df_pe_src_addr", r.DfPeSrcAddr)
		}
	}
}

func (s *EthernetSegments) warnAddrElectionCannotUse(esi, field, addr string) {
	if _, err := bgp.ValidateIPv6NextHop(addr); err != nil {
		s.logger.Warn("Ethernet Segment in the state file has an address BGP DF election cannot use; no PE can name it in an RT4, so more than one PE or none may be the DF (create the segment again with a routable IPv6 address)",
			zap.String("esi", esi), zap.String("field", field), zap.String("addr", addr))
	}
}

type segmentExport struct {
	rd, policy string
	local      netip.Addr // for re-election and startup outside an operator command
}

// SegmentSettings are the control-plane fields of an entry in a list.
type SegmentSettings struct {
	RD, Policy string
	ReplacedDF [16]byte
}

// The state file holds recorded. armed names the operator write still
// eligible for a log in this run. A failed save and undo can leave a
// different address in the map. Only an election can set displaced.
type dfChoice struct {
	recorded, displaced [16]byte
	armed               *[16]byte // nil for a restored or already reported choice
}

type segmentWrite struct {
	esi            [bpf.ESILen]byte
	entry          *bpf.EsiEntry
	settings       SegmentSettings
	read, finished bool
	result         *bpf.EsiEntry // last surviving election during the command
	attachment     *bpf.EsiEntry // last known attachment, including after undo
	known          bool          // nil with known set means the entry is absent
}

func (s *EthernetSegments) settingsLocked(esi [bpf.ESILen]byte) SegmentSettings {
	cfg := s.export[esi]
	return SegmentSettings{cfg.rd, cmp.Or(cfg.policy, "auto"), s.operatorDF[esi].displaced}
}

// BeginOperatorWrite freezes the committed list entry through save and
// replay. Only the election that survives the command can displace the
// final choice. The caller serializes commands and calls finish once.
func (s *EthernetSegments) BeginOperatorWrite(esi [bpf.ESILen]byte) func() ([16]byte, [16]byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev, err := s.previous(esi)
	w := &segmentWrite{esi: esi, entry: prev, settings: s.settingsLocked(esi), read: err == nil}
	w.attachment, w.known = prev, w.read
	s.command = w
	return func() ([16]byte, [16]byte) {
		s.mu.Lock()
		defer s.mu.Unlock()
		w.finished = true
		if e := w.result; e != nil {
			return s.displaceLocked(esi, e, nil), e.DfPeSrcAddr
		}
		return [16]byte{}, [16]byte{}
	}
}

// ReplyEntry reads the DF and its displacement together. If a read outage
// lasts through the reply, use the election that survived the command.
func (s *EthernetSegments) ReplyEntry(esi [bpf.ESILen]byte) (*bpf.EsiEntry, [16]byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, err := s.maps.GetEsi(esi)
	if w := s.command; w != nil && w.finished && w.esi == esi {
		s.command = nil
		if err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			entry = w.result
		}
	}
	return entry, s.operatorDF[esi].displaced
}

// ListSnapshot reads committed entries and their settings together. A save
// in progress may already have changed esi_map, even for creates and deletes.
func (s *EthernetSegments) ListSnapshot() (map[[bpf.ESILen]byte]*bpf.EsiEntry, map[[bpf.ESILen]byte]SegmentSettings, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	lister, ok := s.maps.(esiLister)
	if !ok {
		return nil, nil, errors.New("cannot list Ethernet Segments")
	}
	entries, err := lister.ListEsi()
	if err != nil {
		return nil, nil, err
	}
	settings := make(map[[bpf.ESILen]byte]SegmentSettings, len(entries))
	for esi := range entries {
		settings[esi] = s.settingsLocked(esi)
	}
	if h := s.command; h != nil && !h.finished && h.read {
		if h.entry == nil {
			delete(entries, h.esi)
		} else {
			entries[h.esi], settings[h.esi] = h.entry, h.settings
		}
	}
	return entries, settings, nil
}

// ExportSettings returns the configured RD even while the route is down.
func (s *EthernetSegments) ExportSettings(esi [bpf.ESILen]byte) (rd, policy string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg := s.export[esi]
	return cfg.rd, cmp.Or(cfg.policy, "auto")
}

func (s *EthernetSegments) recordLocked(esi [bpf.ESILen]byte, entry *bpf.EsiEntry, df [bpf.IPv6AddrLen]byte, rd, policy string) {
	s.recordDFLocked(esi, df)
	s.export[esi] = segmentExport{rd, policy, legacyLocalPE(entry)}
}

// recordDFLocked keeps df as the designated forwarder the operator gave esi;
// all-zero is none. Caller holds mu.
func (s *EthernetSegments) recordDFLocked(esi [bpf.ESILen]byte, df [bpf.IPv6AddrLen]byte) {
	if df == ([bpf.IPv6AddrLen]byte{}) {
		delete(s.operatorDF, esi)
		return
	}
	c := dfChoice{recorded: df}
	if w := s.command; w != nil && w.esi == esi && !w.finished {
		c.armed = &df
	}
	s.operatorDF[esi] = c
}

// RecordedDF returns the operator's saved choice, or zero if unset.
// Unlike OperatorDF it includes segments participating in RT4 election.
func (s *EthernetSegments) RecordedDF(esi [bpf.ESILen]byte) [bpf.IPv6AddrLen]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.operatorDF[esi].recorded
}

// OperatorDF returns the designated forwarder the operator gave esi in its
// es create or a later es df-set, for BGP DF election to keep, and false
// when none was given (or es df-clear took it back). It is false too for a
// segment whose RT4 this PE advertises: that PE takes part in the
// election, and a PE that receives the RT4 elects from it, so keeping
// another DF here could leave the segment with no DF.
func (s *EthernetSegments) OperatorDF(esi [bpf.ESILen]byte) ([bpf.IPv6AddrLen]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.export[esi].rd != "" && s.rt4Auto {
		return [bpf.IPv6AddrLen]byte{}, false
	}
	df, ok := s.operatorDF[esi]
	return df.recorded, ok
}

// Get reads esi's entry in esi_map.
func (s *EthernetSegments) Get(esi [bpf.ESILen]byte) (*bpf.EsiEntry, error) {
	return s.maps.GetEsi(esi)
}

// WriteDF serializes an election with changes to the attachment. During
// a command the displaced choice is returned at completion instead.
func (s *EthernetSegments) WriteDF(esi [bpf.ESILen]byte, previous, df [16]byte, manual bool) ([16]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, err := s.maps.SetEsiDfPe(esi, df)
	if err != nil {
		return [16]byte{}, err
	}
	// A hold ending can restore the manual rule. Save that change with
	// the choice, even if another election picks the same address.
	if c, ok := s.operatorDF[esi]; manual && ok && c.recorded == df {
		c.displaced = [16]byte{}
		s.operatorDF[esi] = c
	}
	if w := s.command; w != nil && w.esi == esi {
		w.result, w.attachment, w.known = entry, entry, true
		if !w.finished {
			return [16]byte{}, nil
		}
	}
	return s.displaceLocked(esi, entry, &previous), nil
}

func (s *EthernetSegments) displaceLocked(esi [bpf.ESILen]byte, entry *bpf.EsiEntry, previous *[16]byte) [16]byte {
	c, ok := s.operatorDF[esi]
	if !ok || !entry.IsLocalAttached() || entry.DfMode == bpf.DFRFC7432 {
		return [16]byte{}
	}
	if entry.DfPeSrcAddr == c.recorded {
		// The election may have overwritten an uncommitted DF left
		// behind when both saving and undoing a command failed.
		if c.armed != nil && *c.armed != c.recorded {
			df := c.recorded
			c.armed = &df
			s.operatorDF[esi] = c
		}
		return [16]byte{}
	}
	armed := c.armed
	c.armed, c.displaced = nil, c.recorded
	s.operatorDF[esi] = c
	if armed != nil && (previous == nil || *previous == *armed) {
		return c.recorded
	}
	return [16]byte{}
}

// SingleActiveWarning is logged for a segment created or restored in
// SINGLE_ACTIVE mode, which the data plane does not implement.
const SingleActiveWarning = "Ethernet Segment in SINGLE_ACTIVE mode forwards as ALL_ACTIVE: a non-DF PE stops only BUM toward the segment and still forwards known unicast in both directions; the mode is recorded only"

// segmentRecord is the saved form of the entry esi_map holds for esi.
func segmentRecord(esi [bpf.ESILen]byte, e *bpf.EsiEntry, rd string) netresource.ManagedEthernetSegment {
	var zero [bpf.IPv6AddrLen]byte
	r := netresource.ManagedEthernetSegment{
		AutoESIRoutes:  e.AutoESIRoutes(),
		ESI:            bpf.FormatESI(esi),
		LocalAttached:  e.IsLocalAttached(),
		RedundancyMode: v1.EsiRedundancyMode(e.RedundancyMode).String(),
		RD:             rd,
	}
	if e.DfMode == bpf.DFRFC7432 {
		r.DFElection = "rfc7432"
	}
	if e.LocalPeSrcAddr != zero {
		r.LocalPeSrcAddr = bpf.FormatIPv6(e.LocalPeSrcAddr)
	}
	if e.DfPeSrcAddr != zero {
		r.DfPeSrcAddr = bpf.FormatIPv6(e.DfPeSrcAddr)
	}
	return r
}

// ValidateAutoESI applies the same checks at create and restore.
func ValidateAutoESI(esi [bpf.ESILen]byte, attached bool, mode v1.EsiRedundancyMode, rd string) error {
	if err := evpn.ValidateESI(esi); err != nil {
		return err
	}
	if esi == ([bpf.ESILen]byte{}) || !attached || mode != v1.EsiRedundancyMode_ESI_REDUNDANCY_MODE_ALL_ACTIVE || rd == "" {
		return errors.New("auto_esi_routes requires a nonzero ESI, local attachment, ALL_ACTIVE and an RD")
	}
	if value, err := vpnid.Parse(rd); err != nil || value.RouteDistinguisher()[1] != 1 {
		return errors.New("per-ES RT1 requires a Type 1 RD (IPv4:number) per RFC 7432 section 8.2.1")
	}
	return nil
}

// SegmentEntry is the ESI and the esi_map entry a record restores.
func SegmentEntry(r netresource.ManagedEthernetSegment) ([bpf.ESILen]byte, *bpf.EsiEntry, error) {
	esi, err := bpf.ParseESI(r.ESI)
	if err != nil {
		return esi, nil, err
	}
	if err := evpn.ValidateDFLinkTracking(cmp.Or(r.DFLinkTracking, "auto"), r.AutoESIRoutes); err != nil {
		return esi, nil, err
	}
	if esi == ([bpf.ESILen]byte{}) {
		return esi, nil, errors.New("the all-zero ESI is not an Ethernet Segment")
	}
	mode, ok := v1.EsiRedundancyMode_value[r.RedundancyMode]
	if !ok {
		n, perr := strconv.ParseUint(r.RedundancyMode, 10, 8)
		if perr != nil {
			return esi, nil, fmt.Errorf("redundancy_mode %q is not a redundancy mode", r.RedundancyMode)
		}
		mode = int32(n)
	}
	local, err := bpf.ParseIPv6(r.LocalPeSrcAddr)
	if err != nil {
		return esi, nil, fmt.Errorf("local_pe_src_addr: %w", err)
	}
	df, err := bpf.ParseIPv6(r.DfPeSrcAddr)
	if err != nil {
		return esi, nil, fmt.Errorf("df_pe_src_addr: %w", err)
	}
	entry := bpf.NewEsiEntry(bpf.EsiConfig{
		LocalAttached:  r.LocalAttached,
		RedundancyMode: uint8(mode),
		LocalPeSrcAddr: local,
		DfPeSrcAddr:    df,
	})
	if r.AutoESIRoutes {
		if err := ValidateAutoESI(esi, r.LocalAttached, v1.EsiRedundancyMode(mode), r.RD); err != nil {
			return esi, nil, err
		}
		entry.SetAutoESIRoutes(true)
	}
	switch r.DFElection {
	case "", "legacy":
	case "rfc7432":
		if r.DfPeSrcAddr != "" {
			return esi, nil, errors.New("rfc7432 cannot have a static DF")
		}
		entry.DfMode = bpf.DFRFC7432
	default:
		return esi, nil, fmt.Errorf("unknown df_election %q", r.DFElection)
	}
	return esi, entry, nil
}

func indexOfSegment(recs []netresource.ManagedEthernetSegment, esi [bpf.ESILen]byte) int {
	s := bpf.FormatESI(esi)
	return slices.IndexFunc(recs, func(r netresource.ManagedEthernetSegment) bool { return r.ESI == s })
}

// previous reads the entry esi_map holds for esi, nil when there is none.
func (s *EthernetSegments) previous(esi [bpf.ESILen]byte) (*bpf.EsiEntry, error) {
	prev, err := s.maps.GetEsi(esi)
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return nil, nil
	}
	return prev, err
}

// A map write replaces both the value and its provenance. Only a
// successful undo puts them back. The saved choice stays in force for
// election until the state file has been written.
type segmentUndo struct {
	*bpf.EsiEntry
	choice dfChoice
	result *bpf.EsiEntry
}

func (s *EthernetSegments) changedLocked(esi [bpf.ESILen]byte, prev, next *bpf.EsiEntry) *segmentUndo {
	c := s.operatorDF[esi]
	u := &segmentUndo{EsiEntry: prev, choice: c}
	if w := s.command; w != nil && !w.finished && w.esi == esi {
		u.result, w.result = w.result, nil
		w.attachment, w.known = next, true
		if c.armed != nil && next != nil {
			df := next.DfPeSrcAddr
			c.armed = &df
			s.operatorDF[esi] = c
		}
	}
	return u
}

func (s *EthernetSegments) restoreLocked(esi [bpf.ESILen]byte, prev *segmentUndo) {
	if prev.choice.recorded != ([16]byte{}) {
		s.operatorDF[esi] = prev.choice
	}
	if w := s.command; w != nil && !w.finished && w.esi == esi {
		w.result, w.attachment = prev.result, prev.EsiEntry
	}
}

func legacyLocalPE(entry *bpf.EsiEntry) netip.Addr {
	if entry == nil || !entry.IsLocalAttached() || entry.DfMode == bpf.DFRFC7432 {
		return netip.Addr{}
	}
	return netip.AddrFrom16(entry.LocalPeSrcAddr)
}

// DFLocalPE identifies the local PE for legacy election history when a
// lookup fails. An invalid address with known=true means no legacy attachment.
func (s *EthernetSegments) DFLocalPE(esi [bpf.ESILen]byte) (local netip.Addr, known bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if w := s.command; w != nil && !w.finished && w.esi == esi {
		return legacyLocalPE(w.attachment), w.known
	}
	cfg, ok := s.export[esi]
	return cfg.local, ok
}

// replace writes entry for esi (nil removes it) and returns the entry it
// replaced, nil when there was none.
func (s *EthernetSegments) replace(esi [bpf.ESILen]byte, entry *bpf.EsiEntry) (*segmentUndo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev, err := s.previous(esi)
	if err != nil {
		return nil, fmt.Errorf("read the Ethernet Segment: %w", err)
	}
	if entry != nil {
		// Reapplying the same attachment ends a hold but is not a cold attach.
		if prev != nil && entry.DfMode == bpf.DFRFC7432 && prev.DfMode == entry.DfMode &&
			entry.IsLocalAttached() && prev.IsLocalAttached() && entry.LocalPeSrcAddr == prev.LocalPeSrcAddr {
			entry.DfReady, entry.DfCount, entry.DfRank = prev.DfReady, prev.DfCount, prev.DfRank
		}
		if err := s.maps.CreateEsi(esi, entry); err != nil {
			return nil, err
		}
		return s.changedLocked(esi, prev, entry), nil
	}
	if prev == nil {
		return nil, nil
	}
	if err := s.maps.DeleteEsi(esi); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return nil, err
	}
	return s.changedLocked(esi, prev, nil), nil
}

// putBack writes prev back for esi, or removes the entry when there was none,
// after a change that failed with cause. A DF that election wrote since goes
// with it; the applier elects again (Applier.WriteOperatorES).
func (s *EthernetSegments) putBack(esi [bpf.ESILen]byte, prev *segmentUndo, next *bpf.EsiEntry, cause error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var err error
	if prev.EsiEntry != nil {
		err = s.maps.CreateEsi(esi, prev.EsiEntry)
	} else if err = s.maps.DeleteEsi(esi); errors.Is(err, ebpf.ErrKeyNotExist) {
		err = nil
	}
	if err != nil {
		// Re-election outside the command needs the local PE of the
		// surviving write. The RD and policy still belong to the saved record.
		cfg := s.export[esi]
		cfg.local = legacyLocalPE(next)
		s.export[esi] = cfg
		return fmt.Errorf("%w; putting the previous Ethernet Segment back failed: %v", cause, err)
	}
	s.restoreLocked(esi, prev)
	return cause
}

// Create writes the segment (an upsert) and saves it with the RD its RT4 is
// advertised with. If the save fails, Create tries to restore the map
// and reports any failure to do so with the save error.
func (s *EthernetSegments) Create(esi [bpf.ESILen]byte, entry *bpf.EsiEntry, rd string) error {
	return s.CreateWithTracking(esi, entry, rd, "auto")
}

// CreateWithTracking commits the link policy with the rest of the segment.
func (s *EthernetSegments) CreateWithTracking(esi [bpf.ESILen]byte, entry *bpf.EsiEntry, rd, policy string) error {
	if err := evpn.ValidateDFLinkTracking(policy, entry.AutoESIRoutes()); err != nil {
		return err
	}
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	prev, err := s.replace(esi, entry)
	if err != nil {
		return err
	}
	if s.store != nil {
		recs := s.store.EthernetSegments()
		rec := segmentRecord(esi, entry, rd)
		if policy != "auto" {
			rec.DFLinkTracking = policy
		}
		if i := indexOfSegment(recs, esi); i >= 0 {
			recs[i] = rec
		} else {
			recs = append(recs, rec)
		}
		if err := s.store.SaveEthernetSegments(recs); err != nil {
			return s.putBack(esi, prev, entry, fmt.Errorf("the Ethernet Segment is not created: %w", err))
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.recordLocked(esi, entry, entry.DfPeSrcAddr, rd, policy)
	return nil
}

// Delete removes the segment from the map and the state file and reports
// whether there was one. If the save fails, Delete tries to put the entry back.
func (s *EthernetSegments) Delete(esi [bpf.ESILen]byte) (bool, error) {
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	var recs []netresource.ManagedEthernetSegment
	i := -1
	if s.store != nil {
		recs = s.store.EthernetSegments()
		i = indexOfSegment(recs, esi)
	}
	prev, err := s.replace(esi, nil)
	if err != nil {
		return false, err
	}
	if prev == nil && i < 0 {
		return false, nil
	}
	if i >= 0 {
		if err := s.store.SaveEthernetSegments(slices.Delete(recs, i, i+1)); err != nil {
			cause := fmt.Errorf("the Ethernet Segment is not deleted: %w", err)
			if prev == nil {
				return false, cause
			}
			return false, s.putBack(esi, prev, nil, cause)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.operatorDF, esi)
	delete(s.export, esi)
	return true, nil
}

// SetDF sets the segment's designated forwarder (all-zero clears it) and
// saves it. The map's entry wraps ebpf.ErrKeyNotExist when there is no such
// segment. When the save fails the previous forwarder is written back.
func (s *EthernetSegments) SetDF(esi [bpf.ESILen]byte, df [bpf.IPv6AddrLen]byte) (*bpf.EsiEntry, error) {
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	var recs []netresource.ManagedEthernetSegment
	i := -1
	if s.store != nil {
		recs = s.store.EthernetSegments()
		i = indexOfSegment(recs, esi)
	}
	prev, entry, err := s.setDFEntry(esi, df, i < 0)
	if err != nil || i < 0 {
		return entry, err
	}
	recs[i].DfPeSrcAddr = ""
	if df != ([bpf.IPv6AddrLen]byte{}) {
		recs[i].DfPeSrcAddr = bpf.FormatIPv6(df)
	}
	err = s.store.SaveEthernetSegments(recs)
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		// A DF that election wrote since goes too; the applier elects
		// again (Applier.WriteOperatorDF).
		cause := fmt.Errorf("the designated forwarder is not changed: %w", err)
		if _, uerr := s.maps.SetEsiDfPe(esi, prev.DfPeSrcAddr); uerr != nil {
			return nil, fmt.Errorf("%w; putting the previous one back failed: %v", cause, uerr)
		}
		s.restoreLocked(esi, prev)
		return nil, cause
	}
	s.recordDFLocked(esi, df)
	return entry, nil
}

// setDFEntry writes df into esi's entry and returns the DF it replaced and the
// entry. With record it records df as the operator's too: there is nothing
// to save first.
func (s *EthernetSegments) setDFEntry(esi [bpf.ESILen]byte, df [bpf.IPv6AddrLen]byte, record bool) (*segmentUndo, *bpf.EsiEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev, err := s.maps.GetEsi(esi)
	if err != nil {
		return nil, nil, err
	}
	entry, err := s.maps.SetEsiDfPe(esi, df)
	if err != nil {
		return nil, nil, err
	}
	undo := s.changedLocked(esi, prev, entry)
	if record {
		s.recordDFLocked(esi, df)
	}
	return undo, entry, nil
}

// restore writes the saved segments into esi_map at boot, before the L2
// circuits that name them are restored and before the data plane is
// attached, so a circuit's first frame meets its segment's split-horizon
// and DF checks, and the BGP DF election finds the local attachment from the
// first RT4. A segment names no interface and is restored as it was; the
// circuits on it follow their own interfaces (L2Circuits.restore). The map
// is pinned with pin_maps, so an entry no record has is removed: the map
// then holds the state file's segments only, as when it was not pinned.
// With keepEarlierDF, an attached segment whose entry the earlier run left
// as its record restores it keeps the DF in the map (see KeptDF). A record
// that does not decode, two records of one ESI and a map write that fails
// stop the start.
func (s *EthernetSegments) restore() error {
	if s.store == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	recs := s.store.EthernetSegments()
	seen := map[[bpf.ESILen]byte]bool{}
	for i, r := range recs {
		esi, _, err := SegmentEntry(r)
		if err != nil {
			return fmt.Errorf("runtime_ethernet_segments[%d] (%s): %w", i, r.ESI, err)
		}
		if seen[esi] {
			return fmt.Errorf("runtime_ethernet_segments[%d]: a second Ethernet Segment %s", i, r.ESI)
		}
		seen[esi] = true
		if err := evpn.ValidateESI(esi); err != nil {
			s.logger.Warn("Ethernet Segment in the state file has an ESI that BGP peers would reject; it is restored to the data plane but not advertised (delete it with vinbero es delete and create it again with a valid ESI)",
				zap.String("esi", r.ESI), zap.Error(err))
		}
	}
	if err := s.removeUnrecordedLocked(seen); err != nil {
		return err
	}
	for _, r := range recs {
		esi, entry, _ := SegmentEntry(r)
		// The operator's DF is the record's, not one restore keeps.
		operatorDF := entry.DfPeSrcAddr
		if s.keepEarlierDF && s.keepDFLocked(esi, entry) {
			s.kept = append(s.kept, esi)
		}
		if err := s.maps.CreateEsi(esi, entry); err != nil {
			return fmt.Errorf("restore the Ethernet Segment %s: %w", r.ESI, err)
		}
		s.recordLocked(esi, entry, operatorDF, r.RD, r.DFLinkTracking)
		if entry.RedundancyMode == uint8(v1.EsiRedundancyMode_ESI_REDUNDANCY_MODE_SINGLE_ACTIVE) {
			s.logger.Warn(SingleActiveWarning, zap.String("esi", r.ESI))
		}
	}
	if len(recs) > 0 {
		s.logger.Info("Ethernet Segments restored from the state file",
			zap.Int("segments", len(recs)), zap.Int("earlier_df_kept", len(s.kept)))
	}
	return nil
}

// removeUnrecordedLocked removes the entries of esi_map whose ESI is not in
// recorded: an earlier run's create that was not saved, or a segment of a
// state file that was replaced. Caller holds mu.
func (s *EthernetSegments) removeUnrecordedLocked(recorded map[[bpf.ESILen]byte]bool) error {
	l, ok := s.maps.(esiLister)
	if !ok {
		return nil
	}
	entries, err := l.ListEsi()
	if err != nil {
		return fmt.Errorf("list the Ethernet Segments in esi_map: %w", err)
	}
	for esi := range entries {
		if recorded[esi] {
			continue
		}
		if err := s.maps.DeleteEsi(esi); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return fmt.Errorf("remove the Ethernet Segment %s the state file does not have: %w", bpf.FormatESI(esi), err)
		}
	}
	return nil
}

// keepDFLocked gives entry the DF esi_map holds for esi when the segment
// is attached and the map's entry is entry but for its DF, and reports
// whether it did. Caller holds mu.
func (s *EthernetSegments) keepDFLocked(esi [bpf.ESILen]byte, entry *bpf.EsiEntry) bool {
	if entry.LocalAttached == 0 {
		return false
	}
	prev, err := s.maps.GetEsi(esi)
	if err != nil {
		return false
	}
	same := *prev
	if entry.DfMode == bpf.DFRFC7432 {
		if prev.DfReady != 1 || prev.DfCount > 33 || prev.DfRank >= prev.DfCount {
			return false
		}
		same.DfReady, same.DfCount, same.DfRank = 0, 0, 0
	}
	same.DfPeSrcAddr = entry.DfPeSrcAddr
	if same != *entry {
		return false
	}
	*entry = *prev
	return true
}

// KeptDF returns the attached segments whose DF restore kept as the earlier
// run left it in esi_map, under graceful restart. BGP DF election keeps it,
// and the members the earlier run left in esi_peer_map, until the first
// End-of-RIB for EVPN or the restart sweep (apply.Applier.KeepEarlierDF):
// until then the RT4s it would elect from may not all be back.
func (s *EthernetSegments) KeptDF() [][bpf.ESILen]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.kept)
}

// WriteDFRank publishes under the same lock as segment replacement.
// An election cannot overwrite a different attachment or resurrect one.
func (s *EthernetSegments) WriteDFRank(esi [bpf.ESILen]byte, entry *bpf.EsiEntry) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, err := s.maps.GetEsi(esi)
	if err != nil {
		return err
	}
	if cur.DfMode != bpf.DFRFC7432 || !cur.IsLocalAttached() || cur.LocalPeSrcAddr != entry.LocalPeSrcAddr {
		return ebpf.ErrKeyNotExist
	}
	cur.DfReady, cur.DfCount, cur.DfRank = entry.DfReady, entry.DfCount, entry.DfRank
	return s.maps.CreateEsi(esi, cur)
}
