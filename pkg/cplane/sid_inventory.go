package cplane

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"sort"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/locator"
)

// sidInventoryVersion is the format written while no SID is draining: one
// record per name, readable by every daemon that reads this inventory.
// sidInventoryDrainVersion adds generations and draining records (a SID
// handed over to a new address but still serving its old routes); it is
// written only while one exists, so a daemon that knows only version 1
// refuses it rather than forgetting a reserved address.
const (
	sidInventoryVersion      = 1
	sidInventoryDrainVersion = 2
)

type sidRecord struct {
	Owner       bpf.OwnerTag        `json:"-"`
	Plugin      string              `json:"plugin"`
	Name        string              `json:"name"`
	SID         netip.Addr          `json:"sid"`
	Locator     locator.Locator     `json:"locator"`
	Function    uint32              `json:"function"`
	Slot        uint32              `json:"slot"`
	AuxRaw      []byte              `json:"aux_raw,omitempty"`
	DecapVRF    string              `json:"decap_vrf,omitempty"`
	ArgumentLen uint32              `json:"argument_len,omitempty"`
	CSIDFlavor  v1.PluginCSIDFlavor `json:"csid_flavor,omitempty"`
	// Generation tells apart the SIDs one name has held across handovers;
	// it picks the reservation key. Version 1 records are generation 0.
	Generation uint32 `json:"generation,omitempty"`
	// Draining marks a SID replaced by a newer generation of its name that
	// still serves the routes naming it, until DrainDeadline (Unix seconds)
	// at the latest.
	Draining      bool  `json:"draining,omitempty"`
	DrainDeadline int64 `json:"drain_deadline,omitempty"`
	// DrainPhase is a draining record's phase: "held" while its name has no
	// installed SID (it stays held across a restart), "draining" otherwise.
	DrainPhase string `json:"drain_phase,omitempty"`
	// HighGeneration is the highest generation the record's name has had,
	// when no record of the name holds it: the name's newest SID was dropped
	// while an older one drains, or its install was rolled back. Generations
	// continue past it while any record of the name is left.
	HighGeneration uint32 `json:"high_generation,omitempty"`
}

type sidInventory struct {
	Version int         `json:"version"`
	Records []sidRecord `json:"records"`
}

// A separate directory keeps allocation cleanup independent of registration
// replacement and of Store.Remove. An empty inventory is retained as well.
type sidInventoryStore struct {
	path  string
	write func(string, []byte) error
}

func openSIDInventory(dir string) (*sidInventoryStore, error) {
	invDir := filepath.Join(dir, "local-sids")
	s := &sidInventoryStore{path: filepath.Join(invDir, "state.json"), write: writeFileAtomic}
	marker := filepath.Join(dir, "local-sids.version")
	version, markerErr := os.ReadFile(marker)
	if markerErr != nil && !errors.Is(markerErr, os.ErrNotExist) {
		return nil, markerErr
	}
	if markerErr == nil && string(version) != "1\n" {
		return nil, fmt.Errorf("unsupported local SID inventory marker")
	}
	_, err := os.Stat(invDir)
	if errors.Is(err, os.ErrNotExist) {
		if markerErr == nil {
			return nil, fmt.Errorf("local SID inventory directory is missing")
		}
		if err := os.Mkdir(invDir, 0o700); err != nil {
			return nil, err
		}
		if err := syncDir(dir); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	if _, err := s.load(); err != nil {
		// Before the enrollment marker is durable, no successful store
		// open can have installed a SID. Resume an interrupted first open
		// only when its snapshot is absent; never overwrite existing data.
		if !errors.Is(markerErr, os.ErrNotExist) || !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		if err := s.save(nil); err != nil {
			return nil, err
		}
	}
	if errors.Is(markerErr, os.ErrNotExist) {
		if err := writeFileAtomic(marker, []byte("1\n")); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func (s *sidInventoryStore) load() ([]sidRecord, error) {
	body, err := os.ReadFile(s.path)
	if err != nil {
		return nil, fmt.Errorf("read local SID inventory: %w", err)
	}
	var inv sidInventory
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&inv); err != nil {
		return nil, fmt.Errorf("decode local SID inventory: %w", err)
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return nil, fmt.Errorf("local SID inventory has trailing data")
	}
	if inv.Version != sidInventoryVersion && inv.Version != sidInventoryDrainVersion {
		return nil, fmt.Errorf("local SID inventory version %d is unsupported", inv.Version)
	}
	if inv.Records == nil {
		return nil, fmt.Errorf("local SID inventory is missing its records array")
	}
	keys := make(map[string]bool)
	current := make(map[string]bool)
	addresses := make(map[netip.Addr]bool)
	reservations := make([]locator.SIDReservation, 0, len(inv.Records))
	for i := range inv.Records {
		r := &inv.Records[i]
		if err := r.check(inv.Version); err != nil {
			return nil, err
		}
		key := r.reservation().Key
		if keys[key] || addresses[r.SID] {
			return nil, fmt.Errorf("local SID inventory duplicates %q/%q or address %s", r.Owner, r.Name, r.SID)
		}
		keys[key], addresses[r.SID] = true, true
		if !r.Draining {
			name := sidReservationKey(r.Owner, r.Name)
			if current[name] {
				return nil, fmt.Errorf("local SID inventory holds two current SIDs for %q/%q", r.Owner, r.Name)
			}
			current[name] = true
		}
		reservations = append(reservations, r.reservation())
	}
	if err := locator.NewManager().RestoreSIDReservations(reservations); err != nil {
		return nil, err
	}
	return inv.Records, nil
}

// check validates one decoded record and fills in its owner.
func (r *sidRecord) check(version int) error {
	if err := bpf.ValidatePluginBundleName(r.Plugin); err != nil {
		return err
	}
	r.Owner = bpf.OwnerPluginBundle(r.Plugin)
	if err := validateLocalSID(r.desired()); err != nil {
		return err
	}
	if err := r.Locator.ValidateStored(); err != nil {
		return err
	}
	if err := r.desired().checkLocator(r.Locator); err != nil {
		return err
	}
	sid, err := r.Locator.BuildSID(r.Function)
	if err != nil || sid != r.SID || r.SID.Zone() != "" {
		return fmt.Errorf("local SID inventory %q/%q has inconsistent address", r.Owner, r.Name)
	}
	if version == sidInventoryVersion && (r.Generation != 0 || r.Draining || r.DrainDeadline != 0 || r.DrainPhase != "" || r.HighGeneration != 0) {
		return fmt.Errorf("local SID inventory version 1 record %q/%q carries handover state", r.Owner, r.Name)
	}
	if r.Draining != (r.DrainDeadline > 0) {
		return fmt.Errorf("local SID inventory %q/%q: a draining record needs a deadline, and only one does", r.Owner, r.Name)
	}
	if r.Draining != (r.DrainPhase == drainHeld.String() || r.DrainPhase == drainDraining.String()) {
		return fmt.Errorf("local SID inventory %q/%q: a draining record needs a phase (held or draining), and only one has one", r.Owner, r.Name)
	}
	if r.HighGeneration != 0 && r.HighGeneration <= r.Generation {
		return fmt.Errorf("local SID inventory %q/%q: a high generation must be above the record's own", r.Owner, r.Name)
	}
	return nil
}

// save writes records as version 2 while any of them drains or is past
// generation 0, and as version 1 otherwise. A name's generation is kept as
// long as the name has a record: dropping it would let a later handover
// install a second SID under an identity (sidhold.Plugin) an earlier
// generation of the name already had.
func (s *sidInventoryStore) save(records []sidRecord) error {
	if records == nil {
		records = []sidRecord{}
	}
	version := sidInventoryVersion
	for i := range records {
		owner, ok, err := bpf.ParsePluginOwnerTag(string(records[i].Owner))
		if err != nil || !ok || !owner.IsBundle() {
			return fmt.Errorf("local SID inventory has invalid owner %q", records[i].Owner)
		}
		records[i].Plugin = owner.Bundle
		if records[i].Draining || records[i].Generation != 0 || records[i].HighGeneration != 0 {
			version = sidInventoryDrainVersion
		}
	}
	sort.Slice(records, func(i, j int) bool {
		if records[i].Owner != records[j].Owner {
			return records[i].Owner < records[j].Owner
		}
		if records[i].Name != records[j].Name {
			return records[i].Name < records[j].Name
		}
		return records[i].Generation < records[j].Generation
	})
	body, err := json.MarshalIndent(sidInventory{Version: version, Records: records}, "", "  ")
	if err != nil {
		return err
	}
	if err := s.write(s.path, body); err != nil {
		return fmt.Errorf("save local SID inventory: %w", err)
	}
	return nil
}

func (r sidRecord) desired() LocalSID {
	return LocalSID{
		Name: r.Name, Locator: r.Locator.Name, Slot: r.Slot,
		AuxRaw: r.AuxRaw, DecapVRF: r.DecapVRF, ArgumentLen: r.ArgumentLen, CSIDFlavor: r.CSIDFlavor,
	}
}

func sidReservationKey(owner bpf.OwnerTag, name string) string {
	// Length framing is unambiguous even if a guest name contains separators.
	return fmt.Sprintf("cplane/%d:%s%s", len(owner), owner, name)
}

// generationReservationKey is the reservation key of one generation of a
// name. Generation 0 keeps the key every SID had before handovers existed;
// a later one lives in its own namespace, length-framed like the first.
func generationReservationKey(owner bpf.OwnerTag, name string, generation uint32) string {
	if generation == 0 {
		return sidReservationKey(owner, name)
	}
	return fmt.Sprintf("cplane-gen/%d:%s%d:%s/%d", len(owner), owner, len(name), name, generation)
}

func (r sidRecord) reservation() locator.SIDReservation {
	return locator.SIDReservation{Key: generationReservationKey(r.Owner, r.Name, r.Generation), Locator: r.Locator, Function: r.Function}
}

// PersistentSIDAllocator protects caller-keyed allocations even before locators
// are registered. The daemon's locator.Manager implements this interface.
type PersistentSIDAllocator interface {
	SIDAllocator
	RestoreSIDReservations([]locator.SIDReservation) error
	AllocateReservedSID(key, locatorName string) (netip.Addr, locator.SIDReservation, error)
	ReleaseReservedSID(key string)
}

// ReserveStoredLocalSIDs must run before config locators, exporters or RPC can
// allocate. It restores reservations without requiring a guest or a live locator.
func ReserveStoredLocalSIDs(store *Store, alloc PersistentSIDAllocator) error {
	if store == nil {
		return nil
	}
	records, err := store.sids.load()
	if err != nil {
		return err
	}
	if len(records) == 0 {
		return nil
	}
	if alloc == nil {
		return fmt.Errorf("local SID inventory requires a persistent allocator")
	}
	reservations := make([]locator.SIDReservation, 0, len(records))
	for _, r := range records {
		reservations = append(reservations, r.reservation())
	}
	return alloc.RestoreSIDReservations(reservations)
}
