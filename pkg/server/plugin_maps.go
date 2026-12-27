package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"connectrpc.com/connect"
	"github.com/cilium/ebpf"
	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/cplane"
)

// slotMu protects the binding and the FD lifetime, not writes. A bound FD
// remains open even when a replacement program takes over its slot.
type slotMap struct {
	*bpf.ControllerMap
	kernelID              ebpf.MapID
	owner, signature      string
	programWrites, warned bool
	bindSeen              bool // a restored pin can precede either half of the plugin
}

func mapSignature(layout bpf.PluginMapShape) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("%#v", layout))))
}

func mapPrefix(kind string, slot uint32) string { return fmt.Sprintf("%s:%d/", kind, slot) }

var controllerPin = regexp.MustCompile(`^(headend_v[46]|endpoint):[1-9][0-9]*-[a-zA-Z_][a-zA-Z_0-9]{0,63}-[0-9a-f]+-[0-9a-f]{64}$`)

// RemoveDisabledMapPins runs only after startup has succeeded. A later
// start with pinning enabled must not resurrect stale forwarding state.
func (s *PluginServer) RemoveDisabledMapPins(root string) error {
	if s.mapPins != "" {
		return nil
	}
	dir := filepath.Join(root, "plugin_maps")
	files, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var failed error
	for _, f := range files {
		if f.Type().IsRegular() && controllerPin.MatchString(f.Name()) {
			failed = errors.Join(failed, os.Remove(filepath.Join(dir, f.Name())))
		}
	}
	return failed
}

// OpenMapPins runs before RestoreRecorded. Keep the owner with the pin so
// cleanup is possible even if the controller cannot be instantiated.
func (s *PluginServer) OpenMapPins(root string, enabled bool) error {
	if !enabled {
		return nil
	}
	s.mapPins = filepath.Join(root, "plugin_maps")
	files, err := os.ReadDir(s.mapPins)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, file := range files {
		if !controllerPin.MatchString(file.Name()) {
			continue
		}
		parts := strings.Split(file.Name(), "-")
		owner, err := hex.DecodeString(parts[2])
		id := parts[0] + "/" + parts[1]
		if err != nil || bpf.ValidatePluginBundleName(string(owner)) != nil || s.tables[id] != nil {
			return fmt.Errorf("invalid plugin map pin %q", file.Name())
		}
		m, err := ebpf.LoadPinnedMap(filepath.Join(s.mapPins, file.Name()), nil)
		if err != nil {
			return err
		}
		layout := bpf.PluginMapShape{Type: m.Type(), KeySize: m.KeySize(), ValueSize: m.ValueSize(), MaxEntries: m.MaxEntries(), Flags: m.Flags()}
		s.tables[id] = &slotMap{ControllerMap: &bpf.ControllerMap{Map: m, Layout: layout}, owner: string(owner), signature: parts[3]}
	}
	return nil
}

// CloseMaps runs after RPCs and controllers have stopped. Pins stay.
func (s *PluginServer) CloseMaps() {
	s.slotMu.Lock()
	defer s.slotMu.Unlock()
	for _, m := range s.tables {
		if m.Map != nil {
			_ = m.Close()
		}
	}
	clear(s.tables)
}

// Reservation and adoption both call BindMap for the same binding.
func (s *PluginServer) warnMapWriterLocked(id string, m *slotMap) {
	if m.programWrites && !m.warned {
		s.logger.Warn("XDP program writes this map. Rows rewritten by the controller lose data stored by the program",
			zap.String("map", id), zap.String("controller", m.owner))
		m.warned = true
	}
}

func (s *PluginServer) BindMap(owner, id string) (cplane.PluginMap, bool, error) {
	s.slotMu.Lock()
	defer s.slotMu.Unlock()
	m := s.tables[id]
	if m == nil {
		return nil, false, fmt.Errorf("%w: %s must be a private program map of a supported type", cplane.ErrGrantHeld, id)
	}
	if m.owner != "" {
		if m.owner != owner {
			return nil, false, fmt.Errorf("%w: %s belongs to %s", cplane.ErrGrantHeld, id, m.owner)
		}
		m.bindSeen = true
		s.warnMapWriterLocked(id, m)
		return m.ControllerMap, false, nil
	}
	handle, err := ebpf.NewMapFromID(m.kernelID)
	if err != nil {
		return nil, false, err
	}
	if s.mapPins != "" {
		filename := fmt.Sprintf("%s-%x-%s", strings.Replace(id, "/", "-", 1), owner, m.signature)
		if err = os.MkdirAll(s.mapPins, 0700); err == nil {
			err = handle.Pin(filepath.Join(s.mapPins, filename))
		}
		if err != nil {
			_ = handle.Close()
			return nil, false, err
		}
	}
	m.Map = handle
	m.owner = owner
	m.bindSeen = true
	s.warnMapWriterLocked(id, m)
	return m.ControllerMap, true, nil
}

func (s *PluginServer) ReleaseMap(owner, id string) error {
	s.slotMu.Lock()
	defer s.slotMu.Unlock()
	m := s.tables[id]
	if m == nil || m.owner != owner {
		return fmt.Errorf("map %s is not held by %s", id, owner)
	}
	if m.IsPinned() {
		if err := m.Unpin(); err != nil {
			return err
		}
	}
	_ = m.Close()
	if m.kernelID == 0 { // restored pin without a program
		delete(s.tables, id)
	} else {
		m.ControllerMap = &bpf.ControllerMap{Layout: m.Layout}
		m.owner = ""
		m.bindSeen, m.warned = false, false
	}
	return nil
}

func (s *PluginServer) MapOwners() map[string][]string {
	s.slotMu.Lock()
	defer s.slotMu.Unlock()
	owners := map[string][]string{}
	for id, m := range s.tables {
		if m.owner != "" {
			owners[m.owner] = append(owners[m.owner], id)
		}
	}
	return owners
}

func (s *PluginServer) OwnerMaps(owner string) []string {
	s.slotMu.Lock()
	defer s.slotMu.Unlock()
	var ids []string
	for id, m := range s.tables {
		if m.owner == owner {
			ids = append(ids, id)
		}
	}
	return ids
}

// A nil layout set describes an unregister. Check this before modifying
// the slot record, and reuse every bound kernel map in the new collection.
func (s *PluginServer) reuseMapsLocked(prefix string, layouts map[string]bpf.PluginMapCandidate, replace map[string]*ebpf.Map) error {
	for id, m := range s.tables {
		name, ok := strings.CutPrefix(id, prefix)
		if !ok || m.owner == "" {
			continue
		}
		layout, ok := layouts[name]
		if !ok || mapSignature(layout.PluginMapShape) != m.signature {
			return connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("map %s must remain compatible for controller %q", id, m.owner))
		}
		if replace != nil {
			replace[name] = m.Map
		}
	}
	return nil
}

// Only maps referenced by the selected program qualify. Its kernel
// reference keeps each ID live after the collection closes.
func loadedMaps(prefix string, layouts map[string]bpf.PluginMapCandidate, coll *ebpf.Collection) (map[string]*slotMap, error) {
	tables := make(map[string]*slotMap, len(layouts))
	for name, layout := range layouts {
		if !validPluginIdent(name) {
			continue
		}
		info, err := coll.Maps[name].Info()
		if err != nil {
			return nil, err
		}
		id, ok := info.ID()
		if !ok {
			return nil, fmt.Errorf("no kernel ID for map %s", name)
		}
		tables[prefix+name] = &slotMap{
			ControllerMap: &bpf.ControllerMap{Layout: layout.PluginMapShape},
			kernelID:      id, signature: mapSignature(layout.PluginMapShape), programWrites: layout.ProgramWrites,
		}
	}
	return tables, nil
}

func (s *PluginServer) installMapsLocked(prefix string, tables map[string]*slotMap) {
	for id, m := range s.tables {
		if strings.HasPrefix(id, prefix) && m.owner == "" {
			delete(s.tables, id)
		}
	}
	for id, m := range tables {
		if bound := s.tables[id]; bound != nil {
			bound.programWrites = m.programWrites
			if bound.bindSeen {
				s.warnMapWriterLocked(id, bound)
			}
			bound.kernelID = m.kernelID
		} else {
			s.tables[id] = m
		}
	}
}

// Keep only dependency order and the limit next to the recorded ELF.
// Map contents live exclusively in bpffs.
func (s *PluginServer) LoadMapOrder(owner string) (cplane.MapOrder, error) {
	var order cplane.MapOrder
	if s.records == nil || s.mapPins == "" {
		return order, nil
	}
	if err := bpf.ValidatePluginBundleName(owner); err != nil {
		return order, err
	}
	body, err := os.ReadFile(filepath.Join(s.records.dir, owner+".map-order"))
	if os.IsNotExist(err) {
		return order, nil
	}
	if err != nil {
		return order, err
	}
	err = json.Unmarshal(body, &order)
	return order, err
}

func (s *PluginServer) SaveMapOrder(owner string, order cplane.MapOrder) error {
	if s.records == nil || s.mapPins == "" {
		return nil
	}
	if err := bpf.ValidatePluginBundleName(owner); err != nil {
		return err
	}
	path := filepath.Join(s.records.dir, owner+".map-order")
	if len(order.Names) == 0 {
		if err := os.Remove(path); os.IsNotExist(err) {
			return nil
		} else if err != nil {
			return err
		}
	} else {
		if err := s.records.ensureDir(); err != nil {
			return err
		}
		body, err := json.Marshal(order)
		if err != nil {
			return err
		}
		if err = s.records.writeFile(path, body); err != nil {
			return err
		}
	}
	return s.records.syncDir(s.records.dir)
}

// OpenQueryMap takes a private reference before the slot can change.
// Neither a read grant nor a cursor holds a writer reservation.
func (s *PluginServer) OpenQueryMap(id string) (*ebpf.Map, error) {
	if !s.slotMu.TryLock() {
		return nil, errors.New("slot busy")
	}
	defer s.slotMu.Unlock()
	m := s.tables[id]
	if m == nil {
		return nil, nil
	}
	if m.Map != nil {
		return m.Map.Clone()
	}
	return ebpf.NewMapFromID(m.kernelID)
}

func (s *PluginServer) QuerySlot(kind string, slot uint32) (bpf.SlotStatsEntry, error) {
	return s.mapOps.ReadSlot(kind, slot)
}
