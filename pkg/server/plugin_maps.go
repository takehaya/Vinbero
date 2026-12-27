package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"connectrpc.com/connect"
	"github.com/cilium/ebpf"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/cplane"
)

// slotMu protects the binding and the FD lifetime, not writes. A bound FD
// remains open even when a replacement program takes over its slot.
type slotMap struct {
	*bpf.ControllerMap
	owner, signature string
}

func mapSignature(layout bpf.PluginMapShape) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("%#v", layout))))
}

func mapPrefix(kind string, slot uint32) string { return fmt.Sprintf("%s:%d/", kind, slot) }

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
		parts := strings.Split(file.Name(), "-")
		if len(parts) != 4 {
			return fmt.Errorf("unexpected plugin map pin %q", file.Name())
		}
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
		s.tables[id] = &slotMap{&bpf.ControllerMap{Map: m, Layout: layout}, string(owner), parts[3]}
	}
	return nil
}

// CloseMaps runs after RPCs and controllers have stopped. Pins stay.
func (s *PluginServer) CloseMaps() {
	s.slotMu.Lock()
	defer s.slotMu.Unlock()
	for _, m := range s.tables {
		_ = m.Close()
	}
	clear(s.tables)
}

func (s *PluginServer) BindMap(owner, id string) (cplane.PluginMap, bool, error) {
	s.slotMu.Lock()
	defer s.slotMu.Unlock()
	m := s.tables[id]
	if m == nil {
		return nil, false, fmt.Errorf("%w: %s must be a private read-only program map of a supported type", cplane.ErrGrantHeld, id)
	}
	if m.owner != "" {
		if m.owner != owner {
			return nil, false, fmt.Errorf("%w: %s belongs to %s", cplane.ErrGrantHeld, id, m.owner)
		}
		return m.ControllerMap, false, nil
	}
	if s.mapPins != "" {
		if err := os.MkdirAll(s.mapPins, 0700); err != nil {
			return nil, false, err
		}
		filename := fmt.Sprintf("%s-%x-%s", strings.Replace(id, "/", "-", 1), owner, m.signature)
		if err := m.Pin(filepath.Join(s.mapPins, filename)); err != nil {
			return nil, false, err
		}
	}
	m.owner = owner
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
	m.owner = ""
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
func (s *PluginServer) reuseMapsLocked(prefix string, layouts map[string]bpf.PluginMapShape, replace map[string]*ebpf.Map) error {
	for id, m := range s.tables {
		name, ok := strings.CutPrefix(id, prefix)
		if !ok || m.owner == "" {
			continue
		}
		layout, ok := layouts[name]
		if !ok || mapSignature(layout) != m.signature {
			return connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("map %s must remain compatible and read-only for controller %q", id, m.owner))
		}
		if replace != nil {
			replace[name] = m.Map
		}
	}
	return nil
}

func (s *PluginServer) installMapsLocked(prefix string, layouts map[string]bpf.PluginMapShape, coll *ebpf.Collection) {
	for id, m := range s.tables {
		if strings.HasPrefix(id, prefix) && m.owner == "" {
			_ = m.Close()
			delete(s.tables, id)
		}
	}
	for name, layout := range layouts {
		id := prefix + name
		if s.tables[id] == nil && validPluginIdent(name) {
			s.tables[id] = &slotMap{&bpf.ControllerMap{Map: coll.DetachMap(name), Layout: layout}, "", mapSignature(layout)}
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
