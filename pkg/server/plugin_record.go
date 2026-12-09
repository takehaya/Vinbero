package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/netresource"
)

const pluginRecordVersion = 1

// pluginRecord is what PluginRegister keeps of a registration so the daemon
// can load the same program into the same slot again after a restart. The
// ELF is kept whole, and its sha256 is what identifies the program across
// the restart.
type pluginRecord struct {
	Version int    `json:"version"`
	MapType string `json:"map_type"`
	Slot    uint32 `json:"slot"`
	Program string `json:"program"`
	SHA256  string `json:"sha256"`
	ELF     []byte `json:"elf"`
	// Complete is written false before the program goes into the slot and
	// true once the slot holds it. A start loads only complete records.
	Complete bool `json:"complete"`
}

func newPluginRecord(msg *v1.PluginRegisterRequest, complete bool) pluginRecord {
	sum := sha256.Sum256(msg.BpfElf)
	return pluginRecord{
		Version: pluginRecordVersion, MapType: msg.MapType, Slot: msg.Index,
		Program: msg.Program, SHA256: hex.EncodeToString(sum[:]), ELF: msg.BpfElf,
		Complete: complete,
	}
}

func (r pluginRecord) request() *v1.PluginRegisterRequest {
	return &v1.PluginRegisterRequest{MapType: r.MapType, Index: r.Slot, Program: r.Program, BpfElf: r.ELF}
}

// pluginRecords keeps one file per registered slot in dir, next to the
// state file. A nil *pluginRecords keeps nothing.
type pluginRecords struct {
	dir string
	// write replaces a record file atomically; nil is
	// netresource.WriteFileAtomic. Tests make it fail.
	write func(path string, body []byte) error
	// sync flushes a directory; nil is syncDir. Tests make it fail.
	sync func(dir string) error
}

func (s *pluginRecords) syncDir(dir string) error {
	if s.sync != nil {
		return s.sync(dir)
	}
	return syncDir(dir)
}

// ensureDir makes the record directory durable before a record is written
// into it. Every call syncs the parent of the record directory, whether or
// not this call created it, so a retry after a failed sync syncs it again.
// The state file's directory need not exist yet (it is created on the
// first state write), so the directories above the record directory that
// this call creates have their parents synced as well.
func (s *pluginRecords) ensureDir() error {
	var created []string
	for d := s.dir; ; d = filepath.Dir(d) {
		_, err := os.Stat(d)
		if err == nil || filepath.Dir(d) == d {
			break
		}
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		created = append(created, d)
	}
	if err := os.MkdirAll(s.dir, 0o755); err != nil {
		return err
	}
	parents := []string{filepath.Dir(s.dir)}
	for i := 1; i < len(created); i++ {
		parents = append(parents, filepath.Dir(created[i]))
	}
	for _, p := range parents {
		if err := s.syncDir(p); err != nil {
			return err
		}
	}
	return nil
}

func (s *pluginRecords) writeFile(path string, body []byte) error {
	if s.write != nil {
		return s.write(path, body)
	}
	return netresource.WriteFileAtomic(path, body)
}

func (s *pluginRecords) path(mapType string, slot uint32) string {
	return filepath.Join(s.dir, fmt.Sprintf("%s-%d.json", mapType, slot))
}

// save records msg, complete or not, replacing what the slot had.
func (s *pluginRecords) save(msg *v1.PluginRegisterRequest, complete bool) error {
	if s == nil {
		return nil
	}
	body, err := json.Marshal(newPluginRecord(msg, complete))
	if err != nil {
		return err
	}
	if err := s.ensureDir(); err != nil {
		return err
	}
	return s.writeFile(s.path(msg.MapType, msg.Index), body)
}

// peek returns the bytes of the slot's record, nil when it has none.
func (s *pluginRecords) peek(mapType string, slot uint32) ([]byte, error) {
	if s == nil {
		return nil, nil
	}
	body, err := os.ReadFile(s.path(mapType, slot))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return body, err
}

// restore makes the slot's record what peek returned: those bytes, or no
// record when it had none.
func (s *pluginRecords) restore(mapType string, slot uint32, body []byte) error {
	if body != nil {
		return s.put(mapType, slot, body)
	}
	_, err := s.take(mapType, slot)
	return err
}

// take removes the slot's record and returns its bytes, nil when it had
// none, so a failed unregister can put it back.
func (s *pluginRecords) take(mapType string, slot uint32) ([]byte, error) {
	if s == nil {
		return nil, nil
	}
	path := s.path(mapType, slot)
	body, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if err := os.Remove(path); err != nil {
		return nil, err
	}
	if err := s.syncDir(s.dir); err != nil {
		// The removal may not survive a crash: put the record back and
		// fail, so the caller leaves the slot as it is.
		if perr := s.put(mapType, slot, body); perr != nil {
			return nil, errors.Join(err, perr)
		}
		return nil, err
	}
	return body, nil
}

// put writes back what take removed.
func (s *pluginRecords) put(mapType string, slot uint32, body []byte) error {
	if s == nil || body == nil {
		return nil
	}
	return s.writeFile(s.path(mapType, slot), body)
}

// list reads every record. A record that cannot be read or does not hold
// together is returned as an error and skipped; the others still load.
func (s *pluginRecords) list() ([]pluginRecord, []error) {
	if s == nil {
		return nil, nil
	}
	entries, err := os.ReadDir(s.dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, []error{err}
	}
	var (
		out  []pluginRecord
		errs []error
	)
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		rec, err := s.read(e.Name())
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", filepath.Join(s.dir, e.Name()), err))
			continue
		}
		out = append(out, rec)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].MapType != out[j].MapType {
			return out[i].MapType < out[j].MapType
		}
		return out[i].Slot < out[j].Slot
	})
	return out, errs
}

func (s *pluginRecords) read(name string) (pluginRecord, error) {
	body, err := os.ReadFile(filepath.Join(s.dir, name))
	if err != nil {
		return pluginRecord{}, err
	}
	var rec pluginRecord
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rec); err != nil {
		return pluginRecord{}, err
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return pluginRecord{}, errors.New("trailing data")
	}
	if rec.Version != pluginRecordVersion {
		return pluginRecord{}, fmt.Errorf("record version %d is unsupported", rec.Version)
	}
	if err := bpf.ValidatePluginSlot(rec.MapType, rec.Slot); err != nil {
		return pluginRecord{}, err
	}
	if filepath.Base(s.path(rec.MapType, rec.Slot)) != name {
		return pluginRecord{}, fmt.Errorf("record names %s slot %d", rec.MapType, rec.Slot)
	}
	sum := sha256.Sum256(rec.ELF)
	if hex.EncodeToString(sum[:]) != rec.SHA256 {
		return pluginRecord{}, errors.New("the ELF does not match its recorded sha256")
	}
	return rec, nil
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	return d.Sync()
}
