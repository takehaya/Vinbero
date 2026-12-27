package server

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"connectrpc.com/connect"
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// pluginIdentRe matches the BPF section-name alphabet. Applied to the
// caller-controlled program / map_type strings before they hit the audit
// log so a malicious caller cannot inject newlines or quotes that would
// forge a synthetic event line in grep-based monitoring pipelines.
var pluginIdentRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)

// validPluginIdent reports whether s is a safe identifier to interpolate
// into a structured log record. Empty strings are rejected; the proto
// layer already screens those, this is defense in depth.
func validPluginIdent(s string) bool {
	return pluginIdentRe.MatchString(s)
}

type pluginSlotKey struct {
	MapType string
	Slot    uint32
}

// pluginEntry captures per-slot metadata the server needs after the
// Collection has been closed. AuxType is nil for plugins that did not
// declare a <program>_aux struct — those plugins can still be driven by
// plugin_aux_raw (hex), they just lose the JSON path.
type pluginEntry struct {
	program       string
	auxType       *btf.Struct
	ownedMapNames []string
	sharedRWNames []string
	sharedRONames []string
	registeredAt  time.Time
}

// PluginEntryInfo is a read-only snapshot of a registered plugin's metadata.
// Returned by SnapshotEntries for PluginList RPC and logging.
type PluginEntryInfo struct {
	MapType       string
	Slot          uint32
	Program       string
	HasAuxType    bool
	AuxTypeName   string
	OwnedMapNames []string
	SharedRWNames []string
	SharedRONames []string
	RegisteredAt  time.Time
}

type PluginServer struct {
	tables       map[string]*slotMap // slotMu
	mapPins      string
	mapOps       *bpf.MapOperations
	bpfConstants map[string]any
	roEnforce    bpf.ROEnforceMode
	logger       *zap.Logger

	mu       sync.RWMutex
	registry map[pluginSlotKey]*pluginEntry

	// records keeps each registration so the daemon loads it again after a
	// restart (RestoreRecorded). Nil keeps nothing.
	records *pluginRecords
	// slotMu serializes what changes a slot's program together with its
	// record (register, unregister, the start's reload), so two RPCs on one
	// slot cannot leave a record that disagrees with the slot. PluginAuxPurge
	// takes it too, so it never sees a slot filled but not yet registered.
	slotMu sync.Mutex
	// slotWritten is set by load just before it changes the slot, for
	// registerRecorded, which clears it. Guarded by slotMu.
	slotWritten bool
	// registerMu keeps PluginRegister to one ELF at a time, from parsing to
	// loading, so that the memory it may take (LoadPluginCollectionSpec) is
	// not multiplied by concurrent requests. It is taken before slotMu, which
	// is not held while the ELF is parsed.
	registerMu sync.Mutex
	// loadFn is load; tests replace it to fail or to stand in for the kernel.
	loadFn func(*v1.PluginRegisterRequest, *preparedPlugin) error

	// cplane runs the control-plane (WebAssembly) plugins. Nil when the
	// daemon was built without them, in which case those RPCs answer
	// Unimplemented rather than pretending to work.
	cplane             CplaneManager
	publicationStreams atomic.Int32
	// cplaneStoreErr is why the configured plugin store could not be
	// created; nil when there is one or none was configured.
	cplaneStoreErr error
}

func NewPluginServer(mapOps *bpf.MapOperations, bpfConstants map[string]any, roEnforce bpf.ROEnforceMode, logger *zap.Logger) *PluginServer {
	s := &PluginServer{
		mapOps:       mapOps,
		bpfConstants: bpfConstants,
		roEnforce:    roEnforce,
		logger:       logger,
		registry:     make(map[pluginSlotKey]*pluginEntry),
		tables:       make(map[string]*slotMap),
	}
	s.loadFn = s.load
	return s
}

// SnapshotNames returns slot -> program name for plugins currently
// registered under the given map type. Used by StatsServer for labeling.
// SetRecordDir makes PluginRegister record each registration in dir, one
// file per slot, and PluginUnregister remove it. Call it before the
// handlers are served.
func (s *PluginServer) SetRecordDir(dir string) {
	s.records = &pluginRecords{dir: dir}
}

// RestoreRecorded loads every recorded registration into its slot again,
// through the same path as PluginRegister, and returns how many it loaded.
// The daemon runs it at start, before the control-plane plugins are
// restored and before a graceful restart takes the links over: the PROG_ARRAY
// slots of a new load start empty, and a SID dispatching to an empty slot
// drops its packets that the kernel would forward. A record that cannot be
// read, or whose program cannot be loaded, is logged and its slot stays
// empty; the record is kept, so a later start tries again, and an
// unregister of the slot removes it.
func (s *PluginServer) RestoreRecorded() int {
	s.slotMu.Lock()
	defer s.slotMu.Unlock()
	records, errs := s.records.list()
	for _, err := range errs {
		s.logger.Warn("an XDP plugin record could not be read; its slot stays empty", zap.Error(err))
	}
	loaded := 0
	for _, rec := range records {
		fields := []zap.Field{zap.String("map_type", rec.MapType), zap.Uint32("slot", rec.Slot),
			zap.String("program", rec.Program), zap.String("sha256", rec.SHA256)}
		if !rec.Complete {
			// The registration did not finish (an error or a stop
			// part-way): the slot may never have held this program, so it
			// is not loaded. The record stays until an unregister removes
			// it or a registration replaces it.
			s.logger.Error("an XDP plugin registration did not complete before the daemon stopped; its slot stays empty until it is registered again",
				fields...)
			continue
		}
		if err := s.register(rec.request()); err != nil {
			s.logger.Warn("could not load a recorded XDP plugin again; its slot stays empty",
				append(fields, zap.Error(err))...)
			continue
		}
		s.logger.Info("loaded a recorded XDP plugin again", fields...)
		loaded++
	}
	return loaded
}

func (s *PluginServer) SnapshotNames(mapType string) map[uint32]string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[uint32]string)
	for k, entry := range s.registry {
		if k.MapType == mapType {
			out[k.Slot] = entry.program
		}
	}
	return out
}

// AuxType returns the BTF struct describing the plugin's aux layout, or
// nil if the plugin did not declare <program>_aux. Callers use this to
// encode plugin_aux_json into bytes.
func (s *PluginServer) AuxType(mapType string, slot uint32) *btf.Struct {
	s.mu.RLock()
	defer s.mu.RUnlock()
	entry, ok := s.registry[pluginSlotKey{MapType: mapType, Slot: slot}]
	if !ok {
		return nil
	}
	return entry.auxType
}

// SnapshotEntries returns a deterministic snapshot of all registered plugins.
// Optional filter restricts results to a single map_type ("" means all).
func (s *PluginServer) SnapshotEntries(mapTypeFilter string) []PluginEntryInfo {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]PluginEntryInfo, 0, len(s.registry))
	for k, e := range s.registry {
		if mapTypeFilter != "" && k.MapType != mapTypeFilter {
			continue
		}
		info := PluginEntryInfo{
			MapType:       k.MapType,
			Slot:          k.Slot,
			Program:       e.program,
			HasAuxType:    e.auxType != nil,
			OwnedMapNames: append([]string(nil), e.ownedMapNames...),
			SharedRWNames: append([]string(nil), e.sharedRWNames...),
			SharedRONames: append([]string(nil), e.sharedRONames...),
			RegisteredAt:  e.registeredAt,
		}
		if e.auxType != nil {
			info.AuxTypeName = e.auxType.Name
		}
		out = append(out, info)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].MapType != out[j].MapType {
			return out[i].MapType < out[j].MapType
		}
		return out[i].Slot < out[j].Slot
	})
	return out
}

func validatePluginRegisterRequest(msg *v1.PluginRegisterRequest) error {
	if len(msg.BpfElf) == 0 {
		return fmt.Errorf("bpf_elf is empty")
	}
	if msg.Program == "" {
		return fmt.Errorf("program is required")
	}
	if !validPluginIdent(msg.Program) {
		return fmt.Errorf("program must match [A-Za-z_][A-Za-z0-9_]{0,63}")
	}
	if !validPluginIdent(msg.MapType) {
		return fmt.Errorf("map_type must match [A-Za-z_][A-Za-z0-9_]{0,63}")
	}
	return nil
}

// adoptLiveMapShape makes a plugin ELF's declaration of a shared map match
// the live map it is replaced by: the capacity, which the daemon's
// configuration sets, and the flags, so a plugin built against SDK headers
// from before a map gained BPF_F_RDONLY_PROG still links to it (and the
// kernel then refuses any store the plugin makes into it). Devmaps are left
// as declared: the kernel adds BPF_F_RDONLY_PROG to every devmap, and the
// loader already accepts that difference. Declared contents are dropped: the
// loader would write those of a PROG_ARRAY into the live map.
// ValidatePluginCollection refuses such an ELF before it gets here.
func adoptLiveMapShape(ms *ebpf.MapSpec, m *ebpf.Map) {
	// The capacity the link compares with, read without a syscall that
	// could fail and leave the ELF's capacity to be refused as its fault.
	ms.MaxEntries = m.MaxEntries()
	if ms.Type != ebpf.DevMap && ms.Type != ebpf.DevMapHash {
		ms.Flags = m.Flags()
	}
	ms.Contents = nil
}

func (s *PluginServer) buildPluginMapReplacements(
	spec *ebpf.CollectionSpec,
	msg *v1.PluginRegisterRequest,
) (map[string]*ebpf.Map, []string, []string, []string) {
	sharedRO := s.mapOps.GetSharedReadOnlyMaps()
	sharedRW := s.mapOps.GetSharedReadWriteMaps()
	replacements := make(map[string]*ebpf.Map)
	var usedRO, usedRW, ownedMaps []string
	for name, ms := range spec.Maps {
		if m, ok := sharedRO[name]; ok {
			adoptLiveMapShape(ms, m)
			replacements[name] = m
			usedRO = append(usedRO, name)
			continue
		}
		if m, ok := sharedRW[name]; ok {
			adoptLiveMapShape(ms, m)
			replacements[name] = m
			usedRW = append(usedRW, name)
			continue
		}
		// The name is the ELF's BTF name, which nothing checks; one that
		// is not UTF-8 would make every PluginList response that lists the
		// plugin unencodable.
		ownedMaps = append(ownedMaps, strings.ToValidUTF8(name, "\uFFFD"))
	}
	sort.Strings(usedRO)
	sort.Strings(usedRW)
	sort.Strings(ownedMaps)
	s.logger.Info("plugin map linkage",
		zap.String("program", msg.Program),
		zap.String("map_type", msg.MapType),
		zap.Uint32("slot", msg.Index),
		zap.Strings("shared_ro", usedRO),
		zap.Strings("shared_rw", usedRW),
		zap.Strings("owned_maps", ownedMaps),
	)
	return replacements, usedRO, usedRW, ownedMaps
}

// pluginLoadError reports a failure to load a plugin's collection. When the
// kernel refuses the plugin's program, the fault is in the submitted ELF, as
// with a refusal by ValidatePluginCollection, so the code is invalid_argument.
// In warn mode this is how a write to a read-only map, which the validator
// let through, comes back. So is a shared map the ELF declares with another
// type, key or value size than the daemon's map it is linked to. Other
// failures, such as missing privileges or memory, stay internal.
func pluginLoadError(err error) *connect.Error {
	code := connect.CodeInternal
	if errors.Is(err, ebpf.ErrMapIncompatible) {
		return connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("failed to load BPF program: %w; rebuild with the current SDK headers", err))
	}
	if isVerifierRefusal(err) {
		code = connect.CodeInvalidArgument
	}
	return connect.NewError(code, fmt.Errorf("failed to load BPF program: %w", err))
}

// isVerifierRefusal reports whether err is the kernel refusing a program or
// its BTF as invalid. That is E2BIG (too many instructions, too large or too
// deep), or any other errno with a log that says why, such as EINVAL for an
// unknown helper, EACCES for a forbidden access or EBUSY for a second arena.
// An EINVAL without a reason is not enough: the kernel also returns it when
// allocating the program fails. An EINVAL whose log holds the verifier's
// closing statistics and no reason is: the kernel refused the program in a
// check that prints nothing. After a passing verification that is
// bpf_check_tail_call, for a program that cannot share a PROG_ARRAY, DEVMAP
// or CPUMAP it uses with the programs that map holds (another type or XDP
// flavor), the load-time twin of the refusal slotWriteCode reports. When the
// log shows a bad CO-RE relocation or an unknown kfunc, cilium/ebpf puts its
// own error in place of the errno, which counts too. Errnos about the
// loader's memory, fds, log buffer, signals or privileges never count: their
// log is a partial trace, or the type dump of BTF that loaded, not a reason.
func isVerifierRefusal(err error) bool {
	var ve *ebpf.VerifierError
	if !errors.As(err, &ve) || ve.Cause == nil {
		return false
	}
	var errno unix.Errno
	if !errors.As(ve.Cause, &errno) {
		return true
	}
	switch errno {
	case unix.E2BIG:
		return true
	case unix.EINVAL:
		if verifierRan(ve.Log) {
			return true
		}
	case unix.ENOMEM, unix.EMFILE, unix.ENFILE, unix.EBADF, unix.ENOSPC,
		unix.EAGAIN, unix.EINTR, unix.EPERM, unix.EFAULT:
		return false
	}
	return verifierExplained(ve.Log)
}

// verifierRan reports whether the log holds the line that counts the
// instructions processed, which the verifier prints at its end whether or not
// the program passed.
func verifierRan(log []string) bool {
	return slices.ContainsFunc(log, func(line string) bool {
		return strings.HasPrefix(strings.TrimSpace(line), "processed ")
	})
}

// verifierExplained reports whether a verifier log says why the program was
// refused. At the level cilium/ebpf retries a failed load with, the kernel
// rewinds the log each time a program, or one of its global functions, passes
// verification. A passing program leaves only the "processed N insns" line
// and, on kernels that verify global functions after the main program, a
// "Func#N ... is safe for any args that match its prototype" line. An error
// with nothing else comes from outside the verifier: a security module before
// it runs or when the program's fd is created (EACCES), or the JIT (ENOTSUPP).
func verifierExplained(log []string) bool {
	for _, line := range log {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "processed ") ||
			strings.HasPrefix(line, "Func#") && strings.HasSuffix(line, "is safe for any args that match its prototype") {
			continue
		}
		return true
	}
	return false
}

func (s *PluginServer) PluginRegister(
	ctx context.Context,
	req *connect.Request[v1.PluginRegisterRequest],
) (*connect.Response[v1.PluginRegisterResponse], error) {
	msg := req.Msg
	// Everything that needs no kernel is checked before a record is
	// written: a request refused here leaves the slot and its record as
	// they were. The slot is checked before the record path is built from it.
	if err := bpf.ValidatePluginSlot(msg.MapType, msg.Index); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("failed to register plugin: %w", err))
	}
	s.registerMu.Lock()
	defer s.registerMu.Unlock()
	spec, err := s.prepare(msg)
	if err != nil {
		return nil, err
	}
	s.slotMu.Lock()
	defer s.slotMu.Unlock()
	if err := s.registerRecorded(msg, spec); err != nil {
		return nil, err
	}
	return connect.NewResponse(&v1.PluginRegisterResponse{}), nil
}

// registerRecorded puts msg's program into its slot with the record kept in
// step, so that the next start loads exactly what the slot holds when this
// returns, or loads nothing into the slot and says so (RestoreRecorded
// skips an incomplete record). The record is written incomplete before the
// slot changes and completed after; a failure in between writes the slot's
// previous record back, and so does a panic of the loader, which net/http
// recovers from while the daemon goes on. After a panic from the change of the
// slot on, the slot may hold either program: the record stays incomplete and
// the slot's entry in the registry is dropped.
// The caller holds slotMu.
func (s *PluginServer) registerRecorded(msg *v1.PluginRegisterRequest, spec *preparedPlugin) error {
	if err := s.reuseMapsLocked(mapPrefix(msg.MapType, msg.Index), spec.layouts, nil); err != nil {
		return err
	}
	previous, err := s.records.peek(msg.MapType, msg.Index)
	if err != nil {
		return connect.NewError(connect.CodeInternal, fmt.Errorf("read the slot's record: %w", err))
	}
	s.slotWritten = false
	panicked, loaded := true, false
	defer func() {
		if loaded {
			return
		}
		if panicked && s.slotWritten {
			// Neither the old entry nor the new one is known to describe the
			// slot: list nothing for it and encode its aux as raw bytes.
			s.mu.Lock()
			delete(s.registry, pluginSlotKey{MapType: msg.MapType, Slot: msg.Index})
			s.mu.Unlock()
			s.logger.Error("registering a plugin panicked while it changed the slot; "+
				"the slot is not listed until it is registered again, and the next start leaves it empty",
				zap.String("map_type", msg.MapType), zap.Uint32("slot", msg.Index))
			return
		}
		if rerr := s.records.restore(msg.MapType, msg.Index, previous); rerr != nil {
			s.logger.Error("could not put back the record of a slot whose registration failed; "+
				"the next start leaves the slot empty",
				zap.String("map_type", msg.MapType), zap.Uint32("slot", msg.Index), zap.Error(rerr))
		}
	}()
	if err := s.records.save(msg, false); err != nil {
		panicked = false
		return connect.NewError(connect.CodeInternal, fmt.Errorf(
			"record the plugin, so that a restart loads it again: %w", err))
	}
	err = s.loadFn(msg, spec)
	panicked = false
	if err != nil {
		return err
	}
	loaded = true
	if err := s.records.save(msg, true); err != nil {
		// The completed record may or may not be on disk (the rename can
		// succeed and its directory sync fail): the next start loads this
		// program when it is, and otherwise leaves the slot empty with an
		// error naming it.
		s.logger.Error("a plugin is registered but its record could not be completed and synced; "+
			"the next start loads it if the record survived, and otherwise leaves its slot empty",
			zap.String("map_type", msg.MapType), zap.Uint32("slot", msg.Index), zap.Error(err))
		return connect.NewError(connect.CodeInternal, fmt.Errorf(
			"plugin registered, but its record could not be completed and synced: after a restart the slot "+
				"holds this program if the record survived, and is empty otherwise: %w", err))
	}
	return nil
}

// register loads msg's program and puts it into its PROG_ARRAY slot. It is
// the path both PluginRegister and RestoreRecorded take, so a recorded
// plugin is validated, linked to the shared maps and given the daemon's
// constants exactly as a registration over RPC is.
func (s *PluginServer) register(msg *v1.PluginRegisterRequest) error {
	spec, err := s.prepare(msg)
	if err != nil {
		return err
	}
	return s.loadFn(msg, spec)
}

type preparedPlugin struct {
	*ebpf.CollectionSpec
	layouts map[string]bpf.PluginMapCandidate
}

// prepare checks msg and builds its collection spec without the kernel:
// request fields, ELF parse, plugin validation and the daemon's constants.
func (s *PluginServer) prepare(msg *v1.PluginRegisterRequest) (*preparedPlugin, error) {
	if err := validatePluginRegisterRequest(msg); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}

	spec, err := bpf.LoadPluginCollectionSpec(msg.BpfElf)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("failed to parse BPF ELF: %w", err))
	}

	layouts, err := bpf.ValidatePluginWithMaps(spec, msg.Program, msg.MapType)
	if err != nil {
		if s.roEnforce == bpf.ROEnforceWarn && errors.Is(err, bpf.ErrPluginROWrite) &&
			!errors.Is(err, bpf.ErrPluginIntegrityMapWrite) {
			s.logger.Warn("plugin RO write violation (warn-only)",
				zap.String("program", msg.Program),
				zap.String("map_type", msg.MapType),
				zap.Uint32("slot", msg.Index),
				zap.Error(err),
			)
		} else {
			return nil, connect.NewError(connect.CodeInvalidArgument, err)
		}
	}

	// A constant that does not fit is a variable the ELF declares with
	// another size or type than the daemon's constant of that name.
	if err := setConstants(spec, s.bpfConstants); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	return &preparedPlugin{spec, layouts}, nil
}

// setConstants gives the variables of spec that the daemon has constants for
// their values, in name order, so that the error names the same variable each
// time.
func setConstants(spec *ebpf.CollectionSpec, constants map[string]any) error {
	names := make([]string, 0, len(constants))
	for name := range constants {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		varSpec, ok := spec.Variables[name]
		if !ok {
			continue
		}
		if err := varSpec.Set(constants[name]); err != nil {
			return fmt.Errorf("failed to rewrite BPF constant %s: %w", name, err)
		}
	}
	return nil
}

// load links spec to the shared maps, loads it and puts the program into
// its slot. It is the only step that changes the slot. Of the ELF's programs
// it loads msg.Program alone: the validator checked no other.
func (s *PluginServer) load(msg *v1.PluginRegisterRequest, prepared *preparedPlugin) error {
	spec, layouts := prepared.CollectionSpec, prepared.layouts
	for name := range spec.Programs {
		if name != msg.Program {
			delete(spec.Programs, name)
		}
	}
	replacements, usedRO, usedRW, ownedMaps := s.buildPluginMapReplacements(spec, msg)
	prefix := mapPrefix(msg.MapType, msg.Index)
	if err := s.reuseMapsLocked(prefix, layouts, replacements); err != nil {
		return err
	}

	// Load the collection with shared map references from vinbero.
	// This allows the plugin to access tailcall_ctx_map, stats_map, etc.
	// Unbound plugin maps are created fresh.
	coll, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{
		MapReplacements: replacements,
	})
	if err != nil {
		return pluginLoadError(err)
	}
	// Close the collection when done. The PROG_ARRAY map holds a kernel
	// reference to the program, so closing the userspace FD is safe.
	defer coll.Close()

	prog, ok := coll.Programs[msg.Program]
	if !ok {
		return connect.NewError(connect.CodeInternal, fmt.Errorf("program %q disappeared after load", msg.Program))
	}

	tables, err := loadedMaps(prefix, layouts, coll)
	if err != nil {
		return connect.NewError(connect.CodeInternal, err)
	}
	s.slotWritten = true
	if err := s.mapOps.RegisterPlugin(msg.MapType, msg.Index, prog.FD()); err != nil {
		return connect.NewError(slotWriteCode(err), fmt.Errorf("failed to register plugin: %w", err))
	}

	s.installMapsLocked(prefix, tables)
	// Capture the plugin's aux struct type, if it declared one via
	// VINBERO_PLUGIN_AUX_TYPE. The struct lives on in the server after
	// Collection.Close() because *btf.Struct is a pure Go value copied out
	// of spec.Types. Plugins without the anchor get auxType == nil, which
	// the JSON encoder treats as "use plugin_aux_raw instead".
	var auxType *btf.Struct
	if spec.Types != nil {
		var t *btf.Struct
		if err := spec.Types.TypeByName(msg.Program+"_aux", &t); err == nil {
			auxType = t
		}
	}

	s.mu.Lock()
	s.registry[pluginSlotKey{MapType: msg.MapType, Slot: msg.Index}] = &pluginEntry{
		program:       msg.Program,
		auxType:       auxType,
		ownedMapNames: ownedMaps,
		sharedRWNames: usedRW,
		sharedRONames: usedRO,
		registeredAt:  time.Now(),
	}
	s.mu.Unlock()

	return nil
}

// slotWriteCode is the code of a failure to put a loaded program into its
// PROG_ARRAY slot, whose range the request was checked against. The kernel
// answers EINVAL for a program the array cannot hold next to the programs it
// already tail-calls (another type, or another XDP flavor such as frags),
// which the submitted ELF has to fix. Anything else is the daemon's.
func slotWriteCode(err error) connect.Code {
	if errors.Is(err, unix.EINVAL) {
		return connect.CodeInvalidArgument
	}
	return connect.CodeInternal
}

// slotRemoveCode is the code of a failure to empty a PROG_ARRAY slot whose
// range the request was checked against: not_found for a slot that held no
// program (its record is dropped all the same), internal for the kernel or
// the endpoint hook failing, for example to withdraw the routes of the slot's
// SIDs.
func slotRemoveCode(err error) connect.Code {
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return connect.CodeNotFound
	}
	return connect.CodeInternal
}

func (s *PluginServer) PluginUnregister(
	ctx context.Context,
	req *connect.Request[v1.PluginUnregisterRequest],
) (*connect.Response[v1.PluginUnregisterResponse], error) {
	msg := req.Msg

	// The record goes first: a record left behind by a failed removal would
	// bring the program back at the next start. If the program then cannot
	// be removed, the record is put back -- unless the slot was already
	// empty (a recorded program the start could not load), so that an
	// unregister is how such a record is dropped.
	// The slot is checked before the record path is built from it.
	if err := bpf.ValidatePluginSlot(msg.MapType, msg.Index); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("failed to unregister plugin: %w", err))
	}
	s.slotMu.Lock()
	defer s.slotMu.Unlock()
	prefix := mapPrefix(msg.MapType, msg.Index)
	if err := s.reuseMapsLocked(prefix, nil, nil); err != nil {
		return nil, err
	}
	record, err := s.records.take(msg.MapType, msg.Index)
	if err != nil {
		// The slot keeps its program. The record may be gone too (its
		// removal was not synced and could not be put back): then the next
		// start leaves the slot empty, which only this line reports.
		s.logger.Error("could not remove the record of an XDP plugin; the slot keeps its program, "+
			"and if the record is gone the next start leaves the slot empty",
			zap.String("map_type", msg.MapType), zap.Uint32("slot", msg.Index), zap.Error(err))
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("remove the plugin's record: %w", err))
	}
	if err := s.mapOps.UnregisterPlugin(msg.MapType, msg.Index); err != nil {
		if !errors.Is(err, ebpf.ErrKeyNotExist) {
			if perr := s.records.put(msg.MapType, msg.Index, record); perr != nil {
				s.logger.Error("could not put back the record of a plugin whose removal failed",
					zap.String("map_type", msg.MapType), zap.Uint32("slot", msg.Index), zap.Error(perr))
			}
		}
		return nil, connect.NewError(slotRemoveCode(err), fmt.Errorf("failed to unregister plugin: %w", err))
	}

	s.mu.Lock()
	s.installMapsLocked(prefix, nil)
	delete(s.registry, pluginSlotKey{MapType: msg.MapType, Slot: msg.Index})
	s.mu.Unlock()

	// Surface orphan aux indices owned by this slot. PluginUnregister does
	// not free them — callers are expected to PluginAuxFree per index before
	// retiring the slot, or to PluginAuxPurge it; with pinned maps the
	// indices outlive a restart too. Log only; do not fail the RPC because
	// the registry / PROG_ARRAY removal already succeeded.
	ownerTag := bpf.AuxOwnerPluginTag(msg.MapType, msg.Index)
	if remaining := s.mapOps.CountAuxByOwner(ownerTag); remaining > 0 {
		s.logger.Warn("plugin slot unregistered with live aux entries",
			zap.String("owner", ownerTag),
			zap.String("map_type", msg.MapType),
			zap.Uint32("slot", msg.Index),
			zap.Int("remaining_aux", remaining),
		)
	}

	return connect.NewResponse(&v1.PluginUnregisterResponse{}), nil
}

func (s *PluginServer) PluginList(
	ctx context.Context,
	req *connect.Request[v1.PluginListRequest],
) (*connect.Response[v1.PluginListResponse], error) {
	entries := s.SnapshotEntries(req.Msg.MapTypeFilter)
	resp := &v1.PluginListResponse{Plugins: make([]*v1.PluginInfo, 0, len(entries))}
	for _, e := range entries {
		resp.Plugins = append(resp.Plugins, &v1.PluginInfo{
			MapType:       e.MapType,
			Slot:          e.Slot,
			Program:       e.Program,
			HasAuxType:    e.HasAuxType,
			AuxTypeName:   e.AuxTypeName,
			OwnedMapNames: e.OwnedMapNames,
			SharedRwNames: e.SharedRWNames,
			SharedRoNames: e.SharedRONames,
			RegisteredAt:  timestamppb.New(e.RegisteredAt),
		})
	}
	return connect.NewResponse(resp), nil
}
