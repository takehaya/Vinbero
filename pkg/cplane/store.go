package cplane

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
)

// A Store keeps registered plugins across a daemon restart.
//
// Without one, every plugin disappears when vinberod does, and the state
// it wrote does not: pinned maps outlive the process, so the daemon would
// come back holding forwarding entries under an owner that no longer
// exists and that nothing can reconcile or remove. The local-SID sweep
// exists precisely because that can happen, and a store is what keeps it
// from being the normal case.
//
// This is a deliberate departure from the daemon's usual stance that an
// external controller is the source of truth (docs/design/ja/persistence.md).
// A plugin is not state an external controller can re-push, because the
// plugin is what the controller would be: the whole point of loading one
// is that the logic lives here. An operator who prefers the other model
// can disable the store and re-register on boot.
type Store struct {
	dir  string
	sids *sidInventoryStore
}

// storeManifestVersion is stamped into every manifest so a future format
// change can be recognised rather than misread.
//
// Version 2 added the scope, which is an authorization field: a plugin
// restored without one comes back permitting nothing, and the registration
// path prunes the state it can no longer cover. A version-1 manifest
// (written before scopes existed) has no scope to restore, so restoring it
// under an empty scope would delete the forwarding state it wrote at boot.
// load refuses a version it does not write, which turns that into a visible
// restore failure that keeps the state pinned and the claims held rather
// than a silent prune -- see Store.load and Manager.Restore.
const storeManifestVersion = 2

// Context grants are authorization data. Older daemons must refuse the
// registration instead of restoring it while ignoring those restrictions.
const contextManifestVersion = 3

// Native implementations persist an exact linked source/dependency identity.
const nativeManifestVersion = 4
const srPolicyManifestVersion = 5
const probeManifestVersion = 6
const publishManifestVersion = 9

// manifestScope is the persisted form of a Scope: the five lists nested so
// they travel as a unit.
type manifestScope struct {
	Maps                  []string `json:"maps,omitempty"`
	Observe               []string `json:"observe,omitempty"`
	SRPolicyColors        []string `json:"sr_policy_colors,omitempty"`
	SRPolicyEndpoints     []string `json:"sr_policy_endpoints,omitempty"`
	SRPolicyMaxPreference uint32   `json:"sr_policy_max_preference,omitempty"`
	Locators              []string `json:"locators,omitempty"`
	VRFs                  []string `json:"vrfs,omitempty"`
	HeadendPrefixes       []string `json:"headend_prefixes,omitempty"`
	ProbeDestinations     []string `json:"probe_destinations,omitempty"`
	HeadendV4Slots        []uint32 `json:"headend_v4_slots,omitempty"`
	HeadendV6Slots        []uint32 `json:"headend_v6_slots,omitempty"`
	EndpointSlots         []uint32 `json:"endpoint_slots,omitempty"`
	PrefixSIDSubSubTLVs   []uint32 `json:"prefix_sid_sub_sub_tlvs,omitempty"`
	LargeCommunityAdmins  []uint32 `json:"large_community_admins,omitempty"`
	OpaqueFamilies        []string `json:"opaque_families,omitempty"`
}

// manifest is what is written beside a plugin's module.
type manifest struct {
	Backend        string                `json:"backend,omitempty"`
	NativeID       string                `json:"native_id,omitempty"`
	NativeVersion  string                `json:"native_version,omitempty"`
	NativeIdentity string                `json:"native_identity,omitempty"`
	Input          *v1.CplaneInputPolicy `json:"input,omitempty"`
	Version        int                   `json:"version"`
	Name           string                `json:"name"`
	Config         []byte                `json:"config,omitempty"`
	Families       []string              `json:"families,omitempty"`
	Behaviors      []uint16              `json:"behaviors,omitempty"`
	Capabilities   []string              `json:"capabilities,omitempty"`
	// Scope is persisted with the capabilities because it is half of the
	// same statement: a plugin restored with its capabilities and without
	// its scope would come back able to declare nothing, and one restored
	// the other way round would come back able to write where it was
	// never allowed. It nests so the five lists travel as a unit and a
	// later field cannot claim a generic top-level name (locators, vrfs)
	// that the scope also wants.
	Scope      *manifestScope `json:"scope,omitempty"`
	TickMillis int64          `json:"tick_millis,omitempty"`
	// Limits are persisted too, so a plugin registered with a budget of
	// its own comes back with it rather than silently on the defaults.
	MaxModuleBytes int    `json:"max_module_bytes,omitempty"`
	MaxMemoryPages uint32 `json:"max_memory_pages,omitempty"`
	CallTimeoutMs  int64  `json:"call_timeout_ms,omitempty"`
	MaxBufferBytes int    `json:"max_buffer_bytes,omitempty"`
	// Module is the file holding this registration's WebAssembly, named
	// after its content. The manifest naming the file is what makes an
	// upgrade atomic: a new registration writes a new file and only then
	// replaces the manifest, so a crash at any point leaves a manifest
	// beside the module it was saved with, never the old settings paired
	// with the new bytes.
	//
	// Empty in manifests written before this field existed; those refer to
	// the single <name>.wasm the store used to keep.
	Module  string `json:"module,omitempty"`
	SavedAt string `json:"saved_at"`
}

// ErrStoreNotCreated is what NewStore returns, wrapped, when the store's
// directory did not exist and could not be created (a read-only file
// system, a container started without the volume). Such a store holds no
// plugin, so the caller may run without one; a directory that exists and
// cannot be read is a different error, because the plugins in it would be
// lost, and so is a path through a symbolic link whose target is missing
// (see absentDir).
var ErrStoreNotCreated = errors.New("cplane store: directory does not exist and cannot be created")

// NewStore opens (creating if needed) the directory a store lives in.
func NewStore(dir string) (*Store, error) {
	if dir == "" {
		return nil, fmt.Errorf("cplane store: empty directory")
	}
	missing := absentDir(dir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		if missing {
			return nil, fmt.Errorf("%w: %q: %w", ErrStoreNotCreated, dir, err)
		}
		return nil, fmt.Errorf("cplane store: %w", err)
	}
	// MkdirAll can create several parent links. Flush those too, including
	// links visible after a previously interrupted initialization, before a
	// successful open lets callers install state backed by this directory.
	absolute, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	for parent := filepath.Dir(absolute); ; parent = filepath.Dir(parent) {
		if err := syncDir(parent); err != nil {
			return nil, fmt.Errorf("cplane store: sync parent %q: %w", parent, err)
		}
		if filepath.Dir(parent) == parent {
			break
		}
	}
	sids, err := openSIDInventory(dir)
	if err != nil {
		return nil, fmt.Errorf("cplane store: %w", err)
	}
	return &Store{dir: dir, sids: sids}, nil
}

// absentDir reports whether dir is missing and could not be anywhere else:
// its deepest component that exists is a directory or a file, not a
// symbolic link that leads nowhere. Such a link (to a volume that is not
// mounted) may name a store that holds plugins, and so does a component
// that cannot be looked up.
func absentDir(dir string) bool {
	dir = filepath.Clean(dir)
	for p := dir; ; p = filepath.Dir(p) {
		fi, err := os.Lstat(p)
		if err == nil {
			if p == dir {
				return false
			}
			if fi.Mode()&fs.ModeSymlink == 0 {
				return true
			}
			_, err := os.Stat(p)
			return err == nil
		}
		if !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, syscall.ENOTDIR) {
			return false
		}
		if filepath.Dir(p) == p {
			return false
		}
	}
}

// Dir is where the store keeps its files.
func (s *Store) Dir() string { return s.dir }

// Save records a registration so a restart can bring it back.
//
// The module goes to a file named after its content, and the manifest that
// names that file is replaced last and atomically. Every intermediate
// state is therefore a readable one: the old manifest still points at the
// old module until the moment the new manifest lands. Writing the module
// in place instead would leave an upgrade that died between the two with
// the previous registration's capabilities and config paired with the new
// module's bytes.
func (s *Store) Save(reg Registration) error {
	if s == nil {
		return nil
	}
	if err := bpf.ValidatePluginBundleName(reg.Name); err != nil {
		return err
	}
	// The previous module is read before anything is written, so it can be
	// removed once the manifest no longer refers to it.
	previous := s.previousModulePath(reg.Name)
	if err := validateSaveRegistration(reg); err != nil {
		return err
	}
	moduleFile, err := s.writeRegistrationModule(reg)
	if err != nil {
		return err
	}
	body, err := json.MarshalIndent(manifestForSave(reg, moduleFile), "", "  ")
	if err != nil {
		return fmt.Errorf("cplane store: encode manifest for %q: %w", reg.Name, err)
	}
	if err := writeFileAtomic(s.manifestPath(reg.Name), body); err != nil {
		return fmt.Errorf("cplane store: write manifest for %q: %w", reg.Name, err)
	}
	// Nothing refers to the old module now. Failing to remove it costs
	// disk, not correctness, so it is not worth failing the save over.
	if previous != "" && previous != filepath.Join(s.dir, moduleFile) {
		_ = os.Remove(previous)
	}
	return nil
}

// validateSaveRegistration refuses a registration whose backend fields do
// not describe a backend this store can write, before anything lands on
// disk.
func validateSaveRegistration(reg Registration) error {
	switch reg.Backend {
	case BackendNative:
		if len(reg.Module) != 0 || reg.NativeID == "" || reg.NativeVersion == "" || reg.NativeIdentity == "" {
			return fmt.Errorf("cplane store: invalid native identity")
		}
	case "", BackendWASM:
		if reg.NativeID != "" || reg.NativeVersion != "" || reg.NativeIdentity != "" {
			return fmt.Errorf("cplane store: WASM registration has native identity")
		}
	default:
		return fmt.Errorf("cplane store: unknown backend %q", reg.Backend)
	}
	return nil
}

// previousModulePath resolves the module named by the manifest already on
// disk, or "" when there is none to replace.
func (s *Store) previousModulePath(name string) string {
	old, err := s.readManifest(name)
	if err != nil || old.Module == "" {
		return ""
	}
	// Resolved through the same check as any other read: a manifest
	// naming a path rather than a name must not send this remove
	// outside the store.
	path, err := s.modulePathFor(name, old)
	if err != nil {
		return ""
	}
	return path
}

// writeRegistrationModule writes a WASM registration's module beside the
// manifest and returns the file name the manifest should name. A native
// registration has no module file.
func (s *Store) writeRegistrationModule(reg Registration) (string, error) {
	if reg.Backend == BackendNative {
		return "", nil
	}
	moduleFile := moduleFileName(reg.Name, reg.Module)
	if err := writeFileAtomic(filepath.Join(s.dir, moduleFile), reg.Module); err != nil {
		return "", fmt.Errorf("cplane store: write module for %q: %w", reg.Name, err)
	}
	return moduleFile, nil
}

// manifestForSave builds the manifest a save writes. The default version
// is replaced by the context version when the registration carries an
// input policy, and by the native version for a native backend; the later
// check wins.
func manifestForSave(reg Registration, moduleFile string) manifest {
	version := storeManifestVersion
	if reg.Input != nil {
		version = contextManifestVersion
	}
	if reg.Backend == BackendNative {
		version = nativeManifestVersion
	}
	if reg.Capabilities.Has(wasm.CapMap) || reg.Capabilities.Has(wasm.CapSRPolicy) || reg.Scope.hasSRPolicyScope() {
		version = srPolicyManifestVersion
	}
	if len(reg.Scope.ProbeDestinations) > 0 {
		version = probeManifestVersion
	}
	if reg.Capabilities.Has(wasm.CapPublish) || len(reg.Scope.Observe) != 0 {
		version = publishManifestVersion
	}
	// The manifest stores whole milliseconds. Zero selects the default.
	timeout := reg.Limits.CallTimeout.Milliseconds()
	if reg.Limits.CallTimeout > 0 && timeout == 0 {
		timeout = 1
	}
	m := manifest{
		Backend: reg.Backend, NativeID: reg.NativeID, NativeVersion: reg.NativeVersion, NativeIdentity: reg.NativeIdentity,
		Version:      version,
		Input:        reg.Input,
		Name:         reg.Name,
		Config:       reg.Config,
		Behaviors:    reg.Behaviors,
		Capabilities: reg.Capabilities.Names(),
		Scope: &manifestScope{
			Locators:              reg.Scope.Locators,
			VRFs:                  reg.Scope.VRFs,
			HeadendPrefixes:       reg.Scope.HeadendPrefixStrings(),
			ProbeDestinations:     reg.Scope.ProbePrefixes(),
			HeadendV4Slots:        reg.Scope.HeadendV4Slots,
			HeadendV6Slots:        reg.Scope.HeadendV6Slots,
			EndpointSlots:         reg.Scope.EndpointSlots,
			PrefixSIDSubSubTLVs:   reg.Scope.PrefixSIDSubSubTLVs,
			LargeCommunityAdmins:  reg.Scope.LargeCommunityAdmins,
			OpaqueFamilies:        reg.Scope.OpaqueFamilies,
			Maps:                  reg.Scope.Maps,
			Observe:               reg.Scope.Observe,
			SRPolicyColors:        reg.Scope.SRPolicyColors,
			SRPolicyEndpoints:     reg.Scope.SRPolicyEndpoints,
			SRPolicyMaxPreference: reg.Scope.SRPolicyMaxPreference,
		},
		TickMillis:     reg.TickInterval.Milliseconds(),
		MaxModuleBytes: reg.Limits.MaxModuleBytes,
		MaxMemoryPages: reg.Limits.MaxMemoryPages,
		CallTimeoutMs:  timeout,
		MaxBufferBytes: reg.Limits.MaxBufferBytes,
		Module:         moduleFile,
		SavedAt:        time.Now().UTC().Format(time.RFC3339),
	}
	for _, f := range reg.Families {
		m.Families = append(m.Families, string(f))
	}
	return m
}

// writeFileAtomic writes a file so a reader sees either the whole new
// content or the whole old one, never a partial write.
//
// The temporary file is fsynced before the rename: without that, a crash
// can leave the rename durable and the bytes it points at not, which is
// exactly the inconsistency the rename is there to prevent.
func writeFileAtomic(path string, body []byte) error {
	if err := replaceFile(path, body); err != nil {
		return err
	}
	return syncDir(filepath.Dir(path))
}

// replaceFile makes the replacement visible. The caller must sync the
// directory to make the rename durable across a crash.
func replaceFile(path string, body []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	// Both are cleanup after a successful rename has already moved the
	// file away, or after an error that is being returned: there is
	// nothing a failure here would add.
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(name)
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return err
	}
	if _, err := tmp.Write(body); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

// modulePathFor resolves the module a manifest names, refusing anything
// that is not a name this store could have written.
//
// The value comes off disk, and a path is not a name: a manifest saying
// "../../etc/something" would send the join outside the store, where the
// daemon then reads it and, on the next upgrade, deletes it. Requiring the
// exact shape Save produces means nothing else is reachable, whatever the
// file says.
func (s *Store) modulePathFor(name string, m manifest) (string, error) {
	if m.Module == "" {
		// Written before the store named its module: the single file it
		// used to keep, whose name this store builds itself.
		return s.modulePath(name), nil
	}
	// Checked against what this plugin's file would be named rather than
	// against a pattern of its own: the bundle name's allowed characters
	// live in one place, and a second spelling of them here would let a
	// name that registers fail to restore.
	digest, ok := strings.CutPrefix(m.Module, name+"-")
	if !ok {
		return "", fmt.Errorf("cplane store: manifest for %q names module %q, which belongs to another plugin",
			name, m.Module)
	}
	digest, ok = strings.CutSuffix(digest, ".wasm")
	if !ok || !moduleDigestPattern.MatchString(digest) {
		return "", fmt.Errorf("cplane store: manifest for %q names module %q, which is not a name this store writes",
			name, m.Module)
	}
	return filepath.Join(s.dir, m.Module), nil
}

// moduleDigestPattern is the content hash moduleFileName appends. Fixed
// length and hex only, so nothing between the plugin's name and the
// extension can be a path separator.
var moduleDigestPattern = regexp.MustCompile(`^[0-9a-f]{16}$`)

// moduleFileName names a module after its content, so an upgrade writes a
// new file rather than overwriting the one the current manifest names.
func moduleFileName(name string, module []byte) string {
	sum := sha256.Sum256(module)
	return fmt.Sprintf("%s-%x.wasm", name, sum[:8])
}

// Remove drops a plugin from the store. Missing files are not an error:
// unregistering something the store never held should still succeed.
func (s *Store) Remove(name string) error {
	if s == nil {
		return nil
	}
	if err := bpf.ValidatePluginBundleName(name); err != nil {
		return err
	}
	// The module is located before the manifest goes, since the manifest
	// is what names it.
	module := s.modulePath(name)
	if m, err := s.readManifest(name); err == nil {
		if path, err := s.modulePathFor(name, m); err == nil {
			module = path
		}
	}
	// Manifest first: it is what List reads, so removing it makes the
	// plugin gone even if the module removal then fails.
	if err := os.Remove(s.manifestPath(name)); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("cplane store: remove manifest for %q: %w", name, err)
	}
	if err := os.Remove(module); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("cplane store: remove module for %q: %w", name, err)
	}
	if err := os.Remove(s.policyPath(name)); err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := s.removeGroupsMark(name); err != nil {
		return err
	}
	// The unlinks are directory entries like any other, and buffered like
	// any other. Without this a power loss just after a successful
	// unregister can bring the plugin back on the next boot.
	return syncDir(s.dir)
}

// syncDir flushes a directory's own entries, so a create or an unlink in
// it survives a crash.
func syncDir(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	// Opened read-only for the sync; nothing was written through it, so a
	// close failure has nothing to report.
	defer func() { _ = dir.Close() }()
	return dir.Sync()
}

// readManifest reads and decodes one manifest without touching its module.
func (s *Store) readManifest(name string) (manifest, error) {
	body, err := os.ReadFile(s.manifestPath(name))
	if err != nil {
		return manifest{}, err
	}
	var m manifest
	if err := json.Unmarshal(body, &m); err != nil {
		return manifest{}, err
	}
	return m, nil
}

// List returns every stored registration, sorted by name so a boot
// sequence is reproducible.
//
// An entry that cannot be read is reported rather than skipped silently:
// a plugin the operator expects to be running and which is not is worth
// an error, and the caller decides whether to carry on without it.
func (s *Store) List() ([]Registration, error) {
	if s == nil {
		return nil, nil
	}
	names, err := s.names()
	if err != nil {
		return nil, err
	}

	// Every manifest is attempted, and the failures are collected rather
	// than returned at the first one. Stopping there would leave every
	// plugin later in the order unregistered while the state it wrote is
	// still pinned in the maps, owned by nobody -- one unreadable file
	// would take the rest down with it.
	out := make([]Registration, 0, len(names))
	var errs []error
	for _, name := range names {
		reg, err := s.load(name)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		out = append(out, reg)
	}
	return out, errors.Join(errs...)
}

// UnloadableManifest is a stored plugin whose manifest this daemon cannot
// turn into a registration -- most often one written in an older format.
type UnloadableManifest struct {
	Input     *v1.CplaneInputPolicy
	Name      string
	Behaviors []uint16
	Reason    error
	// Scope is the grant the manifest declared, when it is a current-version
	// manifest that parsed but whose module would not load (a missing .wasm,
	// say). Its slots and locators must stay reserved against another plugin
	// while its state is pinned, the same as a plugin that failed its prune.
	// Zero for a manifest too old to carry a scope.
	Scope Scope
}

// Unloadable reports the manifests that fail to load, so a restore can make
// them visible as unrestored rather than lose them to a startup log line.
// It reads the behaviors even when the rest of the manifest is not honoured
// (they are top-level and present in every version), so the reserved claims
// can be reported alongside.
func (s *Store) Unloadable() []UnloadableManifest {
	if s == nil {
		return nil
	}
	names, err := s.names()
	if err != nil {
		return nil
	}
	var out []UnloadableManifest
	for _, name := range names {
		if _, err := s.load(name); err == nil {
			continue
		} else {
			m, mErr := s.readManifest(name)
			behaviors := []uint16(nil)
			var scope Scope
			var input *v1.CplaneInputPolicy
			if mErr == nil {
				behaviors = m.Behaviors
				input = m.Input
				// A current-version manifest that parsed still carries its
				// scope even when the module will not load, so the grant can
				// be reserved. A version too old to have a scope leaves it
				// zero. A malformed scope is left zero rather than failing the
				// whole listing -- the plugin is unrestored either way.
				if (m.Version == storeManifestVersion || m.Version == contextManifestVersion || m.Version == nativeManifestVersion || m.Version == srPolicyManifestVersion || m.Version == probeManifestVersion || m.Version == publishManifestVersion) && m.Scope != nil {
					if sc, sErr := ParseScope(ScopeSpec{
						Locators:              m.Scope.Locators,
						VRFs:                  m.Scope.VRFs,
						HeadendPrefixes:       m.Scope.HeadendPrefixes,
						ProbeDestinations:     m.Scope.ProbeDestinations,
						HeadendV4Slots:        m.Scope.HeadendV4Slots,
						HeadendV6Slots:        m.Scope.HeadendV6Slots,
						EndpointSlots:         m.Scope.EndpointSlots,
						PrefixSIDSubSubTLVs:   m.Scope.PrefixSIDSubSubTLVs,
						LargeCommunityAdmins:  m.Scope.LargeCommunityAdmins,
						OpaqueFamilies:        m.Scope.OpaqueFamilies,
						Maps:                  m.Scope.Maps,
						Observe:               m.Scope.Observe,
						SRPolicyColors:        m.Scope.SRPolicyColors,
						SRPolicyEndpoints:     m.Scope.SRPolicyEndpoints,
						SRPolicyMaxPreference: m.Scope.SRPolicyMaxPreference,
					}); sErr == nil {
						scope = sc
					}
				}
			}
			out = append(out, UnloadableManifest{Name: name, Input: input, Behaviors: behaviors, Reason: err, Scope: scope})
		}
	}
	return out
}

// names lists the stored plugins, sorted so a boot sequence is
// reproducible.
func (s *Store) names() ([]string, error) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, fmt.Errorf("cplane store: read %s: %w", s.dir, err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || filepath.Ext(e.Name()) != ".json" {
			continue
		}
		names = append(names, e.Name()[:len(e.Name())-len(".json")])
	}
	sort.Strings(names)
	return names, nil
}

// StoredClaim is what a stored plugin claims, without its module.
type StoredClaim struct {
	Name      string
	Behaviors []uint16
}

// ListClaims returns the behaviors every stored plugin claims.
//
// It deliberately does not read the modules. A registration whose module
// is missing or corrupt is one that will fail to restore, and its
// codepoints are exactly the ones that must stay claimed: a private
// behavior nothing implements has to be withheld from the built-in
// appliers, which would otherwise install those routes as ordinary
// service SIDs. Reading through List would drop such a registration from
// the list entirely and reserve nothing for it.
func (s *Store) ListClaims() ([]StoredClaim, error) {
	if s == nil {
		return nil, nil
	}
	names, err := s.names()
	if err != nil {
		return nil, err
	}
	out := make([]StoredClaim, 0, len(names))
	var errs []error
	for _, name := range names {
		m, err := s.readManifest(name)
		if err != nil {
			errs = append(errs, fmt.Errorf("cplane store: read manifest for %q: %w", name, err))
			continue
		}
		// The version is NOT checked here, on purpose. A manifest this
		// daemon will refuse to restore (an older version) is precisely the
		// one whose behaviors must stay reserved: a route carrying its
		// codepoint would otherwise reach the built-in appliers and be
		// installed as an ordinary service SID with the wrong meaning. The
		// Behaviors field is top-level and present in every version, so it
		// is readable even when the rest of the manifest is not honoured.
		if len(m.Behaviors) == 0 {
			continue
		}
		out = append(out, StoredClaim{Name: m.Name, Behaviors: m.Behaviors})
	}
	return out, errors.Join(errs...)
}

// load reads one stored registration.
func (s *Store) load(name string) (Registration, error) {
	if err := bpf.ValidatePluginBundleName(name); err != nil {
		return Registration{}, fmt.Errorf("cplane store: %w", err)
	}
	body, err := os.ReadFile(s.manifestPath(name))
	if err != nil {
		return Registration{}, fmt.Errorf("cplane store: read manifest for %q: %w", name, err)
	}
	var m manifest
	if err := json.Unmarshal(body, &m); err != nil {
		return Registration{}, fmt.Errorf("cplane store: decode manifest for %q: %w", name, err)
	}
	if err := validateManifestVersion(name, m); err != nil {
		return Registration{}, err
	}
	if m.Version == nativeManifestVersion && m.Backend != BackendNative {
		return Registration{}, fmt.Errorf("cplane store: version 4 requires a native backend")
	}
	module, err := s.resolveBackendModule(name, &m)
	if err != nil {
		return Registration{}, err
	}

	reg := Registration{
		Backend: m.Backend, NativeID: m.NativeID, NativeVersion: m.NativeVersion, NativeIdentity: m.NativeIdentity,
		Input:        m.Input,
		Name:         m.Name,
		Module:       module,
		Config:       m.Config,
		Behaviors:    m.Behaviors,
		TickInterval: time.Duration(m.TickMillis) * time.Millisecond,
		Limits: wasm.Limits{
			MaxModuleBytes: m.MaxModuleBytes,
			MaxMemoryPages: m.MaxMemoryPages,
			CallTimeout:    time.Duration(m.CallTimeoutMs) * time.Millisecond,
			MaxBufferBytes: m.MaxBufferBytes,
		},
	}
	families, err := parseManifestFamilies(name, m)
	if err != nil {
		return Registration{}, err
	}
	reg.Families = families
	caps, err := parseManifestCapabilities(name, m)
	if err != nil {
		return Registration{}, err
	}
	reg.Capabilities = caps
	scope, err := resolveManifestScope(name, m)
	if err != nil {
		return Registration{}, err
	}
	reg.Scope = scope
	return reg, nil
}

// validateManifestVersion refuses a version this daemon does not write, and a
// store-version manifest carrying an input policy, before the rest of the
// manifest is trusted.
func validateManifestVersion(name string, m manifest) error {
	if (m.Version != storeManifestVersion && m.Version != contextManifestVersion && m.Version != nativeManifestVersion && m.Version != srPolicyManifestVersion && m.Version != probeManifestVersion && m.Version != publishManifestVersion) || (m.Scope != nil && len(m.Scope.ProbeDestinations) > 0 && m.Version != probeManifestVersion && m.Version != publishManifestVersion) || (m.Input != nil && m.Version == storeManifestVersion) {
		// A version this daemon does not write is refused rather than
		// coerced. For a version-1 manifest (pre-scope) that is deliberate:
		// it has no scope, and restoring it under an empty one would prune
		// the forwarding state it wrote. Refusing keeps that state pinned
		// and lands the plugin in Unrestored with this reason, so an
		// operator re-registers it with a scope rather than finding it
		// silently emptied. This mechanism is unreleased, so no migration
		// is provided -- a clean plugin store is the supported upgrade.
		return fmt.Errorf("cplane store: manifest for %q is version %d and this daemon writes version %d; "+
			"re-register the plugin (with a scope) to store it in the current format",
			name, m.Version, storeManifestVersion)
	}
	return nil
}

// resolveBackendModule validates the backend-specific fields and returns the
// module bytes. Only WASM reads a module file; a native registration has none.
func (s *Store) resolveBackendModule(name string, m *manifest) ([]byte, error) {
	switch m.Backend {
	case "", BackendWASM:
		// Legacy manifests must retain WASM semantics, even for an empty module.
		m.Backend = BackendWASM
		if m.NativeID != "" || m.NativeVersion != "" || m.NativeIdentity != "" {
			return nil, fmt.Errorf("cplane store: WASM manifest has native identity")
		}
		modulePath, err := s.modulePathFor(name, *m)
		if err != nil {
			return nil, err
		}
		module, err := os.ReadFile(modulePath)
		if err != nil {
			return nil, fmt.Errorf("cplane store: read module for %q: %w", name, err)
		}
		return module, nil
	case BackendNative:
		if (m.Version != nativeManifestVersion && m.Version != srPolicyManifestVersion && m.Version != probeManifestVersion && m.Version != publishManifestVersion) || m.Module != "" || m.NativeID == "" || m.NativeVersion == "" || m.NativeIdentity == "" {
			return nil, fmt.Errorf("cplane store: invalid native manifest")
		}
		return nil, nil
	default:
		return nil, fmt.Errorf("cplane store: unknown backend %q", m.Backend)
	}
}

// parseManifestFamilies converts the persisted family names.
func parseManifestFamilies(name string, m manifest) ([]bgp.Family, error) {
	var families []bgp.Family
	for _, f := range m.Families {
		fam, err := bgp.ParseFamily(f)
		if err != nil {
			return nil, fmt.Errorf("cplane store: manifest for %q: %w", name, err)
		}
		families = append(families, fam)
	}
	return families, nil
}

// parseManifestCapabilities converts the persisted capability names.
func parseManifestCapabilities(name string, m manifest) (wasm.Capabilities, error) {
	caps, err := wasm.ParseCapabilities(m.Capabilities)
	if err != nil {
		return nil, fmt.Errorf("cplane store: manifest for %q: %w", name, err)
	}
	return caps, nil
}

// resolveManifestScope restores the persisted scope. A manifest without a
// scope block restores as the empty scope, which permits nothing.
func resolveManifestScope(name string, m manifest) (Scope, error) {
	sc := m.Scope
	if sc == nil {
		sc = &manifestScope{}
	}
	scope, err := ParseScope(ScopeSpec{
		Locators:              sc.Locators,
		VRFs:                  sc.VRFs,
		HeadendPrefixes:       sc.HeadendPrefixes,
		ProbeDestinations:     sc.ProbeDestinations,
		HeadendV4Slots:        sc.HeadendV4Slots,
		HeadendV6Slots:        sc.HeadendV6Slots,
		EndpointSlots:         sc.EndpointSlots,
		PrefixSIDSubSubTLVs:   sc.PrefixSIDSubSubTLVs,
		LargeCommunityAdmins:  sc.LargeCommunityAdmins,
		OpaqueFamilies:        sc.OpaqueFamilies,
		Maps:                  sc.Maps,
		Observe:               sc.Observe,
		SRPolicyColors:        sc.SRPolicyColors,
		SRPolicyEndpoints:     sc.SRPolicyEndpoints,
		SRPolicyMaxPreference: sc.SRPolicyMaxPreference,
	})
	if err != nil {
		return Scope{}, fmt.Errorf("cplane store: manifest for %q: %w", name, err)
	}
	return scope, nil
}

func (s *Store) manifestPath(name string) string {
	return filepath.Join(s.dir, name+".json")
}

func (s *Store) modulePath(name string) string {
	return filepath.Join(s.dir, name+".wasm")
}
