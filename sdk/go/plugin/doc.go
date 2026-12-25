// Package plugin is the Go-side client for Vinbero plugin aux lifecycle
// management. It wraps the PluginAuxAlloc / PluginAuxUpdate / PluginAuxGet /
// PluginAuxFree Connect RPCs so Go programs driving a Vinbero daemon can
// manage plugin state without hand-rolling the proto request structs.
//
// History. An earlier ADR deleted sdk/go/ on YAGNI grounds: the first
// pass exposed Client / ValidateFile / Map[K, V] helpers but nothing in
// the repo imported them. This package was later restored — only — because
// PluginAux[T] is the motivating use case for a typed client: callers
// want to pass a Go struct matching the plugin's BTF aux layout and have
// the SDK handle encoding + RPC. See docs/dev/plugin-sdk-implementation.md
// for the full rationale.
//
// Scope. Map[K, V] and the broader validate-from-Go wrappers are still
// out of scope; they will be reintroduced if a concrete need surfaces.
//
// T layout. PluginAux[T] uses encoding/json to send and encoding/binary
// (NativeEndian) to receive. NativeEndian matches the server's BTF
// encoder and the BPF data plane's in-memory layout (BPF maps are
// host-endian by ABI). T must therefore:
//
//   - Be fixed size: no slices, maps, pointers or strings, and no int,
//     uint or uintptr (use the sized integer types).
//   - Match the C struct field order, with JSON tags (`json:"..."`) that
//     match the BTF field names, and name every padding field _:
//     binary.Read cannot set a named unexported field.
//   - Declare the padding C puts before a member as a _ field. The daemon
//     writes each member at its C offset, while encoding/binary reads the
//     fields packed: for C {__u8 flag; __u32 limit;} T is
//     `Flag uint8; _ [3]byte; Limit uint32`. A nested struct or array
//     element that ends in padding declares it at the end of its own type.
//     The mirror of a C struct declared __attribute__((packed)) declares
//     `_ Packed` instead; the structs nested in it keep their padding.
//   - Have unsafe.Sizeof(T), or with _ Packed the sum of its fields' sizes,
//     <= 256 (SidAuxPluginRawMax). NewPluginAux panics otherwise.
//
// Get returns an error, before any RPC, for a T that is not fixed size,
// has a named unexported field or leaves C padding undeclared. It finds
// undeclared padding by comparing the offset of each field in Go's layout,
// which on the 64-bit hosts controllers run on is the C layout, with the
// offset encoding/binary reads it from. Alloc and Update are unaffected.
//
// Plugins that cannot meet these constraints should use the raw-bytes
// variants (PluginAuxAllocRequest.Raw) and marshal themselves.
//
// Persistence. What becomes of an index allocated with Alloc when the
// daemon restarts depends on settings.pin_maps.enabled
// (docs/design/en/persistence.md):
//
//   - Pinning off: every index is lost with the maps, so a controller
//     allocates its aux again at startup.
//   - Pinning on: the daemon restores every index, bound to a SID or not,
//     under the owner tag of its (map_type, slot) and with its bytes.
//     Allocating again at each startup would leave the old indices in use
//     and take new ones each time, until sid_aux_map (as many indices as
//     settings.entries.sid_function.capacity, shared with the aux of
//     built-in SIDs) has no free index and SIDs that need
//     aux cannot be created. Instead, list what the slot already owns with
//     the PluginAuxList RPC (MapType, Slot, MatchSlot: true), then reuse
//     those indices with Get and Update, or release the ones no longer
//     wanted with Free before allocating more.
//
// PluginUnregister does NOT free aux indices owned by the slot, with or
// without pinning: call Free per index before unregistering, or call the
// PluginAuxPurge RPC for the slot after unregistering. PluginUnregister
// logs a warning when the slot still owns indices, and until they are freed
// a plugin registered again in that slot inherits them.
package plugin
