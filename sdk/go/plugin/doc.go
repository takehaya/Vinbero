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
//   - Be fixed size (no slices, maps, pointers, strings, and no int, uint
//     or uintptr: use the sized integer types).
//   - Match the C struct field order exactly.
//   - Use JSON tags (`json:"..."`) that match the BTF field names.
//   - Declare every padding byte the C struct has before a member as a
//     blank (_) field, so that no field of T follows padding. The daemon
//     writes each member at its C offset, while encoding/binary reads the
//     fields of T packed: for C {__u8 flag; __u32 limit;} the Go struct
//     needs `Flag uint8; _ [3]byte; Limit uint32`. The padding at the very
//     end of T needs nothing. A nested struct that ends in padding needs a _
//     field for it when anything follows, best at the end of its type: a _
//     field right after the nested struct (or after a zero-size field that C
//     aligns) is taken as exactly that padding, so a reserved C member there
//     needs the padding declared in the type first. An array element that ends in padding needs it at the end of
//     the element type. An embedded struct without a json name is flattened,
//     as encoding/json sends its fields. A
//     padding field must be named _, since encoding/binary cannot set a
//     named unexported field. The mirror of a C struct declared
//     __attribute__((packed)) has no padding and declares `_ Packed`
//     instead.
//   - Mirror a C struct whose size, padding included, is
//     <= 256 (SidAuxPluginRawMax). NewPluginAux panics at construction
//     time if this is violated (judged by unsafe.Sizeof(T) when Get cannot
//     decode T).
//
// Get returns an error, before any RPC, for a T that breaks the first or
// the fourth rule, judged by the alignment the BPF target gives each field
// (a field of n bytes at a multiple of n); Alloc and Update are unaffected.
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
