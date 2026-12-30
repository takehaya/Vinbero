# Go plugin aux client

`github.com/takehaya/vinbero/sdk/go/plugin` provides `PluginAux[T]`, a typed Go Connect RPC client for XDP plugin standalone aux lifecycle management.
It wraps the `PluginAuxAlloc`, `PluginAuxUpdate`, `PluginAuxGet`, and `PluginAuxFree` RPCs on `vinberov1connect.PluginServiceClient`, so Go controllers driving `vinberod` can manage per-SID aux state matching a plugin's `<program>_aux` BTF struct without hand-rolling protobuf requests or importing `pkg/bpf`.

For the C-side `VINBERO_PLUGIN_AUX_TYPE` macro, `TAILCALL_AUX_LOOKUP`, and CLI commands, see the [Plugin SDK overview](../../README.md) and the [XDP plugin design document](../../../docs/design/en/plugin-sdk.md).

## Quick start

Mirror the XDP plugin's C `<program>_aux` struct in Go with matching field order, `json:"..."` tags matching the BTF member names, and explicit `_` fields for C alignment padding.
Bind `NewPluginAux[T]` to the plugin's `(map_type, slot)` pair, then call `Alloc`, `Get`, `Update`, and `Free`.

```go
package main

import (
    "context"
    "log"

    "github.com/takehaya/vinbero/api/vinbero/v1/vinberov1connect"
    "github.com/takehaya/vinbero/sdk/go/plugin"
)

type demoAux struct {
    Limit uint32  `json:"limit"`
    Port  uint16  `json:"port"`
    Proto uint8   `json:"proto"`
    _     uint8   // C padding byte before delta
    Delta int32   `json:"delta"`
    Tag   [4]byte `json:"tag"`
    Bytes uint64  `json:"bytes"`
}

func manageAux(ctx context.Context, client vinberov1connect.PluginServiceClient) error {
    aux := plugin.NewPluginAux[demoAux](client, "endpoint", 32)

    idx, err := aux.Alloc(ctx, demoAux{Limit: 100, Port: 8080, Proto: 17})
    if err != nil {
        return err
    }
    cur, err := aux.Get(ctx, idx)
    if err != nil {
        return err
    }
    log.Printf("allocated idx=%d limit=%d", idx, cur.Limit)

    cur.Limit = 200
    if err := aux.Update(ctx, idx, cur); err != nil {
        return err
    }
    return aux.Free(ctx, idx)
}
```

`Alloc` and `Update` serialize `T` with `encoding/json` so `vinberod` lays out each member using the plugin's BTF `<program>_aux` definition.
`Get` verifies the returned owner tag and decodes the raw bytes returned by the server using `encoding/binary` in `binary.NativeEndian`, matching the server's BTF encoder and BPF map host-endian ABI.

## API reference

| Symbol | Signature / Value | Purpose |
| --- | --- | --- |
| `SidAuxPluginRawMax` | `const = 256` | Maximum C struct size in bytes, mirroring `pkg/bpf.SidAuxPluginRawMax` |
| `Packed` | `type Packed struct{}` | Marker declared as `_ plugin.Packed` on `T` for C `__attribute__((packed))` structs |
| `NewPluginAux` | `NewPluginAux[T any](client vinberov1connect.PluginServiceClient, mapType string, slot uint32) *PluginAux[T]` | Binds a typed client to `(mapType, slot)` and panics if the C size of `T` exceeds `SidAuxPluginRawMax` (`256`) |
| `(*PluginAux[T]).Alloc` | `Alloc(ctx context.Context, v T) (uint32, error)` | Marshals `v` as JSON, calls `PluginAuxAlloc`, and returns the allocated aux index |
| `(*PluginAux[T]).Update` | `Update(ctx context.Context, idx uint32, v T) error` | Marshals `v` as JSON and overwrites `idx` via `PluginAuxUpdate` after server ownership verification |
| `(*PluginAux[T]).Get` | `Get(ctx context.Context, idx uint32) (T, error)` | Checks `T`'s layout locally before any RPC, calls `PluginAuxGet`, checks the owner tag, and decodes `Raw` with `binary.NativeEndian` |
| `(*PluginAux[T]).Free` | `Free(ctx context.Context, idx uint32) error` | Zeroes `idx` and releases it via `PluginAuxFree` (refused with `FailedPrecondition` while a SID refers to `idx`) |

`Get` accepts both the current versioned owner tag (`plugin:v1:<map_type>:<slot>`) and the legacy unversioned tag (`plugin:<map_type>:<slot>`) kept by pinned entries allocated on older daemons, and rejects entries owned by another slot or by built-in SIDs.
Connect RPC errors (such as `connect.CodePermissionDenied` or `connect.CodeNotFound`) are returned unchanged so callers can inspect them with `connect.CodeOf(err)`.

## Struct layout rules for T

Because `Alloc` / `Update` use `encoding/json` and `Get` uses `encoding/binary` (`NativeEndian`), `T` must satisfy four layout rules.

### Fixed-size types and field tags

- Use fixed-size types only: no slices, maps, pointers, or strings, and no `int`, `uint`, or `uintptr`. Use explicitly sized integer types (`uint8`, `uint16`, `uint32`, `uint64`, `int8`, `int16`, `int32`, `int64`), fixed-length arrays (such as `[4]byte`), and fixed-size structs.
- Match the C struct field order and attach `json:"..."` tags matching the BTF member names.
- Name every padding field `_` (the blank identifier). `binary.Read` skips `_` fields and cannot set a named unexported field such as `pad [3]byte`.

### Explicit C alignment padding

`vinberod` writes each member at its C alignment offset, whereas `encoding/binary` reads fields packed without skipping implicit alignment holes.
Declare any alignment padding that C inserts before a member as a `_` field.
For C `struct { __u8 flag; __u32 limit; }`, declare the 3 bytes of padding explicitly.
When a nested struct or array element ends in tail padding, declare that trailing padding at the end of the nested struct or element type itself, not after the field in the enclosing struct.

```go
type flagLimit struct {
    Flag  uint8 `json:"flag"`
    _     [3]byte
    Limit uint32 `json:"limit"`
}

type paddedItem struct {
    A uint32 `json:"a"`
    B uint8  `json:"b"`
    _ [3]byte
}

type batchAux struct {
    Items [2]paddedItem `json:"items"`
    Tail  uint32        `json:"tail"`
}
```

Do not declare alignment padding with a wide type that C aligns itself (for example `_ uint32` after `uint8`); use byte-aligned fields such as `_ [3]byte`.
Trailing padding solely at the very end of the outermost `T` does not shift any field offset, though it still counts toward the 256-byte size limit.

### Packed C structs

When the C struct is declared with `__attribute__((packed))`, add a blank `_ plugin.Packed` field to `T` instead of inserting inter-field padding.
Because `_` is unexported, `encoding/json` omits it from `Alloc` and `Update` payloads.
Nested structs inside a packed `T` keep their own C alignment in C and must still declare their own padding fields.

```go
type packedFlagLimit struct {
    _     plugin.Packed
    Flag  uint8  `json:"flag"`
    Limit uint32 `json:"limit"`
}
```

### Size limit and validation

The C size of `T` (its `unsafe.Sizeof(T)` including C padding, or the sum of its fields' sizes when `_ plugin.Packed` is present) must be `<= 256` (`SidAuxPluginRawMax`).
`NewPluginAux` panics if `T` exceeds `256` bytes so layout overflow is caught immediately rather than in production.

`Get` validates `T`'s layout locally before issuing any RPC, rejecting non-fixed-size types, named unexported fields, and undeclared C padding (comparing Go's 64-bit struct field offsets against the packed offsets `encoding/binary` reads).
`Alloc`, `Update`, and `Free` do not depend on `Get`'s binary decode validation.

If a C aux type cannot satisfy these constraints (for example, a union or variable-length binary encoding), call `PluginAuxAlloc` and `PluginAuxUpdate` directly on `vinberov1connect.PluginServiceClient` with `PluginAuxAllocRequest_Raw` / `PluginAuxUpdateRequest_Raw` and marshal the bytes yourself.

## Persistence and restart reconciliation

What happens to allocated aux indices across a `vinberod` restart depends on `settings.pin_maps.enabled` (see [Persistence and restart behavior](../../../docs/design/en/persistence.md)):

- When `settings.pin_maps.enabled` is `false`: every aux index is lost with the BPF maps on daemon restart, so a controller allocates its aux entries again at startup.
- When `settings.pin_maps.enabled` is `true`: the daemon restores every allocated index (whether bound to a SID or not) with its owner tag and bytes. Calling `Alloc` again on every controller startup leaks the old indices and consumes fresh ones until `sid_aux_map` (whose capacity is `settings.entries.sid_function.capacity`, shared with built-in SIDs) runs out of free indices and new SIDs requiring aux cannot be created.

To avoid leaking indices when `settings.pin_maps.enabled` is `true`, list the indices the slot already owns at startup with `PluginAuxList` (`MapType`, `Slot`, `MatchSlot: true`), inspect them with `Get`, reuse desired entries with `Update`, and release unwanted indices with `Free` before calling `Alloc`:

```go
func reconcileSlotAux(
    ctx context.Context,
    client vinberov1connect.PluginServiceClient,
    aux *plugin.PluginAux[demoAux],
    desired demoAux,
) (uint32, error) {
    resp, err := client.PluginAuxList(ctx, connect.NewRequest(&v1.PluginAuxListRequest{
        MapType:   "endpoint",
        Slot:      32,
        MatchSlot: true,
    }))
    if err != nil {
        return 0, err
    }

    var keepIdx uint32
    var hasKeep bool
    for _, entry := range resp.Msg.Entries {
        if !hasKeep {
            if err := aux.Update(ctx, entry.Index, desired); err != nil {
                return 0, err
            }
            keepIdx, hasKeep = entry.Index, true
            continue
        }
        if err := aux.Free(ctx, entry.Index); err != nil {
            return 0, err
        }
    }
    if hasKeep {
        return keepIdx, nil
    }
    return aux.Alloc(ctx, desired)
}
```

## Cleanup around PluginUnregister

`PluginUnregister` does not free aux indices owned by the slot, whether `settings.pin_maps.enabled` is enabled or disabled.
`PluginUnregister` logs a warning if the slot still owns indices, and any plugin registered later in that slot inherits the remaining indices until they are freed or purged.

Release indices using either sequence:

- Before `PluginUnregister`: delete any SIDs referencing the slot's aux indices, then call `aux.Free(ctx, idx)` for each index.
- After `PluginUnregister`: call `PluginAuxPurge` for `(map_type, slot)` to free every index owned by the slot that no SID references. `PluginAuxPurge` returns `FailedPrecondition` while a plugin is still registered in the slot, and reports `PurgedCount` together with `InUseIndices` for any entries still referenced by a SID (delete those SIDs and purge again).

```go
if _, err := client.PluginUnregister(ctx, connect.NewRequest(&v1.PluginUnregisterRequest{
    MapType: "endpoint",
    Index:   32,
})); err != nil {
    return err
}

purgeResp, err := client.PluginAuxPurge(ctx, connect.NewRequest(&v1.PluginAuxPurgeRequest{
    MapType: "endpoint",
    Slot:    32,
}))
if err != nil {
    return err
}
if len(purgeResp.Msg.InUseIndices) > 0 {
    log.Printf("indices still referenced by SIDs: %v", purgeResp.Msg.InUseIndices)
}
```

The matching CLI operations are `vinbero plugin aux list`, `vinbero plugin aux free`, and `vinbero plugin aux purge`.

## Package scope

`sdk/go/plugin` intentionally exposes only `PluginAux[T]`, `Packed`, and `SidAuxPluginRawMax` so callers can import it without pulling in `pkg/bpf`.
Call `vinberov1connect.PluginServiceClient` directly for `PluginRegister`, `PluginUnregister`, `PluginList`, `PluginAuxList`, `PluginAuxPurge`, and raw-byte `PluginAuxAlloc` / `PluginAuxUpdate` requests.

For writing control-plane plugins in Go, see the [Go control-plane plugin SDK](../cplane/README.md).
For testing compiled WASM control-plane plugins without `vinberod`, see [`sdk/go/cplaneharness`](../cplaneharness/README.md).
