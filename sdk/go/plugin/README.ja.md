# Go の plugin aux client

`github.com/takehaya/vinbero/sdk/go/plugin` は、XDP plugin の独立 aux を管理するための型付き Go Connect RPC client である `PluginAux[T]` を提供します。
`vinberov1connect.PluginServiceClient` の `PluginAuxAlloc`、`PluginAuxUpdate`、`PluginAuxGet`、`PluginAuxFree` をラップしており、`vinberod` を操作する Go のプログラムから protobuf の request を手書きしたり `pkg/bpf` を import したりせずに、plugin の `<program>_aux` BTF struct に対応する SID ごとの aux 状態を管理できます。

C 側の `VINBERO_PLUGIN_AUX_TYPE` マクロ、`TAILCALL_AUX_LOOKUP`、CLI コマンドについては、[Plugin SDK の概要](../../README.ja.md) と [XDP plugin の設計資料](../../../docs/design/ja/plugin-sdk.md) を参照してください。

## クイックスタート

XDP plugin の C の `<program>_aux` struct を、同じ field 順、BTF の member 名に一致する `json:"..."` tag、C の alignment padding を表す明示的な `_` field で Go の struct に写します。
`NewPluginAux[T]` を plugin の `(map_type, slot)` の組に結び付け、`Alloc`、`Get`、`Update`、`Free` を呼びます。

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
    _     uint8   // delta の手前にある C の padding 1 byte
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

`Alloc` と `Update` は `encoding/json` で `T` を encode して送り、`vinberod` が plugin の BTF `<program>_aux` 定義に従って各 member を配置します。
`Get` は返された owner tag を確認したうえで、server が返す raw bytes を `encoding/binary` の `binary.NativeEndian` で `T` に decode します。これは server の BTF encoder と、host endian である BPF map の ABI に一致します。

## API リファレンス

| 識別子 | signature / 値 | 役割 |
| --- | --- | --- |
| `SidAuxPluginRawMax` | `const = 256` | C struct の最大 byte 数。`pkg/bpf.SidAuxPluginRawMax` に対応 |
| `Packed` | `type Packed struct{}` | C の `__attribute__((packed))` struct を表すために `T` へ `_ plugin.Packed` として宣言する marker |
| `NewPluginAux` | `NewPluginAux[T any](client vinberov1connect.PluginServiceClient, mapType string, slot uint32) *PluginAux[T]` | `(mapType, slot)` に紐づく型付き client を作り、`T` の C サイズが `SidAuxPluginRawMax`（`256`）を超えると panic する |
| `(*PluginAux[T]).Alloc` | `Alloc(ctx context.Context, v T) (uint32, error)` | `v` を JSON にして `PluginAuxAlloc` を呼び、確保された aux index を返す |
| `(*PluginAux[T]).Update` | `Update(ctx context.Context, idx uint32, v T) error` | `v` を JSON にして `PluginAuxUpdate` を呼び、server の所有者確認のうえで `idx` を上書きする |
| `(*PluginAux[T]).Get` | `Get(ctx context.Context, idx uint32) (T, error)` | RPC の前に `T` の layout を検査し、`PluginAuxGet` を呼んで owner tag を確認し、`Raw` を `binary.NativeEndian` で decode する |
| `(*PluginAux[T]).Free` | `Free(ctx context.Context, idx uint32) error` | `PluginAuxFree` で `idx` をゼロクリアして解放する（SID が参照中は `FailedPrecondition` で拒否） |

`Get` は現行の version 付き owner tag（`plugin:v1:<map_type>:<slot>`）と、旧版の daemon で確保されて pin 済み map に残る version なしの legacy tag（`plugin:<map_type>:<slot>`）の両方を受け付け、別の slot や組み込み SID が所有する entry は拒否します。
Connect RPC の error（`connect.CodePermissionDenied` や `connect.CodeNotFound` など）はそのまま返るため、`connect.CodeOf(err)` で検査できます。

## T の struct layout の規則

`Alloc` と `Update` が `encoding/json` を使い、`Get` が `encoding/binary`（`NativeEndian`）を使うため、`T` は次の 4 つの layout 規則を満たす必要があります。

### 固定サイズの型と field の tag

- 固定サイズの型だけを使います。slice、map、pointer、string に加え、`int`、`uint`、`uintptr` も使えません。サイズ明示の整数型（`uint8`、`uint16`、`uint32`、`uint64`、`int8`、`int16`、`int32`、`int64`）、固定長配列（`[4]byte` など）、固定サイズの struct を使ってください。
- C の struct と同じ field 順にし、BTF の member 名と一致する `json:"..."` tag を付けます。
- padding の field 名はすべて `_`（blank identifier）にします。`binary.Read` は `_` を読み飛ばしますが、`pad [3]byte` のような名前付きの非公開 field には値を設定できません。

### C の alignment padding の明示

`vinberod` は各 member を C の alignment offset に書き込みますが、`encoding/binary` は暗黙の alignment の隙間を飛ばさずに field を詰めて読み込みます。
そのため、C が member の手前に挿入する padding は `_` field として明示的に宣言してください。
たとえば C の `struct { __u8 flag; __u32 limit; }` では、手前の 3 byte の padding を明示します。
ネストした struct や配列要素の末尾に padding がある場合は、外側の struct の直後ではなく、そのネストした struct や要素型自身の末尾に `_` field を宣言します。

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

C 自身が alignment を取る広い型（たとえば `uint8` の後ろに `_ uint32`）で padding を宣言せず、`_ [3]byte` のように 1 byte 境界の型を使ってください。
最も外側の `T` の末尾だけに付く padding は後続の field offset をずらしませんが、256 byte のサイズ上限には含まれます。

### packed な C の struct

C の struct が `__attribute__((packed))` で宣言されているときは、field 間に padding を入れる代わりに `T` に `_ plugin.Packed` を宣言します。
`_` は非公開 field なので、`Alloc` と `Update` が送る JSON には含まれません。
packed な `T` の中にネストされた struct は C でも独自の alignment を保つため、その内部の padding field は引き続き宣言が必要です。

```go
type packedFlagLimit struct {
    _     plugin.Packed
    Flag  uint8  `json:"flag"`
    Limit uint32 `json:"limit"`
}
```

### サイズ上限と検証のタイミング

`T` の C 上のサイズ（padding を含む `unsafe.Sizeof(T)`、または `_ plugin.Packed` を持つ場合は各 field のサイズの合計）は `256` 以下（`SidAuxPluginRawMax`）でなければなりません。
`256` byte を超える型を `NewPluginAux` に渡すと、本番実行時ではなく構築時に検出できるよう panic します。

`Get` は RPC を送る前に `T` の layout を検査し、固定サイズでない型、名前付きの非公開 field、未宣言の C padding を拒否します（64 bit host 上での Go の field offset と、`encoding/binary` が詰めて読む offset を比較します）。
`Alloc`、`Update`、`Free` は `Get` のバイナリ decode 検査の影響を受けません。

union や可変長表現のようにこれらの制約を満たせない C の aux 型では、`vinberov1connect.PluginServiceClient` の `PluginAuxAlloc` / `PluginAuxUpdate` を直接呼び、`PluginAuxAllocRequest_Raw` / `PluginAuxUpdateRequest_Raw` で呼び出し側が encode した raw bytes を渡してください。

## 永続化と再起動時の整合

`vinberod` を再起動したときに確保済みの aux index がどう扱われるかは、`settings.pin_maps.enabled` によって変わります（[永続化と再起動時の挙動](../../../docs/design/ja/persistence.md) を参照）。

- `settings.pin_maps.enabled` が `false` のとき: daemon の再起動で BPF map とともにすべての index が失われるため、controller は起動時に aux entry を改めて確保します。
- `settings.pin_maps.enabled` が `true` のとき: daemon は SID に紐付いているかどうかを問わず、すべての確保済み index を owner tag と中身ごと復元します。controller が起動のたびに `Alloc` を呼び直すと古い index が残ったまま新しい index を消費し続け、最終的に `sid_aux_map`（組み込み SID と共有される `settings.entries.sid_function.capacity` 件）が枯渇して、aux を要する SID を新しく作れなくなります。

`settings.pin_maps.enabled` が `true` の環境で index の leak を防ぐには、起動時に `PluginAuxList`（`MapType`、`Slot`、`MatchSlot: true`）で slot がすでに所有している index を一覧し、`Get` で確認して必要なものを `Update` で再利用し、不要なものを `Free` で解放してから必要な分だけ `Alloc` します。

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

## PluginUnregister 前後の後片付け

`PluginUnregister` は、`settings.pin_maps.enabled` の有効・無効にかかわらず、その slot が所有する aux index を解放しません。
index が残っている場合は `PluginUnregister` が警告をログに出力し、解放または purge されるまで、次にその slot へ登録された plugin が残存 index を引き継ぎます。

次のいずれかの手順で index を解放してください。

- `PluginUnregister` の前: その slot の aux index を参照している SID を先に削除し、各 index に対して `aux.Free(ctx, idx)` を呼びます。
- `PluginUnregister` の後: `(map_type, slot)` を指定して `PluginAuxPurge` を呼び、どの SID からも参照されていない index をまとめて解放します。plugin が登録されたままの slot に対する `PluginAuxPurge` は `FailedPrecondition` を返します。成功時は `PurgedCount` と、SID が参照しているため残された `InUseIndices` を返すので、該当 SID を削除してから再度 purge してください。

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

対応する CLI の subcommand は `vinbero plugin aux list`、`vinbero plugin aux free`、`vinbero plugin aux purge` です。

## package の対象範囲

`sdk/go/plugin` は、`pkg/bpf` を依存に引き込まずに import できるよう、対象を `PluginAux[T]`、`Packed`、`SidAuxPluginRawMax` に限定しています。
`PluginRegister`、`PluginUnregister`、`PluginList`、`PluginAuxList`、`PluginAuxPurge`、および raw bytes 版の `PluginAuxAlloc` / `PluginAuxUpdate` は `vinberov1connect.PluginServiceClient` を直接呼び出してください。

Go で control plane plugin を書く手順は [Go の control plane plugin SDK](../cplane/README.ja.md) を参照してください。
`vinberod` を使わずにコンパイル済みの WASM control plane plugin をテストする方法は [`sdk/go/cplaneharness`](../cplaneharness/README.ja.md) を参照してください。
