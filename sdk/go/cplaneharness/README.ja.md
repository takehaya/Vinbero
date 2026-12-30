# control plane plugin のテスト harness

`github.com/takehaya/vinbero/sdk/go/cplaneharness` は、root 権限、BPF map、稼働中の `vinberod` を用意せずに、コンパイル済みの WebAssembly control plane plugin を Vinbero 本体の `pkg/cplane/wasm`（`wazero`）runtime で動かします。
daemon の capability の窓口をメモリ上の recorder に置き換え、daemon と同じ検証を実行して、commit 済みの各 desired set を通常の Go の値（`Declaration`）として返します。

WASM にコンパイルせず共有 Go controller の package を native に単体テストする場合は、`cplane.Client` にテスト用の `cplane.Host` 実装を注入します（[Go の control plane plugin SDK](../cplane/README.ja.md) を参照）。
コンパイルした WASM artifact を実際の ABI 境界越しに検証し、admission の検査、memory 上限、replay、restart、拒否された commit を確認するときに `cplaneharness` を使います。

## クイックスタート

コンパイル済みの `.wasm` の byte 列を読み込み、`cplaneharness.New` で `Harness` を起動して event を投入し、記録された宣言を検証します。

```go
package myplugin_test

import (
    "os"
    "testing"

    v1 "github.com/takehaya/vinbero/api/vinbero/v1"
    "github.com/takehaya/vinbero/pkg/cplane"
    "github.com/takehaya/vinbero/sdk/go/cplaneharness"
)

func TestSteersClaimedBehavior(t *testing.T) {
    module, err := os.ReadFile("plugin.wasm")
    if err != nil {
        t.Fatal(err)
    }
    h := cplaneharness.New(t, module, cplaneharness.Options{
        Capabilities: []string{"headend"},
        Behaviors:    []uint16{0x8001},
        Scope: cplane.ScopeSpec{
            HeadendPrefixes: []string{"10.0.0.0/8"},
        },
    })

    if _, err := h.Route(&v1.PluginRoute{
        Family:           "vpnv4",
        Peer:             "192.0.2.1",
        EndpointBehavior: 0x8001,
        Rd:               "65000:1",
        Prefix:           "10.0.0.0/24",
        Srv6Sid:          "fd00:2::100",
    }); err != nil {
        t.Fatalf("deliver route: %v", err)
    }

    decl, ok := h.LastDeclaration()
    if !ok || decl.Kind != v1.PluginApplyKind_PLUGIN_APPLY_KIND_HEADEND_V4 {
        t.Fatalf("unexpected declaration: %+v (ok=%v)", decl, ok)
    }
    if len(decl.Entries) != 1 || decl.Entries[0].GetTriggerPrefix() != "10.0.0.0/24" {
        t.Fatalf("entries = %+v, want 10.0.0.0/24", decl.Entries)
    }
}
```

`New(tb testing.TB, module []byte, opts Options) *Harness` は、admission、scope の検証、family の検査、observation 機能の検査、`configure` のいずれかが失敗すると、その場で `tb.Fatalf` によりテストを失敗させます。
各 WASM instance と共有の `wazero.CompilationCache` を閉じる `tb.Cleanup` を登録し、`configure` 中に宣言された local SID があれば直ちに `PLUGIN_EVENT_KIND_LOCAL_SID` の応答を配送し、guest が `wasm.FeatureObservation` を報告する場合は初回の `self` の replay も実行します。

## Options の設定

`Options` は、admission、grant、runtime の制限、host 側の模擬障害を決める登録設定を表します。

| field | 型 | 役割 |
| --- | --- | --- |
| `Capabilities` | `[]string` | 付与する書き込み capability。空のときは `headend`、`advertise`、`local_sid` が既定 |
| `Scope` | `cplane.ScopeSpec` | `cplane.ParseScope` で検証される operator 向けの scope。ゼロ値のときは scope 検査を省略 |
| `Behaviors` | `[]uint16` | grant に含める SRv6 endpoint behavior codepoint。`Scope` 指定時は広告でも検査 |
| `Families` | `[]string` | grant に含める購読 BGP family。空は全 family を意味し、`ipv4_unicast` は `New` で失敗 |
| `Config` | `[]byte` | `configure` にそのまま渡され、`Restart` でも引き継がれる operator の設定 bytes |
| `Limits` | `wasm.Limits` | instance ごとの資源上限（`MaxModuleBytes`、`MaxMemoryPages`、`CallTimeout`、`MaxBufferBytes`） |
| `Query` | `QueryFunc` | 認可を通った `vinbero.query` の要求に応答する callback |
| `DenyCommits` | `bool` | すべての `apply_commit` を policy 拒否で失敗させる（`SetDenyCommits` で切替可） |

### Capabilities と Scope

`Capabilities` が空の場合、`New` は `headend`、`advertise`、`local_sid` を付与します。
`map`、`sr_policy`、`publish` を試すときは明示的に名前を指定し、未付与の宣言種別が `apply_begin` で拒否されることを確認するときは `[]string{"advertise"}` のように絞って渡します。

`Scope` には `cplane.ScopeSpec` を使います（CLI や `CplanePluginScope` と同じ field 群: `HeadendPrefixes`、`Locators`、`VRFs`、`HeadendV4Slots`、`HeadendV6Slots`、`EndpointSlots`、`Maps`、`Observe`、`SRPolicyColors`、`SRPolicyEndpoints`、`SRPolicyMaxPreference`、`ProbeDestinations`、`PrefixSIDSubSubTLVs`、`LargeCommunityAdmins`、`OpaqueFamilies`、`AdvertisePrefixes`）。
`New` は `cplane.ParseScope` と `cplane.ScopeCoversCapabilities` を実行するため、IPv4-mapped IPv6 表記の prefix、範囲外の plugin slot、不正な observation topic、付与した capability を覆わない非空 scope は、`vinberod` の登録時と同じくテスト開始時点で失敗します。

ゼロ値の `Scope` は、配備先の scope を決める前に module を試せるよう意図的に scope 検査を省きます。
一方、`vinberod` では空 scope の登録が共有書き込みを拒否するため、本番向けの検証では必ず実際の `Capabilities`、`Scope`、`Behaviors` を渡してください。
`Scope` が非空のとき、広告経路の behavior は `Behaviors` に含まれる値か family の既定値でなければなりません（`CSIDFlavorNext` の local SID では claim した behavior だけが通ります）。

`Capabilities`、`Scope`、`Behaviors`、`Families` は `cplane.EncodeGrants` で符号化され、guest から `guest.Grants()` で読めます。
`Families` に `"ipv4_unicast"` を含めると `bgp.CheckDeliverableFamily` により `New` が失敗します。operator が定義する opaque family を含むほかの名前はそのまま受け付けます。

次は、1 つの harness で private XDP map への書き込みと認可済みの map query を有効にする例です。

```go
h := cplaneharness.New(t, module, cplaneharness.Options{
    Capabilities: []string{"map"},
    Families:     []string{"ipv6_unicast"},
    Scope: cplane.ScopeSpec{
        HeadendV4Slots: []uint32{16},
        Maps:           []string{"headend_v4:16/maglev"},
        Observe:        []string{"map:headend_v4:16/maglev"},
    },
    Query: func(_ context.Context, q *v1.PluginQuery, _ int) (*v1.PluginQueryResult, int64) {
        if q.GetMap().GetMap() != "headend_v4:16/maglev" {
            return nil, cplane.QueryAbsent
        }
        return &v1.PluginQueryResult{
            Rows: []*v1.PluginMapRow{
                {Key: []byte{0, 0, 0, 0}, Values: [][]byte{{1, 0, 0, 0, 0, 0, 0, 0}}},
            },
        }, 0
    },
})
```

### Query handler

`QueryFunc` の型は `func(context.Context, *v1.PluginQuery, int) (*v1.PluginQueryResult, int64)` です。
guest からの `vinbero.query` 呼び出しは、`Options.Query` に渡される前に必ず `cplane.Scope.RunQuery` を通ります。
`RunQuery` は protobuf の decode、要求と応答の buffer 上限 `limit`、および scope の認可を検証します。

- `map` の query には `Scope.Observe` に `"map:<map_id>"` が必要です。
- `slot_stats` の query には `Scope.HeadendV4Slots`、`Scope.HeadendV6Slots`、`Scope.EndpointSlots` のいずれかに該当 slot が必要です。
- `sr_policy` の query には `Scope.SRPolicyColors` と `Scope.SRPolicyEndpoints` に該当する color と endpoint が必要です。

成功時は status `0` と `*v1.PluginQueryResult` を返し、それ以外は `cplane.QueryInvalid`（`-1`）、`cplane.QueryDenied`（`-2`）、`cplane.QueryRetry`（`-3`）、`cplane.QueryAbsent`（`-4`）を返します。
`Options.Query` が nil の場合、認可を通った query は `cplane.QueryAbsent` になります。
有効な SR Policy の応答では、古い guest 向けの daemon 動作に合わせ、`Lists` を candidate 順に設定し、`Segments` に先頭の list を入れてください。

### Limits と設定

`Config` は初回起動時に guest の `configure` へそのまま渡され、`Restart` でも保持されます（`Reconfigure` で差し替えます）。

`Limits`（`wasm.Limits`）でゼロの field には `wasm.DefaultLimits()` が入ります（`MaxModuleBytes` は `16 MiB`、`MaxMemoryPages` は `1024`（`64 MiB`）、`CallTimeout` は `2s`、`MaxBufferBytes` は `4 MiB`）。
`MaxMemoryPages` を小さく設定する（たとえば `soak_test.go` の `256` page / `16 MiB`）と、大量更新テストで GC と memory 上限を確認できます。

## event、観測、tick の投入

`*Harness` には、host callback に対応する 4 つの入力 method があります。

| method | signature | 役割 |
| --- | --- | --- |
| `Route` | `Route(route *v1.PluginRoute) (*v1.PluginEventStatus, error)` | `PLUGIN_EVENT_KIND_ROUTE` を 1 件配送する簡略形 |
| `Deliver` | `Deliver(events ...*v1.PluginEvent) (*v1.PluginEventStatus, error)` | `PluginEventBatch` を送り、単調増加の sequence を割り当て、確保済み local SID を返送し、`PluginEventStatus` を decode する |
| `Observe` | `Observe(o *v1.PluginObservation) error` | `self` topic の観測値を投入して保持し、`Restart` で自動 replay する |
| `Tick` | `Tick(elapsed time.Duration) error` | host の単調時計を `elapsed` に進めて `on_tick` を呼び、確保済み local SID を返送する |

`Route` は BGP の経路広告または withdraw を 1 件配送します。
withdraw（`IsWithdraw: true`）では、BGP の wire の挙動に合わせて `EndpointBehavior` や path 属性を省きます。

`Deliver` は `Sequence` が 0 の event に単調増加の番号を振り、`handle_events` を呼び、新たに確保された local SID があれば `PLUGIN_EVENT_KIND_LOCAL_SID` として配送し、guest が返した `*v1.PluginEventStatus`（`PLUGIN_EVENT_DISPOSITION_QUARANTINE` などを含む）を返します。
BGP の replay marker（`PLUGIN_EVENT_KIND_START_OF_REPLAY` と `PLUGIN_EVENT_KIND_END_OF_REPLAY`）、local MAC event（`PLUGIN_EVENT_KIND_MAC`）、明示的な local SID 通知、および host や他 plugin からの観測（`link:<pattern>`、`route:<vrf>:<prefix>`、`peer:<address>`、`plugin:<name>`）には `Deliver` を使います。
topic の replay marker では `ReplaySource` と `Observation.Topic` の両方に topic 名を設定します。

`Observe` は `Topic: "self"` かつ空でない `Key` 専用です（`Value` には `v1.PluginItemStatus` を marshal した bytes、削除時は `Removed: true`）。
harness は残っている `self` の表を保持し、`Restart` の後に自動で replay します。
guest が `wasm.FeatureObservation` を返さない場合や `MaxBufferBytes` を超える場合、`Observe` は guest を呼ばずに nil を返します。

```go
// link と BGP peer の観測は Deliver で配送する。
linkVal, err := proto.Marshal(&v1.PluginLinkState{Oper: "up", Ifindex: 7})
if err != nil {
    t.Fatal(err)
}
peerVal, err := proto.Marshal(&v1.PluginPeerState{State: "established"})
if err != nil {
    t.Fatal(err)
}
if _, err := h.Deliver(
    &v1.PluginEvent{
        Kind: v1.PluginEventKind_PLUGIN_EVENT_KIND_OBSERVATION,
        Observation: &v1.PluginObservation{
            Topic: "link:eth*", Key: "eth0", Value: linkVal,
        },
    },
    &v1.PluginEvent{
        Kind: v1.PluginEventKind_PLUGIN_EVENT_KIND_OBSERVATION,
        Observation: &v1.PluginObservation{
            Topic: "peer:192.0.2.1", Key: "192.0.2.1", Value: peerVal,
        },
    },
); err != nil {
    t.Fatal(err)
}

// 保持される self の観測を投入し、単調時計を進める。
statusVal, err := proto.Marshal(&v1.PluginItemStatus{
    State:  v1.PluginItemStatus_STATE_WAITING,
    Reason: v1.PluginItemStatus_REASON_BINDING,
    Text:   "VRF binding unavailable",
})
if err != nil {
    t.Fatal(err)
}
if err := h.Observe(&v1.PluginObservation{
    Topic: "self",
    Key:   "advertise/vpnv4/vpn-a/10.7.0.0/24",
    Value: statusVal,
}); err != nil {
    t.Fatal(err)
}
if err := h.Tick(time.Second); err != nil {
    t.Fatal(err)
}
```

## 宣言と runtime の状態を確認する

commit に成功した transaction はすべて recorder の履歴に追加され、次の検査 method で参照できます。

| method | 戻り値の型 | 役割 |
| --- | --- | --- |
| `Declarations` | `[]Declaration` | commit 済みの全 desired set を古い順で返す |
| `LastDeclaration` | `(Declaration, bool)` | 直近の commit 済み `Declaration`。未 commit なら `false` |
| `MemoryStats` | `wasm.MemoryStats` | 実行中 instance の linear memory（64 KiB page 単位の最大到達値 `Pages` と上限 `MaxPages`） |
| `Logs` | `[]string` | `log` host function 経由で出力された行（`"<level>: <msg>"` 形式） |
| `Aborted` | `int` | guest が開いて `apply_abort` で破棄した transaction 数 |

各 `Declaration` は `Kind v1.PluginApplyKind` を持ち、種類に応じた slice に値が入ります。

| `Declaration` の field | 要素の型 | `v1.PluginApplyKind` |
| --- | --- | --- |
| `Entries` | `*v1.PluginHeadendEntry` | `PLUGIN_APPLY_KIND_HEADEND_V4`、`PLUGIN_APPLY_KIND_HEADEND_V6` |
| `Routes` | `*v1.PluginAdvertisedRoute` | `PLUGIN_APPLY_KIND_ADVERTISE` |
| `LocalSIDs` | `*v1.PluginLocalSid` | `PLUGIN_APPLY_KIND_LOCAL_SID` |
| `SRPolicies` | `*v1.PluginSrPolicyCandidate` | `PLUGIN_APPLY_KIND_SR_POLICY` |
| `Publications` | `*v1.PluginPublication` | `PLUGIN_APPLY_KIND_PUBLISH` |
| `MapEntries` | `*v1.PluginMapEntry` | `PLUGIN_APPLY_KIND_MAP` |

plugin が `PLUGIN_APPLY_KIND_LOCAL_SID` を commit すると、recorder は模擬的な `32/16/16/64`（`F3216`）の locator 配置を検証します（`expected_csid_format` は空または `"F3216"`、`argument_len <= 64`）。
検証を通ると SID 名ごとに合成の IPv6 アドレスを割り当て、`SidStructure` 付きの `PluginLocalSidAllocated` を `PLUGIN_EVENT_KIND_LOCAL_SID` として直ちに配送します。
同じ locator と `CSIDFlavor` であれば再宣言や `Restart` を跨いでも同じアドレスを保ち、locator や flavor が変わると新しいアドレスを割り当て、宣言から外れた名前は解放します。

`MemoryStats()` は、直前の guest 呼び出し時点での linear memory を 64 KiB の page 単位で返します。
WASM の linear memory は縮小しないため、`Pages` はその instance の high-water mark になります。`Restart` で新しい instance になると初期サイズから再び計測されます。

## 拒否、restart、replay を再現する

本番環境での不具合は最初の経路 event ではなく、commit の拒否、instance の trap と restart、撤回済み経路を含まない replay などで現れます。
`*Harness` はこうした一連の状況を直接再現できます。

- `Options.DenyCommits` と `SetDenyCommits(deny bool)` は、instance を置き換えずに host の policy 拒否（別所有者が key を保持している状態）を模擬します。`SetDenyCommits(false)` で解除して `Tick` を呼ぶと、失敗した transaction を `Aborted` として適切に片付けたうえで再試行して収束できるか検証できます。
- `Restart()` は実行中の instance を閉じ、共有の `wazero.CompilationCache` と同じ `Config` で新しい instance を起動します。確保済みの local SID アドレスは維持しつつ通知済み状態をリセットするため、再宣言後にアドレスが再通知されて再広告できるかを検証できます。保持している `self` の観測も自動で replay されます。
- `Reconfigure(config []byte)` は `Config` を差し替えて `Restart()` を呼び、所有状態と grant を引き継ぐ同名の設定更新を再現します。
- replay marker（`ReplaySource: "bgp"` の `PLUGIN_EVENT_KIND_START_OF_REPLAY` と `PLUGIN_EVENT_KIND_END_OF_REPLAY`）を使うと、複数 batch や tick を跨ぐ replay 中に宣言を保留することと、`Restart` 後の空 replay で古い entry を確実に削除することを検証できます。

```go
h := cplaneharness.New(t, module, cplaneharness.Options{
    DenyCommits: true,
})

// commit が拒否されている間に経路が変わっても、回復後は最新の状態を適用する。
if _, err := h.Route(&v1.PluginRoute{
    Family: "vpnv4", Peer: "192.0.2.1", EndpointBehavior: 0x8001,
    Rd: "65000:1", Prefix: "10.0.0.0/24", Srv6Sid: "fd00:2::1",
}); err != nil {
    t.Fatal(err)
}
h.SetDenyCommits(false)
if err := h.Tick(time.Second); err != nil {
    t.Fatal(err)
}

// Restart で guest のメモリは消えるため、空の BGP replay で古い entry を削除する。
h.Restart()
if _, err := h.Deliver(&v1.PluginEvent{
    Kind:         v1.PluginEventKind_PLUGIN_EVENT_KIND_END_OF_REPLAY,
    ReplaySource: "bgp",
}); err != nil {
    t.Fatal(err)
}
decl, ok := h.LastDeclaration()
if !ok || len(decl.Entries) != 0 {
    t.Fatalf("stale entries were not pruned: %+v", decl)
}
```

## race detector 付きでテストを実行する

`sdk/go/cplaneharness` を検証するときは `-race` を有効にしたまま実行してください。
Go の race detector（`-race`）の下では `wazero` の compiler 計装によりコンパイルと実行の負荷が大きく増え、特に `soak_test.go`（`MaxMemoryPages: 256` / 16 MiB の上限内で 50,000 組の広告と withdraw と 50 回の restart を実行）を含む全件実行は Go の既定 timeout である 10 分を超えることがあります。
CI に合わせて `-timeout 35m` を付け、repository 自身の harness テストを実行する前に example の WASM artifact をビルドしてください。

```sh
make cplane-example
go test -race -timeout 35m ./sdk/go/cplaneharness
# 開発中に特定のテストだけを実行する
go test -race -run '^TestPluginConvergesAfterRestart$' ./sdk/go/cplaneharness
```

## harness が扱う範囲

`cplaneharness` は `vinberod` と同じ chunk 検証、scope 境界、claim した behavior、query の framing を検査しますが、daemon 側のみが担う次の処理は recorder の対象外です。

- context input policy（`CplaneInputPolicy`）、`PLUGIN_APPLY_KIND_COMPOSITION`、`PLUGIN_APPLY_KIND_GROUPS` は harness の recorder では扱いません（`ApplyBegin` が扱うのは `HEADEND_V4`、`HEADEND_V6`、`ADVERTISE`、`LOCAL_SID`、`SR_POLICY`、`MAP`、`PUBLISH` です）。context 入力の controller は、テスト用の `cplane.Host` を使う native の Go 単体テストか、`pkg/cplane` の manager テストで検証してください。
- 設定済みの locator に広告 prefix が実際に属するか、VRF に kernel や BGP の binding が存在するか、実際の BPF map へ書き込みできるかといった稼働中 daemon に依存する確認には、`pkg/cplane` の daemon テストが必要です。
- `Options.Scope` がゼロ値のときは scope 強制が省かれるため、配備時の grant を検証するときは必ず `Scope` を明示してください。

Go で control plane plugin を書く手順は [Go の control plane plugin SDK](../cplane/README.ja.md) を参照してください。
ABI、認可モデル、lifecycle の詳細は [control plane plugin の設計資料](../../../docs/design/ja/cplane-plugin.md) を参照してください。
