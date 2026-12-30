# Go の control plane plugin SDK

`github.com/takehaya/vinbero/sdk/go/cplane` は、型付きの event と desired set、BGP の prefix 経路の view を提供します。
`guest` subpackage は、Go の WASM の入口と host 呼び出しを提供します。
どちらも daemon の既存の ABI version 1 を使います。

plugin を WASM にコンパイルすると、稼働中の daemon を再ビルドせずに新しい controller のコードをロードできます。
ロード、登録、backend の選択は [SDK の walkthrough](../../README.ja.md#wasm-の-observer-をロードする) で説明しています。
controller の処理は `guest` に依存しない package に置きます。
その package を daemon にリンクすれば、native adapter から呼べます。
WASM の入口は `guest` を import し、共有の controller は型付きの event と、注入された出力用の host を使います。
native の実装を追加するには daemon の再ビルドが必要です。
WASM module をアップロードしても native の catalog には加わりません。

SDK は Vinbero の Go module の一部です。
SDK を含む revision に固定した module 依存か、[custom-behavior の例](../../examples/cplane-custom-behavior/go.mod) のような local の `replace` を使います。
base SDK と guest の package は、生成された protobuf の runtime も reflection も使いません。

## callback の登録

上の path から `cplane` と `cplane/guest` を import し、`init` で handler を登録します。
`main` は空です。
reactor の初期化と callback の呼び出しは daemon が行います。
例えば、観測だけを行う plugin は次のように経路の event を報告できます。

```go
package main

import (
    "github.com/takehaya/vinbero/sdk/go/cplane"
    "github.com/takehaya/vinbero/sdk/go/cplane/guest"
)

func init() {
    guest.Register(guest.Handlers{
        Events: func(events []cplane.Event) []cplane.EventResult {
            for _, ev := range events {
                if ev.Kind == cplane.EventRoute {
                    guest.Log(cplane.LogInfo, ev.Route.Prefix)
                }
            }
            return nil
        },
    })
}

func main() {}
```

各 callback の役割は次のとおりです。
設定の bytes を受け取るのは `Configure func([]byte) error` です。
戻った後も保持する bytes はコピーします。
event の処理は `Events` が受け持ち、所有権ごとデータを受け取って event ごとに理由付きの `Quarantine` を返せます。
結果が nil なら、すべての event を処理したという意味です。
通常の `Events` に届くのは `EventRoute`、`EventMAC`、`EventLocalSID` と、経路の replay の `EventStartOfReplay` / `EventEndOfReplay` の marker です。
一方、`EventObservation` の batch は、topic の replay の marker も含めて `Observe` に届きます。
また、`Tick func(int64)` は単調増加の時刻をナノ秒で受け取ります。
同じ clock を `guest.NowMonotonic` でも参照できます。
callback は直列に実行されます。
定期的に再試行させるには、`--tick-ms 1000` で登録するか、API で `TickInterval` を設定します。
間隔を省くと `Tick` は呼ばれません。

## 設定と grant

登録には、plugin の behavior claim、family、capability、scope がすでに書かれています。
`Configure` から `guest.Grants()` を呼ぶとそれらを `cplane.Grants` として読めるので、設定は plugin だけが決める選択に使います。
例えば [custom-behavior の例](../../examples/cplane-custom-behavior/README.ja.md) は、behavior を claim から、受信する prefix を headend scope から取ります。
受信側は設定をまったく渡さずに登録できます。
native adapter は同じ bytes を `cplane.DecodeGrants` で decode し、結果を共有の controller に渡します。

host が提供する追加機能の flag は次のとおりです。

- `FeatureLocalSIDArgument`: argument 付きの local SID と SID Structure の co-binding
- `FeatureScopedBGPMetadata`: scope で認可された Prefix-SID の Sub-Sub-TLV 2..254 と RFC 8092 の BGP Large Communities
- `FeatureOpaqueFamilies`: operator が定義する opaque な BGP family と複合の経路 key

古い host では、これらの機能は transaction を開く前に fail-closed で強制されます。

grant は情報であり、権限ではありません。
plugin が grant をどう扱っても、host はすべての宣言を登録と照らして検査します。
仮に plugin が grant を読み違えても、宣言を失うだけで何も得られません。
grant は instance の間は変わらず、新しい登録で新しい instance が始まります。
`Grants` の空の list は、その軸で何も grant されていないことを表します。
ただし `Families` の空の list は、デフォルトの family と、grant があれば `ls` を表します。
grant と矛盾する設定値は `Configure` から報告します。
そうすれば、宣言が拒否される plugin を起動する代わりに、登録がその message で失敗します。

read-only の `vinbero.grants` host function は、`guest.Grants` を呼ぶときに import されます。
呼び出さない guest はこの関数を import しません。
この関数を提供しない host は、import する guest を登録時の `Configure` 実行前に拒否します。

host は設定の bytes を decode せずにそのまま渡します。
設定形式は plugin が決めます。
以下の例では `schema_version` key を持つ JSON を使い、`jsonconfig.Decode` で decode します。
`jsonconfig.Decode` は、期待する version の object がちょうど 1 つであることを求めます。配列の中や map の値の中も含め、すべての階層で `null`、重複 key、JSON 名と完全一致しない key、固定長配列の要素数超過を拒否します。
そのため綴りを誤った key があると、既定値が使われずに登録が失敗します。
`jsonconfig` は、両方の compiler で動く `encoding/json` を使います。
base SDK が reflection を使わずに済むよう、別の package にしています。

```go
type config struct {
    jsonconfig.Version
    Prefix string `json:"prefix"`
}

guest.Register(guest.Handlers{
    Configure: func(data []byte) error {
        grants, err := guest.Grants()
        if err != nil {
            return err
        }
        var c config
        if err := jsonconfig.Decode(data, 1, &c); err != nil {
            return err
        }
        // c と grants を組み合わせてから、共有の controller を起動する。
        return nil
    },
})
```

設定は、Dplane の program が読む bytes とは別のものです。
宣言の前に設定を検証し、必要な出力には既存の desired set の API を使います。
[JSON で設定する Cplane/Dplane の例](../../examples/cplane-custom-cdplane-behavior/README.ja.md) は、経路の処理に `customcontroller.Routing` と `NewWithConfig` を再利用し、独自の endpoint policy を加えます。
その `AuxRaw` field には opaque な endpoint の bytes が入り、経路の controller はその policy を解釈しません。

## context 入力と置き換え

context 入力の登録で健全な instance を置き換えるとき、新しい登録が許す出力は、新しい instance が宣言し終えるまで残ります。
設定の bytes、入力の権限、制限が変わらなければ、native と WASM の間の置き換えでも、時間の上限なしに残ります。
どれかを変えると、新しい instance が宣言しない出力は、5 秒か `stale_seconds` の長いほうまでに消えます。
設定などを変えなくても、前の instance に未配送の event がある場合や、最後の composition が未適用の場合も同様です。
書き込みから観測だけの mode に変えるときも、observer は空の集合を送る必要も、書き込みの capability を得る必要もありません。
再起動の後と同じく、replay の後に集合の全体を宣言してください。変わらない entry は転送を続けます。
host は plugin の設定を解釈しません。
設定を変えずに module の意味を変える場合は、この保証の対象外です。
詳細は [動いている plugin の再登録](../../../docs/design/ja/cplane-plugin.md#動いている-plugin-の再登録) を参照してください。

context の登録は、input policy の `max_batch_events` で、すでに queue にある live の BGP 更新をまとめて受け取るよう選べます。
callback は event の順序を保ち、各 event の元の sequence number で処理結果を報告しなければなりません。
host はまとまりを満たすために待つことはしません。
まとめた event 全体に、既存の呼び出しごとの上限が適用されます。
入力の準備と実行時の失敗は、まとめた呼び出し全体に影響します。
operator の設定と回復の意味は [経路の更新をまとめる](../../cplane-route-api.ja.md#経路の更新をまとめる) を参照してください。

## ビルド

WASI reactor には Go 1.24 以降が対応しています。commit 済みの WASM の成果物は、`GOTOOLCHAIN` で `go.mod` の版（現在は 1.26.0）を指定してビルドします。`mise.toml` が固定する Go 1.27.3 は daemon の build と test に使います。
標準の Go で次のようにビルドします。

```sh
GOOS=wasip1 GOARCH=wasm go build -buildmode=c-shared -trimpath \
    -buildvcs=false -ldflags="-s -w" -o plugin.wasm .
```

host は WASI preview 1 をリンクし、ABI の callback より前に `_initialize` を呼びます。guest の環境は次のとおりです。

- Go の runtime、garbage collector、reflection、WASI と互換の標準 library の package を使えます。
- WASI は実際の時計と乱数を提供しますが、host の環境変数、引数、filesystem の mount、socket は引き継ぎません。
- stdin は EOF で、stdout は捨てられます。
- host は export の呼び出しごとに stderr の先頭 4 KiB までを保持し、trap や timeout のように WASM の実行が失敗したときだけ添付します。通常の診断には `guest.Log` を使います。
- `time.Now` は実時間を使います。`guest.NowMonotonic` と `Tick` は host の plugin 用の clock を使い、テストの harness はこの clock を模擬できます。
- 使える資源は、引き続き既存の memory の hard cap と call timeout で制限し、timer と sleep も call timeout の範囲内で動きます。

guest の処理は host が module を呼んでいる間だけ動きます。
定期的な処理には `Tick` を使い、callback のデータに触れる goroutine は戻る前に終わらせます。
ほかの goroutine が CPU を得るのは、呼び出しを処理している goroutine が block するか CPU を譲る間だけです。
そのため adapter は、`configure`、`handle_events`、`on_tick` の各呼び出しが戻る前に 1 回 CPU を譲ります。
これにより、callback が一度も block しなくても、GC のバックグラウンド処理がメモリを回収できます。
譲らなければ、heap は呼び出しのたびに増え、memory の上限に達することがあります。

`make cplane-example` は、コミットされている example を標準の Go でビルドします。
runtime の上限は、既定で linear memory が 64 MiB、1 回の呼び出しが 2 秒です。
memory の上限は増やせる最大の量で、linear memory は guest が使うにつれて増えます。
harness は 16 MiB の中で 50,000 組の update と withdraw をテストします。
これより大きな経路の view には、より高い上限が要ることがあり、daemon はその上限を `settings.cplane_plugins.limits.max_memory_pages` から取ります。
`Harness.MemoryStats` は plugin の instance が持つ page 数を報告し、`vinbero plugin cplane stats` は稼働中の plugin について同じ値を `MEM_PAGES` として表示します。

TinyGo 0.43.0 による、より小さな build も引き続き選べます。

```sh
tinygo build -o plugin.tinygo.wasm -target=wasm-unknown \
    -scheduler=none -gc=conservative -panic=trap -no-debug .
```

example には `make cplane-example-tinygo` を使います。
この target で memory を回収するには `-gc=conservative` が必要です。
既定の collector は memory を解放しない leaking 方式で、長く動く plugin には向きません。
TinyGo の標準 library と scheduler の制約は、引き続き当てはまります。
どちらの compiler でも、同じ SDK の callback と ABI 1 を使います。

## 状態の宣言

`cplane.Client{Host: guest.Host{}}` を作り、`ApplyHeadendV4`、`ApplyHeadendV6`、`ApplyAdvertise`、`ApplyLocalSIDs`、`ApplySRPolicies`、`Publish` のいずれかを呼びます。
各 slice は、その種類の desired set の全体を表します。
空の slice を渡すと、この plugin が持つその種類の entry を消します。
`ApplyGroups` は input policy の下で headend を group ごとに宣言し、`ApplyMaps` は名指した map の行を置き換え、`ApplyComposition` は composition 全体を送ります。
client は既定で最大 32 KiB の chunk を積み、chunk が失敗すると staging を abort し、commit は 1 回だけ行います。
host の buffer の上限がそれより小さい場合は `MaxChunkBytes` を調整します。
個々の entry は、その上限に収まらなければなりません。

host は capability、scope、所有権、quota を強制します。
共有 table に書くには、登録時に capability とその scope の両方を許します。
begin が拒否されると `ErrBeginRefused` になり、ABI はその原因を示しません。
put と commit の失敗は、失敗した段階と host の status を持つ `ApplyError` の値になります。
live の commit は同期的で、error を返す前に一部が適用されていることがあります。
公開前の初期化と replay の間は、成功は host が宣言を積んだことを意味します。
host は公開のときにそれを適用し、失敗したものを再試行します。
error が返った後も望む状態を保持し、必要に応じて再試行します。
ABI は、受理と適用を区別する世代も、種類をまたぐ依存の status も提供しません。

同名で置き換えるとき、host は新しい capability か scope から外れた既存の状態を prune します。
capability を取り消された後は、guest はその種類を消せません。
1 つの daemon run の中では、すべての種類の宣言が対象です。
daemon 再起動後に復元・検出できるのは、pin した map に残る headend の entry と XDP program の map の行です。store が有効であれば、inventory にある local SID も対象になります。
graceful restart では、store に保存した SR Policy の candidate も対象です。
広告と公開値は復元しません。
認可の prune の間は、消える SID を参照する広告を、その SID を解放する前に withdraw しなければなりません。
withdraw に失敗すると、SID を残して置き換えを失敗させ、operator が再試行できるようにします。

headend の entry は、その VRF を `HeadendEntry.VRF` で指定します。
空か `global` は global VRF を表し、grant を必要としません。
それ以外の VRF は、登録の scope の VRF list に含まれ、集合を適用する時点で存在しなければなりません。
そうでなければ集合全体を拒否します。
host がその集合を保持して次の event で再試行するのは、input policy を持つ plugin (composition) と、公開前に積んだ宣言の場合だけです。
それ以外では、VRF ができてから宣言し直します。
2 つの VRF にある同じ prefix は 2 つの entry です。
data plane は、パケットが届いた access circuit の VRF でパケットを検索します。
access circuit の無い port では global VRF で検索します。
そのため、ある tenant のトラフィックを encapsulate する entry は、その tenant の VRF に置きます。

input policy の下では、`Client.ApplyGroups` が headend を group ごとに宣言します。
各 `GroupReplace` は、plugin が選んだ key の下で 1 つの group の内容全体を述べ、1 回の宣言では変わった group だけを挙げます。
headend を持たない group は削除されます。
空の key は予約されています。
key は NUL で始まらない UTF-8 の文字列です。
IP・VPN・opaque の各 family の BGP 経路 key は生の byte 列（VPN では RD から開始）です。そのため、RD と prefix の形式や 16 進文字列へ変換してから key に使います。
`Sources` には、その group を作るのに使った各 path の `Route.SourceHandle` を挙げます。
host は handle を path の識別子から導くので、更新とその withdraw は同じ handle を持ちます。

replay では、plugin が自分の状態を述べ直します。
replay の間に望む group をすべて宣言します。
各 group の経路が届くたびに宣言しても、最後にまとめて宣言してもかまいません。
そのうえで、`Client.CompleteGroups` で 1 回だけそう表明します。
`Client.CompleteGroups` は渡した group を宣言し、replay が始まってから plugin が望む group をすべて宣言したことを表明します。
host が replay で宣言されなかった group を消すのは、その後だけです。
それも、replay が始まってからの group の宣言をすべて受け取っていた場合に限ります。
この表明が無ければ、宣言されなかったことを理由に消えるものはありません。
group の作成や送信に失敗したときは `CompleteGroups` を呼ばないでください。host は plugin が持っていたものを残します。
適用済みか保留中かを問わず key 付きの group を持ったまま、表明せずに replay を終えた plugin は、host の log と出力状態で 1 回報告されます。
そうした group を持たない plugin は表明をする必要がありません。

host が返した結果を理由に、group を宣言し直してはいけません。
host が受け取ったものの適用できない group は、host が残して再試行します。
同じ宣言のほかの group は適用され、commit は成功します。
commit が失敗するのは、host がその中身を何も受け取らなかったときだけです。
保留の上限、失敗した chunk、開いている transaction の数の上限、host の障害がこれに当たります。
そのとき host は遅延を置いてから plugin の入力を replay し、その replay で plugin が宣言したものが、失敗した commit の代わりになります。
host が受け取らないと client が判断できる group は、何も送る前に、その group を名指しする `GroupError` で失敗します。
不正な key や source list、UTF-8 以外の文字列が対象です。1 chunk に収まらないデータや host 非対応の VRF も該当します。
その group は外してほかの group を宣言し、その replay の宣言が完全だとは表明しないでください。
`TrackPrefixes` を付けた `RouteView` は、直前の `Applied` 以降に path が変わった prefix を `ChangedPrefixes` として保持し、1 つの prefix の path を `RangePrefix` で返します。
replay はこの集合を最初から作り直すので、replay の終わりの `ChangedPrefixes` は view が持つすべての prefix を挙げます。

VRF を指定するには、`input_features` の bitmap で `FeatureHeadendVRF` を報告する host が必要です。
これを持たない host は field を無視して entry を global VRF に書いてしまうので、client はそのような宣言を、何も送る前に `ErrNoHeadendVRF` で拒否します。
VRF を指定せずに 1 つの segment 列を使う場合、この機能は不要です。

local SID では、名前、locator、endpoint slot を宣言します。
address が分からない間は、対応する SID 確保の event が届くまで再試行します。
host の queue が満杯のときは、commit が成功しても通知の配送は保証されません。
この instance にすでに届けた address と SID structure が変わっていなければ、再通知は不要です。

uSID の container を function まで照合するには、uSID locator で `LocalSID.CSIDFlavor` に `CSIDFlavorNext` を指定し、`ArgumentLen` は 0 にします。
host が `FeatureLocalSIDCSID` に対応していなければ、`ApplyLocalSIDs` は何も送らずに `ErrNoLocalSIDCSID` を返します。
container を shift するのは [XDP plugin](../../../docs/design/ja/plugin-sdk.md) です。

argument 付きの SRv6 behavior（`LOC:FUNC:ARG::`、RFC 8986 §3.1）を確保するには、`LocalSID.ArgumentLen` に `LOC:FUNC` 直後の argument の bit 幅を指定します。指定できる範囲は `0 < ArgumentLen <= locator.ArgumentLen` です。
0 でない `ArgumentLen` を設定するには、`input_features` の bit 8 である `FeatureLocalSIDArgument` を報告する host が必要です。
そうでなければ `ApplyLocalSIDs` は、何も送る前に `ErrNoLocalSIDArgument` で拒否します。
`ArgumentLen > 0` のとき、host は BPF の `sid_function_map` の LPM entry を `/128` ではなく `/(block_len + node_len + function_len)` で install します。
実際の layout は `LocalSIDAllocated.SIDStructure` で報告し、その SID の広告には対応する `SID Structure (LBL/LNL/FL/ArgumentLen)` を付けます。
受信側では、decode した `SID Structure` Sub-Sub-TLV が `Route.SIDStructure` に入ります。
`WithSIDArgument` / `ExtractSIDArgument` は argument の bit を fail-closed で埋め込み、読み取ります。
structure が無いもの、transposition を使う layout、`AL=0` を含む `ArgumentLen < required` は拒否します。
host は、SID を受信した時点では、それが最初の segment になれるかを確かめません。
ただし、最初の segment が node を指せない entry を 1 つでも含む headend 宣言は全体が拒否されます。IPv4-mapped、`::`、`::1`、link-local、multicast の各アドレスがこれに当たります。
この判定は `IsSRv6NodeAddr` で行えます。同梱の opaque controller は、argument を書き込んだ後の segment がこれを満たさない route を除外します。

SID の entry を変更または削除する前に、host はそれを参照する広告を withdraw します。
withdraw に失敗すると、公開と再試行の間も含めて、SID の変更を拒否します。
SID の変更に成功した後、plugin は望む広告を宣言し直さなければなりません。
SDK は宣言の順序を自動では決めず、それらの広告も復元しません。
host は VPN の RD/RT を、宣言された VRF から導きます。
同じ locator を使う限り、安定した SID の名前は guest を置き換えても address を保ちます。
store（`settings.cplane_plugins.enabled`、既定で有効）が有効な場合、daemon 再起動後も同じ address が保たれます。対象は plugin 名と SID 名、locator と SID structure が一致する項目です。store を無効にすると、名前と address の対応は 1 回の daemon 起動中だけ保持されます。
locator を変えると SID は新しい address へ移ります。store が有効な場合、古い SID はそれを参照する最後の経路が消えてから 30 秒（最長 10 分）までトラフィックを処理し続けます。

### XDP program の map に書き込む

`make l4lb` で [BGP で転送先を受け取る負荷分散の例](../../examples/cplane-l4lb/README.ja.md) を試せます。
controller は `Grants.Maps` で権限を確かめ、`ApplyMaps` で全 bucket を一度に宣言します。
登録では `--capability map` に加えて、`--headend-v4-slot 16 --map headend_v4:16/maglev` のように slot と map の名前を指定します。
次の例では bucket 1 だけを指定するので、ほかの bucket は 0 になります。

```go
const table = "headend_v4:16/maglev"
err := client.ApplyMaps(cplane.MapEntry{
    Map: table, Key: []byte{1, 0, 0, 0},
    Value: []byte{2, 0, 192, 0, 2, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
})
```

指定する map ごとに必要な entry をすべて渡し、参照される map を先に書きます。
省略した map の中身は変わりません。
宣言した行をすべて取り下げるには `client.ApplyMaps(cplane.MapEntry{Map: table})` を呼びます。
program が追加した行は、host が map を読み直すまで残ることがあります。
整数は little-endian で書き、XDP 側の配置に合わせて padding も入れてください。
宣言した値が変わらない行には program が数えた packet 数が残ります。値を変えた行は packet 数も含めて書き換わります。
host は per-CPU の値を全 CPU に複製し、配列で削除する要素に 0 を書きます。
再起動後や書き込みに失敗した後の動作は [map の宣言](../../../docs/design/ja/cplane-plugin.md#xdp-program-の-map-に書き込む) を参照してください。
host に `FeatureMap` (256) がなければ、client は transaction を開く前に `ErrNoMap` を返します。

### host の状態を読む

WASM の入口で `github.com/takehaya/vinbero/sdk/go/cplane/guest/query` を import します。
native の client は任意の host interface `cplane.Querier` を通して同じ呼び出しができます。
古い host でも動かす guest ではこの import を省きます。

```go
client := &cplane.Client{Host: query.Host{}}
page, err := client.ReadMap("headend_v4:16/maglev", nil, nil)
for err == nil {
    consume(page.Rows)
    if len(page.Cursor) == 0 {
        break
    }
    page, err = client.ReadMap("headend_v4:16/maglev", nil, page.Cursor)
}
```

`--observe map:headend_v4:16/maglev` で読み取りを許可します。
key を指定して読む場合は、どのページでも第 2 引数に同じ key の列を渡します。
per-CPU map の `row.Values` は CPU 番号順です。
slot の合計は `client.SlotStats("headend_v4", 16)` で、scope 内の使用中の candidate は `client.ActiveSRPolicy(10, "2001:db8::1")` で読みます。
`QueryResult.Lists` には、採用した segment list が candidate 内の順に並び、各 list の `Weight` で適用した重みを確認できます。
`Segments` には従来どおり、採用した最初の list が入ります。
古い host が `Segments` だけを返すときは、SDK が weight 1 の list 1 本として返します。
エラーは `ErrQueryInvalid`、`ErrQueryDenied`、`ErrQueryRetry`、`ErrQueryAbsent` を区別して処理します。
テストでは `cplaneharness.Options.Query` に関数を渡して、権限の確認を通った要求に応答します。

### SR Policy の candidate を宣言する

`ApplySRPolicies` に color と endpoint の組ごとに 1 つの candidate を渡します。
登録では `--capability sr_policy`、`--sr-policy-color`、`--sr-policy-endpoint` を指定します。
[color steering の例](../../examples/cplane-color-steer/README.ja.md) は BGP で受け取った locator 経路からこの集合を作ります。

```go
err := client.ApplySRPolicies([]cplane.SRPolicyCandidate{{
    Color: 128, Endpoint: "2001:db8:ffff::2", Preference: 100,
    Segments: []string{"2001:db8:80::1"},
}})
if !cplane.Accepted(err) {
    return err
}
```

`Grants` から `SRPolicyColors`、`SRPolicyEndpoints`、`SRPolicyMaxPreference` を読み取れます。
preference に 0 を指定すると 100 になります。
複数の転送列を指定するには、candidate の `Segments` を空にして `Lists` に `cplane.SegmentList` の slice を渡します。
各 list の `Segments` には 1〜9 個の IPv6 SID を、`Weight` には重みを指定します。`Weight` に 0 を指定した場合は既定値の 1 になります。
使える list の先頭 16 本に重みの比で flow を振り分けます。
list を 1 本しか扱えない旧版の host は複数の list を含む宣言を拒否します。
host が `FeatureSRPolicy` (2048) に対応していなければ、client は transaction を開く前に `ErrNoSRPolicy` を返します。
`ApplySRPolicies(nil)` で全件を撤去できます。
`cplaneharness` でテストするには、`Options.Capabilities` に `sr_policy` を加え、`Options.Scope` に許可する color と endpoint を指定します。

## backup の path に切り替える

`Paths` で 1 つの prefix に最大 8 本の path を指定します。
登録では `--capability headend` と、prefix を `--headend-prefix` で指定します。
host は tier 0 で生きている path を優先し、すべて停止すると tier 1 に切り替えます。
同じ tier 内では `Weight` で通信の振り分け比率を決めます。0 は 1 として扱います。
[service chain の例](../../examples/cplane-service-chain/README.ja.md) のように `--probe-dst 2001:db8:4::1/128` で echo の宛先を許可し、prober を有効にします。
全 path が停止したときに packet を捨てるには `FailClosed` を指定します。
probe のない path は常に生きているものとして扱います。
host が `FeatureHeadendPaths` を持たなければ、client は transaction を開く前に `ErrNoHeadendPaths` を返します。

```go
entry := cplane.HeadendEntry{
    TriggerPrefix: "192.0.2.0/24",
    FailClosed:    true,
    Paths: []cplane.HeadendPath{
        {Segments: []string{"2001:db8:2::1", "2001:db8:4::d4"}, SrcAddr: "2001:db8:1::1", Probe: &cplane.Probe{Dst: "2001:db8:4::1"}},
        {Segments: []string{"2001:db8:3::1", "2001:db8:4::d4"}, SrcAddr: "2001:db8:1::1", Probe: &cplane.Probe{Dst: "2001:db8:4::1"}, Tier: 1},
    },
}
return client.ApplyHeadendV4([]cplane.HeadendEntry{entry})
```

### 値をまとめて公開する

`--capability publish` を許すと、plugin は自分の名前の下にある公開値をまとめて置き換えられます。
たとえば `edge` が自身の view にある path の数を公開するには、次のように書きます。
[custom-behavior の例](../../examples/cplane-custom-behavior/README.ja.md#別の-plugin-から-path-の数を読む) は、その数を公開し、別の plugin から読みます。

```go
err := client.Publish([]cplane.Publication{
    {Key: []byte("paths"), Value: []byte("3")},
})
```

`Publish(nil)` は空の集合を宣言します。
key には重複のない 1～256 byte の byte 列を使います。
値の上限は 1 件あたり 4096 byte、合計 4 MiB です。
key の数は既定で 1024 件、1 つの topic の上限は 65536 件です。
誤りがあると host は宣言全体を拒否します。
host が `FeaturePublish` (512) を返さない場合、SDK は transaction を開く前に `ErrNoPublish` を返します。

別の plugin で更新を log に残すには、その plugin に `--observe plugin:edge` を許し、`guest.Handlers.Observe` に `observePaths` を設定します。
許可された topic 名は `Grants.Observe` で読めます。

```go
func observePaths(events []cplane.Event) {
    for _, ev := range events {
        o := ev.Observation
        if o.Topic == "plugin:edge" && o.PublicationState == "current" &&
            ev.Kind == cplane.EventObservation && o.Key == "paths" && !o.Removed {
            guest.Log(cplane.LogInfo, fmt.Sprintf("paths=%q", o.Value))
        }
    }
}
```

SDK は UTF-8 として不正な byte も含めて、key をそのまま Go の文字列に入れます。
集合全体を使うには、`EventStartOfReplay` でその topic の表を作り直し、key ごとに更新し、`Removed` が立った key は消します。
表全体を使うのは `EventEndOfReplay` が届いてからです。
途中で新しい開始の印が届いたら、そこから作り直します。
印の `PublicationState` を確認すると、空集合の宣言・公開元の不在・宣言待ち・以前の値の残存を区別できます。
詳しくは[公開値の状態](../../../docs/design/ja/cplane-plugin.md#plugin-の公開値を読む)を参照してください。

## commit 後の宣言を追う

`cplane.Accepted(err)` が true なら、commit が `StatusWaiting` (4) を返しても宣言は有効です。
適用が済んでいない項目を調べるには、`github.com/takehaya/vinbero/sdk/go/cplane/observe` の `observe.View` を instance ごとに 1 つ持ちます。
`init` で `guest.Handlers.Observe` に `func([]cplane.Event)` 型の関数を指定するか、native controller に `Observe([]cplane.Event)` を実装します。
`Observe` で batch ごとに `view.Update(events)` を呼び、error を確認します。
従来の `Events` や `Update` には観測の event もその replay の印も届きません。
`view.Replaying` が true の間は、表全体に基づく判断を待ちます。
それ以外のときは、`view.Items` を使って未完了項目の最新状態を key ごとに引けます。
問題が解消すると key は消えます。

Go の plugin をビルドし直しても、`Observe` を設定するまでは届く event は変わりません。
guest SDK は `Observe` を設定したときだけ `cplane.FeatureObservation` (1024) を返します。
古い host からは self の replay が届かないので、view は初期状態から空の表として使えます。
topic が `self` で削除の通知でないことを確かめれば、`observe.Decode(ev.Observation.Value)` で 1 件だけ読むこともできます。
テストでは `Harness.Observe` で `PluginObservation` を渡せます。
`Restart` はその時点で残っている値を replay します。

## link、経路、peer の観測値を読む

topic の配信を待つ前に `Grants.Observe` を確認します。
plugin が読む topic は、`--observe link:<pattern>`、`--observe route:<vrf>:<prefix>`、`--observe peer:<address>` で登録します。
値があるときは `ev.Observation.Topic` に応じて、`ev.Observation.Value` を `observe.DecodeLink`、`observe.DecodeRoute`、`observe.DecodePeer` のいずれかに渡します。
`observe.DecodePeer` は BGP session の状態を `PeerState.State` に入れて返します。
削除の通知では `Removed` が立ち、値はありません。
replay が始まったらその topic の表だけを消し、key がないことに基づく判断は終了まで待ちます。
[anycast の例](../../examples/cplane-anycast/README.ja.md) は許可された /128 を `Grants.AdvertisePrefixes` から読み、撤回時に `ApplyAdvertise(nil)` を呼びます。

## 経路の view の維持

`RouteView` は `vpnv4`、`vpnv6`、`ipv6_unicast` の prefix 経路に対応します。
`ipv4_unicast` の経路も読めますが、Vinbero はこの経路を plugin に一切渡しません。
daemon はこの family を peer との間で negotiate するだけで、この family を挙げた登録や input の grant を拒否します。
`Accept` は広告を絞り込みます。
拒否された更新は、その path の以前の版を消します。
withdraw は、behavior の属性が無くても、記録した path と照合されます。
識別子には family、RD、mask 済みの prefix、peer、ADD-PATH ID が含まれます。
input policy の下では、最後の context を失った path は prefix も RD も付けず、BGP path の識別子だけで withdraw されます。
view は path ごとに BGP の識別子を覚えているので、そうした withdraw でも path を消せます。
EVPN と MUP は別の NLRI の識別子が必要なので、この view では追跡しません。
ただし、型付き event の decoder は、これらの経路で利用できる field を提供します。

宣言を計算する前に、すべての batch を `view.Update(events)` に渡します。
BGP の replay は view を空にし、終わりの marker が来るまで、batch と tick をまたいで `Pending()` を抑えます。
ほかの source の marker は、これを変えません。
`TrackPrefixes` を使わない場合は、空のまま完了した replay も pending になるので、古い headend の entry を prune できます。
`TrackPrefixes` を使う場合、`Pending()` は変化した prefix だけを対象にします。そのため、view が保持する経路を 1 つも渡さないなど、prefix に変化がない replay の後は false のままです。
group を宣言する plugin は、replay が終わるたび (batch に BGP の終わりの marker があるとき) に `CompleteGroups` を呼びます。
変わった group が無ければ group を渡さずに呼びます。
呼ばないと、host は replay で宣言されなかった group を残します。
前述のとおり、その replay で宣言できなかった group があるときは呼びません。
ゼロ値の view は、replay の marker が届く前でも live の event を受け付けます。

`Pending()` が true のときは、`Range` で望む headend の集合を計算します。
集合全体を宣言する場合は、宣言が成功した後にだけ `Applied()` を呼びます。
失敗したときは pending のまま残り、tick で最新の view を使って再試行できます。
`TrackPrefixes` と group を使う場合は、宣言の前に `ChangedPrefixes()` を取り出して `Applied()` を呼びます。
前述のとおり host は受け取らなかった宣言を入力の replay で直すので、再試行のために残すものはありません。
method は、callback が直列に呼ばれることを前提にしています。
`Range` の間は、保持している経路の slice も view も変更しないでください。

view は path を選ばず、その SID を組み合わせることもしません。
複数の入力 path が 1 つの転送の key に対応することがあります。
選択は plugin の役目で、map の反復順に依存してはいけません。
決定的な選択の policy と、local SID と広告の再試行の扱いは、例の共有 controller にある [`headendEntries`](customcontroller/controller.go) を参照してください。

## BGP-LS の入力

`Configure` で `cplane.FeatureLS` (8192) を確認し、入力の envelope を読みます。
登録では `--family ls` を指定し、peer と `ls` の family を名指す input policy を使います。
`ls` の event が届いたら、withdraw のときも差し替えに失敗したときも、`Route.BGPKey()` で元の path を削除します。
広告には `gobgppath.DecodeLS(route)` を使います。
Node / Link / IPv4 Prefix / IPv6 Prefix / SRv6 SID の各 NLRI を読み、入力の buffer から独立した `LSPath` を返します。

`Attributes` には IGP・TE・prefix の各 metric と、administrative group の bitmask、SR algorithm が入ります。広告された SID については、endpoint behavior と algorithm、End.X SID も含まれます。
metric の nil は値がないことを表し、0 は有効な cost です。
未知の TLV があっても受け取った key を保ちます。
`DecodeLS` が LS 属性の破損を検出すると、`Attributes.Discarded` を true にして属性の各値を消し、NLRI を残します。
GoBGP または host がすでに属性を破棄していた場合、`DecodeLS` には LS 属性が届かないため、この値は false のままです。
replay の後で経路を計算する方法は [srpce の例](../../examples/cplane-srpce/README.ja.md) を参照してください。

## GoBGP のパケットモデルを読む

`Route.BGPPath` には従来の field に加え、serialize した NLRI と完全な path 属性が入ります。さらに opaque な destination key と source の metadata も含まれます。
host は、現在対応している受信 BGP family について、live の event と RIB の snapshot の両方でこのモデルを渡します。
これは GoBGP が parse したモデルを serialize したもので、元の BGP message を capture したものではありません。
属性の順序、重複、未知の属性の値は、GoBGP が表現したとおりに保たれます。
NLRI に ADD-PATH のヘッダは付きません。
受信した source は `Route.Peer` と `Route.PathID` で識別します。
`Metadata.LocalPathID` は、それとは別の host の local な識別子です。
`Metadata.Best` は snapshot では付き、policy 適用後の live の更新では付きません。
GoBGP がそこでは値を渡さないためです。

GoBGP の native なパケットの型を使うには、任意の `cplane/gobgppath` package を import して `gobgppath.Decode(route)` を呼びます。
返る NLRI と属性は自分のデータを所有し、`github.com/osrg/gobgp/v4/pkg/packet/bgp` の型を使います。
この adapter は GoBGP の server の呼び出しを提供せず、書き込みの権限も変えません。
codec は host の MUP fork に固定されています。
この package を使う module は、[observer の例](../../examples/cplane-bgp-observer/go.mod) にある GoBGP の replace を同じように書かなければなりません。
`cplane.BGPPathCodec` はこの codec を `gobgp-463bc5ff-mup-draft01/binary-v1` と定義しています。host は自身の値を configure の envelope とすべての `BGPPath` に載せて送ります。
Go は依存先の `replace` を無視します。`gobgppath` は初期化時に、リンクした codec が Color と EVPN のフラグや送信元アドレスのない draft-01 の MUP T1ST 経路を正しく再符号化できなければ plugin を停止し、host は登録を拒否します。
旧 codec では再符号化時に Color と EVPN の一部のフラグが失われます。
`DecodeInputConfig` は別の codec の envelope を拒否します。
そのため、codec が異なる SDK でビルドした guest は `Configure` で失敗します。
そのような path には、`gobgppath.Decode` が `ErrCodec` を返します。
codec が変わるときは、[codec が異なる版への更新](../../../docs/design/ja/cplane-plugin.md#codec-が異なる版への更新) の手順に従ってください。
base SDK は GoBGP に依存しないままです。

保持した入力の識別には `Route.BGPKey()` を使います。
この key には codec と AFI/SAFI、host の opaque な destination 識別子が入ります。さらに peer と受信した ADD-PATH ID も含まれます。
destination の識別子は、固定した GoBGP の RIB に従います。
VPN の label や EVPN の非 key field は、新しい destination を作らずに変化することがあります。MUP ST1 の TEID/QFI/endpoint の parameter も同様です。
NLRI の完全な bytes は、これらの field を payload として保持します。
guest の中で、serialize した NLRI や整形したパケットの値から識別子を導かないでください。
codec を更新するときは、この識別子の意味を見直さなければなりません。

encode の失敗は `EncodingError` で明示されます。
adapter は一部の属性だけを返さず、失敗として拒否します。
属性の失敗でも、有効な `BGPKey()` が付いていることがあります。
view を保つときは、置き換わる値を decode や filter にかける前に、その key の前の値を消します。
こうすれば、拒否された更新が古い入力を残すことはありません。
key が無いときは、view の作り直しのような明示的な回復の policy が必要です。
SDK はまだ MUP と EVPN の汎用の view を提供していません。
withdraw は destination の key を保ち、属性を省きます。
input policy が無ければ NLRI も保ちます。一方、input policy があると host は `BGPPath.NLRI` を付けずに送ります。詳しくは [context route API](../../cplane-route-api.ja.md) を参照してください。この場合 `gobgppath.Decode` は withdraw を `ErrMalformed` として拒否するため、`BGPKey()` で照合してください。

`guest.InputFeatures()` は対応状況の bitmap を返します。
この入力を必須にする前に `cplane.FeatureBGPPath` を検査します。
この read-only の import は capability を加えず、`Configure` の bytes も変えません。
元の SDK だけを使う guest は、更新した host でも引き続き動きます。
`input_features` を import する guest には、更新した host が必要です。
古い host は、実行の前にこの未知の import を拒否します。
完全な例は [read-only の observer](../../examples/cplane-bgp-observer/README.ja.md) を参照してください。

## テスト

base package は native な Go のテストで動きます。
`Host` の実装を注入して、宣言を記録したり、失敗する呼び出しを模擬したりします。
codec のテストは、SDK の message を daemon の生成済み protobuf の型と比べます。

[`cplaneharness`](../cplaneharness/harness.go) は、コンパイルした WASM を実際の runtime で動かします。
replay の境界や回復は `Deliver` / `Route` / `Tick` / `Restart` / `Reconfigure` / `SetDenyCommits` で試せます。commit に成功した集合は `Declarations` で取り出せます。
配備の制約をテストするときは、capability と scope を明示的に設定します。
harness の scope がゼロ値のときは、daemon の登録なら強制する検査を意図的に省きます。
scope があるときは daemon と同様に、`Behaviors` にも family の既定値にも該当しない behavior の広告を harness が拒否します。
harness の option の `Capabilities`、`Scope`、`Behaviors`、`Families` は、`guest.Grants` が返す grant にもなります。
daemon がその登録を拒否するので、`Families` に `ipv4_unicast` を入れるとテストは失敗します。
opaque な family の名前を含むほかの名前は検査しません。
locator への所属と VRF の binding は、引き続き daemon のテストが必要です。

repository の root で次を実行します。

```sh
make cplane-example
go test -race ./sdk/go/cplane/... ./sdk/go/cplaneharness ./pkg/cplane/...
```

## 再利用できる package と関連 SDK

`sdk/go/cplane/` の下にある共有 controller と guest 向け helper の subpackage は次のとおりです。

| package | 役割 |
| --- | --- |
| [`anycast`](anycast/README.ja.md) | link や kernel 経路の観測から IPv6 `/128` を広告する共有 anycast controller |
| [`colorsteer`](colorsteer/README.ja.md) | locator 経路から SR Policy の candidate を宣言する共有 color steering controller |
| [`observe`](observe/README.ja.md) | 適用待ちの宣言を追う `observe.View` と観測 decoder（`Decode`、`DecodeLink`、`DecodeRoute`、`DecodePeer`） |
| [`servicechain`](servicechain/README.ja.md) | probe 付きの主系・副系 headend path を管理する共有 service chain controller |
| [`srpce`](srpce/README.ja.md) | BGP-LS から最短経路木を求める共有 controller |
| [`l4lb`](l4lb/README.ja.md) | private XDP map に 257 bucket の Maglev table を組み立てる共有 L4 負荷分散 controller |
| [`guest/query`](guest/query/README.ja.md) | host の状態を読む `vinbero.query` の WASM import を加える任意の `query.Host{}` adapter |

`sdk/go/` の下にある関連 Go SDK package は次のとおりです。

- [`sdk/go/cplaneharness`](../cplaneharness/README.ja.md): root や `vinberod` なしで、コンパイル済み WASM control plane plugin を実際の `wazero` runtime で動かすテスト harness。
- [`sdk/go/plugin`](../plugin/README.ja.md): XDP plugin の独立 aux を管理するための型付き Go Connect RPC client（`PluginAux[T]`）。
