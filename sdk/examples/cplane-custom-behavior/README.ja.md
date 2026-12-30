# cplane-custom-behavior

operator 独自の SRv6 endpoint behavior を control plane から動かす例です。

実装は共有の [`customcontroller`](../../go/cplane/customcontroller) package にあります。
ここでは WASM のエントリーポイントと host transport を提供します。
daemon の native adapter は同じ controller を呼びます。

plugin の仕組みが目的とする用途のうち、この example は cplane half にあたります。
独自の behavior を定義し、IANA の Private Use 範囲 (0x8000–0x87FF) から番号を付けます。
その転送は data plane plugin として eBPF の slot に実装します。
control plane 側の plugin は、その codepoint を claim して対象経路を監視します。
そして、各広告が示す SID へトラフィックを誘導する headend entry を書き込みます。

Vinbero 自身の applier はこれらの経路を見ません。
applier は service SID を、その behavior codepoint を見ずに読みます。
このため、知らない codepoint の経路が届けば、applier はそれを誤った意味で install し、同じ prefix へのこの plugin の書き込みと衝突します。
この 2 つを分けているのが claim です。

## 何をするか

この用途の送る側と受ける側の両方を動かします。

送信側では、起動時に daemon へ自分の locator から local SID を要求します。
この SID は、data plane 側が登録された eBPF スロットを指すように設定します。
daemon はアドレスを確保し、dispatch entry をインストールし、確保したアドレスを plugin に伝えます。
SID の名前は plugin が付け、値は daemon が選びます。
同じ daemon の稼働中に同じ locator で plugin を作り直すと、名前とアドレスの対応は保たれます。
locator を変更すると、SID には新しいアドレスが割り当てられます。
plugin store が有効な既定の設定では、scope が古い locator を許可している間、古いアドレスは drain 完了まで引き続き使われます。
詳しくは後述の `decap_vrf` を参照してください。
daemon を再起動しても対応関係を維持できるのは、plugin store が有効な場合のみです。
続けて、設定した prefix をその SID の背後にある prefix として広告し、SID TLV には自分の behavior codepoint を載せます。

経路が広告を待っているときは、daemon のログで key と理由を確認できます。
たとえば `vpn-a` の binding を外すと、WASM でも native でも次のように記録されます。

```text
waiting for advertise/vpnv4/vpn-a/10.7.0.0/24: VRF binding unavailable
```

WASM の例では、`init` で `guest.Handlers.Observe` を登録し、batch ごとに controller の `Observe` を呼びます。
native では host がこの method を直接呼びます。
`Observe` は `self` の通知から待機中の経路をログに記録し、再試行は host に任せます。
既存の plugin をビルドし直しても、`Observe` を設定するまでは届く event は変わりません。
binding を戻すと、host は再び経路を広告できます。
古い host からはこの通知は届きません。

受ける側では、event の batch ごとに次のことをします。

- claim した behavior と SRv6 SID を持つ広告が受信 prefix の中にあれば、その SID へ誘導する headend entry を追加します。
- withdraw はその path を取り除き、代わりの path は残します。
- behavior が一致しなくなった update は、その path の古い版を取り除きます。

そのため、この plugin を動かす 2 つのノードは、vinbero も BGP も何も知らない behavior で互いに到達します。

その後、差分更新の代わりに集合全体を宣言します。
daemon は宣言を、この plugin がすでに所有しているものと比べて差分を適用します。
再起動が問題なく済むのはこのためです。
新しい instance は何も覚えていない状態で戻り、daemon が経路を replay し、同じ宣言が同じ状態に収束します。

withdraw は family、RD、masked prefix、peer、ADD-PATH ID で照合します。
input policy が prefix も RD もなしで path を withdraw したときは、BGP path の識別子で照合します。
BGP の withdraw は behavior の属性を持ちません。
1 つの prefix の複数の path は、選択までは別々に保持します。
この example は、segment を宣言できる path のうち、最小の RD を選び、次に peer、次に数値の path ID で選びます。
SID が SRv6 のノードアドレスではない link-local や IPv4-mapped の path は除外します。
SID Structure に `headend_argument_len` 分の argument を格納する余地がない path も同様に除外します。
各 batch の最初の数件は 1 件ずつ warning を出力し、残りは件数のみを記録します。
そのため、こうした path が同じ prefix のほかの path を隠すことも、host が宣言の全体を拒否することもありません。

SDK は BGP の replay の開始から終了まで、batch と tick をまたいで headend の宣言を保留します。
完了した snapshot が空のときも空集合を宣言し、古い entry を取り除きます。
input policy がなければ、失敗した宣言は保留のまま残り、tick で再試行します。
先へ進むのに、別の経路の更新を待つ必要はありません。
policy があるときは、[input policy の下で動かす](#input-policy-の下で動かす) で述べるとおり、次の replay か経路の変化を待ちます。

## ビルド

```sh
make cplane-example        # リポジトリの root で
```

直接ビルドするときは次のようにします。

```sh
GOOS=wasip1 GOARCH=wasm go build -buildmode=c-shared -trimpath \
    -buildvcs=false -ldflags="-s -w" -o plugin.wasm .
```

既定は標準の Go で、このリポジトリでは Go 1.26.0 に固定しています。
reactor 形式のビルドは `_initialize` と SDK のコールバックを export します。
daemon は wazero を用いて、WASI preview 1 経由でそれらを呼び出します。
`-trimpath`、`-buildvcs=false`、debug 情報の除去により、commit した artifact を再現可能に保ちます。

host は clock と乱数を与えますが、host の filesystem、環境変数、network への access は与えません。
診断には `guest.Log` を使います。
churn テストは、Go の collector を使い、16 MiB のメモリ上限の下で update と withdraw の組を 50,000 回実行します。

`make cplane-example-tinygo` を使うと、既定の artifact を置き換えずに `plugin.tinygo.wasm` を作れます。
その flag と runtime の制限は [SDK のビルド手順](../../go/cplane/README.ja.md) を参照してください。

## native で動かす

native は既定の backend で、daemon では既定で有効です。
下の `custom-behavior` という名前の登録では、`--wasm sdk/examples/cplane-custom-behavior/plugin.wasm` を省くと共有の controller を native で動かせます。
登録名が違うときは `--native custom-behavior` を使います。
`--native-version 1` で実装を固定することもでき、固定しなければ daemon が catalog の版を解決して保存します。
WASM plugin だけを許すには `settings.cplane_plugins.native_enabled: false` を設定します。
設定、behavior の claim、family、capability、scope、tick の間隔は同じものを使います。
input policy の有無にかかわらず、どちらの backend も同じ JSON の設定と同じ登録の grant を読みます。
受信だけの運用には headend の grant が要り、送信にはさらに既存の local SID と広告の grant と scope が要ります。

controller は daemon に静的リンクされるので、追加や更新には daemon の再ビルドが必要です。
native の呼び出しは daemon の process の中で協調的な cancel とともに動き、WASM のメモリ分離も強制的な中断もありません。
保存された native の登録は、再ビルドした daemon の source identity と一致しなければなりません。
identity が一致しないときは、登録を明示的に更新する必要があります。

両方のビルドをリポジトリの root で確認するには、次を実行します。

```sh
make cplane-parity-wasm
VINBERO_CPLANE_PARITY=1 go test -race ./pkg/cplane/native
VINBERO_CPLANE_PARITY=1 go test -race ./pkg/cplane -run 'TestExample|TestNativeCustomBehaviorIntegration'
```

差分テストでは、configure 時のトランザクションとエンコード結果に加え、イベントの status、ログ、再試行の動作を比較します。
Manager の統合テストは、両方の backend で、期待する転送 map と認可の検査に同じものを使います。

## 動かす

daemon を動かし、CLI をビルドした (`make build`) 状態で、リポジトリの root から `10.7.0.0/16` を扱う受信だけの instance を登録します。

```sh
./out/bin/vinbero plugin cplane register \
    --name custom-behavior \
    --wasm sdk/examples/cplane-custom-behavior/plugin.wasm \
    --behavior 0x8001 \
    --family vpnv4 \
    --capability headend \
    --headend-prefix 10.7.0.0/16 \
    --tick-ms 1000

./out/bin/vinbero plugin cplane list
./out/bin/vinbero plugin cplane unregister --name custom-behavior
```

受信側には `--config` は要りません。
plugin は起動時に自身の登録情報を読み込みます。
そして、claim した behavior (`--behavior`) を steering の対象とし、headend scope の prefix (`--headend-prefix`) を受け付けます。

送信側はさらに SID を確保し、その背後の prefix を広告します。
locator、VRF、endpoint slot は登録が与え、plugin だけが知っているものを設定に書きます。

```sh
cat > /tmp/custom-behavior.json <<'EOF'
{"schema_version": 1,
 "routing": {"prefix": "10.2.0.0/24", "next_hop": "2001:db8:ff::2", "decap_vrf": "vpn-a"}}
EOF
./out/bin/vinbero plugin cplane register \
    --name custom-behavior \
    --wasm sdk/examples/cplane-custom-behavior/plugin.wasm \
    --config /tmp/custom-behavior.json \
    --behavior 0x8001 \
    --family vpnv4 \
    --capability headend --capability advertise --capability local_sid \
    --headend-prefix 10.7.0.0/16 \
    --locator main --vrf vpn-a --endpoint-slot 33 \
    --tick-ms 1000
```

capability は、この plugin に許されている操作です。
daemon は capability が対象とする host function だけを link します。
そのため、書き込む capability を何も与えられていない plugin は apply の関数をまったく呼び出せません。
apply の関数は宣言の種類をまたいで共有されているので、種類ごとの検査は transaction を開くところで行います。
受信だけの構成には `headend` capability とその prefix の scope が要ります。
送信側にはさらに `local_sid` と `advertise` が要り、locator、VRF、endpoint slot の grant も必要です。
data plane の登録と構成全体の設定は [2 拠点のラボ](../../../examples/interop-clab/scenarios/cplane-plugin-2site/README.ja.md) を参照してください。

同じ名前で登録し直すと、その場で upgrade します。
動いている instance が書いた entry は残り、新しい module がその上で reconcile します。
登録解除は意図して消す操作で、plugin の entry もあわせて消えます。
設定で確保や広告を無効にすると、その種類について空集合を宣言し、前の instance から残っている状態を取り下げます。
クリーンアップの commit が失敗したときは tick で再試行します。
input policy がなければ、宣言を始められない種類は、capability を取り消した後も含めて、この instance では飛ばします。
失敗した put や commit と、届いていない SID の通知は、再試行できる状態で残ります。
policy があるとこれがどう変わるかは次の小節で述べます。
定期的な再試行には `--tick-ms` が必要で、既定では無効です。

### 別の plugin から path の数を読む

`--capability publish` を付けると、controller は経路の view にある使用可能な path の数を 10 進の文字列にして、`paths` という key で公開します。
同じ prefix への path が複数あれば、別々に数えます。
native controller を有効にして、リポジトリのルートで次のコマンドを実行します。
両方の instance がそれぞれの件数を公開し、native の読み手は WASM の instance から届いた変更を log に残します。

```sh
vinbero plugin cplane register --name reader --native custom-behavior \
    --capability publish --observe plugin:edge
vinbero plugin cplane register --name edge \
    --wasm sdk/examples/cplane-custom-behavior/plugin.wasm --capability publish
vinbero plugin cplane publications --name edge
```

該当する path がないときは、daemon の log に `plugin:edge paths="0"` が出ます。
この例では `current` の値だけを log に残します。
運用中の plugin で件数を確認するには、経路の設定を保ったまま `--capability publish` を追加して登録し直します。

### input policy の下で動かす

`--input-policy` を付けると、[route API](../../cplane-route-api.ja.md) で述べるとおり、host は policy が許す経路だけを配り、設定を input envelope に入れて渡します。
どちらの backend も、envelope の payload を下の設定として読みます。
このとき host は、転送を composition か group としてだけ受け付けます。
既定では、plugin は headend の集合を 1 つの composition として宣言します。
その revision は instance が宣言するたびに増え、各 entry は、その prefix に選んだ path の最初の input context に置きます。
`routing.headend_groups` を使うと、代わりに prefix ごとに 1 つの group を宣言します。
group の key は prefix で、group は選んだ path の source handle を示します。
経路が変わったときは影響する prefix だけを宣言するので、その費用は経路の数とともに増えません。
ただし host は、全量 apply の間隔ごとに 1 回、全量 apply で集合の全体を書き直します。
replay の間は何も宣言しません。
replay の終わりには、entry を持つすべての prefix を 1 回の commit あたり最大 1,024 group ずつ宣言します。
最後の commit で宣言完了を通知します。
これにより host は、replay にもう含まれない prefix の group を消します。
plugin は host が受け取ったものを記録せず、group を宣言し直すこともしません。
host は、受け取ったものの適用できない group を保持して再試行し、受け取らなかった commit の後には plugin の入力を replay します。
その replay の終わりに、plugin はすべてを宣言し直します。
client が不正な形として拒否した group は log に出して除き、その replay の宣言では完了を述べません。
そのため host は、その prefix が持っていた group を残します。
host は composition と group のどちらにも自分の encap の送信元を貸さないので、`routing.headend_source` が必須です。
この plugin は input policy の下での広告に対応していません。
広告する設定は登録時に拒否され、送信側は policy なしで登録します。
local SID は policy の下でも確保します。
host は入力を失ったときにその SID を解放するので、plugin はその後の replay でそれを宣言し直します。
動いている plugin を登録し直したときは、新しい instance が local SID を宣言するまで[その SID を残します](../../../docs/design/ja/cplane-plugin.md#動いている-plugin-の再登録)。
context は許可された context を示すだけで entry を変えないので、別の context に移った path は次の宣言だけを変えます。
policy が同じ prefix の経路を許す 2 つの登録はどちらもその prefix を宣言し、host は 2 つ目を拒否します。
policy がないときに別の owner の宣言を拒否するのと同じです。
入力が不完全な間、host は宣言を開くことを拒否します。
plugin はその旨を 1 回だけログに記録し、イベントや tick ごとの再試行は行わず、次の replay 完了時に宣言し直します。
host がほかの理由で拒否した composition は、log に出し、次に経路が変わったときに宣言し直します。

## 設定

設定は JSON の object で、daemon は中身を読まずに plugin に渡します。
空の設定は `{"schema_version": 1}` と同じです。
知らない key と `null` の値は拒否するので、綴りを誤った key は無視されずに登録が失敗します。

```json
{
  "schema_version": 1,
  "routing": {
    "behavior": 32769,
    "headend_prefixes": ["10.7.0.0/16"],
    "locator": "main",
    "slot": 33,
    "decap_vrf": "vpn-a",
    "vrf": "vpn-a",
    "prefix": "10.2.0.0/24",
    "next_hop": "2001:db8:ff::2"
  }
}
```

container の途中で C-SID を処理するには、`routing.locator` に uSID locator を指定し、`"schema_version": 1` と同じ階層に `"next_csid_format": "F3216"` を追加します。
locator に合わせて `F3216`、`F4816`、`F3232` のいずれかを選び、`argument_len` は 0 のままにします。
host は locator から prefix 長を決め、[XDP plugin](../plugin-custom-behavior/README.ja.md) は aux の形式を示す 1 byte から shift 幅を決めます。
この例では `ExpectedCSIDFormat` を指定するので、形式が食い違うと host が SID の登録前に宣言を拒否します。
広告には plugin が claim した codepoint をそのまま使います。
従来の終端処理だけを行う場合は `next_csid_format` を省きます。

`routing` の key はどれも省略できます。
登録が値を決めているところでは、key を省くと plugin がその値を登録から取ります。

| key | 意味 | 省略したとき |
|---|---|---|
| `behavior` | steering と広告に使う endpoint behavior の codepoint | claim した behavior がちょうど 1 つならその behavior です。1 つも無ければ `0x8001` で、これを使えるのは広告しない設定だけです |
| `headend_prefixes` | IPv4 の受信 prefix (CIDR) | headend scope の IPv4 prefix です。scope が IPv6 prefix しか持たなければ 1 つもありません |
| `headend_source` | headend entry の外側の IPv6 送信元です。input policy の下では必須です | daemon の encap の送信元 |
| `headend_groups` | `true` にすると、headend を 1 つの composition ではなく prefix ごとに 1 つの group として宣言します。input policy が必要です | 1 つの composition |
| `headend_vrf` | 受信した経路の headend entry を宣言する VRF です。パケットは入ってきた access circuit の VRF で lookup されるので、tenant 向けの受信側は tenant の VRF を指定します (登録が `--vrf` でその VRF を許可している必要があります)。claim によって Vinbero 自身の applier が受信した経路の prefix に触れなくなるのは、その経路の route target を import する VRF の中だけなので、そのどれかを指定します | global VRF です。scope の VRF は広告と decap にも使うので、そこからは取りません |
| `locator` | local SID を取る locator | scope が locator をちょうど 1 つ挙げていれば、その locator |
| `slot` | SID の dispatch 先の eBPF endpoint slot で、[32,64) の範囲です | scope が endpoint slot をちょうど 1 つ挙げていれば、その slot |
| `decap_vrf` | plugin から dispatch された End.DT4 が decap する先の VRF です。plugin store が有効なとき (`settings.cplane_plugins.enabled`、既定) に動いている登録でこの key を変えると、daemon は SID を handover します。`self` に新しい VRF の新しい address を与えて plugin に知らせ、古い SID は、drain する間は古い VRF へ decap し続けます。古い SID を指す経路も残ります。古い SID は、plugin のどの経路も 30 秒の間それを指さなくなった後か、10 分たった後に消えます。10 分たったときは、まだそれを指す経路を先に withdraw します。input policy の有無によりませんが (input policy の下では、plugin が登録し直してから 5 秒 (`stale_seconds` のほうが長ければその時間) 以内に SID を宣言し直す必要があります)、scope が両方の VRF を許可している間に限ります。`--vrf` に新しい VRF を加え、新しい `decap_vrf` と、広告する設定なら明示した `vrf` で登録し直し (VRF を 2 つ持つ scope には既定の VRF がありません)、drain が終わってから (長くて 10 分後) `--vrf` から古い VRF を外します。古い VRF の無い scope は古い SID をすぐに消すためです。store が無効なときは、daemon は、plugin がすでに持っている SID の decap VRF の変更を拒否します (SID は address を変えないままになるためです)。そのため、input policy を持たない動いている登録でこの key を変えると、SID は元のまま残り、その宣言は拒否されたままになります。input policy を持つ登録では、新しい instance が SID を宣言したときに、daemon がその SID を消して別の address を割り当てます。SID を解放しても、移動は安全になりません。登録解除、名前の削除、VRF を外す scope の変更は、address を locator に返します。locator は返された address を次の確保には渡しませんが、auto の範囲を一周した後や daemon の再起動の後には渡すことがあり (そのとき確保は範囲の先頭からやり直します)、peer がまだその address へ経路を向けている間に、後で宣言した SID が別の VRF で同じ address を得ることがあります。store が無効なとき、この example は、新しい VRF の SID を宣言しながら古い SID を残すことはできません。宣言する SID は `self` という名前の 1 つだけであるためです。新しい VRF に加えて別の locator で登録し直せば古い address を避けられますが、その間 SID は止まります | decap の grant なし |
| `vrf` | 広告先の VRF | scope が VRF をちょうど 1 つ挙げていれば、その VRF |
| `prefix` | SID の背後に広告する IPv4 prefix | 広告なし |
| `next_hop` | 広告に付ける IPv6 next hop | 広告なし |

登録の値を取るのは、key が無いときだけです。
key があれば書いたとおりに使うので、`"slot": 0`、`"locator": ""`、`"headend_prefixes": []` は登録の値に置き換えずに拒否します。
key は上の名前と完全に一致し、1 回だけ現れる必要があります。

設定が与えた値は、登録と一致していなければなりません。
登録で claim していない behavior や、headend scope 外の受信 prefix を指定すると登録が失敗します。
scope 外の locator、VRF、スロットを指定した場合も同様で、いずれの場合も設定値と登録値の両方を示すエラーが返ります。
登録が複数の候補を挙げていて設定がどれも指定しないときは、登録が失敗し、1 つを指定するよう求めます。
登録時に許可が未指定の軸については起動時に検査しません。ただし、host は scope 外の宣言をすべて拒否します。
`local_sid`、`advertise`、`headend` のいずれかの capability が許可されている一方で、VRF が 1 つも許可されていない場合があります。
この状態で `decap_vrf`、`vrf`、または global 以外の `headend_vrf` を設定すると、起動時に warning がログへ出力されます。
host がその VRF に対する操作をすべて拒否するためです。
広告する設定の behavior は、登録が何も claim していなくても検査します。
host が広告するのは、登録が claim した codepoint か、VPNv4 の既定値の End.DT4 だけです。
そのため、claim していない behavior を持つ送信の設定は、`0x8001` の fallback も含めて登録に失敗し、`--behavior` を求められます。
headend scope が IPv6 prefix しか持たないと、この IPv4 の受信側には install するものがありません。
この場合は経路を 1 つも受け付けず、そのことを 1 回 log に出します。
送信の設定なら、その場合も起動します。

設定によって mode が決まります。

- 受信だけの mode は、SID と広告の key を持ちません。plugin は何も originate せず、自分の behavior を持つ経路にだけ反応します。これはごく普通の動かし方です。
- 確保する mode は、`locator`、`slot`、`decap_vrf` のどれかを持ちます。plugin は host に SID を求め、address を知らされ、その SID を自分の slot に向けます。slot は eBPF の half が入る場所で、[`../plugin-custom-behavior`](../plugin-custom-behavior/README.ja.md) がその half です。2 つは `cplane-plugin-2site` の interop シナリオで一緒に動かします。`slot` だけを変えて登録し直すと、scope が新しい slot に加えて古い slot も含んでいる限り、SID は残ります。daemon は 1 回の map の更新で SID の dispatch entry を新しい slot に向けるので、SID は address を保ち、トラフィックは drop されず、広告も withdraw されません。scope が古い slot を含まなくなると、plugin が宣言し直す前に SID が消えます。`locator` を変えると、SID は新しい address に移ります。plugin store が有効な既定の設定では、scope が古い locator を許可している間 (scope が 2 つ許可している間は `locator` を明示します)、古い SID は下の `decap_vrf` と同じように drain し、store が無効なときは SID を消して別の SID を確保します。
- 広告する mode は、`prefix`、`next_hop`、`vrf` のどれかを持ち、SID の確保も行います。`prefix` と `next_hop` はどちらも必須です。daemon は next hop の無い広告を、next hop を推測せずに拒否します。

受信 prefix が要るのは、guest が headend scope の外の経路も受け取るためです。
desired set を組み立てる前にそれらを除くことで、拒否される 1 つの経路が正しい withdraw を妨げないようにします。
経路は 1 つの受信 prefix の中に完全に収まっていなければなりません。

plugin が広告できるのは、自分に確保された SID だけです。
plugin が確保していない SID は別の VRF のものかもしれないので、daemon はほかの SID を指す経路を拒否します。
operator が plugin の外で用意した SID を plugin から広告するには、operator による明示的な grant が必要です。
現在の scope モデルはこの仕組みを持っていません。
そのため、指定した SID を広告する mode はありません。

route distinguisher と route target は、この設定ファイルからは指定せず VRF の binding から取得します。
plugin はそれらを指定できません。
peer がどの VPN に経路を import するかを決めるのがそれらだからです。

`decap_vrf` は戻りの方向に使う key です。
eBPF の half が decap したトラフィックを built-in の End.DT4 に渡すとき、この引き渡しは SID 自身の aux を null にします。
plugin がそこに任意の VRF を書けないのはこのためです。
VRF を指定すると、host はそれを自分が持つ grant に記録し、built-in の decap はその grant から VRF を読みます。
この VRF は plugin の scope にあるもの、つまり広告が結びつくのと同じ集合のものでなければなりません。
built-in に引き渡さずに自分で転送する half では、この key を設定しません。
built-in の decap は、grant が無いとパケットを drop します。

## コードについて

`main.go` は共有の controller を `guest.Register` につなぎます。
`guest.Register` が WASM の entry point を用意します。
その `Configure` は `guest.Grants()` で登録を読み、設定の byte 列とともに `customcontroller.NewFromConfigure` に渡します。
設定の byte 列は JSON の設定で、input policy の下では input envelope です。
[`customcontroller`](../../go/cplane/customcontroller) では、`RouteView` が入力の path と replay を追い、`Client` が型付きの desired set を、注入された host transport を通して送ります。
この package は [`jsonconfig`](../../go/cplane/jsonconfig) で設定を decode し、`Routing.Resolve` で未設定の値を grant から埋めます。

`vinbero_abi_version` があるので、daemon は、もう実装していない ABI に合わせてビルドされた module を拒否できます。
拒否しなければ、その module は signature の変わった関数を最初に呼んだところで trap します。

input policy がなければ、定期の callback が失敗した宣言を再試行します。
WASM の instance は host の logging を使い、filesystem と network には access できません。
host が BGP の event を渡し、宣言された書き込みを行います。
