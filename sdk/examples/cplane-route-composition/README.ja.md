# MUP の経路合成 guest

この example は共有の [`mupcontroller`](../../go/cplane/mupcontroller) package を import し、daemon の native adapter もこの package を使います。
controller の source は 1 か所で保守し、target ごとにコンパイルします。
controller は許可された MUP の経路を共有の View で結合し、ready になった revision ごとに転送の集合の全体を送ります。
既定の設定は経路を観測し、出力の API を呼ばずに、組み立てられる entry の数を log に出します。
既定のビルドは host の書き込み用の import も含まないので、書き込みの capability は要らず、設定で書き込みに切り替えることもできません。

downlink の規則は、各 ST1 の endpoint を ISD の prefix と照合して最長の prefix を選びます。
同等の候補をまとめた後の結果は、1 つに決まらなければなりません。
uplink の規則は、ST2 と DSD の Direct Segment community を照合し、結果が 1 つに決まることを求めます。
これらはアプリケーションの選択規則で、BGP の best path 選択は行いません。

## ビルドして観測する

このディレクトリで、Go 1.26.0 以降を使って次のコマンドを実行します。

```sh
(cd ../../.. && go test -race ./sdk/go/cplane/mupcontroller)
GOOS=wasip1 GOARCH=wasm go build -buildmode=c-shared -trimpath -buildvcs=false -ldflags="-s -w" -o plugin.wasm .
vinbero plugin cplane register \
  --name mup-composition --wasm plugin.wasm \
  --family mup_ipv4 --family mup_ipv6 \
  --input-policy policy.json --config config.json --tick-ms 1000
```

host は context input API v1 と、固定した版の GoBGP binary codec を実装している必要があります。
この例は `input_features` を import しており、configure の envelope が欠けている場合や互換性のない場合は拒否します。
selector factory が両方の family を調べるので、MUP の family は両方とも必要です。
host はこの policy で、RT `65000:7` を持つ経路だけを `mobile` context に許可します。
登録の前に、policy を自分の環境に合わせてください。

`config.json` は、外側の IPv6 送信元と、byte 単位の SID argument offset を明示的に与えます。
既定のオフセット値 7 は、ISD の service SID において locator と function が 56 bit を占める前提に基づいています。
残りの 72 bit が argument として使われます。
GTP4 の downlink builder は、これを `mup.ArgsOffset` で ISD の SID Structure と照らし合わせます。
block、node、function の合計が設定したバイト位置で終わる必要があります。
また、function 長は 0 より大きく、transposition が存在しないことも条件です。
argument の長さは 72 bit 以上か、gateway が通知しないときは 0 でなければなりません。
そのうえで gNB の IPv4 address、QFI、TEID を埋め込み、RQI には 0 を使います。
daemon の built-in の MUP applier は、offset の設定なしで同じ規則を使います。
`mup.ArgsOffset` が返す byte で合成し、ISD が SID Structure を持たないときは 7 を使い、規則が拒否する構造には downlink を install しません。
example は、外側の送信元を別の session 経路から導きません。

## 転送を有効にする

書き込むには、operator の設定に明示した `"observe_only": false` と、host による認可の両方が必要です。
`composition_write` tag を付けて、書き込み用の artifact を別にビルドします。

```sh
GOOS=wasip1 GOARCH=wasm go build -tags composition_write -buildmode=c-shared -trimpath -buildvcs=false -ldflags="-s -w" -o plugin-write.wasm .
```

`config.json` を `config-write.json` という名前で複製し、その field を false にして、正しい送信元と argument offset を与えます。
input policy を変える前に、観測している instance を登録解除します。

```sh
vinbero plugin cplane unregister --name mup-composition
vinbero plugin cplane register \
  --name mup-composition --wasm plugin-write.wasm \
  --family mup_ipv4 --family mup_ipv6 \
  --input-policy policy-write.json --config config-write.json \
  --capability mup --capability headend \
  --headend-prefix 10.0.0.0/24 --headend-prefix 192.0.2.0/24 \
  --tick-ms 1000
```

書き込み用の policy は、global の MUP instance (`mup_vrf` が空) の ST1 と ST2 の処理を委譲します。
ST2 の出力は `192.0.2.0/24` の endpoint に限り、`0/0` ですべての TEID を許します。
このコマンドは、`10.0.0.0/24` の downlink trigger prefix と、`192.0.2.0/24` の uplink endpoint gate について headend の key を許可します。
これらの scope は意図して選んでください。
委譲は選んだ built-in の処理を plugin に渡し、builder が出力にできない経路もそこに含まれます。

downlink は、operator の設定の `"downlink_vrf"` がほかの VRF を指定しない限り global VRF に入ります。
data plane はパケットを受信した AC の VRF で経路を引きます。
そのため、downlink がカプセル化するのは、その VRF の AC に届いたパケットに限られます。
組み込みの MUP applier は、ST1 の downlink を経路の import 先 VRF に配置します。
一方、host は plugin の uplink を `mup_vrf` の MUP instance に配置しますが、downlink の配置先までは移動しません。
`mup_vrf` に VRF を指定した policy では、その VRF は登録の `--vrf` ですでに付与されている必要があり、`"downlink_vrf"` にも同じ名前を指定してください。
指定しないと、downlink は global VRF に書かれてその VRF の AC の packet に一致しません。また、異なる VRF を委譲する context を持つ 2 つの登録が同じ UE prefix を受けると衝突し、host は 2 つ目の composition を拒否します。
`"global"` も global VRF を指し、空の文字列は拒否します。
書き込み用のビルドは、登録が付与していない VRF を拒否します。host はその VRF の downlink をすべて拒否するからです。VRF が存在しない間は、host が composition 全体を拒否します。
VRF を指定するには、headend VRF の feature を通知する host が必要です。SDK は、通知しない host には composition を送りません。
input policy を変えるには、登録解除してクリーンアップを終えてから登録し直す必要があります。
観測に戻すには、書き込む instance を登録解除し、上の観測用のコマンドで登録します。

capability、context の委譲、出力の scope、所有権の衝突、回復の最終的な制御は host が持ち続けます。
guest は local SID を install せず、経路も広告しません。
受信側の SRv6 behavior は別に用意してください。

## live の更新をまとめて渡す

どちらの backend でも `--input-policy policy-write-batched.json` を使うと、controller の 1 回の呼び出しに、queue で待っている live event を最大 16 個まで渡せます。
この policy の grant、委譲、出力の範囲は `policy-write.json` と同じで、違うのは `max_batch_events` を 16 にしていることだけです。
host は queue ですでに待っている event を取り、集めるための遅延は加えないので、1 回の呼び出しの event は 16 個より少ないこともあります。
この field を設定しないか 0 か 1 にすると、1 回に 1 event を渡す配送のままです。
2 から 16 までの値を明示すると batch が有効になります。
replay の境界と tick は、live の batch とは別のままです。

controller は各 batch の最終的な経路の view を reconcile するので、その batch の途中の版を転送状態にする必要はありません。
1 つの batch は 1 回の呼び出しの timeout を共有します。
controller の呼び出しの予算に収まる上限を選んでください。
1 つの event で入力の準備に失敗すると、host はその group 全体を拒否し、入力を不完全とし、出力のクリーンアップを始めます。
この error 自体は replay を要求せず、入力全体の replay が成功するまで書き込みは止まったままです。
変化があって ready な view について、controller は batch ごとに desired set 全体の transaction を 1 回試みます。
これは BPF への書き込みの atomic な rollback を保証しません。
queue があふれたときは、これまでどおり入力を不完全とし、クリーンアップと replay を起こします。
別の input policy を使うには、上で述べたとおり、登録解除してクリーンアップを終えてから登録し直します。

## 更新と回復

controller は、BGP の replay が完了するのを待ってから出力を組み立てます。
apply が成功するたびに View の revision を記録し、変化のない tick では何も書きません。
apply が失敗すると、その revision は保留状態のまま残ります。
次のイベントまたは tick で、最新の ready な View から desired set 全体を再構築します。
replay の間と入力が不完全な間は再試行を止め、空のまま完了した replay は空集合を送って plugin の出力を取り下げます。
登録コマンドで tick の間隔を指定すると、新しい経路が届かないときにも再試行します。

解決できない組と、1 つに決まらない組は除き、診断で報告します。
組み立てた出力は、実際の転送の key ごとにもまとめます。
同等の値は 1 つになり、衝突する key の値はすべて除いて診断します。
これには、1 つの経路の reflect されたコピーと、同じ headend trigger に対応する別々の RD も含まれます。
uplink は自身の endpoint の `/32` を共有の MUP gate としても claim します。
そのため、同じプレフィックスを trigger に持つ downlink とは、出力の種類をまたいで衝突します。
どちらの list も絞り込む前に、成功した builder の生の出力はすべてこの衝突の検査に加わります。
controller はどちらかの出力の種類を優先せず、claim したものをすべて除きます。
builder の profile の検査に通らない組も除くので、その組の前の出力は次の完全な集合で取り下げられます。

host は、登録の grants の外の entry を 1 つでも含む composition を全体で拒否するので、書き込み用のビルドはそうした entry を除きます。
grants は `guest.Grants()` で読み、context の MUP の出力の scope (委譲された route type、`endpoint_prefixes`、`teid_prefixes`) は configure の envelope から読みます。
downlink は、`headend` capability がない場合や trigger prefix が headend の scope 外にある場合に除外されます。
global 以外の未付与の VRF に属する場合も同様です。
uplink は、`mup` capability がない場合、または endpoint の `/32` gate が headend の scope 外にある場合に除外されます。
ST2 が未委譲の場合や、endpoint・TEID が context の scope 外にある場合も除外されます。
残りの集合はそのまま適用されます。
そのため、ある peer が `--headend-prefix` の範囲外にある UE セッションを広告しても、他セッションの withdraw や新規追加は停止しません。
この検査は前述の衝突検査の後に実行します。
そのため、scope が広ければ曖昧とみなされて除外される entry を誤って取り込むことはありません。
除いた entry は、最初に除いたときに log に出し、除いたままの revision ごとには出しません。revision の log は、除いたものすべての数を `out_of_scope` として数えます。
host が plugin から受け取るログは 1 秒あたり 64 行までに制限されています。
1 つの revision で新たに除外される entry が 8 件を超えた場合、controller は最初の 8 件をログに出力し、残りは件数だけを 1 行で出力します。
grants は instance の間は変わりません。scope を広げて登録し直すと新しい instance が始まり、その replay でそれらの session が入ります。
host が MUP の出力 scope を送らない場合や、それを含めると envelope が `max_buffer_bytes` を超える場合があります。
その際は、ST2 の委譲や endpoint、TEID の検査を引き続き host 側に任せます。
観測用のビルドは client を持たないので grants を読まず、組み立てられる entry をすべて数えます。
最初の profile は GTP4 の ST1+ISD と ST2+DSD に対応し、ST2+ISD と GTP6 の書き込みには対応していません。
Direct Segment community が無い場合、重複している場合、対応していない場合は、値が 0 の有効な community とは区別します。

native のテストでは、両方の規則、client transport、withdraw の動作を確かめます。
さらに、空の replay、不完全な入力、新しい更新の後の再試行も検証します。
ここでは標準の Go の WASI ビルドに対応しています。
TinyGo との互換性はテストしていません。

## 同じ controller を native で動かす

daemon は同じ controller を、実装 ID `mup-composition`、版 `1` として静的リンクできます。
観測用の profile は `mup-composition-observer`、版 `1` で、この profile に書き込みの設定を与えると拒否されます。
native は既定の backend で、daemon では既定で有効です。
`settings.cplane_plugins.native_enabled: false` にすると、実行を WASM に限ります。
WASM のコマンドと同じ input policy、設定、capability、scope、tick の間隔を使い、`--wasm plugin-write.wasm` を `--native mup-composition` に置き換えます。
観測では、`--wasm plugin.wasm` を `--native mup-composition-observer` に置き換えます。
実装 ID の既定値は登録名なので、両方の名前が同じなら省略もできます。
版を固定するには `--native-version 1` を使います。
固定しなければ daemon が catalog の版を解決して保存します。
既存の同名での置き換えか、登録解除の手順を使います。
fallback で backend が選ばれることはありません。

native adapter は、同じ encode 済みの event、結果、出力の transaction を使います。
policy の検査と reconcile は manager がそのまま担います。
native の呼び出しは、協調的な cancel と panic からの回復を伴って直列に動きます。
止まった呼び出しは process の中で強制的に止められず、shutdown を妨げることがあります。
WASM のメモリ上限は、native の instance ごとの heap の上限にはなりません。
daemon は native の identity を保存し、その identity が変わると復元を拒否します。
identity は、controller、SDK、adapter の source と、依存の固定した版と、Go toolchain から導きます。
native の実装を追加したり upgrade したりするには、daemon の再ビルドが必要です。

両方のビルドをリポジトリの root で確認するには、次を実行します。

```sh
make cplane-parity-wasm
VINBERO_CPLANE_PARITY=1 go test ./pkg/cplane/native
```

parity テストは、GoBGP で encode した同じ path を両方の adapter に replay します。
再試行と観測だけの動作も含めて、event の status と出力の transaction を比べます。
これらは最終的な map の状態を見る manager のテストを補うもので、通っても性能の優位を示すことにはなりません。

## 後片付け

```sh
vinbero plugin cplane unregister --name mup-composition
```
