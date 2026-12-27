# Context route API

context route API を使うと、WASM plugin は許可された path を保持し、射影した field を join し、転送と広告を宣言できます。
入力の grant、内部の ID、map の所有権、クリーンアップは host が受け持ちます。
SDK は版を固定した GoBGP の packet model を公開しますが、GoBGP の server や、制限の無い AddPath の操作は公開しません。

## 入力と View

登録で `CplanePluginRegisterRequest.input.version = 1` か `vinbero plugin cplane register --input-policy policy.json` を指定すると、この API を使います。
BGP を有効にしていない daemon は control-plane plugin を動かさず、control-plane plugin の RPC すべてに `UNIMPLEMENTED` を返します。
policy は、名前を付けた context と、family、route target、peer、prefix による grant を定めます。
VPN、EVPN、MUP、RD を持つ opaque family では、route target を指定します。
RD を持たない opaque family では peer が必須で、route target と prefix は指定できません。
`ipv6_unicast` と `sr_policy_ipv6` では peer と prefix がともに必須で、route target は指定できません。
`ls` では peer を明示します。
Prefix NLRI も含めて、route target と経路の prefix は指定できません。
topology は [`gobgppath.DecodeLS`](go/cplane/README.ja.md#bgp-ls-の入力) で読みます。
plugin は `ipv4_unicast` を購読できません。
input policy が持てる context は 64 個までで、1 つの context の grant は 1 から 64 個です。
1 つの grant が名指す family は 1 から 8 個で、route target、peer、prefix はそれぞれ 128 個までです。
grant が名指す family は、登録が購読する family でなければなりません。
これらの上限を超える policy は、登録のときに拒否されます。

prefix を指定すると、経路の prefix 全体がその範囲に収まるときに一致します。
SR Policy では endpoint を /128 として照合します。ただし、color だけで選ぶ経路 (endpoint が `::`) に一致するのは `::/0` だけです。`::/128` には一致しません。
MUP では ISD と T1ST の prefix を使い、DSD の address と T2ST の endpoint は host prefix として扱います。
opaque 経路と RT5 以外の EVPN 経路には照合する prefix がないので、受け取るには prefix を省きます。

1 つの grant の中の制限は AND で組み合わさり、複数の grant は OR で組み合わさります。
1 つの path が複数の context に属することはありますが、View はその path を 1 回だけ保存します。
configure の envelope に入るのは、context の名前と family、context ごとの MUP の出力の scope、host が一度に渡す path の最大数、WASM の instance の call timeout、それに operator の元の payload と codec の識別子だけです。
guest はその catalog を広げられません。

```go
input, err := cplane.DecodeInputConfig(configBytes, guest.InputFeatures())
if err != nil { return err }
view, err := routes.NewView(input, routes.Limits{})
```

View が保持するのは policy の `max_paths` 個までで、host はその数を envelope の `InputConfig.MaxPaths` として渡します。
これを上げると guest が保持する量も増えますが、WASM の memory の上限 (`settings.cplane_plugins.limits.max_memory_pages`) も plugin が保持できる量の quota も上がりません。
`max_paths`、memory の上限、quota の 3 つは合わせて上げてください。
4,096 を超える session を持つ MUP の controller では、`settings.cplane_plugins.quotas.max_headend_entries` も上げる必要があります。

| 上限 | 既定 | 最大 | 決め方 |
| --- | --- | --- | --- |
| 渡す path の数 (`InputConfig.MaxPaths`) | 4,096 | 65,536 | policy の `max_paths` |
| `routes.Limits.MaxBytes` | path 1 つあたり 2 KiB、8 MiB を下回らない | — | 0 の field は `MaxPaths` に従う |
| `resolve.Limits.MaxWork` | call timeout 1 秒あたり 2^18 単位 (2 秒なら 2^19) | — | envelope の `InputConfig.CallTimeoutMs`、または field。導出した上限は 2^31 - 1 で止まる |
| 1 回の宣言の entry 数 | 4,096 | 131,072 | その宣言を数える quota |

1 単位は、rule が選ぶ path 1 つ、引く index の bucket 1 つ、照合する候補 1 つ、それに envelope に call timeout があるときは結果に写す supporting path 1 つです。
`Contains` の rule は、右側にある prefix 長のうち address と同じ family のものだけを見ます。
index を読むのは 1 回の評価の中で address と prefix 長の組ごとに 1 度で、保持する bucket は 2^16 個までです。保持しきれなくなってから初めて現れた address は、見るたびに読み、そのたびに 1 単位を数えます。
host は View の path の数によらず、WASM の instance への呼び出しが `call_timeout_ms` を過ぎると止めます。
WASM の guest では 2^18 単位におよそ 0.5 秒かかるので、timeout が許すより多くを要する評価は、止められる代わりに入力が不完全だと報告します。
`call_timeout_ms` を上げると上限も同じ割合で 2^31 - 1 単位まで上がり、下げると下がります。
単位は時間の見積もりで、期限ではありません。
遅い host や負荷の高い host では先に呼び出しが止められることがあり、評価の外で controller が行う、path の数とともに増える work は数えません。
native の controller では 1 単位にかかる時間がずっと短いので call timeout を受け取りません。
call timeout を送らない host の guest と同じく、View が保持しうる path 1 つあたり 256 単位の work を許し、2^20 を下回りません。
写す supporting path も数えないので、host が timeout を送る前に受け入れていたものは今も受け入れます。
call timeout があるとき、MUP の controller は path 1 つあたり 4 単位を使い、session ごとに、引く bucket 1 つ、照合する候補 1 つ、結果を支える path 1 つにつき 1 単位を足します。
prefix 長が 1 種類で、照合する候補が 1 つ、それを支える path が 1 つなら、session 1 つは 7 単位で、65,536 path の View も既定の timeout の上限に収まります。

1 回の宣言 (1 つの transaction) には、その宣言を数える quota と同じ数の entry を入れられます。
headend の集合なら headend の quota、広告と local SID ならそれぞれの quota、composition なら headend と広告の quota を足したものです。
宣言の大きさにも上限があり、host は decode に使う memory の量で数えます。
上限は、N 個の entry を許す宣言で `2 × max(16 MiB, N × 512 byte) + N × 6 KiB` です。
通常の entry なら、これより先に entry 数の上限に達します。

この数を送らない host では、4,096 path と 8 MiB という既定のままです。
この field より古い SDK でビルドした guest は field を無視し、同じ既定を使い続けます。
4,096 path より大きい View には、host と guest の両方がこの版である必要があります。
call timeout の field (2 から 6 byte) だけで envelope が `max_buffer_bytes` を超えるときも、host は call timeout を入れません。
以前に収まっていた envelope の登録は、そのまま登録でき、復元できます。
その guest は call timeout を送らない host のときの上限を使うので、この上限の近くでは timeout を上げても上限が上がらないことがあります。
同じように、call timeout を送らない host では work の上限は View に合わせて増えるままで、`CallTimeoutMs` より古い SDK でビルドした guest はこの field を無視してその上限を使い続けます。
plugin が指定した field はそのまま使います。
指定しなかった `MaxBytes` は、plugin が指定したか host から得たかによらず、有効な `MaxPaths` に合わせて決まります。
指定した `MaxWork` は timeout によらずそのまま使います。
memory の上限がその path の数に対して小さすぎると、guest は入力が不完全だと報告する代わりに、memory を使い切って trap します。
trap した guest は再起動され、失敗が繰り返されると止められます。
このため、2 つは合わせて決めてください。

`routes.View` は準備のできていない状態で始まり、BGP の start から end までの replay が完了すると読めるようになります。
View は path を、peer と ADD-PATH ID を含む、host が渡す識別子で key 付けし、属性には依存しません。
属性が置き換わると、置き換え後の値を decode する前に古い値を削除します。
不正な形式の属性を持つ path は隔離されます。
識別子が欠けているか budget を超えると、次に完全な replay が来るまで入力全体が無効になります。この replay は host が待ちを置いて自分で始めます。
host が decode できても encode し直せない path は、decode した値から host が識別子を求められればその識別子を保ちます。この path はどの context にも入らないので、plugin に渡していた path には後述の key だけの withdraw が届きます。識別子も求められない path は渡されず、入力を無効にもしません。host はその path を log に出し、数を数えます (`Manager.StatsFor` が返す plugin の stats の `UnnamedRoutes`。API では返しません)。
更新で path が最後の許可された context を失うと、host は key だけの withdraw を送り、新しい属性も NLRI も明かしません。
この withdraw に入るのは family、peer、path ID、`BGPPath.RouteKey` と、opaque family では `OpaqueRouteKey` です。
plugin がまだ保持している path の BGP の withdraw にも同じものが入り、opaque family では withdraw の `OpaqueNLRI` も入ります。peer が withdraw に入れたもの (GoBGP が withdraw として扱う update では、その update のもの) か、session が終わったときなど GoBGP が自分で path を取り下げるときは、GoBGP が保持していたものです。
input policy を持つ plugin が受け取る withdraw には、どれも `BGPPath.NLRI` がありません。NLRI の無い path を拒否する `gobgppath.Decode` ではなく、`Route.BGPKey()` で識別してください。
`Range` は、その callback の間だけ読み取り専用で借りた packet model を渡します。
`gobgppath.Encode` は、serialize の前にそれをコピーします。
byte の budget が測るのは、保持している encode 済みのデータと管理の overhead で、Go runtime の正確な heap の使用量ではありません。

`input` の無い既存の登録は、元の configure の bytes と旧来の出力 API をそのまま使います。
`input_features` を import しているだけで configure の形式が切り替わることはありません。

### 経路の更新をまとめる

`--input-policy` に渡す JSON の最上位に `"max_batch_events": 16` を書くと、host は経路の event をまとめられるようになります。
まとめる対象は、snapshot の replay で連続する BGP の経路の event と、すでに queue にある live の BGP の経路の event です。
field を省くか 0 か 1 にすると、1 回の呼び出しで 1 件の配送のままです。
2 から 16 までの値は、まとめる event の最大数になります。
同じ policy が native と WASM の controller の両方に適用されます。
worker は、group を埋めるための timer も待ち時間も加えません。
`START_OF_REPLAY`、`END_OF_REPLAY`、完了の barrier、経路以外の event、replay と live の境界を跨いでまとめることもありません。
block しない live の queue と replay-hold の drop の上限は、これまでどおり元の live の配送を数えます。
block する snapshot の replay は、queue に入れる batch 1 つに `max_batch_events` 個までの経路を詰めます。
各 handler の呼び出しは、既存の buffer の大きさと call timeout で引き続き制限されます。

event は、同じ path が続けて置き換わる場合も含め、順序と sequence number を保ちます。
callback 1 回につき 1 回 reconcile する controller は、その group の最後の desired state だけを install することがあります。
このため、途中の転送状態が要らない場合にまとめる設定を有効にしてください。
入力の準備も group 単位で行います。
1 つの経路が検証に失敗すると、group は controller に渡されず、host は入力を不完全とし、出力のクリーンアップを始めます。
失敗より前にある group の正しい先頭部分が配送される保証はありません。
回復には、完全で正しい replay が必要です。host はその replay を待ちを置いて始めます (間隔は [cplane-plugin.md](../docs/design/ja/cplane-plugin.md#入力の喪失と-t_stale))。
event ごとの status は、これまでどおり元の sequence number を指します。
handler の失敗はまとめた呼び出し全体に当てはまり、既存の restart と replay による回復を使います。
この host の設定は input policy と stats に残り、guest の configure envelope は変えません。

## Rule

selector は、出力の builder が読むすべての field を含む、比較できる値へパケットを射影します。
field の accessor は Present、Missing、Invalid、Ambiguous のいずれかを返します。
Direct Segment community が無いことと、値が 0 の community があることは区別されます。
型付きの left と right の参照が、同じ側の 2 つの field を誤って比べることを防ぎます。
`Register` は、名前か getter の無い field に対する条件と、それ自体に名前か getter の無い rank を拒否します。
そうした field に対する `LongestPrefix` は、名前の無い rank を返します。

```go
engine, err := resolve.NewEngine(view, resolve.Limits{})
rank := resolve.LongestPrefix(resolve.Right(mup.ISDPrefix))
down, err := resolve.Register(engine, resolve.Rule[mup.ST1, mup.ISD]{
    Name: "downlink", Context: "mobile",
    Left: mup.ST1Selector(), Right: mup.ISDSelector(),
    Match: resolve.Contains(resolve.Right(mup.ISDPrefix), resolve.Left(mup.ST1Endpoint)),
    Rank: &rank, Choose: resolve.Unique,
})
```

`Equal`、`Contains`、`All` は、MUP にも EVPN にも依存せずに join を表します。
rule は等値か prefix の index を使い、rule、work、診断の budget を課します。
同じ正規化した destination を持つ右側の supporter は、射影全体が一致するときだけ 1 つにまとまります。
destination が異なる右側の候補や、射影が食い違う候補は別々のままです。
それらが最も高い rank で同順位になると ambiguous で、`Rank` が無ければ一致する候補はすべて同順位になります。
左側の path は 1 つずつ独立した query です。
書き込みを行う呼び出し側は、同じ出力をまとめ、実際の転送の key での衝突を抑えなければなりません。
この key は、BGP の destination が異なっても共有されることがあります。
map を走査する順序で勝者が決まることはなく、これらの rule は BGP の best path の選択を実装しません。
VPN の service SID から IPv6 unicast を最長一致で引く汎用の例は、`go/cplane/resolve/rule_test.go` で試験しています。

## 出力

`engine.Update(events)` が Ready を返した後、builder は解決した組を受け取り、その View の revision を付けた完全な `cplane.Composition` を作ります。
`Client.ApplyComposition` は、大きさに上限のある既存の apply transaction の transport を使います。
新しく commit された desired set は、それが適用できない場合でも、古い再試行に取って代わります。
失敗した desired set は、次の event か tick で、最新の ready な View から作り直してください。
replay の間と入力が不完全な間は書き込みを止めます。
entry の無い完全な set は出力を取り下げます。
context guest の local SID の宣言は、replay の barrier の後に行ってください。

| 出力 | host の権限 |
| --- | --- |
| 転送の headend | `headend` capability、context への所属、trigger prefix と slot の scope |
| MUP の uplink | `mup` と `headend`、委譲された ST2、endpoint と TEID の scope、host が解決した MUP の VRF |
| EVPN の remote MAC か flood peer | `evpn`、委譲された bridge domain、host が割り当てた peer の index |
| BGP の広告 | `advertise`、context の family、VRF と locator の scope、確保した SID の所有権 |

これらの検査に通らない entry が 1 つあると、host は composition 全体を拒否するので、controller はそうした entry を送らずに除いてください。
context の family を検査するのは、context を名指す composition の広告だけです。`Client.ApplyAdvertise` で送る集合は context を名指さないので、host はほかの広告と同じく登録で検査し (`advertise` capability、host が広告できる family か、scope の opaque family と VRF と locator、SID の所有、claim した behavior、許可された metadata)、input context の family では検査しません。plugin は受け取らない family の経路も広告できます。
capability、headend の prefix、VRF は grants (`guest.Grants()`) にあります。
MUP の uplink の scope の残りは envelope にあります。`InputContext.MUPOutput` は context が委譲する MUP の route type、`endpoint_prefixes`、`teid_prefixes` を持ち、`MUPOutputScope.Uplink` は host が uplink を拒否する理由を返します。
host がそれを送らないとき `MUPOutput` は nil です。この field より古い host のときと、それを入れると envelope が `max_buffer_bytes` を超えるときで、後者では host は call timeout より先にこの field を外します。
この field より古い SDK でビルドした guest は、これを無視します。
共有の `mupcontroller` は `New` で grants を受け取り、どちらかが許さないものを除きます ([経路合成の example](examples/cplane-route-composition/README.ja.md#更新と回復) を参照)。

MUP の session が built-in から渡されるのは、context の grant と、host が解決した対象の VRF に合う明示的な委譲があるときだけです。
EVPN の委譲も、同じように bridge domain を検査します。
plugin が失敗したときや restore できないときも委譲は予約されたままで、クリーンアップが終わっていない間は、別の plugin がそれを取れません。
input policy を変えるには、先に登録解除してクリーンアップを終える必要があります。
登録が書く store manifest の version は、その機能が必要とするもののうち最も高いものです。
旧来の登録は 2、input policy 付きは 3、native は 4、SR Policy は 5、probe の宛先は 6、広告の prefix か observe は 7、map は 8、publish は 9、map の読み取りは 10 です。
古い daemon は、自分が知らない version の manifest を拒否します。新しい機能の設定を無視したまま登録を復元することはありません。

最初の MUP の builder は、GTP4 の ST1+ISD と ST2+DSD に対応します。
downlink には、明示的な IPv6 の source と、互換な SID の argument の layout が必要です。
uplink は DSD の SID を変えません。
layout の規則は `mup.ArgsOffset` で、built-in の MUP の applier も downlink の offset を導くのにこれを使います。
ISD が SID Structure を持たないときの offset は 7 です。
ST2+ISD と GTP6 の出力は、この profile では拒否されます。
EVPN の helper は、single-homed の RT2/RT3 に対応します。
条件は、ESI が 0、Ethernet tag が 0、next hop が IPv6 で、DT2U/DT2M の service SID があることです。
受信では、SDK の SID の reader（`gobgppath.ReadServiceSID`）は、最初の Service TLV の最初の SRv6 SID Information Sub-TLV を使い、SID Flags は無視します。
RFC 9252 Section 3.1 が受信側に求めるとおりです。
reader が最初の Information Sub-TLV を拒否しても、後ろの Information Sub-TLV で代わりにはしません。
制御される EVPN の MAC の entry は静的で、plugin の peer は動的な remote MAC の entry を作りません。
remote の PE は unicast の逆引きの対応を 1 つ持ち、別の flood peer がそれを置き換えることはありません。
MAC mobility、aliasing、multihoming は、この profile の対象外です。

`gobgppath.Encode` は、広告のために native の NLRI と path 属性を受け付けます。
host が今受け付けるのは、IPv6 unicast と、service が 1 つの SRv6 VPNv4/VPNv6 の profile です。
条件は、origin が IGP、一致する MP_REACH が 1 つ、VPN では L3 Prefix-SID が 1 つであることです。
VPN の NLRI では、RD と label に 0 の placeholder を入れます。
host は、許可された VRF の binding から RD と RT を導きます。
SID Structure は保持します。
label の transposition と、host が再現できない属性は拒否します。
広告に載せられる SRv6 SID Information Sub-TLV は今も 1 つだけで、SID Flags が立っているものは host が拒否します。
受信した未知の属性は、この出力の profile の外にあっても、入力の packet model からは読めます。

### 順序と失敗

host は、広告が依存する転送を変える前にその広告を withdraw し、転送の出力がすべて成功してから広告します。
apply は順序付きの収束で、複数の map にまたがる atomic な transaction ではありません。
失敗すると、転送状態が途中まで書かれたまま、再試行のために所有権を予約して残ることがあります。
入力を失うと、保留中の作業を無効にし、owner の範囲のクリーンアップを始めます。
stats は、入力の ready と fault、クリーンアップの保留、desired と applied の revision、最後の出力の失敗を示します。

### 再起動

永続化した owner の inventory は、peer の companion と共有の MUP gate の依存を含め、失敗した削除を daemon の再起動を跨いで保持します。
input policy 付きで登録した plugin は、key を持つ group を宣言するかどうかによらず、scope に入る local SID を daemon の再起動の後に持ち越し、replay の後に宣言し直したときに引き継ぎます。graceful restart の同期が決まってから 5 秒たっても宣言していない SID は消します。
広告は持ち越しません。restore が登録の段階に達すると、restore は広告を消します。
それ以後、plugin が宣言し直すまで、その SID を使う経路は広告されないままです。
登録より前に失敗した restore は、状態をそのまま残し、経路は広告しないままにします。

### quota の単位

転送の quota とその使用量は、所有する IPv4/IPv6 の headend の key、MUP の uplink の key、EVPN の peer の slot、EVPN の MAC の key を数えます。
たとえば、MAC を 2 つ持つ EVPN の peer 1 つは 3 単位を使います。
同じ内容の service の宣言を繰り返しても、同じ key を 1 回だけ使います。
共有の MUP gate と逆向きの peer の companion は依存であり、plugin ごとの単位を追加で消費しません。
失敗したクリーンアップは、所有の使用量を保持します。
inventory の読み取りの失敗は、完全な数のように黙って見せずに、出力の失敗の field で報告します。
旧来の単体の conformance validator は context の policy を持たず、composition の transaction を拒否します。
この API には manager の統合テストを使ってください。

## 例を動かす

読み取り専用と書き込みのビルド全体、登録の policy、再試行の扱いは [composition の guest](examples/cplane-route-composition/README.ja.md) を参照してください。
repository root で `make cplane-route-composition-observer` を実行すると書き込みの import の無い artifact を、`make cplane-route-composition` を実行すると書き込みを行う artifact をビルドします。
`make cplane-route-composition && go test ./pkg/cplane -run TestCompositionBackendReplayAndWithdraw` は、書き込みを行う controller を native と WASM の両方で実際の host で試験します。artifact が無ければ WASM の半分は skip されます。
