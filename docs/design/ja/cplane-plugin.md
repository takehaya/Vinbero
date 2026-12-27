# Control plane plugin

Vinbero の control plane を、稼働中の daemon へ WASM module をロードして拡張する機構です。
経路の選択や合成などの処理を追加、更新するときに、daemon の再ビルドや再起動を必要としません。
data plane plugin が packet の処理を eBPF で拡張し、control plane plugin は BGP event から必要な転送状態、local SID、広告を宣言します。
登録時には ABI と権限を検査し、WASM の出力は host が capability と scope の範囲に制限します。
eBPF 側は operator が review した semi-trusted な artifact を前提とし、検査は best-effort です ([data plane 境界と aux](#data-plane-境界と-aux))。

同じ Go controller を daemon に静的リンクし、native backend から使うこともできます。
CLI は `--wasm` を省略すると native を選びますが、新しい native の実装を追加するには daemon の再ビルドが必要です。
WASM と native の共通化は処理本体を二重に保守しないための構造であり、WASM を動的に追加できる性質は維持します。
最初のロード手順は [SDK の observer walkthrough](../../../sdk/README.ja.md#wasm-の-observer-をロードする)、backend の指定は本書の運用の節にあります。

## 何のためにあるか

operator が独自の SRv6 endpoint behavior を持ち込み、ネットワークとして
機能する状態までを plugin だけで完結させることが目標です。

1. 転送は data plane plugin が endpoint slot に実装します。これは既存の
   plugin SDK でできます。
2. control plane plugin がその behavior codepoint を claim します。
3. plugin が local SID を要求します。host が locator から address を確保
   し、plugin の slot を指す dispatch entry を書き、address を event で
   plugin に返します。名前は plugin が付け、値は host が選びます。記憶を
   失って戻ってきた plugin が同じ名前を宣言すると同じ address が返ります。
   plugin store が有効なら、同じ宣言で後の名前の適用に失敗しても、host は先に
   dispatch entry を書き込んだ SID の新しい address を通知します。queue が受け付けなかった event は
   送り直します ([経路の配送](#経路の配送))。
   この安定性は、同じ名前を同じ locator から宣言し直す限りの話です。
   instance の作り直しや同名 upgrade では保たれ、locator を変えた宣言は別の
   address を割り当て直します。daemon 再起動を跨いで保たれるのは cplane store が
   有効な場合です (local SID と daemon 再起動の節)。
4. plugin がその SID を SID TLV に自分の codepoint を載せて広告します。
5. 対向でその経路を受けた plugin が headend の状態を宣言します。
6. Vinbero 自身の applier はその経路を見ません ([behavior の claim](#behavior-の-claim))。

これで両ノードは Vinbero も BGP も知らない behavior で通信します。実例は
`sdk/examples/cplane-custom-behavior` にあり、この 6 段を実装しています。

この 6 段を 2 ノードに割り付けると次の流れになります。node A が behavior を
実装して広告する側、node B がそれを受けて headend を張る側です。

```mermaid
sequenceDiagram
    participant OpA as operator (node A)
    participant PA as cplane plugin (node A)
    participant VA as vinberod (node A)
    participant BGP as BGP session
    participant VB as vinberod (node B)
    participant PB as cplane plugin (node B)

    OpA->>VA: data plane half を endpoint slot に register
    OpA->>VA: cplane half を register (capability と scope と behavior claim)
    Note over VA: claim 済み codepoint の経路は built-in applier に配らない
    PA->>VA: local SID を宣言 (名前と locator と slot)
    VA->>VA: locator から address を確保し dispatch entry を書く
    VA-->>PA: 確保した address を event で返す
    PA->>VA: その SID を自分の codepoint 付きの SID TLV で広告を宣言
    VA->>BGP: VPN 経路として advertise
    BGP->>VB: 経路が届く
    Note over VB: built-in applier には配らず plugin だけに配送
    VB-->>PB: event として配送
    PB->>VB: headend の状態を宣言 (encap 先 = node A の SID)
    Note over VB,VA: node B の customer traffic が encap され node A の SID に届き dispatch entry が plugin の slot へ渡す
```

新しい AFI/SAFI は要りません。endpoint behavior は SID TLV の中の 16bit
codepoint なので、独自 codepoint の広告は vpnv4 や EVPN といった既存
family にそのまま載ります。

## 全体像

```mermaid
flowchart LR
    subgraph kernel
        MAPS[(BPF maps)]
        NL[netlink events]
    end

    subgraph vinberod
        GOBGP[gobgp session]
        DEMUX[event demux<br>single Subscribe<br>local-origin filter + claim]
        APPLIER[built-in applier]
        OPS[capability ops<br>scope + quota + lifecycle]
        HEADEND[shared headend reconciler<br>owner ごとの排他 + lease]
        subgraph CM[cplane manager]
            Q[plugin ごとの worker queue]
            SELECT{登録済み backend}
            W1[WASM instance / wazero]
            N1[native adapter / 静的リンク済み controller]
        end
        GOBGP --> DEMUX
        NL --> DEMUX
        DEMUX --> APPLIER
        DEMUX --> Q
        Q --> SELECT
        SELECT -->|WASM| W1
        SELECT -->|native| N1
        APPLIER -->|headend 増分更新| HEADEND
        APPLIER -->|その他の転送状態| MAPS
        W1 -->|host function| OPS
        N1 -->|host adapter| OPS
        OPS -->|headend desired set| HEADEND
        HEADEND --> MAPS
        OPS -->|local SID| MAPS
        OPS -->|広告| GOBGP
    end

    CLI[vinbero plugin cplane register] --> CM
```

各 plugin は登録時に選んだ backend で動き、event はその plugin の queue から実行先へ渡します。
WASM なら登録時に送られた module を使い、native なら daemon に静的リンク済みの実装を使います。
capability、scope、owner の検査と転送状態の反映は共通の host 側で行います。

headend は `pkg/headend.Reconciler` を daemon が一つ作り、built-in applier と
cplane manager が共有します。capability / scope の検査は plugin host に残し、
実際の prefix の正規化、owner 検査、lease と map の対応を共通層に置きます。
plugin は全量宣言、built-in は単一キーの増分更新です。behavior claim に伴う
経路配送と既存 built-in state の撤去は demux が担います。

組み込み VPN の採否と ECMP メンバー選択は、`pkg/bgp/apply/vpn_select.go` の
副作用のない関数が担います。applier が現在の family の VRF binding から import
可否を調べ、関数へ渡します。不一致の RT または空 SID を持つ UPDATE は以前の
path を撤去します。採用しなかった path は applier の候補 table に残りません。
binding が変わって import の判定が変わると、applier は loc-rib の経路を受け取り
直して評価し直します ([srv6_bgp.md](srv6_bgp.md#binding-と-locator-の変更による再評価))。

候補は RD / peer / ADD-PATH ID を区別して保持し、ECMP は SID、RD、peer、
数値の path ID の順に選びます。同一 SID は一つにまとめ、最大 8 path を反映します。
保持上限は 4096 prefix、prefix ごとに 32 path です。選ばれなかった候補も
SR Policy の参照を持ち続け、選択中の path の withdraw で昇格できます。
group ID、SR Policy の参照、probe、map 書き込みと反映成功状態は applier が管理し、
選択結果だけで反映済みとは扱いません。plugin の独自の選択規則は plugin が担います。

転送キーは VRF、address family と masked prefix です。RD / peer / ADD-PATH ID が
異なっても、別 owner による同じ転送キーへの宣言は競合します。VRF が違えば別の
キーなので競合しません。
demux と組み込み applier の経路保持には受信した prefix 文字列を使い、headend
reconciler の書き込み境界で正規化します。

排他は owner ごとです。同じ owner の全量宣言と増分更新は直列化しますが、別 owner
の full-map scan で同期 BGP callback を待たせません。異なる owner の競合は
共通の lease table で拒否します。operator RPC はこの排他に参加せず、従来の
BPF owner 検査を使います。lease が無い pinned / RPC entry の owner も prune 前に
検査しますが、その後の外部書き込みとの競合は最終的な map 操作で検査します。

## grant の一覧

登録では、plugin が得る capability、scope、behavior claim とその他の grant をまとめて指定します。
次の表にそれらを並べます。1 列目が capability の行は `--capability` に渡す値で、各節で詳しく述べます。

| capability または grant | CLI flag | plugin にできること | 例 | 節 |
|---|---|---|---|---|
| `headend` | `--capability headend`、`--headend-prefix`、`--headend-v4-slot` / `--headend-v6-slot`、`--vrf` | 許可された prefix と VRF の中で headend の encap entry を宣言する | `cplane-service-chain` | [headend の経路の切り替え](#headend-の経路の切り替え)、[headend の VRF と prefix](#headend-の-vrf-と-prefix) |
| path の切り替え | `--probe-dst` | prefix ごとに probe する 1 から 8 個の path を宣言し、切り替える | `cplane-service-chain` | [headend の経路の切り替え](#headend-の経路の切り替え) |
| `advertise` | `--capability advertise`、`--vrf`、`--locator`、`--advertise-prefix` | VPN と IPv6 unicast の経路を originate する | `cplane-custom-behavior` | [ADVERTISE の宣言を受け付ける単位](#advertise-の宣言を受け付ける単位) |
| `local_sid` | `--capability local_sid`、`--locator`、`--endpoint-slot`、`--vrf` | locator から SID を確保し、自分の slot に向ける | `cplane-custom-behavior` | [local SID と daemon 再起動](#local-sid-と-daemon-再起動)、[data plane 境界と aux](#data-plane-境界と-aux) |
| `map` | `--capability map`、`--map <map>:<slot>/<名前>`、`--endpoint-slot`、`--headend-v4-slot` または `--headend-v6-slot` | 自分の XDP map の entry を入れ替える | `cplane-l4lb` | [XDP program の map に書き込む](#xdp-program-の-map-に書き込む) |
| `sr_policy` | `--capability sr_policy`、`--sr-policy-color`、`--sr-policy-endpoint`、`--sr-policy-max-preference` | color と endpoint ごとに transport の candidate を宣言する | `cplane-color-steer` | [color で transport path を選ぶ](#color-で-transport-path-を選ぶ) |
| `mup` | `--capability mup` (`headend` も要る) | composition の中で MUP の uplink を宣言する | `cplane-route-composition` | [MUP と EVPN の転送と daemon に残るもの](#mup-と-evpn-の転送と-daemon-に残るもの) |
| `evpn` | `--capability evpn` | bridge domain の中で MAC ごとの転送先と flood の相手を宣言する | `cplane-evpn-imet` | [MUP と EVPN の転送と daemon に残るもの](#mup-と-evpn-の転送と-daemon-に残るもの) |
| `publish` | `--capability publish` | 自分の名前の下の key と値の組を入れ替える | `cplane-custom-behavior` | [plugin の公開値を読む](#plugin-の公開値を読む) |
| host の状態 | `--observe link:`、`--observe route:`、`--observe peer:` | link、kernel の経路、BGP session を読む | `cplane-anycast` | [ローカルのサービスを観測する](#ローカルのサービスを観測する) |
| ほかの plugin の公開値 | `--observe plugin:<名前>` | ほかの plugin が公開した集合を読む | `cplane-custom-behavior` | [plugin の公開値を読む](#plugin-の公開値を読む) |
| map の中身 | `--observe map:<slot type>:<slot>/<名前>` | 指定した XDP map の行を必要なときに読む。許可された slot の counter と scope 内の SR Policy は、この grant が無くても読める | `cplane-l4lb` | [必要なときに host の状態を読む](#必要なときに-host-の状態を読む) |
| behavior claim | `--behavior` | その codepoint を載せた経路を受け取り、その codepoint で広告する | `cplane-custom-behavior` | [behavior の claim](#behavior-の-claim) |
| input policy | `--input-policy` | context ごとに届く経路を選ぶ。group と composition には必須 | `cplane-custom-behavior` | [input policy の制限](#input-policy-の制限) |
| `ls` の入力 | `--family ls` と peer を挙げた grant | BGP-LS の topology を読む | `cplane-srpce` | [BGP-LS の topology を受け取る](#bgp-ls-の-topology-を受け取る) |
| その他の grant | `--prefix-sid-sub-sub-tlv`、`--large-community-admin`、`--opaque-family`、`--tick-ms` | sub-sub-TLV や large community を付け、opaque family を originate し、tick を受ける | `custom-bgp-opaque`、`cplane-anycast` | なし |

## 運用

稼働中の daemon へ新しい処理をロードする場合は `--wasm` を指定します。
例えば observer module は、daemon のコードを変更せずに次のように追加できます。

```sh
make cplane-bgp-observer
vinbero plugin cplane register --name route-audit \
    --wasm out/cplane-bgp-observer.wasm --family evpn
vinbero plugin cplane stats --name route-audit
vinbero plugin cplane unregister --name route-audit
```

これは repository root で build し、BGP peer と EVPN family が別途設定された daemon に登録する例です。
書き込み capability を与えず、経路を観測して log に出します。
同じ名前で新しい module を登録すると置換になります。
書き込みを行う plugin の既存状態を保持できる条件は [lifecycle](#lifecycle) に従い、切り替え中に転送が落ちないことは一律には保証しません。

登録の既定 backend は native です。
`--wasm` を指定しない場合、native の実装 ID は `--name`、version は daemon の catalog の版を使います。
異なる登録名を使う場合は `--native <実装ID>`、版を固定する場合は `--native-version <版>` を指定します。
例えば `vinbero plugin cplane register --name bgp-observer` で組込みの observer を起動できます。
native は daemon で既定で許可され、`settings.cplane_plugins.native_enabled: false` で無効化できます。
全 example の自動起動は行わず、登録時の capability、scope と claim の検査も維持します。

どちらの backend でも、`--input-policy` には CLI を実行するホスト上の JSON ファイルを指定します。`read input policy` と表示されたら、ファイルのパスと読み取り権限を確認してください。この時点では CLI はまだ登録要求を送っていません。

WASM のみの plugin は次のように `--wasm` で明示して追加できます。

```sh
vinbero plugin cplane register --name custom-behavior --wasm plugin.wasm \
    --behavior 0x8001 --family vpnv4 \
    --capability headend --capability advertise --capability local_sid \
    --locator main --vrf vpn-a \
    --headend-prefix 10.7.0.0/16 --endpoint-slot 33 --tick-ms 1000
vinbero plugin cplane list
vinbero plugin cplane stats
vinbero plugin cplane unregister --name custom-behavior
```

この例は `--config` を渡していません。plugin は登録内容を読み、claim した
`0x8001` の経路のうち headend scope の `10.7.0.0/16` に収まるものを受信します。
SID の確保と広告には、広告する prefix と next hop を JSON の設定で渡します。
locator、VRF、slot は登録内容から決まります
([独自 behavior の例](../../../sdk/examples/cplane-custom-behavior/README.ja.md#設定))。

旧 API client が backend を省略して module を送った場合は、従来どおり WASM として扱います。
旧保存形式で backend が空の登録も WASM として復元し、壊れた module や読み込めない module を native に切り替えません。
新しい登録では選択した backend と、native の場合は確定した ID、version と identity を保存します。

capability と scope はどちらも省略できますが、片方でも欠けた plugin は何も
宣言できません。observe と log しかしない plugin はそれで正しく、宣言する
plugin には両方を与えます。`stats` は動いている plugin と、restore に失敗して
claim だけ残っている plugin の両方を出し、scope は本体の表とは別の block に
出します。後者は `vinbero plugin cplane forget --name <plugin>` で落とせます。
local SID や転送 state の inventory が残る plugin は forget を拒否するので、`unregister` を使います。

`stats` の `MEM_PAGES` は WASM の plugin の linear memory を `現在/最大/上限` の
64 KiB page 数で表示し、RPC では `memory_pages`、`memory_peak_pages`、`memory_max_pages` です。
host が guest を呼ぶたびに、呼び出しが戻った時点 (trap や timeout で終わった呼び出しも含む) の
大きさを記録します。linear memory は縮まないので、現在の値は動いている instance の最高水位です。
最大は同じ登録のうち再起動で入れ替わった instance も含めた値で、memory を使い切って落ちた
instance の値が残ります。同じ名前で登録し直すと 0 から数え直します。上限は host の
`max_memory_pages` と module が宣言した上限の小さい方です。現在の値が上限に近づくと、上限を
超えて memory を増やす割り当てが失敗し、標準 Go の guest は out of memory で trap します。
native の plugin は上限を持たないので `-` です。

`stats` の `FAMILIES` は登録した購読 family を表示し、省略時は `all` です。
RPC の `families` は省略時に空配列になります。同じ family を重ねて指定した登録は
1 回の指定として扱います。`DELIVERY_IDLE` と RPC の
`delivery_idle` は、受け付けた event と replay の完了 barrier の処理が終わり、
snapshot の作成と再実行待ち、保留中の配送、snapshot debt が無い時点で true になります。
dead な plugin は false です。これは取得時点の配送状態で、後続 event、実行中の
tick、再試行待ちの宣言が無いことは保証しません。初期化を確認する用途では、
`snapshots`、health、`pending_declarations` と必要な転送 state も確認します。

behavior は 10 進でも 0x 前置でも書けます。RFC 8986 は codepoint を hex で
振っているので、0x0013 を 10 進の 13 と読むと別の behavior を claim して
しまいます。

## behavior の claim

plugin は登録時に claim する codepoint を宣言します。claim 済みの経路は
built-in applier に配りません。

- claim は all-or-nothing です。途中で失敗した plugin が behavior を半分
  だけ持つ状態を作りません。
- 衝突は配送時ではなく登録時に弾きます。
- codepoint 0 は behavior 無しの意味なので claim できません。
- 標準化済みの codepoint は claim できません。受信側は codepoint を見ずに
  service SID から entry を作るので、Vinbero が originate しない End.DT46
  や End.DX4 も現在正しく扱えています。それらを claim 可能にすると本物の
  L3VPN 経路が built-in から逸れます。運用上の規則は「標準 codepoint は
  Vinbero のもの、plugin は割り当て外の codepoint を使う」です。
- plugin 用の codepoint は IANA の Private Use 範囲 (0x8000–0x87FF) から
  選びます。この文書と example も 0x8001 を使います。0x8800–0xFFFE は
  IANA の Reserved、0xFFFF は Opaque で、private 用の範囲ではありません。
  claim の検査は 0、標準 codepoint、他の plugin が保持中の codepoint を
  拒否する拒否リストなので、これらの値も claim は通ります。

claim は plugin が広告する側も縛ります。plugin の広告が SID TLV に載せる
endpoint behavior は、登録で claim した codepoint か、family の既定値に限ります。
既定値は 0 か、それを明示した codepoint (vpnv4 は End.DT4、vpnv6 は End.DT6) で、
Vinbero 自身の VPN 広告と同じ wire になります。composition の宣言は 0 を書けない
ので、明示した既定値も 0 と同じに扱います。受信側はこの codepoint で経路を
plugin と built-in のどちらに配るかを決めます。claim していない codepoint を広告
できると、別の plugin の codepoint を名乗って受信側でその plugin に経路を渡させたり、
local の data plane に無い behavior を SID に付けたりできてしまいます。そこで
それ以外の codepoint (claim していない Private Use、他の plugin が claim した
codepoint、End.DT46 などの標準 codepoint) を含む宣言は集合ごと拒否します。
advertise と composition の宣言、binding 変更時の再導出、登録時の prune は同じ
検査を通るので、claim を外して再登録すると、その codepoint を載せた経路は
withdraw されます。この照合の粒度は既知の限界の節に書きます。

UPDATE で behavior が変わった場合も担当を切り替えます。built-in に渡した
path が claimed へ変わったら、以前の配送内容を withdraw として渡してから
新しい UPDATE を plugin に配ります。

VPN の抑止は VRF の単位です。demux は built-in と同じ import RT の規則で、
claimed path が入る VRF を求めます。どの VRF binding もその family を宣言して
いなければ global VRF です。同じ family と prefix の通常の path は、RD が違っても
その VRF には built-in が置きません。headend の key は `{vrf, prefix}` なので、
plugin が書く entry と同じ VRF で衝突するためです。通常の path を import する
VRF がほかにもあれば、そこには built-in が置きます。2 つの tenant が同じ prefix を
使っていて片方の経路を claim しても、もう片方の tenant の経路は built-in に届きます。
1 つの claimed path を複数の VRF が import していれば、そのすべての VRF で抑止します。
どの VRF も import しない claimed path は何も抑止しません。
通常の path の UPDATE でこの抑止を抜けることはできず、VRF の最後の claimed path が
消えたら、残っている通常の path をその VRF に再配送します。binding や import RT が
変わったときの VPN の RIB replay は各 path の VRF を求め直すので、抑止する VRF も
それに合わせて変わります。VPN 以外の family は NLRI 単位で抑止します。
plugin が headend を書く VRF は plugin の設定で決まり、claimed path の import 先とは
関係しません。claimed path を import しない VRF に plugin が書くと、そこで built-in が
同じ prefix の entry を持っていれば owner が違うので plugin の宣言が失敗します。
plugin が停止・復元失敗していても claim を保持している間は built-in に切り替えません。

unregister と forget の Refresh では behavior claim を保持し、その claim に該当する保持経路の再広告を防ぎます。
Refresh は扱いの変わらない path も渡し直すので、forget は委譲を持っていた plugin のときだけ Refresh します。
Refresh は NLRI ごと (VPN では prefix ごと) にまとめた path を NLRI、source の順に並べ、先頭の path を配送済みでも渡し直し、配送を始める path もこの順に渡します。
VPN では prefix が同じでも RD が違えば NLRI が違うので、先頭は source ではなく NLRI で決まります。
宛先ごとに最後の広告だけを残す applier (MUP) には、最後に届いた広告と違う path が残ることがあります。
claim の解放そのものでは replay しません。
解放後の live 更新、Refresh、RIB replay は現在の claim と delegation に従うため、保持中の独自 behavior の path も built-in に再配送され得ます。
独自 path 自身の再広告は必要ありません。
built-in はそれを通常の service SID として扱い、以前の plugin の転送規則を再現する保証はありません。

claim 取得時の明示的な RIB 再走査では、現在の demux が built-in に配送した
履歴が無くても withdraw を渡します。前の daemon が pinned map に残した
状態も、plugin が引き継ぐ前に撤去します。on-demand の replay は登録済み
built-in consumer の名前を指定し、live 配送と同じ path 履歴を使います。
EVPN の import surface 拡大時の rescue もこの入口を使うので、replay だけで
入った別 RD/source の通常 path も、claimed sibling の到着時に撤去できます。
RIB の読み取りから適用までを同じ view lock で直列化します。
登録に失敗して claim を戻した場合も、demux が保持する最新の path を再評価
して built-in の担当を戻します。登録中に withdraw 済みの path は復活させません。
live の claimed UPDATE も、配送履歴が無い path へ cleanup の withdraw を
渡します。RIB 再走査中に live 更新された path は、古い走査結果で上書き
しません。別 sibling の更新では未変更の claimed path を見落とさないよう、
記録は NLRI と source 単位にします。この更新記録は走査終了時に捨てます。
consumer の登録前に ledger だけが記録していた claimed withdraw も、
未観測の通常 withdraw と区別します。

withdraw には path attribute が一切載りません。BGP は消える NLRI しか
送らないので、advertise 時の behavior は経路が消えるときの wire に存在せず、
そのままでは claim が advertise 側にしか効きません。demux は ledger を
持ち、claim 済み behavior の advertise はその NLRI と path を記録し、記録の
ある path の withdraw を claim 済みとして扱います。記録は path 単位です。
route reflector 2 台や ADD-PATH では 1 つの NLRI が複数 path で届いて複数回
withdraw されるためです。

## capability

plugin は登録時に何をしてよいかを宣言し、host はそれが覆う host function
だけを link します。capability ごとの内容は [grant の一覧](#grant-の一覧) にあり、
`mup` には `headend` も要ります。link は 2 段のうちの粗い方です。何も書けない plugin に
は apply 関数がそもそも link されず、呼ぶと失敗するのではなく到達できない
関数になります。書ける plugin に対しては、apply 関数が宣言の種類をまたいで
共有なので、種類ごとの判定を transaction を開くところで行います。

`log` と `now_monotonic` は常に link します。どちらも状態を変えず、無いと
plugin 作者が何も調べられなくなるためです。`input_features` と `grants` も
読み取り専用で権限を与えないので、常に link します。

何も granted されていない plugin も登録できます。観測と log だけをする
plugin は実際に有用で、それが capability を宣言しなかった plugin の安全な
既定です。

## scope

capability は宣言の種類を、scope は共有 table のどの key に書けるかを決めます。
公開値の key は plugin 名ごとに独立しているので、自分の名前の下に値を公開するには `publish` だけで足ります。

scope が必要なのは、owner tag と lease が守るのが「他人が持っている鍵を
上書きしないこと」だけだからです。この 3 面はどれも、他人の鍵に触れずに
それより強い鍵を新しく作れます。headend map は LPM trie なので長い prefix が
lookup に勝ち、VPN 経路は受信側の PE で more specific が勝ちます。所有は
object 単位の性質なので、この形は表現できません。

| 宣言 | 範囲 | 理由 |
|---|---|---|
| `local_sid` | locator 名の集合 | 宣言が locator 名を持ち、割り当ては `pkg/locator` が管理する |
| `local_sid` の decap_vrf | VRF 名の集合 | plugin dispatch の built-in decap を許可済み VRF へ縛る (advertise と同じ集合) |
| advertise の vpnv4 と vpnv6 | VRF 名の集合 | RD と RT を binding から導出する |
| advertise の ipv6_unicast | 許可された locator の配下、または `advertise_prefixes` のいずれかに完全一致 | 個別に許可すると locator の外のサービス用アドレスも広告できる |
| `headend` | trigger prefix の list。global VRF 以外は VRF 名の集合 (advertise と同じ集合) | prefix には縛れる名前が存在しない。VRF は宣言が名前を持つ |

加えて、plugin が所有する PROG_ARRAY slot を宣言します。headend は v4 と v6 の
map が別の PROG_ARRAY で slot 番号を共有するので、grant も別にします。v4 の
slot 16 を渡しても v6 の slot 16 は渡しません。endpoint は 1 つです。plugin A が
plugin B の slot に entry を向けると、B の program は A の aux bytes を自分の
layout として読むためです。

slot は plugin をまたいで排他にします。同じ slot を 2 つの plugin に渡すと、
一方の SID がもう一方の program に dispatch して aux を取り違えるので、behavior
claim と同じく登録時に拒否します。locator も同じく排他にします。VPN や
ipv6_unicast の広告で SID を locator 配下に閉じ込める抑えが安全なのは、その
locator が 1 つの plugin だけのものであるときだけで、共有した locator では別の
plugin や built-in service SID の配下を指す広告を止められないためです。slot と
locator の排他はどちらも登録時に拒否します。prune や restore に失敗した plugin は
running registry から外れますが、state と claim を map に残したままなので、その
slot と locator も forget されるまで予約し続けます。そうしないと別名の plugin が
同じ grant を取り、残存 state と衝突するためです。残った headend entry が指す slot も、
記録するときに map から読んで、併せて予約します。prune に失敗した縮小では狭めた
scope を記録しますが、消せなかった entry は手放した slot へ packet を送り続けるためです。
prefix scope は排他にしません。
operator が意図的に重ねることがあり、実際の衝突は per-entry の owner と lease が
調停します。

locator の排他は名前で見ます。別名で prefix を入れ子にした locator を別々の
plugin に渡すと、広い locator を持つ plugin が狭い locator 配下の SID も
`Contains` 判定で広告できてしまいます。prefix の重なりの調停は locator の登録側
(`pkg/locator`) の領分で、scope が名前しか持たない登録時には実 prefix が未登録の
こともあるため、ここでは名前の排他に留めます。operator は入れ子の locator を
別々の plugin に割り当てないことを前提とします。

### VPN 広告は照合ではなく導出

plugin は VRF 名だけを宣言し、RD と RT は host が binding から埋めます。
輸入を決めるのは RD ではなく RT なので、RD だけを照合しても余分な RT を
付ければ束縛されていない VRF に経路を注入できます。導出にすると、その経路が
構造として消え、RD の表記揺れを scope 側で正規化する必要も無くなります。
宣言に RD や RT が入っていたら、黙って無視せず拒否します。

ADVERTISE では、binding が受信専用で RD を持たない場合や、その family の export RT が
ない場合は、その経路の広告を保留します。host が operator に代わって RD を選ぶことは
できず、RT が空ではどの peer も経路を import しないためです。

RT の導出が決めるのは経路を誰が import するかで、経路が実際にどこへ向かうかは
prefix-SID TLV の SRv6 SID が決めます。導出だけでは、VRF blue に scope された
plugin が blue の prefix を VRF red の service SID の裏に広告して blue の traffic を
red へ流せます。そこで VPN 経路の SID は、plugin が自分で確保した SID
(`LocalSIDSet.LiveSIDs`) に限ります。同じ `locator.Manager` から built-in の
auto-exporter や operator の service SID も同一 locator 内に確保されるため、locator の
配下という照合だけでは他人の SID を裏に広告できてしまい、locator 名の plugin 間排他
だけでは built-in や operator の確保を止められないためです。確保した SID の address を
持つのは host なので、この照合は owner の live SID 集合を知る apply 経路で行います。
plugin が `local_sid` capability を持たないか、daemon が SID を確保できない構成なら、
host は SID を指定した宣言を拒否します。daemon に VRF の binding の参照先がない場合も、
VRF を指定した宣言を拒否します。SID を確保できる構成と権限があれば、まだ確保していない SID については、
plugin が次に local SID の宣言を適用した時点で照合し直します。next hop や grant 内の segment を縛らない理由は [scope が縛る軸と grant 内の自由](#scope-が縛る軸と-grant-内の自由) にまとめます。

### ADVERTISE の宣言を受け付ける単位

host は ADVERTISE の宣言を plugin が書いたままの形で保持し、経路を 1 つずつ wire の経路と
照合します。宣言全体を拒否して前の宣言を残すのは、宣言そのものが誤っているときです。
解釈できない経路、同じ key の経路が 2 つあるとき (family の key の byte より後だけが違う
opaque の NLRI は同じ key です)、scope の外 (family、VRF)、claim していない endpoint
behavior、quota、宣言の時点で binding の上限を超えるとき、opaque の NLRI に RD を書いた
ときがこれに当たります。経路を出せない理由が plugin の外の状態にあるときは、宣言を
受け付け、その経路だけを待たせます。VRF の binding がない、locator が登録されていない、
SID を plugin が持っていない、key を別の producer が持っている、binding の値を入れた経路を
BGP か encoder が拒む、などです。公開前に staged になった宣言は commit で 0 を返している
ので、公開の時点で拒否したときは host が保持し、worker の timer で再試行して、適用できるか
新しい宣言に置き換わるまで `pending_declarations` に数えます。
拒否した ADVERTISE を保留している間に binding を変更すると、host は古い経路を withdraw するだけで、新しい経路は広告しません。
COMPOSITION を拒否した場合は、保留中も受け付け済みの経路に binding の変更を反映します。
たとえば RD を変更すると、古い RD の経路を withdraw し、新しい RD で広告できます。

公開後の ADVERTISE や COMPOSITION の commit で、host が宣言を受け付けても未完了の処理があれば 4 を返します。
宣言した経路がすべて広告済みでも、古い経路の withdraw や転送の書き込みが失敗した場合は 4 になります。
Go では、宣言を送り直す前に `cplane.Accepted(err)` で受け付け済みかどうかを確かめます。
host は失敗の理由を log に残し、残った処理を再試行します。

host は受け付けた宣言を、その時点の binding、locator、local SID と照合します。
replay の開始時に拒否した ADVERTISE の保留を解くと、受け付け済みの宣言のうち、広告できる経路を再び広告します。
たとえば、2 つの VRF が同じ key を使い、広告中の経路が指す SID を手放したときは、もう一方の経路を広告できます。
その間に別の VRF の binding を編集しても、この経路は戻ります。
割り当てを待っている SID を次に local SID の宣言を適用した後も plugin が持っていなければ、その SID を指す経路を宣言から除きます。

内容が変わらない経路は広告を続けます。
SID を解放する前に、その SID を指す広告中の経路をすべて withdraw します。
LOCAL_SID の再試行を待つ間、解放予定の SID を指す経路は、すでに withdraw したものも含めて新たに広告しません。
replay で解放を取り消すか、新しい宣言で集合を置き換えると、次の照合で広告できる経路を戻します。
BGP で失敗した処理は最初に 1 秒以上待ってから再試行し、失敗が続くと待ち時間を 1 分まで倍に延ばします。
無関係な SID を変更しても、この待ち時間は変わりません。
新しい経路の宣言を受け付けたときは、前の宣言の待ち時間を引き継ぎません。
再登録のときは新しい scope から外れた経路をすぐに withdraw します。
lease を解放すると、その key を待つ worker が起きます。
1 経路の処理が失敗しても、無関係な経路の処理は続けます。
受け付けた宣言に未完了の処理があれば、経路の数によらず owner ごとに 1 つとして stats の `pending_declarations` に数えます。
binding、locator、local SID を待つ経路も対象です。host はそれらに変更があったときに経路を照合し直します。

新しい宣言で経路を別の VRF に移しても、wire 上の key が変わらず、元の binding と転送が有効なら、その場で経路を更新できます。
複数の VRF が wire 上の同じ key を使う場合、host は 1 経路だけを選びます。選ばれなかった経路と、
VRF の prefix 数の上限を下げたために外れた経路は、宣言に残して `suppressed_routes`
(`vinbero plugin cplane stats` の `SUPPRESSED` 列) に数えます。これらの経路だけで戻り値が
4 になることはなく、適用待ちにも数えません。再起動時の復元も待たせません。
binding の変更で再び広告できるようになることがあります。

### scope が縛る軸と grant 内の自由

scope が縛るのはどの traffic を扱えるかで、grant の中で経路がどこへ向かうかは
縛りません。この線引きは意図したもので、境界を跨げる値だけを scope で抑えます。

next hop はこの grant 内の自由に当たります。VPN 経路の next hop は import した
peer が到達性を解決するためのもので、encap source は locator address であって
BGP transport とは限らず、daemon に妥当な推測がありません。next hop を locator に
縛ると正当な interop 構成を壊すため、元の挙動のまま自由にします。VPN SID を
locator に閉じ込めたのは、SID が別 VRF の decap の裏へ逃げて scope の VRF grant を
跨げるからで、next hop にはその跨ぎがありません。

自由なのはどの address を指すかで、受信側が受け取らない値は宣言の時点で拒否します。
VPN 経路と IPv6 unicast 経路の next hop では、multicast や zone 付きの `::` などです。
prefix と SID の条件も含めて、operator の RPC と同じ規則です
([srv6_bgp.md](srv6_bgp.md#広報と取り消し))。

同じ理由で、plugin が渡された locator の配下に組む segment list の中身も grant 内の
自由です。segment はすべて自分の locator に属し、他人の VRF や locator へ抜ける
出口が無いので、個々の segment を scope で照合しません。segment list が built-in
state の layout を跨いで別 VRF の decap を起こせるのは data plane half の話で、
これは scope ではなく shared map の partition と aux discriminator で抑えます
(後述の data plane 境界の節)。

binding の `MaxPrefixes` は plugin の広告にも適用します。VRF を渡すことが
無制限の VRF を渡すことにならないようにするためです。

binding を編集すると、host は最後に受け付けた ADVERTISE または COMPOSITION の
宣言から、その VRF の経路を再導出します。operator が上限を下げたときは、上限を
超えた分を withdraw します。unbind で wire から降ろした経路は、その VRF を bind し直した時点で
戻ります。同じ RD を持つ 2 つの VRF が同じ prefix を宣言したときは、その key で広告する経路は 1 つで、
wire にある経路を残します。どれも wire にないときは、
名前が先に並ぶ VRF の経路を広告します。RD の変更で経路の key が移り、移った先の key を別の plugin が持っている
ときや BGP への広告が失敗したときは、その key を worker が再試行し、成功する
まで stats の `pending_declarations` に数えます。他の経路はその間も再導出します。経路を 1 つずつ
広告するので、別の plugin が持つ key や、built-in exporter など別の producer が同じ NLRI を
広告していて BGP が拒む経路があっても、残りの経路は止まりません。plugin が local SID を手放したために
降ろした経路は、宣言に残っていても戻しません。その withdraw が失敗したときは SID も
残るので、宣言からも外しません。一部の経路を広告できなかった宣言も、受け付けた宣言として
再導出の元にします。
input policy を持たない plugin を登録し直したときと、input policy を持つ plugin を登録し直して
host が状態を消さないとき ([動いている plugin の再登録](#動いている-plugin-の再登録)) は、新しい instance が前の instance の
受け付けた経路の宣言を引き継ぐので、登録し直す前に unbind で降ろした経路も、bind し直した
時点で戻ります。
capability がない、scope の外にある、SID を手放した、endpoint behavior を claim していないなどの
理由で広告できなくなった経路は、登録し直した時点で withdraw し、宣言からも外します。後で
scope を広げても、plugin が宣言し直すまで戻しません。binding や locator の登録、または
まだ取得していない SID の割り当てを待つだけの経路は引き継ぎます。
scope を狭めて、その経路を含む登録済みの locator がなくなると、ほかに未登録の locator があっても、その経路は宣言から除きます。
plugin の経路すべての withdraw に失敗したときは、
instance ではなく plugin がその withdraw を負います。input policy を持たない plugin を
登録し直したときは、新しい instance が引き継いだ経路を再導出する前にその withdraw を行う
ので、その経路が新しい RD に移ることはありません。失敗したときは、新しい権限の外にある他の
状態を取り除けなかったときと同じく登録し直しは失敗し、次の登録でもまずその withdraw を
行います。状態を保つ input policy を持つ instance は、その withdraw を再試行します。
ADVERTISE の経路の再導出が失敗していたときは、これとは異なり、新しい instance がその経路を
binding の今の値で再導出します。

host は登録をまたいで owner ごとに commit に番号を付けます。前の instance が動いている間に
新しい instance が用意した宣言には、公開時にまとめて commit 順に番号を付けます。このため、
公開後の commit が公開前の宣言に優先します。引継ぎ中の binding の編集は、新しい instance が
引継ぎを終えてから反映します。入力の状態を保つときは、途中で止まった転送の適用も再試行します。
owner の状態を消すと、それより古い宣言は、再試行のために queue から取り出したものも無効になります。

ADVERTISE と COMPOSITION のうち、host が受け付けた最新の宣言が経路を決めます。
composition を受け付ける前に、host は権限、key の重複、headend の所有者と lease、
MUP gate、quota を検査します。quota には key 付き group の headend、uplink、peer、
MAC entry も数えます。拒否したときは前の宣言が有効なままです。path 集合または probe 先の上限で拒否された場合は宣言し直してください。
それ以外の理由で拒否した composition は、同じ種類の次の commit が届くか replay が始まるまで host が再試行します。

host は composition の転送を書き込む前に、宣言から外れた経路を withdraw します。
既存の転送を削除したり上書きしたりする可能性がある場合は、値が変わる経路の古い広告も withdraw します。
たとえば、経路が別の SID に移り、元の headend を削除する場合は、先に古い経路を withdraw します。
withdraw に失敗したら、成功するまでその composition の転送は一切書き換えません。
新しい経路と値が変わる経路は転送を書き込んでから広告し、内容が変わらない経路は広告を続けます。
書き込みの再試行は replay 中も続きます。
後から ADVERTISE で宣言すると経路だけが入れ替わります。
先の composition の転送を再試行しても、元の経路は戻りません。

replay 中も、受け付けた経路には binding の変更がすぐに反映されます。前の instance から
引き継いだ経路も同じです。unbind で対象の経路を withdraw し、bind し直すと戻します。
入力を失うと宣言を捨て、転送の再試行を取り消します。SID の drain が期限を迎えると、
その SID を使う経路を withdraw します。

manager は binding の変更を owner ごとに記録します。引継ぎの後、まだ反映していない変更は
新しい instance が処理します。

### headend の VRF と prefix

正しい形式の HEADEND_V4、HEADEND_V6 の宣言では、所有者や lease の衝突、quota、map の
容量のために追加できなくても、宣言から外れた owner の entry は削除します。host は拒否を
通知し、追加も値の変更も行いません。quota を引き下げた後も、削除だけなら残る数が上限を
超えていても適用します。形式に誤りがある宣言では何も変えません。group や composition を
拒否したときは従来の転送を残します。ただし MUP の controller が
`prune_mup_on_refusal` で別途求めた撤去は適用します。

`headend_v4_map` の key は `{vrf_id, prefix}` です。plugin は entry ごとに
VRF を名前で宣言でき (`PluginHeadendEntry.vrf`、SDK の `HeadendEntry.VRF`)、
省略するか `global` と書くと global VRF (vrf_id 0) です。global VRF 以外は
scope の VRF list に入っていなければ集合ごと拒否します。advertise と local SID の
decap_vrf と同じ list です。名前は apply の時点で vrf_id に解決し、存在しない
VRF は集合ごと拒否します。宣言が VRF を作ることはありません。input policy を持つ
plugin (composition) の宣言と公開前の宣言は、ほかの失敗と同じく host が保持して
次の event で再試行します。それ以外は保持しないので、plugin は VRF ができてから
宣言し直します。名前の解決から map への
書き込みまでの間は VRF の削除を始めさせないので、削除された VRF の id に entry が
残ることはありません。composition でも、この間に BGP や service の処理を挟みません。同じ prefix を global VRF と別の VRF に宣言すると、2 つの entry に
なります。data plane はパケットを入口の AC の VRF で引くので、tenant の口から来る
パケットを encap する entry はその VRF に宣言します ([vrf.md](vrf.md#headend-entry-の-vrf))。
MUP composition の uplink の gate も、uplink の instance の VRF に置きます。
MUP composition の downlink はほかと同じ headend entry で、context の `mup_vrf` の instance ではなく、entry が指定する VRF に入ります。
共有の MUP controller は `downlink_vrf` の設定の VRF を指定し、設定がなければ global VRF です。built-in の applier は ST1 の downlink を、経路を import する VRF に置きます
([経路合成の example](../../../sdk/examples/cplane-route-composition/README.ja.md#転送を有効にする))。

host は headend の VRF に対応していることを `input_features` の bit
(`FeatureHeadendVRF`、4) で示します。field を知らない古い host は VRF を無視して
global VRF に書いてしまうので、SDK はこの bit が無い host には VRF を指定した宣言を
送らず、宣言の時点で `ErrNoHeadendVRF` を返します。VRF を指定しない plugin は bit に
関係なく動きます。SDK を使わずに wire を組む plugin は、自分でこの bit を確かめます。

prefix には縛れる名前がありません。locator も key に入らないので、operator が
prefix を並べます。prefix の検査はどの VRF の entry にもかかります。未指定なら
headend の宣言を拒否するので、`::/0` の catch-all は書けません。

scope を縮めて VRF を list から外すと、登録時の prune がその VRF の entry を
消します。名前を失った VRF の entry も範囲外として消します。

plugin の headend entry には `args_offset` が無いので、最後の SID のその位置に
Args.Mob.Session を書く H.M.GTP4.D と H.M.GTP6.D は mode として拒否します。
offset 0 で書くと、その SID の locator が上書きされるからです。これらの entry は
Headendv4Create / Headendv6Create で作ります。

将来は「claim した behavior で自分に配送された経路の prefix」を scope の
要素として並べられるようにする余地を残しています。いまは採っていません。
demux の絞り込みが family と claim だけで import RT を見ないため配送集合が
built-in の処理対象より広く、withdraw で縮み restart で作り直す派生状態でも
あるからです。

### 検査する場所

scope は chunk を decode した時点ではなく、集合を apply する時点で検査します。
scope が参照する locator と VRF binding は daemon 起動後に RPC で登録される
ので、restore された plugin がそれらより先に宣言するのは普通に起きます。
apply 時に失敗させれば、既存の retry 機構がそのまま修復に使えます。

範囲外の要素が 1 つでもあれば集合ごと拒否します。宣言は集合についての表明
なので、残りを適用すると plugin が求めていない状態を入れることになります。

### capability の削除と scope の縮小

scope の縮小は plugin の desired-set 宣言だけでは直りません。同じ宣言を
続けると集合ごと拒否されるので reconcile が走らず、広い scope の下で書いた
状態が残ります。そこで登録の時点で host が範囲外の状態を prune します。再登録に
限らず restore でも走らせます。daemon 再起動をまたいだ状態は pinned map に残って
おり、狭い scope で restore した plugin はそれを 1 つも触れないためです。
headend はまだ許される部分集合を desired set として apply します。local SID は
削除する名前だけを選び、残す SID の再作成を伴わずに prune します。
残す SID の数が `max_local_sids` を超えていても、持っている数より減るので、quota は
この prune を拒否しません。

capability を削除した場合も、scope が変わらなくても host がその種類の状態を
撤去します。権限を失った plugin は空集合の宣言もできないためです。
host は local SID を解放する前に、その SID の広告を withdraw し、その SID 宛ての
headend が残っていれば消します。どちらかに失敗したら、SID とその割り当てを残します。

input policy を持つ plugin の再登録で headend の prune に失敗すると、host は map を読み直して
1 回再試行します。許可された出力だけを残す処理に失敗したときは、owner の出力をすべて撤去します。
撤去に成功すれば登録を続けられますが、許可された出力も replay で書き直すまで使えません。

headend は BPF map の owner 記録から、local SID は live 集合から列挙します。
store 有効時は SID inventory が guest より先に live 集合へ復元されるため、
再宣言前でも scope の縮小によって local SID を撤去できます。広告の集合は
session の再起動で失われ、plugin の宣言から作り直します。store 無効時や inventory
導入前の local SID の制約は、既知の限界の節に記載しています。

manifest の format version は、当てはまる項目のうち最も高い値です。何も当てはまらなければ 2、
input policy なら 3、native なら 4、SR Policy なら 5、probe なら 6、host grant なら 7、map なら 8、
公開値なら 9、map の読み取りなら 10 です。daemon は
自分が知らない version を拒否するので、その plugin は unrestored のまま残ります。scope は認可情報なので、scope を持たない
version 1 の manifest (scope 導入前の build が書いたもの) を空 scope で restore
すると、その plugin が書いた転送状態を boot 時に消してしまいます。そこで version 1 は
restore を拒否し、状態を pinned のまま残して plugin を unrestored に落とします。
この機構は未リリースなので migration は用意せず、plugin store をクリーンにしての
起動を upgrade の前提とします。behavior claim は version に関係なく予約するので、
その codepoint の経路は built-in に渡らず withhold されます。

全件撤去に切り替えた場合も含め、撤去に失敗したら登録も失敗させます。新しい権限では
許可されない出力が残ったまま、成功を返すのを防ぐためです。このとき store と claim と registry が
食い違わないよう、1 つの結末に揃えます。新しい登録を persist するので、再起動時の
restore が prune を再試行し、広い scope へ戻りません。behavior claim は新しい集合の
まま残します。plugin は死んでも書いた状態は map に残るので、その codepoint の
経路は built-in applier へ渡さず withhold し続けます。plugin は running registry から
外して unrestored に記録するので、running と unrestored に二重に載らず、operator は
`forget` で諦められます。

## plugin から見た登録内容

claim、family、capability と scope は登録で operator が一度だけ書きます。
plugin が同じ値を設定にも持つと、二か所の値が食い違っても気付けません。
そこで plugin は `configure` の中で `grants` を呼び、自分の登録内容を読めます。
設定には plugin 固有の選択だけを書きます。

`grants(ptr, cap)` は `PluginGrants` (`proto/vinbero/v1/cplane_plugin.proto`) を
encode した bytes を guest の buffer に書きます。戻り値は message の長さです。
`cap` が足りなければ何も書かずに必要な長さを返すので、guest は buffer を広げて
呼び直します。buffer が guest memory の外なら -1 を返します。host function の中から
guest の `alloc` を呼び返さない形にしたのは、host function 実行中の再入を許さない
言語 runtime があるためです。中身は capability、family、claim した behavior、
locator、VRF、headend prefix と各 slot です。family 以外の空 list はその軸に
何も渡していないことを表し、family の空 list はデフォルトの family と、grant があれば `ls` を表します。
値は instance の間は変わらず、登録し直すと新しい instance が新しい値を読みます。

native backend は同じ bytes を adapter が decode し、共有 controller に渡します。
WASM と native で plugin が見る値は一致します。

grants は plugin への情報であって、権限ではありません。host は宣言のたびに
登録内容で capability、scope、claim、owner を検査し、grants を参照しません。plugin が
grants を誤読しても宣言が拒否されるだけで、書ける範囲は広がりません。
設定の値が grants と食い違うことを `configure` で検出して失敗させるのは plugin の
判断で、こうすると operator は登録時点で誤りに気付けます。
WASM の guest の `configure` が 0 以外を返すと、登録は `INVALID_ARGUMENT` で拒否され、
error には guest が `configure` の中で最後に出した warning か error の log の行が
有効な UTF-8 の 512 byte 以内で入ります (Go SDK は `Configure` が返した error を log に出します)。
log の rate limit でその行が log に出なかったときも同じで、制御文字、書式文字、行と段落の区切り文字は空白に変わります。
trap したか時間切れになった `configure` は `INTERNAL` で、その error にも同じ行が入ります。
native の controller の error はそのまま入ります。

`grants` を import しない guest はこの関数と無関係に動きます。Go SDK の
`guest.Grants()` を呼ばない guest には import 自体が入りません。import した
guest は、`grants` を提供しない host では import の検査で起動前に拒否されます。

MUP と EVPN の context input envelope には grants を入れていません。envelope が
運ぶのは、host が経路を絞り込む context の割り当て、host が一度に渡す path の
上限 (input policy の `max_paths`。既定 4096、最大 65536)、WASM の instance の call timeout と
operator の payload です。
正の call timeout は envelope にも plugin store にもミリ秒単位で記録します。
1 ミリ秒未満の端数は切り捨て、最小値は 1 ミリ秒です。0 を指定すると host の既定値を使います。
grants は context 登録の plugin も同じ関数で読めるので、envelope には
繰り返し入れません。
ただし context ごとに、MUP の出力の scope (`PluginInputContext.mup_output`) も入れます。context が
委譲する MUP の route type と、`endpoint_prefixes` と `teid_prefixes` で、MUP の uplink を制限し、
grants には含まれない値です。host は grants かこの scope の外の entry を 1 つでも含む composition を
全体で拒否するので、MUP の composition の controller はそうした entry を除き、最初に除いたときに
log に出して (1 つの revision で 8 個を超える分は数だけ)、残りを適用します。envelope がこの field を入れると `max_buffer_bytes` を超えるときは、
host は call timeout より先にこの field を外し、guest は ST2 の委譲、endpoint、TEID の検査を host に任せます。

MUP の controller は `prune_mup_on_refusal` を指定して、差し替えとは別に撤去を求めます。
受け入れ済みの composition と新しい composition がともにこの指定を持ち、headend と MUP uplink
だけを含む場合、host は quota や所有権の検査で差し替えを拒否しても、宣言から消えた session を
撤去します。残す session には前の値を使い、revision 全体の適用を再試行します。古い host は
この指定を無視します。経路の広告や EVPN には適用しません。

context の grant の `route_targets` は、binding の RT と[同じ形](srv6_bgp.md#rd-と-rt-の書き方)で
書きます。host は、経路の extended communities 属性にある 8 byte の値と比べます。IPv6 address を
管理者にする route target (RFC 5701) は別の属性で運ばれ、どの経路にも一致しません。範囲に
収まらない番号と同じく、登録時に拒否します。

SDK の `routes.View` は、制限を指定しないと envelope の `max_paths` に合わせて保持する
path の数と byte 数 (1 path あたり 2 KiB、最小 8 MiB) を決めます。`resolve.Engine` の
評価の work は `max_paths` ではなく、host が WASM の instance の envelope に入れて送る
call timeout に従います。host は運ぶ path の数によらず、その timeout で呼び出しを止めるからです。
timeout 1 秒あたり 2^18 単位で、既定の 2 秒なら 2^19 単位です。それより多くを要する評価は、
止められる代わりに入力が不完全だと報告し、`call_timeout_ms` を上げると上限も同じ割合で 2^31 - 1 単位まで上がります。
native の controller は 1 単位にかかる時間がずっと短いので call timeout を受け取らず、1 path
あたり 256 単位、最小 2^20 のままで、結果に写す supporting path も数えません。call timeout だけで
envelope が `max_buffer_bytes` を超えるときは host がそれを入れず、その guest も同じです。MUP と
EVPN の controller はこの既定を使うので、policy の `max_paths` を上げると guest が保持できる経路も
増えます。
WASM の memory 上限 (`settings.cplane_plugins.limits.max_memory_pages`) と、plugin が持てる
量の quota (`settings.cplane_plugins.quotas.max_headend_entries` など) は別の設定です。
4096 を超える session を持つ MUP の controller には quota も上げます。1 回の宣言 (1 つの
transaction) に入れられる entry の数は、その宣言が数えられる quota に合わせます。headend の
宣言は headend の quota、広告と local SID はそれぞれの quota、composition は headend と広告の
quota の合計です。下限は 4096、上限は 131072 で、無制限の quota でも 1 回の宣言はこの上限までです。
公開値の宣言には、さらに topic ごとに 65536 件という上限があります。
local SID の宣言には、plugin が持っている SID の数までも入れられます。quota を下げた後も、
持っている集合を宣言し直せるようにするためです。
宣言の大きさは、wire の byte 数ではなく、復号したときに host が確保する量で数えます (message
ごとの構造体、文字列、repeated field の配列)。空の entry は wire では 2 byte でも復号すると
100 byte を超えるからです。上限は、以前の wire の byte 数での上限 (許される entry 1 件あたり
512 byte、16 MiB を下回らない) の 2 倍に、entry 1 件あたり 6144 byte を足した大きさです。host が
受け付ける entry は、protobuf の encoder が書いた形なら、1 つだけで chunk に入れても、wire の byte 数の
2 倍と 6144 byte の和を超えないので (10 個の segment を持つ headend は 514 byte で約 1.2 KiB、wire の
1 byte あたりで最も大きい部類の、32 個の large community と 1 byte の sub-sub-TLV 16 個を持つ経路は
269 byte で約 4.6 KiB)、以前の上限に収まった宣言は今も収まります。これを超えるのは、encoder が書かない形
(host が読まない未知の field、2 回以上書いた field、いくつもの record に分けた packed の値) と、headend の
無い group が小さな数を source に挙げるとき (host が渡す source は大きな数だけです) だけです。既定の
quota では 56 MiB、composition は 80 MiB です。host は chunk を復号する前にこの大きさと
transaction の有無を調べ、超える chunk は復号せずに拒否します。
envelope の `max_paths` を送らない古い host と、その field を知らない古い SDK で作った guest では
既定の 4096 path のままなので、それを超える経路を持つには host と guest の両方をこの版にします。
envelope の call timeout がないとき、つまり古い host や、それを知らない SDK で作った guest では、
work は 1 path あたり 256 単位、最小 2^20 のままで、写す supporting path も数えません。
memory 上限が path の数に足りないと、guest は入力の不足を報告する代わりに memory を使い切って
trap し、再起動を繰り返した後に止まります。`max_paths` と memory 上限は合わせて決めます。

## 登録時の検証

module は allowlist で検証します。

- import は `vinbero` と `wasi_snapshot_preview1` からのみ。関数名と signature を検証。
  host が定義しない関数を import する module は、その関数を使う前に拒否します。
- WASI は Go runtime 用に時計、乱数、期限内の sleep を提供します。host の環境変数、
  引数、filesystem mount、socket は渡しません。stdin は EOF、stdout は破棄します。
  `max_memory_pages` は guest の linear memory を制限しますが、WASI の `poll_oneoff` が host で確保するメモリは対象外で、`random_get` は call timeout を過ぎても処理を終えるまで戻りません。
  stderr は各 export 呼び出しの先頭 4 KiB だけを保持し、trap や timeout などの WASM 実行失敗時の error に添付します。
  通常の plugin の診断には既存の rate limit がある `vinbero.log` を使います。
- memory は guest が定義して export する 1 つだけ。imported memory は拒否。
- 必須 export が signature まで一致すること。
- ABI version が一致すること。
- `_start` の自動実行は無効化し、reactor initializer だけを host が明示的
  に呼びます。

capability と scope の食い違いも登録時に弾きます。食い違いとは、scope を
一部だけ宣言しながら、granted した capability が書き先を決めるのに要る対象を
欠いた組のことです。locator だけ並べて `headend` を granted した登録がそれで、
plugin が動いて宣言し、その宣言が全部拒否されるという形で失敗します。壊れた
plugin のように見えるので、operator の手元で断ります。scope を丸ごと宣言
しない登録は食い違いではありません。空の scope は共有 table への書き込みを許しません。
`publish` があれば自分の名前の下に値を公開できます。

購読する family と input policy の grant に `ipv4_unicast` を書いた登録も拒否します。
受け付けると、plugin は届かない経路を待ち続けます。購読に書いた場合は snapshot も
毎回失敗します。
検査は claim の取得と plugin の build より前に行うので、拒否された upgrade は稼働中の
版、claim、広告、store のどれも変えません。
購読する family は demux も登録時に検査します。grant を検査するのはここだけです。

登録を拒否した RPC の code は、誰が何を直せばよいかで分かれます。

| code | 拒否の理由 |
|---|---|
| `INVALID_ARGUMENT` | 登録の内容の誤り。名前、family、module、plugin が受け付けない config、input policy (route target の無い grant、未知の family、範囲外の値など)、委譲に要る capability や scope の不足が当たる。内容か、それが前提とする daemon の設定を直さない限り通らない。 |
| `FAILED_PRECONDITION` | 要求したものを別の登録が持っている。behavior、slot、locator、委譲の衝突と、登録されている、または unrestored の plugin の input policy の変更が当たる。持っている側を `unregister` すれば、この理由では拒否されなくなる。起動時に plugin store の directory を作れなかったときも、plugin のすべての呼び出しがこれを返す。message は path を示し、使える path で再起動するまで続く ([persistence.md](persistence.md))。 |
| `PERMISSION_DENIED` | native plugin が設定で無効になっている。 |
| `UNIMPLEMENTED` | daemon の BGP が無効になっている。登録以外の control plane plugin の RPC も同じ code を返す。 |
| `INTERNAL` | 上のどれでもない失敗。daemon 側の失敗のほか、module や native controller が panic や call の期限切れなどで初期化や configure を最後まで実行できなかった場合も含む。 |

登録の検査は、要求の内容 (family、input policy、scope) を先に見て、backend を最後に
見て、その後でほかの plugin との衝突を見ます。native を無効にした daemon でも、内容の誤りはその誤りとして返ります。
`PERMISSION_DENIED` になるのは、内容の検査を通った native の登録だけです。

### 保存した登録が今の検査を通らないとき

restore も同じ検査を通します。そのため、保存した後に daemon や設定が変わると、以前は
受け付けた登録が通らなくなることがあります。以前の daemon が `ipv4_unicast` を含めて
保存した manifest、設定から外した opaque family を grant に書いた manifest、build し直した
daemon と identity が違う native の登録がそうです。
その plugin は起動しません。`stats` の unrestored 枠と log に理由が出ます。
behavior の claim、built-in からの委譲、pinned state、manifest は残るので、該当する
経路が built-in に渡ることはありませんが、plugin を戻すまで更新もされません。

委譲は、input policy 全体を解釈できなくても保ちます。host は、どの経路を委譲したかを
決める項目だけを読み、今の設定に無い family など、委譲に関わらない誤りを無視します。
route target、prefix、peer の list に読めない値が 1 つでもあれば、その list では経路を
絞り込みません。grant が無い場合や、grant に family が書かれていない場合は、委譲できる
どの family の grant でもあり得たとみなします。
このとき、委譲していなかった経路まで委譲とみなすことがありますが、対象は context の
bridge domain、または VRF と MUP の経路種別に当たる経路に限ります。
委譲とみなした経路と同じ NLRI の別の path も、VPN 以外の family の規則どおり built-in から
外れます。
委譲を保っている plugin は、restore の失敗時に warning で log に出します。
manifest そのものを読めないとき (JSON の構文の誤りや、型の合わない値がある場合) は委譲の
内容も分からないので、保てません。

戻し方は、誤りの場所で違います。設定から外した opaque family が原因なら、設定に戻して
daemon を再起動すれば、保存した登録のまま restore されます。`ipv4_unicast` が原因のときは
次のようにします。

- 購読の family だけに書いていた場合は、`--family ipv4_unicast` を外して同じ名前で
  登録し直します。それが唯一の `--family` だった場合は、代わりに必要な family を
  指定します。`--family` を省くとデフォルトの family と、grant があれば `ls` を購読します。
- input policy の grant に書いていた場合は、先に `unregister` します。残っている
  input policy と違う policy での登録は拒否するためです。`unregister` は plugin の
  転送状態と広告を撤去し、claim と委譲を解放します。grant を直して登録し直すまで、
  委譲していた経路は built-in が自身の規則で適用します。claim していた behavior の
  経路は `unregister` の中では built-in に渡しませんが、その後は保証しません。経路の
  更新のほか、別の plugin の `unregister` や RIB replay でも渡ります。
  購読の family にも書いていた場合は、登録し直すときにそちらも外します。
  input policy のほかの誤りも同じ手順で直します。

native の登録は、受け付けた daemon の identity を保存します。identity は、Go の version、
`go.mod`、`go.sum`、control-plane SDK (`sdk/go/cplane`) と native adapter (`pkg/cplane/native`)
の Go の source (test を除く) の hash で、`identity.go` がそれを挙げます。このどれかを変えて build した daemon や、別の Go の version で build した daemon は、
保存したすべての native plugin の restore を拒否し、log と `stats` は理由を
`native implementation identity changed` と示します (build が保存した実装の version も無くした
ときは `native implementation ... unavailable` です)。WASM の plugin には影響しません。
plugin は、登録したときと同じ flag で、同じ名前で登録し直します。たとえば
`vinbero plugin cplane register --name <plugin> --native <implementation ID> ...` です。その登録は
動いている daemon の identity を保存します。

戻さないと決めた plugin は `unregister` か `forget` で除きます。どちらも store から
削除できた後に claim と委譲を解放し、委譲していた経路を built-in に渡します。daemon を
再起動しても予約は戻りません。
ただし、委譲していた経路と同じ NLRI に claim していた behavior の path も残っていると、
Refresh はその NLRI の path をまとめて渡さず、claim の解放では渡し直しません。その経路は
次の更新、RIB replay、または別の plugin の `unregister` などによる次の Refresh まで
built-in に届きません。
`forget` は map の状態を残すので、転送状態の inventory を持つ plugin では拒否します。

## claim と built-in state の関係

claim は demux が経路を配る先を決める述語なので、claim が立つ前に届いた
経路は built-in applier が処理してしまいます。built-in は service SID を
behavior を読まずに解釈するため、plugin 用の codepoint を持つ経路も普通の
service SID として自分の owner で install します。plugin が同じ prefix に
書こうとすると owner が衝突して弾かれます。

そこで claim の取得と解放を、経路の流れと突き合わせます。

- 起動時は、store にある plugin の behavior を demux の start より前に予約
  します。start は rib の replay を伴うので、予約が後だと必ずこの窓に入り
  ます。restore に失敗した plugin の claim は保持します。Register 自身は
  失敗時に claim を巻き戻しますが、これは operator の登録に対して正しい
  挙動で、restore は事情が違います。予約は「実装するものが無い codepoint の
  経路を built-in に渡さない」ために取ったものなので、巻き戻しをそのままに
  すると誤った意味での install に戻ります。
- claim 取得後の retract は、plugin が build されて subscribe まで済んでから
  行います。retract は元に戻せない副作用なので、admission で弾かれた module の
  ために既存の経路を built-in から消してしまうと、実装するものが無いまま
  取り残されます。
- unregister では owner の状態の flush が成功してから claim を解放します
  (lifecycle の節)。解放は取得と対称ではありません。取得時は rib を遡って
  built-in から withdraw しますが、解放時に、解放した codepoint を持つ path を
  built-in へ流し直すことはしません。解放後の advertise や、同じ転送 prefix の別 path の
  更新・withdraw で再評価された経路は built-in に配られ、通常の service SID として
  扱われます。claim を持つ path が VRF から締め出していた同じ prefix の別の path は、
  path の変化を待たず、解放の時点で built-in に渡します。unregister、forget、behavior を
  外す upgrade (登録が引き継いだ後) のどれでも同じです。claim はこの受け渡しより先に
  外れます。upgrade では subscribe の時点、unregister では直前です。解放した codepoint を
  持つ path が、その間に自身か同じ prefix の別 path の変化で再評価されると、解放後に
  再評価された経路と同じくその時点で built-in に配られ、解放の時点でも配られたままにします。
  unregister では flush が先なので、claim が防いでいた owner 衝突 -- plugin の
  書き込みと built-in の install が同じ prefix を奪い合い、誤った意味の entry が
  traffic を運び続けること -- は起きません。upgrade は owner の状態を先に flush しません。ただし flush が保証するのは衝突が
  無いことまでです。built-in は自身の ECMP / steering / encap 規則で適用し、plugin が
  headend で宣言していたかもしれない mode や segment list や source は再現され
  ません。unregister 後の churn で入る entry は旧 plugin のものと転送の形が違い
  得るという運用上の条件は残ります。rib に残っている経路は次に churn したときに
  built-in へ渡ります。
- 取得・解放・restore 失敗の扱いは 1 つの不変条件の面です。claim の寿命は
  plugin の状態の寿命に合わせます。状態が map にある間はその codepoint の
  経路を built-in に渡さず (restore 失敗で claim を保持するのはこのため)、
  状態が消えた後は普通の経路に戻します (unregister が flush の後に解放する
  のはこのため)。この対応が破れる場合と operator の対処は、節末の表に
  まとめます。
- restore に失敗した plugin の claim は解放しません。解放すると built-in が
  実装できない codepoint の経路を service SID として install してしまいます。
  黙って誤った転送をするより、operator が直すまで転送されない方がましです。
  claim を保持したことは warning に出します。restore に失敗した plugin は
  `vinbero plugin cplane stats` に別枠で出します。動いていないのに daemon は
  その state と claim を持ち続けるので、running な plugin だけを見せると
  「単に居ない」ようにしか見えません。drain 中の local SID があれば同じ枠に
  並べ、それぞれが自分で終わる最も早い時刻を添えます (`held` の drain と、
  この起動後に一度動いた plugin の drain には時刻がなく、plugin が動くか
  unregister されるまで残ります)。起動時にも同じ一覧を Info で 1 行出します。
  戻ってこないと判断したら `vinbero plugin cplane forget` で claim、委譲、store の
  登録を落とせます。local SID や転送 state の inventory が残る plugin の forget は
  拒否するので、その場合は unregister を使います。forget は map に残った state には
  触れません。それが何のためのものかを daemon は知らないためです。
  RPC は、plugin が動いているか、そうした inventory を持つ間は `FAILED_PRECONDITION`、
  unrestored の plugin でない名前には `NOT_FOUND`、store が plugin の名前として受け付けない
  名前 (store の directory に手で置いた manifest) には `INVALID_ARGUMENT`、store からの
  削除など daemon 側が失敗したときは `INTERNAL` を返します。

- claim を取った時点で、rib の中にその behavior を持つ経路があれば、
  built-in applier に withdraw として配り直します。claim は本来これから
  届く経路の行き先しか決めませんが、先に届いた経路は既に built-in が
  service SID として自分の owner で install しており、plugin が同じ prefix
  に書こうとしても owner が衝突して弾かれます。残るのは誤った意味の entry で、
  それがトラフィックを運びます。withdraw は applier が普段から扱う経路なので、
  それぞれが何をどう保持しているかを demux 側が知る必要はありません。claim は
  plugin を build する前に取るので、最初の宣言時には prefix が空いています。
  この配り直しは withdrawal ledger には記録しません。記録すると後から来る
  本物の withdraw を処理済みと誤判定します。

## 広告の所有権

lease は plugin どうしの所有権を調停します。その下にもう 1 つの仕組みがあり、gobgp
session は 1 つの NLRI につき local path を 1 本しか持たないので、経路を
出した producer を記録します。plugin ごとに別の producer 名を与えるので、
lease と producer は失敗の仕方が違います。lease 衝突は何も送る前に拒否され、
producer 衝突は誤って lease を手放したときに他の plugin の経路を守ります。

session は auto-advertise の exporter や operator の RPC とも共有なので、
vinbero 自身の originator にも producer 名を与えています。exporter は
`vinbero:export`、operator の RPC は `vinbero:operator` です。片方が routing
table に従って出す経路で、もう片方は operator が明示的に頼んだ経路なので、
同じ名前にすると後から出した方が黙って上書きし、上書きされた側は広告中の
つもりのまま残ります。plugin の producer 名は owner tag なので、`vinbero:`
前置と衝突しません。

producer 名を持つ view は、名前を載せられる surface だけを提供します。
session を embed すると EVPN と MUP と SR Policy の interface も満たして
しまい、それらの method は producer を運ばないので無名で書きます。compiler
は黙って通すので、embed しない形にしています。

session 側で producer を記録し、withdraw は自分が出した経路にしか効かない
ようにしています。これが無いと、後から届いた withdraw が別の producer の
生きた経路を消し、消された側は広告し続けているつもりのままになります。

重複した advertise も拒否します。1 NLRI に 1 path しか無いので、上書きは
先に出した producer の path の記録を捨てることになり、後から出した側が withdraw
すると経路自体が消えるのに、先に出した側は広告中のつもりで戻しません。
先に出した方が保持し、拒否された側には理由を返します。

### VRF の auto-advertise を plugin の SID で出す

plugin が `advertise` で出す経路は、plugin が宣言した prefix です。VRF の kernel
table に出入りする経路 (CNI が足す pod の /32 など) を plugin の behavior で出す
ときは、plugin に経路を数えさせず、VRF binding の `endpoint_behavior` に plugin が
claim する codepoint を書きます。auto-advertise の exporter が、VRF の table の経路を
plugin の SID と codepoint で広報します ([srv6_bgp.md](srv6_bgp.md#広報と取り消し))。
producer は exporter (`vinbero:export`) のままで、plugin に `advertise` の capability は
要りません。経路は plugin の quota にも数えません。

exporter が使う SID は、次をすべて満たすものです。

- binding の codepoint を claim している plugin が確保した local SID である
- `decap_vrf` が binding の VRF である
- argument を持たない (`argument_len` が 0)。argument 付きの SID は、headend が
  argument を埋めてから使う形なので、そのまま service SID にはしません
- global scope の IPv6 unicast address である。locator から link-local、loopback、
  multicast の SID ができても、peer はそこへ送れず、経路の encoder が拒否するので使いません
- data plane への install が済んでいる。再起動の直後で plugin がまだ宣言し直して
  いない SID ([local SID と daemon 再起動](#local-sid-と-daemon-再起動)) は使いません
- SID の dispatch 先の endpoint slot に、plugin の XDP program が入っている

該当する SID がちょうど 1 つのときだけ広報します。0 個でも 2 個以上でも広報せず、
広報済みの経路は取り消します。条件の一部しか満たさない SID は数えないので、
program をまだ入れていない slot の SID がもう 1 つあっても、条件を満たす 1 つで
広報します。built-in の End.DT4 / End.DT6 に切り替えることは
ありません。plugin の SID の install、撤去、claim の変更のたびに exporter が
見直すので、binding と plugin の登録の順序は問いません。SID の撤去と endpoint slot の
program の削除では、dispatch や program を消す前に経路を取り消し、取り消しに失敗
すれば撤去を中止します。

plugin の側は、local SID を `decap_vrf` 付きで確保し、同じ codepoint の経路を
受け取って headend に書くだけです。`sdk/examples/cplane-custom-behavior` は、
`capabilities` を `headend` と `local_sid`、config を
`{"routing":{"decap_vrf":"tenant-a","headend_vrf":"tenant-a"}}` にするとこの形で
動きます。受信した経路は 1 本ずつ追跡し、event の batch ごとに、その時点の経路の
集合を headend の VRF に宣言し直します。host は前回の集合との差分だけを map に
書くので ([headend の差分適用](#headend-の差分適用))、/32 が 1 本増減しても、ほかの
entry は書き換わりません。

## 経路の配送

gobgp の watch は daemon ごとに 1 回しか開けません。Subscribe ごとに
current=true の WatchEvent が開き、2 回目は loc-rib を後から attach した
consumer へ replay してしまいます。そこで daemon が唯一の subscription を
持ち、consumer は demux (`pkg/bgp/demux`) に登録します。

組み込み consumer の配送履歴は `builtinDeliveryState` が保持し、live 更新、
withdraw、claim 巻き戻し、RIB 走査結果から順序付きの配送 action を返します。
`builtinView` は既存の lock 内で状態遷移と callback 呼び出しを直列化します。
配送履歴は callback へ渡す判断の記録であり、kernel への反映成功を示しません。
VPN は family / prefix、他 family は NLRI を集約キーとして同じ遷移処理を使います。
group のどの path も claim されていない間、event は自分の path だけを決めるので、
その費用は prefix の path 数に比例して増えません（多数の VRF にある 1 つの prefix は RD ごとに 1 つの path として届きます）。
ほかの path の claim は、claim か delegation が変わった後の group の次の event、Refresh、
claim された path を見つけた RIB 再走査で読み直します。
delegation の matcher が設定されている間は、毎回の event で読み直します（control-plane plugin manager は input policy 付きで登録された plugin ごとに 1 つ設定します）。
matcher は VRF の import route target のように demux から見えない設定に依存しうるためです。

demux が引き受ける規則は 2 つです。

- local-origin path を live stream と snapshot replay の両方で落とします。
  plugin が広告を始めると自ノードの経路が post-policy stream に還流し、
  consumer が self-pointing な状態を作ってしまうためです。
- consumer が宣言した family だけを配ります。宣言できるのは受信経路が consumer に
  届く family だけです。`ipv4_unicast` は peer と negotiate できますが経路はどの
  consumer にも届かないので、宣言した登録を拒否します。

配送は plugin ごとの worker goroutine で行います。demux の handler は BGP
watch goroutine で走り、そこは block してはいけない契約です。call budget
いっぱい使う plugin が 1 つあると built-in applier を含む全 consumer が
止まるので、handler は queue に積んで返ります。queue が溢れた分は drop
して数えます。`Manager.DroppedEvents` で確認できます。queue が受け付けなかった LOCAL_SID の通知は数えません。host が次の配送の前に送り直します。

drop は plugin の view に穴を空けます。desired set を宣言する consumer に
とってこれは遅延より悪く、次の宣言が見えていない状態を prune します。
そこで drop は snapshot debt として記録し、rib から view を作り直します。
replay は plugin ごとに 1 本だけ走らせます。2 本が 1 つの queue に押し込む
と順序が無く、古い copy が新しい copy の後に届いて plugin が古い値を持ち
続けます。drop している plugin は定義上遅いので、drop ごとに replay を
起動すると積み上がりもします。実行中に来た要求は debt を立て直し、完了後に
返します。
snapshot の配送は drop せず block します。replay は BGP watch goroutine
ではないので block してよく、一部を落とすと目的そのものを損ねるためです。
登録時の replay も含めて、replay は専用の goroutine で走らせます。遅い plugin
への replay は rib の分だけ queue の空きを待ちますが、その間、登録の lock は
持ちません。unregister、forget、ほかの登録、daemon の停止はこの lock を取るので、
どれも replay を待ちません。Register は rib を積み終えるのを待たずに戻ります。
`Manager.WaitIdle` と `Manager.WaitRestored` はその replay も待ちます。
snapshot も live と同じ queue を通し、replay の間に届いた live event は
worker が保留して、snapshot と end of replay を積み終えてから流します。
rib を走査している間に同じ NLRI の update が queue に割り込めないので、
snapshot の中の copy を、それを追い越した update より後に見ることは
ありません。保留が queue の深さを超えた分は drop して snapshot debt を
立て直すので、追い越しではなく再修復に倒れます。これは配送順序の保証で、
snapshot 自体が rib のある一瞬を写した atomic な cut だという保証では
ありません。走査は family ごとに rib を読むだけなので、走査中に変わった
分は snapshot に混ざり得ますが、その変化の event は保留されて snapshot の
後に届くので、plugin の view はそこで揃います。保留の解放時にも queue に
収まらなかった分は drop されて snapshot debt に戻るため、この一致は
過負荷が続く間は次の replay へ先送りされます。追い越しはしませんが、
恒常的に溢れている plugin の view は遅れ続けます。
保留は path ごとに最新の 1 件だけを持ちます。保留にある event が path を plugin に見せるもの (input
policy があればいずれかの context に一致する広告) なら、同じ path の event が届くと古い方を捨てて新しい方の
位置に置くので、plugin は各 path の最新の状態を、最新の event が届いた順に受け取り、最新の event に
置き換わった途中の状態は受け取りません。保留にある取り下げや、policy がどの context にも一致させない経路は
その位置に残り、新しい event は別の 1 件を使います。最新の event をほかの path の event の後ろに移すと、
その間 path を見せることになり、届いた順なら超えない `max_paths` を超えることがあるからです。長い replay
の間に属性が何度も変わる path も保留の 256 件のうち 1 件しか使わず、溢れるのは変わる path がそれより多い
ときだけです。取り下げと広告を繰り返す path は、取り下げのたびにもう 1 件を使います。保留が溢れた replay は
公開せず、次の replay はすぐには始めずに 100 ms 待ちます。そのように終わる replay が続く間は待ち時間を
倍にし、5 秒で止めます。

replay の先頭には start of replay の event を置きます。replay は何が在る
かを述べる手段であって、何が無くなったかは述べられません。plugin が聞いて
いない間に withdraw された経路は replay に現れないので、view を持ち越すと
その経路を宣言し続け、以後どの event でも消えません。start of replay を
受けた plugin はその source について知っていることを捨て、続く event から
組み立て直します。これで replay が merge ではなく修復になります。宣言は
end of replay まで待ちます。replay の最中に空集合を宣言すると、その間だけ
転送が落ちるためです。

drop から修復までの流れをまとめます。

```mermaid
sequenceDiagram
    participant D as demux (BGP watch goroutine)
    participant R as replay (snapshot の作り手)
    participant Q as plugin worker queue
    participant G as plugin instance

    D->>Q: live event を積む (block しない)
    Q->>G: 順に配送
    D--xQ: queue が満杯なら drop して snapshot debt を記録
    Note over R: debt を見て replay を plugin ごとに 1 本だけ起動
    R->>Q: 保留開始。以後の live event は pending に貯める
    R->>Q: start of replay
    R->>Q: rib の copy を block しながら積む
    R->>Q: end of replay
    R->>Q: 保留解除。pending を流し、収まらない分は drop して debt に戻す
    Q->>G: start で view を破棄し end まで宣言を保留して再構築
```

### BGP-LS の topology を受け取る

plugin は BGP-LS speaker が広告した topology を読めます ([RFC 9552](https://www.rfc-editor.org/rfc/rfc9552.html)、[RFC 9514](https://www.rfc-editor.org/rfc/rfc9514.html))。
[peer の families](configuration.md#bgppeers) に `ls` を加え、input context の grant に `ls` と受信元の peer を指定します。
peer は address か prefix で指定し、route target と経路の prefix は指定できません。
unnumbered peer には `fe80::2%eth0` のように interface の zone を付けた link-local address を指定します。その interface だけが対象です。
grant がない状態で `--family ls` を指定すると、登録は失敗します。
`--family` を省略した場合も、LS を受け取れるのは grant がある場合だけです。
plugin を登録しても peer との session は変わりません。

host は `input_features` の `FeatureLS` (8192) で対応を示し、`bgp_path` で topology を渡します。
[srpce の例](../../../sdk/examples/cplane-srpce/README.ja.md) は Node と Link の広告を読み、書き込み権限なしで最短経路木を求めます。
SR Policy を宣言するには、`make cplane-srpce` でビルドした `cplane-srpce-policies.wasm` を登録し、JSON で intent を渡して `sr_policy` と対象の color と endpoint prefix を許可します。
host は設定を読む前に書き込み用の import を検査するため、読み取り専用の場合は `cplane-srpce.wasm` を使います。
controller は replay の終了時に全候補を宣言し、その後は設定した tick ごとに変更を確認します。

live の更新でも snapshot でも destination の key は GoBGP が serialize した NLRI 全体です。
Node descriptor の中の sub-TLV も含め、未知の NLRI descriptor を保持する GoBGP を使ってください。
その部分を読み飛ばす古い decoder では、別々の経路が 1 つにまとまったり、key を作れなかったりします。
SDK は受け取った key の全 byte を保ちます。
GoBGP または host が壊れた LS 属性を破棄した場合も、plugin には NLRI が届きます。

### input policy の制限

host は登録時に input policy を検査し、次の範囲を外れた値があれば登録全体を
`INVALID_ARGUMENT` で拒否します。context は plugin に届く経路を決める単位で、route target、
peer、prefix の input grant を 1 つ以上持ちます。

| 項目 | 範囲 |
|---|---|
| context | 64 個まで。名前は一意で 63 byte まで |
| context ごとの input grant | 1 から 64 |
| grant ごとの family | 1 から 8。すべて登録が購読する family |
| grant ごとの route target、peer、prefix | それぞれ 128 件まで |
| `max_paths` | 既定 4096、最大 65536 |
| `max_batch_events` | 0 (既定) か 1。どちらも 1 件ずつ batch にする。2 から 16 でその件数ずつまとめる |
| `stale_seconds` | 0 (5 秒) または 1 から 30。`STRICT` では 0 のみ |

grant に必要な list は family で決まります。RT を使う family (vpnv4、vpnv6、evpn、mup_ipv4、
mup_ipv6、RD を持つ opaque family) には route target が要ります。unicast の family には peer と prefix が要り、route target は指定できません。
`ls` と RD を持たない opaque family には peer が要り、route target と prefix は指定できません。

### source の取り下げ

input policy を持つ plugin では、source を挙げた group を、host は各 source が
その group の context で有効な間だけ残します。source が context C で有効とは、
worker がその path を C で plugin に渡していて、demux が受けたまま worker が
まだ渡していない event がその path を取り下げも C から外しもしていないことです。
replay が始まると渡した記録は空になり、replay が渡し直します。demux が受けた
event の記録は queue に入れる前に書くので、queue が捨てた event も数えます。
この記録は、worker がその event を渡したときに消えます。replay が渡す同じ
path の写しは event より古いことがあるので、写しでは消えません。replay が
始まる前に受けた event の記録は、その replay の公開のときに消えます。

demux が受けた event が path を取り下げるか context から外すと、その path を
その context で挙げている group は消す対象になります。demux の goroutine は
対象を記録するだけで、map には書きません。対象の group を消すのは、その event
を運んだ配送が plugin から戻ったときです。戻り方は問いません。queue が event
を捨てたときは、別の goroutine がすぐに消します。配送が遅れていても、demux が
event を受けてから T_stale (既定 5 秒、入力の喪失と T_stale の節) たてば消します。配送が trap したときは、instance を
再起動する前に消します。plugin がその配送の中で同じ key の group を有効な
source で宣言し直していれば、その group は消しません。消すのに失敗した group
は対象のまま残り、まだ適用していない宣言として数えます。失敗した削除は 1 秒
から 15 秒まで間隔を倍にしながら再試行し、次の event の前にも再試行します。

有効でない source を挙げた宣言は、適用せず、残さず、replay の中でもその key を
宣言したことになりません。commit は成功します。source を有効でなくした event
はこの後 plugin に届くので、plugin はそれを受け取ってから宣言し直せます。
まだ適用していない宣言は、適用時に host がもう一度同じ検査をします。
headend の無い group (key の削除) と source を挙げない group は検査しません。

replay を公開するときは、その replay が group の context で渡さなかった source
を挙げる group を消します。plugin が宣言の完了を述べたかどうかは関係しません。
demux が受けていない変化で source が取り下げられた group も、この検査で
消えます。

登録の更新で group を引き継ぐときは、前の instance の worker が止まった時点で
消す対象をすべて消してから引き継ぎます。消せない group が残ると引き継がず、
owner の出力を全部消します。registry が新しい instance に切り替わるときに、
前の instance が path ごとに持つ記録 (渡した context と、受けたまま渡して
いない event) を新しい instance に移します。新しい instance はこの記録だけを
もとに判断します。前の instance が group を検査した
後に、その source を context から外した event があれば、引き継いだ時点でその
group を消します。

前の instance の replay が途中か、失敗したままで公開されていないときも、group を
引き継ぎます。この間は、渡した記録に path が無くても取り下げられたとは限りません。
そこで、instance が替わらないときと同じく、記録に無いことを理由には group を
消さず、新しい instance の replay を公開するときに消します。公開までに消すのは、
demux が受けた event が source を context から外した group と、入力の喪失や trap の
影響を受けた group です。

この間に、registry の切り替えから group を引き継ぐまでに新しい instance が受けた
event と入力の喪失は、引き継いだときに instance が替わらないときと同じ扱いで
効きます。event は、届け終えたか落としたときに group を消します。落とした event
より新しい event をすでに受けていれば、その落とした event では消しません。
喪失は、REMOVE ならすぐに、KEEP なら T_stale で消します。引き継がずに終わった
instance は、これらの記録を捨てます。

前の instance は、切り替えの前に取り出した event を切り替えの後に渡し終えたり、
replay を始めたりすることがあります。これが新しい instance の記録より前か後かは、
sequence からは決められません（replay の間、live event は後回しにされます）。
そこで新しい instance は記録をそのままにし、自分の replay を始めるまでは、path
の最新の event を落とせば、渡した値と同じでも入力の喪失として扱います。それまで
に同じ値として落とした event も喪失にします。この扱いが続くのは、前の instance
が止まり、新しい instance が自分の replay を始めるまでの間です。この間は、
instance が替わらないときより多く消すことがあります。

2 つの path が同じ source handle になったときは、その handle を有効と扱わず、
それを挙げる group を消し、error を 1 回 log に出します。記録する path が
`max_paths` の 4 倍に 512 (queue と hold が保つ live の event の数) を足した数を
超えたときは入力を失ったものとして扱い、次の replay が始まるまで有効な source は
ありません。どの group も挙げず、plugin に渡しておらず、処理中の event も無い path
は、どの context にも入れない event (どの grant にも合わない経路) では記録せず、
その event を queue にも入れません。そのため、queue があふれてもこのような event で
入力を失うことはありません。ただし、replay の開始が queue にある間と公開前の replay の間は、
このような event もほかの event と同じく記録して queue に入れます。記録する path が上限を
超えている間と、host が encode できた path の context を input policy が求められないときは、
記録せずに queue に入れます (後者では worker が入力を失敗させます)。composition の headend、source を挙げ
ない group、local SID、広告は、この節の対象外です。

### 入力の喪失と T_stale

input policy を持つ plugin では、入力の失い方と `on_input_loss` の指定によって
host の扱いが変わります。

queue があふれて live event を捨てたときは、`on_input_loss` の指定に応じて
処理が分かれます。replay の保留を解くときに queue に収まらずに捨てた event も
同じ扱いです。

- `KEEP` (既定): 捨てた event が触れた path だけを調べます。その path について
  plugin に最後に渡した `PluginRoute` の内容 (NLRI、nexthop、community、
  large community、extended community、local preference、MED、AS path、MUP や
  EVPN 情報を含む全 field) と違うときに、その path を挙げる group が影響を受けます。
  影響を受けた group は、event を捨てた時点から最大 T_stale の間は最後の状態で
  転送し、その後に host が消します。replay を公開するまでは、plugin が宣言しても
  group は変わりません。そこでこの間は、replay が始まる前に渡した内容と比べます。
  event を捨てると、その replay は公開できません。内容が同じなら、その値を渡した後に
  適用した group は影響を受けません。それより前に適用したままの group は古い内容を
  表しているおそれがあるため、影響を受けたものとして扱います。
- `REMOVE`: `KEEP` と同じく捨てた event が触れた path だけを調べ、影響を受けた
  group を host がすぐに消します。
- `STRICT`: 1 件でも入力を失うと、すべての group と source を挙げない出力を
  すぐに消します。`stale_seconds` に 0 より大きい値を指定すると登録を拒否します。

`KEEP` と `REMOVE` では、同じ path の新しい event を受けた後で古い event を捨てても、
それを理由に group を消しません。内容の比較では、replay の写しだけが持つ path の
`best` を除きます。
同じ内容の event を捨てた後で、worker が queue に残っていた古い event を渡し、
その内容が違っていれば、捨てた時点でその path を失ったものとして扱います。
再登録の後で前の instance が遅れて event を渡したときの扱いは、
[source の取り下げ](#source-の取り下げ) で説明しています。

失った path は、その path について受けた最新の live event か、event を捨てた後に
始まった replay の写しを plugin に渡すまで無効です。その間、その path を挙げた
宣言は適用しません。それより前に始まった replay の写しは、捨てた event より古い
ことがあるためです。

取り下げた状態は残しません。取り下げや context からの除外のように、source を
group の context から外す event を捨てたときは、どれを選んでも host がその
group をすぐに消します (source の取り下げの節)。`KEEP` で残るのは、source が
context に残ったまま属性などが変わった group だけです。

plugin が現在の内容を受け取った後にその key の宣言を適用すると、影響は終わり
ます。`REMOVE` で消えた group は、その宣言で戻ります。影響を受けていない group
は、捨てた event を理由に消えることはありません。

event を捨てる前に確かめた宣言の group は、後から記録に入っても、捨てた時点から
影響を受けたものとして扱います。宣言を確かめた後で event を捨て、plugin が追い
ついてから group を適用した場合や、登録の引き継ぎで新しい instance が group を
受け継いだ場合です。host は path ごとに、最後に入力を失ったときの番号と最初に
失った時刻を残し、引き継ぎではそれを新しい instance に渡します。trap も同じように
記録します。前の instance が消す対象にした group は、引き継ぐ前に消します。

source を挙げない出力 (composition、source を挙げない group、daemon 再起動から
復元した group、service entry、広告、local SID) は host が消し、消し終えるまで
cleanup を保留にして公開を止めます。ただし `KEEP` では、
[再起動で復元した出力](#daemon-の再起動と復元した-group) と
[再登録の後で宣言を待つ出力](#動いている-plugin-の再登録) を、それぞれの期限まで
残します。広告は撤回します。`KEEP` と `REMOVE` では、source を挙げる group の
headend を残します。削除が失敗しても、消すはずだった group は記録から外し、
後の全量 apply で書き戻しません。
MUP の uplink を消せなくても EVPN の FDB entry と BD peer は消します。FDB entry を
消せないときに残すのは、その entry が指す BD peer だけです。service entry を消せなくても
headend は消します。ほかのものは消したうえで、失敗を返します。ほかの flush (登録の解除、
scope の縮小) も同じです。composition は、挙げなくなった uplink と EVPN の entry を別々に
消し、uplink を書けないときも EVPN の entry は書きます。ただし EVPN の entry を挙げる
composition は、prune が成功した後にしかそれを書きません。また、古い BD peer を消すと、
それを指す MAC も消えます。composition が別の peer へ移す MAC も含みます。そのため、
挙げなくなった uplink か FDB entry を消せないときは、挙げなくなった FDB entry だけを消し、
古い BD peer は再試行まで残します。古い BD peer を消せないときはそこで止まります。それより
前に消した古い peer と、それらか消せなかった peer を指していた MAC は消えたままで、新しい
peer と移す MAC は prune が成功するまで書きません。
この削除は、worker の timer に加えて sweeper も 1 秒から 15 秒まで間隔を倍に
しながら再試行します。

instance が trap したときは、transaction を捨てます。`KEEP` と `REMOVE` では、
source を挙げない出力を消し、source を挙げる group は残して再起動の replay で
宣言し直させます。`KEEP` では、再起動と再登録で残した出力に同じ例外が適用されます。
ただし、trap した配送に source を取り下げる event が含まれていた
ときは、その source を挙げる group を再起動の前に消します (source の取り下げの節)。
replay が届く前の group は trap の時点から影響を受けたものとして扱います。replay が
失敗し続けても、`KEEP` なら T_stale で、`REMOVE` ならすぐに消えます。source を
挙げない出力の削除が一時的に失敗しても、instance は再起動し、公開の前に削除を
再試行します。再起動回数が上限を超えて plugin が停止するときは、厳格な喪失として
すべての出力を消し、停止の原因になった失敗を入力障害として記録します。
`STRICT` では、最初の trap ですべての group を消します。
撤去に失敗すると、host は plugin を停止し、すべての出力の撤去を再試行します。
どの設定でも、復旧できる trap なら登録に属する map の宣言と SR Policy を残し、公開した値を stale にします。

登録の更新では、`KEEP`、`REMOVE`、`STRICT` のいずれも、新しい instance が前の
instance の出力を引き継ぐか、新しい instance が宣言し終えるまで host が前の出力を
残します ([動いている plugin の再登録](#動いている-plugin-の再登録))。判定の時点で、
前の instance に、回復していない入力の喪失、trap、終わっていない削除のどれかが
あれば、新しい instance は前の出力を消します。
ただし、復旧できる trap だけなら、各 map と SR Policy は新しい宣言を受け入れるか引継ぎの期限が来るまで残します。
出力を group ごと引き継いだときは、判定の後で前の instance に届いた drop や trap や
未実行の配送を、その時点で稼働している世代の厳格な入力喪失として扱い、出力を
全部消します。
ただし、喪失を扱い始めた時点で、前の instance が置き換えられてから owner の
状態を全部消す flush (登録の解除など) が成功しているか、新しい宣言まで出力を残した
だけであれば、どの出力が残るかは新しい instance の replay の宣言で決まるので、この
喪失はどの世代にも及びません。
flush より前に扱い始めた喪失は、flush の後に稼働している世代にも及ぶことがあります。

host が正しい入力を示せない障害では、すべての group を厳格に扱い、これまでどおり
owner の出力を全部消します。対象は、不正な入力、path の識別子が無い event、
`max_paths` の超過、plugin の `INPUT_INCOMPLETE`、記録する path の上限の超過です。
source を挙げる group を残す削除の途中でこの障害が起きたときも、local SID は
すべての group を消した後に解放します。
host が decode できても encode し直せない NLRI (各 field の後ろに余分な octet がある MUP
の経路など) の path は、decode した値から host が求めた識別子を保ちます。この path は
どの context にも入らず、その path を渡されていた plugin には withdraw が届きます。
encode に失敗し、識別子も求められない event は障害にしません。plugin はその path を
名指しできないので、host は live でも replay でもその event を飛ばし、warning を log に
出し (最初の 1 回と 1,000 回ごと)、`Manager.StatsFor` が返す plugin の stats の
`UnnamedRoutes` に数えます。この数は API では返しません。このような live の event は
queue に入れないので、捨てられることも queue を埋めることもありません。

入力は、障害の後の replay を plugin がすべて受け取り、その replay を公開した時点で
戻ります。live の event では戻りません。記録する path の上限の超過では、入力の喪失と
同じく削除を終えた後にすぐ replay します。そのほかの障害では、原因が続いているかも
しれないので、待ちを置いて replay します (peer が古い経路を取り下げる前に新しい経路
を広告して、`max_paths` を一時的に超えた場合などは、待ちの後の replay で戻ります)。
待ちは最初の障害の後が 1 秒で、replay がまた失敗するたびに倍にし、5 分を上限に
します。障害は replay 1 回につき 1 回と数えます。失敗した入力の後続の batch がまた
失敗しても数えません。入力を戻した replay の公開から 1 分以内の障害は続きとして
数えます。1 分を過ぎた障害と、入力を戻した replay の後に入力の喪失や trap があった
ときの障害は、1 秒から数え直します。すでに入力の喪失や trap による replay を待っている
ときは、障害がその replay を取り消したり遅らせたりすることはなく、
障害の後に入力を失ったときもすぐ replay します。

上限を超えたままの plugin は、5 分ごとに 1 回 replay を受けます。待ちは replay の
終わりからではなく失敗した batch から数えるので、残りの経路に待ちより長くかかる replay では、
終わるとすぐに次の replay が始まります。replay 1 回では、
host が rib からその plugin の family の経路を読んで event にし (10,000 経路なら
10,000 個)、input policy で照合し、`max_paths` 個までの path を plugin に渡します。
上限を超える path を含む batch は plugin に渡さずに失敗させます。出力の削除は
失敗した入力につき 1 回です。また失敗する後続の batch と、次の replay までの live の event
では削除をやり直さず、replay がまた失敗したときにもう 1 回削除します。失敗した削除は
成功するまでやり直します。replay を待つ間は `delivery_idle` が false です。

この replay を求める command はありません。登録中は input policy を変えられないので、
`max_paths` を上げるにはいったん登録を解除します。次の登録の replay で入力が戻ります。

host は原因を障害ごとに 1 回 warning として log に出します。同じ原因で replay が
また失敗しても出しません。replay で入力が戻ると info を 1 回出します。plugin の
stats の入力障害 (`input_fault`) には、原因の後に次の replay までの時間と、続けて
起きた障害の数を示します。reason の無い `INPUT_INCOMPLETE` の入力障害は
`the plugin reported its input incomplete` です。1 つの status に `INPUT_INCOMPLETE` の result が
いくつあっても、入力障害は 1 回で、原因は最初の result の reason (512 byte で切る) です。
host は status を復号する前に、result を渡した event の数に 1 を足した数までに切ります (足した 1 つは、SDK の resolver が work の予算を使い切ったときに各 event の result の後に加える `INPUT_INCOMPLETE` のような、batch 全体の result の分です)。最初の `INPUT_INCOMPLETE` は、この数を超えた位置にあっても残します。`QUARANTINE` の
result はその数を数え (`quarantined`)、batch ごとに 1 行にまとめ、同じ reason が続く間は
1 分に 1 回だけ出します。削除を終えた後に replay を始めると入力障害は消え、その replay がまた
失敗すると戻ります。削除を終える前に始めた replay は公開できないので、削除を終えた後に
もう一度 replay します。すでに replay を求めていなければ、この replay は、また失敗した
replay の後と同じだけ待ちます (入力を戻した replay の後に入力の喪失や trap があったときは
1 秒から数えます)。時々失敗する削除のたびに replay することはありません。
削除が終わらないまま待ちが過ぎたときは、出力を削除した後に replay することを入力障害に
示します。rib の読み出しに失敗した replay は、
障害の待ちとは別に、読み出しが成功するまで 100 ms から倍にして 5 秒を上限に繰り返します。
host が plugin を止めた (dead) ときは replay しません。入力障害は止めた原因のまま変わりません。

T_stale は input policy の `stale_seconds` で決まります。0 は 5 秒で、指定できる
のは 1 から 30 秒です (`STRICT` では 0 のみ)。配送を待つ猶予と、影響を受けた group
を残す上限の両方に使います。登録は、T_stale が `settings.sid_hold_time_sec` で
守れる長さを超えると拒否します。許すのは max(5 秒, hold − 25 秒) までで、拒否の
message は設定の名前と許す値を示します。

この上限の根拠は次のとおりです。古い entry は、経路の更新を失った後も T_stale
の間は相手 node の SID へ転送します。相手がその SID を消して address を再利用
すると、traffic は別の function に届きます。hold は消した SID の address の再利用
を hold の間だけ止めるので、伝搬にかかる 25 秒と T_stale が hold に収まれば安全
です。hold が 0 (既定) のときは何も守れませんが、配送を待つ 5 秒の猶予は以前から
あるので、5 秒までは許します。古い転送を避けたい operator は `REMOVE` または
`STRICT` を選びます。この検査は、自 node の設定を domain 全体で同じものとみなし、
node が再起動しても保留を続けるものとみなしています。再起動を越えて保留を続けるには、
その node で `settings.pin_maps` が要ります ([configuration.md](configuration.md#settingssid_hold_time_sec))。

T_stale は、daemon の再起動の後、復元した出力が plugin の宣言を待つ長さでもあります。
この期限は `KEEP` と `REMOVE` で max(5 秒, T_stale) です
([daemon の再起動と復元した group](#daemon-の再起動と復元した-group))。登録が前の instance から
残した出力も、同じ長さだけ待ちます
([動いている plugin の再登録](#動いている-plugin-の再登録))。T_stale を長く
すると、前回の run が残した headend の entry、local SID、EVPN の entry が消えるまでの
時間が延びます。代わりに、古い行が map に残る時間も長くなります。上の検査が数えるのは、daemon が動いて
いる間に失った更新からです。daemon が止まっていた時間と、起動してから graceful
restart の同期が決まるまでの時間 (`settings.graceful_restart.restart_time_sec`) は
数えていませんが、復元した出力はその間も転送しえます。再起動もまたいで
`settings.sid_hold_time_sec` に守らせたい operator は、最も長い停止時間と、同期が
決まるまでの時間と、25 秒と、T_stale (5 秒より短ければ 5 秒) を足した長さにします。

keyed group を持つ owner には、宣言が無くても sweeper が 30 秒ごとに全量 apply
をして、reconciler の外で変わった entry を直します。apply が失敗したときは、次の
30 秒を待ちます。入力の喪失や replay の最中のように group を map に書けない間に
期限が来たときは、期限を残したまま 30 秒ごとに確かめ、書けるようになった後の
最初の機会に apply します。replay が group を宣言しなくても、この apply は止まり
ません。

## ローカルのサービスを観測する

plugin は、サービス用の link が down になったら anycast のアドレスを撤回できます。
`--observe link:svc0` で link の観測を、`--advertise-prefix 2001:db8:10::1/128` でそのアドレスの広告を許可します。
登録方法と結果の確認手順は [anycast の例](../../../sdk/examples/cplane-anycast/README.ja.md) を参照してください。

`--observe` を繰り返すと、1 つの plugin で host の状態とほかの plugin の公開値を同時に観測できます。
いずれの grant にも観測に対応した guest が必要です。buffer は host の状態だけなら 1,024 byte 以上、公開値も読む場合は 4,608 byte 以上にします。
host は通知を受け取ると、どの key を読み直すかを決めます。
plugin は topic ごとに表を持ち、key に対応する 1 件を更新または削除します。

| grant | key | 値があるときの内容 |
|---|---|---|
| `link:svc[0-9]` | `svc3` などの interface 名 | `PluginLinkState` に Linux の稼働状態と ifindex が入る。down でも値がある |
| `route:blue:192.0.2.0/24` | `blue:192.0.2.0/24` | `PluginKernelRoute` に、prefix が完全一致する unicast 経路のうち metric が最小の経路の gateway、protocol 番号、metric が入る。main table には `global` を指定する |
| `peer:2001:db8::2` | neighbor のアドレス | `PluginPeerState` に `established` などの session の状態が入る |
| `plugin:edge` | `edge` が公開した key のバイト列 | その key に対応する値のバイト列。ローカルのサービスとは独立して変化する |

interface 名はそのまま指定するか、数字 1 桁ごとに `[0-9]` を使います。
prefix と neighbor のアドレスは正規形で書きます。
範囲の定まらない wildcard やアドレスを指定しない peer の grant では key 数に上限を設けられません。
host は登録時に `link`、`route`、`peer` で許可する key を合計します。
同じ topic 内の重複は除き、まだ存在しない key も数えます。
[`max_observed_keys`](configuration.md#settingscplane_plugins) の既定値は 1 登録あたり 1,024 件で、これより少ない値に設定できます。

daemon は通知に対応する key を 100 ms に 1 回まで読み直し、その key を観測するすべての plugin で結果を共有します。
Linux は経路の通知を出さずに経路を削除したり、next hop を再び使えるようにしたりすることがあります。
link、IPv4 アドレス、next hop object のいずれかが変わると、daemon が観測中の経路をすべて調べ、変更が落ち着いてからもう一度調べます。
daemon は key を順に読み、guest の batch に収まる範囲で変化をまとめて渡します。
次に読み取るまでに元に戻った変化は届かないことがあります。
読み直す peer が 8 件以下なら、daemon はアドレスごとに GoBGP に問い合わせます。IPv4 アドレスが見つからないときは IPv4 射影アドレスでも調べます。
9 件以上なら、1 秒に 1 回まで peer の一覧を取得します。それまでの変化は次の読み取りでまとめて確認します。

kernel は宛先だけで経路を検索し、dead 状態の next hop を飛ばします。特定の IPv4 TOS や IPv6 送信元 prefix に限って使う経路は対象外です。
`net.ipv4.nexthop_compat_mode=0` のとき、Linux は next hop object を使う経路の情報に gateway を含めません。IPv6 でも gateway の欄は空になります。
観測中の prefix より長い prefix が検索に一致すると、検索結果だけでは経路の有無を判定できません。
例えば、観測中の `192.0.2.0/24` があっても、`192.0.2.0` の検索では `192.0.2.0/25` が返ることがあります。
default 経路でも、同じ prefix に `throw` 経路があると unicast 経路が検索結果に出ないことがあります。
このときはネットワークに到達できないというエラーが返ったり、別の table の経路が返ったりするので、どちらの場合も経路がないとは判断できません。
このように判定できなかった prefix は、daemon が table ごとに 1 秒に 1 回まで dump を取ってまとめて調べます。
対象は unicast 経路だけです。
dump を待っている間は、その prefix の通知が新たに届いたときだけ検索し直します。

新しい instance で key がないことを理由に撤回するときは、許可された topic ごとに `END_OF_REPLAY` を待ちます。
host は BGP と host の各 topic の最初の replay が終わるまで宣言を預かります。宣言を公開してから `self` の配信とほかの plugin の公開値の購読を始めます。
前の出力を保持する期限は変わりません。
worker は BGP の batch の合間に観測値を取り出し、同じ key には最後の変化だけを残します。
link、route、peer の replay 中に値が変わっても、worker は snapshot を最後まで送り、`END_OF_REPLAY` の後で key ごとに最新の変化を渡します。
netlink の再接続時は kernel から link と経路を読み直します。
観測の key は GROUPS の source handle には使えません。

広告には `advertise` capability も必要です。
複数の IPv6 prefix を許可するときは `--advertise-prefix` を繰り返します。
許可は指定した prefix に限り、より長い prefix の広告や SID の確保には及びません。
登録済みの locator や別の plugin に個別に許可した prefix と重なると、daemon は登録を拒否します。
復元に失敗した plugin が保持する grant も照合の対象です。
新しく locator を登録するときも既存の grant と照合します。
登録済みの locator の prefix を広告中でも、その配下に別の locator を登録できます。元の locator を削除すると、経路の撤回が済むまでその prefix は確保されたままです。
再登録で scope を狭めると、許可を失った経路は撤回されます。
撤回に失敗した場合は、plugin が停止、再起動しても、BGP speaker が撤回を確認するまで daemon はその prefix を確保しておきます。
どちらの grant も `vinbero plugin cplane stats` で確認できます。

## 必要なときに host の状態を読む

controller は更新通知を受け取らずに、tick のたびに counter を読めます。
ABI 1 の任意の import `vinbero.query` は `PluginQuery` を受け取り、`PluginQueryResult` を書き込みます。
結果が `cap` を超えると、出力先には何も書かずに必要な長さを返します。
古い host は登録時に未知の import を拒否します。
既存の guest はそのまま動きます。

- `map` で読むには、自分が MAP で書く表にも `--observe map:<slot type>:<slot>/<name>` が必要です。
  この grant だけなら event は届かず、観測用の callback も不要です。
  古い daemon が復元時に登録を拒否できるように、manifest の版を 10 にします。
  各行には key と値がそのまま入ります。per-CPU map では、取り得る CPU 番号の順に padding を除いた値が一つずつ入ります。
- `slot_stats` は、指定した種類と番号の slot が許可されていれば、packet 数と byte 数の合計を返します。
- `sr_policy` には、許可された範囲の color と、許可された prefix に含まれる IPv6 endpoint を渡します。
  転送に使っている candidate の origin、distinguisher、preference が返ります。
  `lists` には、採用した segment list と適用した weight が candidate 内の順に並びます。
  古い guest のために、`segments` にも採用した最初の list を入れます。
  preference の上限は宣言に適用します。

特定の key を調べるには、`keys` に key を連結し、`key_size` に一つの長さを指定します。
見つからない key は結果から省きます。trie では最長一致で検索します。
map を走査するときは両方とも空にします。
返ってきた cursor を同じ要求に付け、cursor が空になるまで繰り返してから次の走査に移ります。
要求の buffer にも cursor の分を空けてください。−1 が返ったら key の列を小分けにして要求します。
1 ページの上限は 4,096 行かつ `max_buffer_bytes` です。
host は 50 ms で読み取りを打ち切り、読めた行と cursor を返します。1 行も読めていなければ再試行を求めます。
この間も guest の呼び出し時間に数えます。

ページごとに値を読む時刻は異なります。
hash map では bucket ごとに進むので、ほかの key が消えても、走査中ずっと存在した key は結果に含まれます。
途中で変わった key は重複したり抜けたりすることがあります。
一つの bucket を読む作業領域が 4 MiB を超える場合、host は先頭から 1 件ずつ読み直します。key を使って重複を除いてください。
この場合と trie の走査では、ページを返す前に次の key を保存します。
未読の key が繰り返し削除されると、走査が先頭に戻ることがあります。map の最大要素数の 8 倍に達すると、cursor は失効し、−4 が返ります。
全件を確認するときは更新が止まってから読みます。

1 回の呼び出しが終わるまで、host は一つの map への参照を保持します。
読み取りだけなら slot を予約せず、差し替えや再起動の後はその slot の map を読みます。
program の登録を解除すると map は読めなくなります。
MAP で書く場合は、互換性のある差し替えでも同じ map を使い、解放するまで互換性のない差し替えと撤去を拒否します。
再起動後は pin から復元した map を使うこともあります。
行が残るのは宣言が有効な間だけで、書き直すと XDP program が更新した counter も消えることがあります。

負の戻り値は、要求の形式が不正か buffer の上限が小さすぎる場合が −1、権限がない場合が −2、再試行できる場合が −3、対象がないか cursor が古い場合が −4 です。
別の map に切り替わったら先頭から読み直します。

## plugin の公開値を読む

`vinbero plugin cplane publications --name edge` で、`edge` が最後に宣言した公開値をまとめて読めます。
たとえば native controller が有効なら、独自の behavior の例を登録して、その plugin が経路の view に持つ path の数を調べられます。

```sh
vinbero plugin cplane register --name edge --native custom-behavior --capability publish
vinbero plugin cplane publications --name edge
vinbero plugin cplane stats --name edge
```

該当する経路がなければ、状態に続いて key と値が 1 組表示されます。

```text
current
"paths" "0"
```

CLI は key と値を引用符で囲み、制御文字などを escape します。
stats の `PUBLICATIONS` 列には件数と quota、`PUBLICATION_STATE` 列には状態が出ます。
外部の collector からは同じ名前を指定して `PluginService.CplanePluginPublications` を呼びます。
1 回の呼び出しで 1 つの snapshot が届きます。
host は key の byte 順に、1 message あたり最大 128 組ずつ送ります。
空の集合でも 1 message 届きます。
同時に読み出せるのは 8 本の stream までです。`resource_exhausted` が返ったら、少し待ってから読み直してください。
応答全体の書き込み期限は 60 秒です。
stream が正常に終了してから結果を使ってください。

| 状態 | 読み手に分かること |
|---|---|
| `absent` | この名前で公開する plugin はありません。登録を解除するか `publish` を外すと、公開値はすべて消えます。 |
| `pending` | まだ有効な宣言がありません。daemon の再起動直後や、input policy がある plugin が入力を失い、host が出力を撤去した後もこの状態です。 |
| `current` | plugin が宣言した集合です。0 件なら、空の集合を明示的に宣言しています。 |
| `stale` | trap の前の宣言が残っているか、登録し直した plugin がまだ宣言していません。 |

trap だけなら、次の宣言まで以前の値が `stale` のまま残ります。
input policy がある plugin を host が停止すると、出力の撤去時に公開値も消えます。
登録し直した場合、前の集合が残るのは最長 5 秒です。
group ごとに入力の喪失を扱い、`stale_seconds` が 5 秒を超える場合はその秒数まで残ります。
再度登録しても期限は延びません。
期限が来ると `pending` に戻ります。
graceful restart を含め、daemon の再起動をまたいで残るのは登録だけです。

別の plugin で同じ値を受け取るには、読み手の登録に `--observe plugin:edge` を付けます。
公開元ごとにこの指定を繰り返せます。
読み手には観測への対応と 4608 byte 以上の buffer が必要です。
読み手を先に登録できます。公開元を登録し直しても同じ名前で購読が続きます。
購読開始時と状態が変わるたびに、host はその topic を replay します。
`START_OF_REPLAY` でその topic の表だけを空にし、`END_OF_REPLAY` で組み立て直した表を使います。
`pending` の間は開始の印だけが届き、次の replay がそれを置き換えます。
`absent` では空の表で replay が完了します。
起動時には、読み手を起動する前に、保存したすべての公開元を `pending` にします。
登録に失敗した公開元は `absent` になります。

`plugin:` の各観測には `publication_state` が入ります。
更新では `publication_key` と `value` を byte 列として読み、`removed` が true ならその key を消します。
replay と replay の間に届くのは、購読を許した topic の変更分だけです。
1 つの topic が持てる key は 65,536 件までです。
変更と削除を合わせてこれを超えると、host はその topic だけを replay します。
しばらく変更がなければ、次の変更はすぐに届きます。
読み手ごとに、購読するすべての plugin を合わせて、更新の配信を始めるのは 100 ms に 1 回までです。
その間の変更は key ごとにまとめるため、途中の値は省かれることがあります。
最初の replay と、同じ更新を分けて送るときの続きの page には、この待ち時間はありません。
2 つの plugin が互いに応答し続けると、この頻度で更新が続きます。
合計が必要なら累積値を公開してください。

## plugin が書ける面

`bpf.MapOperations` は 200 以上の method を持つ全能オブジェクトなので plugin には
渡しません。capability ごとに narrow interface を切り、宣言した capability
に対応する host function だけを link します。宣言に無い能力は「呼べない」
のではなく存在しません。

書き込みの基本形は owner ごとの desired-set apply です。plugin は望ましい
集合を丸ごと宣言し、core が差分を計算して適用します。core だけが
差分を持つので、途中で死んだ plugin は同じ集合を宣言し直すだけで収束し、
順序付き編集列のどこまで送ったかを覚える必要がありません。

apply は transaction ではありません。BPF map に複数 entry を atomic に書く
手段が無いため、途中失敗は前の write を残します。冪等なので retry で収束
します。順序は prune を先に回し、貼り替え中の prefix が二重に存在する瞬間
を作りません。ABI の `apply_begin` が開く「transaction」は宣言 chunk を
積むための staging の単位で、commit までは何も適用されないという意味です。
map への適用が atomic だという意味ではありません。

### XDP program の map に書き込む

リポジトリのルートで `make l4lb` を実行すると、[IPv4 の負荷分散の例](../../../sdk/examples/cplane-l4lb/README.ja.md) の controller と XDP program を一緒に登録できます。
controller は BGP で受け取った IPv6 /128 の経路から Maglev の表を作ります。
`headend_v4` の slot 16 にある program は、内側の packet の flow hash でこの表を引き、転送先の MAC address を選びます。

自分の program を使う場合は、先に XDP program を登録します。
controller に `--capability map` と対象の slot を許可し、書き込む map ごとに `--map` を指定します。
たとえば `--headend-v4-slot 16 --map headend_v4:16/maglev` です。
指定できるのは `endpoint`、`headend_v4`、`headend_v6` です。
一つの map に書き込める controller は一つです。
対象になる map の条件は [XDP SDK](plugin-sdk.md) を参照してください。

`Client.ApplyMaps` (kind `MAP`、8) は、名前を挙げた map の中身を入れ替えます。
省略した map の宣言は残ります。
`PluginMapEntry` には許可された map の名前を slot も含めて書き、key と value を渡します。
両方を空にした entry を一つ渡すと、その map で宣言した行をすべて取り下げられます。
key の重複、サイズの誤り、配列の範囲外の index、host 部が 0 でない LPM prefix、権限の不足、quota の超過があると、host は宣言全体を断ります。
`MAP` の `apply_commit` は、quota を超えて宣言を断るときは 2 を、宣言を受け付けて書き込みの再試行を待つときは 4 を返します。

XDP program も同じ行に書き込めます。
たとえば Maglev の各 bucket に MAC address と packet 数を並べ、program が packet を数えます。
host は宣言した値を前回の宣言と byte 単位で比べます。
同じ宣言を繰り返しても、ほかの bucket を変えても、packet 数は残ります。
MAC address を変えると、その行は packet 数も含めて丸ごと書き換わります。
guest を再起動したときや、前回の宣言を引き継いで controller を差し替えたときも同じです。

host は初めて map を管理するときに中身を読みます。
daemon の再起動後や、前回の宣言が残っていないときの引継ぎでも読み直します。
書き込みが途中で失敗した場合も同じです。
[再起動時に保留した key](persistence.md#controller-に割り当てた-xdp-program-の-map) には、保留を解いてから宣言を反映します。
宣言と異なる行は丸ごと書き換え、宣言にない key は program が追加したものも消します。
配列では削除する要素に 0 を書きます。
次に読み直すまでは宣言の差分だけを反映するので、空の宣言を送っても program が追加した行は残ることがあります。
per-CPU map には全 CPU に同じ値を書きます。読み直したときに宣言と比べるのは CPU 0 の値だけです。
配列で宣言にない要素は、どれか一つの CPU でも値が 0 でなければ、全 CPU に 0 を書きます。

backend の map は、それを参照する map より先に指定してください。
host は map が初めて現れた順に entry を追加、更新し、逆順に古い key を削除します。
新旧両方の key が入るだけの空きを確保してください。
更新の途中も program から見えます。
書き込みに失敗すると host は宣言を残し、該当する map を読み直して、1 秒から 1 分まで間隔を倍にしながら再試行します。
`self` には差分が残る key ごとに `map/<grant>/<hex key>`、key を特定できない場合は `map/<grant>` の下に `APPLY` が出ます。

復旧できる trap では宣言が残ります。
controller を差し替えたら、引き継いだ map ごとに引継ぎの期限までに宣言し直してください。
入力を失ったときと登録を解除するときは、dispatch の entry と local SID を撤去してから、宣言した行と保留中の行を消します。
input policy を持つ plugin が trap からの復旧中に停止した場合も、書き込み待ちの行を破棄します。
撤去が途中で失敗すると、次の登録で map を読み出せなくても、host は撤去が済んでいないことを覚えています。
その後の登録では、撤去を終えてから新しい宣言を反映します。
撤去に失敗したら、XDP program を外す前に登録の解除を再試行してください。

### color で transport path を選ぶ

`SR_POLICY` を使うと、VPN 経路の処理を組み込みの applier に任せたまま、transport SID を選べます。
たとえば [color-steer](../../../sdk/examples/cplane-color-steer/README.ja.md) は IPv6 の locator から color 128 の candidate を作ります。
経路の next hop と candidate の endpoint が一致すると、その経路が選択の対象になります。
全 VRF が同じ table を引くため、plugin に渡す color は node 全体で予約します。

`sr_policy` を許可し、`--sr-policy-color` に 0 以外の数値か両端を含む範囲（例 `100-199`）、`--sr-policy-endpoint` に IPv6 prefix を指定します。
どちらも複数指定できます。
preference とその上限の既定値はともに 100 です。
plugin を既定の LOCAL candidate より優先してよい場合に限り、`--sr-policy-max-preference` を 100 より大きくします。
preference を比べる前に、`LLGR_STALE` が付いた BGP の candidate よりも fresh な candidate を優先します。
fresh な candidate 同士で preference が同じなら、plugin よりも LOCAL や BGP を優先します。

apply kind 7 は、この plugin の candidate を一括で置き換えます。
`PluginSrPolicyCandidate` ごとに 0 以外の color、IPv6 の endpoint、1〜9 個の IPv6 SID からなる list を 1 本以上指定します。
endpoint と SID には global scope の unicast address を使います。
使える list の先頭 16 本に `weight` の比で flow を振り分けます (0 は既定値の 1)。
key の重複、使える list のない candidate、scope 外の値、plugin ごとの quota 超過があると、host は宣言全体を拒否します。
空の集合で全件を撤去できます。
trap からの復旧で instance を作り直すときは、最後に受け入れた集合を残して replay します。
同じ名前で登録し直すと、新しい scope に収まる candidate は、新しい登録の宣言を初めて受け入れるか、引継ぎの期限が来るまで残します。
同じ集合を宣言しても map は書き直しません。宣言を拒否した場合、期限は変わりません。
入力の喪失に伴う掃除や登録の解除では candidate を撤去します。
再起動時の保留は[永続化](persistence.md)を参照してください。

host は撤去の失敗を含む未完了の変更を `sr_policy/128/2001:db8:ffff::2` のような key で `self` に通知します。
最初は 1 秒後に再試行し、その後は 60 秒を上限に間隔を倍にします。
選択に負けた candidate も table に入っているため、未完了の通知はありません。

### headend の経路の切り替え

1 つの prefix に 1〜8 本の path を宣言すると、host は次に plugin を呼ぶ前でも path を切り替えられます。
[service chain の例](../../../sdk/examples/cplane-service-chain/README.ja.md) では primary の応答が途絶えた間、backup を経由します。
headend の capability、trigger prefix、VRF の許可は従来と同じです。
segments、組み込みの mode、送信元は path ごとに指定し、親では 3 つとも空にします。
set、group、composition でこの宣言を使える host は `FeatureHeadendPaths` (bit の値は 4096) を通知します。

生きている path がある最初の tier の中で、weight (1〜65535、0 は 1 として扱います) に応じて通信を振り分けます。
tier 0 を tier 1 より優先します。
全 path が停止したときに packet を捨てるには `fail_closed` を有効にします。既定では全 path を使います。
既存の flow への影響は [ECMP の選択方法](ecmp.md) を参照してください。

監視する path では、echo の宛先の IPv6 address を `--probe-dst` で許可し、`probe.dst` に指定します。
probe は最後の SID を除いたデータ経路の segment を順に通ります。別の経路を通すには `probe.transit` に 1〜9 個の segment を指定します。
これで、その経路を通って echo の宛先まで届くかどうかが分かります。
probe のない path は常に生きているものとして扱います。
[prober](configuration.md#prober) が無効でも host は path を設定し、すべて生きているものとして扱い、`self` の該当する family に `UNPROBED` を表示します。

同じ owner の prefix と address family の間で、同じ path の集合を共有します。
宣言の順序は問いませんが、weight、tier、probe、全 path が停止したときの動作も一致する必要があります。
host は新しい group を設定してから headend を切り替え、最後の参照がなくなるまで古い group を残します。

host は commit ごとに 1 回、`max_ecmp_groups` と `max_probe_targets` を確認します。
両方の family、key 付き group、受け付けた composition を合わせて、異なる path 集合と probe 先の数を数えます。
key ごとに、最後に受け付けた宣言を再試行待ちの間も数えます。
設定済みの path を数えるのは、その key について新しい宣言をまだ受け付けていない場合だけです。
差し替えを拒否した場合は、前に受け付けた宣言が引き続き有効です。
graceful restart のためだけに保留している path は除きます。再登録時に残す path は新しい登録の分に数えます。
quota を引き下げた後でも、新たな集合も probe 先も加えない宣言は受け付けます。

たとえば 2 つの key が集合 A を共有し、quota が 1 のとき、両方の key を 1 回の commit で B に変更します。
同じ commit の 3 つ目の key が別の owner と競合しても、最初の 2 つは B に切り替えられます。
一方の書き込みだけが成功した場合、もう一方は再試行が成功するまで A を使います。
host が変更を受け付けた時点で、両方の key を B の利用分として数えます。
VRF の作成、別の owner による key の解放、group の空き待ちの間も同じです。
古い group A は node の枠を使い続けますが、plugin の quota に数えるのは B だけです。
この状態で別の commit で C を追加すると、集合数の上限 1 を超えます。
再試行には commit 時の判定を使います。
宣言がいずれかの上限を超えると、host は拒否の理由を表示します。内容を直して宣言し直してください。

古い group は撤去が終わるまで、node 全体で 1,024 個ある plugin 用の枠を 1 つ使います。
撤去に失敗しても、適用済みの宣言は成功扱いです。worker は撤去だけを間隔を延ばしながら再試行し、
完了まで `pending_declarations` に数えます。明示的に flush または unregister を実行するとすぐに再試行します。

local SID の解放前に、host は両方の family で単独宣言の headend を確認します。
書き込みが途中で止まって残った entry も対象です。
単一の segment list または ECMP group 内の path がその SID を参照していれば、該当する headend を撤去するか差し替えます。
再起動時に保留した宣言や再試行待ちの宣言も確認します。
参照を取り除けない場合は SID を保持し、解放を再試行します。

key 付き group や composition がその SID を使っている場合は、先にその宣言を差し替えるか撤去してください。
host は group や composition の一部だけを削除せず、受理した宣言と適用済みの headend の両方から参照がなくなるまで SID の解放を再試行します。
group が VRF の作成や他の owner による key の解放を待っている間も同じです。

graceful restart では plugin store に保存した path の情報を、pin した group と現在の probe の許可範囲に照らして確認します。
生死の bitmap は再起動で失われるので、残した group の probe を再開します。

### headend の差分適用

headend の宣言は、共有の headend reconciler が owner と family ごとに持つ
「前回 apply に成功した集合」(以下、記録) との差分として適用します。増えた
entry と値が変わった entry を書き、無くなった entry を消し、同じ entry には
触りません。owner map の全走査もしません。宣言は全量のままなので、plugin
から見た結果は全量の apply と同じです。headend v4/v6 の宣言と composition の
headend が対象です。composition の MUP uplink と EVPN の service map は別の
apply で、この記録は使いません。これらの apply は毎回 map から owner の entry
を読みます。宣言どおりの値をすでに持つ MAC の FDB entry は書き直しません。
同じ endpoint の gate をいくつの uplink が共有していても、書き込み時に gate を確保するのは 1 回です。
uplink と peer は毎回書き直します。そのため、owner の知らないところで map の
entry が変わっても、map まで進む次の apply で元に戻ります。

map が満杯で gate または uplink の書き込みが `ENOSPC` か `E2BIG` を返すと、今回の apply ではそこで MUP uplink の書き込みを打ち切ります。
それ以外のエラーなら、gate を書けなかったときはその後ろの uplink を、uplink を書けなかったときはその 1 件だけを飛ばして続けます。
書き込みに失敗した場合は、apply の最後に、owner がどの uplink にも使っていない gate への参照を外します。
既存の uplink の更新に失敗した場合は、その gate を残します。

composition は、宣言 (revision を除く) が前回 apply に成功したものと byte
単位で同じで、そこから導いた値も同じなら、composition としての正規化と検査
(scope など) だけをして、その revision を適用済みにします。同じ集合でも並べ
方が違えば別の宣言として扱います。reconciler には進まないので、所有権と
lease の検査も、map への書き込みも広告もしません。この宣言は 30 秒を過ぎ
ても全量 apply になりません。host が前回の composition を覚えていないとき
(instance の開始の後、入力を失った後、出力の適用が途中で失敗した後) は、
この省略をせずに apply します。その composition の後に ADVERTISE の宣言を
適用したときも省略しません。composition を宣言し直すと経路を ADVERTISE
から取り戻すためです (VRF binding による再導出は
[scope が縛る軸と grant 内の自由](#scope-が縛る軸と-grant-内の自由) にあります)。

次の場合は全量 apply にします。owner map を走査して owner が持つ entry を
求め、宣言に無い entry と、一覧に出ない形の key を prune し、宣言した全
entry を書き直します。成功したら記録を作り直します。

- 記録が無いとき。daemon の起動直後 (pinned map を引き継いだ再起動を含む)
  と、plugin の instance の開始 (登録、upgrade、trap からの再起動、restore)
  の後の最初の宣言です。ただし、graceful restart で pin した headend を残す場合や、
  headend を復元した group として引き継ぐ場合は、map にある entry をそのまま最初の記録にします
  ([daemon の再起動と復元した group](#daemon-の再起動と復元した-group))。
- その family の最後の全量 apply から 30 秒以上たったとき。
- 直前の apply が map を変え始めた後で失敗したとき。

差分でも検査は省きません。宣言の全 entry について scope、prefix の正規化と
重複、VRF、quota (宣言の件数と、宣言しなかった family で持っている件数の
合計) を検査し、全 key の lease を取ります。他 owner が lease を持つ key は、
値が変わっていなくても追加と更新を拒否します。書く key は書く前に BPF の owner
map でも owner を確かめ、1 つでも他 owner なら単独の集合からの撤去だけを適用します。書き
込みと削除そのものも BPF 側で owner を検査します。同じ entry について省く
のは、owner の lookup と書き直しだけです。

composition の headend は、host が plugin ごとに持つ group の記録 (前回
apply に成功した composition の headend) との差分を先に求め、増えた entry、
値が変わった entry、無くなった entry だけを reconciler に渡します。reconciler
はこれを自分の記録への変更として適用します。使うのは、reconciler の記録が
その plugin の前回の composition の apply の後に変わっていないときだけです。
ほかの経路の apply、記録の破棄、記録の外の書き込みや削除、prune のどれかが
あれば、宣言した集合の全体を上と同じ規則で apply します。30 秒を過ぎた
ときなど全量 apply になる条件も上と同じで、そのときも集合の全体を渡します。
この差分では、scope、prefix の正規化と重複、VRF は composition の全 entry に
ついて検査し、quota は記録と変更を合わせた件数で検査します。lease を取り、
BPF の owner map で owner を確かめるのは書く key だけです。書かない key は
記録にある entry で、その lease は書いたときから owner が持っています。全 key
の lease は次の全量 apply で取り直します。

途中で失敗したときの記録は次のとおりです。

- map に触れずに拒否した場合は、記録を残します。
  plugin の次の宣言は、上の条件 (記録の期限切れなど) で全量 apply になる場合を除き、
  これまでどおり差分で適用します。
- map を変え始めた後の失敗では、その apply の family の記録を捨てます。
  追加を拒否して、宣言から外れた key を撤去した場合も同じです。
  どこまで書けたかは map を読み直さないと分からないためです。次の宣言は
  全量 apply になり、map から差分を求め直して収束します。

つまり「前回の集合」は最後に成功した apply の集合で、失敗の後は map が正
です。

全量の書き直しには、host の外で変えられた entry (bpftool での削除や書き
換え、owner tag を偽った外部の書き込み) を直す役目もあります。差分はこれ
を見ないので、そうした変更は次の全量 apply まで、つまり最大で 30 秒と次の
宣言まで残ります。composition では上の省略が起きた宣言は apply しないので、
30 秒を過ぎた後に省略されない宣言が来るまで残ります。同じ宣言を繰り返す
composition では、省略が続く間は直りません。plugin の instance を再起動する
か同じ名前で登録し直せば、その後の最初の宣言で直ります。宣言が無い間に直ら
ないのは全量 apply と同じで、時間で動く照合はありません。記録にある entry
の owner を host の外で書き換えた場合は、差分の apply でその entry を宣言から
外すと owner の不一致で失敗し、記録を捨てて次の全量 apply で収束します。

記録が正しいのは、その owner の entry を変える書き込みがすべて reconciler
を通る間です。reconciler を通る記録の外の変更 (同じ owner の増分の書き込み
と削除、owner の prune) は記録を捨てます。scope の縮小での prune は map から
読んだ部分集合を適用するので、記録を捨てて全量 apply にします。operator の
RPC と built-in の applier は他 owner の entry を BPF の owner 検査で書けない
ので、plugin の記録をずらしません。

input policy を持たない plugin では、delivery queue があふれたときの
snapshot での回復は plugin の入力を作り直すもので、記録とは独立です。replay
の後の宣言も全量の集合で、ほかの宣言と同じ規則で apply します。記録が新し
ければ差分になり、聞き逃した間に変わった分だけを書きます。replay を理由に
全量 apply にはしません。queue があふれるのは plugin が追いつけないときで、
全量 apply でさらに遅れが増えるためです。input policy を持つ plugin では、
入力を失った原因と [`on_input_loss`](#入力の喪失と-t_stale) の指定で、host が残す
entry と記録が決まります。厳格な掃除では、replay の前に owner の出力をすべて消します。

記録を持たない `headend.ApplySet` と `cplane.ApplyHeadendSet` は、常に全量
apply です。

headend では書き込みの前に key ごとに所有権を確かめます。desired
set は owner ごとに差分を取るので、2 owner が同じ key を宣言すると互いに
自分の集合としては一貫した view を持ったまま 1 つの map entry を奪い合い
ます。BPF map については per-entry owner map が最終的な enforcement で、
lease は早期に、相手の名前を添えて落とすための前線です。

owner と lease が扱うのは同じ key の奪い合いだけです。他人の key に触れずに
それより強い key を作る形は別の問題で、scope の章で扱います。

### group 単位の宣言

input policy を持つ plugin は、headend を group 単位でも宣言できます
(`PLUGIN_APPLY_KIND_GROUPS`)。group は plugin が key を付けた headend の集合で、
key は prefix など plugin が選ぶ UTF-8 の文字列です。IP、VPN、opaque の family の
経路の key は byte 列 (VPN の family では RD から始まる) なので、RD と prefix や
16 進の文字列にしてから使います。1 つの transaction で名前を
挙げるのは変わった group だけで、各 group について中身の全体
(`PluginGroupReplace`) を書きます。host はその group が前に持っていた entry
との差分だけを reconciler に渡し、名前の無い group には触りません。headend が
空の group は消えます。空の key は composition の headend の group なので使え
ません。NUL で始まる key は host が使うので拒否します。1 つの transaction で同じ
key を 2 回書くと拒否します。UTF-8 でない文字列を含む group は chunk ごと復号
できず、宣言の全体が失敗するので、SDK は送る前にその group を拒否します。

group には input context と source を書きます。entry は composition の entry と
同じく、その context について capability、scope、encode、VRF を検査します。
source は group を作るのに使った path の source handle です。source handle は
host が path の identity (family、destination、peer、path id) から導く値で、
input policy を持つ plugin への経路の event に載ります。同じ path なら更新、
取り下げ、replay、instance をまたいで同じ値です。host は source を group の
記録に残し、source が group の context で有効な間だけ group を残します
(「source の取り下げ」の節)。

entry は plugin ごとに 1 つの group にしか属しません。composition の headend の
group も含めて、宣言の後の状態で検査します。1 つの宣言で 2 つの group を
置き換えるときは、entry を一方から他方へ移せます。ほかの group が持つ entry
を名指しした group は拒否します。

host は、まだ適用していない group の宣言を key ごとに 1 つ持ちます。同じ key
の新しい宣言は古いものを置き換えます。plugin が公開されていれば commit の
ときに適用し、公開前と replay の間は公開のときに適用します。[path の quota](#headend-の経路の切り替え) を満たした後、
ほかの検査や reconciler が拒否した group (他 owner の key、entry 数の上限など) は残して
次の event の前に再試行し、同じ宣言のほかの group は適用します。entry を互いに
渡し合う group (2 つの group の入れ替えなど) は一緒に適用します。replay で宣言
されなかった group の削除が、拒否された group と一緒になったときは、ほかの group が
求める entry だけを残してその group を縮め、それ以外の entry を消します。削除は
済んでいないものとして再試行します。縮めた group の source と記録の時点は元のままなので、
source が取り下げられれば普段どおり消えます。宣言した group は、宣言の一部だけを
適用することはしません。拒否された group に entry を渡す group は、そのまま残します。
map を変え始めた後に失敗した apply の後は、縮めません。縮める apply が全量 apply に
なり、失敗した apply が書いた entry を消して、再試行がまた書くためです。1 回の apply の
group がまとめて拒否されて分けて適用し直すときは、先に reconciler の記録を最新に
します。記録の期限が切れていたか捨てていたときは、全量 apply を 1 回します。これで
group ごとに reconciler が確かめるのは、plugin の全集合ではなくその group の entry になります。
この全量 apply が失敗したときや、分けて適用する間に記録の期限が切れたときは、残りの
group を全量で適用することがあります。

map を変え始めた後に apply が失敗したときは、その apply が消そうとした entry を
map で 1 件ずつ確かめ、owner の entry として残っていないものを group の記録から
外します。記録に残すと、全量 apply がその entry を書き戻し、別の owner がその key を
取った後は以後の apply がすべて拒否されるためです。確かめるのは消そうとした entry
だけなので、手間は owner の entry 数によりません。owner を読めなかったときは、
記録を次に適用する前に、その address family の分をもう一度確かめます。
消せなかった entry は記録に残し、
削除を再試行します。次に apply が成功するか plugin の entry を取り除くまでは、分けて
適用する前の全量 apply をしません。失敗した apply が、適用できなかった group の
ために書いた entry をこの全量 apply が消し、すぐ後のその group の apply がまた書く
ためです。その間に適用する group が無いときや、どの apply も map に書かずに終わった
ときは、記録どおりの全量 apply をして、どの group の記録にも無い entry を消します。
ただし、map を変え始めた後に失敗したのが composition の apply で、その composition を
再試行のために持っている間はしません。その再試行が成功すれば全量 apply になり、
失敗すれば消した entry をまた書くためです。この全量 apply が失敗したときは、
14 秒の間は試し直さず、その後に保留中の group を再試行するとき (event の batch の
前、GROUPS の commit の後、replay の公開のとき、worker の 15 秒の timer のとき) に
試し直します。それまでは失敗を group の失敗として表示します。composition の適用で
全量 apply が成功したときにもこの表示は消えます。掃除が失敗しても replay は閉じます。
これで、source が取り下げられた group や replay で宣言されなかった group の
書きかけの entry が消えます。失敗した composition を新しい宣言が置き換えたときは、
その宣言が検査で拒否されても掃除します。

まだ適用していない宣言の合計は、GROUPS の transaction 1 つと同じ entry 数と byte 数まで
です。key は 512 byte まで、source は group あたり 1,024 個までです。

分けて適用する group は、plugin が今持つ entry に足す数の少ない組から順に適用します
(復元した group から引き継ぐ entry は数に入れません)。削除する group と entry の減る
group が先に entry を空け、その後で増える group を entry 数の quota と照らします。quota いっぱいの
plugin の group を replay ですべて入れ替えるときも、入る分の新しい group は適用されます。
古い entry が残るうちにすべての追加を拒否し、再試行まで何も残らない、ということはありません。
ある組が拒否されて古い group を縮めた結果、空きが増えたときは、
それより前に quota で拒否された組を同じ処理の中でもう一度試します。

host が受け取った宣言の commit は、適用できずに残した group があっても成功を
返し、残した group は plugin の出力の状態 (output failure) に名前が出ます。
plugin は同じ宣言を送り直しません。commit が失敗するのは host が何も受け取ら
なかったときです。まだ適用していない宣言が上限を超えたとき (拒否として返し
ます)、put が失敗したとき、開いている transaction が上限に達して begin を
断ったとき、host 自身が失敗したときがこれに当たります。このとき host は
plugin の入力を replay し直し、その replay で plugin が宣言したものを、受け
取れなかった宣言の代わりにします。replay は失敗の 1 秒後に始め、続けて受け
取れないたびに待ちを倍にします。失敗を直した replay の宣言を受け取ってから 1 分
以内の失敗は続きとして数え、1 分を過ぎた失敗は新しく数え始めます。1 分は
その replay から測り、後のほかの replay では測り直しません。受け取れなかった理由は出力の状態に出し、replay の宣言を
すべて受け取ってその replay を公開するまで残します。replay を始めた時点では
消しません。5 回続けて replay しても受け取れなければ replay をやめ、error を
1 回 log に出し、出力の状態にも replay をやめたことを出します。その後に別の理由 (入力の
喪失、instance の再起動、登録) で行った replay の宣言を受け取れば、replay を
やめた状態は終わります。plugin が自分で transaction を abort したときは replay しません。

1 つの group だけで transaction の entry 数か byte 数の上限を超えるときは、
host はその group の headend を復号せずに読み飛ばします。source は普段どおり
commit のときに確かめ、無効な source を挙げた group は無視します。検査のために
残す context と source handle は、合わせて transaction の byte 数の上限までです。
source が有効なときや source が無いときは、出力の状態に key、entry 数または
byte 数と上限を表示し、ほかの group は普段どおり
適用します。同じ key の保留中の宣言は破棄し、前に適用した entry は残します。
replay ではその key を宣言済みとして扱います。この失敗で入力を replay し直すことは
ありません。上限に収まる宣言で置き換えるか、次の replay が始まると表示が消えます。
この記録の件数は transaction ごと、plugin ごとに別に制限します。transaction の
byte 数の上限 1 KiB につき 1 件とし、少なくとも 1 件、多くても transaction の
entry 数の上限までとします。残りの group は合わせて上限に収めてください。

replay は plugin の状態を全部言い直すものです。plugin は replay の間に、残し
たい group をすべて宣言します。経路が届くたびに宣言しても、replay の終わりに
まとめて宣言してもかまいません。そのうえで、replay が始まってから残したい
group をすべて宣言したことを、GROUPS の transaction で 1 回述べます
(`groups_complete`、SDK では `CompleteGroups`)。host はその transaction を
受け取り、replay が始まってから GROUPS の transaction を 1 つも断っていなけ
れば、replay が始まってから宣言されなかった group を消します。replay の間に
述べたときは公開のときに、公開の後に述べたときはその commit のときに消します。
最初の replay、入力を失った後の replay、instance の開始の後の replay のどれも
同じです。この削除が失敗したときは、宣言された group を残したまま削除だけを
再試行します。

plugin が完了を述べるまでは、replay で宣言しなかったという理由だけで group が
消えることはありません。空でない key の group を持つ plugin が replay の公開時に
まだ完了を述べていないと、host は error を 1 回 log に出します。述べていない状態は
plugin の stats の出力の状態で確認できます (CLI または RPC)。metric はありません。

完了を述べていない間も、host は経路の変化に応じた宣言を適用します。入力を失った
ときは [`on_input_loss` の指定](#入力の喪失と-t_stale) に従います。replay の公開時には、
その replay が group の context で plugin に渡さなかった source を 1 つでも挙げている
group を消します ([source の取り下げ](#source-の取り下げ))。
plugin が完了を述べるか、登録の更新で instance が替わるか、登録を解除
すると、述べていない状態は終わります。host が plugin を止めた (dead) ときは、
出力を消し終えた時点で、宣言を断られた状態の表示とともに終わります (lifecycle
の節)。replay を 5 回続けて受け取れずに replay をやめた状態は、述べていない状態
とは別のものです。宣言を断られた状態の一つで、後の replay の宣言をすべて受け
取ると終わります。

登録の更新で前の instance の出力をそのまま引き継ぐときは group の記録も引き
継ぐので、新しい instance が述べた時点で、その replay で宣言されなかった group
が消えます。前の instance が述べていない状態や宣言を断られた状態でも、replay
の途中でも、まだ適用していない group や適用に失敗した group があっても引き
継ぎます。断られた宣言の表示も引き継ぎ、新しい instance の replay の宣言を
すべて受け取ってその replay を公開するまで残します。replay をやめた状態は
引き継ぎません。次の直しは、新しい instance の登録の replay が担うためです。
適用していない宣言は捨て、新しい instance の replay が宣言し直します。
適用が途中で失敗した group では、map に書き込めた entry が group の記録と
食い違うことがあります。新しい instance が述べた時点で消えるのは記録にある
group だけなので、引き継ぎの時点で host が owner の headend を記録どおりに
揃えます。どの group の記録にも無い entry は消し、記録と値の違う entry は
記録の値に戻します。entry を消すときに owner map の削除だけが失敗すると、
entry の無い key が owner map に owner のものとして残るので、これも消します。
揃えられなければ記録は引き継がず、登録の内容を変えたときと同じく、新しい
instance が宣言するまで出力を残します
([動いている plugin の再登録](#動いている-plugin-の再登録))。
入力を失ったときは、掃除の後も残る group の記録を host が保ちます。
登録の解除などで owner の出力を消すときは、まだ適用していない宣言も捨てます。
flush が成功すると、述べていない状態と宣言を断られた状態の表示も消えます。
flush が失敗したときは、表示を残します。

### data plane 境界と aux

plugin の local SID の aux (`aux_raw`) は plugin が並べた bytes で、`sid_aux_entry`
という union に載ります。この union は SID の action で判別され、built-in behavior は
自分の variant として読みます。End.DT4 は先頭 4 byte を VRF ifindex として読み、
End.B6 は segment list 全体を読みます。plugin の data plane half は任意の built-in
slot へ tail call できるので、そのまま渡すと built-in が plugin の bytes を自分の
layout として解釈し、scope の VRF grant を破って任意の VRF へ decap できます。

そこで built-in の aux 参照を分けます。built-in 用の lookup は、処理中の SID の
action が plugin slot 域 (endpoint なら 32 以上) なら aux を NULL にします。plugin の
handoff で built-in に入ったときは aux を読みません。plugin が自分の program で
自分の aux を読む経路はそのままなので、plugin の aux は plugin だけが解釈します。

aux を NULL にすると built-in End.DT4/DT6/DT46 は VRF ifindex を失うので、その VRF を
host が別に渡します。plugin が制御する aux を再び信頼するのではなく、host が書き
全 program から read-only な (`BPF_F_RDONLY_PROG`) 専用の grant map
`plugin_endt_vrf_map` を用意し、そこから VRF を引きます。key は dispatch entry の
aux index で、両路 (SRH 有りと reduced-encap) で `tailcall_ctx` から取れます。control
plane は decap_vrf を持つ plugin の local SID に必ず非ゼロの aux index を確保し、VRF 名を
kernel の L3 device ifindex に解決して `{ifindex}` を grant map へ書き、SID の解放で
消します。grant が無ければ built-in decap は ingress table へ暗黙に fallback せず明示的に
drop します。暗黙 fallback は ingress table に偶然一致する経路があると意図しない routing
domain へ転送しうる曖昧な挙動なので、fail-closed にします。plugin ELF は kernel が
`BPF_F_RDONLY_PROG` で書き込みを構造的に拒むので、`checkROWrites` の best-effort より
強く grant を偽造できません。decap_vrf は plugin の scope の VRF 集合に含まれること
(advertise と同じ集合) を host が確かめます。

すでにある SID の decap VRF を変える再宣言 (別の VRF に変える、外す、新しく付ける) は、
plugin store が有効なとき (`settings.cplane_plugins.enabled`、既定) は handover になります。
名前は新しい generation の新しい address を得て、その address を plugin に知らせます。古い SID は
entry と古い VRF の grant と、それを指す経路を持ったまま drain します。古い SID は、plugin の
どの経路も 30 秒の間それを指さず、change hook がそれ抜きで動いた後か、10 分たった後に消えます。
10 分たったときは、まだそれを指す経路を先に withdraw します。locator、argument の長さ、CSID flavor のいずれかを変える
再宣言も同じように handover にします。動いている address の entry の VRF は変わらないので、古い VRF の
経路の withdraw を相手がまだ処理していない間に届く、古い VRF 宛ての packet は、古い VRF へ
decap されます。input policy を持つ動いている plugin を登録し直したときも、scope の中の local
SID と、それを指す経路を残すので、同じく handover になります。新しい instance が期限
(5 秒か T_stale の長いほう) までに宣言しない SID は消します。host が前の instance のものを何も残さないときは、登録の時点で
どの SID も消します ([動いている plugin の再登録](#動いている-plugin-の再登録))。drain 中の SID は、
その locator、slot、VRF を scope が許可しなくなるとすぐに消えます。そのため SID を移すときは、
先に scope に新しい VRF か locator を加え、drain が終わってから (変えてから長くて 10 分後)
古いものを外します。handover では新しい SID と drain 中の SID の両方が `max_local_sids` に数えられるので、
SID の quota に達している plugin は、1 つ空けるまで SID を移せません。VRF か locator を 2 つ許可する scope からは、それらの既定値が決まらないので、
宣言のほかの部分にどちらを使うかを plugin に指定する必要があります。

store が無効なときは、再起動をまたいで drain を保つものが無いので、decap VRF を変える再宣言は
宣言の全体を拒否し、その SID はそのまま残します。同じ名前の SID は address が変わらないので、古い
VRF の経路の withdraw を相手がまだ処理していない間に届く、古い VRF 宛ての packet を、新しい
VRF へ decap してしまうからです。別の VRF へ移すときは、新しい名前で SID を宣言し (新しい
address になります)、経路が移ってから古い名前を外します。拒否した宣言は、plugin の経路の
withdraw よりも前に断るので、plugin が広告している経路もそのままです。input policy を持つ
plugin を登録し直したときに host が残した SID は、拒否の対象ではありません。新しい instance が
それを別の decap VRF で最初に宣言したとき、host はそれを指す経路を withdraw し、その SID を消して、
別の address を割り当てます。

この handover と拒否は、同じ名前で持っている SID だけが対象です。SID を外すと (scope の縮小、
unregister、宣言から名前を外す)、その address は locator に返ります。locator の割り当ての
位置は戻らないので、次の割り当てがすぐにその address を取ることはありません。ただし、割り当てが
auto の範囲を一周したときと、daemon の再起動の後 (位置は範囲の先頭から始まります) には、
外した address が別の VRF の SID になり、withdraw をまだ処理していない相手の packet がそこへ
decap されることがあります。これは既知の制約です。`settings.sid_hold_time_sec` を設定すると、消した plugin の SID の
address は、plugin 名、SID 名、decap VRF ごとにその秒数だけ保持され、ほかの誰も確保できません。保持が再起動をまたぐのは
`settings.pin_maps` が有効なときだけです。store が有効なら、handover で SID を移せば
避けられます。store が無効なときは、SID に別の名前を付けられる plugin なら避けられます。scope に
新しい VRF を加えてから新しい名前で宣言し、経路が移ってから古い名前と古い VRF を外します。
例の plugin (`cplane-custom-behavior`) は、SID の名前が `self` 1 つに決まっているので、この順序を
取れません。

grant が削除中の VRF を指すことはありません。plugin の local SID install は VRF 名を ifindex に
解決してから grant を書くまで grant lock を持ち、`VrfDelete` は grant の確認から device の
teardown まで同じ lock を持ちます。install が先なら確認が grant を見て削除を拒み、`VrfDelete` が
先なら解決が失敗します。install は VRF manager の記録だけでなく、kernel の device の実在も確かめます。

この lock が閉じるのは 1 つの daemon run の中の窓です。grant の map は pin しないので、新しい run
が読み込む grant の map は空で、古い ifindex を指す grant は引き継ぎません。graceful restart では、
切り替えまで前の program が前の run の grant の map を使い続けます。新しく読み込んだ program に
切り替わった後は、plugin が SID を宣言し直して grant を書くまで、inventory から戻した SID の
decap は grant が無いので drop します。plugin が宣言し直して grant を書くまでは、
VrfDelete の grant の確認がその SID を見ないので、SID の decap 先の VRF も削除できます。削除
すると、plugin の宣言し直しは VRF の解決で失敗し、SID は drop したままです。

この判別は `tailcall_ctx_map` の `sid_entry.action` を読むので、plugin がその map を
書けると action を偽造して判別を欺けます。`sid_function_map` と `sid_aux_map` は
`BPF_F_RDONLY_PROG` 付きなので kernel が plugin の書き込みを拒否しますが
([plugin-sdk.md](plugin-sdk.md#kernel-が拒否する-ro-map))、`tailcall_ctx_map` は vinbero
自身が packet ごと書くため `BPF_F_RDONLY_PROG` にできません。よってこの map への plugin の
書き込みを止めるのは ELF の静的検査 (`checkROWrites`) だけです。判別と scope が信頼する map (`tailcall_ctx_map`
`sid_aux_map` `sid_function_map` と dispatch PROG_ARRAY) への書き込みは、migration 対象の
RO map と違って `ro_enforce=warn` でも downgrade せず常に fatal にします。検査は entry
body だけでなく到達する subprogram も走査し、map pointer への定数・register 加算でも
map identity を保つので、offset や noinline helper で書き込みを隠せません。map を書くのは
store 命令だけではないので、helper の呼び出しも、helper が書き込む引数 (`bpf_map_update_elem`
の map、`bpf_xdp_load_bytes` の出力先など) の map provenance で検査します。entry body で書き込み先を
解決できない store と helper の出力先は、integrity map でないと証明できないため fail-closed で
fatal にします。

ここで plugin ELF の trust model を明示します。plugin ELF は operator が install し
review する semi-trusted な artifact として扱い、`checkROWrites` は accidental な誤用の
検出であって、敵対的 ELF に対する sandbox ではありません。検査は制御フローグラフ上の
data flow 解析 (`pkg/bpf/plugin_dataflow.go`) で、register と stack slot ごとに指し得る
map の集合を求め、分岐の合流点では和集合を取ります。BPF 関数の引数と戻り値、stack への
退避と復帰、`bpf_for_each_map_elem`、`bpf_loop`、timer の callback が受け取る引数も追います。
一方、kfunc や dynptr から得た pointer と、kfunc に渡した callback の引数は解決できません。
解決できない書き込みは entry body では拒否しますが、subprogram の中ではパケットの書き換えと
区別できないので通します。これは既知の限界として別途扱います。
つまり scope 認可のうち、WASM の desired set 側は host が強制しますが、ELF data plane 側は
semi-trusted 前提の best-effort です。第三者や tenant 提供の ELF を許す運用に広げる場合は、
integrity map を plugin から参照させない host-owned な grant map など構造的な隔離が要ります。

### plugin の SID を uSID の列に入れる

`LOCAL_SID` の宣言で `LocalSID.CSIDFlavor` に `cplane.CSIDFlavorNext` を指定し、uSID locator を選びます。
host は block、node、function までの prefix を `sid_function_map` に登録します（F3216 は /64、F4816 は /80、F3232 は /96）。
残りの bit には後続の C-SID が入るため、`ArgumentLen` は 0 にします。
endpoint が特定の形式を前提とする場合は、`LocalSID.ExpectedCSIDFormat` に `F3216`、`F4816`、`F3232` のいずれかを指定すると、形式が食い違う宣言を host が登録前に拒否します。
node と function を取り除くのは [XDP plugin](plugin-sdk.md) です。
指定を省くと（`CSIDFlavorNone`）、従来どおり argument のない SID は /128 で一致します。
host が `FeatureLocalSIDCSID`（`input_features` の mask 64）に対応していなければ、Go SDK は transaction を開く前に `ErrNoLocalSIDCSID` を返します。

SID の広告には、`0x8001` など、plugin 自身が claim した codepoint を使います。
`ADVERTISE` の宣言には host が locator の SID Structure（AL=0）を付けます。
composition で生の Prefix-SID を送るときは、plugin が同じ SID Structure を明記します。
設定済みの NEXT SID に family の既定値、標準の NEXT-C-SID の codepoint、または plugin が
claim していない behavior を指定すると、host は宣言を拒否します。SID の割り当てを待っていた
経路は、広告する前にもう一度 behavior を検査します。
[RFC 9800 §6.2 の S12](https://www.rfc-editor.org/rfc/rfc9800.html#section-6.2) に従う対向装置は、block が一致し、残りの領域に収まれば、この SID を container の末尾に追加できます。
列の途中に置くときは、plugin の動作を知る運用者が明示的に container を組み立てます。

### 動いている SID の aux と slot の変更

plugin が持っている SID を、名前、locator、argument の長さ、CSID flavor、decap VRF を変えずに、aux の
bytes か slot だけを変えて宣言し直すと、host は dispatch entry を消さずに置き換えます。
新しい aux を別の aux index に書き、decap SID ならその index の grant を書いてから、同じ
key の entry を新しい slot と aux index に書き換えます。LPM trie の 1 key の書き換えは
読む側から見て一度に起きるので、packet は古い組か新しい組のどちらかで処理され、SID が
見つからない瞬間はありません。例外は、満杯の LPM trie の entry の書き換えを拒む kernel
([getting_started.md](getting_started.md#前提条件)) で `sid_function_map` が満杯のときで、host は
entry を消してから書き直し、書き直しに失敗すると古い entry を書き戻します (それにも失敗すると、SID は
entry の無いままになり、変更は error を返します)。address も変わらないので、その SID を使う経路は withdraw
しません。古い aux index は、entry を読み終えた packet がまだ使っているかもしれないので
1 秒待ち、grant を消してから解放します。解放に失敗すると、その index と SID の prefix を
log に出し、解放できるまで約 0.1 秒ごとに試します。それまで grant が残るので、その VRF の
削除は拒否されます。address を hold するときに grant を消せなかった index と、entry の
書き換えに失敗したときの新しい index も、同じように試し直します。SID そのものを
外すときは、これまでどおりすぐに解放します。vinberod が止まるときは、待っている index を
解放せずに残し、次の起動で解放します。graceful restart では、止まった後も program が
packet を処理し続けるためです。

inventory の記録は entry より先に新しい宣言で書きます。途中で失敗したら、書いた新しい
index を戻し、記録を古い宣言に書き戻して、古い組のまま宣言を失敗させます。書き戻しにも
失敗すると記録だけが新しくなりますが、次の起動で記録と entry が一致しないので、entry を
作り直します。停止や戻せなかった失敗で、どの entry も指さない built-in の aux index が
残ったら、次の起動で grant と一緒に解放します。

aux の bytes か decap の VRF を持つ宣言への置き換えは、そのたびに新しい aux index を 1 つ
(decap SID なら grant も 1 つ) 使い、古い index は 1 秒後に空きに戻ります。1 つの SID を 1 秒の
間に 2 回変えると、index を 3 つ使います。1 秒の間のこのような置き換えの数が空きの index の数を
超えると、足りない分の宣言は失敗し、古い組のまま
残ります。再起動の直後に inventory から読んだまま、plugin がまだ宣言し直していない SID は、
これまでどおり entry を消して作り直します。locator、argument の長さ、CSID flavor のいずれかを変える宣言は、store が
有効なときは [data plane 境界と aux](#data-plane-境界と-aux) で述べた decap VRF のときと同じように名前を新しい address へ handover し、無効なときは entry を
消して作り直します。
entry が見つからないか、entry に owner の記録が無いときも作り直します。このときは、参照広告を
withdraw しないまま作り直します。作り直しに失敗しても、store の有無にかかわらず SID は address を保ちます。次の宣言は参照広告を withdraw してから、同じ address に作り直します。再登録で scope から古い slot が外れた場合も置き換えにはなりません。plugin が宣言し直す前に、
scope の外の SID として外すからです。slot を移すときは、古い slot と新しい slot の両方を
scope に入れて再登録します。

## lifecycle

- 同名での再登録は in-place upgrade です。
  新しい instance は同じ owner tag で始め、保持できる既存状態に対して宣言を収束させます。
  権限を狭めると、対象外の状態を撤去します。input policy を持つ plugin で、登録内容が変わらず
  group とその source を引き継ぐ場合、group に期限はありません。SR Policy など、
  ほかの引き継げる出力は新しい宣言を適用するまで残します。上限は 5 秒と T_stale の長いほうです。入力障害から
  回復していない場合は、replay の前にすべての出力を撤去します。
  条件と、何がいつ消えるかは、[動いている plugin の再登録](#動いている-plugin-の再登録) に述べます。
- 同名の WASM を byte 単位で同じ module と入力 policy、family、behavior、capability、scope、制限で再登録すると、コンパイル結果を再利用します。
  設定だけの変更でも再利用しますが、guest instance、memory、host ops は毎回作り直し、admission、ABI、configure の検査も実行します。
  cache は現在の module を使う世代間だけで共有し、別 module、native への切替、unregister では過去の module を保持しません。
  最後に利用する世代の worker と runtime が終了してから cache を解放します。
- plugin が configure から宣言した内容は、登録が成立するまで保留します。
  configure は instantiate の途中で走るので、そこで適用すると instantiate
  が失敗したときに誰も消せない state が残ります。upgrade では更に悪く、
  失敗した新 instance は走行中の旧 instance と同じ owner tag を持つので、
  その宣言が生きている plugin の entry を prune します。
- unregister は意図的な撤去なので owner の状態ごと消します。順序は配送
  停止、instance close、状態削除です。
- trap や budget 超過では状態を消しません。instance を作り直し、rib の
  snapshot を配ってから収束させます。新しい instance は何も覚えていない
  ので、replay しないと最初の宣言が restart 後に届いた event だけの集合に
  なり、それ以外の entry を全部 prune します。連続失敗が上限を超えたら
  状態を残して止めます。上限は連続失敗の数で、instance が replay を終えた後に
  配送か tick が成功するとリセットします。replay の途中の配送 (開始の印など) は数えないので、replay される
  経路で毎回失敗する plugin も上限で止まります。
  周期 callback の失敗はこれとは別にも数え、replay を終えた instance の tick の成功だけでリセットするので、tick が毎回失敗する plugin は、その間の event を処理できていても上限で止まります。stats の `restarts` には二つの数の大きい方を出します。
  input policy を持たない plugin は、止めた後も状態を残します。
  止めた時点で queue に残っている event は止めた instance に渡しません。WASM の instance は、trap か budget 超過で失敗した呼び出しの後はどの呼び出しも拒否します。失敗した呼び出しが memory を不定にしたので、止めた plugin はそれ以上何も宣言しません。
  止めた後の広告と headend は fail-static で、以後の network の変化を映し
  ません。短時間の障害では撤去より安全ですが、長く放置すると古い経路を
  広告し続けることになります。この判断は daemon が下せないので operator に
  返します。止まった plugin は stats に出るので、戻さないと決めたら
  unregister が広告ごと撤去します。停止からの経過で広告だけ落とすような
  自動の段階的撤去は入れていません。
- input policy を持つ plugin を止めたときは、host が owner の状態を全部消します。
  広告、service entry、headend (group を含む)、local SID を消し、lease も返します。
  この plugin の出力は入力から導いたもので、入力を読む plugin が居なくなると古くなる一方だからです。
  止めた時点で host は plugin の宣言を受け付けなくなるので、止めた instance の宣言は、その前に始めた transaction も含めて適用しません。
  削除が失敗したら、成功するまで worker の 15 秒の timer で再試行します。stats の `cleanup_pending` は、止めた時点から削除が成功するまで true です。登録が前の状態の引継ぎを終える前に止まったときは、削除が要るのは引継ぎが終わった時点からなので、そこから true になります。それより前に入力の失敗で cleanup が残っていれば、その時点から true です。
  止めた後に届いた入力の喪失、不正な入力、queue に残っていた replay は、記録した入力障害 (`input_fault`) を変えず、新しい cleanup も発生させません。
  local SID は、ほかの削除がすべて成功してから解放します。入力を失ったときと同じ順序です。
  消し終えると、出力の状態に残っていた group の状態の表示も消えます。
  同じ名前の登録と登録の解除は、先に owner の状態を flush し、flush が失敗したら登録も解除も失敗します。
  input policy は登録されている間は変えられないので、同じ名前の登録は必ずこの flush を行います。
  再試行の状態は memory にだけ持ち、保存しません。
  削除の途中で daemon が止まっても、次の起動で登録を restore し、その登録が replay の前に owner を flush します。
  ただし、前回の run で group を宣言した plugin は、残った headend を復元した group として引き取ります。inventory に残っている local SID は、その印の有無によらず残します。
  詳しくは [daemon の再起動と復元した group](#daemon-の再起動と復元した-group) を見てください。
- 登録の更新では、新しい instance が旧 instance より先に current になります。
  新しい instance が owner の状態を書いたり消したりできるのは、旧 instance を止めて状態の引継ぎ (または権限外の撤去) を終えてからです。
  引継ぎの前に新しい instance が止まると、host は input policy の有無にかかわらず、その場で宣言を受け付けなくします。
  旧 instance がまだ書ける間は、何も消しません。
  旧 instance を止めた後は引継ぎをしません。input policy を持つ plugin では owner の状態を全部消し、失敗したら上と同じく再試行します。この撤去が失敗したときは、plugin は旧 instance が claim していた behavior を持ち続け、unrestored として記録されるので、その entry が指す slot も予約されたままです。どちらも、その後に再試行が成功しても、plugin を登録し直すか登録を解除するまで続きます。
  input policy を持たない plugin では、旧 instance の最後の出力が、plugin を置き換えるか登録を解除するまで残り、更新されません。ただし、新しい capability や scope が覆わなくなったものは、引継ぎで撤去するのと同じく撤去します。権限を狭める登録は、plugin が止まっても効力を持ちます。その後の plugin は、引継ぎの後に止まった plugin と同じく、owner を持つ止まった plugin として残ります。旧 instance が宣言した広告を、新しい権限が許さなくなったものを除いて引き継ぎ、binding の編集に追従します。旧 instance が claim していた behavior も持ち続けます。残った出力がその behavior を持つことがあるので、新しい登録が外した behavior の path は、plugin を登録し直すか登録を解除するまで built-in applier に渡しません。永続化する登録は自分の behavior だけを挙げるので、再起動の後はその通りに claim します。
  plugin は stats で dead と出て、host はそのことを error として 1 回 log に出します。
  どちらの場合も、登録は plugin が引継ぎの前に止まったことを示す error を返します。それでも新しい登録は永続化するので、再起動では新しい権限で復元します。復元がこのように終わったときは、plugin を止まった plugin として登録します。状態の撤去が失敗したときは unrestored にも挙げ、上のとおり登録し直すか登録を解除するまで挙げ続けます。新しい権限が覆わなくなったものの撤去が失敗したときは、prune の失敗と同じく登録は失敗します ([capability の削除と scope の縮小](#capability-の削除と-scope-の縮小) を参照)。
  引継ぎの途中で止まったときは、引継ぎを終えてから、owner を持つ plugin として止めます。
  引継ぎは plugin の event を待たず、自身の map と経路の操作だけを待つので、timeout はありません。
  引継ぎが失敗したときは新しい instance を閉じ、登録は失敗して、plugin は unrestored として残ります。
  引継ぎが panic したときは、登録の終わりで止まったことを反映します。
  旧 instance を止める前に登録が panic したときは、登録の終わりで旧 instance を止めてから、新しい instance を引継ぎの前に止まったものとして扱います。
  旧 instance の停止そのものが途中で panic しても、登録の終わりで停止を最後まで行うので、registry の外で書き続ける instance は残りません。
  引継ぎの間に VRF binding が変わったときは、新しい instance にはすぐには反映せず、引継ぎを終えて owner を持った時点で反映します。input policy を持ち、経路が composition から来た plugin では、その後に新しい instance の replay を公開した時点で反映します。新しい instance が ADVERTISE の宣言から引き継いだ経路は、引継ぎを終えた時点で再導出します。
- daemon の shutdown では flush しません。
- unregister は flush が成功してから claim と store を手放します。先に
  手放すと、flush が失敗したときに retry する手段が無くなります。claim を
  先に返せば plugin の state が残ったまま経路が built-in に戻り、store を
  先に消せば再起動しても後始末をする plugin 自体が居なくなります。flush が
  失敗した plugin は registry に戻すので、operator が retry できます。
- upgrade は、走っている plugin に触る前に subscribe まで済ませます。
  subscribe が失敗する可能性がある間に旧 instance を止めると、demux に
  断られただけでどちらの版も登録されていない状態になり、閉じた旧
  instance は復元できません。subscribe から旧 instance の停止までの間は
  同じ名前に 2 つの subscription がありますが、handler は名前で plugin を
  引くので配送先は 1 つで、重複した event は desired set が吸収します。
- instance の入れ替えでは、instance に属する状態を作り直します。宣言した
  SID の address を伝えたかどうかの記録がそれで、引き継ぐと交代した
  instance は自分の持つ SID を知らないまま広告できなくなります。publication
  も同じで、交代中の宣言は保留し、instantiate が失敗したら適用しません。
  これが無いと、起動に失敗した instance の空宣言が前の instance の state を
  prune したまま残ります。
- 集合全体を宣言する場合、同じ kind の新しい commit が届いたら、適用に失敗しても
  再試行を待っていた古い宣言を捨てます。GROUPS では group の key ごとに保留中の宣言を
  置き換えます。他の key の宣言は、適用または撤去するまで残します。
- publication は worker が end of replay と保留した live event を処理し終えた
  後の host 側 barrier で行います。EOR の成功だけでは公開しません。
  snapshot 対応の source では登録時の replay の有無によらず manager 自身の
  snapshot を使います。guest call が成功して status だけが不正な場合は、
  status を警告として無視し、replay の完了は有効とします。
  replay 中の drop や再走査要求で世代を進め、古い世代の完了通知では公開
  しません。snapshot debt を返済した replay の完了まで初期宣言を保留します。
  queue に積み終えた時点では適用しません。旧 instance 向けの完了通知では
  新 instance の宣言を公開できません。宣言はそれまで保留されるので、
  最初に適用される宣言は queue にたまたま入っていた event ではなく network
  全体を述べたものになります。desired set を宣言する plugin にとって、この
  違いは収束するか自分の持ち物を全部 prune するかの違いです。
- 公開前に保留する集合は kind ごとに最大 1 つです。GROUPS では key ごとに最新の宣言を
  残します。open transaction の数、entry 数、byte 数の上限も適用します。期限付きで出力を
  引き継ぐ場合は、前の instance で保留した宣言も期限まで replay をまたいで保持できます。
  公開のときは保留した集合を commit した順に適用します。host は後で適用する local SID の集合を
  検査してから、その集合が手放す SID を指す経路の新しい広告を待たせます。集合を拒否した場合は、
  広告中の経路とその宣言を残します。
  元の転送を維持できれば、解放しない SID に経路を移すときも、その場で更新できます。
  ADVERTISE と COMPOSITION はどちらも経路を宣言するので、保留した 2 つのうち後に
  commit したほうを先に適用します。それを適用したあとは、先に commit したほうから見て経路は
  決まっています。先の ADVERTISE は適用せず、先の composition は転送だけを書き込みます。
  そのため、外れる経路は、その composition がその経路の行き先の転送を消す前に withdraw します。
  後の宣言を拒否した場合、host は先の宣言を元の commit 順に適用します。その後に
  SID の解放を宣言していれば、経路を更新してから SID を解放します。
  同じ replay で composition、ADVERTISE の順に宣言した場合は、withdraw や転送の書き込みを
  再試行して成功すると、先の composition で宣言した経路を広告できます。
  replay で composition を宣言し直さなかった場合は、拒否した ADVERTISE の保留が終わるまで、
  その composition でまだ広告できていない経路は広告しません。
  後の宣言は再試行に成功したときにその経路を置き換えます。
  保留した宣言の再試行でも適用順は同じです。
- local SID の変更・削除は、参照する広告の withdraw が成功してから行います。
  通常の commit、publication、retry、認可の縮小で同じ処理を使います。
  withdraw の失敗時は SID を維持します。変更後に広告するかどうかは plugin が
  改めて宣言します。名前の重複や quota 超過は、広告を変更する前に拒否します。
- 公開前に宣言され、公開時に適用できなかった transaction は捨てずに保持し、
  次の配送の前に再試行します。保留されている数は stats に出し、最初の失敗は
  warning に出します。何かを待っている plugin は、配送の counter だけ見ると
  暇な plugin と区別が付きません。restore された plugin は daemon の起動途中に
  configure から宣言するので、operator が後から RPC で登録する locator を
  名指しした宣言はその時点では失敗します。plugin は言うべきことを既に言い
  終えているため、再試行が無いと SID と広告が restart から戻りません。

wazero に fuel metering はありません。走っている guest を止める手段は
context の cancel だけで、それは module を閉じます。よって budget 超過は
call ではなく instance を失います。budget を call 単位にしているのはその
ためです。budget は呼び出しが走る時間、つまり guest の code とそれが呼ぶ
host の関数を数えますが、commit がほかの plugin の reconcile の持つ applyMu
を待つ時間は除きます (既知の限界を参照)。host はその待ちの間 budget を止め、
残りから再開します。budget が尽きると wazero は別の goroutine で module を閉じる
ので、guest はちょうどその時に host の関数を呼ぶことも、戻ることもできます。
host は budget の尽きた呼び出しからの `apply_begin`、`apply_put`、`apply_commit`
を拒み、そのような commit が指す transaction を捨てます。そのため、budget の後に
guest が宣言したものは data plane に届きません。guest が正常に戻っても、host は
その呼び出しを budget を超えたものとして報告します。

wazero が cancel に気付くのは、host から guest への call の始まりと戻りのほ
かは、compile 済みの guest の code の中では loop の先頭だけです。compile 済
みの guest の code は中断できないので、そこに着くまで guest を実行する
goroutine は thread を握ったままになり、GC は daemon のほかの goroutine を全
部止めてそれを待ちます。loop の無い code でも短いとは限りません。自分を 2 回
呼ぶ関数は 1 段ごとに処理が倍になり、自分を呼んだ後に一続きの code を持つ関
数は call が戻るたびに frame ごとにその code を走らせ、関数の本体には linear
memory 全体への `memory.fill` を何度でも並べられます。各関数の先頭と各 call
の後に空の loop を置けば wazero はそこでも検査しますが、検査のたびに guest
の code から host に出て戻り、call 1 回は検査を 2 つ通ります。これで route
composition の例 (`sdk/examples/cplane-route-composition`、Go で build) への
call は 30 から 40 % 遅くなりました。

そこで host は module を compile する前に、guest が名前で指せない global を
counter として加え、検査を置くはずだった場所で counter から差し引きます。
loop で始まらない各関数の先頭と、module 自身の関数への `call` と各
`call_indirect` の後で、guest は
関数の本体の残りが行いうる最大の処理を counter から引きます。その量は残りの
code の byte 数で、load と store は 1 つにつき 16 を足します。本体の中の
code は、loop の先頭 (wazero はそこで必ず検査します) へ戻る分岐のほかは前に
しか進まないので、次の差し引きまでにそれより多くの処理をする道筋はありませ
ん。counter が 0 を下回ったときだけ、guest は検査 (空の loop) を通り、
counter を 2^18 に戻します。長さが 1 MiB 未満で 3 byte 以内に書かれた定数で
ある `memory.copy` と `memory.fill` の前では、その長さ (16 byte ごとに 1 と、
さらに 1) も差し引きます。ほかの
`memory.grow` と bulk memory や table の命令 (`memory.init`、`memory.copy`、
`memory.fill`、`table.init`、`table.copy`、`table.grow`、`table.fill`) と、
wazero が Go で実行する `ref.func` の前には host が検査を置きます。import した
関数への `call` の後にも置きます。host の関数の処理は引数に応じて増えること
があり (`random_get` は任意の長さの buffer を埋めます)、wazero はその戻りでは
検査しないからです。module は import した関数を table に入れることも、その参
照を取ることもできないので、`call_indirect` が呼べるのは module 自身の関数だ
けです。対応する toolchain はどちらも行いません。これで 2 つの検査の間に
guest が行う処理は、2^18 単位までと、関数 1 つの本体の code を 1 回と、こう
した命令 1 つと host の関数の呼び出し 1 つまでになり、budget はこうした guest も
止めます。ただし、始まった命令や host の呼び出し (1 回の `memory.fill` など)
は最後まで走ります (64 MiB 全体への `random_get` は最大 200 ms かかりまし
た)。負荷のある x86-64 の host で測ると、一続きの code は 1 byte あたり最大
22 ns (浮動小数点数と整数の変換の連続。`f64.sqrt` は最大 14 ns)、cache を外
す load は 1 単位あたり 3 から 9 ns かかったので、2^18 単位は最大 6 ms ほど
です。そうした code を走らせる guest は最大 4.6 ms 遅れて戻りました。guest の code の外にある 2 つの費用も数えません。wazero は guest の
stack を Go で 2 倍にして写すことで伸ばし、call 1 回につき 84 MB ほどまで伸
ばします (写す間は古い stack も残ります)。幅の広い frame で深く再帰する guest は最大 91 ms 遅れて戻りまし
た。また linear memory の各 page への最初の store は 2 µs ほどの page fault
を起こします。instance の生涯で page ごとに 1 回だけですが、新しい page に
store する guest は最大 34 ms 遅れて戻りました。差し引きは数命令で、route composition
の例への call は、これらが無いときより 1 から 6 % 長くかかりました (3,800
session、call ごとに ISD を 1 つ変更)。書き換えた code は位置がずれるので、
host は DWARF の section を使わず、trap の stack trace は source の行を示しま
せん。

instantiate 自体も同じ budget の下で走らせます。WebAssembly の start
section は spec 上 instantiate 中に実行されるので、これも guest の code
です。budget を掛けないと、start section で無限 loop する module が登録を
永久に止め、operator の RPC が返りません。

各遷移で plugin の持ち物がどうなるかをまとめます。map の状態には lease も
含みます。lease は owner の状態と一緒に増減するためです。表は各遷移が成功
したときの姿で、部分失敗で残る形は表の後にまとめます。

| 遷移 | behavior claim | store | running registry | map の状態と広告 |
|---|---|---|---|---|
| register (新規) | 取得。instantiate 前の失敗では巻き戻す | 成立後に persist | 追加 | 宣言に従って作る |
| restore 成功 | 起動時の予約のまま | 保持 | 追加 | local SID は inventory から予約し、再宣言で同じ address の entry を引き継ぐか作り直す。広告も宣言で作り直す |
| restore 失敗 | 保持 (withhold 継続) | 保持 | publish 前の失敗は載せず unrestored に記録。publish 後の persist 失敗は動いたまま unrestored にも載る (下記) | prune 前の失敗は触らない。prune まで進んだ失敗は削除できた分だけ減る。slot と locator の予約は manifest の scope と SID inventory から残る |
| upgrade (同名再登録) | 新しい集合に置換。外した codepoint は旧 state の reconcile より先に返る | 更新 | instance を入れ替え (owner tag は同一) | input policy を持つ場合、旧 instance が入力を障害なく処理していれば、新しい登録が許す状態を保持し、新 instance の宣言が差分を吸収。変更があれば、宣言に無い分は 5 秒か T_stale の長いほうまでに撤去 |
| unregister | flush 成功後に解放 | flush 成功後に削除する。削除の失敗は error として再試行できる | 削除。flush か store 削除の失敗時は dead または unrestored として残す | guest が起動しなくても owner の状態を削除し広告を withdraw |
| forget (未走行かつ local SID と転送状態の inventory 無し) | store の削除後に解放 | 削除 | unrestored から削除 | 触らない。slot と locator の予約は返る |

input API を使う同名置換では、host は設定を bytes として比べ、`observe_only` 等の plugin 固有設定を解釈しません。
設定の bytes が変わったときに前の出力を残すのは、長くて 5 秒か T_stale の長いほうまでなので、書込みから観測専用への設定変更では、observer に空の desired set や書込み権限を要求せずに前の出力を撤去します。
設定の bytes、入力権限、制限が同じなら、native と WASM の間の置換でも、新しい instance がこの上限なしに出力を引き継ぎます。
module の変更だけで同じ設定の意味が変わる場合まで、観測専用への遷移を判定する保証はありません。

部分失敗はそれぞれ次の形で残ります。

- register と upgrade の instantiate 前の失敗 (claim 衝突、検証、admission) は
  claim を巻き戻して何も残しません。publish の後の persist 失敗は違います。
  instance は動いていて claim も新しい集合のまま、error だけが返ります。
  restart に何が見えるかは失敗の段階次第です。manifest の rename 前に失敗
  すれば store は未更新のままで、新規登録は restart を生き残らず、upgrade は
  旧版に戻ります。rename 後の directory sync で失敗した場合、新版の manifest は
  現在の namespace には見えているので daemon の再起動は新版を restore します。
  ただし durability を確立する処理そのものが失敗しているので、machine の
  crash を挟むとどちらの版が見えるかは保証されません。scope prune の失敗は
  claim を新しい集合のまま plugin を unrestored に落とします
  (scope を狭めたときの節)。restore の途中でこの persist 失敗を踏むと、
  plugin は publish 済みで動いているのに、restore は Register の error を
  一律に restore 失敗として記録するので、running と unrestored の両方に
  同じ plugin が見えます。実害は表示の混乱に留まり、Forget は running の
  plugin を拒むので状態は壊れませんが、二重表示の解消は繰越しです。
- restore と再登録の prune は面ごと・entry ごとに進み、途中の失敗を
  rollback しません。prune で失敗した restore の map は「触らない」では
  なく、削除できた分だけ減った状態で残ります。
- unregister の flush は広告の withdraw、MUP と EVPN の転送状態、headend、local SID の
  順に進みます。headend の IPv4 と IPv6 は片方が失敗しても両方を試み、それ以外は
  失敗した段階で止まって後の段階へ進みません。削除済みの entry は rollback しません。
  running plugin は dead として戻り、unrestored plugin はそのまま残るので retry
  できます。flush 成功後の store 削除の失敗も同じ扱いで、error を返し、claim、委譲、
  管理情報を保持します。
  削除は manifest、module、directory の sync の順に進むので、どの段階で
  失敗したかで結果が分かれます。manifest の unlink 前なら restart が
  manifest を読み直して restore をやり直します。状態は flush 済みなので plugin は
  空の状態から始まります。ただし `ipv4_unicast` を挙げる manifest や、保存に
  失敗した再登録より前の manifest のように restore できないものは再び
  unrestored になり、claim と委譲をまた予約します。unlink 後なら restart には
  既に見えません。
- forget は store を消してから claim と委譲を解放します。store 削除が失敗すると
  error を返し、claim、委譲、unrestored の記録、slot / locator の予約、map の状態は
  すべて残るので、retry できます。store 側は失敗の段階次第で、manifest の
  unlink 前なら丸ごと残り、unlink 後なら restart が読む manifest は既にありません。

### 出力ごとの扱い

operator が出会う 5 つの出来事を 1 つの表にまとめます。input policy を持たない plugin の行は
1 行目で、復旧できる trap でもどの出力も残します。作り直した instance が replay から収束するためです。
input policy を持つ plugin では、復旧できる trap は map の宣言と SR Policy を残し、group を replay のために
残し、source を挙げないその他の出力を消します。

| 出力 | trap | 入力の喪失 | 再登録 | 登録の解除 | daemon の再起動 |
|---|---|---|---|---|---|
| 全量宣言の headend entry | 残る。新しい instance が宣言し直す | 無い。input policy を持たない plugin なので入力の喪失がなく、queue の溢れは snapshot replay で直す | 新しい instance の最初の全量宣言が外すまで残る。期限は無い | 広告の後、local SID の前に消える | `pin_maps` と graceful restart で残る。同期が決まってからの保留は 5 秒で、最初の完全な宣言で終わる |
| key を持つ group | 残る。replay が届いていない group は `KEEP` なら T_stale の後に、`REMOVE` と `STRICT` ならすぐに消える | `KEEP`: 影響を受けた group は T_stale の間転送し、その後消える。`REMOVE`: すぐ消える。`STRICT`: すべての group がすぐ消える | 登録が変わっていなければ source ごと引き継ぐ。それ以外は `groups_complete` か期限まで残る | 消える | 前回の run で key を持つ group を宣言した印がある plugin だけ、復元した group として残る |
| composition: headend、MUP の uplink、EVPN の FDB entry と peer | source を挙げないほかの出力と一緒に消え、replay で宣言し直す | 3 つのどれでも消える。再起動の前から残した EVPN の entry は `KEEP` なら期限まで待つ | composition が宣言するか期限が来るまで残る | 消える | EVPN の entry は graceful restart で残る。headend は復元した group としてだけ残る。MUP の uplink は戻らない |
| 広告 | 消える | `KEEP` なら withdraw、`REMOVE` と `STRICT` ならすぐ消える | 集合か composition が宣言するか期限が来るまで残る。新しい scope か claim が許さない経路は登録時に withdraw する | 最初に withdraw する | 戻らない。宣言で広告し直す |
| SR Policy の candidate | 差し替えの instance が集合を宣言するか期限が来るまで残る | 入力の cleanup で消える | 受け付けた集合か期限まで残る | 消える | 通常の起動では戻らない。graceful restart では保存した candidate を掃除の前に戻す。1 つでも無効なら全部を戻さない |
| local SID | group の後に消える | ほかのすべてを消した後に解放する | scope の中なら残し、その場で引き継ぐ。保留の間に宣言しなければ消える | headend の後に解放し、map の行はその後に消える | inventory から戻し、その場で引き継ぐ |
| XDP map の宣言 | 残る。差し替えの controller は期限までに宣言し直す | 入力を失うと、宣言した行と保留した行を dispatch の entry と local SID の後に消す | 差し替えの instance は引き継いだ map を期限までに宣言し直す | dispatch の entry と local SID の後に消える | pin した行を引き継ぐ。graceful restart なら完全な宣言か同期が決まってから 5 秒まで保留し、宣言は map と比べて差分だけを書く |
| 公開値 | 次の宣言まで `stale` | `pending`。cleanup で集合が消える | 最長 5 秒か T_stale 残り、`pending` になる | `absent` になる | `pending`。残るのは登録だけ |

### 動いている plugin の再登録

input policy を持つ plugin を、動いている間に同じ名前で登録し直すと、host は
replay の間も出力を残せます。どの出力を残すかは、何が変わったかで決まります。
host は input grant の route target を wire 上の値で比べます。たとえば `1.0:7` と
`65536:7` は同じ値ですが、`0.65000:7` と `65000:7` は AS の型が違うので別の値です。

- 設定 (byte 単位)、input policy、family、behavior、capability、scope、制限がすべて同じで、
  前の instance が入力の処理と宣言の適用を終えていれば、新しい instance は group とその
  source を引き継ぎます。この group に期限はありません。
- それ以外では、新しい登録が許す出力を host が残し、そのうちどれが残るかは新しい
  instance の宣言で決まります。設定、scope、capability、behavior、制限のどれかを変えた
  ときが、これに当たります。何も変えなくても、host が前の instance のために受けた event を
  渡していないとき、前の instance の最後の composition が適用されていないとき、headend を
  group の記録に揃えられないとき、前の instance が宣言を待つ出力をまだ持つときは同じです。

2 つ目の場合、新しい登録が許さない出力は、登録の時点で消します。外した capability の
種類の出力、新しい scope の外の出力、claim していない endpoint behavior を載せた広告が
これに当たります。広告を先に withdraw し、local SID を最後に消します。ほかの出力は、
それを含まない新しい instance の宣言を適用するまで残します。group は `groups_complete`、
composition の転送は composition、広告は広告の集合か composition、SR Policy の candidate は
受け入れた SR Policy の集合、local SID は local SID の集合が、それぞれ含まなければ消します。

- 新しい instance が宣言しない出力は、最初にそれを残した登録から数えた上限で消します。上限は
  5 秒で、`stale_seconds` で T_stale をそれより長くしていれば T_stale です。再起動の後に復元した
  出力の期限と同じ長さです。上限の前にもう一度登録し直しても延びません。このため、何も宣言しない
  instance (観測だけの設定に変えたときなど) では、前の instance の出力が上限まで残ります。
  key を持つ group の代わりに composition を使うなど、宣言の仕方を変えたときも同じです。
  すぐに消したいときは、登録を解除してから登録します。
- 期限は出力ごとに決まります。group が headend を引き継ぐのは、host が group 全体を適用したときです。
  一部しか書き込めなかった場合、再試行までに headend が最後に group 全体を適用したときの値に戻ることがあります。
  host は適用待ちの最新の宣言と、headend なら group の記録、MUP uplink や EVPN の peer と MAC なら
  map の値を比べます。期限が来ると、値が一致する出力だけを残し、1 秒後に再び確かめます。
  replay 中に commit した composition も、host が適用するか、差し替えるか、破棄するまで比較の対象です。
  snapshot の読み取りに失敗したり、host が公開を拒んだりすると、その replay での宣言は比較の対象から外れます。
  宣言から値を決められない場合は削除します。1 つの group だけで `max_headend_entries` を超える
  場合も、その宣言が適用されることはないので削除します。
  BGP の withdraw に失敗しても期限は延びないため、引き継いだ転送を削除した後も経路の広告が残ることがあります。
- withdraw に失敗した場合、replay で適用待ちの宣言が入れ替わっても、host は withdraw を再試行します。
  新しい宣言にない経路は binding を変更しても戻りません。
- local SID の設定変更や同じ集合の別の SID の適用を再試行する間も、割り当てた SID は使えます。
  更新に失敗し続けると、元の設定のまま残ることがあります。host は SID を解放する前に、その SID の
  広告を withdraw します。残した headend の segment がその SID の dispatch prefix に一致すれば、
  その headend も先に消します。どちらかに失敗したら、再試行が成功するまで SID を残します。
- headend の map に空きがないとき、host はまず、その address family で同じ owner に残した
  headend のうち、まだ宣言されていないものを除いて再試行します。もう一方の map にも空きがない場合や、
  owner が `max_headend_entries` を超えた場合は、両方の address family から除いて再試行します。
  同じ plugin の composition が再試行を待つ間は、`GROUPS` の適用に必要な空きを作るために
  headend を消しません。binding の変更で composition を組み立て直す場合も同じです。
  host は `GROUPS` の commit を受け付け、適用に失敗した group は再試行のために残します。
  失敗の理由は plugin の出力状態に表示します。
- 同じ内容で宣言された出力は map に残ります。全体の適用
  ([headend の差分適用](#headend-の差分適用)) などで host が書き直すときも、書く値は同じです。
  広告の集合で、SID と属性が同じまま宣言された広告は送り直さないので、peer からは何も変わりません。
- composition でも内容が変わらない経路は広告したままにします。新しい instance の経路の宣言を
  host が受け付けると、戻り値が 4 でも、その経路には再登録時の期限が適用されなくなります。
  失敗した更新や withdraw は key ごとに再試行します。
  元の転送を維持できる場合は、更新が成功するまで元の経路を広告し続けられます。
- 期限付きで出力を引き継ぐ場合、host は書きかけの転送と、前の instance から最後に受け取って
  保留した ADVERTISE や COMPOSITION の宣言を再試行します。再試行しても元の期限は延びません。
  新しい instance が何も宣言しなければ、再試行で追加した出力も期限が来ると消します。
- `max_headend_entries` などの quota を下げても、超えた分の出力を登録の時点では消しません。
  新しい quota は、新しい instance の宣言に適用します。
- 新しい instance が出力を宣言する前に入力を失ったときは、`on_input_loss` に従います。`KEEP`
  では広告を withdraw し、ほかの出力は引き続き宣言か上限を待ちます。`REMOVE` と `STRICT` では、
  すぐに消します。入力の喪失で掃除するときは、どの設定でも map の entry と SR Policy を撤去します。
- 前の instance が停止していたときや、入力障害、回復していない入力の喪失、終わっていない削除の
  いずれかがあるときは、登録時に owner の出力を消し、新しい instance の replay で書き直します。
  trap からの復旧中も、map の宣言と SR Policy には引継ぎの期限が適用されます。
- 新しい instance が引き継ぎの前に停止したときも、何も残しません。登録がエラーを返す前に、その owner の
  出力をすべて消します。消せなかったものは、消えるまでやり直します。

2 つの plugin の headend の prefix は重なってもかまいませんが、1 つの entry の owner は
1 つです。宛先を別の plugin に移すには、前の plugin を、その宛先を選ばない設定で登録し直します。
その entry は、前の plugin の新しい宣言がそろった時点で消え、ほかの entry は残ります。entry が
空いたことを、host はもう一方の plugin に知らせません。前の plugin が entry を持っていたために
断られていた宣言は、その plugin の次の event の前に再試行し、event が無ければ 15 秒ごとに
再試行します。その間、宛先の entry はありません。

### daemon の再起動と復元した group

graceful restart が有効なら、input policy を持たない plugin が BGP の neighbor を足す前に空の集合を宣言しても、pin した `HEADEND_V4` と `HEADEND_V6` のうち scope に入る entry は転送を続けます。
host は新しい key をすぐに書き、復元した key の変更と削除を保留します。
trap で instance が入れ替わっても、同じ名前で登録し直しても、plugin は保留中の key の lease を持ち続けます。
scope を狭めると範囲外の entry はすぐに消え、登録を解除するとすべて消えます。
quota には plugin が宣言した分だけを数えるので、map の entry 数が一時的に quota を超えることがあります。

graceful restart の同期が決まると、host は経路を replay します。
同期が決まった後に始まる replay で最初の完全な宣言が届くと、host はその family の保留を解いて宣言を適用します。
queue に経路が残っている間の宣言は、完全な宣言として扱いません。
同期が決まってから 5 秒以内に完全な宣言が届かなければ、その family で最後に受け付けた宣言を適用します。
登録し直した plugin が引継ぎの前に停止しても、この期限は変わりません。
このため、停止中に経路が消えていても、同期が決まってから最大 5 秒は以前の宛先へ転送し続けることがあります。
graceful restart が無効なら、最初の宣言をすぐに反映します。

quota、map の容量、所有者や lease の衝突で追加できなくても、保留中のものを除き、宣言から外れた entry は削除します。
保留が解けると、復元した entry も削除の対象になります。
こうした理由で宣言を拒否したまま期限が来ると、host は保留中の entry をすべて消し、保留の対象外で残っている entry はそのままにします。
期限が来ても、別の family の宣言が届いても、拒否した値は書き込みません。

input policy を持つ plugin を restore するとき、host は replay の前に owner
の出力をすべて消していました。前回の run で key を持つ group を宣言した plugin
では、headend を消さずに引き取ります。

- 対象は、input policy を持ち、前回の run で key を持つ group を宣言したという
  記録 (store の名前ごとの印) がある plugin です。同じ名前の plugin がこの daemon
  で動いていない登録に限ります。daemon の起動時の restore と、restore できなかった
  plugin を operator が登録し直す場合です。印が無いとき (印を書く前の build から
  の upgrade) と、印を読めないときは、headend の entry をこれまでどおり消します。
  local SID は、印の有無によらず次のように残します。
- 復元では、owner の headend の entry のうち、新しい登録の scope に入るものを、
  出力 1 つごとに 1 つの group にします。この group は source を持ちません。永続
  inventory に残っている local SID も、新しい登録の scope に入るものは消さずに
  残し、plugin が同じ内容で宣言し直したときにその場で引き継ぎます (`adoptPinned`)。
  scope の外の headend と local SID はすぐに消します。広告と service entry は、
  後述の EVPN の entry を除いて、これまでどおり消します。
- plugin が宣言した group が復元した group の出力を挙げると、その
  出力を引き取ります。entry が同じなら map には書きません。
- 復元した group と未引き継ぎの local SID は、graceful restart の同期が決まるまで
  残します。graceful restart が無効なら、起動した時点で決まったものとします。
  決まった後に始まった replay の最初の完全な宣言で、引き取られなかった group を
  消します。replay がどうなっても、決まってから、5 秒か T_stale の長いほうがたてば
  残りの復元 group と未引き継ぎの local SID を消します。local SID の宣言が復元した
  SID を外すと、その SID はすぐに消します。

`settings.graceful_restart.enabled` のときは、plugin の EVPN の entry
(`PluginEvpnForward`) も、daemon の再起動をまたいで同じように残します。composition は
plugin の EVPN の entry を毎回すべて述べるので、印は要りません。

- 対象は、daemon の起動時の restore と、restore できなかった plugin を operator が
  登録し直す場合で、graceful restart の同期がまだ決まっていない間に限ります。owner の
  FDB entry と bridge domain の peer のうち、input policy がその plugin に委譲している
  bridge domain のものを残します。ほかの bridge domain のものはすぐに消します。
  graceful restart が無効なら、replay の前にすべて消します。
- composition は、宣言した MAC を同じ場所に書き直します。残した FDB entry は、この
  書き込みが成功した時点で、composition が引き取ったものとして扱います。宣言した peer は、内容
  (bridge domain、SID list、flood 用かどうか、remote の address) が同じ残した peer の
  index に書くので、その index を指す残した FDB entry はそのまま転送を続けます。
  SID list を変えた peer は、元の peer を指す残した FDB entry のうち、どの composition も
  宣言していないものがある間は、別の index に書きます。
- 同期が決まるまで、composition は宣言に無い残した entry を消しません。composition が
  引き取った後で宣言しなくなった peer も、残した FDB entry が指している間は残します。
- 決まった後に始まった replay の最初の composition で、どの composition も
  引き取らなかった残した entry を消します。FDB entry を先に消し、peer を後に消します。
  composition が宣言したのにまだ書き込めていない残した FDB entry も、このとき消し、
  composition の再試行で書きます。残した peer は、それをまだ指している owner の
  FDB entry とともに消します。replay がどうなっても、決まってから同じ期限がたてば消します。
  消せなかった分は 1 秒ごとに消し直します。消せない残した FDB entry が残すのは、その entry が
  指す peer だけです。
- 残した entry は、消えるまで、宣言した entry に加えて owner が持ちます。その間は、
  owner が持つ転送の entry の数が `quotas.max_headend_entries` を超える場合があります。
- owner の flush (登録の解除など) は、残した entry もほかの状態と一緒に消します。
  動いている間に登録し直したときは、同じ期限のまま残します。入力の cleanup で残すかどうかは、次に述べるとおり
  `on_input_loss` で決まります。

daemon が再起動すると、peer は経路をまとめて送り直します。plugin の queue があふれ
やすいのは、このときです。前回の run が残した出力 (headend、local SID、graceful restart で
残した EVPN の entry) がある間に、queue があふれるか instance が trap したときの扱いは、
`on_input_loss` で決まります。`KEEP` (既定) は graceful restart の同期が決まってから 5 秒か T_stale の長いほうまで残し、`REMOVE` と `STRICT` は、
source を挙げないほかの出力と一緒に、あるいは plugin のすべての出力と一緒にすぐ消します。

- `KEEP` で残すのは、経路を読み直すまで、前回の出力がまだ正しいかどうかを判断できない
  からです。捨てた event の分は、入力を失っていないときの再起動と同じく、replay の
  宣言で決まります。捨てた event は `dropped_events` に数え、replay で補います。
- source を挙げない宣言が引き取っていた出力も、`KEEP` では消さず、最後に書いた値のまま
  復元した状態に戻します。その宣言がこの run で新しく作った出力は消します。source を挙げる
  group が引き取った出力は、その group として扱います (入力の喪失と T_stale の節)。
- 残した local SID は、address を保ったまま宣言を待ちます。この run の宣言が同じ address の
  まま設定を変えていた場合も同じです。前回の run の local SID で draining 中のものは、
  どちらの run で draining に入ったかによらず、draining を続けます。この run の宣言が
  local SID を別の address へ移したときは、移した先の SID はこの run の出力です。
- 前回の run が残した出力でも、この run の宣言で消したものは、宣言し直した時点でこの run の
  出力になります。動いている間に登録し直しても、どれが前回の run の残した出力かは
  変わりません。
- `KEEP` が前回の run の出力を守る期間には終わりがあります。headend と EVPN の entry を
  守るのは、同期が決まった後に始まった replay の最初の完全な宣言を適用するか、決まってから
  5 秒か T_stale の長いほうがたつかの、早いほうまでです。local SID は、同じ期限まで
  守ります。その後に queue があふれたときは、source を挙げないほかの出力と同じように消します。
- plugin の停止と、host が正しい入力を示せない障害では、どれを選んでも、前回の run が
  残した出力を含めてすべて消します。

operator から見える制限は次の 3 つです。

- 決まった後の上限は既定で 5 秒です。`KEEP` か `REMOVE` で `stale_seconds` を長くすると
  T_stale まで延び、短くしても変わりません。replay がその時間のうちに宣言し直さなかった
  出力 (未引き継ぎの local SID を含みます) は、いったん消え、宣言された時点で書き直されます。
- `on_input_loss` が `REMOVE` か `STRICT` のときは、前回の run が残した出力がある間に
  queue があふれると、その出力は消え、replay で宣言し直すまで戻りません。再起動の後の
  経路の集中から守るのは `KEEP` だけです。
- 出力を復元するのは、同じ名前の plugin が動いていない登録だけです。復元した group や
  未引き継ぎの local SID を持つ plugin を動いている間に登録し直すと、それらは復元した
  状態のまま、上に述べた期限で新しい instance の下に残ります。新しい登録が許さない分は、
  登録の時点で消します。

### 状態遷移図

ここまでの遷移と部分失敗を 1 つの状態機械にまとめます。各状態が manifest と
registry と claim をどう持つかは図の下の凡例に書きます。

```mermaid
stateDiagram-v2
    state "未登録" as Absent
    state "保存済み未起動" as Stored
    state "稼働中" as Running
    state "稼働中 persist 未確立" as VolatileRunning
    state "fail-static で停止" as Dead
    state "restore 失敗" as Unrestored
    state "稼働中かつ unrestored 表示" as RunningUnrestored
    state "flush 済み manifest 残存" as FlushedStored
    state "forget 後の残存 state" as Forgotten
    state "claim 予約なしの pinned state" as Orphaned

    [*] --> Absent

    Absent --> Running: register 成功
    Absent --> Absent: publish 前の失敗は claim を巻き戻す
    Absent --> VolatileRunning: publish 後の persist 失敗

    Running --> Running: upgrade 成功。owner tag を保って instance 交換
    Running --> Running: upgrade の publish 前失敗。claim を前の集合へ戻し旧 instance を維持
    Running --> VolatileRunning: upgrade の publish 後 persist 失敗
    Running --> Running: trap や budget 超過。instance を作り直し snapshot から収束
    Running --> Dead: 連続失敗が上限を超える。input policy なしは fail-static、ありは状態を削除
    Running --> Dead: instance の作り直し自体に失敗。上限を待たず止める
    Running --> Stored: daemon shutdown。flush しない
    Running --> Absent: unregister。flush 成功
    Running --> FlushedStored: unregister。flush 成功後の store 削除失敗
    Running --> Dead: unregister の flush 失敗。dead として registry に戻す

    Dead --> Stored: daemon restart。manifest から再試行
    Dead --> Absent: unregister の retry 成功
    Dead --> Dead: retry の flush 失敗。部分削除は rollback しない
    Dead --> Dead: input policy ありで状態の削除に失敗。worker の timer で再試行

    Stored --> Running: restore 成功
    Stored --> Unrestored: restore の publish 前失敗
    Stored --> RunningUnrestored: restore の publish 後 persist 失敗

    Unrestored --> Running: 再登録または次回 restore の成功で unrestored を消す
    Unrestored --> Forgotten: inventory 無しで forget 成功。store から削除し、claim と委譲と scope の予約を解放
    Unrestored --> Unrestored: forget の store 削除失敗。予約はすべて残り retry できる

    RunningUnrestored --> Running: 登録の retry 成功で unrestored を消す
    RunningUnrestored --> RunningUnrestored: forget は running のため拒否
    RunningUnrestored --> Absent: unregister。unrestored の記録も消す

    FlushedStored --> Running: 次回起動の restore。空の state から再開
    FlushedStored --> Unrestored: 次回起動の restore が manifest を拒否。claim と委譲を再び予約
    FlushedStored --> Absent: unregister の retry 成功

    VolatileRunning --> Running: 登録の retry で manifest を揃える
    VolatileRunning --> Stored: daemon restart で残った版の manifest を読む
    VolatileRunning --> Orphaned: daemon restart で manifest が見えない
    VolatileRunning --> Absent: unregister。flush 成功
```

非自明な状態の中身は次のとおりです。

- 稼働中 persist 未確立は、publish 後の persist 失敗のまま動いている状態です。
  instance と claim と state はこの run にありますが、store の manifest は
  無いか旧版か durability 未確立の新版で、restart に何が見えるかは失敗の
  段階次第です。
- claim 予約なしの pinned state は、その restart で manifest が見えなかった
  結末です。pinned state だけが残り、claim が予約されないのでその codepoint の
  経路は built-in へ流れます。不変条件の表の persist 失敗の行が対処です。
- flush 済み manifest 残存は、unregister の flush が成功した後に store 削除
  だけ失敗し、かつ manifest の unlink 前だった状態です。running だった plugin は
  dead として registry に残り、unrestored だった plugin は unrestored のまま
  残ります。どちらも unregister を retry できます。restart は残った manifest で
  restore をやり直し、その結果は [lifecycle](#lifecycle) の unregister の flush と同じです。
  unlink 後の失敗なら manifest は無いので未登録と同じです。

restore 中に publish 後の persist 失敗が起きたときの二重表示は、instance が
動いたまま restore 側が一律に失敗を記録するためです。実害は表示の混乱に
限られ、forget は running の plugin を拒みます。

## local SID と daemon 再起動

`settings.cplane_plugins.enabled: true` では、store の `local-sids/state.json` に
plugin 名、SID 名、address、locator 定義と function、slot、aux bytes、DecapVRF を
保存します。`local-sids.version` は inventory の導入済み marker です。
plugin の manifest や WASM を更新しても、この inventory は置き換えません。

`vinberod` を `CSIDFlavorNext` に対応する前の版に戻すときは、先に plugin がこの
flavor で宣言した local SID をすべて撤去してください。`local-sids/state.json` に
`csid_flavor` を含む記録が 1 件でも残っていると、旧版は起動できません。

同じ plugin 名・SID 名・locator の address 構造なら、daemon 再起動後も同じ SID を
返します。`pin_maps` が無効でも割り当ては維持します。prefix、block / node / function /
argument の長さ、behavior が変わった locator は拒否します。auto-allocation の範囲変更は
許可し、既存の function は範囲外になっても予約します。

起動時は config の locator と exporter より先に inventory を読み、address を予約します。
未登録の locator を自動で作ることはなく、後から同じ定義で登録された際に予約した
function を先に確保します。通常の SID 解放ではこの予約を返せません。locator の force
削除は locator 自体を消しても予約を保留として残し、同じ定義での再登録を可能にします。
BGP 無効時にも予約を保護しますが、その run では plugin の起動と SID の再作成は行いません。

inventory は割り当ての記録であり、map への適用成功の記録ではありません。再起動直後の
SID は未確認として扱い、plugin が再宣言するまで経路の広報に使いません。再宣言が
inventory の記録と同じで、pin した map にもその宣言どおりの entry (同じ owner と prefix、
同じ slot で flavor 無し、この host が割り当てた aux とその中身、aux が要らない宣言なら
aux 無し) があれば、entry を消さずに引き継ぎ、decap の grant だけを書きます。grant の
map は pin しないので、再起動の後は空だからです。pin した entry が記録どおりの SID で、
locator、argument の長さ、CSID flavor、decap VRF を変える再宣言は handover になります
([data plane 境界と aux](#data-plane-境界と-aux))。それ以外で一致しなければ dispatch を撤去して
再作成し、この間に短い転送断があります。map の読み取りや VRF の解決、grant の書き込みに
失敗したときは、何も消さずに宣言を失敗させ、次の再試行で引き継ぎます。この判定は
`pin_maps` や `graceful_restart` の設定に関係なく同じです。aux index と VRF ifindex は
保存せず、現在の entry と VRF から求め直します。

pin した entry を引き継ぐのは、記録から今求めた identity をその entry が持つ間だけです。
identity の行が、plugin、SID の名前、generation、VRF の object (名前と vrf_id) としての decap 先の
VRF を指している必要があります。daemon の停止中に削除して同じ名前で作り直した VRF は別の VRF で、
unknown と記録した identity は誰も指しません。このような SID は、引き継ぎも、その場での書き換えも、
同じ address への入れ直しもしません。peer が古い VRF の stale な経路でまだ送ってくる packet が、新しい
VRF へ decap されるからです。名前は handover と同じく新しい generation の address へ移り、plugin には
新しい address を LOCAL_SID の event で伝えます。古い entry は撤去し、`sid_hold_time_sec` を設定して
いれば古い identity のために保留します。VRF が解決できなくなったか identity が変わった drain 中の SID も
引き継がず、peer が再起動前の経路を持たなくなった後で撤去します。適用できない SID (locator や VRF が
無くなった) があると宣言は失敗しますが、宣言が変えずに繰り返す他の復元済み SID は名前の順に関係なく
引き継ぐので、plugin が失敗する SID を宣言し続ける間も grant を持って転送を続けます。

input policy を持つ plugin も、復元した local SID を引き継ぎます。key を持つ group を宣言した
という印が store にあるかどうかによりません ([daemon の再起動と復元した group](#daemon-の再起動と復元した-group))。
restore が登録まで進むと、新しい登録の scope に入る local SID は install されたまま残ります。
plugin が同じ内容で宣言し直した SID は、その場で引き継ぎ、decap の grant を書き直します (grant
の map は pin しません)。scope の外の SID は
すぐに消します。広告と service entry は消す (graceful restart で残す EVPN の entry を除きます)
ので、SID を使う経路は、replay の後の宣言で初めて広報し直します。headend の entry を復元した
group として残すのは、印があるときだけです。plugin の宣言が外した復元 SID はその宣言で消し、
plugin が一度も宣言しない復元 SID は、graceful restart の同期が決まってから、5 秒か
T_stale の長いほうがたてば消します。restore が登録の前に失敗した plugin は、状態を消さずに持ったまま、経路を広報しません。

daemon は plugin を BGP の neighbor を足す前に restore し、すべての plugin が最初の宣言を
反映するまで、全体で最大 5 秒待ちます。plugin の SID で広報する VRF の経路を、この node の
End-of-RIB より先に BGP に入れるためです。restore に失敗した plugin は log に出して
飛ばし、待ちきれなかった場合も起動を続けます。locator や VRF が未登録なら宣言をエラーにし、予約を保持します。
依存を登録した後は plugin の tick または次の宣言で再試行します。

pin 有効時は `sid_function_owner_map` も dispatch とともに保存します。owner 記録が
無い残存 entry は、復元済み inventory の exact /128 と slot・flavor が一致した場合だけ
撤去・再作成します。別 owner の entry や内容の異なる ownerless entry は変更しません。
記録した address に別 owner の entry (記録した entry が無い間に operator が `trigger_prefix` で作った
SID) があるときは、plugin の宣言はその名前を新しい generation の address へ移し、名前を外すか plugin の
登録を解除すると記録を消します。どちらもその entry には触れません。記録した prefix が保留中なら、
誰のための保留でも撤去済みとみなします。
新規割り当てで既存 entry に衝突した場合は、inventory を作る前に拒否します。

割り当ては inventory の atomic write と file / directory の fsync が成功してから
map に入れ、map と grant の作成に成功してから guest に address を返します。保存または
install が失敗した場合は成功通知せず、予約を保持して再試行します。この run で適用を確かめた
SID の aux か slot だけが変わった宣言は、参照広告を withdraw せず、記録を保存してから、同じ owner の
entry が残っていればその場で書き換えます。entry か owner の記録が無ければ、撤去と再作成に戻り
ます ([動いている SID の aux と slot の変更](#動いている-sid-の-aux-と-slot-の変更))。
それ以外の内容変更では、store が有効なら名前を新しい address へ handover します
([data plane 境界と aux](#data-plane-境界と-aux))。store が無効なら参照広告を withdraw し、古い
dispatch を撤去してから新しい宣言を適用し、decap VRF の変更は拒否します。変更途中の失敗でも割り当ては返しません。

削除は参照広告の withdraw、dispatch と grant の撤去、inventory からの削除を保存・同期、
allocator の予約解放の順です。途中失敗では追跡を保持します。rename 後の fsync 失敗では
新版が見えている可能性があるため、失敗を未書き込みとみなして address を返しません。
同じ内容の宣言がこの run で適用済みなら、map の書き換えも inventory の保存もしません。

inventory と marker が無い旧 store は空の inventory へ移行します。marker 保存前に
初期化が停止した場合は、snapshot が無ければ初期化を再開し、既存の snapshot があれば
その内容を保持します。旧 entry から SID 名を推測して復元することはありません。記録された owner が一致する未知の entry は最初の宣言時に
sweep しますが、inventory 導入前に owner 記録も失われた entry は自動削除できません。
導入後の inventory 欠落、破損、未知の version、重複・不整合な割り当ては daemon の起動を
拒否します。空として起動すると他の allocator 利用者が使用中の SID を再取得するためです。
store をバックアップから復旧して再起動してください。store 全体の削除や永続化の無効化は
割り当ての維持対象外です。複数 daemon で同じ store を共有する構成はサポートしません。

store 無効時の SID 名は memory のみで保持し、address の安定性は一回の daemon 実行内に
限られます。永続化の有無にかかわらず、data plane half の program の登録は別途必要です。

## quota と制限

quota は 1 つの plugin が持てる状態を、制限は plugin が使える資源を縛ります。どちらも plugin ごとで、
0 の項目は既定値をとります。負の quota は上限なし (`max_observed_keys` だけは 1,024 のまま)、負の制限は既定値を意味します。host は quota を超える
宣言を拒否して理由を返し、すでにある状態を追い出しはしません。

| 設定 | 既定値 | 縛るもの |
|---|---|---|
| `quotas.max_map_entries` | 131072 | plugin の XDP map に宣言する entry |
| `quotas.max_publications` | 1024 | 公開する集合の key と値の組 |
| `quotas.max_sr_policy_candidates` | 256 | color と endpoint を合わせた SR Policy の candidate |
| `quotas.max_headend_entries` | 4096 | 両 family の headend entry。MUP の uplink、EVPN の peer と MAC も数える |
| `quotas.max_ecmp_groups` | 256 | plugin が宣言する path 集合の数 |
| `quotas.max_probe_targets` | 256 | probe の宛先 |
| `quotas.max_advertised_routes` | 4096 | plugin が originate する経路 |
| `quotas.max_local_sids` | 256 | locator から確保する SID。drain 中のものも数える |
| `quotas.max_observed_keys` | 1024 | 観測する link、route、peer の key。これだけは下げる方向にしか変えられない |
| `limits.max_module_bytes` | 16 MiB | daemon がロードする module の大きさ |
| `limits.max_memory_pages` | 1024 page (64 MiB) | guest の linear memory |
| `limits.call_timeout_ms` | 2000 | guest への 1 回の呼び出し |
| `limits.max_buffer_bytes` | 4 MiB | 境界を渡る 1 つの event batch か応答 |

設定ではない上限もあります。1 つの宣言が持てるのは 4,096 から 131,072 entry で、decode 後の
大きさは [plugin から見た登録内容](#plugin-から見た登録内容) のとおりに縛られます。node 全体で
plugin が持てる ECMP group は、撤去待ちを含めて 1,024 個です。1 つの topic が持てる key は、
quota を上げても 65,536 件で、SR Policy の集合は復元した分を含めて 1,024 candidate までです。graceful restart のためだけに残す entry は
`quotas.max_headend_entries` の対象外です。input policy には別の制限があります
([input policy の制限](#input-policy-の制限))。

## 既知の限界

[headend の差分適用](#headend-の差分適用) の全量 apply は、lease や記録と entry がずれたときにそれを検出する仕組みなので
消してはいません。その代わり、host の外で変えられた entry は次の全量 apply
まで残ります。間隔は reconciler の `SetFullApplyInterval` で変えられますが、
daemon の設定項目にはしていません。差分でも、host は宣言の全 entry を decode し、
scope、正規化、quota、lease を検査するので、宣言の大きさに比例する CPU を使います。
省けるのは BPF map への syscall (走査、owner の lookup、書き直し) だけです。

全量 apply の時間は map の大きさに比例します。reconcile は plugin をまたいで
applyMu で直列化されます。plugin の commit が applyMu を待つ時間、つまりほかの
plugin の reconcile や host 自身の修復がそれを持っている間は、その plugin の
call budget に数えません。そのため、遅い隣の plugin のせいで instance を失う
ことはありません。この待ちを抑えるのは lock を持つ reconcile です。それは
1 つの宣言に対する host の処理で、transaction の entry の上限と走査する map の
大きさで抑えられ、待つ側の `call_timeout_ms` では抑えられません。したがって、
呼び出しが実時間で `call_timeout_ms` より長くかかることがあります。budget は
guest 自身の code と、その plugin 自身の宣言に対する host の処理 (自身の全量
apply を含む) は数え続けるので、map が大きい環境では call budget を map の
規模に見合う値に上げてください。この停止が無かったときは、host での待ちで
budget を使い切った plugin が instance を失い、input policy の下ではそれで
転送も保たれませんでした。trap からの復旧時と同じく、source を挙げない出力を消し、
`STRICT` では group も消します。SR Policy は登録ごとに宣言を保持するため残ります。
budget が除くのは applyMu の待ちだけです。reconcile の中でほかの lock
(built-in の applier と共有する headend の writer など) を待つ時間は数えます。
applyMu が空いたときに budget が尽きていた commit (待ち始めたちょうどそのときに
時間が尽きたもの) は、自分では何も適用せず、retry のために保持もされません。
その呼び出しは timeout になり、instance は作り直されます。

binding の `MaxPrefixes` は、plugin の広告と auto-advertise の広告を別々に
数えます。exporter の経路数は `pkg/bgp/export` の側にあってここからは見えない
ためで、両方が動く VRF はそれぞれの上限まで持てます。

MUP と SR Policy の advertise は producer 名を持ちません。書き手はどちらも
2 つの RPC service で、互いの経路をそれぞれが拒否します。EVPN は session の
中に auto-advertise の exporter と operator の RPC の 2 つの書き手があり、
どちらも producer 名を持つ view を通して EVPN 経路を書くので、互いの経路を
置き換えも取り消しもしません。

conformance harness は scope のうち daemon 無しで判定できる部分だけを見ます。
prefix が locator に含まれるかと、VRF に binding があるかは daemon の状態に
依存するので harness では判定しません。harness には scope を operator と同じ
文字列の形で渡し、`ParseScope` を通します。daemon が拒否する scope (4-in-6 の
prefix や範囲外の slot) は harness でも拒否され、harness が daemon より緩くなる
のを防ぎます。scope を渡した harness は、広告の behavior も claim と照合します。

広告の behavior の検査は codepoint と claim の照合で、SID ごとに data plane が
実際に何を実行するかとの照合ではありません。local SID の宣言は locator、slot、
aux、decap VRF を持ちますが codepoint を持たず、plugin の program が tail call
する built-in も host からは見えないためです。そのため claim した codepoint は
その plugin が確保したどの SID にも付けられます。family の既定値も、decap VRF の
grant が無く built-in の decap に渡せない SID に付けられます。SID と codepoint を
結ぶには、local SID の宣言にその SID が実装する codepoint を持たせる必要があります。

cplane store が有効な場合、local SID の inventory は guest の起動前に復元され、
restore-time の scope prune からも見えます。prune は権限を失った SID だけを削除し、
残す SID の引き継ぎか再作成は plugin の再宣言まで待ちます。広告の集合は session とともに
失われるため、plugin の宣言で作り直します。store が無効な場合や inventory 導入前の
SID は名前を復元できず、記録された owner から判定できる entry だけが sweep の対象です。

どの surface がどこで追跡され、prune と flush のどこから見えるかをまとめます。

| surface | 追跡場所 | restore 直後の prune | 再登録の prune | unregister の flush |
|---|---|---|---|---|
| headend | BPF map。reconciler が owner ごとに前回の apply の集合を記録し、全量 apply で全走査する | owner 記録がある entry は見える | 見える | 見える。広告の後、local SID の前に消し、失敗した entry と lease は残る |
| local SID | cplane store の inventory と、それを復元した live 集合 | store 有効時は見える。削除対象だけを撤去する | 見える | 再宣言前でも inventory から削除できる。予約は map 撤去と inventory 更新の完了後に解放する |
| 広告 | in-memory の live 集合。wire の所有は gobgp session の producer が追跡する | 見えない。再起動直後は空で、wire 側も session ごと消えている | 見える | 見える。最初に withdraw する |
| behavior claim | demux の claim registry。withdraw の判定は path 単位の ledger も使う | prune の対象外。起動時に manifest から demux start より先に予約する | prune の対象外。upgrade は instantiate より前に旧集合との和集合を取り、購読の前に新集合へ置換する | flush の対象外。flush 成功後に解放する |
| lease | in-memory の lease table。per-entry の owner map が最終 enforcement | headend の owner 走査からは見え、local SID と広告の分は見えない | owner state と一緒に見え、prune に伴って減る | owner state と一緒に消える。消せなかった entry の lease は残す |

local SID の inventory を持つ plugin は、WASM が読み込めなくても `unregister` で
owner の状態を削除できます。inventory が残る間の `forget` は拒否します。
別 owner の entry との衝突や map 操作の失敗はエラーとして残し、claim と予約を保持します。
衝突先の正しい owner を確認して解消してから `unregister` を再試行してください。

inventory を持たない unrestored plugin の `forget` は、claim、委譲、登録と
slot / locator の scope 予約を返し、map の状態を残します。名前を復元できない旧 SID や
headend の残存 state はこの操作では削除できません。残存 entry が参照する slot を
別の program に渡すと旧 aux bytes を新しい layout として読むため、その slot と
locator を再利用しないでください。inventory の無い state の強制 cleanup は未実装です。

control plane half と data plane half は機構としては結ばれていません。同一
plugin であることの照合も、slot に program が載っているかの readiness 確認も、
upgrade の順序の強制もありません。前提は operator の導入順序で、data plane
half を slot に register してから、その slot を scope に指定して control plane
half を register します。逆順や片方だけの更新では、SID の確保と広告が成功して
いるのに slot に受け手が居らず、traffic が落ちる期間ができます。scope の slot
排他が防ぐのは別の plugin との取り違えで、同名の 2 half の版ずれは防ぎません。
identity と readiness を結ぶ機構は今後の課題です。

## ABI

境界を渡るのは linear memory 上の byte buffer で、構造は protobuf が持ち
ます (`proto/vinbero/v1/cplane_plugin.proto`)。buffer は guest 所有で、host
は guest の alloc に確保させてから書きます。呼び出しが返った後、host は
guest memory への参照を持ちません。linear memory は grow で移動しうる
ためです。
host が書いた入力の buffer は呼び出しが返った後に、`handle_events` が返した
status の buffer は host が写した後に、host が guest の `free` を呼んで返します。
guest はどちらも解放しません。同じ領域を 2 回 `free` すると、free list を持つ
allocator は同じ番地を 2 か所に渡します。
呼び出しが失敗した後 (trap、exit、時間切れ、呼び出し元の取り消し) は、host は `free` も含めて guest を
二度と呼ばず、instance は失敗した状態になります。

guest が export するもの。

| export | 意味 |
|---|---|
| `vinbero_abi_version() -> i32` | 対応する ABI version。不一致は登録時に拒否 |
| `vinbero_guest_features() -> i64` | guest が対応する機能の bitmap。省略可 |
| `alloc(size) -> ptr` | host が書き込む領域を確保 |
| `free(ptr, size)` | 領域を解放 |
| `configure(ptr, len) -> i32` | operator 設定を受け取る。省略可 |
| `handle_events(ptr, len) -> i64` | event batch を処理。戻りは status の (ptr, len) |
| `on_tick(now_ns)` | 定期呼び出し。省略可 |
| `_initialize()` | reactor initializer。言語 runtime が使う |

host が提供するもの。すべて `vinbero` module から import します。

| host function | 意味 |
|---|---|
| `log(level, ptr, len)` | daemon log へ出力 |
| `now_monotonic() -> i64` | `on_tick` と同じ clock による単調増加の ns |
| `input_features() -> i64` | host が渡せる入力形式と、host が対応する機能 (headend の VRF など) の bitmap |
| `grants(ptr, cap) -> i32` | 登録内容 (`PluginGrants`) を guest の buffer に書き、長さを返す |
| `query(ptr, len, out, cap) -> i64` | host の状態を 1 ページ読み、符号化した長さを返す |
| `apply_begin(kind) -> i64` | desired-set transaction を開く (headend v4/v6、advertise、local SID、composition、groups、SR Policy、MAP) |
| `apply_put(gen, ptr, len) -> i32` | 宣言の chunk を積む |
| `apply_commit(gen) -> i32` | 差分を適用する |
| `apply_abort(gen)` | transaction を捨てる |

`apply_commit` は成功すると 0 を返します。公開まで宣言を保留するときも同じです。
GROUPS では、一部の group が適用待ちになったり、上限を超えた group を除いたりしても、
commit を受け付ければ 0 を返します。その場合は出力状態で失敗の理由を確認できます。
commit を拒否したときは 1 から 3 のいずれかを返します。所有権や quota による拒否は 2 です。
ADVERTISE または COMPOSITION の宣言を
受け付け、転送の書き込み、経路の広告、withdraw のいずれかが残るときは 4 を返します
([ADVERTISE の宣言を受け付ける単位](#advertise-の宣言を受け付ける単位))。4 を知らない
SDK はこれを失敗と見なして宣言し直しますが、同じ宣言を適用し直しても wire は変わりません。

`log` と `now_monotonic` は determinism をあえて壊す穴です。sandbox には
stdout も filesystem も無いので log が無いと plugin 作者に調査手段があり
ません。clock が無いと liveness 系のロジックが書けません。
`query` の結果も、guest が状態を読んだ時点によって変わります。

`log` は 1 行 4096 byte までで、1 秒に 64 行を超える分は捨て、捨てた数を次の秒に 1 行で出します。
`apply_begin`、`apply_put`、`apply_commit` を host が拒否したときの warning も、種類ごとに
最初の 1 回と error が変わったときに出し、同じ error が続く間は数えて 1 分に 1 回だけ
その数 (`repeated`) とともに出します。error が変わった行には、前の行の後に出さなかった失敗の数 (`unlogged_before`) を付けます。数字 (transaction の番号や件数) だけが違う error は同じ error とみなします。error が変わったときの行は `log` と同じ上限に数え、
plugin が決めた文字列を引用するときは 512 byte で切ります。

daemon では `on_tick` と `now_monotonic` が起動時からの同じ clock を共有し、
instance を作り直しても原点を変えません。harness では `Tick(elapsed)` で
進めた時刻を host function からも読み、restart 後にも引き継ぎます。

### 適用が済んでいない宣言を調べる

commit が 4 を返したとき、plugin はどの経路が何を待っているか、その後の再試行で広告できたかを調べられます。
host は `self` という topic で、状態の変化を `PLUGIN_EVENT_KIND_OBSERVATION` の event として伝えます。
たとえば `vpn-a` の binding がなくなると、`advertise/vpnv4/vpn-a/10.7.0.0/24` に対して状態 `WAITING`、理由 `BINDING` が届きます。
再び広告できたら、同じ key で `removed = true`、値は空の event が届きます。
宣言から経路を外した場合も、撤回が済むとその経路の状態は消えます。

Go の plugin をビルドし直しても、`Observe` を設定するまでは届く event は変わりません。
WASM では `init` で `guest.Handlers.Observe` に `func([]cplane.Event)` 型の関数を指定します。
native では controller に `Observe([]cplane.Event)` を実装します。
観測の event とその replay の印は `Observe` だけに届きます。
WASM の `Events` と native の `Update` には、従来どおりの入力が届きます。

host は WASM の `_initialize` が終わってから `vinbero_guest_features() -> i64` を呼びます。
Go SDK は `Observe` を設定したときだけ `OBSERVATION` の bit (1024) を立てて返します。
ABI を直接実装する plugin も、この任意の export で同じ bit を返せば通知を受け取れます。
host は `input_features` で同じ bit を返します。
観測の grant を指定しなければ、どちらかがこの bit を返さない場合も ABI 1 のまま動作します。その場合、観測の event は届きません。
`self` の購読には capability の追加や operator による設定は不要です。

`PluginEvent.observation` には `PluginObservation` が入ります。
`self` では `key` 全体で項目を識別し、値があれば `value` を `PluginItemStatus` として decode します。
経路の key は `advertise/` または `composition/` で始まり、family、VRF と prefix または opaque key を含みます。
binding の RD が変わっても key は変わりません。
宣言全体の問題には、種類を表す `local_sid`、`headend_v4`、`headend_v6`、`groups`、`advertise`、`composition` のいずれかをそのまま key に使います。
処理の分岐には `state` と `reason` を使い、ログには `text` を使います。
表では enum の接頭辞 `STATE_` と `REASON_` を省きます。

| 状態 | 理由 | 何が起きたか |
|---|---|---|
| WAITING | BINDING | host が VRF の binding を解決できない |
| WAITING | LOCATOR | locator を利用できない |
| WAITING | SID | local SID または必要な layout を利用できない |
| WAITING | LEASE | 別の owner が経路の key を持っている |
| WAITING | FORWARDING | composition の転送用 entry を先に書く必要がある |
| WAITING | HOLD | 別の transaction が済むまで更新を待っている |
| WAITING | UNPROBED | path を設定したが prober が無効 |
| WAITING | CAPACITY | plugin 用の ECMP group、SR Policy の pool または map に空きがない |
| FAILED | NOT_INSTALLABLE | SR Policy の書き込みか撤去に失敗した |
| FAILED | ENCODING | 解決後の経路を encode できない |
| FAILED | ADVERTISE | BGP が広告を拒否した |
| FAILED | WITHDRAW | BGP が撤回を拒否した。以前の RD を持つ経路の場合もある |
| FAILED | APPLY | 宣言の適用か後片付けに失敗した |
| SUPPRESSED | VRF_CAP | binding の経路数の上限でこの経路が外れた |
| SUPPRESSED | SHARED_KEY | wire 上で同じ key を持つ別の VRF の経路が選ばれた |
| SUPPRESSED | GROUP_SIZE | group が大きさの上限を超えた |

worker は BGP とは別の batch でこれらの event を渡します。
instance ごとに、`START_OF_REPLAY` と `END_OF_REPLAY` の間に、その時点で適用が済んでいない項目がすべて届きます。
前の instance から引き継いだ経路のうち、広告を抑えているものも含みます。
開始と終了の印には、`observation.topic` と `replay_source` の両方に topic 名 (ここでは `"self"`) が入ります。
入力の replay の印には `observation` がないので、topic 名を知らなくても区別できます。
開始時に消すのは self の表だけです。表全体を使う判断は対応する終了の印まで待ちます。
host は key ごとに最新の変化だけを残すので、再試行で結果が変わらなければ event は届かず、途中の状態は省かれることがあります。
配信待ちの key が 256 個を超えたら、BGP の入力を落とさずに self だけを replay し直します。
host は sequence 番号の最大値が入るだけの領域を確保します。
その番号を付けた replay の印が収まらない場合、host はログに記録し、その instance には観測の event を送りません。
開始の印だけを受け取った guest が終了の印を待ち続けるのを防ぐためです。
1 件の event が guest の buffer の上限を超える場合、host は text を省いて state と reason を送ります。それでも収まらない場合はログに記録してその 1 件を飛ばします。

## WASM と native の共通実装

この repository で提供するすべての Go 製 control plane plugin は、WASM と native で処理本体を一つの Go package に維持する方針とします。
経路の decode、保持、選択、合成、desired set の生成と再試行を共通にし、SDK の codec、view、resolver と builder も両 backend から使います。
処理本体は `guest` や wazero に依存させず、host への出力と log は adapter から渡します。
新しい plugin を native 対応するときも、この共通 package を両方から呼びます。

target 固有の入口、host function の接続と runtime の制御は adapter に置きます。
メモリ確保や buffer 再利用などの最適化を target ごとに選ぶ場合は、共通の処理本体を保ち、build tag や target 固有の小さな実装で選択します。
経路の採否、転送設定、エラー判定と所有権の契約は build の選択で変えません。
host が行う capability、scope と owner の検査も共通であり、最適化の選択で省略しません。
WASM の memory 制限や強制中断と、native のプロセス内実行や協調的な中断は、それぞれの runtime の性質として扱います。

両 backend を提供する plugin は、同じ設定と event 列を与え、結果 status と出力 transaction の一致を検査します。
replay、withdraw、apply 失敗後の再試行も対象にし、性能比較では source revision、build の選択と入力を記録します。
最適化を切り替える場合も出力の一致を確認し、性能は backend ごとに測定します。

現在、MUP の書き込みと観測 profile は `sdk/go/cplane/mupcontroller` を WASM の example と `pkg/cplane/native` から呼びます。
独自 behavior は `sdk/go/cplane/customcontroller`、BGP observer は `sdk/go/cplane/bgpobserver` を同じ形で呼びます。
native の実装 ID はそれぞれ `custom-behavior` と `bgp-observer`、version は `1` です。

JSON で設定する専用例は `custom-cdplane-behavior`（version `1`）です。
同じ共有 adapter が Native と WASM の両方で設定を解釈します。
設定の意味と Dplane への aux の符号化を plugin 側に置き、host は設定 bytes をそのまま渡します。
操作手順は [Cplane と Dplane の専用例](../../../examples/custom-cdplane-behavior/README.ja.md)を参照してください。
独自 behavior は `custom-cdplane-behavior` と同じ JSON の `routing` object を読み、key が無い値だけを登録内容 (grants) から決めます。
key があれば `"slot": 0` のような値もそのまま検証します。
headend scope が IPv6 prefix だけなら IPv4 の経路を一切受け付けず、その旨を log に 1 行出して起動します。
observer は設定を解釈せず BGPPath 機能を確認し、MUP と EVPN は context input envelope を decode します。
独自 behavior は input policy なしで登録すると JSON の設定をそのまま受け取り、input policy 付きで登録すると envelope を decode して payload を同じ JSON の設定として読みます。
input policy 付きのとき、host は転送の宣言を composition と group 単位の宣言でしか受け付けません。
そのため独自 behavior は既定では headend の集合を composition で宣言し、各 entry を、その prefix に選んだ path が持つ input context のうち host が並べた順で最初のものに置きます。
`routing.headend_groups` を指定すると prefix ごとに 1 つの group で宣言します。key は prefix で、選んだ path の source handle を source に書きます。経路が変わったときは変わった prefix の group だけを宣言するので、1 回の宣言の手間は経路の数によりません。host の全量 apply (30 秒ごと) は、そのときだけ全部の entry を書き直します。replay の途中では何も宣言せず、replay の終わりに entry を持つ prefix をすべて宣言し、最後の commit で宣言が完全だと明示します。1 回の commit は 1,024 group までです。変わった prefix の集合は宣言の前に空にし、host が受け取らなかった宣言も plugin は宣言し直しません。host が入力を replay し、その replay の終わりの宣言が代わりになります。
revision は instance の中で宣言ごとに増やし、replay を跨いでも戻しません。
host は composition にも group にも encap source を貸さないので `routing.headend_source` が必須です。
input policy 付きの広告には対応していないので、広告する設定は登録時に拒否します。
広告する場合は input policy なしで登録します。
local SID は確保します。
入力が不完全になると host は local SID も解放するので、replay のたびに宣言し直します。
context は許可された context を指すだけで entry の内容を変えないので、path の context が変わっても次の宣言の context が変わるだけです。
同じ prefix の経路を両方の policy が許す 2 つの登録は、どちらもその prefix を宣言します。
後から宣言した方は、input policy が無いときと同じく別 owner の宣言として拒否されます。
入力が不完全な間、host は宣言を開かせません。
独自 behavior はそれを 1 回だけ log に出し、event や tick のたびではなく、次の replay の完了時に宣言し直します。
ほかの理由で拒否された composition は log に出し、次に経路が変わったときに宣言し直します。
BGPPath は host が固定した GoBGP の packet codec（`gobgp-v4.11.0-mup-draft01/binary-v1`）で符号化します。
SDK の `DecodeInputConfig` は codec が自分と異なる envelope を拒否するので、別の版の SDK で build した plugin は `Configure` で失敗します。
その場合は host の Vinbero と同じ版の SDK と GoBGP の replace で plugin を build し直します。
JSON の厳密な decode は SDK の `jsonconfig` が共通に提供し、両 backend で同じ結果になります。

## plugin を書く

Go 向けの [cplane SDK](../../../sdk/go/cplane/README.ja.md) は、WASM の入口と
protobuf の受け渡し、型付きの headend / advertise / local SID 宣言を提供します。
`RouteView` は BGP の prefix 経路を family / RD / masked prefix / peer / Path ID
で保持し、replay 中は batch と tick を跨いで宣言を保留します。input policy 付きの
host は、最後の context を失った path を prefix も RD も無い BGP path の識別子だけで
withdraw するので、`RouteView` は path ごとにその識別子も覚えて削除します。空の replay の
完了も反映対象になり、適用に成功するまで未反映状態を保持します。経路の採用条件と
SID 列の組み立ては plugin が決めます。MUP の経路保持は対象外です。EVPN の entry は、
daemon の再起動をまたいで host が残します
([daemon の再起動と復元した group](#daemon-の再起動と復元した-group))。

例は `sdk/examples/cplane-custom-behavior` にあります。SDK の `RouteView` から
headend を組み立て、input policy が無いときは適用失敗後に tick で再試行します。SDK の codec は reflection を
使わず、daemon が使う生成済み protobuf 型との互換性をテストします。
登録内容は `guest.Grants()` で読み、設定は `jsonconfig` で JSON として decode します。
`jsonconfig` は `schema_version` を必須とし、未知の key、大文字小文字が json 名と
一致しない key、同じ object 内で重複した key、`null`、複数の JSON 値を、どの階層でも
(配列の中と map の値の中でも) 拒否します。固定長の Go の配列より多い要素も拒否します。`encoding/json` を使うので base SDK とは別 package にしています。

daemon 無しで試すための harness が `sdk/go/cplaneharness` にあります。
daemon と同じ runtime を回し、capability 面だけ記録用に差し替えます。
replay、restart、commit 拒否といった本番で耐える必要のある流れを method
として提供します。

標準 Go の WASI reactor を既定にします。Go 1.24 以降が対応し、コミットする example は
`make cplane-example` で build できます。この target は `go.mod` の Go version
（現在は 1.25.5）を `GOTOOLCHAIN` で指定し、CI と成果物を揃えます。
mise の Go 1.27.3 は通常の daemon build や test に使います。

```sh
GOTOOLCHAIN=go1.25.5 GOOS=wasip1 GOARCH=wasm go build -buildmode=c-shared -trimpath \
    -buildvcs=false -ldflags="-s -w" -o plugin.wasm .
```

wazero が `_initialize` で Go runtime と package を初期化してから SDK callback を
呼びます。標準 Go の GC と WASI で利用可能な標準 library が使えます。`time.Now` は
実時計、SDK の `NowMonotonic` と tick は host が渡す plugin 用の時計です。guest は
host から呼ばれている間だけ動き、定期処理には tick を使います。callback の data を
使う goroutine は callback 内で完了させます。sleep 中も call timeout を守ります。
ほかの goroutine は、呼び出しを処理している goroutine が block するか譲ったときにしか動きません。
そこで adapter は `configure`、`handle_events`、`on_tick` が戻る前に 1 回 scheduler に譲ります。
callback が block しない plugin でも、これで GC の background の mark worker と sweeper が
回収を終えられます。譲らないと、呼び出しの途中で始まった GC が終わらず、heap が呼び出しのたびに
memory 上限まで増えることがあります。

既定の memory 上限は 64 MiB、call timeout は 2 秒です。harness は 16 MiB の上限で
50,000 回の advertise / withdraw を実行し、GC による回収を確認します。既定の上限は
MUP の合成 controller の 8,192 session 分の memory に当たります (その数を持つには input policy の
`max_paths` と headend の quota も上げます。目安は [configuration.md](configuration.md#settingscplane_plugins))。それより多くの経路を保持する plugin では、
daemon の `settings.cplane_plugins.limits.max_memory_pages` で上限を上げてから登録します
([configuration.md](configuration.md#settingscplane_plugins) に目安があります)。
必要な量は harness の `MemoryStats` と、稼働中の `stats` の `MEM_PAGES` で確かめられます。

小さい artifact が必要な場合は `make cplane-example-tinygo` で TinyGo 0.43.0 版の
`plugin.tinygo.wasm` を作れます。既定の Go artifact は置き換えません。
`wasm-unknown` target には `-gc=conservative` を指定し、回収しない既定の collector を
避けます。詳細な flag と callback の契約は [SDK README](../../../sdk/go/cplane/README.ja.md)
に記載しています。両 compiler とも ABI 1 を使います。

## MUP と EVPN の転送と daemon に残るもの

MUP の uplink と EVPN の bridge-domain の転送は、composition の一部として宣言
できます (capability の `mup` と `evpn`)。MUP の uplink map には owner map が
あり、reconcile は自分の owner の entry だけを書き換えます。EVPN で plugin が
宣言できるのは、input context の bridge-domain での MAC ごとの転送先と flood
の相手 (`PluginEvpnForward`) です。DF election、split-horizon、ESI の判断は
daemon に残り、plugin からは宣言できません。DF election のような判断ロジック
そのものの差し替えは本設計の非目標です。

## 開発の進め方

変更は通常の pull request で main に入れます。追加の候補は次のとおりです。

- Rust の SDK shim。
- inventory 導入前の local SID と、再起動を跨ぐ広告の追跡。
- 起動時に decap-grant map を kernel と突き合わせて stale な grant を刈る
  reconcile (data plane 境界の節)。
- control plane half と data plane half の identity と readiness の結合
  (既知の限界の節)。
- inventory の無い旧 state に対する強制 cleanup
  (既知の限界の節)。
- restore 中の persist 失敗で plugin が running と unrestored の両方に載る
  二重表示の解消 (lifecycle の節)。

## 参照

- data plane plugin SDK: `docs/design/ja/plugin-sdk.md`
- 永続化の既定モデル: `docs/design/ja/persistence.md`
