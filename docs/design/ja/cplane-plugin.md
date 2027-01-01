# Control plane plugin

Vinbero の control plane を、稼働中の daemon へ WASM module をロードして拡張する機構です。
daemon を再ビルドや再起動せずに、経路の選択や合成などの処理を追加・更新できます。
data plane plugin は eBPF で packet 処理を拡張します。control plane plugin は BGP event から転送状態や local SID、経路広告を宣言します。
登録時には ABI と権限を検査し、WASM の出力は host が capability と scope の範囲に制限します。
eBPF 側は operator が review した semi-trusted な artifact を前提としており、静的検査は best-effort です。仕組みは [data plane 境界と aux](#data-plane-境界と-aux) で説明します。

また、Go controller を daemon に静的リンクし、native backend として動かすこともできます。
CLI で `--wasm` を省略すると native が選ばれますが、新しい native 実装を追加するには daemon の再ビルドが必要です。
WASM と native で処理本体を共通化しつつ、WASM を動的に追加できる性質を保ちます。
最初のロード手順は [SDK の observer walkthrough](../../../sdk/README.ja.md#wasm-の-observer-をロードする) を、backend の指定は本書の [運用](#運用) を参照してください。

## 何のためにあるか

operator が独自の SRv6 endpoint behavior を持ち込み、ネットワークとして機能する状態までを plugin だけで完結させることが目標です。

1. 転送処理は data plane plugin として endpoint slot に実装します。既存の plugin SDK で作成できます。
2. control plane plugin が対象の behavior codepoint を claim します。
3. plugin が local SID を要求します。host は locator から address を確保し、plugin の slot を指す dispatch entry を書いて、割り当てた address を event で返します。名前は plugin が決め、値は host が選びます。再起動や同名 upgrade の後に同じ名前を同じ locator から宣言し直せば、同じ address が返ります。locator を変えた宣言では別の address を割り当て直します。plugin store が有効なら、1 つの宣言で後の名前の適用に失敗しても、先に dispatch entry を書き込んだ SID の新しい address は通知します。queue が受け付けなかった通知の扱いは [経路の配送](#経路の配送) に、daemon 再起動を跨ぐ保持の条件は [local SID と daemon 再起動](#local-sid-と-daemon-再起動) に記載しています。
4. plugin が確保した SID を、自身の codepoint を載せた SID TLV で広告します。
5. 対向ノードでその経路を受けた plugin が headend の状態を宣言します。
6. [behavior の claim](#behavior-の-claim) により、対象の VRF では組み込みの applier がその VPN prefix を処理しません。

この 6 段を実装すれば、両ノードは Vinbero も BGP も知らない behavior で通信できます。実例は `sdk/examples/cplane-custom-behavior` にあります。

2 台のノード間では次のように動作します。ノード A が behavior を広告すると、ノード B の plugin がその経路を event として受け取り、A へ向かう通信の headend を宣言します。同じ経路を購読するほかの plugin があれば、そちらにも届きます。

```mermaid
sequenceDiagram
    participant A as PE A
    participant B as PE B
    A->>B: VPN · SID + 0x8001
    B->>A: IPv6 · fd00:2::4
```

PE 間の BGP UPDATE が運ぶのは codepoint `0x8001` で、endpoint の slot 32 はノード A の内部だけで使う番号です。たとえば host が `fd00:2::4` を割り当て、運用者がその slot 32 に `my_counter` を登録したとします。

![PE A では SID fd00:2::4 から action 32 が選ばれ、endpoint slot 32 の my_counter が呼ばれます。](plugin-slot.svg)

host は program の FD を `sid_endpoint_progs[32]` に、SID の action を `sid_function_map` に書き込みます。SRH 付きのパケットが届くと、その action を添字にして tail call します。この例では `my_counter` が `tailcall_epilogue()` を通って戻ります。slot の範囲と戻りの契約は [plugin の登録](api_sequence.md#plugin-拡張) を参照してください。

新しい AFI/SAFI は要りません。endpoint behavior は SID TLV の中の 16bit
codepoint なので、独自 codepoint の広告は vpnv4 や EVPN といった既存
family にそのまま載ります。

## 全体像

登録時は `vinbero plugin cplane register` で backend を選び、capability と scope を付与します。入力側では demux が GoBGP を 1 回だけ購読して自ノード発の経路を除きます。そのうえで、claim に応じて組み込みの applier と各 plugin の queue へ経路更新を振り分けます。

`--observe` で指定した状態は、BGP 経路とは別に `HostFeed` が伝えます。link と経路の情報は netlink を通じて kernel から、BGP peer の状態は BGP session から取得します。

出力側では、WASM の host 関数と native adapter が共通の host 操作を呼び出します。host は権限と scope、quota、稼働状態を検査したうえで、BPF map への local SID 書き込みや GoBGP での広告を実行します。

各 plugin は登録時に選んだ backend で動き、event は plugin ごとの queue から実行先へ渡されます。WASM なら登録時に送られた module を、native なら daemon に静的リンク済みの実装を使います。認可と転送状態の反映は共通の host 側で担います。

headend の適用は、daemon が 1 つだけ持つ `pkg/headend.Reconciler` を built-in applier と cplane manager が共有します。plugin host が capability と scope を検査し、共通層が prefix 正規化や owner 検査、lease と map の対応を処理します。plugin は全量宣言を、built-in は単一キーの増分更新を使います。behavior claim に伴う経路配送と既存 built-in state の撤去は demux の役割です。

組み込み VPN の採否と ECMP メンバー選択は、`pkg/bgp/apply/vpn_select.go` の副作用のない関数が担います。applier が現在の VRF binding から import 可否を調べて関数へ渡します。不一致の RT や空 SID を持つ UPDATE は以前の path を撤去し、採用しなかった path は候補 table に残りません。binding 変更時の再評価については [binding と locator の変更による再評価](srv6_bgp.md#binding-と-locator-の変更による再評価) を参照してください。

候補は RD、peer、ADD-PATH ID を区別して保持します。ECMP は SID、RD、peer、数値の path ID の順で選びます。同一 SID は 1 つにまとめ、最大 8 path を反映します。保持上限は 4096 prefix、prefix ごとに 32 path です。選ばれなかった候補も SR Policy の参照を持ち続け、選択中の path が withdraw されると昇格できます。group ID や SR Policy の参照、probe、map 書き込みと反映状態は applier が管理します。plugin 独自の選択規則は plugin 側が担います。

転送キーは VRF、address family、masked prefix の組です。RD や peer や ADD-PATH ID が異なっても、別 owner による同じ転送キーへの宣言は競合します。VRF が違えば別のキーになるため競合しません。demux と組み込み applier は受信した prefix 文字列で経路を保持し、headend reconciler の書き込み境界で正規化します。

排他は owner ごとに行います。同一 owner の全量宣言と増分更新は直列化しますが、別 owner の全走査で同期 BGP callback を待たせません。異なる owner 間の競合は共通の lease table で拒否します。operator RPC はこの排他に参加せず、従来の BPF owner 検査を使います。lease のない pinned entry や RPC entry も prune 前に owner を検査し、最終的な競合は map 操作時に検査します。

## grant の一覧

登録時には、plugin が得る capability や scope、behavior claim などの grant をまとめて指定します。1 列目が capability の行は `--capability` に渡す値です。各機能の詳細は対応する節を参照してください。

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
| その他の grant | `--prefix-sid-sub-sub-tlv`、`--large-community-admin`、`--opaque-family`、`--tick-ms` | sub-sub-TLV や large community を付け、opaque family を originate し、tick を受ける（0 より大きく 100 ms 未満の間隔を vinberod が 100 ms に切り上げると、CLI が警告する） | `custom-bgp-opaque`、`cplane-anycast` | なし |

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
同名で新しい module を登録すると置換になります。
書き込みを行う plugin の既存状態を保持できる条件は [lifecycle](#lifecycle) に従い、切り替え中の無断転送は一律には保証しません。

既定の backend は native です。
`--wasm` を省略すると、native の実装 ID は `--name`、version は daemon の catalog の版が使われます。
異なる登録名を使う場合は `--native <実装ID>`、版を固定する場合は `--native-version <版>` を指定します。
例えば `vinbero plugin cplane register --name bgp-observer` で組み込みの observer を起動できます。
native backend は daemon で既定で許可されており、`settings.cplane_plugins.native_enabled: false` で無効化できます。
全 example の自動起動は行わず、登録時の capability、scope、claim の検査は WASM と同様に維持します。

どちらの backend でも、`--input-policy` には CLI を実行するホスト上の JSON ファイルを指定します。`read input policy` と表示されたら、ファイルのパスと読み取り権限を確認してください。この時点では CLI はまだ登録要求を送っていません。

`custom-behavior` には native 版もあります。WASM 版を使う場合は `--wasm` を指定します。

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

この例では `--config` を渡していません。plugin は登録内容を読み、claim した `0x8001` の経路のうち headend scope の `10.7.0.0/16` に収まるものを受信します。
SID の確保と広告には、広告する prefix と next hop を JSON の設定で渡します。
locator、VRF、slot は登録内容から決まります。設定の詳細は [独自 behavior の例](../../../sdk/examples/cplane-custom-behavior/README.ja.md#設定) を参照してください。

旧 API client が backend を省略して module を送った場合は、従来どおり WASM として扱います。
旧保存形式で backend が空の登録も WASM として復元し、壊れた module や読み込めない module を native へは切り替えません。
新しい登録では選択した backend と、native の場合に確定した ID、version、identity を保存します。

読み取り専用の plugin は capability を省略できます。`apply_*` を import する WASM module と、書き込みを行う native plugin には書き込み権限が必要です。
`stats` は登録済み plugin の scope を別の表に出します。restore に失敗した plugin は claim と pin した状態を保持したまま、別の一覧に出ます。

復元できなかった登録を破棄するには `vinbero plugin cplane forget --name <plugin>` を使います。
ただし、紐付けた private XDP map、install 済みの SR Policy、MUP や EVPN の転送状態、plugin の ECMP group、使用中または drain 中の local SID が残ると `forget` は失敗します。
既定では、いずれかの VRF に plugin が所有する IPv4 または IPv6 の headend が残っている場合も、単一 path のものを含めて `forget` は失敗します。
転送状態を撤去するには `unregister` を使います。

`unregister` で headend を撤去できない場合は、`vinbero plugin cplane forget --name <plugin> --force` で claim と委譲を解放できます。headend と owner の記録は map に残ります。
残ったエントリで転送が続くことがあります。vinberod は該当する owner の記録が見つかった場合や、headend の owner map を読めなかった場合に警告を記録します。
`--force` が対象とするのは headend だけです。稼働中の plugin や、他にも管理対象の転送状態が残っている plugin の登録は破棄できません。

`stats` の `MEM_PAGES` は WASM plugin の linear memory を `現在/最大/上限` の 64 KiB page 数で表示します。RPC では `memory_pages`、`memory_peak_pages`、`memory_max_pages` に対応します。
host が guest を呼ぶたびに、trap や timeout を含めて呼び出しが戻った時点の大きさを記録します。linear memory は縮まないため、現在値は稼働中 instance の最高水位です。最大値には同じ登録で再起動により入れ替わった instance も含まれ、memory を使い切って落ちた instance の値が残ります。同名で登録し直すと 0 から数え直します。上限は host の `max_memory_pages` と module が宣言した上限の小さい方です。上限を超える割り当ては失敗し、標準 Go の guest は out of memory で trap します。native plugin に上限はなく `-` を表示します。

`stats` の `FAMILIES` は登録した購読 family を表示し、省略時は `all` です。RPC の `families` は省略時に空配列になります。重複指定した family は 1 回分として扱います。

`DELIVERY_IDLE` (RPC の `delivery_idle`) は、受け付けた event と replay 完了 barrier の処理が終わるまで false です。処理が終わり、snapshot 関連の待ちや保留配送、snapshot debt もない時点で true になります。dead な plugin は false です。取得時点の配送状態に限られるため、後続 event や実行中の tick、再試行待ちの宣言が存在する可能性は残ります。初期化の確認には `snapshots`、health、`pending_declarations` と必要な転送状態も合わせて確認してください。

behavior は 10 進でも 0x 前置でも書けます。RFC 8986 は codepoint を 16 進で振っているため、0x0013 を 10 進の 13 と書くと別の behavior を claim してしまいます。

## behavior の claim

plugin は登録時に claim する codepoint を宣言します。claim 済みの経路は built-in applier へ配りません。

- claim は all-or-nothing です。途中で失敗した plugin が behavior を半分だけ持つ状態を作りません。
- 衝突は配送時ではなく登録時に拒否します。
- codepoint 0 は behavior なしを意味するため claim できません。
- 標準化済みの codepoint は claim できません。受信側は codepoint を見ずに service SID から entry を作るため、Vinbero が originate しない End.DT46 や End.DX4 も正しく扱えています。これらを claim 可能にすると通常の L3VPN 経路が built-in から外れてしまいます。標準 codepoint は Vinbero が扱い、plugin には未割り当ての codepoint を使うのが運用上の規則です。
- plugin 用の codepoint は IANA の Private Use 範囲 (0x8000〜0x87FF) から選びます。本書と example でも 0x8001 を使います。0x8800〜0xFFFE は IANA の Reserved、0xFFFF は Opaque であり、private 用途の範囲外です。ただし claim 検査は 0、標準 codepoint、他 plugin が保持中の codepoint を弾く拒否リスト方式のため、これらの値も登録自体は通ります。
  VRF binding の `endpoint_behavior` に plugin 用として指定できる値は `0x8000`～`0xFFFE` です。0 は組み込みの動作を選びます。
  この範囲外の値を `--behavior` で claim できた場合、CLI はその値を VRF binding に使えないことを警告します。

claim は plugin が広告する側も制限します。plugin の広告が SID TLV に載せられる endpoint behavior は、登録で claim した codepoint か、family の既定値だけです。既定値は 0 か明示コードポイント (vpnv4 は End.DT4、vpnv6 は End.DT6) で、Vinbero 自身の VPN 広告と同じ wire 表現になります。composition の宣言では 0 を書けないため、明示した既定値も 0 と同じく扱います。受信側はこの codepoint で配送先を決めます。claim していない codepoint を許すと、別 plugin へ経路を流したり data plane にない behavior を付けたりできてしまいます。

未 claim の Private Use や他 plugin の codepoint、End.DT46 などの標準 codepoint を含む宣言は集合ごと拒否します。advertise と composition の宣言、binding 変更時の再導出、登録時の prune は同じ検査を通ります。claim を外して再登録すれば該当経路は withdraw されます。照合の粒度については [既知の限界](#既知の限界) を参照してください。

UPDATE で behavior が変わった場合も担当を切り替えます。built-in に渡していた path が claimed へ変わったら、以前の配送内容を withdraw として渡してから新しい UPDATE を plugin に配ります。

VPN の抑止は VRF 単位です。demux は built-in と同じ import RT の規則で、claimed path が入る VRF を求めます。どの VRF binding もその family を宣言していなければ global VRF が対象です。同一の family と prefix を持つ通常の path は、RD が違ってもその VRF では built-in に渡しません。headend の key が `{vrf, prefix}` であり、plugin が書く entry と同じ VRF で衝突するためです。通常の path を import する別の VRF があれば、そちらには built-in が設定します。2 つの tenant が同じ prefix を使っていて片方を claim しても、もう片方の経路は built-in に届きます。

1 つの claimed path を複数の VRF が import していれば、そのすべての VRF で抑止します。どの VRF も import しない claimed path は何も抑止しません。通常の path の UPDATE では抑止は解除されません。VRF の最後の claimed path が消えた時点で、残っている通常の path をその VRF へ再配送します。binding や import RT が変わったときの VPN RIB replay でも各 path の VRF を求め直し、抑止対象を更新します。VPN 以外の family は NLRI 単位で抑止します。

plugin が headend を書く VRF は plugin 側の設定で決まり、claimed path の import 先とは独立です。claimed path を import しない VRF に書き込んだ場合、built-in が同じ prefix の entry を持っていれば owner 衝突で失敗します。plugin が停止・復元失敗していても、claim を保持している間は built-in に切り替えません。

unregister と forget の Refresh では behavior claim を保持し、該当する保持経路の再広告を防ぎます。Refresh は扱いの変わらない path も渡し直すため、forget は委譲を持っていた plugin のときだけ実行します。Refresh は NLRI ごと (VPN では prefix ごと) にまとめた path を NLRI と source の順に並べます。先頭の path は配送済みでも渡し直し、配送を始める path もこの順で渡します。VPN では prefix が同じでも RD が違えば NLRI が異なるため、先頭は NLRI で決まります。宛先ごとに最後の広告だけを残す MUP などの applier では、最後に届いた広告と違う path が残ることがあります。

claim の解放自体は replay を起こしません。解放後は live 更新、Refresh、RIB replay が現在の claim と委譲に従います。これにより保持中の独自 behavior 経路も built-in に再配送され得ます。独自 path 自体の再広告は不要ですが、built-in は通常の service SID として扱うため、以前の plugin の転送規則は再現されません。

claim 取得時の明示的な RIB 再走査では、現在の demux に built-in への配送履歴がなくても withdraw を渡します。前の daemon が pinned map に残した状態も、plugin が引き継ぐ前に撤去するためです。on-demand の replay は登録済み built-in consumer の名前を指定し、live 配送と同じ path 履歴を使います。EVPN の import surface 拡大時の rescue もこの入口を使います。replay のみで入った別 RD や別 source の通常 path も、claimed sibling 到着時に撤去できます。

RIB の読み取りから適用までは同じ view lock で直列化します。登録に失敗して claim を戻した場合も、demux が保持する最新の path を再評価して built-in の担当を戻します。登録中に withdraw 済みの path は復活させません。live の claimed UPDATE でも配送履歴がない path へ cleanup の withdraw を渡します。RIB 再走査中に live 更新された path は古い走査結果で上書きしません。NLRI と source 単位の記録により、未変更の claimed path を見落とさないようにします。consumer の登録前に ledger だけが記録していた claimed withdraw も、未観測の通常 withdraw と区別します。

withdraw には path attribute が一切載らず、BGP は消える NLRI しか送りません。advertise 時の behavior が wire 上に存在しないため、demux は path 単位の ledger を持ちます。claim 済み behavior の advertise で NLRI と path を記録しておき、該当 path の withdraw を claim 済みとして扱います。route reflector 2 台や ADD-PATH で 1 つの NLRI が複数 path として届き複数回 withdraw されるため、記録は path 単位にします。

## capability

plugin は登録時に許可する操作を宣言し、host は対応する host function だけを link します。capability ごとの内容は [grant の一覧](#grant-の一覧) にあり、`mup` には `headend` も必要です。link は 2 段のうちの粗い制限であり、書き込み権限のない plugin には apply 関数自体を link しません。書き込み権限がある plugin では、複数の宣言種別で apply 関数を共有するため、種別ごとの権限検査を transaction 開始時に行います。

状態を変更せず診断に必要なため、`log` と `now_monotonic` は常に link します。`input_features`、`grants`、`query` も読み取り専用で権限を広げないため常に link します。

capability を一切与えない plugin も登録できます。観測と log 出力だけを行う plugin に向いており、capability 未指定時の安全な既定動作です。

## scope

capability は宣言の種類を、scope は共有 table のどの key に書けるかを決めます。公開値の key は plugin 名ごとに独立しているため、自分の名前の下に値を公開するだけなら `publish` のみで足ります。

scope が必要なのは、owner tag と lease が守れるのが他人の持つ鍵を上書きしないことだけだからです。headend map は LPM trie のためより長い prefix が lookup に勝ち、VPN 経路も受信側 PE で more specific が勝ちます。他人の鍵に触れずにより強い鍵を作れるため、object 単位の所有だけでは境界を守れません。

| 宣言 | 範囲 | 理由 |
|---|---|---|
| `local_sid` | locator 名の集合 | 宣言が locator 名を持ち、割り当ては `pkg/locator` が管理する |
| `local_sid` の decap_vrf | VRF 名の集合 | plugin dispatch の built-in decap を許可済み VRF へ縛る (advertise と同じ集合) |
| advertise の vpnv4 と vpnv6 | VRF 名の集合 | RD と RT を binding から導出する |
| advertise の ipv6_unicast | 許可された locator の配下、または `advertise_prefixes` のいずれかに完全一致 | 個別に許可すると locator の外のサービス用アドレスも広告できる |
| `headend` | trigger prefix の list。global VRF 以外は VRF 名の集合 (advertise と同じ集合) | prefix には縛れる名前が存在しない。VRF は宣言が名前を持つ |

加えて、plugin が所有する PROG_ARRAY slot を宣言します。headend は v4 と v6 で別の PROG_ARRAY を使うため、grant も別に指定します。v4 の slot 16 を渡しても v6 の slot 16 は許可されません。endpoint は 1 種類です。別 plugin の slot に entry を向けられると、相手 program が異なる aux layout を誤読するためです。

slot と locator は plugin をまたいで排他にします。同じ slot を 2 つの plugin に渡すと aux を取り違えるため、登録時に拒否します。locator も、別の plugin や built-in service SID の配下を指す広告を防ぐため排他にします。prune や restore に失敗した plugin は running registry から外れます。ただし state と claim が map に残るため、登録を削除するまで slot と locator も予約し続けます。残存する headend entry が指す slot も map から読んで併せて予約します。一方、prefix scope は排他にしません。operator が意図的に重ねる運用があり、実際の衝突は entry ごとの owner と lease が調停します。

locator の排他は名前単位です。別名で prefix を入れ子にした locator を別々の plugin に渡す構成は境界を保てません。広い locator を持つ plugin が、狭い locator 配下の SID も広告できてしまうためです。prefix の重なりの調停は `pkg/locator` 側の責務であり、登録時に実 prefix が未登録の場合もあるため、ここでは名前の排他に留めます。入れ子の locator を別々の plugin に割り当てない前提で運用してください。

### VPN 広告の導出

plugin は VRF 名だけを宣言し、RD と RT は host が binding から埋めます。経路を取り込む VRF を決めるのは RT であるため、RD だけを照合しても余分な RT を付ければ別の VRF に経路を注入できてしまいます。導出方式にすることでその経路を構造的に防ぎ、RD 表記揺れの正規化も不要にします。宣言に RD や RT が含まれていた場合は黙って無視せず拒否します。

ADVERTISE では、binding が受信専用で RD を持たない場合や、その family の export RT がない場合、その経路の広告を保留します。host が operator に代わって RD を決めることは難しく、RT が空ではどの peer も経路を import しないためです。

RT の導出が決めるのは import 先であり、実際の転送先は prefix-SID TLV の SRv6 SID が決めます。導出だけでは、VRF blue の plugin が blue の prefix に VRF red の service SID を付けられます。その結果、traffic を red へ流せてしまいます。同じ `locator.Manager` から built-in の auto-exporter や operator の service SID も確保されます。そのため、locator 配下という照合や locator 名の排他だけでは不十分です。

そこで VPN 経路の SID は、その plugin 自身が確保した live SID に限ります。照合は owner の live SID 集合を知る apply 経路で行います。plugin が `local_sid` capability を持たないか daemon が SID を確保できない構成なら、SID を指定した宣言を拒否します。daemon に VRF binding の参照先がない場合も、VRF を指定した宣言を拒否します。SID を確保できる構成と権限があり、対象 SID が未確保の場合は、次に local SID の宣言を適用した時点で照合し直します。next hop や grant 内の segment を縛らない理由は [scope が縛る軸と grant 内の自由](#scope-が縛る軸と-grant-内の自由) にまとめます。

### ADVERTISE の宣言を受け付ける単位

host は ADVERTISE の宣言を plugin が書いたまま保持し、経路を 1 つずつ wire の経路と照合します。宣言全体を拒否して前の宣言を残すのは、宣言自体に誤りがある次のような場合です。

- 解釈できない経路や、同じ key の経路が重複している場合 (family の key byte より後だけが異なる opaque NLRI は同じ key とみなします)
- family や VRF が scope 外、endpoint behavior が未 claim、quota 超過、宣言時点で binding の上限超過、opaque NLRI への RD 記述

経路を出せない理由が plugin の外の状態にある場合は宣言を受け付け、該当経路だけを待たせます。VRF の binding や locator が未登録の場合や、SID を未確保の場合が該当します。key を別の producer が保持中の場合や、binding の値を入れた経路を BGP や encoder が拒否した場合も含みます。公開前に staged になった宣言は commit で 0 を返しているため、公開時点で拒否された場合は host が保持し、worker の timer で再試行します。適用できるか新しい宣言に置き換わるまで `pending_declarations` に数えます。

拒否した ADVERTISE を保留している間に binding を変更すると、host は古い経路を withdraw するだけで新しい経路は広告しません。COMPOSITION を拒否した場合は、保留中も受け付け済みの経路に binding の変更を反映します。たとえば RD を変更すると、古い RD の経路を withdraw して新しい RD で広告できます。

公開後の ADVERTISE や COMPOSITION の commit で、宣言を受け付けても未完了の処理があれば 4 を返します。宣言した経路がすべて広告済みでも、古い経路の withdraw や転送の書き込みが失敗した場合は 4 になります。Go では、宣言を送り直す前に `cplane.Accepted(err)` で受け付け済みか確かめてください。host は失敗理由を log に残し、残りの処理を再試行します。

host は受け付けた宣言を、その時点の binding、locator、local SID と照合します。replay の開始時に拒否した ADVERTISE の保留を解くと、受け付け済みの宣言のうち広告できる経路を再び広告します。たとえば 2 つの VRF が同じ key を使い、広告中の経路が指す SID を手放したときは、もう一方の経路を広告できます。別の VRF の binding を編集してもこの経路は戻ります。割り当て待ちの SID が次の local SID 宣言の適用後も見つからなければ、その SID を指す経路を宣言から除きます。

内容が変わらない経路は広告を続けます。SID を解放する前には、その SID を指す広告中の経路をすべて withdraw します。LOCAL_SID の再試行を待つ間、解放予定の SID を指す経路は、すでに withdraw したものも含めて新たに広告しません。replay で解放を取り消すか新しい宣言で置き換えると、次の照合で広告できる経路を戻します。

BGP 処理の失敗は最初に 1 秒以上待ってから再試行し、失敗が続くたびに 1 分を上限に待ち時間を倍にします。無関係な SID の変更ではこの待ち時間は変わらず、新しい経路の宣言を受け付けたときは前の待ち時間を引き継ぎません。再登録時に新しい scope から外れた経路はすぐに withdraw し、lease が解放されると待っていた worker が起きます。1 経路の処理が失敗しても無関係な経路の処理は続けます。未完了の処理がある受け付け済み宣言は、経路数によらず owner ごとに 1 件として `pending_declarations` に数えます。binding、locator、local SID を待つ経路も対象であり、それらの変更時に照合し直します。

新しい宣言で経路を別の VRF に移しても、wire 上の key が変わらず元の binding と転送が有効なら、その場で更新できます。複数の VRF が wire 上の同じ key を使う場合、host は 1 経路だけを選びます。選ばれなかった経路や、VRF の prefix 上限を下げたために外れた経路は宣言に残し、`suppressed_routes` (`vinbero plugin cplane stats` の `SUPPRESSED` 列) に数えます。これらの経路だけでは戻り値 4 や適用待ちにはならず、再起動時の復元も待たせません。binding の変更で再び広告可能になることがあります。

### scope が縛る軸と grant 内の自由

scope が縛るのはどの traffic を扱えるかであり、grant の中で経路がどこへ向かうかは縛りません。境界を跨げる値だけを scope で抑える設計です。

next hop は grant 内の自由に当たります。VPN 経路の next hop は import した peer が到達性を解決するためのものです。encap source は locator address であって BGP transport とは限らないため、daemon 側で妥当な推測ができません。next hop を locator に縛ると正当な interop 構成を壊すため自由にしています。VPN SID を locator に閉じ込めるのは、SID が別 VRF の decap へ逃げて VRF grant を跨げるためです。next hop にはその跨ぎがありません。

自由なのは指す address の選択だけです。受信側が受け取らない値は宣言時点で拒否します。VPN 経路や IPv6 unicast 経路の multicast next hop や zone 付き `::` などが該当します。prefix と SID の条件も含め、規則は operator の RPC と同じです。具体的な規則は [広報と取り消し](srv6_bgp.md#広報と取り消し) を参照してください。

同様の理由で、plugin が許可された locator の配下に組む segment list の中身も grant 内の自由です。segment はすべて自分の locator に属するため、個々の segment を scope で照合しません。segment list が built-in state の layout を跨いで別 VRF の decap を起こす問題は data plane 側の課題です。この問題は shared map の分離と aux discriminator で抑えます。この境界の設計は [data plane 境界と aux](#data-plane-境界と-aux) を参照してください。

binding の `MaxPrefixes` は plugin の広告にも適用します。VRF を渡すことで無制限の広告を許さないためです。

binding を編集すると、host は最後に受け付けた ADVERTISE または COMPOSITION の宣言からその VRF の経路を再導出します。主な振る舞いは次のとおりです。

- 上限引き下げで溢れた経路は withdraw し、unbind で降ろした経路は再 bind 時に戻します。
- 同じ RD を持つ 2 つの VRF が同じ prefix を宣言した場合、wire にある経路を残し、どちらもなければ VRF 名が先の経路を広告します。
- RD 変更による key 移動で他 plugin との衝突や BGP 広告失敗が起きた場合、その key は worker が再試行し、成功まで `pending_declarations` に数えます。他経路の再導出は止めません。
- plugin が local SID を手放して降ろした経路は、宣言に残っていても戻しません。withdraw に失敗した場合は SID も残るため宣言からも外しません。
- 再登録時に状態を保持する条件を満たす場合 ([動いている plugin の再登録](#動いている-plugin-の再登録))、新しい instance が前の宣言を引き継ぐため、unbind で降ろした経路も再 bind 時に戻ります。
- capability 喪失、scope 外、SID 解放、未 claim behavior で広告できなくなった経路は再登録時に withdraw して宣言から外します。後で scope を広げても再宣言まで戻しません。binding や locator の登録、未確保 SID を待つだけの経路は引き継ぎます。scope を狭めて該当経路を含む登録済み locator がなくなれば、未登録 locator が残っていても宣言から除きます。
- 全経路の withdraw に失敗した場合、その責務は plugin が負います。input policy のない plugin を再登録すると、引き継いだ経路を再導出する前にその withdraw を実行し、失敗すれば再登録自体を失敗させます。状態を保つ input policy 付き instance はその withdraw を再試行します。ADVERTISE の再導出失敗とは異なり、新しい instance が現在の binding で再導出します。

host は登録をまたいで owner ごとに commit に連番を付けます。前の instance が稼働中に新 instance が用意した宣言には、公開時に commit 順で番号を付けるため、公開後の commit が公開前の宣言に優先します。引継ぎ中の binding 編集は引継ぎ完了後に反映します。owner の状態を消すと、それより古い宣言は再試行 queue 内のものも含めて無効になります。

ADVERTISE と COMPOSITION のうち、host が受け付けた最新の宣言が経路を決めます。composition を受け付ける前に、host は権限や key 重複、headend の所有者と lease、MUP gate を検査します。quota も対象であり、key 付き group の headend や uplink、peer、MAC entry を含めて確認します。拒否した場合は前の宣言が有効なままです。path 集合や probe 先の上限で拒否された場合は宣言し直してください。それ以外の理由で拒否された composition は、同じ種類の次の commit が届くか replay が始まるまで host が再試行します。

host は composition の転送を書き込む前に、宣言から外れた経路を withdraw します。既存の転送を削除または上書きする可能性がある場合は、値が変わる経路の古い広告も先に withdraw します。withdraw に失敗したら、成功するまでその composition の転送は書き換えません。新しい経路と値が変わる経路は転送を書き込んでから広告し、内容が変わらない経路は広告を続けます。書き込みの再試行は replay 中も続きます。後から ADVERTISE で宣言すると経路だけが入れ替わり、先の composition の転送を再試行しても元の経路には戻りません。

replay 中も受け付けた経路には binding の変更がすぐ反映され、前 instance から引き継いだ経路も同様です。入力を失うと宣言を捨て、転送の再試行を取り消します。SID の drain が期限を迎えると、その SID を使う経路を withdraw します。manager は binding の変更を owner ごとに記録し、引継ぎ後に未反映分を新しい instance が処理します。

### headend の VRF と prefix

正しい形式の HEADEND_V4 や HEADEND_V6 の宣言では、追加できない場合でも宣言から外れた owner の entry は削除します。所有者や lease の衝突、quota や map 容量の不足による失敗でも同様です。host は拒否を通知し、追加も更新も行いません。quota を引き下げた後も、削除だけなら残数が上限を超えていても適用します。形式に誤りがある宣言では何も変えません。group や composition を拒否したときは従来の転送を残します。ただし MUP controller が `prune_mup_on_refusal` で求めた撤去は適用します。

`headend_v4_map` の key は `{vrf_id, prefix}` です。plugin は entry ごとに VRF を名前で宣言でき (`PluginHeadendEntry.vrf`、SDK の `HeadendEntry.VRF`)、省略または `global` で global VRF (vrf_id 0) になります。global VRF 以外は、scope の VRF list に含まれていなければ集合ごと拒否します。この list は advertise や local SID の decap_vrf と共通です。名前は apply 時点で vrf_id に解決し、存在しない VRF は集合ごと拒否します。宣言が VRF を作成することはありません。

input policy を持つ plugin (composition) の宣言と公開前の宣言は、ほかの失敗と同じく host が保持して次の event で再試行します。それ以外は保持しないため、VRF の作成後に plugin から宣言し直します。名前解決から map 書き込みまでの間は VRF の削除を止めるため、削除済み VRF の id に entry が残ることはありません。composition でもこの間に BGP や service の処理を挟みません。

同じ prefix を global VRF と別 VRF に宣言すると 2 つの entry になります。data plane は入口 AC の VRF でパケットを引くため、tenant 側から来るパケットを encap する entry はその VRF に宣言します。この仕組みは [headend entry の VRF](vrf.md#headend-entry-の-vrf) を参照してください。MUP composition の uplink gate も uplink instance の VRF に置きます。一方、MUP composition の downlink は通常の headend entry として entry が指定する VRF に入ります。共有 MUP controller は `downlink_vrf` 設定の VRF を指定し、未設定なら global VRF を使います。built-in applier が ST1 の downlink を import 先 VRF に置く点については [経路合成の example](../../../sdk/examples/cplane-route-composition/README.ja.md#転送を有効にする) を参照してください。

host は headend の VRF 対応を `input_features` の bit 2（`FeatureHeadendVRF`、mask 4） で示します。field を知らない古い host は VRF を無視して global VRF に書いてしまいます。SDK はこの bit がない host には VRF 指定の宣言を送らず、宣言時点で `ErrNoHeadendVRF` を返します。VRF を指定しない plugin は bit に関係なく動きます。SDK を使わず wire を組む plugin は自分でこの bit を確かめてください。

prefix には縛れる名前がなく locator も key に入らないため、operator が prefix を列挙します。prefix 検査はどの VRF の entry にもかかります。未指定なら headend 宣言を拒否するため、`::/0` の catch-all は書けません。

scope を縮めて VRF を list から外すと、登録時の prune がその VRF の entry を消します。名前を失った VRF の entry も範囲外として消します。

plugin の headend entry には `args_offset` がありません。最後の SID のその位置に Args.Mob.Session を書く H.M.GTP4.D と H.M.GTP6.D は mode として拒否します。offset 0 で書くと SID の locator が上書きされるためです。これらの entry は Headendv4Create や Headendv6Create で作成してください。

将来は、claim した behavior で配送された経路の prefix を scope の要素として扱えるようにする余地を残しています。現時点ではこの方式を採用していません。demux の絞り込みが family と claim だけで import RT を見ず、配送集合が built-in 対象より広いためです。withdraw や restart で変化する派生状態であることも理由です。

### scope の検査位置

scope は chunk を decode した時点ではなく、集合を apply する時点で検査します。scope が参照する locator や VRF binding は daemon 起動後に RPC で登録されます。restore された plugin がそれらより先に宣言するのは普通に起きます。apply 時に失敗させれば、既存の retry 機構でそのまま修復できます。

範囲外の要素が 1 つでもあれば集合ごと拒否します。宣言は集合全体についての表明であり、残りを部分適用すると plugin が意図しない状態を入れてしまうためです。

### capability の削除と scope の縮小

scope を縮小しても plugin の desired-set 宣言だけでは修復できません。同じ宣言を送り続けると集合ごと拒否されて reconcile が動かず、広い scope の下で書いた状態が残るためです。そこで host は再登録時だけでなく restore 時にも、範囲外の状態を prune します。headend は残る許可部分集合を desired set として適用し、local SID は削除対象の名前だけを選んで残す SID の再作成を避けます。残す SID 数が `max_local_sids` を超えていても、保有数より減る方向なら quota は prune を拒否しません。

capability を削除した場合も、権限を失った plugin は空集合の宣言すらできないため、host が該当種の状態を撤去します。local SID を解放する前には、その SID の広告を withdraw し、その SID 宛ての headend が残っていれば消します。どちらかに失敗した場合は SID と割り当てを残します。

input policy を持つ plugin の再登録で headend の prune に失敗すると、host は map を読み直して 1 回再試行します。許可された出力だけを残す処理に失敗したときは owner の出力をすべて撤去し、成功すれば登録を続けます。この場合、許可された出力も replay で書き直すまで使えません。

headend は BPF map の owner 記録から、local SID は live 集合から列挙します。store 有効時は SID inventory が guest 起動前に復元されるため、再宣言前でも scope 縮小で local SID を撤去できます。広告集合は session 再起動で失われ、plugin の宣言から作り直します。store 無効時や inventory 導入前の制約は [既知の限界](#既知の限界) に記載しています。

manifest の format version は該当項目の最大値になります。

- 既定は 2
- input policy があれば 3、native は 4、SR Policy は 5、probe は 6
- host grant は 7、map は 8、公開値は 9、map 読み取りは 10

daemon は未知の version や scope を持たない version 1 の manifest を拒否します。このとき状態は pinned のまま残し、plugin を unrestored に落とします。behavior claim は version に関係なく予約し、該当 codepoint の経路を built-in に渡さず withhold します。

全件撤去へ切り替えた場合を含め、撤去に失敗したら登録自体も失敗させます。このとき store や claim、registry の食い違いを防ぐため、新しい登録を保存して次回の起動時に prune を再試行できるようにします。behavior claim は新しい集合のまま保持します。plugin は running registry から外して unrestored に記録するため、operator は `unregister` で撤去を再試行できます。

## plugin から見た登録内容

claim、family、capability、scope は登録時に operator が一度だけ指定します。plugin が同じ値を設定にも持つと二か所の不整合に気付けないため、`configure` 内で `grants` を呼んで自分の登録内容を読めます。設定ファイルには plugin 固有の項目だけを記述してください。

この `grants(ptr, cap)` は `PluginGrants` (`proto/vinbero/v1/cplane_plugin.proto`) の encode 済み bytes を guest の buffer に書き込み、message の長さを返します。`cap` が足りなければ何も書かずに必要長を返すため、guest は buffer を広げて呼び直します。buffer が guest memory の外なら -1 を返します。host 関数から guest の `alloc` を呼び返さない設計にしているのは、再入を許さない言語 runtime に対応するためです。内容には capability、family、claim した behavior が入ります。locator、VRF、headend prefix と各 slot も含まれます。family 以外の空 list は無指定を、family の空 list は既定 family (grant があれば `ls` を含む) を表します。値は instance の間は固定で、再登録すると新 instance が新しい値を読みます。

native backend では adapter が同じ bytes を decode して共有 controller に渡します。WASM と native で取得できる値は一致します。

grants は plugin へ情報を伝えるためのものであり、権限そのものではありません。host は宣言のたびに登録内容で権限を検査するため、plugin が grants を誤読しても書ける範囲は広がりません。設定と grants の食い違いを `configure` で検出して失敗させれば、operator は登録時点で誤りに気付けます。

WASM guest の `configure` が 0 以外を返すと、登録は `INVALID_ARGUMENT` で拒否されます。error には guest が `configure` 内で最後に出した warning または error の log 行が、有効な UTF-8 で 512 byte 以内として含まれます。Go SDK は `Configure` が返した error をそのまま log に出力します。log の rate limit で出力されなかった行も同様に拾われ、制御文字や改行類は空白に置換されます。trap や timeout による失敗は `INTERNAL` となり、同じく最後の log 行を含みます。native controller の error はそのまま返ります。

`grants` を import しない guest (Go SDK で `guest.Grants()` を呼ばない場合) はこの関数と無関係に動きます。import した guest は、`grants` を提供しない古い host では起動前に拒否されます。

MUP と EVPN の context input envelope には grants を入れず、次の値を運びます。

- host が経路を絞り込む context の割り当てと、operator の payload
- host が一度に渡す path の上限 (input policy の `max_paths`、既定 4096、最大 65536)
- WASM instance の call timeout: 正の値はミリ秒単位で記録し (1 ms 未満は切り捨てて最小 1 ms)、0 は host の既定値を使います。
- context ごとの MUP 出力 scope (`PluginInputContext.mup_output`、grants には含まれない委譲 route type、`endpoint_prefixes`、`teid_prefixes`)

host は grants や `mup_output` の範囲外 entry を 1 つでも含む composition を全体で拒否します。そのため MUP composition controller は対象外の entry を除いて適用し、最初に除いた時点で log に出します。1 revision で 8 件を超える分は件数のみを記録します。envelope が `max_buffer_bytes` を超える場合、host は call timeout より先に `mup_output` を外します。このとき guest は ST2 委譲や endpoint、TEID の検査を host 側に委ねます。

MUP controller は `prune_mup_on_refusal` を指定して、差し替えとは別に撤去を求められます。受け入れ済みと新しい composition の両方がこの指定を持ち、headend と MUP uplink だけを含む場合が対象です。この条件では、quota や所有権で差し替えを拒否しても宣言から消えた session だけは撤去します。残す session は前の値を保ち、revision 全体の適用を再試行します。なお、非対応の古い host はこの指定を無視し、経路広告や EVPN には適用しません。

context grant の `route_targets` は binding の RT と [同じ形式](srv6_bgp.md#rd-と-rt-の書き方) で書きます。host は経路の extended communities 属性の 8 byte 値と照合します。IPv6 address 管理者の route target (RFC 5701) は別属性となるため一致しません。範囲外の番号と同じく登録時に拒否します。

SDK の `routes.View` は、制限を明示しないと envelope の `max_paths` に合わせて保持 path 数と byte 数 (1 path あたり 2 KiB、最小 8 MiB) を決めます。`resolve.Engine` の評価 work 上限は、WASM では call timeout に連動して 1 秒あたり 2^18 単位です。既定の 2 秒で 2^19 単位となり、`call_timeout_ms` に比例して最大 2^31 - 1 まで増えます。上限を超えると中断される代わりに入力不完全を報告します。native controller や call timeout を含まない古い envelope では 1 path あたり 256 単位 (最小 2^20) を維持します。memory 上限が path 数に対して不足すると、guest は out of memory で trap して再起動を繰り返します。memory 上限と `max_paths` は合わせて調整してください。

WASM memory 上限 (`settings.cplane_plugins.limits.max_memory_pages`) と各状態の quota (`settings.cplane_plugins.quotas.max_headend_entries` など) は別の設定です。4096 を超える session を扱う MUP controller では quota も引き上げてください。1 回の宣言 (1 transaction) に入れられる entry 数は対応する quota に合わせ、下限 4096、上限 131072 です。無制限 quota でも 1 回の上限は 131072 に留まります。公開値の宣言にはさらに topic ごとに 65536 件の上限があります。local SID 宣言は quota 引き下げ後も手持ち集合を再宣言できるよう、保有 SID 数まで入れられます。

宣言の大きさは wire の byte 数ではなく、復号時に host が確保するメモリ量で数えます。空の entry でも復号後は 100 byte を超えるためです。従来の wire 上限は許容 entry 1 件あたり 512 byte で、下限は 16 MiB です。復号時の上限はその 2 倍に entry 1 件あたり 6144 byte を足した値です。既定の quota では、上限 4,096 件の種別で 56 MiB、composition で 80 MiB、`MAP` で 896 MiB です。通常の protobuf encoder 出力であれば以前の上限に収まった宣言は今も収まり、未知 field の詰め込みなどの異常な入力だけを復号前に拒否します。

`max_paths` を送らない古い host やそれを知らない古い SDK で作った guest は、既定の 4096 path のままになります。4096 を超える経路を扱うには、host と guest の両方を対応版にしてください。

## 登録時の検証

module は allowlist で検証します。

- import は `vinbero` と `wasi_snapshot_preview1` のみを許可し、関数名と signature を検証します。host が定義しない関数を import する module は実行前に拒否します。
- WASI は Go runtime 用に時計、乱数、期限内の sleep を提供します。host の環境変数、引数、filesystem mount、socket は渡さず、stdin は EOF、stdout は破棄します。`max_memory_pages` は guest の linear memory を制限しますが、WASI の `poll_oneoff` が host で確保するメモリは対象外です。`random_get` も call timeout を過ぎても処理終了まで戻りません。stderr は各 export 呼び出しの先頭 4 KiB だけを保持し、trap や timeout などの失敗時の error に添付します。通常の診断には rate limit 付きの `vinbero.log` を使ってください。
- memory は guest が定義して export する 1 つだけを認め、imported memory は拒否します。
- 必須 export が signature まで一致することを確認します。
- ABI version が一致することを確認します。
- `_start` の自動実行は無効化し、reactor initializer だけを host が明示的に呼びます。

capability と scope の食い違いも登録時に拒否します。scope を一部だけ宣言しながら、granted した capability に必要な書き先指定が欠けている組は登録時点で弾きます。locator だけを指定して `headend` を要求するような運用誤りが該当します。`--capability map` と map 名（`--map`）は必ず一緒に指定します。
scope を省略しても、`publish` があれば自分の名前で公開でき、`evpn` があれば `--input-policy` で委譲された BD の EVPN 転送状態を書き込めます。それ以外の共有 table への書き込みはできません。

購読 family や input policy の grant に `ipv4_unicast` を書いた登録も拒否します。経路が届かず、購読では snapshot も毎回失敗するためです。検査は claim 取得や plugin build より前に行います。拒否された upgrade は稼働中の版や claim、広告、store のいずれも変更しません。

登録を拒否した RPC の code は、修正すべき主体ごとに分かれます。

| code | 拒否の理由 |
|---|---|
| `INVALID_ARGUMENT` | 登録の内容の誤り。名前、family、module、plugin が受け付けない config、input policy (route target の無い grant、未知の family、範囲外の値など)、委譲に要る capability や scope の不足が当たる。内容か、それが前提とする daemon の設定を直さない限り通らない。 |
| `FAILED_PRECONDITION` | 要求したものを別の登録が持っている。behavior、slot、locator、委譲の衝突と、登録されている、または unrestored の plugin の input policy の変更が当たる。持っている側を `unregister` すれば、この理由では拒否されなくなる。起動時に plugin store の directory を作れなかったときも、plugin のすべての呼び出しがこれを返す。message は path を示し、使える path で再起動するまで続く ([persistence.md](persistence.md))。 |
| `PERMISSION_DENIED` | native plugin が設定で無効になっている。 |
| `UNIMPLEMENTED` | daemon の BGP が無効になっている。登録以外の control plane plugin の RPC も同じ code を返す。 |
| `INTERNAL` | 上のどれでもない失敗。daemon 側の失敗のほか、module や native controller が panic や call の期限切れなどで初期化や configure を最後まで実行できなかった場合も含む。 |

登録検査は要求内容 (family、input policy、scope) を先に、backend の可否を次に、他 plugin との衝突を最後に検証します。native が無効な daemon でも、内容の誤りがあれば `PERMISSION_DENIED` より先に `INVALID_ARGUMENT` が返ります。

### 保存した登録が今の検査を通らないとき

restore でも同じ検査を行うため、daemon の更新や設定変更によって以前の登録が通らなくなることがあります。`ipv4_unicast` を含む旧 manifest や、設定から外した opaque family を使う manifest が該当します。再ビルドで identity が変わった native 登録も同じです。その plugin は起動せず、`stats` の unrestored 枠と log に理由が表示されます。behavior claim や built-in からの委譲、pinned state と manifest は残ります。対象経路が built-in へ流れることは防げますが、復旧するまで更新も止まります。

input policy 全体を解釈できない場合も、host は委譲範囲に関わる項目だけを読んで委譲を保ち、warning を log に出します。読めない list があれば絞り込みを外し、grant が欠けていれば委譲可能な family 全般とみなして安全側に倒します。ただし対象は context の bridge domain または VRF と MUP 経路種別に限ります。manifest の JSON 自体が壊れていて読めない場合は委譲を保てません。

復旧手順は原因によって異なります。設定から外した opaque family が原因なら、設定に戻して daemon を再起動すればそのまま restore されます。`ipv4_unicast` などの誤りがある場合は次のように対処してください。

- 購読 family だけに書いていた場合は、`--family ipv4_unicast` を外して同名で登録し直します。唯一の指定だった場合は必要な family を指定するか、`--family` を省いて既定 family を購読します。
- input policy の grant に書いていた場合は、先に `unregister` します。残っている input policy と異なる policy での上書き登録を拒否するためです。`unregister` で転送状態、広告、claim、委譲を解放した後、grant を直して再登録してください。再登録までは委譲経路を built-in が扱い、claim していた behavior 経路も後続の更新や Refresh や RIB replay で built-in に渡ることがあります。

native の登録は受け付けた daemon の identity (`identity.go` が管理する Go version、`go.mod`、`go.sum`、`sdk/go/cplane`、`pkg/cplane/native` の本番ソースの hash) を保存します。これらを変えてビルドした daemon は保存済み native plugin の restore を拒否し、`stats` と log に `native implementation identity changed` と表示します。実装 version 自体が消えた場合は `native implementation ... unavailable` になります。WASM plugin には影響しません。登録時と同じ flag で同名再登録すれば、稼働中 daemon の identity で更新されます。

使わなくなった plugin は `unregister` で取り除きます。
復元に失敗した plugin で、vinberod が管理する転送状態が残っていなければ、`forget` も使えます。
どちらも store からの削除後に claim と委譲を解放し、委譲していた経路を built-in に返します。ただし、委譲経路と同じ NLRI に claim していた behavior の path も残っている場合があります。その場合、その NLRI は次の更新か RIB replay、別の Refresh まで built-in に届きません。

## claim と built-in state の関係

claim は demux の配送先を決める述語です。claim が立つ前に届いた経路は built-in applier が通常の service SID とみなします。結果として、built-in 自身の owner で install されてしまいます。そのままでは plugin が同じ prefix に書こうとしても owner 衝突で弾かれます。そこで claim の取得と解放を経路の流れと整合させます。

- 起動時は store にある plugin の behavior を demux 開始前に予約します。demux 開始時の RIB replay より前に予約しないと、built-in が誤って install してしまうためです。restore に失敗した plugin の claim も巻き戻さず保持し、実装のない codepoint の経路を built-in に渡さないようにします。
- claim 取得後の retract は、plugin の build と subscribe が完了してから実行します。admission で弾かれた module のために既存経路を built-in から消してしまわないようにするためです。
- unregister では [lifecycle](#lifecycle) の手順に従い、owner 状態の flush 成功後に claim を解放します。取得時と異なり、解放時に独自 codepoint の path を built-in へ流し直しはしませんが、解放後の更新や同一 prefix の別 path の変化で再評価された経路は built-in に渡ります。一方、claim により VRF から締め出されていた同一 prefix の通常 path は、解放時点で built-in へ渡します。unregister では flush が先に行われるため、plugin と built-in の owner 衝突で誤った entry が残る事態を防げます。ただし built-in は自身の規則で適用するため、旧 plugin の mode や segment list は再現されません。
- claim の寿命は plugin の状態の寿命に揃えます。状態が map に残る間 (restore 失敗時など) は built-in へ渡さず、状態が消えた後 (unregister の flush 後) に通常の経路へ戻します。この対応が崩れる例外と対処は [lifecycle](#lifecycle) の表にまとめます。
- restore 失敗で残った plugin は `vinbero plugin cplane stats` の別枠と起動時の info log に表示します。drain 中の local SID があれば、自動で終わる最も早い時刻とともに同じ枠に並べます。`held` の drain や起動後に一度動いた plugin の drain には時刻が出ず、稼働か unregister まで残ります。戻さない場合は `vinbero plugin cplane forget` で claim、委譲、store の登録を削除できます。`--force` で headend だけを残す場合を除き、inventory が残ると `FAILED_PRECONDITION` で拒否されるため `unregister` を使ってください。`forget` は map の状態には触れません。未存在の unrestored 名には `NOT_FOUND`、不正な名前には `INVALID_ARGUMENT`、store からの削除など daemon 側の失敗には `INTERNAL` を返します。
- claim 取得時点で RIB 内に該当 behavior の経路があれば、built-in applier へ withdraw として配り直します。この配り直しは withdrawal ledger に記録しないため、後から届く本物の withdraw を処理済みと誤判定しません。

## 広告の所有権

lease は plugin 同士の所有権を調停します。その下の層では、GoBGP session が 1 NLRI あたり local path を 1 本しか持たないため、経路を出した producer を記録します。lease 衝突は送信前に拒否され、producer 衝突は誤って lease を手放した際に他 plugin の経路を守ります。

session は auto-advertise exporter や operator RPC とも共有します。Vinbero 自身の originator にも producer 名 (`vinbero:export` と `vinbero:operator`) を与えています。plugin の producer 名は owner tag であり、`vinbero:` 前置とは衝突しません。producer 名を持つ view は名前を運べる操作面だけを提供し、無名で書けてしまう操作が誤って通らないように session の embed を避けています。

session 側で producer を記録し、withdraw は自分が出した経路だけに効くようにしています。重複した advertise も拒否し、先に出した producer の経路を保持して後発側へ理由を返します。

### VRF の auto-advertise を plugin の SID で出す

plugin が `advertise` で出すのは plugin 自身が宣言した prefix です。VRF の kernel table に出入りする経路 (CNI が追加する pod の /32 など) を plugin の behavior で広報できます。その場合は、VRF binding の `endpoint_behavior` に plugin が claim する codepoint を指定します。すると auto-advertise exporter (`vinbero:export`) が plugin の SID と codepoint で広報します。広報の仕組みは [広報と取り消し](srv6_bgp.md#広報と取り消し) を参照してください。plugin に `advertise` capability は不要で、plugin の quota にも数えません。

exporter が選ぶ SID は、次の条件をすべて満たすものです。

- binding の codepoint を claim している plugin が確保した local SID である
- `decap_vrf` が binding の VRF と一致する
- argument を持たない (`argument_len` が 0 で、headend が埋めて使う argument 付き SID は対象外)
- global scope の IPv6 unicast address である (link-local、loopback、multicast は対象外)
- data plane への install が完了している (再起動直後の未再宣言 SID は対象外で、[local SID と daemon 再起動](#local-sid-と-daemon-再起動) を参照)
- dispatch 先の endpoint slot に plugin の XDP program が入っている

条件をすべて満たす SID がちょうど 1 つのときだけ広報し、0 個または 2 個以上なら広報済みの経路を取り消します。すべての条件を満たす SID だけを数えるため、program 未登録の slot を指す SID が混ざっていても影響しません。built-in の End.DT4 / End.DT6 へはフォールバックしません。plugin の SID の install・撤去や claim 変更のたびに exporter が見直すため、binding と plugin の登録順は問いません。SID 撤去や slot の program 削除では、dispatch や program を消す前に経路を取り消し、失敗すれば撤去を中止します。

plugin 側は local SID を `decap_vrf` 付きで確保し、同じ codepoint の経路を受け取って headend に書くだけです。例として `sdk/examples/cplane-custom-behavior` は `capabilities` に `headend` と `local_sid`、config に `{"routing":{"decap_vrf":"tenant-a","headend_vrf":"tenant-a"}}` を渡すとこの構成で動作します。host は [headend の差分適用](#headend-の差分適用) で差分だけを map に書くため、/32 が 1 本増減してもほかの entry は書き換わりません。

## 経路の配送

GoBGP の watch は daemon ごとに 1 回だけ開き、各 consumer は demux (`pkg/bgp/demux`) に登録します。組み込み consumer の配送履歴は demux 側で管理します。VPN は family と prefix、他 family は NLRI を集約キーとして状態遷移と callback を直列化します。

group 内のどの path も claim されていない間は、各 event で自身の path だけを判定します。多数の VRF に跨る prefix でも、path 数に比例する負荷増は起きません。他 path の claim は、claim や委譲が変わった後の次の event、Refresh、RIB 再走査で読み直します。input policy 付き plugin による委譲 matcher が有効な間は、event ごとに再評価します。VRF の import RT など、demux から見えない設定に依存し得るためです。

demux は次の 2 つの規則を適用します。

- local-origin path は live stream と snapshot replay の両方で落とし、自ノード発の経路が還流して self-pointing な状態になるのを防ぎます。
- consumer が宣言した family だけを配ります。受信経路が consumer に届かない `ipv4_unicast` を宣言した登録は拒否します。

配送は plugin ごとの worker goroutine で行います。BGP watch goroutine を block させないため、handler は queue へ積んで即座に返り、溢れた event は drop して `Manager.DroppedEvents` に数えます。queue が受け付けなかった LOCAL_SID 通知は数えず、次の配送前に再送します。

drop が起きると desired-set consumer の view に欠損が生じます。host は snapshot debt を記録し、RIB から view を再構築します。replay は plugin ごとに 1 本だけ専用 goroutine で走らせ、登録 lock を持たないため unregister や他 plugin の登録を待たせません。なお、`Manager.WaitIdle` と `Manager.WaitRestored` は replay 完了まで待ちます。snapshot の配送は drop せず block します。

replay 中に届いた live event は worker が保留し、snapshot と end of replay を積み終えてから流します。これにより snapshot の古い写しが新しい update を追い越すことを防ぎます。保留は path ごとに最新 1 件だけを保持し、取り下げや policy 不一致の経路は位置を保つため別枠を使います。保留の上限 (256 件) を超えて溢れた replay は公開せず、100 ms から最大 5 秒まで倍増する待ち時間を置いてやり直します。

replay の先頭には start of replay を置きます。replay には消えた経路が現れません。plugin は start of replay でその source の view を破棄します。続く event から view を組み立て直し、end of replay まで宣言を待ちます。

live event の queue があふれると、修復のための replay が始まります。先に待っている更新を後続の更新が追い越さないよう、worker は保留分を queue へ流し出す間も新着の event をいったん保留に入れます。この流し出しでは queue の空きを待ちますが、最後の 1 回だけは空きを待たずに進みます。保留分があふれた場合は、host が公開を見送り、間を置いてやり直します。

```mermaid
flowchart TD
    H["新着を保留"] -->|開始| R["RIB を再送"]
    R -->|終了| D["保留順に配送"]
    D -->|完了| P["公開"]
    D -->|欠落| W["後で再試行"]
```

### BGP-LS の topology を受け取る

plugin は [RFC 9552](https://www.rfc-editor.org/rfc/rfc9552.html) および [RFC 9514](https://www.rfc-editor.org/rfc/rfc9514.html) に基づき、BGP-LS speaker が広告した topology を読めます。
[peer の families](configuration.md#bgppeers) に `ls` を加え、input context の grant に `ls` と受信元の peer を指定します。
peer は address か prefix で指定し、route target と経路の prefix は指定できません。
unnumbered peer には `fe80::2%eth0` のように interface の zone を付けた link-local address を指定します。指定した interface だけを対象にします。
grant がない状態で `--family ls` を指定すると登録は失敗します。`--family` を省略した場合も、LS を受け取れるのは grant がある場合だけです。plugin を登録しても peer との session は変わりません。

host は `input_features` の `FeatureLS` (8192) で対応を示し、`bgp_path` で topology を渡します。
[srpce の例](../../../sdk/examples/cplane-srpce/README.ja.md) は Node と Link の広告を読み、書き込み権限なしで最短経路木を求めます。
SR Policy を宣言するには、`make cplane-srpce` でビルドした `cplane-srpce-policies.wasm` を登録し、JSON で intent を渡して `sr_policy` と対象の color・endpoint prefix を許可します。
host は設定を読む前に書き込み用の import を検査するため、読み取り専用の場合は `cplane-srpce.wasm` を使ってください。
controller は replay 終了時に全候補を宣言し、その後は設定した tick ごとに変更を確認します。

live 更新でも snapshot でも destination の key は GoBGP が serialize した NLRI 全体です。Node descriptor 内の sub-TLV を含めて未知の NLRI descriptor を保持する GoBGP を使ってください。読み飛ばす古い decoder では別々の経路が 1 つにまとまったり key を作れなかったりします。SDK は受け取った key の全 byte を保ち、GoBGP や host が壊れた LS 属性を破棄した場合も plugin には NLRI が届きます。

### input policy の制限

host は登録時に input policy を検査し、次の範囲を外れた値があれば登録全体を `INVALID_ARGUMENT` で拒否します。context は plugin に届く経路を決める単位です。route target や peer、prefix の input grant を 1 つ以上持ちます。

| 項目 | 範囲 |
|---|---|
| context | 64 個まで。名前は一意で 63 byte まで |
| context ごとの input grant | 1 から 64 |
| grant ごとの family | 1 から 8。すべて登録が購読する family |
| grant ごとの route target、peer、prefix | それぞれ 128 件まで |
| `max_paths` | 既定 4096、最大 65536 |
| `max_batch_events` | 0 (既定) か 1。どちらも 1 件ずつ batch にする。2 から 16 でその件数ずつまとめる |
| `stale_seconds` | 0 (5 秒) または 1 から 30。`STRICT` では 0 のみ |

grant に必要な list は family で決まります。RT を使う family には route target が必要です。vpnv4、vpnv6、evpn が対象です。mup_ipv4、mup_ipv6 と RD を持つ opaque family も含まれます。unicast family には peer と prefix が必要で、route target は指定できません。`ls` と RD を持たない opaque family には peer が必要で、route target と prefix は指定できません。

### source の取り下げ

input policy を持つ plugin では、source を挙げた group は各 source がその context で有効な間だけ保持されます。source が context C で有効と言えるのは、worker がその path を C で plugin に渡しているときです。加えて、demux が受けた未配送の event に取り下げや C からの除外がない必要があります。replay 開始時に配送済み記録は空になり、replay が渡し直します。未配送 event の記録は queue 投入前に書くため drop された event も数え、worker がその event を渡した時点か、replay 公開時に消去します。

demux が受けた event が path を取り下げるか context から外すと、その path を挙げている group は削除対象になります。demux の goroutine 自体は対象を記録するだけで map には書きません。実際の削除は次のタイミングで行います。

- その event を運んだ配送が plugin から戻ったとき (plugin が同じ配送内で有効な source により同 key の group を宣言し直した場合は削除しません)
- queue が event を捨てたときは別 goroutine が即座に削除
- 配送が遅れていても、demux が event を受けてから T_stale (既定 5 秒、詳細は [入力の喪失と T_stale](#入力の喪失と-t_stale)) を過ぎたとき
- 配送が trap したときは instance 再起動の前

削除に失敗した group は未適用宣言として残り、1 秒から 15 秒まで間隔を倍増させながら再試行します。次の event の前にも再試行します。有効でない source を挙げた宣言は適用せず破棄し、commit 自体は成功を返します。source を無効にした event が後から plugin に届くため、plugin はそれを受けて宣言し直せます。headend のない group (削除) と source を挙げない group はこの検査の対象外です。

replay 公開時には、その replay が group の context で渡さなかった source を挙げる group を消します。plugin が完了を述べたかどうかは問いません。

再登録で group を引き継ぐときは、前 instance の worker 停止時点で削除対象をすべて消してから引き継ぎます。消せない group が残れば引き継がず owner 出力を全削除します。registry 切り替え時に前 instance の path 記録を新 instance へ移し、引き継ぎ後の判定に使います。前 instance の replay が未公開のまま引き継いだ場合は、記録にないことだけを理由には消さず、新 instance の replay 公開時に整理します。切り替えから引き継ぎまでの間に新 instance が受けた event や喪失も同じ規則で適用します。前 instance の遅延配送と順序が定まらない間は、安全側に倒して喪失として扱います。

2 つの path が同じ source handle に衝突した場合は無効扱いとして該当 group を消し、error を 1 回 log に出します。記録する path 数が `max_paths * 4 + 512` を超えたときは入力喪失とみなし、次の replay 開始まで有効な source がない状態になります。どの group も挙げず未配送・未処理で、かつどの context にも入らない経路は記録も queue 投入もしないため、queue 溢れの原因になりません。ただし replay 開始待ちや公開前 replay の間は除きます。記録の上限を超えている間や policy 判定不能時は記録せずに queue へ入れ、後者では worker が入力失敗として処理します。composition の headend、source を挙げない group、local SID、広告はこの節の対象外です。

### 入力の喪失と T_stale

input policy を持つ plugin では、入力の失い方と `on_input_loss` の指定によって host の扱いが変わります。queue 溢れや replay 保留解放時に live event を捨てた場合は、`on_input_loss` に応じて次のように処理します。

- `KEEP` (既定): 捨てた event が触れた path だけを調べます。最後に plugin へ渡した `PluginRoute` の内容 (replay 写し固有の `best` を除く全 field) と異なるとき、その path を挙げる group を影響ありとみなします。影響を受けた group は最大 T_stale の間だけ最後の状態で転送し、その後に host が消します。replay 公開前は replay 開始前に渡した内容と比べ、その replay は公開しません。
- `REMOVE`: `KEEP` と同じく捨てた event が触れた path だけを調べ、影響を受けた group を即座に消します。
- `STRICT`: 1 件でも入力を失うと、すべての group と source を挙げない出力を即座に消します。`stale_seconds` に 0 より大きい値を指定すると登録を拒否します。

`KEEP` と `REMOVE` では、同じ path の新しい event を受けた後に古い event を捨てても削除理由にしません。失った path は、最新の live event か喪失後に始まった replay の写しを渡すまで無効とし、その間の宣言は適用しません。取り下げや context からの除外のように source を context から外す event を捨てた場合は、`on_input_loss` の設定によらず即座に該当 group を消します。条件は [source の取り下げ](#source-の取り下げ) を参照してください。`KEEP` で残るのは、source が context に残ったまま属性などが変わった group だけです。

plugin が最新内容を受け取った後にその key を宣言し直すと影響は終了し、`REMOVE` で消えた group も戻ります。喪失前に確認済みだった宣言が後から記録に入ったり再登録で引き継がれたりした場合も、path ごとに残した喪失番号と時刻に基づき適切に判定します。

source を挙げない出力は host が消し、完了まで cleanup を保留して公開を止めます。対象は composition と source なし group、再起動復元 group です。service entry と広告、local SID も含みます。ただし `KEEP` では、[daemon の再起動と復元した group](#daemon-の再起動と復元した-group) と [動いている plugin の再登録](#動いている-plugin-の再登録) で残した出力をそれぞれの期限まで保持します。広告は撤回し、`KEEP` と `REMOVE` では source を挙げる group の headend を残します。削除は可能なものから個別に進めます。MUP uplink と EVPN FDB entry、BD peer のほか、service entry と headend が対象です。ただし古い BD peer はそれを指す MAC が残る間は保持し、失敗分は worker timer と sweeper が 1 秒から 15 秒まで倍増間隔で再試行します。

instance が trap したときは進行中の transaction を破棄します。`KEEP` と `REMOVE` では source を挙げない出力を消し、source を挙げる group は残して再起動の replay で再宣言させます。trap した配送に source 取り下げが含まれていた場合は、再起動前に該当 group を削除します。replay 失敗が続けば `KEEP` は T_stale 後、`REMOVE` は即座に消えます。再起動回数が上限を超えて停止すると厳格な喪失として全出力を消します。`STRICT` では最初の trap で全 group を消します。どの設定でも、復旧可能な trap なら登録に属する map 宣言と SR Policy を残し、公開値は `stale` にします。

登録の更新では、`KEEP`、`REMOVE`、`STRICT` いずれも新 instance の引き継ぎまたは宣言完了まで前出力を残します。引き継ぎ条件は [動いている plugin の再登録](#動いている-plugin-の再登録) を参照してください。判定時点で前 instance に未回復の入力喪失、trap、未完了削除のいずれかがあれば前出力を消します。ただし復旧可能な trap だけなら map と SR Policy は期限まで保持します。group を引き継いだ後に前 instance へ届いた drop や trap は、その時点で稼働する世代の厳格な入力喪失として全出力を消します。ただし、すでに全消去の flush が成功しているか、新宣言待ちとして出力を残しただけなら他世代へは波及しません。

host が正しい入力を示せない障害では、すべての group を厳格に扱い owner 出力を全削除します。不正入力や識別子のない path、上限超過が該当します。`INPUT_INCOMPLETE` や記録 path 上限超過も含みます。local SID は全 group の削除後に解放します。decode できても再 encode できない NLRI は decode 値から識別子を保ち、どの context にも入れず withdraw として渡します。識別子も求められない event は障害にせず live・replay とも飛ばし、warning を記録して `Manager.StatsFor` の `UnnamedRoutes` に数えます。

障害からの回復は、障害後の replay をすべて受け取って公開した時点で完了します。記録 path 上限超過では削除直後に replay します。その他の障害では一時的な上限超過が収まるのを待つため、1 秒から最大 5 分まで倍増する待ち時間を置いて replay します。回復後 1 分以内の再発は連続とみなし、1 分超過後や喪失・trap 後は 1 秒から数え直します。上限超過が続く間は 5 分ごとに replay が走り、上限を超える batch は plugin に渡さず失敗させて、回復まで `delivery_idle` は false を維持します。`max_paths` を上げるには一度登録解除してから再登録してください。

host は障害原因ごとに 1 回 warning を出し、回復時に info を出します。`input_fault` には原因、次回 replay までの時間、連続障害数が表示されます。reason のない `INPUT_INCOMPLETE` は `the plugin reported its input incomplete` と表示し、reason は 512 byte で切ります。status の復号前には result を渡した event 数 + 1 件 (batch 全体の `INPUT_INCOMPLETE` 分) に制限し、最初の `INPUT_INCOMPLETE` は位置を問わず残します。`QUARANTINE` は `quarantined` に数え、同一 reason は 1 分に 1 回まとめます。削除完了前の replay は公開できないため削除完了後にやり直し、RIB 読み出し失敗は 100 ms から最大 5 秒の倍増間隔で再試行します。host が停止 (dead) した plugin は replay しません。

T_stale は input policy の `stale_seconds` で決まります。0 は 5 秒を意味し、1 から 30 秒を指定できます。`STRICT` では 0 のみ指定可能です。配送猶予と影響 group の保持上限の両方に使います。登録時は `settings.sid_hold_time_sec` で守れる max(5 秒, hold − 25 秒) を超えると拒否します。経路更新を失った後も、T_stale の間は古い entry が相手 node の消去済み SID へ転送してしまうリスクがあります。これに対し、伝搬 25 秒 + T_stale を `sid_hold_time_sec` に収める設計です。hold が 0 の既定時は従来の 5 秒猶予のみ許可します。再起動を跨いで保留を維持するには [settings.sid_hold_time_sec](configuration.md#settingssid_hold_time_sec) にあるとおり `settings.pin_maps` が必要です。

T_stale は再起動後の復元出力や再登録後の残存出力が宣言を待つ期限 (`KEEP` と `REMOVE` で max(5 秒, T_stale)) にも使われます。具体的な扱いは [daemon の再起動と復元した group](#daemon-の再起動と復元した-group) と [動いている plugin の再登録](#動いている-plugin-の再登録) を参照してください。再起動まで含めて `settings.sid_hold_time_sec` で保護したい場合は、最大停止時間 + `settings.graceful_restart.restart_time_sec` + 25 秒 + max(5 秒, T_stale) 以上に設定してください。

keyed group を持つ owner に対しては、宣言がなくても sweeper が 30 秒ごとに全量 apply を実行します。これにより reconciler の外で変わった entry を修復します。書き込みできない間 (入力喪失や replay 中など) に期限が来た場合は、書けるようになった最初の機会に適用します。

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

daemon は通知に対応する key を 100 ms に 1 回まで読み直し、同じ key を観測するすべての plugin で結果を共有します。
Linux は通知を出さずに経路を削除したり、next hop を再び有効にしたりすることがあります。
そのため、link や IPv4 アドレス、next hop object のいずれかが変わると、daemon が観測中の経路をすべて調べます。そのうえで、変更が落ち着いてからもう一度確認します。
daemon は key を順に読み、guest の batch に収まる範囲で変化をまとめて渡すため、次の読み取りまでに元に戻った変化は届かないことがあります。
読み直す peer が 8 件以下ならアドレスごとに GoBGP へ問い合わせ、IPv4 アドレスが見つからないときは IPv4 射影アドレスでも検索します。
9 件以上なら 1 秒に 1 回まで peer 一覧を取得し、その間の変化は次の読み取りでまとめて確認します。

kernel は宛先だけで経路を検索し、dead 状態の next hop を飛ばします。特定の IPv4 TOS や IPv6 送信元 prefix に限る経路は対象外です。
`net.ipv4.nexthop_compat_mode=0` のとき、Linux は next hop object を使う経路に gateway を含めず、IPv6 でも gateway 欄は空になります。
観測中の prefix より長い prefix が一致すると、検索結果だけでは経路の有無を判定できません。default 経路でも同じ prefix に `throw` 経路があると、unicast 経路が返らないことがあります。
ネットワーク到達不可エラーや別 table の経路が返った場合も、経路の有無は確定できません。
判定できなかった prefix は、daemon が table ごとに 1 秒に 1 回まで dump を取得して unicast 経路をまとめて調べます。dump 待ちの間は新たな通知が届いたときだけ検索し直します。

新しい instance で key がないことを理由に撤回する場合は、許可された topic ごとに `END_OF_REPLAY` を待ちます。
host は BGP と host の各 topic の最初の replay が終わるまで宣言を預かり、公開してから `self` の配信と他 plugin の公開値の購読を始めます。前の出力を保持する期限は変わりません。
worker は BGP の batch の合間に観測値を取り出し、同じ key には最後の変化だけを残します。各 topic の replay 中に値が変わっても snapshot を最後まで送り、`END_OF_REPLAY` の後で key ごとに最新の変化を渡します。
netlink の再接続時は kernel から link と経路を読み直します。観測の key は GROUPS の source handle には使えません。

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
Go WASM SDK の `cplane.Client` で問い合わせる場合は `sdk/go/cplane/guest/query` の `Host` を使います。通常の `guest.Host` を渡すと client は `ErrQueryAbsent` を返します。
読み取り専用で登録する場合は、ビルドした module が `apply_*` を import していないことを確認してください。host は呼び出さない関数も import の検査対象にします。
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

負の戻り値の意味は次のとおりです。別の map に切り替わったら先頭から読み直してください。

- −1: 要求の形式が不正、または buffer の上限が不足
- −2: 権限がない
- −3: 再試行可能
- −4: 対象が存在しない、または cursor が古い

## plugin の公開値を読む

`vinbero plugin cplane publications --name edge` で、`edge` が最後に宣言した公開値をまとめて読めます。
`PUBLISH` の key は 1～256 byte で、集合内で重複できません。値の上限は 1 件 4,096 byte、合計 4 MiB です。違反が 1 件でもあると集合全体を拒否します。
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

## plugin の書き込み対象

`bpf.MapOperations` は 200 以上の method を持つため plugin には直接渡しません。capability ごとに narrow interface を切り、宣言した capability に対応する host function だけを link します。許可されていない能力は関数自体が存在しません。

書き込みの基本形は owner ごとの desired-set apply です。plugin は望ましい集合を丸ごと宣言し、core が差分を計算して適用します。core 側だけで差分を持つため、途中で再起動した plugin も同じ集合を宣言し直すだけで収束でき、編集履歴の位置を覚える必要がありません。

apply は atomic な操作とは異なります。BPF map に複数 entry を一括で atomic に書く手段がないため、途中失敗では前の書き込みが残りますが、冪等な設計のため再試行で収束します。削除を先に実行し、貼り替え中の prefix が二重になる瞬間を避けます。ABI の `apply_begin` が開く transaction は宣言 chunk を積む staging 単位であり、commit まで何も適用されないことを意味します。

### XDP program の map に書き込む

`clang` を用意し、`make build` の後で `out/bin` を `PATH` に加え、`--bgp-enabled` 付きで `vinberod` を起動します。
リポジトリのルートで `make l4lb` を実行すると、[IPv4 の負荷分散の例](../../../sdk/examples/cplane-l4lb/README.ja.md) の controller と XDP program を一緒に登録できます。
controller は BGP で受け取った IPv6 /128 の経路から Maglev の表を作ります。
`headend_v4` の slot 16 にある program は、内側の packet の flow hash でこの表を引き、転送先の MAC address を選びます。

自分の program を使う場合は、先に XDP program を登録します。
controller に `--capability map` と対象の slot を許可し、`--headend-v4-slot 16 --map headend_v4:16/maglev` のように書き込む map ごとに `--map` を指定します。
指定できるのは `endpoint`、`headend_v4`、`headend_v6` です。1 つの map に書き込める controller は 1 つに限ります。対象 map の条件は [XDP SDK](plugin-sdk.md) を参照してください。

`Client.ApplyMaps` (kind `MAP`、8) は、名前を挙げた map の中身を入れ替え、省略した map の宣言は残します。
`PluginMapEntry` には slot を含む許可済み map 名、key、value を渡します。key と value の両方を空にした entry を 1 つ渡すと、その map で宣言した行をすべて取り下げられます。
key の重複やサイズ誤り、配列の範囲外 index があると宣言全体を拒否します。host 部が 0 でない LPM prefix や権限不足、quota 超過も同様です。
`MAP` の `apply_commit` は、quota 超過による拒否で 2 を、宣言を受け付けて書き込みの再試行を待つ場合は 4 を返します。

Maglev の各 bucket で packet 数を数える構成のように、XDP program も同じ行に書き込めます。host は宣言値を前回の宣言と byte 単位で比べるため、同じ宣言を繰り返したり別の bucket を変えたりしても packet 数は残ります。MAC address を変えると、その行は packet 数も含めて丸ごと書き換わります。guest 再起動や引き継ぎを伴う差し替えでも同様です。

host は初めて map を管理するとき、daemon 再起動後、前回宣言なしの引き継ぎ時、書き込み途中失敗時に map の中身を読み直します。[再起動時に保留した key](persistence.md#controller-に割り当てた-xdp-program-の-map) は保留を解いてから宣言を反映します。宣言と異なる行は丸ごと書き換え、宣言にない key は program が追加したものも削除し、配列要素には 0 を書き込みます。次に読み直すまでは宣言の差分だけを反映するため、空宣言でも program が追加した行が残ることがあります。per-CPU map は全 CPU に同じ値を書き、読み直し時は CPU 0 の値と比べます。配列の削除対象は 1 つでも非ゼロの CPU があれば全 CPU に 0 を書き込みます。

backend map は、それを参照する map より先に指定してください。host は map の初出順に entry を追加・更新し、逆順に古い key を削除します。更新途中も program から見えるため、新旧両方の key が入る空きを確保してください。書き込み失敗時は宣言を残して該当 map を読み直し、1 秒から 1 分まで間隔を倍増させながら再試行します。`self` には差分が残る key ごとに `map/<grant>/<hex key>` (key 不明時は `map/<grant>`) の `APPLY` が出ます。

復旧できる trap では宣言が残ります。controller を差し替えたら、引き継いだ map ごとに期限までに宣言し直してください。入力喪失時と登録解除時は、dispatch entry と local SID を撤去してから宣言済みの行と保留中の行を消します。input policy を持つ plugin が trap 復旧中に停止した場合も、書き込み待ちの行を破棄します。撤去が途中で失敗すると host は未完了を記録し、次の登録では撤去完了後に新しい宣言を反映します。撤去に失敗した場合は XDP program を外す前に登録解除を再試行してください。

### color で transport path を選ぶ

`SR_POLICY` を使うと、VPN 経路の処理を組み込みの applier に任せたまま transport SID を選べます。たとえば [color-steer](../../../sdk/examples/cplane-color-steer/README.ja.md) は IPv6 locator から color 128 の candidate を作ります。経路の next hop と candidate の endpoint が一致すると選択対象になります。全 VRF が同じ table を引くため、plugin に渡す color は node 全体で予約します。

`sr_policy` を許可し、`--sr-policy-color` に 0 以外の数値か両端を含む範囲 (例: `100-199`)、`--sr-policy-endpoint` に IPv6 prefix を指定します。どちらも複数指定できます。preference とその上限の既定値はともに 100 です。既定の LOCAL candidate より優先させる場合に限り `--sr-policy-max-preference` を 100 より大きくします。preference 比較より前に、`LLGR_STALE` 付き BGP candidate より fresh な candidate を優先します。同 preference の fresh candidate 同士では、plugin より LOCAL や BGP を優先します。

apply kind 7 はこの plugin の candidate を一括で置き換えます。`PluginSrPolicyCandidate` ごとに 0 以外の color、IPv6 endpoint、1〜9 個の IPv6 SID からなる list を 1 本以上指定します。endpoint と SID には global scope の unicast address を使います。使える list の先頭 16 本へ `weight` の比 (0 は 1 扱い) で flow を振り分けます。key 重複、有効な list の欠如、scope 外の値、quota 超過があれば宣言全体を拒否し、空集合で全件撤去できます。

trap からの復旧時は最後に受け入れた集合を残して replay します。同名再登録では、新 scope に収まる candidate を初回宣言受理または引き継ぎ期限まで残します。同じ集合なら map は書き直さず、宣言を拒否しても期限は変わりません。入力喪失の掃除や登録解除では candidate を撤去します。再起動時の保留は [永続化](persistence.md) を参照してください。

host は撤去失敗を含む未完了の変更を `sr_policy/128/2001:db8:ffff::2` のような key で `self` に通知し、1 秒から最大 60 秒まで倍増間隔で再試行します。選択に負けた candidate も table に入るため未完了通知は出ません。

### headend の経路の切り替え

1 つの prefix に 1〜8 本の path を宣言すると、host は次に plugin を呼ぶ前でも path を切り替えられます。[service chain の例](../../../sdk/examples/cplane-service-chain/README.ja.md) では primary の応答が途絶えた間、backup を経由します。headend の capability、trigger prefix、VRF の許可は従来と同じです。segments、組み込み mode、送信元は path ごとに指定し、親では 3 つとも空にします。set、group、composition でこの宣言を使える host は `FeatureHeadendPaths` (bit 値 4096) を通知します。
`paths` に plugin slot 16～31 は指定できません。`COMPOSITION` と `GROUPS` では各 path に、`paths` のない headend では entry に `src_addr` を明記します。

生きている path がある最初の tier の中で、weight (1〜65535、0 は 1 扱い) に応じて通信を振り分けます。tier 0 を tier 1 より優先します。全 path 停止時に packet を捨てるには `fail_closed` を有効にしてください。既定では全 path を使います。既存 flow への影響は [ECMP の選択方法](ecmp.md) を参照してください。

監視する path では、echo の宛先 IPv6 アドレスを `probe.dst` に指定し、そのアドレスを含む IPv6 prefix を `--probe-dst` に CIDR 形式で渡します。宛先が 1 つなら `/128` です。probe は最後の SID を除いたデータ経路の segment を順に通ります。別経路を通す場合は `probe.transit` に 1〜9 個の segment を指定してください。probe のない path は常に生存扱いとなります。[prober](configuration.md#prober) が無効でも host は path を設定して全生存扱いとし、`self` の該当 family に `UNPROBED` を表示します。

同じ owner の prefix と address family の間で同一の path 集合を共有します。weight と tier、probe、`fail_closed` まで一致する集合が同一とみなされます。host は新しい group を設定してから headend を切り替え、最後の参照がなくなるまで古い group を残します。

host は commit ごとに `max_ecmp_groups` と `max_probe_targets` を検査します。両 family と key 付き group、受け付けた composition を合わせて異なる path 集合と probe 先を数えます。再試行待ちの最新宣言も含めます。graceful restart の保留分は除外し、再登録の残存分は算入します。quota 引き下げ後も、新たな集合や probe 先を増やさない宣言なら受け付けます。

共有中の group を差し替える際、VRF 作成待ちや key 解放待ちの間も含めて、変更を受け付けた時点で新しい集合を利用分として数えます。古い group は撤去完了まで node 全体で 1,024 個ある plugin 用枠を 1 つ消費しますが、plugin の quota には新しい集合だけを数えます。上限超過時は拒否理由を表示するため、内容を直して宣言し直してください。撤去に失敗しても適用済み宣言は成功扱いとなり、worker が撤去だけを再試行して完了まで `pending_declarations` に数えます。flush や unregister を実行すると即座に再試行します。

local SID の解放前には、両 family の単独宣言 headend を確認します。書き込み途中で残ったものや再起動保留、再試行待ちも対象です。単一 segment list や ECMP group 内でその SID を参照していれば、撤去または差し替えます。参照を取り除けなければ SID を保持して解放を再試行します。key 付き group や composition がその SID を使っている場合は、先に宣言を差し替えるか撤去してください。host は group や composition の一部だけを自動削除せず、受理済み宣言と適用済み headend の両方から参照が消えるまで解放を再試行します。

graceful restart では plugin store に保存した path 情報を pin 済み group と現在の probe 許可範囲に照らして確認します。生死 bitmap は再起動で失われるため、残した group の probe を再開します。

### headend の差分適用

共有の headend reconciler は、owner と family ごとに前回 apply 成功時の集合 (以下、記録) を保持します。headend の宣言は、この記録との差分として適用します。増減・変更分だけを読み書きし、同じ entry には触れず owner map の全走査も省きます。対象は headend v4/v6 の宣言と composition の headend です。

composition の MUP uplink と EVPN service map は別の apply です。これらは記録を使わず、毎回 map から owner の entry を読みます。宣言どおりの MAC FDB entry は書き直さず、同一 endpoint の gate 確保も 1 回にまとめますが、uplink と peer は毎回書き直します。map が満杯 (`ENOSPC` や `E2BIG`) になるとその回の MUP uplink 書き込みを打ち切り、それ以外のエラーでは該当分だけ飛ばして継続します。最後に未参照の gate を解放しますが、既存 uplink の更新に失敗した場合はその gate を残します。公開後に宣言した composition の headend が共有 MUP gate の lease と競合すると、`apply_commit` は 2 を返します。gate への最後の参照がなくなり、host が lease を解放すると、待っていた worker が起きます。

composition の宣言 (revision を除く) と導出値が前回成功時と byte 単位で一致することがあります。そのときは正規化と scope 検査だけでその revision を適用済みにし、reconciler へは進みません。この省略は、instance 開始直後、入力喪失後、途中失敗後、または後から ADVERTISE を適用した直後には行いません。VRF binding による再導出は [scope が縛る軸と grant 内の自由](#scope-が縛る軸と-grant-内の自由) を参照してください。

次のいずれかに該当する場合は全量 apply を行い、owner map を全走査して不要 entry を prune し、全 entry を書き直して記録を作り直します。

- 記録がない場合: daemon 起動直後や plugin instance 開始後の初回宣言が該当します。ただし graceful restart で pin 済み headend を残す場合や復元 group として引き継ぐ場合は、map 上の entry をそのまま最初の記録にします。この引き継ぎは [daemon の再起動と復元した group](#daemon-の再起動と復元した-group) を参照してください。
- その family で最後の全量 apply から 30 秒以上経過した場合
- 直前の apply が map を変更し始めた後に失敗した場合

差分適用でも、宣言全 entry の検査は省略しません。scope や prefix 正規化・重複、VRF と quota、全 key の lease を確認します。他 owner が lease を持つ key は値が変わらなくても追加・更新を拒否し、書き込む key は BPF の owner map でも事前確認します。composition の headend では、前回の composition 記録との差分だけを reconciler へ渡します。この省略は記録が不変で全量条件に当てはまらない場合だけ行い、lease と owner map は書き込む key だけ確認します。

途中失敗時の記録の扱いは次のとおりです。

- map に触れずに拒否した場合は記録を残し、次回も差分適用を続けます。
- map を変え始めた後に失敗した場合 (追加拒否に伴う削除のみの適用を含む) は、その family の記録を破棄し、次回の全量 apply で map を正として収束させます。

全量書き直しは、`bpftool` など host 外での改変を修復する役割も持ちます。差分適用は外部改変を検知しないため、次の全量 apply (最大 30 秒と次の宣言) まで残ります。省略が続く同一 composition では修復されないため、instance 再起動か同名再登録で修復してください。reconciler を通る記録外の変更 (増分操作や scope 縮小の prune) は記録を破棄します。operator RPC や built-in applier は BPF owner 検査により他 owner の entry に書けないため、plugin の記録を乱しません。

input policy を持たない plugin では、遅れを悪化させないため、queue 溢れからの snapshot replay 後も通常の差分規則で適用します。replay を理由に全量 apply にはしません。input policy を持つ plugin では、入力喪失の原因と [`on_input_loss`](#入力の喪失と-t_stale) に応じて残す entry と記録が決まります。記録を持たない `headend.ApplySet` と `cplane.ApplyHeadendSet` は常に全量 apply です。

headend では書き込み前に key ごとに所有権を確認します。BPF map の per-entry owner map が最終的な強制機構であり、lease は競合相手の名前を添えて早期に弾く前線です。他人の key に触れずにより強い key を作る問題は [scope](#scope) で防ぎます。

pin された headend に owner の記録がない場合、prefix に lease がなくても差し替えを拒否することがあります。
host は元の group を残し、保護した prefix を起動時の log に出します。
operator が削除する手順は [map の更新が途中で止まったときの復旧](persistence.md#map-の更新が途中で止まったときの復旧) を参照してください。

### group 単位の宣言

input policy を持つ plugin は、headend を `PLUGIN_APPLY_KIND_GROUPS` により group 単位で宣言できます。group は plugin が選んだ UTF-8 の key を付けた headend 集合です。IP や VPN、opaque family の byte 列 key は RD と prefix や 16 進文字列へ変換して使います。1 transaction に載せるのは変わった group だけで、各 group の全量 (`PluginGroupReplace`) を書きます。host は前回との差分だけを reconciler に渡し、名前を挙げない group には触れません。headend が空の group は削除されます。空 key (composition 用) や NUL 始まりの key (host 予約) は拒否します。同一 transaction 内の重複 key や非 UTF-8 文字列も拒否します。

group には input context と source を指定します。source は path の identity から host が導く source handle です。更新・取り下げ・replay・instance を跨いでも不変です。entry は composition と同じ規則で検査し、host は source がその context で有効な間だけ group を保持します。有効性の判定は [source の取り下げ](#source-の取り下げ) を参照してください。

1 つの entry は plugin 内で 1 つの group (composition の headend を含む) にしか属せません。1 回の宣言で 2 つの group を置き換える場合は entry を移せます。別 group が持つ entry を名指しした group は拒否します。

host は未適用の group 宣言を key ごとに最新 1 件保持します。公開済みなら commit 時に、公開前や replay 中は公開時に適用します。[path の quota](#headend-の経路の切り替え) を満たしていても、他の owner との競合や entry 数の上限で適用できない group は保留し、同じ宣言の他の group は適用します。headend の lease が解放されると、その lease を待っていた worker は次の event を待たずに保留中の group を再試行します。entry を渡し合う組は一括で適用します。replay で宣言されなかった group の削除が拒否 group と組み合わさる場合があります。map 変更途中の失敗後を除き、他 group が求める entry だけを残して縮めます。

map を変え始めた後に apply が失敗した場合は、削除対象だった entry を map で 1 件ずつ確認します。不在分は記録から外し、消せなかった entry は記録に残して再試行します。不要な書き直しを避けるため、後続の成功か掃除完了までは分割適用前の全量 apply を抑止します。どの group の記録にもない書きかけ entry は全量 apply で掃除し、失敗時は 14 秒間隔で再試行します。

未適用宣言の合計は GROUPS transaction 1 回分と同じ entry 数・byte 数までです。key は 512 byte まで、source は group あたり 1,024 個までです。分割適用時は、保有 entry への増加数が少ない組 (復元 group からの引き継ぎ分を除く) から先に適用し、削除や減少で空きを作ってから増加分を quota と照合します。

host が受け取った宣言の commit は、一部 group が適用待ちになっても 0 を返し、残った group は出力状態 (output failure) に表示します。plugin から再送する必要はありません。
1 つの instance で同時に開ける transaction は 4 件です。5 件目の `apply_begin` は transaction を開かずに generation 0 を返します。
この上限で `GROUPS` の begin が拒否された場合、put が失敗した場合、または未適用宣言の上限超過などで commit が失敗した場合は、host が入力を replay して plugin に再宣言させます。待ち時間は 1 秒から倍増します。連続 5 回失敗すると replay を止めて error を記録し出力状態に表示しますが、別の理由による replay 成功で解除されます。plugin が自分で abort した場合は replay しません。

単一 group だけで transaction の entry 数や byte 数の上限を超える場合、host は headend を復号せず読み飛ばします。無効 source なら無視し、有効または source なしなら出力状態に上限超過を表示して既存 entry を維持しつつ他 group を通常適用します。この記録は transaction・plugin ごとに上限を設けています。

replay では残したい group をすべて宣言したうえで、GROUPS transaction で 1 回だけ完了 (`groups_complete`、SDK では `CompleteGroups`) を宣言します。replay 開始後に GROUPS transaction を 1 度も断っていなければ、未宣言の group を削除します。削除の時期は replay 中の宣言なら公開時、公開後なら commit 時です。完了を述べるまでは、未宣言という理由だけでは消えません。空でない key の group を持つ plugin が公開時に未完了なら、error を 1 回 log に出します。この状態は stats の出力状態 (CLI や RPC) で確認できます。完了を述べる前も経路変化の宣言は適用され、replay 公開時には [source の取り下げ](#source-の取り下げ) に従い未配送 source の group を消します。

再登録で前の instance の出力をそのまま引き継ぐときは、group 記録と出力失敗表示も引き継ぎますが、replay 停止状態は引き継がず未適用宣言は破棄します。引き継ぎ前に host が owner の headend と owner map を記録どおりに揃え、揃えられなければ引き継ぎを諦めて期限付き残存モードに切り替えます。切り替え後の挙動は [動いている plugin の再登録](#動いている-plugin-の再登録) を参照してください。登録解除などの flush 成功時には未完了や拒否の表示も消えます。

### data plane 境界と aux

plugin の local SID の aux (`aux_raw`) は `sid_aux_entry` union に載ります。built-in behavior は SID の action に応じてこの union を解釈します。plugin の data plane half から built-in slot へ tail call したときに aux をそのまま渡すと問題が起きます。plugin の bytes が built-in layout として解釈され、VRF grant を破って任意 VRF へ decap できてしまいます。

そこで built-in 用の aux 参照を分離しています。処理中の action が plugin slot 域 (endpoint なら 32 以上) なら NULL を返します。plugin が自分の program で自分の aux を読む経路はそのままです。built-in End.DT4/DT6/DT46 に必要な VRF ifindex は、専用 grant map `plugin_endt_vrf_map` で渡します。この map は host が書き込み、全 program から read-only (`BPF_F_RDONLY_PROG`) です。control plane は `decap_vrf` 付き local SID に非ゼロの aux index を確保し、scope を確認して L3 device の ifindex を書き込みます。SID 解放時にこの grant を消し、grant がない場合は ingress table へ fallback せず fail-closed で drop します。

plugin store 有効時 (`settings.cplane_plugins.enabled`、既定) には、既存 SID の一部属性を変える再宣言が handover になります。`decap_vrf` や locator、argument 長、CSID flavor の変更が対象です。新しい generation の address を割り当てて plugin へ通知し、古い SID は古い VRF grant と参照経路を保ったまま drain します。古い SID は参照経路が 30 秒間途絶えて change hook が走った後、または 10 分経過後 (残る参照経路を先に withdraw) に削除されます。

input policy 付き plugin の再登録でも、scope 内の local SID は handover 対象になります。期限 (5 秒か T_stale の長いほう) までに再宣言されない SID は消去します。再登録時の残存条件は [動いている plugin の再登録](#動いている-plugin-の再登録) を参照してください。drain 中の SID は scope から外れると即座に消えます。移設時は先に新しい VRF や locator を scope に追加し、drain 完了後に古いものを外してください。handover 中は新旧両方が `max_local_sids` に数えられるため、quota に空きが必要です。

store 無効時は再起動を跨いで drain を保てないため、稼働中 SID の `decap_vrf` 変更は宣言全体を拒否して既存 SID を維持します。別 VRF へ移すには新しい名前で SID を宣言し、経路移行後に古い名前を外してください。ただし再登録で残した SID を新 instance が別 `decap_vrf` で初宣言した場合だけは、旧経路 withdraw 後に別 address を割り当て直します。

SID を外した後の address は locator へ戻ります。auto 範囲が一周したときや daemon 再起動後には別 VRF の SID として再利用され得るため、必要に応じて `settings.sid_hold_time_sec` を設定して一定時間は再利用を抑止してください。再起動を跨ぐ保持には `settings.pin_maps` が必要です。

grant が削除中の VRF を指さないよう、local SID install と `VrfDelete` は同じ grant lock で直列化します。あわせて kernel 上の VRF device の実在も確認します。grant map 自体は pin しないため、graceful restart で新 program に切り替わった直後は空になります。plugin が SID を再宣言して grant を書き直すまで decap は drop されます。

`sid_function_map` と `sid_aux_map` への plugin からの書き込みは、`BPF_F_RDONLY_PROG` により kernel が拒否します。詳しくは [kernel が拒否する RO map](plugin-sdk.md#kernel-が拒否する-ro-map) を参照してください。
`tailcall_ctx_map` は Vinbero 自身が packet ごとに書くため、この flag を設定できません。
`checkROWrites` が 10 個の共有読み取り専用 map (`tailcall_ctx_map`、`sid_aux_map`、`sid_function_map`、`fdb_map`、`bd_peer_map`、`bd_peer_reverse_map`、`esi_peer_map`、`mup_uplink_v4_map`、`mup_uplink_v6_map`、`sr_policy_map`) のいずれかへの書き込みを検出すると、`ro_enforce=warn` でも server は登録を拒否します。
plugin の dispatch に使う 4 個の `PROG_ARRAY` は共有の読み書き可能な map です。tail call の呼び出し先は別に検査します。

plugin ELF の trust model は、operator が review して配置する semi-trusted な artifact です。`checkROWrites` は誤用を検出する best-effort 検査であり、敵対的 ELF に対する sandbox ではありません。entry body と到達可能な subprogram のレジスタ・スタック・helper 引数を追跡します。ただし、kfunc や dynptr 由来の pointer や subprogram 内の解決不能な書き込みは検出できない既知の限界があります。第三者提供の ELF を許す運用には、構造的な隔離が別途必要です。

### plugin の SID を uSID の列に入れる

`LOCAL_SID` の宣言で `LocalSID.CSIDFlavor` に `cplane.CSIDFlavorNext` を指定し、uSID locator を選びます。
host は block・node・function までの prefix を `sid_function_map` に登録します。prefix 長は F3216 なら /64、F4816 なら /80、F3232 なら /96 です。
残りの bit には後続の C-SID が入るため、`ArgumentLen` は 0 にします。
endpoint が特定の形式を前提とする場合は、`LocalSID.ExpectedCSIDFormat` に `F3216`、`F4816`、`F3232` のいずれかを指定すると、形式が食い違う宣言を host が登録前に拒否します。
node と function を取り除くのは [XDP plugin](plugin-sdk.md) です。
指定を省くと (`CSIDFlavorNone`)、従来どおり argument のない SID は /128 で一致します。
host が `FeatureLocalSIDCSID` (`input_features` の mask 64) に対応していなければ、Go SDK は transaction を開く前に `ErrNoLocalSIDCSID` を返します。

SID の広告には `0x8001` など plugin 自身が claim した codepoint を使います。`ADVERTISE` 宣言には host が locator の SID Structure (AL=0) を付けます。composition で生の Prefix-SID を送る場合は、plugin が同じ SID Structure を明記します。設定済み NEXT SID に family 既定値や標準 NEXT-C-SID codepoint、未 claim behavior を指定すると拒否します。SID 割り当て待ち経路も広告前に再検査します。[RFC 9800 §6.2 の S12](https://www.rfc-editor.org/rfc/rfc9800.html#section-6.2) に従う対向装置は、block が一致し空きがあればこの SID を container 末尾に追加できます。途中に置く場合は運用者が明示的に組み立てます。

### 動いている SID の aux と slot の変更

plugin が保有する SID の aux bytes か slot だけを変更して再宣言すると、host は dispatch entry を消さずに置き換えます。名前や locator、argument 長、CSID flavor と decap VRF を変えない場合が対象です。新しい aux を別の aux index に書き、decap SID なら grant も書き込みます。そのうえで同じ key の entry を新しい slot と aux index に書き換えます。LPM trie の 1 key 更新は原子的に見えるため、packet 処理中に SID が欠落することはありません。

ただし、満杯の LPM trie の書き換えを拒む kernel ([前提条件](getting_started.md#前提条件)) で `sid_function_map` が満杯の場合は、削除後に再作成し、失敗時は旧 entry を書き戻します。書き戻しにも失敗した場合は entry なしとなりエラーを返します。address は変わらないため、その SID を使う経路は withdraw しません。処理中の packet が古い aux を使い終わるように 1 秒待ち、grant を削除してから aux のデータをゼロで消去し、index を解放します。
途中で失敗すると、host はその index と SID の prefix を log に出し、解放を再試行します。
aux のデータか owner の map への書き込みに失敗した場合は、1 秒待ってから再試行します。
grant が残っている間は、その VRF を削除できません。
daemon 停止時は graceful restart のため解放せず次回起動時に回収します。

inventory 記録は entry より先に更新し、途中失敗時は書き戻します。書き戻しに失敗しても次回起動時に不整合を検出して再作成します。aux や decap VRF を持つ宣言への置き換えは、毎回新しい aux index を 1 つ消費して 1 秒後に解放します。1 秒間の置き換え回数が空き index 数を超えると失敗し、旧組が残ります。

再起動直後の未再宣言 SID は従来どおり作り直します。locator や argument 長、CSID flavor のいずれかを変える宣言は store の有無で扱いが変わります。store 有効時は [data plane 境界と aux](#data-plane-境界と-aux) と同様に handover し、store 無効時は entry を作り直します。稼働中の更新で entry か owner の記録が見つからなければ、host は参照広告を withdraw せずに entry を作り直します。
作り直しに失敗しても address を保持し、次の宣言で参照広告を withdraw してから entry を再作成します。
再登録で古い slot を scope から外すと範囲外 SID として先に削除されるため、slot を移すときは新旧両方の slot を scope に含めて再登録してください。

## lifecycle

- 同名での再登録は in-place upgrade です。新しい instance は同じ owner tag で開始し、保持できる既存状態に対して宣言を収束させます。権限を狭めた場合は対象外の状態を撤去します。input policy 付き plugin で登録内容が変わらず group と source を引き継ぐ場合、group に期限はありません。SR Policy など他の引き継げる出力は、5 秒と T_stale の長いほうを上限として新宣言の適用まで残します。入力障害から回復していない場合は replay 前に全出力を撤去します。詳細は [動いている plugin の再登録](#動いている-plugin-の再登録) を参照してください。
- 同名の WASM を同一 byte 列の module と同じ入力 policy、family、behavior、capability、scope、制限で再登録すると、設定変更のみの場合を含めてコンパイル結果を再利用します。ただし guest instance、memory、host ops は毎回作り直し、admission、ABI、configure の検査も実行します。cache は現在の module を使う世代間だけで共有し、別 module への変更、native への切替、unregister では保持しません。
- `configure` 内で宣言された内容は登録成立まで保留します。instantiate 失敗時に消せない state が残ったり、upgrade 失敗時に稼働中の旧 instance の entry を prune したりするのを防ぐためです。
- unregister は意図的な撤去のため、配送停止、instance close、状態削除の順で owner の状態ごと消します。flush 成功後に claim と store を手放し、flush 失敗時は再試行できるよう registry に戻します。
- trap や実行予算の超過が起きると、host は instance を作り直し、RIB snapshot を replay します。連続して再起動できるのは 5 回までです。
  `stats` の `restarts` は、呼び出し全体の失敗回数と、tick、観測、公開ごとの失敗回数のうち最大の値です。
  呼び出しが失敗するたびに全体の回数が増えます。replay と公開が終わった後で event batch の処理か tick が成功すると、全体の回数が 0 に戻ります。tick の回数も 0 に戻るのは、この時点で tick が成功したときだけです。
  観測の回数は `self` の replay 終了通知の配送が成功したとき、公開の回数は保留中の公開値の配送が終わったときに 0 に戻ります。trap 時に残る状態は後の表を参照してください。
- input policy を持たない plugin は停止後も状態を fail-static で残し、以後の呼び出しは拒否します。古い経路の広告を止める場合は operator が unregister で撤去してください。
- input policy を持つ plugin を停止したときは、host は公開値を消し、広告を取り下げ、SR Policy、service entry、headend、group を撤去します。ここまで成功したら local SID を解放し、private XDP map の行を消して lease を解放します。削除失敗時は worker の 15 秒 timer で再試行し、完了まで `cleanup_pending` が true になります。停止後に届いた入力喪失や不正入力は記録済みの `input_fault` を変えません。削除途中で daemon が停止しても、次回起動時の restore で replay 前に flush します。前回の run で group を宣言していた場合の扱いは [daemon の再起動と復元した group](#daemon-の再起動と復元した-group) を参照してください。
- 登録の更新では新 instance が旧 instance より先に current になり、旧 instance の停止と状態引き継ぎ (または権限外撤去) の完了後に書き込み可能になります。引き継ぎ前に新 instance が停止した場合、input policy 付きなら全出力を削除し (失敗時は旧 claim と unrestored 記録を保持)、input policy なしなら権限外出力だけを撤去して旧出力を停止状態で残します。どちらも登録はエラーを返しつつ新登録を永続化します。権限外撤去の失敗時は [capability の削除と scope の縮小](#capability-の削除と-scope-の縮小) のとおり prune 失敗扱いになります。引き継ぎ中に VRF binding が変わった場合は、引き継ぎ完了後 (composition 経路は新 instance の replay 公開後) に反映します。
- daemon の shutdown では状態を flush しません。upgrade は旧 instance に触る前に subscribe まで済ませます。instance 入れ替え時には SID 通知済み記録や publication などの instance 固有状態を作り直し、instantiate 失敗時の空宣言適用を防ぎます。
- 集合全体の宣言では、同じ kind の新 commit が届くと再試行待ちの旧宣言を捨て、GROUPS では key ごとに置き換えます。
- publication は worker が end of replay と保留した live event を処理し終えた後の host 側 barrier で行います。replay 中の drop や再走査要求で世代を進め、古い世代の完了通知では公開しません。公開前に保留できる集合は kind ごとに最大 1 つ (GROUPS は key ごとに最新) で、公開時は commit 順に適用します。ADVERTISE と COMPOSITION が両方保留されている場合は後に commit された経路宣言を優先し、先の composition は転送書き込みのみ適用します。後の宣言が拒否された場合は元の順で適用します。
- local SID の変更・削除は、参照する広告の withdraw が成功してから実行し、withdraw 失敗時は SID を維持します。名前の重複や quota 超過は広告変更前に拒否します。
- host は公開時に適用できなかった transaction を保持し、次の配送前に再試行します。他の owner が持つ headend の lease が原因で適用できなかった場合は、その lease の解放時にも worker が再試行します。保留件数は `pending_declarations` に表示し、初回の失敗を warning として記録します。これにより、起動時に復元した plugin は、未登録だった locator や VRF が使えるようになると自動で復旧できます。

wazero には fuel metering がありません。実行予算 (call budget) を超過すると context cancel で module ごと閉じられ、instance 自体を作り直します。budget は guest コードと host 関数の処理時間を数えますが、他 plugin の reconcile が持つ lock (`applyMu`) を待つ時間は除外します。詳細は [既知の限界](#既知の限界) を参照してください。budget が尽きた呼び出しからの `apply_begin`、`apply_put`、`apply_commit` は拒否し、宣言が data plane に届かないようにします。

wazero の cancel 検査は通常ループ先頭のみで行われます。ループのない再帰呼び出しや巨大な `memory.fill` などで、goroutine が長時間ブロックするのを防ぐ必要があります。host はコンパイル前に、コスト差し引き用カウンタと定期検査をバイトコードへ挿入します。関数先頭や関数呼び出し後、bulk memory / table 命令、host 関数呼び出しの前後で一定単位 (2^18) ごとに検査を挟みます。これにより通常のオーバーヘッドを数 % に抑えつつ、実行予算を超えた guest を確実に停止できます。進行中の単一命令や `random_get` などは終了まで待機し、コード位置が変わるため DWARF による行番号表示は無効化されます。instantiate 自体も同じ budget の下で実行し、start section の無限ループを防ぎます。

各遷移で成功したときの plugin の状態変化を次の表にまとめます。map の状態には lease も含みます。

| 遷移 | behavior claim | store | running registry | map の状態と広告 |
|---|---|---|---|---|
| register (新規) | 取得。instantiate 前の失敗では巻き戻す | 成立後に persist | 追加 | 宣言に従って作る |
| restore 成功 | 起動時の予約のまま | 保持 | 追加 | local SID は inventory から予約し、再宣言で同じ address の entry を引き継ぐか作り直す。広告も宣言で作り直す |
| restore 失敗 | 保持 (withhold 継続) | 保持 | publish 前の失敗は載せず unrestored に記録。publish 後の persist 失敗は動いたまま unrestored にも載る (下記) | prune 前の失敗は触らない。prune まで進んだ失敗は削除できた分だけ減る。slot と locator の予約は manifest の scope と SID inventory から残る |
| upgrade (同名再登録) | 新しい集合に置換。外した codepoint は旧 state の reconcile より先に返る | 更新 | instance を入れ替え (owner tag は同一) | input policy を持つ場合、旧 instance が入力を障害なく処理していれば、新しい登録が許す状態を保持し、新 instance の宣言が差分を吸収。変更があれば、宣言に無い分は 5 秒か T_stale の長いほうまでに撤去 |
| unregister | flush 成功後に解放 | flush 成功後に削除する。削除の失敗は error として再試行できる | 削除。flush か store 削除の失敗時は dead または unrestored として残す | guest が起動しなくても owner の状態を削除し広告を withdraw |
| forget (復元失敗後、管理対象の転送状態なし。`--force` を指定した場合は headend のみ残っていても可) | store の削除後に解放 | 削除 | unrestored から削除 | 触らない。slot と locator の予約は返る |

input API を使う同名置換では、host は設定を bytes として比較し、`observe_only` などの plugin 固有設定は解釈しません。設定の bytes が変わった場合、前の出力が残るのは最長 5 秒または T_stale の長いほうまでです。書き込みから観測専用への設定変更でも、observer に空宣言や書き込み権限を求めず前出力を撤去できます。設定 bytes、入力権限、制限が同じなら native と WASM 間の置換でも期限なしで出力を引き継ぎます。

部分失敗が残す状態は次のとおりです。

- instantiate 前の失敗 (claim 衝突、検証、admission) は claim を巻き戻して何も残しません。一方 publish 後の persist 失敗では、稼働中の instance と新 claim を保ったままエラーを返します。manifest の rename 前の失敗なら再起動後は旧版に戻り、rename 後の directory sync 失敗なら通常は新版が restore されますが電源断などでの永続性は未保証です。scope prune の失敗は [capability の削除と scope の縮小](#capability-の削除と-scope-の縮小) のとおり、新 claim を保ったまま unrestored に落とします。restore 中に publish 後の persist 失敗が起きた場合は running と unrestored の両方に表示されますが、`forget` は running plugin を拒否するため状態は壊れません。
- restore と再登録の prune は面ごと・entry ごとに進み、途中失敗を rollback しません。削除できた分だけ減った状態で残ります。
- `unregister` は公開値を消し、SID 台帳を同期し、広告を取り下げ、SR Policy を撤去します。ここまでは失敗した段階で止まります。
  次に MUP と EVPN の転送状態を撤去します。ここで失敗しても IPv4 と IPv6 の両方の headend と ECMP group の撤去を試みます。
  ここまで成功したら local SID の解放、private XDP map の行の削除、lease の解放を順に進めます。
  完了した削除は取り消しません。失敗すると稼働中の plugin は dead になり、未復元の登録はそのまま残るので再試行できます。flush 後の store 削除失敗も同様で、manifest unlink 前なら次回起動で restore を再試行し、unlink 後なら次回起動には現れません。
- forget は store 削除後に claim と委譲を解放します。store 削除が失敗した場合はすべて残るため再試行できます。

### 出力ごとの扱い

operator が出会う 5 つの出来事ごとの挙動を一覧にします。input policy を持たない plugin は復旧可能な trap でも出力を残し、再作成した instance の replay で収束します。input policy を持つ plugin では、復旧可能な trap で map 宣言と SR Policy を残します。source を挙げないその他の出力は消します。

| 出力 | trap | 入力の喪失 | 再登録 | 登録の解除 | daemon の再起動 |
|---|---|---|---|---|---|
| 全量宣言の headend entry | 残る。新しい instance が宣言し直す | 無い。input policy を持たない plugin なので入力の喪失がなく、queue の溢れは snapshot replay で直す | 新しい instance の最初の全量宣言が外すまで残る。期限は無い | 広告の後、local SID の前に消える | `pin_maps` と graceful restart で残る。同期が決まってからの保留は 5 秒で、最初の完全な宣言で終わる |
| key を持つ group | 残る。replay が届いていない group は `KEEP` なら T_stale の後に、`REMOVE` と `STRICT` ならすぐに消える | `KEEP`: 影響を受けた group は T_stale の間転送し、その後消える。`REMOVE`: すぐ消える。`STRICT`: すべての group がすぐ消える | 登録が変わっていなければ source ごと引き継ぐ。それ以外は `groups_complete` か期限まで残る | 消える | 前回の run で key を持つ group を宣言した印がある plugin だけ、復元した group として残る |
| composition: headend、MUP の uplink、EVPN の FDB entry と peer | source を挙げないほかの出力と一緒に消え、replay で宣言し直す | 3 つのどれでも消える。再起動の前から残した EVPN の entry は `KEEP` なら期限まで待つ | composition が宣言するか期限が来るまで残る | 消える | EVPN の entry は graceful restart で残る。headend は復元した group としてだけ残る。MUP の uplink は戻らない |
| 広告 | input policy があれば取り下げ、なければ残す | どの mode でもすぐに取り下げる | 集合か composition が宣言するか期限が来るまで残る。新しい scope か claim が許さない経路は登録時に withdraw する | 転送状態の撤去前に取り下げる | 戻らない。宣言で広告し直す |
| SR Policy の candidate | 差し替えの instance が集合を宣言するか期限が来るまで残る | 入力の cleanup で消える | 受け付けた集合か期限まで残る | 消える | 通常の起動では戻らない。graceful restart では保存した candidate を掃除の前に戻す。1 つでも無効なら全部を戻さない |
| local SID | input policy がなければ残す。あれば参照元の group の後に解放する | 転送状態の撤去後、private map の行を消す前に解放する | scope の中なら残し、その場で引き継ぐ。保留の間に宣言しなければ消える | headend の後に解放し、map の行はその後に消える | inventory から戻し、その場で引き継ぐ |
| XDP map の宣言 | 残る。差し替えの controller は期限までに宣言し直す | 入力を失うと、宣言した行と保留した行を dispatch の entry と local SID の後に消す | 差し替えの instance は引き継いだ map を期限までに宣言し直す | dispatch の entry と local SID の後に消える | pin した行を引き継ぐ。graceful restart なら完全な宣言か同期が決まってから 5 秒まで保留し、宣言は map と比べて差分だけを書く |
| 公開値 | 次の宣言まで `stale` | `pending`。cleanup で集合が消える | 最長 5 秒か T_stale 残り、`pending` になる | `absent` になる | `pending`。残るのは登録だけ |

### 動いている plugin の再登録

input policy を持つ plugin を稼働中に同名で再登録すると、host は replay の間も出力を残せます。残し方は変更内容で決まります。route target は wire 値で比較するため、`1.0:7` と `65536:7` は同一ですが、`0.65000:7` と `65000:7` は AS 型が異なり別値です。

- 設定 bytes、input policy、family、behavior、capability、scope、制限がすべて同じで、前 instance が入力処理と宣言適用を終えていれば、新 instance は group と source を期限なしで引き継ぎます。
- それ以外 (設定や権限の変更、未配送 event や未適用 composition の残存、group 記録との不整合など) では、新登録が許可する出力だけを期限付きで残します。新登録で不許可となった出力 (外した capability、scope 外、未 claim behavior の広告) は登録時点で削除します。削除では広告を先に withdraw し、local SID を最後に消します。

期限付きで出力を残すときの規則は次のとおりです。

- 新 instance が宣言しない出力は、最初に残した登録から 5 秒または T_stale の長いほうで消去します。再登録を繰り返しても期限は延びません。即座に消したい場合は登録解除してから登録してください。
- 期限は出力ごとに判定し、適用待ちの最新宣言や replay 中の composition と値が一致する出力は期限後も維持して 1 秒後に再確認します。1 group だけで `max_headend_entries` を超えるなど適用不能な宣言や、snapshot 失敗で無効になった replay の宣言は比較対象から外れます。
- BGP withdraw に失敗しても期限は延びず、replay で宣言が入れ替わっても withdraw を再試行します。新宣言にない経路は binding 変更でも戻りません。
- local SID は設定変更や同集合の別 SID の再試行中も利用可能で、解放前には参照広告の withdraw と参照 headend の削除を先に完了させます。
- headend map に空きがないときは、同 owner に残した未宣言の headend を除いて再試行します。他方 family の満杯や `max_headend_entries` 超過時は両 family から除去します。ただし composition が再試行待ちの間は、`GROUPS` 用の空き確保のために headend を消しません。
- 同じ内容で宣言された headend や広告は書き換えや再送を起こしません。composition でも内容が変わらない経路は広告を継続し、新宣言が受け付けられると戻り値が 4 でも再登録期限は解除されます。
- 期限付き引き継ぎの間、host は書きかけの転送や前 instance から引き継いだ保留宣言を再試行しますが、元の期限は延びません。公開時に host は新しい worker を起こし、replay で置き換えなかった保留宣言を再試行させます。headend の lease がまだ競合していれば、新しい worker がその解放を待ちます。`max_headend_entries` などの quota を下げても、登録時点では既存出力を消さず新 instance の宣言から適用します。
- 新 instance の宣言前に入力を失った場合は `on_input_loss` に従います。`KEEP` は広告を withdraw して他出力を期限待ちとし、`REMOVE` と `STRICT` は即時削除します。どの設定でも map entry と SR Policy は撤去します。
- 前 instance が停止していた場合、または入力障害・未回復喪失・未完了削除がある場合は、登録時に owner 出力を消して新 instance の replay で書き直します。trap 復旧中だけは map 宣言と SR Policy に引き継ぎ期限を適用します。新 instance が引き継ぎ前に停止した場合は全出力を削除し、完了まで再試行します。

同じ VRF で 2 つの plugin が同じ headend prefix を宣言できます。先に lease を取得した plugin が、手放すまでその entry を保持します。宛先を移すには、最初の plugin からその経路を取り下げるか、その宛先を選ばない設定で再登録します。host は転送表の行と owner の記録を削除してから lease を解放し、その lease のために宣言を保留している plugin の worker を起こします。複数の plugin が待っている場合は、解放後に最初に lease を取得した plugin が entry を引き継ぎます。公開後の `HEADEND_V4` または `HEADEND_V6` の宣言を host が拒否して保持しなかった場合は、plugin が宣言し直す必要があります。

input policy を持つ plugin が停止したときや、再登録で出力を消すときは、待っていた plugin が解放直後に headend を取得できるため、新しい instance が replay で同じ prefix を宣言すると、今度はその instance が lease の解放を待つことがあります。

### daemon の再起動と復元した group

graceful restart が有効なら、pin した `HEADEND_V4` と `HEADEND_V6` のうち scope 内の entry は転送を続けます。input policy を持たない plugin が BGP neighbor 追加前に空集合を宣言しても同様です。host は新 key を即時書き込み、復元 key の変更と削除を保留します。trap や再登録でも lease を維持し、scope 縮小で範囲外は即時削除、登録解除で全削除します。quota には plugin の宣言分だけを数えるため、map の entry 数が一時的に quota を超えることがあります。

graceful restart の同期完了後に始まる replay で最初の完全な宣言が届くと、その family の保留を解いて適用します。queue に経路が残る間の宣言は不完全扱いとなります。同期完了から 5 秒以内に届かなければ最後に受け付けた宣言を適用します。graceful restart 無効時は最初の宣言を即座に反映します。quota・容量・衝突で追加できない場合も、保留中以外の未宣言 entry は削除し、拒否のまま期限が来ると保留中 entry を全削除します。

input policy を持つ plugin の restore では、前回の run で key 付き group を宣言した記録 (store の印) の有無を確認します。印がある場合に限り、headend を消さずに復元 group として引き取ります。印が欠けているか読み取れない場合は従来どおり削除します。local SID は印の有無によらず scope 内を保持し、再宣言時に `adoptPinned` で引き継ぎます。

- 対象は同名の稼働中 plugin がない登録 (起動時の restore、および restore 失敗 plugin の再登録) です。scope 内の headend を 1 出力ごとに source なしの group にし、scope 外の headend・local SID・広告・service entry (後述の EVPN を除く) は消去します。
- plugin の宣言した group が復元 group の出力を挙げれば引き取り、内容が同じなら map は書き換えません。
- 復元 group と未引き継ぎ local SID は graceful restart の同期完了 (無効時は起動時) まで残し、完了後の replay の初回完全宣言で未引き取り分を消します。同期完了から max(5 秒, T_stale) が経過しても残りを消去し、local SID 宣言から外された SID は即時削除します。

`settings.graceful_restart.enabled` が有効な場合は、plugin の EVPN entry (`PluginEvpnForward`) も同期完了前の restore や再登録で残します。composition は毎回全量を述べるため印は不要です。委譲された bridge domain の FDB entry と peer を残し、同内容の peer は元の index を再利用します。SID list が変わった peer は、旧 peer を指す未宣言 FDB entry が残る間は別 index を使います。同期完了後の初回 composition または max(5 秒, T_stale) 経過で未引き取り分を FDB → peer の順に削除し、失敗分は 1 秒ごとに再試行します。この間は一時的に `quotas.max_headend_entries` を超える場合があります。

再起動直後の経路集中で queue 溢れや trap が起きた場合の復元出力の扱いは `on_input_loss` で決まります。`KEEP` (既定) は同期完了から max(5 秒, T_stale) または初回完全宣言の早いほうまで前回の run の出力を保持します。対象は headend と local SID、EVPN entry です。`REMOVE` と `STRICT` は即時削除します。plugin 停止や host が正しい入力を示せない障害では、設定によらず全出力を削除します。

operator から見た主な制約は次の 3 点です。

- 同期完了後の猶予は既定 5 秒 (`KEEP`/`REMOVE` で `stale_seconds` を長くすると T_stale まで延長、短縮しても 5 秒維持) であり、期限内に再宣言されない復元出力は一度削除されます。
- 再起動後の経路集中による queue 溢れから復元出力を守るのは `KEEP` のみであり、`REMOVE` や `STRICT` では一度削除されます。
- 出力を復元するのは同名 plugin が未稼働の登録に限ります。稼働中の再登録では既存の復元状態と期限がそのまま引き継がれ、新登録で不許可の分だけ即時削除されます。

### 状態遷移図

upgrade でも owner tag は変わりません。公開前に失敗した場合は新しい claim を巻き戻し、前の instance が動き続けます。引き継ぎ前に失敗した差し替え用 instance はすぐに停止します。稼働中の owner で trap や実行予算超過が起きると、host は instance を作り直して snapshot を再送します。再作成に失敗するか連続失敗の上限を超えると、plugin を停止します。

```mermaid
flowchart TD
    A["未登録"] -->|登録| R["稼働中"]
    R -->|daemon 停止| S["保存済み"]
    S -->|復元| R
    R -->|登録解除| F["撤去して削除"]
```

daemon の停止時は転送状態や保存済みの記録をそのまま残します。登録解除の途中で失敗した場合は、すでに削除できた分は元に戻さず、後から再試行できるよう停止した plugin とその claim を registry に残します。起動時の復元が公開前に失敗した plugin は unrestored として記録され、その後の登録か復元に成功すると記録が消えます。`forget` は対象の条件を満たし、かつ store からの削除に成功したときだけ予約を解放します。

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
  manifest の unlink 後に失敗した場合も、再試行が成功するまで現在の process は予約を保ちますが、次の起動時には復元する manifest が残っていません。

restore 中に publish 後の persist 失敗が起きたときの二重表示は、instance が
動いたまま restore 側が一律に失敗を記録するためです。実害は表示の混乱に
限られ、forget は running の plugin を拒みます。

## local SID と daemon 再起動

`settings.cplane_plugins.enabled: true` では、store の `local-sids/state.json` に割り当て情報を保存します。内容は plugin 名、SID 名、address と locator 定義です。function や slot、aux bytes、DecapVRF も含みます。`local-sids.version` は inventory 導入済み marker です。plugin の manifest や WASM を更新しても、この inventory は置き換えません。

`vinberod` を `CSIDFlavorNext` 対応前の版へ戻すときは、先にその flavor で宣言した local SID をすべて撤去してください。`local-sids/state.json` に `csid_flavor` を含む記録が 1 件でも残っていると旧版は起動できません。

同じ plugin 名・SID 名・locator の address 構造なら、daemon 再起動後も `pin_maps` の有無を問わず同じ SID を返します。prefix、block・node・function・argument の長さ、behavior が変わった locator は拒否します。auto-allocation の範囲変更は許可し、既存 function が範囲外になっても予約を維持します。

起動時は config の locator と exporter より先に inventory を読んで address を予約します。未登録の locator を自動作成することはなく、後から同じ定義で登録された際に予約済み function を確保します。locator の force 削除後も予約を保留し、BGP 無効時も予約を保護します。

inventory は割り当ての記録であり、map への適用成功を示すものではありません。再起動直後の SID は未確認として扱い、plugin が再宣言するまで経路広報に使いません。再宣言が inventory の記録と一致し、pin 済み map にも宣言どおりの entry があれば、entry を消さずに引き継ぎます。そのうえで decap grant だけを書き込みます。grant map は pin しないため再起動後は空になります。locator や argument 長、CSID flavor、decap VRF のいずれかを変える再宣言は handover になります。手順は [data plane 境界と aux](#data-plane-境界と-aux) のとおりです。それ以外の不一致では dispatch を再作成するため一時的な転送断が発生します。読み取りや VRF 解決・grant 書き込みの失敗時は何も消さずに失敗を返し、次回の再試行で引き継ぎます。

pin 済み entry の引き継ぎは、記録から求めた identity が一致する間だけです。identity には plugin と SID 名、generation が含まれます。名前と vrf_id で識別される VRF object も対象です。停止中に削除して同名で作り直した VRF は別 VRF となるため引き継ぎません。この場合は新しい generation の address へ handover し、旧 entry を撤去します。`sid_hold_time_sec` を設定していれば旧 identity 用に保留します。一部の SID が locator や VRF 欠如で適用できなくても、変更のない他 SID は引き継いで転送を継続します。

input policy 付き plugin でも、store の group 印の有無によらず復元した local SID を引き継ぎます。復元の流れは [daemon の再起動と復元した group](#daemon-の再起動と復元した-group) を参照してください。scope 内の SID は再宣言時にその場で引き継いで grant を書き直し、scope 外の SID は即時削除します。未宣言の復元 SID は graceful restart 同期完了から max(5 秒, T_stale) で削除します。

daemon は BGP neighbor 追加前に plugin を restore し、初回宣言の反映を全体で最大 5 秒待ってから End-of-RIB を出します。restore 失敗や時間切れ時も起動は継続し、未登録の locator や VRF に依存する宣言は後の tick や宣言で再試行します。

pin が有効なとき、vinberod は dispatch と一緒に `sid_function_owner_map` も保存します。
再起動時に owner の記録がない dispatch が残っていれば、host は永続化した台帳と prefix が完全に一致する場合に限り、その dispatch を撤去できます。
このとき、aux index を除くと、entry の action は台帳に記録した slot と一致し、ほかの field はすべてゼロである必要があります。
内容が異なる entry や別の owner の entry は残します。
記録済み address に別 owner の entry がある場合は新しい generation へ移し、既存 entry には触れません。新規割り当てが既存 entry と衝突した場合は inventory 作成前に拒否します。

割り当ては inventory の atomic write と fsync 後に map と grant を作成してから guest に address を返します。適用確認済み SID の aux か slot だけの変更は [動いている SID の aux と slot の変更](#動いている-sid-の-aux-と-slot-の変更) のとおりその場で書き換えます。その他の変更は、store 有効なら [data plane 境界と aux](#data-plane-境界と-aux) のとおり handover、store 無効なら withdraw 後に再作成します。ただし store 無効時の `decap_vrf` 変更は拒否します。削除は参照広告の withdraw、dispatch と grant の撤去、inventory 更新・同期、予約解放の順に進めます。

旧 store は空 inventory へ移行します。導入後の inventory に欠落や破損、未知 version、重複・不整合がある場合は起動を拒否します。他利用者による使用中 SID の誤再取得を防ぐためです。バックアップから復旧して再起動してください。複数 daemon での store 共有はサポートしません。store 無効時の SID 名はメモリ内のみで保持し、永続化の有無によらず data plane program の登録は別途必要です。

## quota と制限

quota は 1 つの plugin が持てる状態を、制限は plugin が使える資源を縛ります。どちらも plugin ごとで、0 の項目は既定値をとります。負の quota は上限なし (`max_observed_keys` だけは 1,024 のまま)、負の制限は既定値を意味します。host は quota を超える宣言を拒否して理由を返し、すでにある状態は追い出しません。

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

設定ではない上限もあります。1 回の宣言は 4,096 から 131,072 entry までで、decode 後のメモリ量は [plugin から見た登録内容](#plugin-から見た登録内容) の上限に従います。node 全体で plugin が持てる ECMP group は、撤去待ちを含めて 1,024 個までです。1 topic の key は最大 65,536 件です。
全 plugin で共有する `(color, endpoint)` の組の上限は `settings.cplane_plugins.sr_policy_pool` で設定します（既定 256、最大 1,024）。
1 つの plugin が install できる SR Policy の candidate は復元分を含めて 1,024 件までです。quota 内でも空きが足りない分は `WAITING`（理由は `CAPACITY`）になります。
graceful restart のためだけに残す entry は `quotas.max_headend_entries` の対象外です。input policy の制限は [input policy の制限](#input-policy-の制限) を参照してください。

## 既知の限界

[headend の差分適用](#headend-の差分適用) の全量 apply は外部改変や不整合を検出するための仕組みです。ただし、次の全量 apply (既定 30 秒間隔、daemon 設定項目なし) までは host 外での変更が残ります。差分適用でも宣言全 entry の decode と検査は行うため、省けるのは BPF map への syscall だけです。

全量 apply の所要時間は map の大きさに比例します。reconcile は plugin をまたいで `applyMu` で直列化されますが、他 plugin の reconcile 待ち時間は呼び出し元の call budget に数えません。そのため遅い隣 plugin によって instance を失うことはありません。ただし実時間の応答が `call_timeout_ms` を超えることがあります。自身の全量 apply や共有 headend writer の lock 待ちは budget に数えるため、map が大きい環境では `call_timeout_ms` を適切に引き上げてください。`applyMu` 取得時点で budget が尽きていた commit は適用されず timeout 扱いになります。

古い行を削除してから新しい行を書き込むまで、転送が短時間途切れることがあります。worker が `applyMu` を取得し、宣言を再確認するためです。

最初の lease の解放で worker はすぐに起きます。解放通知を受けて再試行するたびに、worker はその処理にかかった時間の 10 倍 (最長 1 秒) だけ待ってから次の解放通知を処理します。この間に headend や BGP 広告の lease が複数解放されても、再試行は 1 回にまとめます。

保留中の宣言は、これまでどおり次の event 前か 15 秒ごとの timer でも再試行します。運用者が RPC で直接書き込んだ行には lease がないため、削除後もこの再試行を待ちます。組み込みの BGP applier が lease を解放すると、待っている plugin の worker が起きます。逆に組み込みの BGP applier が VPN prefix を待つ場合は、間隔を延ばしながら追跡中の経路を再試行します。

binding の `MaxPrefixes` は plugin の広告と auto-advertise exporter (`pkg/bgp/export`) の広告を別々に数えます。両方が動く VRF ではそれぞれ上限まで広告できます。

MUP と SR Policy の advertise は producer 名を持たず、2 つの RPC service が互いの経路を拒否する形です。EVPN では、auto-advertise exporter と operator RPC の両方が producer 名付き view を通して書き込みます。互いの経路を上書きしません。

conformance harness は daemon なしで判定できる範囲の scope だけを検証し、locator への包含や VRF binding の存在は判定しません。operator と同じ `ParseScope` を通すことで daemon より緩くなるのを防ぎ、広告 behavior と claim の照合も行います。

広告の behavior 検査は codepoint と claim の照合にとどまり、各 SID が data plane 上で実際に実行する処理とは照合しません。local SID の宣言が codepoint を持たないため、claim した codepoint はその plugin のどの SID にも付けられます。

cplane store 有効時は local SID の inventory が guest 起動前に復元されるため、restore 時の scope prune からも見えます。一方、広告集合は session とともに失われます。store 無効時や inventory 導入前の SID は名前を復元できず、owner 記録から判定できる entry だけが sweep 対象です。

各 surface の追跡場所と prune・flush での可視性をまとめます。

| surface | 追跡場所 | restore 直後の prune | 再登録の prune | unregister の flush |
|---|---|---|---|---|
| headend | BPF map。reconciler が owner ごとに前回の apply の集合を記録し、全量 apply で全走査する | owner 記録がある entry は見える | 見える | 見える。広告の後、local SID の前に消し、失敗した entry と lease は残る |
| local SID | cplane store の inventory と、それを復元した live 集合 | store 有効時は見える。削除対象だけを撤去する | 見える | 再宣言前でも inventory から削除できる。予約は map 撤去と inventory 更新の完了後に解放する |
| 広告 | in-memory の live 集合。wire の所有は gobgp session の producer が追跡する | 見えない。再起動直後は空で、wire 側も session ごと消えている | 見える | 見える。最初に withdraw する |
| behavior claim | demux の claim registry。withdraw の判定は path 単位の ledger も使う | prune の対象外。起動時に manifest から demux start より先に予約する | prune の対象外。upgrade は instantiate より前に旧集合との和集合を取り、購読の前に新集合へ置換する | flush の対象外。flush 成功後に解放する |
| lease | in-memory の lease table。per-entry の owner map が最終 enforcement | headend の owner 走査からは見え、local SID と広告の分は見えない | owner state と一緒に見え、prune に伴って減る | owner state と一緒に消える。消せなかった entry の lease は残す |

local SID の inventory を持つ plugin は、WASM が読み込めなくても `unregister` で状態削除でき、inventory が残る間は `forget` を拒否します。別 owner 衝突や map 操作失敗時は claim と予約を保持するため、衝突先を解消してから `unregister` を再試行してください。inventory のない unrestored plugin の `forget` は、map 状態を残したまま予約を返します。残存 entry が参照する slot と locator は再利用しないでください。なお、inventory のない state の強制 cleanup は未実装です。

control plane half と data plane half は機構として結合されておらず、readiness 確認や upgrade 順序の強制はありません。data plane half を slot へ登録してから、その slot を scope に指定して control plane half を登録してください。

## ABI

host と guest の境界は linear memory 上の byte buffer で受け渡し、構造は protobuf (`proto/vinbero/v1/cplane_plugin.proto`) で定義します。buffer は guest 所有で、host は guest の `alloc` で確保して書き込み、呼び出し完了後に host 側から guest の `free` を呼びます。`handle_events` が返した status buffer も host がコピー後に `free` します。guest 側で二重解放しないでください。呼び出しが trap や timeout で失敗した後は、host は `free` を含めて guest を二度と呼ばず、instance を失敗状態にします。

guest が export する関数は次のとおりです。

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

host が提供する関数はすべて `vinbero` module から import します。

| host function | 意味 |
|---|---|
| `log(level, ptr, len)` | daemon log へ出力 |
| `now_monotonic() -> i64` | `on_tick` と同じ clock による単調増加の ns |
| `input_features() -> i64` | host が渡せる入力形式と、host が対応する機能 (headend の VRF など) の bitmap |
| `grants(ptr, cap) -> i32` | 登録内容 (`PluginGrants`) を guest の buffer に書き、長さを返す |
| `query(ptr, len, out, cap) -> i64` | host の状態を 1 ページ読み、符号化した長さを返す |
| `apply_begin(kind) -> i64` | desired-set transaction を開く (headend v4/v6、advertise、local SID、composition、groups、SR Policy、MAP、PUBLISH) |
| `apply_put(gen, ptr, len) -> i32` | 宣言の chunk を積む |
| `apply_commit(gen) -> i32` | 差分を適用する |
| `apply_abort(gen)` | transaction を捨てる |

`apply_commit` は成功時 (公開前の保留や GROUPS の一部適用待ちを含む) に 0 を返します。拒否時は 1〜3 を返し、所有権や quota による拒否は 2 です。`ADVERTISE`、`COMPOSITION`、`SR_POLICY`、`MAP` を受け付けた後も map や転送状態の書き込み、広告、withdraw のいずれかが残る場合は 4 を返します。戻り値 4 の条件は [ADVERTISE の宣言を受け付ける単位](#advertise-の宣言を受け付ける単位) を参照してください。4 を知らない SDK は失敗扱いとして再宣言しますが、同一宣言の再適用で wire は変わりません。

`log`、`now_monotonic`、`query` は診断や liveness 処理のために determinism の外に置いています。`log` は 1 行 4096 byte、毎秒 64 行の上限を超えた分を捨て、次秒に件数を出力します。`apply_begin`、`apply_put`、`apply_commit` の拒否 warning は同一エラー (数値の違いを除く) を 1 分に 1 回へ集約し、引用文字列は 512 byte で切ります。daemon では `on_tick` と `now_monotonic` が起動時からの同一 clock を共有し、instance 再作成でも原点を保ちます。harness でも `Tick(elapsed)` と連動します。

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

この repository の Go 製 control plane plugin は、WASM と native で処理本体を 1 つの Go package にまとめます。経路の decode や保持、選択と合成に加え、desired set 生成と再試行を共通化します。SDK の codec や view、resolver、builder も両 backend で共有します。処理本体は `guest` や wazero に依存させず、host への出力と log は adapter 経由で渡します。

target 固有の入口や runtime 制御、メモリ確保の最適化は adapter 側や build tag で切り替えます。ただし経路の採否、転送設定、エラー判定、所有権や認可検査の契約は build の選択によって変えません。両 backend を持つ plugin では、同じ設定と event 列で status と出力 transaction が一致することを検証します。

現在、MUP 関連では `sdk/go/cplane/mupcontroller` を共通 package として使います。独自 behavior は `sdk/go/cplane/customcontroller` (native ID `custom-behavior`、version `1`) です。BGP observer には `sdk/go/cplane/bgpobserver` (native ID `bgp-observer`、version `1`) を使います。

JSON で設定する専用例は `custom-cdplane-behavior` (version `1`) で、同じ共有 adapter が native と WASM の両方で設定を解釈します。操作手順は [Cplane と Dplane の専用例](../../../examples/custom-cdplane-behavior/README.ja.md) を参照してください。独自 behavior は `custom-cdplane-behavior` と同じ JSON の `routing` object を読み、未指定の項目だけを登録内容 (grants) から補います。headend scope が IPv6 prefix のみの場合は IPv4 経路を受け付けません。

独自 behavior を input policy なしで登録すると、JSON 設定をそのまま受け取ります。input policy 付きで登録すると、envelope の payload を同じ JSON 設定として読みます。input policy 付きでは、host が composition と group 単位の宣言のみを受け付けます。既定では headend 集合を composition で宣言します。`routing.headend_groups` を指定すると、prefix ごとに group で宣言します。1 commit あたり最大 1,024 group で、replay 完了時に `groups_complete` を宣言します。`routing.headend_source` は必須です。input policy 付きの広告には対応していないため、広告する場合は input policy なしで登録してください。入力が不完全な間は宣言を開かず、次の replay 完了時に宣言し直します。

`BGPPath` は host が固定した GoBGP の packet codec (`gobgp-463bc5ff-mup-draft01/binary-v1`) で符号化します。旧 codec では、再符号化すると Color と EVPN の一部のフラグが失われます。どちらの backend でも、JSON の厳密な検証には `jsonconfig` を使います。

### codec が異なる版への更新

codec は `gobgp-v4.11.0-mup-draft01/binary-v1` から `gobgp-463bc5ff-mup-draft01/binary-v1` に変わります。新旧の daemon と plugin は互いの path を読めないため、次の順序でまとめて更新してください。

1. 旧 daemon を動かしたまま、新しい版の SDK で WASM plugin をビルドします。Go 1.26.0 以上が必要です。Go は依存先の `replace` を無視するため、`gobgppath` を直接、または `routes` や `evpn` などの SDK の package を通して使う plugin の `go.mod` には、新しい版の `go.mod` にある GoBGP の `replace` を書き写します。upstream の GoBGP や以前の fork のままビルドした plugin は `_initialize` で停止し、登録は `incompatible GoBGP` で拒否されます。
   WASI の上限を変更している場合は更新前に確認してください。Go 1.26 でビルドした `cplane-custom-behavior` は v0.2.1 より約 4% 大きくなり（3.89 MB から 4.05 MB）、初期化にも時間がかかることがあります。
   `limits.max_module_bytes` が 4.1 MiB 未満、または `limits.call_timeout_ms` が 200 以下なら、余裕を持たせて再ビルド後の module を試してください。既定値は 16 MiB と 2 秒です。
2. [新しい版に更新する](persistence.md#新しい版に更新する) の手順に従い、新しいバイナリで `vinberod` を再起動します。
3. すぐに、ビルドし直した plugin を同じ名前、input policy、権限、設定で登録し直します。native plugin のビルドは不要ですが、登録に記録した識別子は `go.mod` と SDK の内容で変わるため、すべて元のフラグで登録し直してください。
4. `vinbero plugin cplane stats` で、未復元の plugin がなく、各 plugin の `DELIVERY_IDLE` が `true` であることを確認します。

手順 3 を終えるまで、native plugin と、`Configure` で新しい codec を拒否する WASM plugin は未復元のままです。input policy を持つ plugin は、設定を `DecodeInputConfig` で読んでいれば拒否します。未復元の plugin は次の状態になります。

- pin した map の entry は旧 daemon が残した内容のままで、BGP の更新を反映しません。pin された `draining` の local SID は、期限が過ぎ、再起動後に peer の経路を待つ時間も過ぎてから自動で撤去されます。
  最も早い終了時刻は `vinbero plugin cplane stats` で確認できます。pin された `held` の SID は plugin が未復元の間は保留のままです。
- plugin の SR Policy candidate は復元されません。graceful restart が有効な場合は graceful restart の完了が決まった時点から、無効な場合は起動直後から、経路の転送に使われなくなります。
- behavior の予約と MUP や EVPN の委譲も残るため、組み込みの applier も該当する経路を設定しません。
- `decap_vrf` を指定した local SID では、新しいプログラムが動き始めると、組み込みの decap に渡したパケットが破棄されます。VRF の grant は pin されず、plugin が SID を宣言し直すまで戻らないためです。
- plugin の経路は広告されません。neighbor は、セッションが切れた時点でこれらの経路を消します。graceful restart が有効な場合は、再起動が完了した時点で消します。

未復元の plugin を登録し直すと、local SID は引き継がれます。input policy のない plugin では、scope 内の headend も最初の全量宣言まで残ります。input policy を持つ plugin の headend は、key 付きの group を宣言していた場合だけ残ります。EVPN entry がそのまま残るのは、graceful restart が有効で、その完了がまだ決まっていない場合だけです。残らない headend と EVPN entry は登録時に削除され、replay で書き直されます。

それ以外の WASM plugin は、以前の module のまま起動します。`BGPPath` を読む plugin では、ビルドし直した module を登録するまで、すべての path で `gobgppath.Decode` が `ErrCodec` を返し、`Route.BGPKey` も key を返しません。plugin は動作しているため、これらの path を除いて宣言すると、宣言に含まれない entry は削除されます。`gobgppath` で符号化した広告は host が拒否します。input policy も `BGPPath` も使わない plugin は、ビルドし直す必要がありません。

以前の codec を使う版へ戻すときも、その版向けにビルドした plugin を用意し、同じ順序で進めます。

## plugin を書く

Go 向けの [cplane SDK](../../../sdk/go/cplane/README.ja.md) は、WASM の入口と protobuf の受け渡しを提供します。型付きの headend・advertise・local SID 宣言も備えます。`RouteView` は family や RD、masked prefix と peer、Path ID ごとに BGP prefix 経路を保持します。replay 中は宣言を保留します。input policy 付きの host が識別子だけで行う withdraw にも対応し、空の replay 完了も反映対象にします。MUP 経路保持は対象外です。EVPN の entry が daemon 再起動を跨いで残る仕組みは [daemon の再起動と復元した group](#daemon-の再起動と復元した-group) を参照してください。

例は `sdk/examples/cplane-custom-behavior` にあります。登録内容は `guest.Grants()` で読み、設定は `jsonconfig` で厳密に decode します。`jsonconfig` は `schema_version` を必須とし、未知の key、大文字と小文字の不一致、重複 key、`null`、複数の JSON 値、固定長配列を超える要素を全階層で拒否します。daemon なしでテストできる harness が `sdk/go/cplaneharness` にあり、replay、restart、commit 拒否などの流れを再現できます。

標準 Go の WASI reactor (Go 1.24 以降) を既定とし、`make cplane-example` で `go.mod` の Go version (現在は 1.26.0) を使ってビルドできます。通常の daemon ビルドやテストでは mise の Go 1.27.3 を使います。

```sh
GOTOOLCHAIN=go1.26.0 GOOS=wasip1 GOARCH=wasm go build -buildmode=c-shared -trimpath \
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

既定の memory 上限は 64 MiB、call timeout は 2 秒です。harness では 16 MiB の上限で 50,000 回の advertise / withdraw を実行して GC 回収を確認しています。既定の上限は MUP 合成 controller の約 8,192 session 分に相当します。その数を扱うには input policy の `max_paths` と headend の quota も引き上げてください。さらに多くの経路を保持する場合は、`settings.cplane_plugins.limits.max_memory_pages` で上限を上げてから登録します。目安は [settings.cplane_plugins](configuration.md#settingscplane_plugins) にあり、実測値は harness の `MemoryStats` や稼働中 `stats` の `MEM_PAGES` で確認できます。

小さい artifact が必要な場合は `make cplane-example-tinygo` で TinyGo 0.43.0 版の `plugin.tinygo.wasm` をビルドでき、既定の Go artifact は置き換わりません。`wasm-unknown` target には `-gc=conservative` を指定して回収しない既定 collector を避けます。詳細な flag と callback 契約は [SDK README](../../../sdk/go/cplane/README.ja.md) を参照してください。両 compiler とも ABI 1 を使います。

## MUP と EVPN の転送と daemon に残るもの

MUP の uplink と EVPN の bridge-domain の転送は、capability の `mup` と `evpn` を付与することで composition の一部として宣言できます。MUP の uplink map には owner map があり、reconcile は自分の owner の entry だけを書き換えます。EVPN で plugin が宣言できるのは、input context の bridge-domain での MAC ごとの転送先と flood の相手 (`PluginEvpnForward`) です。DF election、split-horizon、ESI の判断は daemon に残り、plugin からは宣言できません。DF election のような判断ロジック自体の差し替えは本設計の非目標です。

## 開発の進め方

変更は通常の pull request で main に入れます。今後の追加候補は次のとおりです。

- Rust の SDK shim を追加します。
- inventory 導入前の local SID と再起動を跨ぐ広告を追跡します。
- [data plane 境界と aux](#data-plane-境界と-aux) で触れた、起動時に decap-grant map を kernel と突き合わせて古い grant を刈る reconcile を追加します。
- [既知の限界](#既知の限界) で挙げた、control plane half と data plane half の identity と readiness を結合します。
- [既知の限界](#既知の限界) で挙げた、inventory のない旧 state に対する強制 cleanup を追加します。
- [lifecycle](#lifecycle) で触れた、restore 中の persist 失敗で plugin が running と unrestored の両方に載る二重表示を解消します。

## 参照

- data plane plugin SDK: `docs/design/ja/plugin-sdk.md`
- 永続化の既定モデル: `docs/design/ja/persistence.md`
